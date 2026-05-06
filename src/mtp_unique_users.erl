%%% @doc
%%% Tracks unique client IPs (and their country) over a sliding window
%%% so we can expose two more accurate "users" gauges than raw TCP-conn
%%% counts (Telegram opens 3-5 connections per client).
%%%
%%% Two complementary metrics are produced:
%%%
%%%   * `mtproto_proxy_unique_users_5m'    — distinct IPs seen in the last
%%%     5 minutes (sliding window). Approximates currently-online users.
%%%   * `mtproto_proxy_unique_users_total' — distinct IPs since startup
%%%     (monotonic).
%%%   * `mtproto_proxy_geo_country_total{country="XX"}' — distinct IPs
%%%     within the sliding window broken down by ISO-3166 country code.
%%%
%%% The country is resolved via `locus' against a GeoLite2-Country.mmdb
%%% which is auto-downloaded on first start. If lookup fails (private
%%% IP, db not yet ready, etc.) the country is recorded as "??".
%%% @end
-module(mtp_unique_users).
-behaviour(gen_server).

-include_lib("kernel/include/logger.hrl").

-export([start_link/0,
         track/1,
         track_auth/1,
         track_auth/2,
         current_count/0,
         total_count/0,
         country_counts/0,
         city_grid_counts/0,
         auth_current_count/0,
         auth_total_count/0,
         auth_unique_ips_count/0]).

-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-define(TABLE, ?MODULE).
-define(AUTH_TABLE, mtp_unique_users_auth).
-define(TOTAL_KEY, '$total').
-define(WINDOW_SEC_DEFAULT, 300).      % 5-minute sliding window
-define(SWEEP_INTERVAL_MS, 30000).     % prune every 30 seconds
-define(PERSIST_INTERVAL_MS, 60000).   % flush totals to disk every minute
-define(STATE_DIR_DEFAULT, "/data").
-define(STATE_FILE, "unique_users_state.bin").
-define(STATE_VERSION, 1).
-define(GEO_DB, city).
-define(GEO_DEFAULT_URL,
        "https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-City.mmdb").
%% Round lat/lon to this resolution (degrees) before using as a
%% Prometheus label. 1.0 ≈ ~110 km grid; populated cells worldwide
%% stay in the low thousands, which is safe cardinality.
-define(GEO_GRID_DEG, 1.0).

-record(state, {window_sec :: pos_integer(),
                state_path :: string() | undefined}).

%%====================================================================
%% Public API
%%====================================================================

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

%% @doc Record a sighting of `IP'. Cheap (single ETS insert + GeoIP lookup).
-spec track(inet:ip_address() | binary() | string()) -> ok.
track(IP) ->
    Now = erlang:system_time(second),
    {Country, Cell} = lookup_geo(IP),
    Row = {IP, Now, Country, Cell},
    try
        case ets:insert_new(?TABLE, Row) of
            true ->
                ets:update_counter(?TABLE, ?TOTAL_KEY, 1,
                                   {?TOTAL_KEY, 0, undefined, undefined});
            false ->
                ets:insert(?TABLE, Row)
        end,
        ok
    catch _:_ -> ok
    end.

%% @doc Record an MTProto auth_key_id sighting without an IP. Used by
%% legacy call sites; new ones should call `track_auth/2`.
-spec track_auth(binary()) -> ok.
track_auth(KeyId) -> track_auth(KeyId, undefined).

%% @doc Record an MTProto auth_key_id sighting attributed to a client
%% IP. Auth_key_ids identify per-DC Telegram sessions (a single client
%% holds one per DC1..DC5), so the raw count is ~5x the user count.
%% By co-storing the source IP we can answer the "how many distinct
%% clients" question independent of the DC fan-out — see
%% `auth_unique_ips_count/0`.
-spec track_auth(binary(), inet:ip_address() | undefined) -> ok.
track_auth(KeyId, Ip) when is_binary(KeyId) ->
    Now = erlang:system_time(second),
    try
        case ets:insert_new(?AUTH_TABLE, {KeyId, Now, Ip}) of
            true ->
                ets:update_counter(?AUTH_TABLE, ?TOTAL_KEY, 1,
                                   {?TOTAL_KEY, 0, undefined});
            false ->
                ets:insert(?AUTH_TABLE, {KeyId, Now, Ip})
        end,
        ok
    catch _:_ -> ok
    end.

%% @doc Distinct auth_key_ids seen within the sliding window.
-spec auth_current_count() -> non_neg_integer().
auth_current_count() ->
    case ets:info(?AUTH_TABLE, size) of
        undefined -> 0;
        N when N > 0 ->
            case ets:member(?AUTH_TABLE, ?TOTAL_KEY) of
                true -> N - 1;
                false -> N
            end;
        _ -> 0
    end.

%% @doc Distinct auth_key_ids since startup.
-spec auth_total_count() -> non_neg_integer().
auth_total_count() ->
    case ets:lookup(?AUTH_TABLE, ?TOTAL_KEY) of
        [Row] -> element(2, Row);
        [] -> 0
    end.

%% @doc Distinct client IPs that have at least one MTProto session in
%% the sliding window. Collapses the per-DC fan-out (one auth_key per
%% DC1..DC5) and excludes scanners/bots that connect TCP but never
%% complete a handshake. Closest server-side approximation to the
%% "users online" figure that @MTProxybot reports.
-spec auth_unique_ips_count() -> non_neg_integer().
auth_unique_ips_count() ->
    try
        Set = ets:foldl(
                fun({Key, _LastSeen, Ip}, Acc) when Key =/= ?TOTAL_KEY,
                                                    Ip =/= undefined ->
                        sets:add_element(Ip, Acc);
                   (_, Acc) -> Acc
                end, sets:new([{version, 2}]), ?AUTH_TABLE),
        sets:size(Set)
    catch _:_ -> 0
    end.

%% @doc Number of distinct IPs seen within the sliding window.
-spec current_count() -> non_neg_integer().
current_count() ->
    case ets:info(?TABLE, size) of
        undefined -> 0;
        N when N > 0 ->
            case ets:member(?TABLE, ?TOTAL_KEY) of
                true -> N - 1;
                false -> N
            end;
        _ -> 0
    end.

%% @doc Distinct IPs seen since the proxy started.
-spec total_count() -> non_neg_integer().
total_count() ->
    case ets:lookup(?TABLE, ?TOTAL_KEY) of
        [Row] -> element(2, Row);   %% counter is always the 2nd element
        [] -> 0
    end.

%% @doc Distribution of distinct IPs in the sliding window by country.
%% Returns a map of `binary() => non_neg_integer()' (e.g. `<<"RU">> => 406').
-spec country_counts() -> #{binary() => non_neg_integer()}.
country_counts() ->
    try
        ets:foldl(
          fun({Key, _LastSeen, Country, _Cell}, Acc) when Key =/= ?TOTAL_KEY ->
                  CC = case Country of
                           B when is_binary(B) -> B;
                           _ -> <<"??">>
                       end,
                  maps:update_with(CC, fun(V) -> V + 1 end, 1, Acc);
             (_, Acc) -> Acc
          end, #{}, ?TABLE)
    catch _:_ -> #{}
    end.

%% @doc Distribution of distinct IPs by lat/lon grid cell. Returns map
%% `{LatGrid, LonGrid} => Count' where LatGrid/LonGrid are floats
%% rounded to ?GEO_GRID_DEG.
-spec city_grid_counts() -> #{{float(), float()} => non_neg_integer()}.
city_grid_counts() ->
    try
        ets:foldl(
          fun({Key, _LastSeen, _Country, Cell}, Acc) when Key =/= ?TOTAL_KEY ->
                  case Cell of
                      {Lat, Lon} when is_number(Lat), is_number(Lon) ->
                          maps:update_with({Lat, Lon},
                                           fun(V) -> V + 1 end, 1, Acc);
                      _ -> Acc
                  end;
             (_, Acc) -> Acc
          end, #{}, ?TABLE)
    catch _:_ -> #{}
    end.

%%====================================================================
%% gen_server callbacks
%%====================================================================

init([]) ->
    Window = application:get_env(mtproto_proxy, unique_users_window_sec,
                                 ?WINDOW_SEC_DEFAULT),
    ets:new(?TABLE, [named_table, public, set,
                     {write_concurrency, true},
                     {read_concurrency, true}]),
    ets:new(?AUTH_TABLE, [named_table, public, set,
                          {write_concurrency, true},
                          {read_concurrency, true}]),
    StatePath = state_path(),
    restore_totals(StatePath),
    start_geoip(),
    schedule_sweep(),
    schedule_persist(),
    {ok, #state{window_sec = Window, state_path = StatePath}}.

handle_call(_Req, _From, State) ->
    {reply, ok, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(sweep, #state{window_sec = Window} = State) ->
    Cutoff = erlang:system_time(second) - Window,
    %% IP table: 4-tuple {IP, LastSeen, Country, Cell}.
    ets:select_delete(?TABLE,
                      [{{'$1', '$2', '_', '_'},
                        [{'<', '$2', Cutoff}, {'/=', '$1', ?TOTAL_KEY}],
                        [true]}]),
    %% Auth-key table: 3-tuple {KeyId, LastSeen, Ip}.
    ets:select_delete(?AUTH_TABLE,
                      [{{'$1', '$2', '_'},
                        [{'<', '$2', Cutoff}, {'/=', '$1', ?TOTAL_KEY}],
                        [true]}]),
    schedule_sweep(),
    {noreply, State};
handle_info(persist, #state{state_path = Path} = State) ->
    persist_totals(Path),
    schedule_persist(),
    {noreply, State};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, #state{state_path = Path}) ->
    %% Final flush so monotonic counters survive a clean shutdown
    %% even between persist ticks.
    persist_totals(Path),
    ok.

code_change(_Old, State, _Extra) ->
    {ok, State}.

%%====================================================================
%% Internal: GeoIP via locus
%%====================================================================

start_geoip() ->
    Source = application:get_env(mtproto_proxy, geoip_country_source,
                                 ?GEO_DEFAULT_URL),
    %% Best-effort: if GeoIP download fails (offline, blocked URL, etc.)
    %% we keep running and just record "??" for every country.
    try
        case locus:start_loader(?GEO_DB, Source) of
            ok -> ok;
            {ok, _} -> ok;
            {error, already_started} -> ok;
            _ -> ok
        end
    catch _:_ -> ok
    end.

%% Returns `{CountryCode :: binary(), {LatGrid :: float(), LonGrid :: float()} | undefined}'.
%% Country code is `<<"??">>' if unresolved; cell is `undefined' if the
%% record had no location field (e.g. anonymous proxies, satellite ISPs).
lookup_geo({_,_,_,_} = Ip4) -> do_lookup(Ip4);
lookup_geo({_,_,_,_,_,_,_,_} = Ip6) -> do_lookup(Ip6);
lookup_geo(_) -> {<<"??">>, undefined}.

do_lookup(Ip) ->
    try
        case locus:lookup(?GEO_DB, Ip) of
            {ok, Record} ->
                {extract_country(Record), extract_cell(Record)};
            _ ->
                {<<"??">>, undefined}
        end
    catch _:_ ->
            {<<"??">>, undefined}
    end.

extract_country(#{<<"country">> := #{<<"iso_code">> := Code}}) -> Code;
extract_country(_) -> <<"??">>.

extract_cell(#{<<"location">> :=
                   #{<<"latitude">> := Lat, <<"longitude">> := Lon}})
  when is_number(Lat), is_number(Lon) ->
    {grid(Lat), grid(Lon)};
extract_cell(_) -> undefined.

grid(X) ->
    %% Round X to nearest ?GEO_GRID_DEG; keep one decimal place to avoid
    %% noisy float text in label values.
    G = ?GEO_GRID_DEG,
    erlang:float(round(X / G) * G).

schedule_sweep() ->
    erlang:send_after(?SWEEP_INTERVAL_MS, self(), sweep).

schedule_persist() ->
    erlang:send_after(?PERSIST_INTERVAL_MS, self(), persist).

%%====================================================================
%% Internal: persistent monotonic counters
%%====================================================================
%% We persist only the cumulative totals (distinct IPs and auth_key_ids
%% seen since first start). The 5-minute sliding window is intentionally
%% NOT persisted — it would be stale on restart anyway and the sweep
%% would prune it within minutes.

state_path() ->
    Dir = application:get_env(mtproto_proxy, state_dir, ?STATE_DIR_DEFAULT),
    case ensure_dir(Dir) of
        ok -> filename:join(Dir, ?STATE_FILE);
        {error, Reason} ->
            ?LOG_WARNING(
               "mtp_unique_users: state dir ~s not usable (~p); "
               "monotonic counters will reset on restart", [Dir, Reason]),
            undefined
    end.

ensure_dir(Dir) ->
    case filelib:ensure_dir(filename:join(Dir, "x")) of
        ok ->
            case file:make_dir(Dir) of
                ok -> ok;
                {error, eexist} -> ok;
                {error, _} = E -> E
            end;
        {error, _} = E -> E
    end.

restore_totals(undefined) -> ok;
restore_totals(Path) ->
    case file:read_file(Path) of
        {ok, Bin} ->
            try binary_to_term(Bin) of
                {state, ?STATE_VERSION, Map} when is_map(Map) ->
                    IpTotal = maps:get(ip_total, Map, 0),
                    AuthTotal = maps:get(auth_total, Map, 0),
                    is_integer(IpTotal) andalso IpTotal > 0 andalso
                        ets:insert(?TABLE,
                                   {?TOTAL_KEY, IpTotal, undefined, undefined}),
                    is_integer(AuthTotal) andalso AuthTotal > 0 andalso
                        ets:insert(?AUTH_TABLE,
                                   {?TOTAL_KEY, AuthTotal, undefined}),
                    ?LOG_INFO(
                       "mtp_unique_users: restored counters ip_total=~p auth_total=~p",
                       [IpTotal, AuthTotal]);
                Other ->
                    ?LOG_WARNING(
                       "mtp_unique_users: ignoring incompatible state file: ~p",
                       [Other])
            catch _:_ ->
                    ?LOG_WARNING(
                       "mtp_unique_users: state file ~s corrupt; ignoring", [Path])
            end;
        {error, enoent} -> ok;
        {error, Reason} ->
            ?LOG_WARNING(
               "mtp_unique_users: cannot read state file ~s: ~p", [Path, Reason])
    end.

persist_totals(undefined) -> ok;
persist_totals(Path) ->
    Snapshot = {state, ?STATE_VERSION,
                #{ip_total => total_count(),
                  auth_total => auth_total_count(),
                  written_at => erlang:system_time(second)}},
    Tmp = Path ++ ".tmp",
    %% Atomic write: dump to .tmp then rename. Survives kill -9 mid-write.
    try
        ok = file:write_file(Tmp, term_to_binary(Snapshot)),
        ok = file:rename(Tmp, Path)
    catch _:Reason ->
            ?LOG_WARNING(
               "mtp_unique_users: persist failed (~p); will retry next tick",
               [Reason])
    end.
