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

-export([start_link/0,
         track/1,
         track_auth/1,
         current_count/0,
         total_count/0,
         country_counts/0,
         auth_current_count/0,
         auth_total_count/0]).

-export([init/1, handle_call/3, handle_cast/2, handle_info/2,
         terminate/2, code_change/3]).

-define(TABLE, ?MODULE).
-define(AUTH_TABLE, mtp_unique_users_auth).
-define(TOTAL_KEY, '$total').
-define(WINDOW_SEC_DEFAULT, 300).      % 5-minute sliding window
-define(SWEEP_INTERVAL_MS, 30000).     % prune every 30 seconds
-define(GEO_DB, country).
-define(GEO_DEFAULT_URL,
        "https://raw.githubusercontent.com/P3TERX/GeoLite.mmdb/download/GeoLite2-Country.mmdb").

-record(state, {window_sec :: pos_integer()}).

%%====================================================================
%% Public API
%%====================================================================

start_link() ->
    gen_server:start_link({local, ?MODULE}, ?MODULE, [], []).

%% @doc Record a sighting of `IP'. Cheap (single ETS insert + GeoIP lookup).
-spec track(inet:ip_address() | binary() | string()) -> ok.
track(IP) ->
    Now = erlang:system_time(second),
    Country = lookup_country(IP),
    try
        case ets:insert_new(?TABLE, {IP, Now, Country}) of
            true ->
                ets:update_counter(?TABLE, ?TOTAL_KEY, 1, {?TOTAL_KEY, 0, undefined});
            false ->
                ets:insert(?TABLE, {IP, Now, Country})
        end,
        ok
    catch _:_ -> ok
    end.

%% @doc Record an MTProto auth_key_id sighting. Auth_key_ids identify
%% Telegram sessions (1 per account-on-device-on-DC), so this is much
%% closer to "real user" semantics than counting IPs.
-spec track_auth(binary()) -> ok.
track_auth(KeyId) when is_binary(KeyId) ->
    Now = erlang:system_time(second),
    try
        case ets:insert_new(?AUTH_TABLE, {KeyId, Now}) of
            true ->
                ets:update_counter(?AUTH_TABLE, ?TOTAL_KEY, 1, {?TOTAL_KEY, 0});
            false ->
                ets:insert(?AUTH_TABLE, {KeyId, Now})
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
        [{_, N}] -> N;
        [] -> 0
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
        [{_, N, _}] -> N;
        [] -> 0
    end.

%% @doc Distribution of distinct IPs in the sliding window by country.
%% Returns a map of `binary() => non_neg_integer()' (e.g. `<<"RU">> => 406').
-spec country_counts() -> #{binary() => non_neg_integer()}.
country_counts() ->
    try
        ets:foldl(
          fun({Key, _LastSeen, Country}, Acc) when Key =/= ?TOTAL_KEY ->
                  CC = case Country of
                           undefined -> <<"??">>;
                           B when is_binary(B) -> B;
                           _ -> <<"??">>
                       end,
                  maps:update_with(CC, fun(V) -> V + 1 end, 1, Acc);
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
    start_geoip(),
    schedule_sweep(),
    {ok, #state{window_sec = Window}}.

handle_call(_Req, _From, State) ->
    {reply, ok, State}.

handle_cast(_Msg, State) ->
    {noreply, State}.

handle_info(sweep, #state{window_sec = Window} = State) ->
    Cutoff = erlang:system_time(second) - Window,
    %% IP table: 3-tuple {IP, LastSeen, Country}.
    ets:select_delete(?TABLE,
                      [{{'$1', '$2', '_'},
                        [{'<', '$2', Cutoff}, {'/=', '$1', ?TOTAL_KEY}],
                        [true]}]),
    %% Auth-key table: 2-tuple {KeyId, LastSeen}.
    ets:select_delete(?AUTH_TABLE,
                      [{{'$1', '$2'},
                        [{'<', '$2', Cutoff}, {'/=', '$1', ?TOTAL_KEY}],
                        [true]}]),
    schedule_sweep(),
    {noreply, State};
handle_info(_Info, State) ->
    {noreply, State}.

terminate(_Reason, _State) ->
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

lookup_country({_,_,_,_} = Ip4) ->
    do_lookup(Ip4);
lookup_country({_,_,_,_,_,_,_,_} = Ip6) ->
    do_lookup(Ip6);
lookup_country(_) ->
    <<"??">>.

do_lookup(Ip) ->
    try
        case locus:lookup(?GEO_DB, Ip) of
            {ok, #{<<"country">> := #{<<"iso_code">> := Code}}} ->
                Code;
            {ok, _Other} ->
                <<"??">>;
            _ ->
                <<"??">>
        end
    catch _:_ ->
            <<"??">>
    end.

schedule_sweep() ->
    erlang:send_after(?SWEEP_INTERVAL_MS, self(), sweep).
