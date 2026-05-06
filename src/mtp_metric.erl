%%% @author sergey <me@seriyps.ru>
%%% @copyright (C) 2018, sergey
%%% @doc
%%% Backend-agnostic interface for logging metrics.
%%% Made with prometheus.erl in mind, but might be used with smth else
%%% @end
%%% Created : 15 May 2018 by sergey <me@seriyps.ru>

-module(mtp_metric).

-export([count_inc/3,
         gauge_set/3,
         histogram_observe/3,
         rt/2, rt/3]).

-export([passive_metrics/0,
         active_metrics/0]).

-define(APP, mtproto_proxy).
-define(PD_KEY, {?MODULE, context_labels}).

-type metric_type() :: gauge | count | histogram.
-type metric_name() :: [atom()].
-type metric_doc() :: string().

count_inc(Name, Value, Extra) ->
    notify(count, Name, Value, Extra).

gauge_set(Name, Value, Extra) ->
    notify(gauge, Name, Value, Extra).

histogram_observe(Name, Value, Extra) ->
    notify(histogram, Name, Value, Extra).

rt(Name, Fun) ->
    rt(Name, Fun, #{}).

rt(Name, Fun, Extra) ->
    Start = erlang:monotonic_time(),
    try
        Fun()
    after
        notify(histogram, Name, erlang:monotonic_time() - Start, Extra)
    end.


notify(Type, Name, Value, Extra) ->
    case get_backend() of
        undefined ->
            false;
        Mod ->
            Mod:notify(Type, Name, Value, Extra)
    end.

get_backend() ->
    %% Cache resutl of application:get_env in process dict because it's on the hot path
    case erlang:get(metric_backend) of
        undefined ->
            case application:get_env(?APP, metric_backend) of
                {ok, Mod} when Mod =/= false;
                               Mod =/= undefined ->
                    erlang:put(metric_backend, Mod),
                    Mod;
                _ ->
                    erlang:put(metric_backend, false),
                    undefined
            end;
        false ->
            undefined;
        Mod ->
            Mod
    end.

-spec passive_metrics() -> [{metric_type(), metric_name(), metric_doc(),
                             [{Labels, Value}]}]
                               when
      Labels :: #{atom() => binary() | atom()},
      Value :: integer() | float().
passive_metrics() ->
    Role = application:get_env(?APP, node_role, both),
    DcGauges =
        case Role of
            front -> [];
            _ ->
                DownStatus = mtp_config:status(),
                ClientsPerDown =
                    application:get_env(?APP, clients_per_dc_connection, 300),
                [{gauge, [?APP, dc_num_downstreams],
                  "Count of connections to downstream",
                  [{#{dc => DcId}, NDowns}
                   || #{n_downstreams := NDowns, dc_id := DcId} <- DownStatus]},
                 {gauge, [?APP, dc_num_upstreams],
                  "Count of upstreams connected to DC",
                  [{#{dc => DcId}, NUps}
                   || #{n_upstreams := NUps, dc_id := DcId} <- DownStatus]},
                 {gauge, [?APP, dc_upstreams_per_downstream],
                  "Count of upstreams connected to DC",
                  lists:flatmap(
                    fun(#{min := Min,
                          max := Max,
                          dc_id := DcId}) ->
                            [{#{dc => DcId, meter => min}, Min},
                             {#{dc => DcId, meter => max}, Max}]
                    end, DownStatus)},
                 %% Per-DC writer pool classification, mirroring telemt's
                 %% "active / warm / draining" semantics. seriyps has no
                 %% draining state machine, so we expose:
                 %%   active  - downstream conn with >=1 upstream client
                 %%   warm    - downstream conn with 0 upstream clients
                 %%   pending - connection still completing handshake
                 {gauge, [?APP, dc_writers_active],
                  "ME writer connections currently routing client traffic "
                  "(downstreams with >=1 upstream)",
                  [{#{dc => DcId}, N}
                   || #{n_downstreams_active := N, dc_id := DcId} <- DownStatus]},
                 {gauge, [?APP, dc_writers_warm],
                  "ME writer connections idle but established "
                  "(downstreams with 0 upstreams)",
                  [{#{dc => DcId}, N}
                   || #{n_downstreams_warm := N, dc_id := DcId} <- DownStatus]},
                 {gauge, [?APP, dc_writers_pending],
                  "ME writer connections still completing TG handshake",
                  [{#{dc => DcId}, N}
                   || #{n_downstreams_pending := N, dc_id := DcId} <- DownStatus]},
                 %% Soft capacity cap derived from clients_per_dc_connection
                 %% configuration. Approximates telemt's adaptive floor cap
                 %% (the upper bound of upstreams the pool will hold before
                 %% spawning a new downstream).
                 {gauge, [?APP, dc_floor_active_cap_effective],
                  "Effective per-DC upstream-capacity floor "
                  "(clients_per_dc_connection x active_writers)",
                  [{#{dc => DcId}, NActive * ClientsPerDown}
                   || #{n_downstreams_active := NActive, dc_id := DcId}
                          <- DownStatus]},
                 %% Circuit breaker state per DC (0=closed/healthy,
                 %% 1=half_open/probing, 2=open/cooldown). Use this as the
                 %% canonical signal for DC health alerts.
                 {gauge, [?APP, dc_circuit_state],
                  "Circuit breaker state per DC: 0=closed, 1=half_open, 2=open",
                  [{#{dc => DcId}, cb_state_to_int(maps:get(cb_state, S, closed))}
                   || #{dc_id := DcId} = S <- DownStatus]},
                 {gauge, [?APP, dc_circuit_failures],
                  "Consecutive connect failures since the breaker last closed",
                  [{#{dc => DcId}, maps:get(cb_failures, S, 0)}
                   || #{dc_id := DcId} = S <- DownStatus]}]
        end,
    RanchGauge =
        case Role of
            back -> [];
            _ ->
                [{gauge, [?APP, connections, count],
                  "Count of ranch connections",
                  [{#{listener => H}, maps:get(all_connections, P)}
                   || {H, P} <- mtproto_proxy_app:mtp_listeners()]}]
        end,
    %% Distinct-IP gauges from mtp_unique_users (front role only;
    %% same place as the listener — `mtp_unique_users` lives there).
    UniqueUsersGauges =
        case Role of
            back -> [];
            _ ->
                CountryCounts = mtp_unique_users:country_counts(),
                CountryEntries = [{#{country => CC}, N}
                                  || {CC, N} <- maps:to_list(CountryCounts)],
                CityGrids = mtp_unique_users:city_grid_counts(),
                CityEntries = [{#{lat => fmt_coord(Lat),
                                  lon => fmt_coord(Lon)}, N}
                               || {{Lat, Lon}, N} <- maps:to_list(CityGrids)],
                [{gauge, [?APP, unique_users_5m],
                  "Distinct client IPs seen in the last 5 minutes",
                  [{#{}, mtp_unique_users:current_count()}]},
                 {gauge, [?APP, unique_users_total],
                  "Distinct client IPs seen since proxy startup",
                  [{#{}, mtp_unique_users:total_count()}]},
                 {gauge, [?APP, unique_auth_keys_5m],
                  "Distinct MTProto auth_key_ids in the last 5 minutes "
                  "(closer to real-user count than IPs - Telegram opens 3-5 "
                  "TCP conns per session)",
                  [{#{}, mtp_unique_users:auth_current_count()}]},
                 {gauge, [?APP, unique_auth_keys_total],
                  "Distinct MTProto auth_key_ids since proxy startup",
                  [{#{}, mtp_unique_users:auth_total_count()}]},
                 {gauge, [?APP, real_users_5m],
                  "Distinct client IPs with at least one MTProto session in "
                  "the last 5 minutes. Collapses the per-DC fan-out (each "
                  "client holds 1 auth_key per DC1..DC5) and excludes "
                  "scanners that never complete a handshake. Closest "
                  "server-side approximation of @MTProxybot's daily count.",
                  [{#{}, mtp_unique_users:auth_unique_ips_count()}]},
                 {gauge, [?APP, geo_country],
                  "Distinct client IPs (last 5min) broken down by country",
                  CountryEntries},
                 {gauge, [?APP, geo_city_grid],
                  "Distinct client IPs (last 5min) by lat/lon grid cell "
                  "(rounded to ~110km). Use lat/lon labels as Grafana "
                  "geomap data points.",
                  CityEntries}]
        end,
    DcGauges ++ RanchGauge ++ UniqueUsersGauges.

%% Format a float coordinate as a label-friendly binary, dropping the
%% trailing ".0" when it's a whole number ("55" not "55.0").
fmt_coord(F) when is_float(F) ->
    case trunc(F) == F of
        true -> integer_to_binary(trunc(F));
        false -> float_to_binary(F, [{decimals, 1}])
    end.

cb_state_to_int(closed) -> 0;
cb_state_to_int(half_open) -> 1;
cb_state_to_int(open) -> 2;
cb_state_to_int(_) -> 0.

-spec active_metrics() -> [{metric_type(), metric_name(), metric_doc(), Opts}]
                              when
      Opts :: #{duration_units => atom(),
                buckets => [number()],
                labels => [atom()]}.
active_metrics() ->
    [{count, [?APP, in_connection, total],
      "MTP incoming connection",
      #{labels => [listener]}},
     {count, [?APP, in_connection_closed, total],
      "MTP incoming connection closed",
      #{labels => [listener]}},
     {histogram, [?APP, session_lifetime, seconds],
      "Time from in connection open to session process termination",
      #{duration_unit => seconds,
        buckets => [0.2, 0.5, 1, 5, 10, 30, 60, 150, 300, 600, 1200],
        labels => [listener]
       }},

     {count, [?APP, inactive_timeout, total],
      "Connection closed by timeout because of no activity",
      #{labels => [listener]}},
     {count, [?APP, inactive_hibernate, total],
      "Connection goes to hibernate by timeout because of no activity",
      #{labels => [listener]}},
     {count, [?APP, timer_switch, total],
      "Connection timeout mode switches",
      #{labels => [listener, from, to]}},
     {count, [?APP, healthcheck, total],
      "Upstream self-healthcheck triggered some action",
      #{labels => [action]}},

     {count, [?APP, received, downstream, bytes],
      "Bytes transmitted from downstream socket",
      #{labels => [dc_id]}},
     {count, [?APP, received, upstream, bytes],
      "Bytes transmitted from upstream socket",
      #{labels => [listener]}},
     {count, [?APP, sent, downstream, bytes],
      "Bytes sent to downstream socket",
      #{labels => [dc_id]}},
     {count, [?APP, sent, upstream, bytes],
      "Bytes sent to upstream socket",
      #{labels => [listener]}},

     {histogram, [?APP, tracker_packet_size, bytes],
      "Received packet size",
      #{labels => [direction],
        buckets => {exponential, 8, 4, 8}}},

     {histogram, [?APP, tg_packet_size, bytes],
      "Proxied telegram protocol packet size",
      #{labels => [direction],
        buckets => {exponential, 8, 4, 8}}},

     {count, [?APP, protocol_error, total],
      "Proxy protocol errors",
      #{labels => [listener, reason]}},
     {count, [?APP, protocol_ok, total],
      "Proxy upstream protocol type",
      #{labels => [listener, protocol]}},

     {count, [?APP, out_connect_ok, total],
      "Proxy out connections",
      #{labels => [dc_id]}},
     {count, [?APP, out_connect_error, total],
      "Proxy out connect errors",
      #{labels => [dc_id, reason]}},


     {count, [?APP, down_backpressure, total],
      "Times downstream backpressure state was changed",
      #{labels => [dc_id, state]}},
     {histogram, [?APP, down_backpressure_passive_duration, seconds],
      "How long downstream socket stayed passive due to backpressure",
      #{duration_unit => seconds,
        buckets => [0.01, 0.05, 0.25, 1, 8],
        labels => [dc_id]
       }},
     {histogram, [?APP, upstream_send_duration, seconds],
      "Duration of tcp send calls to upstream",
      #{duration_unit => seconds,
        %% buckets => ?MS_BUCKETS
        labels => [listener]
       }},
     {histogram, [?APP, downstream_send_duration, seconds],
      "Duration of tcp send calls to downstream",
      #{duration_unit => seconds,
        %% buckets => ?MS_BUCKETS
        labels => [dc]
       }},
     {count, [?APP, upstream_send_error, total],
      "Count of tcp send errors to upstream",
      #{labels => [listener, reason]}},

     {count, [?APP, downstream_migration, total],
      "Count of client migrations to a new downstream connection",
      #{labels => [listener, dc_id, result]}},

     %% ===== Middle-end (downstream) health counters =====
     %% Maps cleanly to the equivalent telemt panels; ME = "middle end" =
     %% the proxy<->Telegram-DC connection layer.
     {count, [?APP, me_handshake_timeout, total],
      "Downstream handshake to Telegram DC timed out before completion",
      #{labels => [dc_id]}},
     {count, [?APP, me_keepalive_received, total],
      "Ping from Telegram middle-end answered with pong (keepalive)",
      #{labels => [dc_id]}},
     {count, [?APP, me_crc_mismatch, total],
      "mtp_full transport: incoming packet CRC32 did not match",
      #{labels => []}},
     {count, [?APP, me_seq_mismatch, total],
      "mtp_full transport: incoming packet sequence number out of order",
      #{labels => []}},
     {count, [?APP, me_idle_recovery, total],
      "Downstream socket force-closed by idle watchdog after no traffic; "
      "upstreams are migrated to a healthy connection",
      #{labels => [dc_id]}},

     %% ===== DC circuit breaker counters =====
     {count, [?APP, dc_circuit_opened, total],
      "Circuit breaker opened (or re-opened from half_open) for a DC; "
      "no new connection attempts for the cooldown window",
      #{labels => [dc_id]}},
     {count, [?APP, dc_circuit_closed, total],
      "Circuit breaker closed for a DC after a successful probe attempt",
      #{labels => [dc_id]}},

     %% Per-session message and byte counters keyed by the first 4 hex
     %% characters (2 bytes / 16 bits) of the MTProto auth_key_id.
     %% That bucketing keeps cardinality bounded (max 65 536 series, in
     %% practice a few thousand active) while still letting Grafana
     %% surface the busiest sessions via topk(20, ...).
     {count, [?APP, user_msgs, total],
      "MTProto packets attributed to a session (auth_key_id 16-bit prefix)",
      #{labels => [key]}},
     {count, [?APP, user_bytes, total],
      "Bytes attributed to a session (auth_key_id 16-bit prefix)",
      #{labels => [key]}}
    ].
