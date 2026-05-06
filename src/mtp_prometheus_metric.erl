%%% @doc
%%% Prometheus metric backend for mtproto_proxy.
%%%
%%% Implements the `notify/4` interface used by `mtp_metric`. On `init/0`
%%% it walks `mtp_metric:active_metrics/0`, declares each metric in
%%% prometheus.erl and starts an HTTP /metrics endpoint via prometheus_httpd.
%%% Passive (poll-on-scrape) gauges from `mtp_metric:passive_metrics/0` are
%%% exposed through the `prometheus_collector` behaviour.
%%%
%%% Configuration (in sys.config):
%%%   {mtproto_proxy, [..., {metric_backend, mtp_prometheus_metric}]}
%%%   {prometheus_httpd, [{port, 9091}]}    %% configure exposer port
%%%
%%% prometheus_httpd starts on its own via its application callback;
%%% we only register metrics and the passive-collector here.
%%% @end

-module(mtp_prometheus_metric).

-behaviour(prometheus_collector).

%% mtp_metric backend interface
-export([init/0,
         notify/4]).

%% prometheus_collector callbacks
-export([collect_mf/2,
         collect_metrics/2,
         deregister_cleanup/1]).

-define(APP, mtproto_proxy).
-define(LABEL_MAP_KEY, {?MODULE, label_map}).

%%====================================================================
%% Public API
%%====================================================================

%% @doc Register all known active metrics, this collector for passive
%% gauges, and start the HTTP /metrics endpoint. Idempotent.
init() ->
    Active = mtp_metric:active_metrics(),
    LabelMap = lists:foldl(
                 fun({_Type, Name, _Doc, Opts}, Acc) ->
                         Labels = maps:get(labels, Opts, []),
                         maps:put(Name, Labels, Acc)
                 end, #{}, Active),
    persistent_term:put(?LABEL_MAP_KEY, LabelMap),
    lists:foreach(fun register_active/1, Active),
    prometheus_registry:register_collector(?MODULE),
    %% Start the standalone inets/httpd exposer.
    %% Port comes from `{prometheus, [{prometheus_http, [{port, N}]}]}` in
    %% sys.config (prometheus_http_config:settings/0 reads it).
    safe(fun() -> prometheus_httpd:start() end),
    ok.

%% @doc mtp_metric backend callback.
notify(count, Name, Value, Extra) ->
    safe(fun() -> prometheus_counter:inc(prom_name(Name), label_values(Name, Extra), Value) end);
notify(gauge, Name, Value, Extra) ->
    safe(fun() -> prometheus_gauge:set(prom_name(Name), label_values(Name, Extra), Value) end);
notify(histogram, Name, Value, Extra) ->
    safe(fun() -> prometheus_histogram:observe(prom_name(Name), label_values(Name, Extra), Value) end).

%%====================================================================
%% prometheus_collector callbacks (for passive metrics)
%%====================================================================

collect_mf(_Registry, Callback) ->
    PassiveMetrics = safe(fun mtp_metric:passive_metrics/0, []),
    lists:foreach(
      fun({gauge, Name, Doc, Values}) ->
              Callback(prometheus_model_helpers:create_mf(
                         prom_name(Name), Doc, gauge, ?MODULE,
                         {Name, Values}))
      end, PassiveMetrics),
    ok.

collect_metrics(_PromName, {_SeriypsName, Values}) ->
    [prometheus_model_helpers:gauge_metric(maps:to_list(Labels), Value)
     || {Labels, Value} <- Values].

deregister_cleanup(_Registry) ->
    ok.

%%====================================================================
%% Internal helpers
%%====================================================================

register_active({count, Name, Doc, Opts}) ->
    prometheus_counter:declare([
        {name, prom_name(Name)},
        {help, Doc},
        {labels, maps:get(labels, Opts, [])}
    ]);
register_active({gauge, Name, Doc, Opts}) ->
    prometheus_gauge:declare([
        {name, prom_name(Name)},
        {help, Doc},
        {labels, maps:get(labels, Opts, [])}
    ]);
register_active({histogram, Name, Doc, Opts}) ->
    %% Standard Prometheus default buckets (matches client_golang).
    DefaultBuckets = [0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10],
    Buckets = case maps:get(buckets, Opts, undefined) of
                  undefined -> DefaultBuckets;
                  {exponential, Start, Factor, Count} ->
                      [Start * math:pow(Factor, I) || I <- lists:seq(0, Count - 1)];
                  B when is_list(B) -> B
              end,
    prometheus_histogram:declare([
        {name, prom_name(Name)},
        {help, Doc},
        {labels, maps:get(labels, Opts, [])},
        {buckets, Buckets}
    ]).

%% Convert seriyps `[atom()]` metric name to a single Prometheus atom.
prom_name(Parts) when is_list(Parts) ->
    list_to_atom(lists:flatten(lists:join("_", [atom_to_list(P) || P <- Parts]))).

%% mtp_metric callers pass the `Extra` map in two shapes:
%%
%%   1. `#{labels => [Val1, Val2, ...]}' — ordered values, matches the
%%      `labels' option declared in `mtp_metric:active_metrics/0' (this
%%      is what every existing call site in seriyps uses).
%%   2. `#{LabelKey => LabelValue, ...}' — name-keyed values, used by
%%      `passive_metrics/0' results that are routed back through here.
%%
%% Try the explicit ordered-list shape first, then fall back to a
%% name lookup using the declared label names.
label_values(Name, Extra) when is_map(Extra) ->
    case maps:find(labels, Extra) of
        {ok, Vs} when is_list(Vs) -> Vs;
        _ ->
            LabelMap = persistent_term:get(?LABEL_MAP_KEY, #{}),
            Labels = maps:get(Name, LabelMap, []),
            [maps:get(L, Extra, undefined) || L <- Labels]
    end;
label_values(_Name, _) ->
    [].

%% Never let metric reporting errors propagate into the proxy hot path.
safe(Fun) ->
    safe(Fun, ok).

safe(Fun, Default) ->
    try Fun()
    catch _:_ -> Default
    end.
