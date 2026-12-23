---
title: Servu Configuration Reference
description: NGINX-compatible configuration directives across main, events, http, upstream, server, location, and stream contexts.
status: accepted
owner: servu
updated: 2026-12-23
tags: [configuration, nginx, directives]
source_of_truth_for: [directive syntax and supported contexts]
---

# Configuration reference

Syntax is NGINX syntax: `directive args;` and `name args { ... }`, `#` comments,
`include` with globs. Sizes accept `k m g`, durations accept `ms s m h d w M y` (and combinations like `1m30s`).

## Main context (also valid in `server.conf`)

`user worker_processes worker_cpu_affinity worker_priority worker_rlimit_nofile worker_shutdown_timeout daemon master_process pid lock_file working_directory error_log pcre_jit timer_resolution env load_module strict_directives`

With `strict_directives on;` (including via `-g "strict_directives on;"`), unknown directives or blocks in any context (`main`, `events`, `http`, `upstream`, `server`, `location`, `stream`, `match`) are rejected as errors. Otherwise they are kept and ignored.

### HAProxy-style globals
`maxconn nbthread tune_bufsize tune_maxrewrite tune_ssl_default_dh_param stats_socket stats_timeout`
`timeout_connect timeout_client timeout_server timeout_queue timeout_tunnel timeout_http_request timeout_http_keep_alive retries redispatch option_httplog option_dontlognull option_forwardfor option_http_server_close`

### Envoy-style globals
`envoy_node_id envoy_cluster_name envoy_zone envoy_sub_zone xds_bootstrap_file dynamic_endpoints_file overload_max_heap_bytes overload_max_active_downstream_connections adaptive_concurrency adaptive_concurrency_min_rtt layered_runtime_admin tracing_provider tracing_propagate_w3c tracing_propagate_b3 generate_request_id preserve_external_request_id default_retry_budget_percent default_retry_min_concurrency circuit_breaker_default_* outlier_default_*`

Parsed but not yet acted on: `nbthread`, `stats_socket`, `overload_max_heap_bytes`, `adaptive_concurrency*`, `worker_cpu_affinity`, `worker_priority`, in-process `user/group` privilege drop (handled via systemd `User=servu`/`Group=servu` or Docker `USER servu`). `dynamic_endpoints_file` and `xds_bootstrap_file` are active at runtime.

## events
`worker_connections use multi_accept accept_mutex accept_mutex_delay worker_aio_requests` (accepted, mostly informational under Tokio).

## http
Timeouts, buffers, keepalive, `sendfile tcp_nopush tcp_nodelay`, `http2*`, `http3*`, `quic_*`, `ssl_*`, `gzip*`, `resolver`, `log_format`, `access_log`, `types`, `map`, `geo`, `split_clients`, `keyval_zone`, `keyval`, `limit_req_zone`, `limit_conn_zone`, `stick_table`, `proxy_cache_path`, `match`, `acme_client`, `upstream`, `server`.

## upstream
Algorithms: `round_robin` (smooth weighted, default), `least_conn`, `ip_hash`, `hash KEY [consistent]`, `hash_balance_factor`, `random [two]`, `peak_ewma` / `least_time`, `first`.
Also: `zone state keepalive queue sticky (cookie|route|learn) health_check` and per-cluster `circuit_breaker_*`, `outlier_*`.
`server ADDR weight= max_conns= max_fails= fail_timeout= slow_start= backup down drain route=`.

## server / location
`listen` (`ssl http2 http3 quic reuseport proxy_protocol udp backlog= rcvbuf= sndbuf=`), `server_name` (exact, `*.x`, `x.*`, `~regex`), `location` (`= ^~ ~ ~* @name`, NGINX precedence),
`root alias index try_files autoindex etag expires error_page return rewrite set add_header allow deny auth_basic auth_jwt limit_req limit_conn status_zone internal`,
`proxy_pass grpc_pass proxy_set_header proxy_hide_header proxy_*_timeout proxy_next_upstream* proxy_cache* proxy_protocol proxy_ssl_*`,
Envoy-style: `retry_backoff_* hedged_requests hedge_delay mirror shadow_sample_percent fault_delay_* fault_abort_* cors_*`,
`waf waf_mode stick_on`.
Built-in endpoints: `status;` (Angie), `api write=on;` (NGINX Plus), `prometheus;`, `haproxy_stats;`, `stub_status;`, `health_endpoint;`, `tarpit;`.

## stream
`upstream`, `map` (SNI routes), `server { listen [udp] [proxy_protocol]; proxy_pass; ssl_preread; proxy_protocol; proxy_connect_timeout; proxy_timeout; proxy_responses; allow/deny; limit_conn; }`.
The `stream` block is placed in `servu.conf` at top level and is hot-reloaded on `SIGHUP`.
When using `$ssl_preread_server_name`, unmapped SNI hostnames are rejected unless they match a declared `stream` `upstream` (preventing arbitrary-host SSRF).

## Authentication notes
- `auth_basic_user_file` supports `{SHA}`, `{SHA256}`, and explicit `{PLAIN}` entries. Unrecognized hash schemes are rejected rather than falling back to plaintext.
- `auth_jwt` validates HS256/HS384/HS512 signatures and `exp`/`nbf` numeric claims (including floats), rejecting empty secrets and `alg: none`.

## Management API
- `GET /status/...` returns the JSON tree (`connections`, `http/server_zones`, `http/upstreams`, `http/caches`, ...).
- `/api/N/http/upstreams/NAME/servers[/ID]`: `GET POST PATCH DELETE` (needs `api write=on;`).
- `/api/N/http/keyvals/ZONE`: `GET POST PATCH DELETE`.
- Upstream changes persist to the upstream's `state` file when one is configured.
