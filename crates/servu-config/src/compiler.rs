//! Semantic compiler transforming an `ExpandedAst` into a validated `ServuConfig`.

use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

use ipnet::IpNet;
use regex::Regex;
use servu_core::net::{
    AccessRule, AccessTarget, parse_duration, parse_rate_per_sec, parse_size_bytes,
};
use servu_core::{Result, ServuError};

use crate::ast::{BlockNode, DirectiveNode, ExpandedAst, Statement};
use crate::lexer::Span;
use crate::schema::*;

/// Compile and validate an `ExpandedAst` into a ready-to-execute `ServuConfig`.
pub fn compile_ast(ast: ExpandedAst) -> Result<ServuConfig> {
    let mut cfg = ServuConfig {
        root_file: ast.root_file,
        loaded_files: ast.files_map,
        global: GlobalConfig::default(),
        events: EventsConfig::default(),
        http: HttpConfig::default(),
        stream: StreamConfig::default(),
        custom_directives: BTreeMap::new(),
    };

    // Pass 1: apply top-level directives (including `-g` overrides like `strict_directives`)
    // before compiling `events`, `http`, and `stream` blocks so defaults propagate cleanly.
    for stmt in &ast.statements {
        if let Statement::Directive(d) = stmt {
            compile_top_directive(d, &mut cfg)?;
        }
    }

    let strict = cfg.global.strict_directives;
    for stmt in &ast.statements {
        if let Statement::Block(b) = stmt {
            match b.name.as_str() {
                "events" => compile_events_block(b, &mut cfg.events, strict)?,
                "http" => compile_http_block(
                    b,
                    &mut cfg.http,
                    &mut cfg.global,
                    &mut cfg.custom_directives,
                )?,
                "stream" => compile_stream_block(b, &mut cfg.stream, &cfg.http, strict)?,
                other => {
                    if strict {
                        return Err(dir_err(
                            &b.span,
                            format!("unknown top-level block '{other}'"),
                        ));
                    }
                    cfg.custom_directives
                        .entry(format!("block:{other}"))
                        .or_default()
                        .push(b.args.clone());
                }
            }
        }
    }

    validate_config(&cfg)?;
    Ok(cfg)
}

fn dir_err(span: &Span, msg: impl Into<String>) -> ServuError {
    ServuError::ConfigDirective {
        file: (*span.file).clone(),
        line: span.line,
        message: msg.into(),
    }
}

fn parse_percent_f64(span: &Span, val: &str, name: &str) -> Result<f64> {
    let parsed: f64 = val
        .trim_end_matches('%')
        .parse()
        .map_err(|_| dir_err(span, format!("invalid {name} percentage '{val}'")))?;
    if !parsed.is_finite() || !(0.0..=100.0).contains(&parsed) {
        return Err(dir_err(
            span,
            format!("{name} percentage must be between 0 and 100, got '{val}'"),
        ));
    }
    Ok(parsed)
}

fn parse_bool(span: &Span, val: &str) -> Result<bool> {
    match val.to_ascii_lowercase().as_str() {
        "on" | "true" | "yes" | "1" | "enable" | "enabled" => Ok(true),
        "off" | "false" | "no" | "0" | "disable" | "disabled" => Ok(false),
        _ => Err(dir_err(
            span,
            format!("expected boolean (on/off/true/false), got '{val}'"),
        )),
    }
}

fn expect_min_args(d: &DirectiveNode, min: usize) -> Result<()> {
    if d.args.len() < min {
        return Err(dir_err(
            &d.span,
            format!(
                "directive '{}' requires at least {min} argument(s), got {}",
                d.name,
                d.args.len()
            ),
        ));
    }
    Ok(())
}

/// Top-level directives (including `server.conf` global engine, HAProxy, Envoy, and HTTP default directives).
fn compile_top_directive(d: &DirectiveNode, cfg: &mut ServuConfig) -> Result<()> {
    match d.name.as_str() {
        "user" => {
            expect_min_args(d, 1)?;
            cfg.global.user = d.args[0].clone();
            if let Some(g) = d.args.get(1) {
                cfg.global.group = g.clone();
            }
        }
        "worker_processes" => {
            expect_min_args(d, 1)?;
            if d.args[0].eq_ignore_ascii_case("auto") {
                cfg.global.worker_processes = WorkerProcesses::Auto;
            } else {
                let n: usize = d.args[0]
                    .parse()
                    .map_err(|_| dir_err(&d.span, "invalid worker_processes count"))?;
                cfg.global.worker_processes = WorkerProcesses::Count(n.max(1));
            }
        }
        "worker_cpu_affinity" => {
            expect_min_args(d, 1)?;
            cfg.global.worker_cpu_affinity = Some(d.args.join(" "));
        }
        "worker_priority" => {
            expect_min_args(d, 1)?;
            cfg.global.worker_priority = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid worker_priority"))?;
        }
        "worker_rlimit_nofile" | "ulimit_n" => {
            expect_min_args(d, 1)?;
            let v: u64 = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid descriptor limit"))?;
            cfg.global.worker_rlimit_nofile = v;
            cfg.global.ulimit_n = v;
        }
        "worker_shutdown_timeout" => {
            expect_min_args(d, 1)?;
            cfg.global.worker_shutdown_timeout = parse_duration(&d.args[0])?;
        }
        "daemon" => {
            expect_min_args(d, 1)?;
            cfg.global.daemon = parse_bool(&d.span, &d.args[0])?;
        }
        "master_process" => {
            expect_min_args(d, 1)?;
            cfg.global.master_process = parse_bool(&d.span, &d.args[0])?;
        }
        "pid" => {
            expect_min_args(d, 1)?;
            cfg.global.pid_file = PathBuf::from(&d.args[0]);
        }
        "lock_file" => {
            expect_min_args(d, 1)?;
            cfg.global.lock_file = PathBuf::from(&d.args[0]);
        }
        "working_directory" => {
            expect_min_args(d, 1)?;
            cfg.global.working_directory = Some(PathBuf::from(&d.args[0]));
        }
        "error_log" => {
            expect_min_args(d, 1)?;
            cfg.global.error_log = PathBuf::from(&d.args[0]);
            if let Some(lvl) = d.args.get(1) {
                cfg.global.error_log_level = lvl.clone();
            }
        }
        "pcre_jit" => {
            expect_min_args(d, 1)?;
            cfg.global.pcre_jit = parse_bool(&d.span, &d.args[0])?;
        }
        "timer_resolution" => {
            expect_min_args(d, 1)?;
            cfg.global.timer_resolution = Some(parse_duration(&d.args[0])?);
        }
        "env" => {
            expect_min_args(d, 1)?;
            cfg.global.env_vars.push(d.args[0].clone());
        }
        "load_module" => {
            expect_min_args(d, 1)?;
            cfg.global.loaded_modules.push(PathBuf::from(&d.args[0]));
        }
        "strict_directives" => {
            expect_min_args(d, 1)?;
            cfg.global.strict_directives = parse_bool(&d.span, &d.args[0])?;
        }
        // HAProxy & Envoy global settings (also allowed in `server.conf` at top-level or in `http`)
        _ => {
            if !try_compile_shared_engine_directive(d, &mut cfg.global, &mut cfg.http)? {
                if cfg.global.strict_directives {
                    return Err(dir_err(
                        &d.span,
                        format!("unknown top-level directive '{}'", d.name),
                    ));
                }
                cfg.custom_directives
                    .entry(d.name.clone())
                    .or_default()
                    .push(d.args.clone());
            }
        }
    }
    Ok(())
}

/// Shared tuning directives usable in `server.conf` whether included at top-level or inside `http { ... }`.
fn try_compile_shared_engine_directive(
    d: &DirectiveNode,
    global: &mut GlobalConfig,
    http: &mut HttpConfig,
) -> Result<bool> {
    match d.name.as_str() {
        // HAProxy global & defaults
        "maxconn" => {
            expect_min_args(d, 1)?;
            global.maxconn = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid maxconn"))?;
        }
        "nbthread" => {
            expect_min_args(d, 1)?;
            global.nbthread = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid nbthread"))?;
        }
        "tune_bufsize" | "tune.bufsize" => {
            expect_min_args(d, 1)?;
            global.tune_bufsize = parse_size_bytes(&d.args[0])? as usize;
        }
        "tune_maxrewrite" | "tune.maxrewrite" => {
            expect_min_args(d, 1)?;
            global.tune_maxrewrite = parse_size_bytes(&d.args[0])? as usize;
        }
        "tune_ssl_default_dh_param" | "tune.ssl.default-dh-param" => {
            expect_min_args(d, 1)?;
            global.tune_ssl_default_dh_param = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid dh-param bits"))?;
        }
        "stats_socket" => {
            expect_min_args(d, 1)?;
            global.stats_socket = Some(PathBuf::from(&d.args[0]));
        }
        "stats_timeout" => {
            expect_min_args(d, 1)?;
            global.stats_timeout = parse_duration(&d.args[0])?;
        }
        "timeout_connect" => {
            expect_min_args(d, 1)?;
            http.timeout_connect = parse_duration(&d.args[0])?;
        }
        "timeout_client" => {
            expect_min_args(d, 1)?;
            http.timeout_client = parse_duration(&d.args[0])?;
        }
        "timeout_server" => {
            expect_min_args(d, 1)?;
            http.timeout_server = parse_duration(&d.args[0])?;
        }
        "timeout_queue" => {
            expect_min_args(d, 1)?;
            http.timeout_queue = parse_duration(&d.args[0])?;
        }
        "timeout_tunnel" => {
            expect_min_args(d, 1)?;
            http.timeout_tunnel = parse_duration(&d.args[0])?;
        }
        "timeout_http_request" => {
            expect_min_args(d, 1)?;
            http.timeout_http_request = parse_duration(&d.args[0])?;
        }
        "timeout_http_keep_alive" => {
            expect_min_args(d, 1)?;
            http.timeout_http_keep_alive = parse_duration(&d.args[0])?;
        }
        "retries" => {
            expect_min_args(d, 1)?;
            http.default_retries = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid retries"))?;
        }
        "redispatch" => {
            expect_min_args(d, 1)?;
            http.redispatch = parse_bool(&d.span, &d.args[0])?;
        }
        "option_httplog" => {
            expect_min_args(d, 1)?;
            http.option_httplog = parse_bool(&d.span, &d.args[0])?;
        }
        "option_dontlognull" => {
            expect_min_args(d, 1)?;
            http.option_dontlognull = parse_bool(&d.span, &d.args[0])?;
        }
        "option_forwardfor" => {
            expect_min_args(d, 1)?;
            http.option_forwardfor = parse_bool(&d.span, &d.args[0])?;
        }
        "option_http_server_close" => {
            expect_min_args(d, 1)?;
            http.option_http_server_close = parse_bool(&d.span, &d.args[0])?;
        }

        // Envoy mesh & overload defaults
        "envoy_node_id" => {
            expect_min_args(d, 1)?;
            global.envoy_node_id = d.args[0].clone();
        }
        "envoy_cluster_name" => {
            expect_min_args(d, 1)?;
            global.envoy_cluster_name = d.args[0].clone();
        }
        "envoy_zone" => {
            expect_min_args(d, 1)?;
            global.envoy_zone = d.args[0].clone();
        }
        "envoy_sub_zone" => {
            expect_min_args(d, 1)?;
            global.envoy_sub_zone = d.args[0].clone();
        }
        "xds_bootstrap_file" => {
            expect_min_args(d, 1)?;
            global.xds_bootstrap_file = Some(PathBuf::from(&d.args[0]));
        }
        "dynamic_endpoints_file" => {
            expect_min_args(d, 1)?;
            global.dynamic_endpoints_file = Some(PathBuf::from(&d.args[0]));
        }
        "overload_max_heap_bytes" => {
            expect_min_args(d, 1)?;
            global.overload_max_heap_bytes = parse_size_bytes(&d.args[0])?;
        }
        "overload_max_active_downstream_connections" => {
            expect_min_args(d, 1)?;
            global.overload_max_active_downstream_connections = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid connection count"))?;
        }
        "adaptive_concurrency" | "adaptive_concurrency_enabled" => {
            expect_min_args(d, 1)?;
            global.adaptive_concurrency_enabled = parse_bool(&d.span, &d.args[0])?;
        }
        "adaptive_concurrency_min_rtt" => {
            expect_min_args(d, 1)?;
            global.adaptive_concurrency_min_rtt = parse_duration(&d.args[0])?;
        }
        "layered_runtime_admin" => {
            expect_min_args(d, 1)?;
            global.layered_runtime_admin_enabled = parse_bool(&d.span, &d.args[0])?;
        }
        "docker_socket" | "podman_socket" | "container_socket" => {
            expect_min_args(d, 1)?;
            global.docker_socket = Some(d.args[0].clone());
        }
        "docker_exposed_by_default" => {
            expect_min_args(d, 1)?;
            global.docker_exposed_by_default = parse_bool(&d.span, &d.args[0])?;
        }
        "docker_network" => {
            expect_min_args(d, 1)?;
            global.docker_network = Some(d.args[0].clone());
        }
        "docker_default_listen" => {
            expect_min_args(d, 1)?;
            global.docker_default_listen = Some(parse_listen_directive(d, http.http2_enabled)?);
        }
        "docker_watch" => {
            expect_min_args(d, 1)?;
            global.docker_watch = parse_bool(&d.span, &d.args[0])?;
        }
        "docker_poll_interval" => {
            expect_min_args(d, 1)?;
            global.docker_poll_interval = parse_duration(&d.args[0])?;
        }
        "tracing_provider" => {
            expect_min_args(d, 1)?;
            http.tracing_provider = d.args[0].clone();
        }
        "tracing_propagate_w3c" => {
            expect_min_args(d, 1)?;
            http.tracing_propagate_w3c = parse_bool(&d.span, &d.args[0])?;
        }
        "tracing_propagate_b3" => {
            expect_min_args(d, 1)?;
            http.tracing_propagate_b3 = parse_bool(&d.span, &d.args[0])?;
        }
        "generate_request_id" => {
            expect_min_args(d, 1)?;
            http.generate_request_id = parse_bool(&d.span, &d.args[0])?;
        }
        "preserve_external_request_id" => {
            expect_min_args(d, 1)?;
            http.preserve_external_request_id = parse_bool(&d.span, &d.args[0])?;
        }
        "default_retry_budget_percent" => {
            expect_min_args(d, 1)?;
            http.default_retry_budget_percent =
                parse_percent_f64(&d.span, &d.args[0], "default_retry_budget_percent")?;
        }
        "default_retry_min_concurrency" => {
            expect_min_args(d, 1)?;
            http.default_retry_min_concurrency = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid retry_min_concurrency"))?;
        }
        "circuit_breaker_default_max_connections" => {
            expect_min_args(d, 1)?;
            http.default_circuit_breaker.max_connections = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid circuit breaker max_connections"))?;
        }
        "circuit_breaker_default_max_pending_requests" => {
            expect_min_args(d, 1)?;
            http.default_circuit_breaker.max_pending_requests = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid circuit breaker max_pending_requests"))?;
        }
        "circuit_breaker_default_max_requests" => {
            expect_min_args(d, 1)?;
            http.default_circuit_breaker.max_requests = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid circuit breaker max_requests"))?;
        }
        "circuit_breaker_default_max_retries" => {
            expect_min_args(d, 1)?;
            http.default_circuit_breaker.max_retries = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid circuit breaker max_retries"))?;
        }
        "outlier_default_consecutive_5xx" => {
            expect_min_args(d, 1)?;
            http.default_outlier_detection.consecutive_5xx = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid outlier consecutive_5xx"))?;
        }
        "outlier_default_interval" => {
            expect_min_args(d, 1)?;
            http.default_outlier_detection.interval = parse_duration(&d.args[0])?;
        }
        "outlier_default_base_ejection_time" => {
            expect_min_args(d, 1)?;
            http.default_outlier_detection.base_ejection_time = parse_duration(&d.args[0])?;
        }
        "outlier_default_max_ejection_percent" => {
            expect_min_args(d, 1)?;
            http.default_outlier_detection.max_ejection_percent = d.args[0]
                .trim_end_matches('%')
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid outlier max_ejection_percent"))?;
        }

        // Core HTTP/TLS/QUIC defaults (so `server.conf` works at top-level OR inside `http {}`)
        "default_type" => {
            expect_min_args(d, 1)?;
            http.default_type = d.args[0].clone();
        }
        "types_hash_max_size" => {
            expect_min_args(d, 1)?;
            http.types_hash_max_size = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid types_hash_max_size"))?;
        }
        "server_names_hash_bucket_size" => {
            expect_min_args(d, 1)?;
            http.server_names_hash_bucket_size = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid server_names_hash_bucket_size"))?;
        }
        "server_names_hash_max_size" => {
            expect_min_args(d, 1)?;
            http.server_names_hash_max_size = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid server_names_hash_max_size"))?;
        }
        "variables_hash_max_size" => {
            expect_min_args(d, 1)?;
            http.variables_hash_max_size = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid variables_hash_max_size"))?;
        }
        "server_tokens" => {
            expect_min_args(d, 1)?;
            http.server_tokens = match d.args[0].as_str() {
                "on" => ServerTokens::On,
                "off" => ServerTokens::Off,
                "build" => ServerTokens::Build,
                custom => ServerTokens::Custom(custom.to_owned()),
            };
        }
        "sendfile" => {
            expect_min_args(d, 1)?;
            http.sendfile = parse_bool(&d.span, &d.args[0])?;
        }
        "sendfile_max_chunk" => {
            expect_min_args(d, 1)?;
            http.sendfile_max_chunk = parse_size_bytes(&d.args[0])?;
        }
        "tcp_nopush" => {
            expect_min_args(d, 1)?;
            http.tcp_nopush = parse_bool(&d.span, &d.args[0])?;
        }
        "tcp_nodelay" => {
            expect_min_args(d, 1)?;
            http.tcp_nodelay = parse_bool(&d.span, &d.args[0])?;
        }
        "aio" => {
            expect_min_args(d, 1)?;
            http.aio = !d.args[0].eq_ignore_ascii_case("off");
        }
        "directio" => {
            expect_min_args(d, 1)?;
            if d.args[0].eq_ignore_ascii_case("off") {
                http.directio_threshold = None;
            } else {
                http.directio_threshold = Some(parse_size_bytes(&d.args[0])?);
            }
        }
        "reset_timedout_connection" => {
            expect_min_args(d, 1)?;
            http.reset_timedout_connection = parse_bool(&d.span, &d.args[0])?;
        }
        "client_header_timeout" => {
            expect_min_args(d, 1)?;
            http.client_header_timeout = parse_duration(&d.args[0])?;
        }
        "client_body_timeout" => {
            expect_min_args(d, 1)?;
            http.client_body_timeout = parse_duration(&d.args[0])?;
        }
        "client_max_body_size" => {
            expect_min_args(d, 1)?;
            http.client_max_body_size = parse_size_bytes(&d.args[0])?;
        }
        "client_body_buffer_size" => {
            expect_min_args(d, 1)?;
            http.client_body_buffer_size = parse_size_bytes(&d.args[0])? as usize;
        }
        "client_header_buffer_size" => {
            expect_min_args(d, 1)?;
            http.client_header_buffer_size = parse_size_bytes(&d.args[0])? as usize;
        }
        "large_client_header_buffers" => {
            expect_min_args(d, 2)?;
            http.large_client_header_buffer_count = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid buffer count"))?;
            http.large_client_header_buffer_size = parse_size_bytes(&d.args[1])? as usize;
        }
        "send_timeout" => {
            expect_min_args(d, 1)?;
            http.send_timeout = parse_duration(&d.args[0])?;
        }
        "keepalive_timeout" => {
            expect_min_args(d, 1)?;
            http.keepalive_timeout = parse_duration(&d.args[0])?;
        }
        "keepalive_requests" => {
            expect_min_args(d, 1)?;
            http.keepalive_requests = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid keepalive_requests"))?;
        }
        "keepalive_time" => {
            expect_min_args(d, 1)?;
            http.keepalive_time = parse_duration(&d.args[0])?;
        }
        "lingering_close" => {
            expect_min_args(d, 1)?;
            http.lingering_close = d.args[0].clone();
        }
        "lingering_time" => {
            expect_min_args(d, 1)?;
            http.lingering_time = parse_duration(&d.args[0])?;
        }
        "lingering_timeout" => {
            expect_min_args(d, 1)?;
            http.lingering_timeout = parse_duration(&d.args[0])?;
        }
        "underscores_in_headers" => {
            expect_min_args(d, 1)?;
            http.underscores_in_headers = parse_bool(&d.span, &d.args[0])?;
        }
        "ignore_invalid_headers" => {
            expect_min_args(d, 1)?;
            http.ignore_invalid_headers = parse_bool(&d.span, &d.args[0])?;
        }
        "merge_slashes" => {
            expect_min_args(d, 1)?;
            http.merge_slashes = parse_bool(&d.span, &d.args[0])?;
        }
        "http2" => {
            expect_min_args(d, 1)?;
            http.http2_enabled = parse_bool(&d.span, &d.args[0])?;
        }
        "http2_max_concurrent_streams" => {
            expect_min_args(d, 1)?;
            http.http2_max_concurrent_streams = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid http2_max_concurrent_streams"))?;
        }
        "http2_recv_buffer_size" => {
            expect_min_args(d, 1)?;
            http.http2_recv_buffer_size = parse_size_bytes(&d.args[0])? as usize;
        }
        "http2_body_preread_size" => {
            expect_min_args(d, 1)?;
            http.http2_body_preread_size = parse_size_bytes(&d.args[0])? as usize;
        }
        "http2_keepalive_interval" => {
            expect_min_args(d, 1)?;
            http.http2_keepalive_interval = parse_duration(&d.args[0])?;
        }
        "http3" => {
            expect_min_args(d, 1)?;
            http.http3_enabled = parse_bool(&d.span, &d.args[0])?;
        }
        "http3_max_concurrent_streams" => {
            expect_min_args(d, 1)?;
            http.http3_max_concurrent_streams = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid http3_max_concurrent_streams"))?;
        }
        "http3_stream_buffer_size" => {
            expect_min_args(d, 1)?;
            http.http3_stream_buffer_size = parse_size_bytes(&d.args[0])? as usize;
        }
        "quic_retry" => {
            expect_min_args(d, 1)?;
            http.quic_retry = parse_bool(&d.span, &d.args[0])?;
        }
        "quic_gso" => {
            expect_min_args(d, 1)?;
            http.quic_gso = parse_bool(&d.span, &d.args[0])?;
        }
        "quic_active_connection_id_limit" => {
            expect_min_args(d, 1)?;
            http.quic_active_connection_id_limit = d.args[0]
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid quic_active_connection_id_limit"))?;
        }
        "ssl_protocols" => {
            expect_min_args(d, 1)?;
            http.ssl_protocols = d.args.clone();
        }
        "ssl_ciphers" => {
            expect_min_args(d, 1)?;
            http.ssl_ciphers = d.args[0].clone();
        }
        "ssl_prefer_server_ciphers" => {
            expect_min_args(d, 1)?;
            http.ssl_prefer_server_ciphers = parse_bool(&d.span, &d.args[0])?;
        }
        "ssl_session_cache" => {
            expect_min_args(d, 1)?;
            http.ssl_session_cache = d.args.join(" ");
        }
        "ssl_session_timeout" => {
            expect_min_args(d, 1)?;
            http.ssl_session_timeout = parse_duration(&d.args[0])?;
        }
        "ssl_session_tickets" => {
            expect_min_args(d, 1)?;
            http.ssl_session_tickets = parse_bool(&d.span, &d.args[0])?;
        }
        "ssl_stapling" => {
            expect_min_args(d, 1)?;
            http.ssl_stapling = parse_bool(&d.span, &d.args[0])?;
        }
        "ssl_stapling_verify" => {
            expect_min_args(d, 1)?;
            http.ssl_stapling_verify = parse_bool(&d.span, &d.args[0])?;
        }
        "ssl_early_data" => {
            expect_min_args(d, 1)?;
            http.ssl_early_data = parse_bool(&d.span, &d.args[0])?;
        }
        "ssl_buffer_size" => {
            expect_min_args(d, 1)?;
            http.ssl_buffer_size = parse_size_bytes(&d.args[0])? as usize;
        }
        "ssl_ecdh_curve" => {
            expect_min_args(d, 1)?;
            http.ssl_ecdh_curve = d.args[0].clone();
        }
        "gzip" => {
            expect_min_args(d, 1)?;
            http.gzip = parse_bool(&d.span, &d.args[0])?;
        }
        "gzip_vary" => {
            expect_min_args(d, 1)?;
            http.gzip_vary = parse_bool(&d.span, &d.args[0])?;
        }
        "gzip_proxied" => {
            expect_min_args(d, 1)?;
            http.gzip_proxied = d.args.join(" ");
        }
        "gzip_comp_level" => {
            expect_min_args(d, 1)?;
            http.gzip_comp_level = d.args[0]
                .parse::<u32>()
                .map_err(|_| dir_err(&d.span, "invalid gzip_comp_level"))?
                .clamp(1, 9);
        }
        "gzip_min_length" => {
            expect_min_args(d, 1)?;
            http.gzip_min_length = parse_size_bytes(&d.args[0])? as usize;
        }
        "gzip_types" => {
            expect_min_args(d, 1)?;
            http.gzip_types = d.args.clone();
        }
        "gzip_buffers" | "gzip_http_version" | "ssl_dhparam" | "quic_host_key" => {
            // Accepted for 100% NGINX+/Angie config compatibility
        }
        "brotli" => {
            expect_min_args(d, 1)?;
            http.brotli = parse_bool(&d.span, &d.args[0])?;
        }
        "zstd" => {
            expect_min_args(d, 1)?;
            http.zstd = parse_bool(&d.span, &d.args[0])?;
        }
        "resolver" => {
            expect_min_args(d, 1)?;
            http.resolvers = d
                .args
                .iter()
                .filter(|a| !a.starts_with("valid=") && !a.starts_with("ipv6="))
                .cloned()
                .collect();
        }
        "resolver_timeout" => {
            expect_min_args(d, 1)?;
            http.resolver_timeout = parse_duration(&d.args[0])?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

fn compile_events_block(b: &BlockNode, events: &mut EventsConfig, strict: bool) -> Result<()> {
    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            match d.name.as_str() {
                "worker_connections" => {
                    expect_min_args(d, 1)?;
                    events.worker_connections = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid worker_connections"))?;
                }
                "use" => {
                    expect_min_args(d, 1)?;
                    events.io_mechanism = d.args[0].clone();
                }
                "multi_accept" => {
                    expect_min_args(d, 1)?;
                    events.multi_accept = parse_bool(&d.span, &d.args[0])?;
                }
                "accept_mutex" => {
                    expect_min_args(d, 1)?;
                    events.accept_mutex = parse_bool(&d.span, &d.args[0])?;
                }
                "accept_mutex_delay" => {
                    expect_min_args(d, 1)?;
                    events.accept_mutex_delay = parse_duration(&d.args[0])?;
                }
                "worker_aio_requests" => {
                    expect_min_args(d, 1)?;
                    events.worker_aio_requests = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid worker_aio_requests"))?;
                }
                other => {
                    if strict {
                        return Err(dir_err(
                            &d.span,
                            format!("unknown events directive '{other}'"),
                        ));
                    }
                }
            }
        }
    }
    Ok(())
}

fn compile_http_block(
    b: &BlockNode,
    http: &mut HttpConfig,
    global: &mut GlobalConfig,
    custom: &mut BTreeMap<String, Vec<Vec<String>>>,
) -> Result<()> {
    let mut server_blocks: Vec<&BlockNode> = Vec::new();
    for stmt in &b.body {
        match stmt {
            Statement::Directive(d) => {
                if try_compile_shared_engine_directive(d, global, http)? {
                    continue;
                }
                match d.name.as_str() {
                    "log_format" => {
                        expect_min_args(d, 2)?;
                        let name = d.args[0].clone();
                        let (escape, start_idx) =
                            if let Some(esc) = d.args[1].strip_prefix("escape=") {
                                (esc.to_owned(), 2)
                            } else {
                                ("default".to_owned(), 1)
                            };
                        let template = d.args[start_idx..].join("");
                        http.log_formats.insert(
                            name.clone(),
                            LogFormatConfig {
                                name,
                                escape,
                                template,
                            },
                        );
                    }
                    "access_log" => {
                        http.access_log = parse_access_log(d)?;
                    }
                    "acme_client" => {
                        expect_min_args(d, 2)?;
                        let name = d.args[0].clone();
                        let directory_url = d.args[1].clone();
                        let mut email = None;
                        let mut challenge = "http".to_owned();
                        let mut state_path = PathBuf::from(format!("/var/lib/servu/acme/{name}"));
                        for arg in &d.args[2..] {
                            if let Some(e) = arg.strip_prefix("email=") {
                                email = Some(e.to_owned());
                            } else if let Some(c) = arg.strip_prefix("challenge=") {
                                challenge = c.to_owned();
                            } else if let Some(p) = arg.strip_prefix("path=") {
                                state_path = PathBuf::from(p);
                            }
                        }
                        http.acme_clients.insert(
                            name.clone(),
                            AcmeClientConfig {
                                name,
                                directory_url,
                                email,
                                state_path,
                                challenge,
                            },
                        );
                    }
                    "limit_req_zone" => {
                        // limit_req_zone $binary_remote_addr zone=api_limit:10m rate=100r/s;
                        expect_min_args(d, 3)?;
                        let key_template = d.args[0].replace("$binary_remote_addr", "$remote_addr");
                        let mut zone_name = String::new();
                        let mut zone_bytes = 10 * 1024 * 1024;
                        let mut rate = 10.0;
                        for arg in &d.args[1..] {
                            if let Some(z) = arg.strip_prefix("zone=") {
                                let mut parts = z.splitn(2, ':');
                                zone_name = parts.next().unwrap_or("").to_owned();
                                if let Some(sz) = parts.next() {
                                    zone_bytes = parse_size_bytes(sz)?;
                                }
                            } else if arg.starts_with("rate=") {
                                rate = parse_rate_per_sec(arg)?;
                            }
                        }
                        if zone_name.is_empty() {
                            return Err(dir_err(&d.span, "limit_req_zone requires zone=NAME:SIZE"));
                        }
                        http.limit_req_zones.insert(
                            zone_name.clone(),
                            LimitReqZoneConfig {
                                name: zone_name,
                                key_template,
                                max_size_bytes: zone_bytes,
                                rate_per_sec: rate,
                            },
                        );
                    }
                    "limit_conn_zone" => {
                        // limit_conn_zone $binary_remote_addr zone=perip:10m;
                        expect_min_args(d, 2)?;
                        let key_template = d.args[0].replace("$binary_remote_addr", "$remote_addr");
                        let mut zone_name = String::new();
                        let mut zone_bytes = 10 * 1024 * 1024;
                        for arg in &d.args[1..] {
                            if let Some(z) = arg.strip_prefix("zone=") {
                                let mut parts = z.splitn(2, ':');
                                zone_name = parts.next().unwrap_or("").to_owned();
                                if let Some(sz) = parts.next() {
                                    zone_bytes = parse_size_bytes(sz)?;
                                }
                            }
                        }
                        if zone_name.is_empty() {
                            return Err(dir_err(
                                &d.span,
                                "limit_conn_zone requires zone=NAME:SIZE",
                            ));
                        }
                        http.limit_conn_zones.insert(
                            zone_name.clone(),
                            LimitConnZoneConfig {
                                name: zone_name,
                                key_template,
                                max_size_bytes: zone_bytes,
                            },
                        );
                    }
                    "stick_table" => {
                        // stick_table zone=clients type=ip size=100k expire=30m store=conn_cur,http_req_rate;
                        let mut name = "default".to_owned();
                        let mut key_type = "ip".to_owned();
                        let mut max_entries = 100_000_usize;
                        let mut expire = Duration::from_secs(1800);
                        let mut counters = Vec::new();
                        for arg in &d.args {
                            if let Some(v) = arg.strip_prefix("zone=") {
                                name = v.to_owned();
                            } else if let Some(v) = arg.strip_prefix("type=") {
                                key_type = v.to_owned();
                            } else if let Some(v) = arg.strip_prefix("size=") {
                                max_entries = parse_size_bytes(v)? as usize;
                            } else if let Some(v) = arg.strip_prefix("expire=") {
                                expire = parse_duration(v)?;
                            } else if let Some(v) = arg.strip_prefix("store=") {
                                counters = v.split(',').map(str::to_owned).collect();
                            }
                        }
                        http.stick_tables.insert(
                            name.clone(),
                            StickTableConfig {
                                name,
                                key_type,
                                max_entries,
                                expire,
                                counters,
                            },
                        );
                    }
                    "keyval_zone" => {
                        // keyval_zone zone=one:32k state=/var/lib/servu/one.keyval timeout=1h;
                        let mut name = String::new();
                        let mut max_size_bytes = 64 * 1024;
                        let mut state_file = None;
                        let mut timeout = None;
                        for arg in &d.args {
                            if let Some(z) = arg.strip_prefix("zone=") {
                                let mut parts = z.splitn(2, ':');
                                name = parts.next().unwrap_or("").to_owned();
                                if let Some(sz) = parts.next() {
                                    max_size_bytes = parse_size_bytes(sz)?;
                                }
                            } else if let Some(st) = arg.strip_prefix("state=") {
                                state_file = Some(PathBuf::from(st));
                            } else if let Some(t) = arg.strip_prefix("timeout=") {
                                timeout = Some(parse_duration(t)?);
                            }
                        }
                        if name.is_empty() {
                            return Err(dir_err(&d.span, "keyval_zone requires zone=NAME:SIZE"));
                        }
                        http.keyval_zones.insert(
                            name.clone(),
                            KeyValZoneConfig {
                                name,
                                max_size_bytes,
                                state_file,
                                timeout,
                            },
                        );
                    }
                    "keyval" => {
                        // keyval $arg_text $text zone=one;
                        expect_min_args(d, 3)?;
                        let key_template = d.args[0].clone();
                        let target_var = d.args[1].trim_start_matches('$').to_owned();
                        let mut zone = String::new();
                        for arg in &d.args[2..] {
                            if let Some(z) = arg.strip_prefix("zone=") {
                                zone = z.to_owned();
                            }
                        }
                        http.keyval_bindings.push(KeyValBinding {
                            key_template,
                            target_var,
                            zone,
                        });
                    }
                    "proxy_cache_path" => {
                        // proxy_cache_path /var/cache/servu levels=1:2 keys_zone=STATIC:10m max_size=1g inactive=60m use_temp_path=off;
                        expect_min_args(d, 2)?;
                        let path = PathBuf::from(&d.args[0]);
                        let mut name = String::new();
                        let mut keys_zone_bytes = 10 * 1024 * 1024;
                        let mut max_size_bytes = 512 * 1024 * 1024;
                        let mut inactive = Duration::from_secs(600);
                        let mut use_temp_path = false;
                        for arg in &d.args[1..] {
                            if let Some(kz) = arg.strip_prefix("keys_zone=") {
                                let mut parts = kz.splitn(2, ':');
                                name = parts.next().unwrap_or("").to_owned();
                                if let Some(sz) = parts.next() {
                                    keys_zone_bytes = parse_size_bytes(sz)?;
                                }
                            } else if let Some(ms) = arg.strip_prefix("max_size=") {
                                max_size_bytes = parse_size_bytes(ms)?;
                            } else if let Some(inact) = arg.strip_prefix("inactive=") {
                                inactive = parse_duration(inact)?;
                            } else if let Some(utp) = arg.strip_prefix("use_temp_path=") {
                                use_temp_path = parse_bool(&d.span, utp)?;
                            }
                        }
                        if name.is_empty() {
                            return Err(dir_err(
                                &d.span,
                                "proxy_cache_path requires keys_zone=NAME:SIZE",
                            ));
                        }
                        http.cache_paths.insert(
                            name.clone(),
                            CachePathConfig {
                                name,
                                path,
                                max_size_bytes,
                                keys_zone_bytes,
                                inactive,
                                use_temp_path,
                            },
                        );
                    }
                    other => {
                        if global.strict_directives {
                            return Err(dir_err(
                                &d.span,
                                format!("unknown http directive '{other}'"),
                            ));
                        }
                        custom
                            .entry(format!("http:{other}"))
                            .or_default()
                            .push(d.args.clone());
                    }
                }
            }
            Statement::Block(blk) => match blk.name.as_str() {
                "types" => compile_types_block(blk, &mut http.mime_types),
                "map" => http.maps.push(compile_map_block(blk)?),
                "geo" => http.geos.push(compile_geo_block(blk)?),
                "split_clients" => http.split_clients.push(compile_split_clients_block(blk)?),
                "match" => {
                    let m = compile_match_block(blk, global.strict_directives)?;
                    http.health_matches.insert(m.name.clone(), m);
                }
                "upstream" => {
                    let u = compile_upstream_block(
                        blk,
                        &http.default_circuit_breaker,
                        &http.default_outlier_detection,
                        global.strict_directives,
                    )?;
                    http.upstreams.insert(u.name.clone(), u);
                }
                "server" => {
                    server_blocks.push(blk);
                }
                other => {
                    if global.strict_directives {
                        return Err(dir_err(&blk.span, format!("unknown http block '{other}'")));
                    }
                    custom
                        .entry(format!("http_block:{other}"))
                        .or_default()
                        .push(blk.args.clone());
                }
            },
        }
    }
    for srv_blk in server_blocks {
        let srv = compile_http_server_block(srv_blk, http, global.strict_directives)?;
        http.servers.push(srv);
    }
    Ok(())
}

fn compile_types_block(b: &BlockNode, mime_types: &mut HashMap<String, String>) {
    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            let mime = &d.name;
            for ext in &d.args {
                mime_types.insert(ext.to_ascii_lowercase(), mime.clone());
            }
        }
    }
}

fn compile_map_block(b: &BlockNode) -> Result<MapConfig> {
    if b.args.len() < 2 {
        return Err(dir_err(&b.span, "map block requires <source> <$target>"));
    }
    let source_template = b.args[0].clone();
    let target_var = b.args[1].trim_start_matches('$').to_owned();
    let mut default_value = None;
    let mut hostnames = false;
    let mut entries = Vec::new();

    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            match d.name.as_str() {
                "default" => {
                    expect_min_args(d, 1)?;
                    default_value = Some(d.args[0].clone());
                }
                "hostnames" => hostnames = true,
                "volatile" => {}
                pattern => {
                    expect_min_args(d, 1)?;
                    entries.push((pattern.to_owned(), d.args[0].clone()));
                }
            }
        }
    }

    Ok(MapConfig {
        source_template,
        target_var,
        default_value,
        hostnames,
        entries,
    })
}

fn compile_geo_block(b: &BlockNode) -> Result<GeoConfig> {
    let (source_var, target_var) = if b.args.len() == 1 {
        (
            "$remote_addr".to_owned(),
            b.args[0].trim_start_matches('$').to_owned(),
        )
    } else if b.args.len() >= 2 {
        (
            b.args[0].clone(),
            b.args[1].trim_start_matches('$').to_owned(),
        )
    } else {
        return Err(dir_err(
            &b.span,
            "geo block requires <$target> or <$source> <$target>",
        ));
    };

    let mut default_value = None;
    let mut ranges = Vec::new();
    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            match d.name.as_str() {
                "default" => {
                    expect_min_args(d, 1)?;
                    default_value = Some(d.args[0].clone());
                }
                "ranges" | "proxy" | "proxy_recursive" => {}
                cidr_or_ip => {
                    expect_min_args(d, 1)?;
                    let net = if let Ok(n) = cidr_or_ip.parse::<IpNet>() {
                        n
                    } else if let Ok(ip) = cidr_or_ip.parse::<IpAddr>() {
                        IpNet::from(ip)
                    } else {
                        return Err(dir_err(
                            &d.span,
                            format!("invalid IP/CIDR '{cidr_or_ip}' in geo"),
                        ));
                    };
                    ranges.push((net, d.args[0].clone()));
                }
            }
        }
    }

    Ok(GeoConfig {
        source_var,
        target_var,
        default_value,
        ranges,
    })
}

fn compile_split_clients_block(b: &BlockNode) -> Result<SplitClientsConfig> {
    if b.args.len() < 2 {
        return Err(dir_err(&b.span, "split_clients requires <seed> <$target>"));
    }
    let seed_template = b.args[0].clone();
    let target_var = b.args[1].trim_start_matches('$').to_owned();
    let mut buckets = Vec::new();
    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            expect_min_args(d, 1)?;
            let pct = if d.name == "*" {
                100.0
            } else {
                parse_percent_f64(&d.span, &d.name, "split_clients bucket")?
            };
            buckets.push((pct, d.args[0].clone()));
        }
    }
    Ok(SplitClientsConfig {
        seed_template,
        target_var,
        buckets,
    })
}

fn compile_match_block(b: &BlockNode, strict: bool) -> Result<HealthMatchConfig> {
    if b.args.is_empty() {
        return Err(dir_err(&b.span, "match block requires a name"));
    }
    let mut m = HealthMatchConfig {
        name: b.args[0].clone(),
        ..HealthMatchConfig::default()
    };
    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            match d.name.as_str() {
                "status" => {
                    expect_min_args(d, 1)?;
                    let mut idx = 0;
                    if d.args[0] == "!" {
                        m.expect_status_negated = true;
                        idx = 1;
                    }
                    let arg = d
                        .args
                        .get(idx)
                        .ok_or_else(|| dir_err(&d.span, "match status requires a code or range"))?;
                    if let Some((lo, hi)) = arg.split_once('-') {
                        let lo_code: u16 = lo
                            .parse()
                            .map_err(|_| dir_err(&d.span, format!("invalid status min '{lo}'")))?;
                        let hi_code: u16 = hi
                            .parse()
                            .map_err(|_| dir_err(&d.span, format!("invalid status max '{hi}'")))?;
                        if !(100..=599).contains(&lo_code)
                            || !(100..=599).contains(&hi_code)
                            || lo_code > hi_code
                        {
                            return Err(dir_err(
                                &d.span,
                                format!("invalid match status range '{arg}'"),
                            ));
                        }
                        m.expect_status_min = lo_code;
                        m.expect_status_max = hi_code;
                    } else {
                        let code: u16 = arg.parse().map_err(|_| {
                            dir_err(&d.span, format!("invalid status code '{arg}'"))
                        })?;
                        if !(100..=599).contains(&code) {
                            return Err(dir_err(
                                &d.span,
                                format!("match status code out of range: '{arg}'"),
                            ));
                        }
                        m.expect_status_min = code;
                        m.expect_status_max = code;
                    }
                }
                "header" => {
                    expect_min_args(d, 1)?;
                    let joined = d.args.join(" ");
                    if let Some((k, v)) = joined.split_once('=') {
                        m.required_headers
                            .push((k.trim().to_owned(), Some(v.trim().to_owned())));
                    } else {
                        m.required_headers.push((joined.trim().to_owned(), None));
                    }
                }
                "body" => {
                    expect_min_args(d, 1)?;
                    let pat = d.args.last().cloned().unwrap_or_default();
                    m.body_regex = Some(pat);
                }
                other => {
                    if strict {
                        return Err(dir_err(
                            &d.span,
                            format!("unknown match directive '{other}'"),
                        ));
                    }
                }
            }
        }
    }
    Ok(m)
}

fn compile_upstream_block(
    b: &BlockNode,
    default_cb: &CircuitBreakerConfig,
    default_od: &OutlierDetectionConfig,
    strict: bool,
) -> Result<UpstreamConfig> {
    if b.args.is_empty() {
        return Err(dir_err(&b.span, "upstream block requires a cluster name"));
    }
    let name = b.args[0].clone();
    let mut cfg = UpstreamConfig {
        name,
        zone_name: None,
        zone_size_bytes: 0,
        state_file: None,
        method: LoadBalanceMethod::RoundRobin,
        hash_balance_factor: 0,
        servers: Vec::new(),
        keepalive_idle_pool: 64,
        keepalive_requests: 10_000,
        keepalive_timeout: Duration::from_secs(60),
        queue_max: 0,
        queue_timeout: Duration::from_secs(10),
        sticky: None,
        health_check: ActiveHealthCheckConfig::default(),
        circuit_breaker: default_cb.clone(),
        outlier_detection: default_od.clone(),
    };

    for stmt in &b.body {
        match stmt {
            Statement::Directive(d) => match d.name.as_str() {
                "zone" => {
                    expect_min_args(d, 1)?;
                    cfg.zone_name = Some(d.args[0].clone());
                    if let Some(sz) = d.args.get(1) {
                        cfg.zone_size_bytes = parse_size_bytes(sz)?;
                    }
                }
                "state" => {
                    expect_min_args(d, 1)?;
                    cfg.state_file = Some(PathBuf::from(&d.args[0]));
                }
                "round_robin" => cfg.method = LoadBalanceMethod::RoundRobin,
                "least_conn" => cfg.method = LoadBalanceMethod::LeastConn,
                "ip_hash" => cfg.method = LoadBalanceMethod::IpHash,
                "peak_ewma" | "least_time" => cfg.method = LoadBalanceMethod::PeakEwma,
                "first" => cfg.method = LoadBalanceMethod::First,
                "uri" => {
                    cfg.method = LoadBalanceMethod::Hash {
                        key_template: "$uri".into(),
                        consistent: true,
                    };
                }
                "url_param" => {
                    expect_min_args(d, 1)?;
                    cfg.method = LoadBalanceMethod::Hash {
                        key_template: format!("$arg_{}", d.args[0]),
                        consistent: true,
                    };
                }
                "hdr" => {
                    expect_min_args(d, 1)?;
                    let hdr = d.args[0].to_ascii_lowercase().replace('-', "_");
                    cfg.method = LoadBalanceMethod::Hash {
                        key_template: format!("$http_{hdr}"),
                        consistent: true,
                    };
                }
                "hash" => {
                    expect_min_args(d, 1)?;
                    let consistent = d.args.iter().any(|a| a == "consistent");
                    cfg.method = LoadBalanceMethod::Hash {
                        key_template: d.args[0].clone(),
                        consistent,
                    };
                }
                "hash_balance_factor" => {
                    expect_min_args(d, 1)?;
                    cfg.hash_balance_factor = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid hash_balance_factor"))?;
                }
                "random" => {
                    let two = d.args.iter().any(|a| a == "two");
                    let sub_strategy = if d
                        .args
                        .iter()
                        .any(|a| a == "peak_ewma" || a.starts_with("least_time"))
                    {
                        RandomSubStrategy::PeakEwma
                    } else {
                        RandomSubStrategy::LeastConn
                    };
                    cfg.method = LoadBalanceMethod::Random { two, sub_strategy };
                }
                "keepalive" => {
                    expect_min_args(d, 1)?;
                    cfg.keepalive_idle_pool = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid keepalive pool size"))?;
                }
                "keepalive_requests" => {
                    expect_min_args(d, 1)?;
                    cfg.keepalive_requests = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid keepalive_requests"))?;
                }
                "keepalive_timeout" | "keepalive_time" => {
                    expect_min_args(d, 1)?;
                    cfg.keepalive_timeout = parse_duration(&d.args[0])?;
                }
                "queue" => {
                    expect_min_args(d, 1)?;
                    cfg.queue_max = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid queue max"))?;
                    for arg in &d.args[1..] {
                        if let Some(t) = arg.strip_prefix("timeout=") {
                            cfg.queue_timeout = parse_duration(t)?;
                        }
                    }
                }
                "sticky" => {
                    expect_min_args(d, 1)?;
                    match d.args[0].as_str() {
                        "cookie" => {
                            expect_min_args(d, 2)?;
                            let name = d.args[1].clone();
                            let mut expires = None;
                            let mut domain = None;
                            let mut path = "/".to_owned();
                            let mut httponly = false;
                            let mut secure = false;
                            let mut samesite = None;
                            for arg in &d.args[2..] {
                                if let Some(v) = arg.strip_prefix("expires=") {
                                    if !v.eq_ignore_ascii_case("max") {
                                        expires = Some(parse_duration(v)?);
                                    }
                                } else if let Some(v) = arg.strip_prefix("domain=") {
                                    domain = Some(v.to_owned());
                                } else if let Some(v) = arg.strip_prefix("path=") {
                                    path = v.to_owned();
                                } else if arg == "httponly" {
                                    httponly = true;
                                } else if arg == "secure" {
                                    secure = true;
                                } else if let Some(v) = arg.strip_prefix("samesite=") {
                                    samesite = Some(v.to_owned());
                                }
                            }
                            cfg.sticky = Some(StickyConfig::Cookie {
                                name,
                                expires,
                                domain,
                                path,
                                httponly,
                                secure,
                                samesite,
                            });
                        }
                        "route" => {
                            cfg.sticky = Some(StickyConfig::Route {
                                variables: d.args[1..].to_vec(),
                            });
                        }
                        "learn" => {
                            let mut lookup_var = "$cookie_jsessionid".to_owned();
                            let mut create_var = "$upstream_cookie_jsessionid".to_owned();
                            let mut timeout = Duration::from_secs(600);
                            for arg in &d.args[1..] {
                                if let Some(v) = arg.strip_prefix("lookup=") {
                                    lookup_var = v.to_owned();
                                } else if let Some(v) = arg.strip_prefix("create=") {
                                    create_var = v.to_owned();
                                } else if let Some(v) = arg.strip_prefix("timeout=") {
                                    timeout = parse_duration(v)?;
                                }
                            }
                            cfg.sticky = Some(StickyConfig::Learn {
                                lookup_var,
                                create_var,
                                timeout,
                            });
                        }
                        _ => {}
                    }
                }
                "health_check" => {
                    cfg.health_check = parse_health_check_directive(d)?;
                }
                // Envoy Circuit Breaker per-cluster directives
                "circuit_breaker_max_connections" => {
                    expect_min_args(d, 1)?;
                    cfg.circuit_breaker.max_connections = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid circuit_breaker_max_connections"))?;
                }
                "circuit_breaker_max_pending_requests" => {
                    expect_min_args(d, 1)?;
                    cfg.circuit_breaker.max_pending_requests = d.args[0].parse().map_err(|_| {
                        dir_err(&d.span, "invalid circuit_breaker_max_pending_requests")
                    })?;
                }
                "circuit_breaker_max_requests" => {
                    expect_min_args(d, 1)?;
                    cfg.circuit_breaker.max_requests = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid circuit_breaker_max_requests"))?;
                }
                "circuit_breaker_max_retries" => {
                    expect_min_args(d, 1)?;
                    cfg.circuit_breaker.max_retries = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid circuit_breaker_max_retries"))?;
                }
                // Envoy Outlier Detection per-cluster directives
                "outlier_consecutive_5xx" => {
                    expect_min_args(d, 1)?;
                    cfg.outlier_detection.consecutive_5xx = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid outlier_consecutive_5xx"))?;
                }
                "outlier_consecutive_gateway_failure" => {
                    expect_min_args(d, 1)?;
                    cfg.outlier_detection.consecutive_gateway_failure =
                        d.args[0].parse().map_err(|_| {
                            dir_err(&d.span, "invalid outlier_consecutive_gateway_failure")
                        })?;
                }
                "outlier_interval" => {
                    expect_min_args(d, 1)?;
                    cfg.outlier_detection.interval = parse_duration(&d.args[0])?;
                }
                "outlier_base_ejection_time" => {
                    expect_min_args(d, 1)?;
                    cfg.outlier_detection.base_ejection_time = parse_duration(&d.args[0])?;
                }
                "outlier_max_ejection_time" => {
                    expect_min_args(d, 1)?;
                    cfg.outlier_detection.max_ejection_time = parse_duration(&d.args[0])?;
                }
                "outlier_max_ejection_percent" => {
                    expect_min_args(d, 1)?;
                    cfg.outlier_detection.max_ejection_percent = d.args[0]
                        .trim_end_matches('%')
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid outlier_max_ejection_percent"))?;
                }
                "server" => {
                    expect_min_args(d, 1)?;
                    cfg.servers.push(parse_upstream_server(d)?);
                }
                "ntlm" => {}
                other => {
                    if strict {
                        return Err(dir_err(
                            &d.span,
                            format!("unknown upstream directive '{other}'"),
                        ));
                    }
                }
            },
            Statement::Block(blk) => {
                if strict {
                    return Err(dir_err(
                        &blk.span,
                        format!("unexpected block '{}' inside upstream", blk.name),
                    ));
                }
            }
        }
    }

    Ok(cfg)
}

fn parse_upstream_server(d: &DirectiveNode) -> Result<UpstreamServerConfig> {
    let mut srv = UpstreamServerConfig::new(&d.args[0]);
    for arg in &d.args[1..] {
        if let Some(v) = arg.strip_prefix("weight=") {
            srv.weight = v
                .parse::<u32>()
                .map_err(|_| dir_err(&d.span, "invalid server weight"))?
                .max(1);
        } else if let Some(v) = arg.strip_prefix("max_conns=") {
            srv.max_conns = v
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid max_conns"))?;
        } else if let Some(v) = arg.strip_prefix("max_fails=") {
            srv.max_fails = v
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid max_fails"))?;
        } else if let Some(v) = arg.strip_prefix("fail_timeout=") {
            srv.fail_timeout = parse_duration(v)?;
        } else if let Some(v) = arg.strip_prefix("slow_start=") {
            srv.slow_start = parse_duration(v)?;
        } else if let Some(v) = arg.strip_prefix("route=") {
            srv.route = Some(v.to_owned());
        } else if let Some(v) = arg.strip_prefix("service=") {
            srv.service = Some(v.to_owned());
        } else if arg == "backup" {
            srv.backup = true;
        } else if arg == "down" {
            srv.down = true;
        } else if arg == "drain" {
            srv.drain = true;
        } else if arg == "resolve" {
            srv.resolve = true;
        }
    }
    Ok(srv)
}

fn parse_health_check_directive(d: &DirectiveNode) -> Result<ActiveHealthCheckConfig> {
    let mut hc = ActiveHealthCheckConfig {
        enabled: true,
        ..ActiveHealthCheckConfig::default()
    };
    for arg in &d.args {
        if let Some(v) = arg.strip_prefix("interval=") {
            hc.interval = parse_duration(v)?;
        } else if let Some(v) = arg.strip_prefix("jitter=") {
            hc.jitter = parse_duration(v)?;
        } else if let Some(v) = arg.strip_prefix("timeout=") {
            hc.timeout = parse_duration(v)?;
        } else if let Some(v) = arg.strip_prefix("fails=") {
            hc.fails = v
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid health_check fails"))?;
        } else if let Some(v) = arg.strip_prefix("passes=") {
            hc.passes = v
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid health_check passes"))?;
        } else if let Some(v) = arg.strip_prefix("uri=") {
            hc.uri = v.to_owned();
        } else if let Some(v) = arg.strip_prefix("port=") {
            hc.port = Some(
                v.parse()
                    .map_err(|_| dir_err(&d.span, "invalid health_check port"))?,
            );
        } else if let Some(v) = arg.strip_prefix("match=") {
            hc.match_name = Some(v.to_owned());
        } else if arg == "mandatory" {
            hc.mandatory = true;
        } else if arg == "persistent" {
            hc.persistent = true;
        } else if arg == "off" {
            hc.enabled = false;
        }
    }
    Ok(hc)
}

fn parse_access_log(d: &DirectiveNode) -> Result<AccessLogTarget> {
    expect_min_args(d, 1)?;
    if d.args[0].eq_ignore_ascii_case("off") {
        return Ok(AccessLogTarget::Off);
    }
    let path = PathBuf::from(&d.args[0]);
    let format_name = d
        .args
        .get(1)
        .filter(|a| !a.contains('='))
        .cloned()
        .unwrap_or_else(|| "main".into());
    Ok(AccessLogTarget::File { path, format_name })
}

fn parse_listen_directive(d: &DirectiveNode, default_http2: bool) -> Result<ListenConfig> {
    expect_min_args(d, 1)?;
    let raw_addr = &d.args[0];
    let addr = parse_listen_socket_addr(&d.span, raw_addr)?;
    let mut listen = ListenConfig {
        addr,
        http2: default_http2,
        ..ListenConfig::default()
    };

    for flag in &d.args[1..] {
        match flag.as_str() {
            "default_server" | "default" => listen.default_server = true,
            "ssl" => listen.ssl = true,
            "http2" => listen.http2 = true,
            "http3" | "quic" => {
                listen.http3 = true;
                listen.ssl = true;
            }
            "reuseport" => listen.reuseport = true,
            "proxy_protocol" => listen.proxy_protocol = true,
            "udp" => listen.udp = true,
            _ => {
                if let Some(v) = flag.strip_prefix("backlog=") {
                    listen.backlog = v
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid listen backlog"))?;
                } else if let Some(v) = flag.strip_prefix("rcvbuf=") {
                    listen.rcvbuf = Some(parse_size_bytes(v)? as usize);
                } else if let Some(v) = flag.strip_prefix("sndbuf=") {
                    listen.sndbuf = Some(parse_size_bytes(v)? as usize);
                } else if let Some(v) = flag.strip_prefix("so_keepalive=") {
                    listen.so_keepalive = !v.eq_ignore_ascii_case("off");
                }
            }
        }
    }
    Ok(listen)
}

fn parse_listen_socket_addr(span: &Span, raw: &str) -> Result<SocketAddr> {
    if let Ok(port) = raw.parse::<u16>() {
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
    }
    if let Some(port_str) = raw.strip_prefix("*:") {
        let port: u16 = port_str
            .parse()
            .map_err(|_| dir_err(span, format!("invalid port in listen '{raw}'")))?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), port));
    }
    if let Ok(sa) = raw.parse::<SocketAddr>() {
        return Ok(sa);
    }
    if let Ok(ip) = raw.parse::<IpAddr>() {
        return Ok(SocketAddr::new(ip, 80));
    }
    if let Some((host, port_str)) = raw.rsplit_once(':')
        && host.eq_ignore_ascii_case("localhost")
    {
        let port: u16 = port_str
            .parse()
            .map_err(|_| dir_err(span, format!("invalid port in listen '{raw}'")))?;
        return Ok(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port));
    }
    Err(dir_err(span, format!("invalid listen address '{raw}'")))
}

fn compile_http_server_block(
    b: &BlockNode,
    http: &HttpConfig,
    strict: bool,
) -> Result<HttpServerConfig> {
    let mut srv = HttpServerConfig {
        listens: Vec::new(),
        server_names: Vec::new(),
        status_zone: None,
        acme_client: None,
        ssl_certificate: None,
        ssl_certificate_key: None,
        ssl_client_certificate: None,
        ssl_verify_client: "off".into(),
        ssl_protocols: http.ssl_protocols.clone(),
        ssl_ciphers: None,
        ssl_stapling: None,
        ssl_stapling_file: None,
        ssl_stapling_responder: None,
        root: None,
        index: vec!["index.html".into(), "index.htm".into()],
        error_pages: HashMap::new(),
        auto_redirect: false,
        client_max_body_size: None,
        access_rules: Vec::new(),
        auth_basic_realm: None,
        auth_basic_user_file: None,
        auth_jwt_realm: None,
        auth_jwt_secret: None,
        auth_jwt_key_file: None,
        limit_req: None,
        limit_conn: None,
        waf_enabled: false,
        waf_block_mode: true,
        add_headers: Vec::new(),
        set_vars: Vec::new(),
        rewrites: Vec::new(),
        return_action: None,
        access_log: None,
        locations: Vec::new(),
    };

    let mut location_blocks = Vec::new();

    for stmt in &b.body {
        match stmt {
            Statement::Directive(d) => match d.name.as_str() {
                "listen" => {
                    srv.listens
                        .push(parse_listen_directive(d, http.http2_enabled)?);
                }
                "server_name" => {
                    expect_min_args(d, 1)?;
                    srv.server_names.extend(d.args.iter().cloned());
                }
                "status_zone" => {
                    expect_min_args(d, 1)?;
                    srv.status_zone = Some(d.args[0].clone());
                }
                "acme" => {
                    expect_min_args(d, 1)?;
                    srv.acme_client = Some(d.args[0].clone());
                }
                "ssl_certificate" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_certificate = Some(PathBuf::from(&d.args[0]));
                }
                "ssl_certificate_key" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_certificate_key = Some(PathBuf::from(&d.args[0]));
                }
                "ssl_client_certificate" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_client_certificate = Some(PathBuf::from(&d.args[0]));
                }
                "ssl_verify_client" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_verify_client = d.args[0].clone();
                }
                "ssl_protocols" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_protocols = d.args.clone();
                }
                "ssl_ciphers" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_ciphers = Some(d.args[0].clone());
                }
                "ssl_stapling" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_stapling = Some(parse_bool(&d.span, &d.args[0])?);
                }
                "ssl_stapling_file" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_stapling_file = Some(PathBuf::from(&d.args[0]));
                }
                "ssl_stapling_responder" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_stapling_responder = Some(d.args[0].clone());
                }
                "root" => {
                    expect_min_args(d, 1)?;
                    srv.root = Some(PathBuf::from(&d.args[0]));
                }
                "index" => {
                    expect_min_args(d, 1)?;
                    srv.index = d.args.clone();
                }
                "error_page" => {
                    expect_min_args(d, 2)?;
                    let target = d.args.last().cloned().unwrap_or_default();
                    for code_str in &d.args[..d.args.len() - 1] {
                        if let Ok(code) = code_str.trim_start_matches('=').parse::<u16>() {
                            srv.error_pages.insert(code, target.clone());
                        }
                    }
                }
                "auto_redirect" => {
                    expect_min_args(d, 1)?;
                    srv.auto_redirect = parse_bool(&d.span, &d.args[0])?;
                }
                "client_max_body_size" => {
                    expect_min_args(d, 1)?;
                    srv.client_max_body_size = Some(parse_size_bytes(&d.args[0])?);
                }
                "allow" | "deny" => {
                    expect_min_args(d, 1)?;
                    let target =
                        AccessTarget::parse(&d.args[0]).map_err(|e| dir_err(&d.span, e))?;
                    srv.access_rules.push(AccessRule {
                        allow: d.name == "allow",
                        target,
                    });
                }
                "auth_basic" => {
                    expect_min_args(d, 1)?;
                    if d.args[0].eq_ignore_ascii_case("off") {
                        srv.auth_basic_realm = None;
                    } else {
                        srv.auth_basic_realm = Some(d.args[0].clone());
                    }
                }
                "auth_basic_user_file" => {
                    expect_min_args(d, 1)?;
                    srv.auth_basic_user_file = Some(PathBuf::from(&d.args[0]));
                }
                "auth_jwt" => {
                    expect_min_args(d, 1)?;
                    if d.args[0].eq_ignore_ascii_case("off") {
                        srv.auth_jwt_realm = None;
                    } else {
                        srv.auth_jwt_realm = Some(d.args[0].clone());
                    }
                }
                "auth_jwt_secret" => {
                    expect_min_args(d, 1)?;
                    srv.auth_jwt_secret = Some(d.args[0].clone());
                }
                "auth_jwt_key_file" => {
                    expect_min_args(d, 1)?;
                    srv.auth_jwt_key_file = Some(PathBuf::from(&d.args[0]));
                }
                "limit_req" => {
                    srv.limit_req = Some(parse_limit_req_binding(d)?);
                }
                "limit_conn" => {
                    srv.limit_conn = Some(parse_limit_conn_binding(d)?);
                }
                "waf" => {
                    expect_min_args(d, 1)?;
                    srv.waf_enabled = parse_bool(&d.span, &d.args[0])?;
                }
                "waf_mode" => {
                    expect_min_args(d, 1)?;
                    srv.waf_block_mode = !d.args[0].eq_ignore_ascii_case("detect");
                }
                "add_header" => {
                    srv.add_headers.push(parse_add_header(d)?);
                }
                "set" => {
                    expect_min_args(d, 2)?;
                    srv.set_vars.push((
                        d.args[0].trim_start_matches('$').to_owned(),
                        d.args[1].clone(),
                    ));
                }
                "rewrite" => {
                    srv.rewrites.push(parse_rewrite_rule(d)?);
                }
                "return" => {
                    srv.return_action = Some(parse_return_action(d)?);
                }
                "access_log" => {
                    srv.access_log = Some(parse_access_log(d)?);
                }
                other => {
                    if strict {
                        return Err(dir_err(
                            &d.span,
                            format!("unknown server directive '{other}'"),
                        ));
                    }
                }
            },
            Statement::Block(blk) if blk.name == "location" => {
                location_blocks.push(blk);
            }
            Statement::Block(blk) => {
                if strict {
                    return Err(dir_err(
                        &blk.span,
                        format!("unknown server block '{}'", blk.name),
                    ));
                }
            }
        }
    }

    if srv.listens.is_empty() {
        srv.listens.push(ListenConfig::default());
    }
    if srv.server_names.is_empty() {
        srv.server_names.push("_".into());
    }

    for loc_blk in location_blocks {
        srv.locations
            .push(compile_location_block(loc_blk, &srv, http, strict)?);
    }

    if srv.locations.is_empty() {
        let mut default_loc = LocationConfig::default();
        inherit_server_into_location(&srv, http, &mut default_loc);
        srv.locations.push(default_loc);
    }

    Ok(srv)
}

fn inherit_server_into_location(
    srv: &HttpServerConfig,
    http: &HttpConfig,
    loc: &mut LocationConfig,
) {
    loc.root = srv.root.clone();
    loc.index = srv.index.clone();
    loc.client_max_body_size = srv.client_max_body_size.or(Some(http.client_max_body_size));
    loc.proxy_connect_timeout = http.timeout_connect;
    loc.proxy_read_timeout = http.timeout_server;
    loc.proxy_send_timeout = http.send_timeout;
    loc.proxy_next_upstream_tries = http.default_retries;
    loc.access_rules = srv.access_rules.clone();
    loc.auth_basic_realm = srv.auth_basic_realm.clone();
    loc.auth_basic_user_file = srv.auth_basic_user_file.clone();
    loc.auth_jwt_realm = srv.auth_jwt_realm.clone();
    loc.auth_jwt_secret = srv.auth_jwt_secret.clone();
    loc.auth_jwt_key_file = srv.auth_jwt_key_file.clone();
    loc.limit_req = srv.limit_req.clone();
    loc.limit_conn = srv.limit_conn.clone();
    loc.waf_enabled = Some(srv.waf_enabled);
    loc.waf_block_mode = Some(srv.waf_block_mode);
    loc.add_headers = srv.add_headers.clone();
}

fn compile_location_block(
    b: &BlockNode,
    srv: &HttpServerConfig,
    http: &HttpConfig,
    strict: bool,
) -> Result<LocationConfig> {
    if b.args.is_empty() {
        return Err(dir_err(&b.span, "location block requires a URI pattern"));
    }

    let (modifier, pattern) = if b.args.len() == 1 {
        let p = &b.args[0];
        if p.starts_with('@') {
            (LocationModifier::Named, p.clone())
        } else {
            (LocationModifier::Prefix, p.clone())
        }
    } else {
        match b.args[0].as_str() {
            "=" => (LocationModifier::Exact, b.args[1].clone()),
            "^~" => (LocationModifier::PreferentialPrefix, b.args[1].clone()),
            "~" => (LocationModifier::RegexCaseSensitive, b.args[1].clone()),
            "~*" => (LocationModifier::RegexCaseInsensitive, b.args[1].clone()),
            _ => {
                return Err(dir_err(
                    &b.span,
                    format!("unknown location modifier '{}'", b.args[0]),
                ));
            }
        }
    };

    let mut loc = LocationConfig {
        modifier,
        pattern,
        ..LocationConfig::default()
    };
    inherit_server_into_location(srv, http, &mut loc);

    let mut overwrote_access_rules = false;
    let mut overwrote_add_headers = false;

    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            match d.name.as_str() {
                "status_zone" => {
                    expect_min_args(d, 1)?;
                    loc.status_zone = Some(d.args[0].clone());
                }
                "internal" => loc.internal = true,
                "root" => {
                    expect_min_args(d, 1)?;
                    loc.root = Some(PathBuf::from(&d.args[0]));
                }
                "alias" => {
                    expect_min_args(d, 1)?;
                    loc.alias = Some(PathBuf::from(&d.args[0]));
                }
                "index" => {
                    expect_min_args(d, 1)?;
                    loc.index = d.args.clone();
                }
                "try_files" => {
                    expect_min_args(d, 2)?;
                    loc.try_files = d.args.clone();
                }
                "autoindex" => {
                    expect_min_args(d, 1)?;
                    loc.autoindex = parse_bool(&d.span, &d.args[0])?;
                }
                "autoindex_format" => {
                    expect_min_args(d, 1)?;
                    loc.autoindex_format = d.args[0].clone();
                }
                "etag" => {
                    expect_min_args(d, 1)?;
                    loc.etag = parse_bool(&d.span, &d.args[0])?;
                }
                "expires" => {
                    expect_min_args(d, 1)?;
                    loc.expires = Some(d.args.join(" "));
                }
                "client_max_body_size" => {
                    expect_min_args(d, 1)?;
                    loc.client_max_body_size = Some(parse_size_bytes(&d.args[0])?);
                }
                "proxy_pass" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_pass = Some(d.args[0].clone());
                }
                "grpc_pass" => {
                    expect_min_args(d, 1)?;
                    loc.grpc_pass = Some(d.args[0].clone());
                }
                "fastcgi_pass" => {
                    expect_min_args(d, 1)?;
                    loc.fastcgi_pass = Some(d.args[0].clone());
                }
                "fastcgi_index" => {
                    expect_min_args(d, 1)?;
                    loc.fastcgi_index = Some(d.args[0].clone());
                }
                "fastcgi_param" => {
                    expect_min_args(d, 2)?;
                    loc.fastcgi_params
                        .push((d.args[0].clone(), d.args[1].clone()));
                }
                "fastcgi_keep_conn" => {
                    expect_min_args(d, 1)?;
                    loc.fastcgi_keep_conn = parse_bool(&d.span, &d.args[0])?;
                }
                "sub_filter" => {
                    expect_min_args(d, 2)?;
                    loc.sub_filters.push((d.args[0].clone(), d.args[1].clone()));
                }
                "sub_filter_once" => {
                    expect_min_args(d, 1)?;
                    loc.sub_filter_once = parse_bool(&d.span, &d.args[0])?;
                }
                "sub_filter_types" => {
                    expect_min_args(d, 1)?;
                    loc.sub_filter_types = d.args.clone();
                }
                "sub_filter_last_modified" => {
                    expect_min_args(d, 1)?;
                    loc.sub_filter_last_modified = parse_bool(&d.span, &d.args[0])?;
                }
                "auth_request" => {
                    expect_min_args(d, 1)?;
                    if d.args[0].eq_ignore_ascii_case("off") {
                        loc.auth_request_uri = None;
                    } else {
                        loc.auth_request_uri = Some(d.args[0].clone());
                    }
                }
                "auth_request_set" => {
                    expect_min_args(d, 2)?;
                    loc.auth_request_set.push((
                        d.args[0].trim_start_matches('$').to_owned(),
                        d.args[1].clone(),
                    ));
                }
                "proxy_http_version" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_http_version = d.args[0].clone();
                }
                "proxy_set_header" | "grpc_set_header" => {
                    expect_min_args(d, 2)?;
                    loc.proxy_set_headers
                        .push((d.args[0].clone(), d.args[1].clone()));
                }
                "proxy_hide_header" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_hide_headers.push(d.args[0].clone());
                }
                "proxy_pass_header" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_pass_headers.push(d.args[0].clone());
                }
                "proxy_connect_timeout" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_connect_timeout = parse_duration(&d.args[0])?;
                }
                "proxy_send_timeout" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_send_timeout = parse_duration(&d.args[0])?;
                }
                "proxy_read_timeout" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_read_timeout = parse_duration(&d.args[0])?;
                }
                "proxy_buffering" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_buffering = parse_bool(&d.span, &d.args[0])?;
                }
                "proxy_next_upstream" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_next_upstream = d.args.clone();
                }
                "proxy_next_upstream_tries" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_next_upstream_tries = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid proxy_next_upstream_tries"))?;
                }
                "proxy_next_upstream_timeout" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_next_upstream_timeout = parse_duration(&d.args[0])?;
                }
                "proxy_intercept_errors" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_intercept_errors = parse_bool(&d.span, &d.args[0])?;
                }
                "proxy_ssl_verify" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_ssl_verify = parse_bool(&d.span, &d.args[0])?;
                }
                "proxy_ssl_name" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_ssl_name = Some(d.args[0].clone());
                }
                "proxy_protocol" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_protocol_outbound =
                        parse_outbound_proxy_protocol(&d.span, &d.args[0])?;
                }
                "proxy_cache" => {
                    expect_min_args(d, 1)?;
                    if d.args[0].eq_ignore_ascii_case("off") {
                        loc.proxy_cache_zone = None;
                    } else {
                        loc.proxy_cache_zone = Some(d.args[0].clone());
                    }
                }
                "proxy_cache_key" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_cache_key = d.args[0].clone();
                }
                "proxy_cache_valid" => {
                    expect_min_args(d, 1)?;
                    let dur_str = d.args.last().cloned().unwrap_or_default();
                    let dur = parse_duration(&dur_str)?;
                    let mut codes = Vec::new();
                    if d.args.len() == 1 {
                        codes.extend([200, 301, 302]);
                    } else {
                        for tok in &d.args[..d.args.len() - 1] {
                            if tok == "any" {
                                for c in 200..=599 {
                                    codes.push(c);
                                }
                            } else if let Ok(c) = tok.parse::<u16>() {
                                codes.push(c);
                            }
                        }
                    }
                    loc.proxy_cache_valid.push((codes, dur));
                }
                "proxy_cache_methods" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_cache_methods =
                        d.args.iter().map(|s| s.to_ascii_uppercase()).collect();
                }
                "proxy_cache_use_stale" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_cache_use_stale = d.args.clone();
                }
                "proxy_cache_lock" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_cache_lock = parse_bool(&d.span, &d.args[0])?;
                }
                "proxy_cache_lock_timeout" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_cache_lock_timeout = parse_duration(&d.args[0])?;
                }
                "proxy_cache_bypass" => {
                    loc.proxy_cache_bypass_vars.extend(d.args.iter().cloned());
                }
                "proxy_no_cache" => {
                    loc.proxy_no_cache_vars.extend(d.args.iter().cloned());
                }
                "proxy_cache_purge" => {
                    expect_min_args(d, 1)?;
                    loc.proxy_cache_purge = parse_bool(&d.span, &d.args[0])?;
                }
                // Envoy per-route directives
                "retry_budget_percent" => {
                    expect_min_args(d, 1)?;
                    loc.retry_budget_percent = Some(parse_percent_f64(
                        &d.span,
                        &d.args[0],
                        "retry_budget_percent",
                    )?);
                }
                "retry_backoff_base" => {
                    expect_min_args(d, 1)?;
                    loc.retry_backoff_base = parse_duration(&d.args[0])?;
                }
                "retry_backoff_max" => {
                    expect_min_args(d, 1)?;
                    loc.retry_backoff_max = parse_duration(&d.args[0])?;
                }
                "hedged_requests" => {
                    expect_min_args(d, 1)?;
                    loc.hedged_requests = parse_bool(&d.span, &d.args[0])?;
                }
                "hedge_delay" => {
                    expect_min_args(d, 1)?;
                    loc.hedge_delay = parse_duration(&d.args[0])?;
                }
                "mirror" => {
                    expect_min_args(d, 1)?;
                    if d.args[0].eq_ignore_ascii_case("off") {
                        loc.mirror_uri = None;
                    } else {
                        loc.mirror_uri = Some(d.args[0].clone());
                    }
                }
                "mirror_request_body" => {
                    expect_min_args(d, 1)?;
                    loc.mirror_request_body = parse_bool(&d.span, &d.args[0])?;
                }
                "shadow_sample_percent" => {
                    expect_min_args(d, 1)?;
                    loc.shadow_sample_percent =
                        parse_percent_f64(&d.span, &d.args[0], "shadow_sample_percent")?;
                }
                "fault_delay_percent" => {
                    expect_min_args(d, 1)?;
                    loc.fault_delay_percent =
                        parse_percent_f64(&d.span, &d.args[0], "fault_delay_percent")?;
                }
                "fault_delay_duration" => {
                    expect_min_args(d, 1)?;
                    loc.fault_delay_duration = parse_duration(&d.args[0])?;
                }
                "fault_abort_percent" => {
                    expect_min_args(d, 1)?;
                    loc.fault_abort_percent =
                        parse_percent_f64(&d.span, &d.args[0], "fault_abort_percent")?;
                }
                "fault_abort_status" => {
                    expect_min_args(d, 1)?;
                    loc.fault_abort_status = d.args[0]
                        .parse()
                        .map_err(|_| dir_err(&d.span, "invalid fault_abort_status"))?;
                }
                "cors_allow_origin" => {
                    expect_min_args(d, 1)?;
                    loc.cors_allow_origin = Some(d.args[0].clone());
                }
                "cors_allow_methods" => {
                    expect_min_args(d, 1)?;
                    loc.cors_allow_methods = Some(d.args.join(", "));
                }
                "cors_allow_headers" => {
                    expect_min_args(d, 1)?;
                    loc.cors_allow_headers = Some(d.args.join(", "));
                }
                "cors_max_age" => {
                    expect_min_args(d, 1)?;
                    loc.cors_max_age = Some(parse_duration(&d.args[0])?.as_secs());
                }
                // Security & Limits
                "allow" | "deny" => {
                    expect_min_args(d, 1)?;
                    if !overwrote_access_rules {
                        loc.access_rules.clear();
                        overwrote_access_rules = true;
                    }
                    let target =
                        AccessTarget::parse(&d.args[0]).map_err(|e| dir_err(&d.span, e))?;
                    loc.access_rules.push(AccessRule {
                        allow: d.name == "allow",
                        target,
                    });
                }
                "auth_basic" => {
                    expect_min_args(d, 1)?;
                    if d.args[0].eq_ignore_ascii_case("off") {
                        loc.auth_basic_realm = None;
                    } else {
                        loc.auth_basic_realm = Some(d.args[0].clone());
                    }
                }
                "auth_basic_user_file" => {
                    expect_min_args(d, 1)?;
                    loc.auth_basic_user_file = Some(PathBuf::from(&d.args[0]));
                }
                "auth_jwt" => {
                    expect_min_args(d, 1)?;
                    if d.args[0].eq_ignore_ascii_case("off") {
                        loc.auth_jwt_realm = None;
                    } else {
                        loc.auth_jwt_realm = Some(d.args[0].clone());
                    }
                }
                "auth_jwt_secret" => {
                    expect_min_args(d, 1)?;
                    loc.auth_jwt_secret = Some(d.args[0].clone());
                }
                "auth_jwt_key_file" => {
                    expect_min_args(d, 1)?;
                    loc.auth_jwt_key_file = Some(PathBuf::from(&d.args[0]));
                }
                "limit_req" => {
                    loc.limit_req = Some(parse_limit_req_binding(d)?);
                }
                "limit_conn" => {
                    loc.limit_conn = Some(parse_limit_conn_binding(d)?);
                }
                "stick_on" => {
                    expect_min_args(d, 1)?;
                    loc.stick_table_track = Some(d.args[0].clone());
                }
                "waf" => {
                    expect_min_args(d, 1)?;
                    loc.waf_enabled = Some(parse_bool(&d.span, &d.args[0])?);
                }
                "waf_mode" => {
                    expect_min_args(d, 1)?;
                    loc.waf_block_mode = Some(!d.args[0].eq_ignore_ascii_case("detect"));
                }
                "add_header" => {
                    if !overwrote_add_headers {
                        loc.add_headers.clear();
                        overwrote_add_headers = true;
                    }
                    loc.add_headers.push(parse_add_header(d)?);
                }
                "set" => {
                    expect_min_args(d, 2)?;
                    loc.set_vars.push((
                        d.args[0].trim_start_matches('$').to_owned(),
                        d.args[1].clone(),
                    ));
                }
                "rewrite" => {
                    loc.rewrites.push(parse_rewrite_rule(d)?);
                }
                "return" => {
                    loc.return_action = Some(parse_return_action(d)?);
                }
                "health_check" => {
                    loc.health_check = Some(parse_health_check_directive(d)?);
                }
                // Special Built-in Endpoints (Angie / NGINX+ / HAProxy / Prometheus)
                "status" | "angie_status" => {
                    loc.special_handler = Some(SpecialHandler::AngieStatus);
                }
                "api" => {
                    let write = d.args.iter().any(|a| a == "write=on");
                    loc.special_handler = Some(SpecialHandler::NginxPlusApi { write });
                }
                "prometheus" | "prometheus_all" => {
                    loc.special_handler = Some(SpecialHandler::PrometheusMetrics);
                }
                "haproxy_stats" => {
                    loc.special_handler = Some(SpecialHandler::HaproxyStats);
                }
                "stub_status" => {
                    loc.special_handler = Some(SpecialHandler::StubStatus);
                }
                "health_endpoint" => {
                    loc.special_handler = Some(SpecialHandler::HealthEndpoint);
                }
                "tarpit" => {
                    let delay = d
                        .args
                        .first()
                        .map(|s| parse_duration(s))
                        .transpose()?
                        .unwrap_or(Duration::from_secs(10));
                    let status = d
                        .args
                        .get(1)
                        .and_then(|s| s.parse::<u16>().ok())
                        .unwrap_or(503);
                    loc.special_handler = Some(SpecialHandler::Tarpit { delay, status });
                }
                other => {
                    if strict {
                        return Err(dir_err(
                            &d.span,
                            format!("unknown location directive '{other}'"),
                        ));
                    }
                }
            }
        } else if let Statement::Block(blk) = stmt
            && strict
        {
            return Err(dir_err(
                &blk.span,
                format!("unexpected block '{}' inside location", blk.name),
            ));
        }
    }

    Ok(loc)
}

fn parse_limit_req_binding(d: &DirectiveNode) -> Result<LimitReqBinding> {
    let mut zone = String::new();
    let mut burst = 0_u32;
    let mut nodelay = false;
    let mut dry_run = false;
    let mut status_code = 429_u16;

    for arg in &d.args {
        if let Some(z) = arg.strip_prefix("zone=") {
            zone = z.to_owned();
        } else if let Some(b) = arg.strip_prefix("burst=") {
            burst = b
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid limit_req burst"))?;
        } else if arg == "nodelay" {
            nodelay = true;
        } else if arg == "dry_run" {
            dry_run = true;
        } else if let Some(sc) = arg.strip_prefix("status=") {
            status_code = sc
                .parse()
                .map_err(|_| dir_err(&d.span, "invalid limit_req status"))?;
        }
    }
    if zone.is_empty() {
        return Err(dir_err(&d.span, "limit_req requires zone=NAME"));
    }
    Ok(LimitReqBinding {
        zone,
        burst,
        nodelay,
        dry_run,
        status_code,
    })
}

fn parse_limit_conn_binding(d: &DirectiveNode) -> Result<LimitConnBinding> {
    expect_min_args(d, 2)?;
    let zone = d.args[0].clone();
    let max_conns: u32 = d.args[1]
        .parse()
        .map_err(|_| dir_err(&d.span, "invalid limit_conn count"))?;
    let dry_run = d.args.iter().any(|a| a == "dry_run");
    Ok(LimitConnBinding {
        zone,
        max_conns,
        dry_run,
        status_code: 503,
    })
}

fn parse_add_header(d: &DirectiveNode) -> Result<AddHeaderConfig> {
    expect_min_args(d, 2)?;
    let always = d.args.get(2).is_some_and(|a| a == "always");
    Ok(AddHeaderConfig {
        name: d.args[0].clone(),
        value_template: d.args[1].clone(),
        always,
    })
}

fn parse_rewrite_rule(d: &DirectiveNode) -> Result<RewriteRule> {
    expect_min_args(d, 2)?;
    let flag = match d.args.get(2).map(String::as_str) {
        Some("last") => RewriteFlag::Last,
        Some("break") => RewriteFlag::Break,
        Some("redirect") => RewriteFlag::Redirect,
        Some("permanent") => RewriteFlag::Permanent,
        None => RewriteFlag::None,
        Some(other) => {
            return Err(dir_err(&d.span, format!("unknown rewrite flag '{other}'")));
        }
    };
    Ok(RewriteRule {
        regex: d.args[0].clone(),
        replacement: d.args[1].clone(),
        flag,
    })
}

fn parse_return_action(d: &DirectiveNode) -> Result<ReturnAction> {
    expect_min_args(d, 1)?;
    if let Ok(status) = d.args[0].parse::<u16>() {
        let body_or_url = if d.args.len() > 1 {
            Some(d.args[1..].join(" "))
        } else {
            None
        };
        Ok(ReturnAction {
            status,
            body_or_url,
        })
    } else {
        Ok(ReturnAction {
            status: 302,
            body_or_url: Some(d.args[0].clone()),
        })
    }
}

fn parse_outbound_proxy_protocol(span: &Span, val: &str) -> Result<OutboundProxyProtocol> {
    match val.to_ascii_lowercase().as_str() {
        "off" | "false" | "0" => Ok(OutboundProxyProtocol::Off),
        "on" | "v1" | "true" | "1" => Ok(OutboundProxyProtocol::V1),
        "v2" => Ok(OutboundProxyProtocol::V2),
        _ => Err(dir_err(
            span,
            format!("expected proxy_protocol on|off|v1|v2, got '{val}'"),
        )),
    }
}

fn compile_stream_block(
    b: &BlockNode,
    stream: &mut StreamConfig,
    http: &HttpConfig,
    strict: bool,
) -> Result<()> {
    let mut server_blocks: Vec<&BlockNode> = Vec::new();
    for stmt in &b.body {
        match stmt {
            Statement::Block(blk) => match blk.name.as_str() {
                "upstream" => {
                    let u = compile_upstream_block(
                        blk,
                        &http.default_circuit_breaker,
                        &http.default_outlier_detection,
                        strict,
                    )?;
                    stream.upstreams.insert(u.name.clone(), u);
                }
                "map" => {
                    let m = compile_map_block(blk)?;
                    for (k, v) in m.entries {
                        stream.sni_routes.insert(k, v);
                    }
                }
                "server" => {
                    server_blocks.push(blk);
                }
                other => {
                    if strict {
                        return Err(dir_err(
                            &blk.span,
                            format!("unknown stream block '{other}'"),
                        ));
                    }
                }
            },
            Statement::Directive(d) => {
                if strict {
                    return Err(dir_err(
                        &d.span,
                        format!("unknown stream directive '{}'", d.name),
                    ));
                }
            }
        }
    }
    for blk in server_blocks {
        stream.servers.push(compile_stream_server_block(
            blk,
            &stream.sni_routes,
            strict,
        )?);
    }
    Ok(())
}

fn compile_stream_server_block(
    b: &BlockNode,
    global_sni_routes: &HashMap<String, String>,
    strict: bool,
) -> Result<StreamServerConfig> {
    let mut srv = StreamServerConfig {
        listens: Vec::new(),
        status_zone: None,
        proxy_pass: String::new(),
        sni_map: global_sni_routes.clone(),
        ssl_preread: false,
        proxy_connect_timeout: Duration::from_secs(5),
        proxy_timeout: Duration::from_secs(600),
        proxy_buffer_size: 16 * 1024,
        proxy_protocol_outbound: OutboundProxyProtocol::Off,
        proxy_responses: None,
        access_rules: Vec::new(),
        limit_conn: None,
    };

    for stmt in &b.body {
        if let Statement::Directive(d) = stmt {
            match d.name.as_str() {
                "listen" => {
                    srv.listens.push(parse_listen_directive(d, false)?);
                }
                "status_zone" => {
                    expect_min_args(d, 1)?;
                    srv.status_zone = Some(d.args[0].clone());
                }
                "proxy_pass" => {
                    expect_min_args(d, 1)?;
                    srv.proxy_pass = d.args[0].clone();
                }
                "ssl_preread" => {
                    expect_min_args(d, 1)?;
                    srv.ssl_preread = parse_bool(&d.span, &d.args[0])?;
                }
                "proxy_connect_timeout" => {
                    expect_min_args(d, 1)?;
                    srv.proxy_connect_timeout = parse_duration(&d.args[0])?;
                }
                "proxy_timeout" => {
                    expect_min_args(d, 1)?;
                    srv.proxy_timeout = parse_duration(&d.args[0])?;
                }
                "proxy_buffer_size" => {
                    expect_min_args(d, 1)?;
                    srv.proxy_buffer_size = parse_size_bytes(&d.args[0])? as usize;
                }
                "proxy_protocol" => {
                    expect_min_args(d, 1)?;
                    srv.proxy_protocol_outbound =
                        parse_outbound_proxy_protocol(&d.span, &d.args[0])?;
                }
                "proxy_responses" => {
                    expect_min_args(d, 1)?;
                    srv.proxy_responses = Some(
                        d.args[0]
                            .parse()
                            .map_err(|_| dir_err(&d.span, "invalid proxy_responses"))?,
                    );
                }
                "allow" | "deny" => {
                    expect_min_args(d, 1)?;
                    let target =
                        AccessTarget::parse(&d.args[0]).map_err(|e| dir_err(&d.span, e))?;
                    srv.access_rules.push(AccessRule {
                        allow: d.name == "allow",
                        target,
                    });
                }
                "limit_conn" => {
                    srv.limit_conn = Some(parse_limit_conn_binding(d)?);
                }
                other => {
                    if strict {
                        return Err(dir_err(
                            &d.span,
                            format!("unknown stream server directive '{other}'"),
                        ));
                    }
                }
            }
        } else if let Statement::Block(blk) = stmt
            && strict
        {
            return Err(dir_err(
                &blk.span,
                format!("unexpected block '{}' inside stream server", blk.name),
            ));
        }
    }

    if srv.listens.is_empty() {
        return Err(dir_err(
            &b.span,
            "stream server block requires at least one 'listen' directive",
        ));
    }
    if srv.proxy_pass.is_empty() {
        return Err(dir_err(
            &b.span,
            "stream server block requires a 'proxy_pass' directive",
        ));
    }

    Ok(srv)
}

/// Cross-reference & regex compilation validator run on `servu -t` and before hot reloads.
fn validate_config(cfg: &ServuConfig) -> Result<()> {
    for m in cfg.http.health_matches.values() {
        if let Some(ref pat) = m.body_regex {
            Regex::new(pat).map_err(|e| {
                ServuError::ConfigValidation(format!(
                    "invalid health match '{}' body regex '{pat}': {e}",
                    m.name
                ))
            })?;
        }
    }

    for u in cfg.http.upstreams.values() {
        if u.servers.is_empty() && u.state_file.is_none() {
            return Err(ServuError::ConfigValidation(format!(
                "http upstream '{}' defines no servers and no state file",
                u.name
            )));
        }
    }

    for srv in &cfg.http.servers {
        if let Some(ref ret) = srv.return_action
            && !(100..=599).contains(&ret.status)
        {
            return Err(ServuError::ConfigValidation(format!(
                "invalid server return status code {}",
                ret.status
            )));
        }
        for &code in srv.error_pages.keys() {
            if !(300..=599).contains(&code) {
                return Err(ServuError::ConfigValidation(format!(
                    "invalid server error_page status code {code}"
                )));
            }
        }
        for name in &srv.server_names {
            if let Some(pat) = name.strip_prefix('~') {
                Regex::new(pat).map_err(|e| {
                    ServuError::ConfigValidation(format!("invalid server_name regex '{name}': {e}"))
                })?;
            }
        }

        for rw in &srv.rewrites {
            Regex::new(&rw.regex).map_err(|e| {
                ServuError::ConfigValidation(format!("invalid rewrite regex '{}': {e}", rw.regex))
            })?;
        }

        for loc in &srv.locations {
            if let Some(ref ret) = loc.return_action
                && !(100..=599).contains(&ret.status)
            {
                return Err(ServuError::ConfigValidation(format!(
                    "location '{}' has invalid return status code {}",
                    loc.pattern, ret.status
                )));
            }
            if matches!(
                loc.modifier,
                LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive
            ) {
                Regex::new(&loc.pattern).map_err(|e| {
                    ServuError::ConfigValidation(format!(
                        "invalid location regex '{}': {e}",
                        loc.pattern
                    ))
                })?;
            }

            for rw in &loc.rewrites {
                Regex::new(&rw.regex).map_err(|e| {
                    ServuError::ConfigValidation(format!(
                        "invalid rewrite regex '{}': {e}",
                        rw.regex
                    ))
                })?;
            }

            if let Some(ref cz) = loc.proxy_cache_zone
                && !cfg.http.cache_paths.contains_key(cz)
            {
                return Err(ServuError::ConfigValidation(format!(
                    "location '{}' references undefined proxy_cache zone '{cz}'",
                    loc.pattern
                )));
            }

            if let Some(ref lr) = loc.limit_req
                && !cfg.http.limit_req_zones.contains_key(&lr.zone)
            {
                return Err(ServuError::ConfigValidation(format!(
                    "location '{}' references undefined limit_req zone '{}'",
                    loc.pattern, lr.zone
                )));
            }

            if let Some(ref lc) = loc.limit_conn
                && !cfg.http.limit_conn_zones.contains_key(&lc.zone)
            {
                return Err(ServuError::ConfigValidation(format!(
                    "location '{}' references undefined limit_conn zone '{}'",
                    loc.pattern, lc.zone
                )));
            }
        }
    }

    for u in cfg.stream.upstreams.values() {
        if u.servers.is_empty() && u.state_file.is_none() {
            return Err(ServuError::ConfigValidation(format!(
                "stream upstream '{}' defines no servers and no state file",
                u.name
            )));
        }
    }

    for srv in &cfg.stream.servers {
        if let Some(ref lc) = srv.limit_conn
            && !cfg.http.limit_conn_zones.contains_key(&lc.zone)
        {
            return Err(ServuError::ConfigValidation(format!(
                "stream server references undefined limit_conn zone '{}'",
                lc.zone
            )));
        }
    }

    Ok(())
}
