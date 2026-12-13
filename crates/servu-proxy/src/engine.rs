//! Lock-free L7 HTTP/1.1, HTTP/2, HTTP/3, WebSocket, and gRPC request processing pipeline.

use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use flate2::Compression;
use flate2::write::GzEncoder;
use http::header::{HeaderName, HeaderValue};
use http::{HeaderMap, Method, Request, Response, StatusCode, Uri, Version, header};
use http_body_util::{BodyExt, Full};
use hyper::upgrade::OnUpgrade;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use rand::Rng;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use servu_api::{
    ApiContext, handle_angie_status, handle_haproxy_stats, handle_nginx_plus_api,
    handle_prometheus_metrics, handle_stub_status,
};
use servu_cache::{CacheLookup, CacheManager, CachedResponse, resolve_cache_ttl};
use servu_config::{
    AccessLogTarget, LocationConfig, OutboundProxyProtocol, RewriteFlag, ServerTokens, ServuConfig,
    SpecialHandler, StickyConfig,
};
use servu_core::net::evaluate_access_rules;
use servu_core::proxy_protocol::{encode_proxy_v1, encode_proxy_v2};
use servu_core::telemetry::TelemetryRegistry;
use servu_core::variables::{KeyValStore, RequestContext, generate_trace_ids};
use servu_security::{RateLimitDecision, SecurityManager, verify_basic_auth, verify_jwt_bearer};
use servu_upstream::{SelectionInput, UpstreamCluster, UpstreamManager};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

use crate::router::{CompiledHttpRouter, CompiledLocation, CompiledVirtualServer, apply_rewrite};
use crate::static_files::{StaticServeOutcome, serve_static_location};
use crate::tls::build_upstream_tls_client_config;

/// Lock-free hot-path runtime snapshot held inside `ArcSwap<ProxyRuntimeState>`.
#[derive(Debug)]
pub struct ProxyRuntimeState {
    pub config: Arc<ServuConfig>,
    pub router: CompiledHttpRouter,
    pub telemetry: Arc<TelemetryRegistry>,
    pub upstreams: Arc<UpstreamManager>,
    pub caches: Arc<CacheManager>,
    pub security: Arc<SecurityManager>,
    pub keyvals: Arc<KeyValStore>,
    pub http_pool: Client<HttpConnector, Full<Bytes>>,
    pub tls_client_noverify: Arc<ClientConfig>,
    pub tls_client_verify: Arc<ClientConfig>,
    pub access_loggers: Mutex<HashMap<PathBuf, Arc<Mutex<File>>>>,
}

impl ProxyRuntimeState {
    pub fn build(
        config: Arc<ServuConfig>,
        telemetry: Arc<TelemetryRegistry>,
        upstreams: Arc<UpstreamManager>,
        caches: Arc<CacheManager>,
        security: Arc<SecurityManager>,
        keyvals: Arc<KeyValStore>,
    ) -> Arc<Self> {
        for zone_name in config.http.keyval_zones.keys() {
            keyvals.ensure_zone(zone_name);
        }

        let mut connector = HttpConnector::new();
        connector.set_nodelay(config.http.tcp_nodelay);
        connector.set_connect_timeout(Some(config.http.timeout_connect));
        connector.enforce_http(false);

        let http_pool = Client::builder(TokioExecutor::new())
            .pool_idle_timeout(config.http.keepalive_timeout)
            .pool_max_idle_per_host(64)
            .build(connector);

        let router = CompiledHttpRouter::compile(&config.http);

        Arc::new(Self {
            config,
            router,
            telemetry,
            upstreams,
            caches,
            security,
            keyvals,
            http_pool,
            tls_client_noverify: build_upstream_tls_client_config(false),
            tls_client_verify: build_upstream_tls_client_config(true),
            access_loggers: Mutex::new(HashMap::new()),
        })
    }

    pub fn api_context(&self) -> ApiContext {
        ApiContext {
            config: Arc::clone(&self.config),
            telemetry: Arc::clone(&self.telemetry),
            upstreams: Arc::clone(&self.upstreams),
            caches: Arc::clone(&self.caches),
            security: Arc::clone(&self.security),
            keyvals: Arc::clone(&self.keyvals),
        }
    }

    /// Reopen all buffered access log handles (`SIGUSR1` / `servu -s reopen` for `logrotate`).
    pub fn reopen_logs(&self) {
        let mut map = self.access_loggers.lock();
        map.clear();
    }

    fn append_access_log(&self, path: &PathBuf, line: &str) {
        if path.as_os_str() == "/dev/null" {
            return;
        }
        let handle_opt = {
            let mut map = self.access_loggers.lock();
            if let Some(existing) = map.get(path) {
                Some(Arc::clone(existing))
            } else {
                if let Some(parent) = path.parent() {
                    let _ = std::fs::create_dir_all(parent);
                }
                OpenOptions::new()
                    .create(true)
                    .append(true)
                    .open(path)
                    .ok()
                    .map(|f| {
                        let arc = Arc::new(Mutex::new(f));
                        map.insert(path.clone(), Arc::clone(&arc));
                        arc
                    })
            }
        };
        if let Some(file_arc) = handle_opt {
            let mut f = file_arc.lock();
            let _ = f.write_all(line.as_bytes());
            let _ = f.write_all(b"\n");
        }
    }
}

/// Metadata characterizing an incoming client request across HTTP/1.1, HTTP/2, or HTTP/3.
#[derive(Debug)]
pub struct IncomingMeta {
    pub remote_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub is_tls: bool,
    pub ssl_protocol: Option<&'static str>,
    pub advertise_h3_port: Option<u16>,
    pub client_upgrade: Option<OnUpgrade>,
}

/// Process a unified HTTP request and return a full `Response<Bytes>`.
pub async fn process_http_request(
    state: Arc<ProxyRuntimeState>,
    method: Method,
    mut uri: Uri,
    version: Version,
    headers: HeaderMap,
    body: Bytes,
    mut meta: IncomingMeta,
) -> Response<Bytes> {
    let start_instant = Instant::now();
    state
        .telemetry
        .global
        .requests_total
        .fetch_add(1, Ordering::Relaxed);
    state
        .telemetry
        .global
        .requests_current
        .fetch_add(1, Ordering::Relaxed);

    if state.config.http.merge_slashes && uri.path().contains("//") {
        let collapsed = collapse_slashes(uri.path());
        let pq = match uri.query() {
            Some(q) => format!("{collapsed}?{q}"),
            None => collapsed,
        };
        if let Ok(new_uri) = pq.parse::<Uri>() {
            uri = new_uri;
        }
    }

    let host_header = headers
        .get(header::HOST)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");

    let Some(vhost) = state
        .router
        .select_vhost(meta.local_addr.port(), host_header)
    else {
        state
            .telemetry
            .global
            .requests_current
            .fetch_sub(1, Ordering::Relaxed);
        return build_error_page(StatusCode::NOT_FOUND, &state.config.http.server_tokens);
    };

    let incoming_req_id = if state.config.http.preserve_external_request_id {
        headers.get("x-request-id").and_then(|v| v.to_str().ok())
    } else {
        None
    };
    let incoming_tp = headers.get("traceparent").and_then(|v| v.to_str().ok());
    let (request_id, traceparent) = generate_trace_ids(incoming_req_id, incoming_tp);

    let server_name = vhost
        .config
        .server_names
        .first()
        .cloned()
        .unwrap_or_else(|| "_".into());

    let req_bytes_approx = (body.len() + uri.path().len() + headers.len() * 32) as u64;

    let mut ctx = RequestContext {
        request_id,
        traceparent,
        remote_addr: meta.remote_addr,
        local_addr: meta.local_addr,
        scheme: if meta.is_tls { "https" } else { "http" },
        server_name: server_name.clone(),
        method: method.clone(),
        uri: uri.clone(),
        version,
        headers: headers.clone(),
        ssl_protocol: meta.ssl_protocol,
        ssl_cipher: None,
        status: 200,
        body_bytes_sent: 0,
        request_length: req_bytes_approx,
        request_time_secs: 0.0,
        upstream_addr: None,
        upstream_status: None,
        upstream_response_time_secs: None,
        cache_status: None,
        custom_vars: HashMap::new(),
    };

    // Evaluate dynamic `geo`, `map`, `split_clients`, `keyval`, and server `set` variables
    state.router.evaluate_dynamic_variables(&mut ctx);
    for kv in &state.config.http.keyval_bindings {
        let lookup_key = ctx.interpolate(&kv.key_template);
        if let Some(val) = state.keyvals.get(&kv.zone, &lookup_key) {
            ctx.custom_vars.insert(kv.target_var.clone(), val);
        }
    }
    for (k, tmpl) in &vhost.config.set_vars {
        let val = ctx.interpolate(tmpl);
        ctx.custom_vars.insert(k.clone(), val);
    }

    // Track `status_zone` at server level
    let srv_zone_name = vhost
        .config
        .status_zone
        .as_deref()
        .unwrap_or(server_name.as_str());
    let srv_zone = state.telemetry.server_zone(srv_zone_name);
    srv_zone.on_request_start(req_bytes_approx);

    let mut loc_zone_tracker = None;
    let mut response = execute_vhost_pipeline(
        &state,
        vhost,
        &mut ctx,
        &body,
        &mut meta,
        &mut loc_zone_tracker,
    )
    .await;

    // Apply `error_page` custom mapping if configured and status >= 400
    let status_u16 = response.status().as_u16();
    if status_u16 >= 400
        && let Some(err_target) = vhost.config.error_pages.get(&status_u16)
    {
        if err_target.starts_with("http://") || err_target.starts_with("https://") {
            response = Response::builder()
                .status(StatusCode::FOUND)
                .header(header::LOCATION, err_target.as_str())
                .body(Bytes::new())
                .expect("302 error_page");
        } else if let Some(named_loc) = vhost
            .match_named_location(err_target)
            .or_else(|| vhost.match_location(err_target, true))
        {
            let orig_status = response.status();
            let mut fallback_resp =
                execute_location(&state, vhost, named_loc, &mut ctx, &body, &mut meta, 1).await;
            if !err_target.starts_with('@') {
                *fallback_resp.status_mut() = orig_status;
            }
            response = fallback_resp;
        }
    }

    // Apply `Server` header (`server_tokens`) & HTTP/3 `Alt-Svc` & `X-Request-ID`
    finalize_common_headers(&state, &ctx, meta.advertise_h3_port, &mut response);

    // Optional pure-Rust Gzip compression (`gzip on;`)
    maybe_gzip_compress(&state, &headers, &method, &mut response);

    let final_status = response.status().as_u16();
    let sent_bytes = response.body().len() as u64;
    ctx.status = final_status;
    ctx.body_bytes_sent = sent_bytes;
    ctx.request_time_secs = start_instant.elapsed().as_secs_f64();

    srv_zone.on_request_finish(final_status, sent_bytes);
    if let Some(lz) = loc_zone_tracker {
        lz.on_request_finish(final_status, sent_bytes);
    }

    // Emit formatted access log line
    let log_target = vhost
        .config
        .access_log
        .as_ref()
        .unwrap_or(&state.config.http.access_log);
    if let AccessLogTarget::File { path, format_name } = log_target {
        let template = state
            .config
            .http
            .log_formats
            .get(format_name)
            .map(|f| f.template.as_str())
            .unwrap_or("$remote_addr - - [$time_local] \"$request\" $status $body_bytes_sent");
        let rendered = ctx.interpolate(template);
        state.append_access_log(path, &rendered);
    }

    state
        .telemetry
        .global
        .requests_current
        .fetch_sub(1, Ordering::Relaxed);

    response
}

async fn execute_vhost_pipeline(
    state: &Arc<ProxyRuntimeState>,
    vhost: &CompiledVirtualServer,
    ctx: &mut RequestContext,
    body: &Bytes,
    meta: &mut IncomingMeta,
    loc_zone_out: &mut Option<Arc<servu_core::telemetry::HttpZoneStats>>,
) -> Response<Bytes> {
    // 1. Server-level `return`
    if let Some(ref ret) = vhost.config.return_action {
        return render_return_action(ret, ctx);
    }

    // 2. Server-level `rewrite` rules
    let mut current_path = ctx.uri.path().to_owned();
    for rw in &vhost.rewrites {
        if let Some(target) = apply_rewrite(rw, &current_path, ctx) {
            match rw.flag {
                RewriteFlag::Redirect => return redirect_response(StatusCode::FOUND, &target),
                RewriteFlag::Permanent => {
                    return redirect_response(StatusCode::MOVED_PERMANENTLY, &target);
                }
                RewriteFlag::Break => {
                    update_ctx_uri(ctx, &target);
                    break;
                }
                RewriteFlag::Last | RewriteFlag::None => {
                    update_ctx_uri(ctx, &target);
                    current_path = ctx.uri.path().to_owned();
                }
            }
        }
    }

    // 3. ACME HTTP-01 challenge responder (`/.well-known/acme-challenge/<token>`)
    if let Some(token) = ctx.uri.path().strip_prefix("/.well-known/acme-challenge/")
        && !token.contains('/')
        && let Some(ref acme_name) = vhost.config.acme_client
        && let Some(acme_cfg) = state.config.http.acme_clients.get(acme_name)
    {
        let token_file = acme_cfg.state_path.join("challenges").join(token);
        if let Ok(key_auth) = tokio::fs::read(token_file).await {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(Bytes::from(key_auth))
                .expect("acme response");
        }
    }

    // 4. Match `location` (with up to 8 internal redirect hops for `rewrite ... last` & `try_files`)
    for depth in 0..8 {
        let path_now = ctx.uri.path().to_owned();
        let loc_opt = if path_now.starts_with('@') {
            vhost.match_named_location(&path_now)
        } else {
            vhost.match_location(&path_now, depth > 0)
        };
        let Some(loc) = loc_opt else {
            return build_error_page(StatusCode::NOT_FOUND, &state.config.http.server_tokens);
        };

        if depth == 0
            && let Some(ref lz_name) = loc.config.status_zone
        {
            let lz = state.telemetry.location_zone(lz_name);
            lz.on_request_start(ctx.request_length);
            *loc_zone_out = Some(lz);
        }

        // Location-level `set` variables
        for (k, tmpl) in &loc.config.set_vars {
            let v = ctx.interpolate(tmpl);
            ctx.custom_vars.insert(k.clone(), v);
        }

        // Location-level `rewrite` rules
        let mut restart_routing = false;
        for rw in &loc.rewrites {
            let p = ctx.uri.path().to_owned();
            if let Some(target) = apply_rewrite(rw, &p, ctx) {
                match rw.flag {
                    RewriteFlag::Redirect => return redirect_response(StatusCode::FOUND, &target),
                    RewriteFlag::Permanent => {
                        return redirect_response(StatusCode::MOVED_PERMANENTLY, &target);
                    }
                    RewriteFlag::Last => {
                        update_ctx_uri(ctx, &target);
                        restart_routing = true;
                        break;
                    }
                    RewriteFlag::Break | RewriteFlag::None => {
                        update_ctx_uri(ctx, &target);
                        if rw.flag == RewriteFlag::Break {
                            break;
                        }
                    }
                }
            }
        }
        if restart_routing {
            continue;
        }

        return execute_location(state, vhost, loc, ctx, body, meta, depth).await;
    }

    build_error_page(
        StatusCode::INTERNAL_SERVER_ERROR,
        &state.config.http.server_tokens,
    )
}

fn execute_location<'a>(
    state: &'a Arc<ProxyRuntimeState>,
    vhost: &'a CompiledVirtualServer,
    loc: &'a CompiledLocation,
    ctx: &'a mut RequestContext,
    body: &'a Bytes,
    meta: &'a mut IncomingMeta,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<Bytes>> + Send + 'a>> {
    Box::pin(async move {
        let cfg = &loc.config;

        // 1. Body size check (`client_max_body_size`)
        let max_body = cfg
            .client_max_body_size
            .unwrap_or(state.config.http.client_max_body_size);
        if max_body > 0 && (body.len() as u64) > max_body {
            return build_error_page(
                StatusCode::PAYLOAD_TOO_LARGE,
                &state.config.http.server_tokens,
            );
        }

        // 2. CORS preflight & response headers (`cors_allow_origin`)
        if ctx.method == Method::OPTIONS
            && let Some(ref origin) = cfg.cors_allow_origin
        {
            let mut resp = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin.as_str())
                .header(
                    header::ACCESS_CONTROL_ALLOW_METHODS,
                    cfg.cors_allow_methods
                        .as_deref()
                        .unwrap_or("GET, POST, PUT, PATCH, DELETE, OPTIONS"),
                )
                .header(
                    header::ACCESS_CONTROL_ALLOW_HEADERS,
                    cfg.cors_allow_headers
                        .as_deref()
                        .unwrap_or("Authorization, Content-Type, X-Request-ID, traceparent"),
                );
            if let Some(max_age) = cfg.cors_max_age {
                resp = resp.header(header::ACCESS_CONTROL_MAX_AGE, max_age.to_string());
            }
            return resp.body(Bytes::new()).expect("cors options");
        }

        // 3. IP/CIDR Access Control (`allow` / `deny`)
        if !cfg.access_rules.is_empty()
            && !evaluate_access_rules(&cfg.access_rules, ctx.remote_addr.ip())
        {
            return build_error_page(StatusCode::FORBIDDEN, &state.config.http.server_tokens);
        }

        // 4. Edge WAF inspection (`waf on;`)
        if cfg.waf_enabled.unwrap_or(false) {
            let pq = ctx
                .uri
                .path_and_query()
                .map(|p| p.as_str())
                .unwrap_or(ctx.uri.path());
            let ua = ctx
                .headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok());
            if let Some(rule_hit) = state.security.waf.inspect(pq, ua) {
                tracing::warn!(
                    rule = rule_hit,
                    remote = %ctx.remote_addr,
                    uri = pq,
                    "Edge WAF signature triggered"
                );
                if cfg.waf_block_mode.unwrap_or(true) {
                    let mut resp =
                        build_error_page(StatusCode::FORBIDDEN, &state.config.http.server_tokens);
                    if let Ok(hv) = HeaderValue::from_str(rule_hit) {
                        resp.headers_mut()
                            .insert(HeaderName::from_static("x-servu-waf-rule"), hv);
                    }
                    return resp;
                }
            }
        }

        // 5. HTTP Basic Auth (`auth_basic`)
        if let (Some(realm), Some(user_file)) = (&cfg.auth_basic_realm, &cfg.auth_basic_user_file) {
            let auth_hdr = ctx
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !verify_basic_auth(auth_hdr, user_file) {
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(header::WWW_AUTHENTICATE, format!("Basic realm=\"{realm}\""))
                    .body(Bytes::from_static(b"401 Authorization Required\n"))
                    .expect("401 basic");
            }
        }

        // 6. NGINX Plus JWT Auth (`auth_jwt`)
        if let Some(ref realm) = cfg.auth_jwt_realm {
            let secret_bytes = if let Some(ref s) = cfg.auth_jwt_secret {
                Some(s.as_bytes().to_vec())
            } else if let Some(ref kf) = cfg.auth_jwt_key_file {
                std::fs::read(kf)
                    .map(|v| {
                        let trimmed = String::from_utf8_lossy(&v).trim().to_owned();
                        trimmed.into_bytes()
                    })
                    .ok()
            } else {
                None
            };

            let auth_hdr = ctx
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            let verified = secret_bytes
                .as_deref()
                .and_then(|sec| verify_jwt_bearer(auth_hdr, sec));

            match verified {
                Some(claims) => {
                    if let Some(sub) = claims.sub {
                        ctx.custom_vars.insert("jwt_claim_sub".into(), sub);
                    }
                    if let Some(iss) = claims.iss {
                        ctx.custom_vars.insert("jwt_claim_iss".into(), iss);
                    }
                }
                None => {
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(
                            header::WWW_AUTHENTICATE,
                            format!("Bearer realm=\"{realm}\""),
                        )
                        .body(Bytes::from_static(b"401 Unauthorized (Invalid JWT)\n"))
                        .expect("401 jwt");
                }
            }
        }

        // 7. Concurrency Limit (`limit_conn`)
        let _conn_guard = if let Some(ref lc) = cfg.limit_conn {
            if let Some(zone) = state.security.conn_zones.get(&lc.zone) {
                let key = ctx.interpolate(&zone.config.key_template);
                match zone.try_acquire(&key, lc.max_conns, lc.dry_run) {
                    Some(g) => Some(g),
                    None => {
                        let code = StatusCode::from_u16(lc.status_code)
                            .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                        return build_error_page(code, &state.config.http.server_tokens);
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        // 8. GCRA Rate Limit (`limit_req`)
        if let Some(ref lr) = cfg.limit_req
            && let Some(zone) = state.security.rate_zones.get(&lr.zone)
        {
            let key = ctx.interpolate(&zone.config.key_template);
            match zone.check(&key, lr.burst, lr.nodelay, lr.dry_run) {
                RateLimitDecision::Allowed => {}
                RateLimitDecision::Delayed(wait) => {
                    tokio::time::sleep(wait).await;
                }
                RateLimitDecision::Rejected => {
                    let code = StatusCode::from_u16(lr.status_code)
                        .unwrap_or(StatusCode::TOO_MANY_REQUESTS);
                    return build_error_page(code, &state.config.http.server_tokens);
                }
            }
        }

        // 9. Location `return`
        if let Some(ref ret) = cfg.return_action {
            let mut resp = render_return_action(ret, ctx);
            apply_location_headers(cfg, ctx, &mut resp);
            return resp;
        }

        // 10. Built-in Special Handlers (`status;`, `api;`, `prometheus;`, `haproxy_stats;`, `stub_status;`, `tarpit;`)
        if let Some(ref special) = cfg.special_handler {
            let api_ctx = state.api_context();
            let mut resp = match special {
                SpecialHandler::AngieStatus => {
                    handle_angie_status(&api_ctx, &cfg.pattern, ctx.uri.path())
                }
                SpecialHandler::NginxPlusApi { write } => handle_nginx_plus_api(
                    &api_ctx,
                    &cfg.pattern,
                    &ctx.method,
                    ctx.uri.path(),
                    body,
                    *write,
                ),
                SpecialHandler::PrometheusMetrics => handle_prometheus_metrics(&api_ctx),
                SpecialHandler::HaproxyStats => handle_haproxy_stats(&api_ctx, ctx.uri.query()),
                SpecialHandler::StubStatus => handle_stub_status(&api_ctx),
                SpecialHandler::HealthEndpoint => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Bytes::from_static(b"{\"status\":\"healthy\"}\n"))
                    .expect("health"),
                SpecialHandler::Tarpit { delay, status } => {
                    tokio::time::sleep(*delay).await;
                    let sc =
                        StatusCode::from_u16(*status).unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
                    build_error_page(sc, &state.config.http.server_tokens)
                }
            };
            apply_location_headers(cfg, ctx, &mut resp);
            return resp;
        }

        // 11. Envoy Fault Injection (`fault_delay_*`, `fault_abort_*`)
        if cfg.fault_delay_percent > 0.0
            && !cfg.fault_delay_duration.is_zero()
            && rand::thread_rng().gen_range(0.0..100.0) < cfg.fault_delay_percent
        {
            tokio::time::sleep(cfg.fault_delay_duration).await;
        }
        if cfg.fault_abort_percent > 0.0
            && rand::thread_rng().gen_range(0.0..100.0) < cfg.fault_abort_percent
        {
            let sc = StatusCode::from_u16(cfg.fault_abort_status)
                .unwrap_or(StatusCode::SERVICE_UNAVAILABLE);
            let mut resp = build_error_page(sc, &state.config.http.server_tokens);
            resp.headers_mut().insert(
                HeaderName::from_static("x-envoy-fault-injected"),
                HeaderValue::from_static("true"),
            );
            apply_location_headers(cfg, ctx, &mut resp);
            return resp;
        }

        // 12. Reverse Proxy / gRPC Proxy (`proxy_pass` / `grpc_pass`)
        if let Some(target_pass) = cfg.proxy_pass.as_ref().or(cfg.grpc_pass.as_ref()) {
            let is_grpc = cfg.grpc_pass.is_some();
            let mut resp =
                execute_reverse_proxy(state, cfg, target_pass, is_grpc, ctx, body, meta).await;

            // Record HAProxy Stick Table stats if enabled (`stick_on`)
            if let Some(ref st_name) = cfg.stick_table_track
                && let Some(st) = state.security.stick_tables.get(st_name)
            {
                st.record(
                    &ctx.remote_addr.ip().to_string(),
                    resp.status().as_u16(),
                    ctx.request_length,
                    resp.body().len() as u64,
                );
            }

            apply_location_headers(cfg, ctx, &mut resp);
            return resp;
        }

        // 13. Static File Server (`root`, `alias`, `try_files`, `autoindex`)
        match serve_static_location(
            &ctx.method,
            ctx.uri.path(),
            &ctx.headers,
            cfg,
            vhost.config.auto_redirect,
            &state.config.http.mime_types,
            &state.config.http.default_type,
        )
        .await
        {
            StaticServeOutcome::Response(mut resp) => {
                apply_location_headers(cfg, ctx, &mut resp);
                resp
            }
            StaticServeOutcome::InternalRedirect(new_target) if depth < 7 => {
                update_ctx_uri(ctx, &new_target);
                let next_loc = if new_target.starts_with('@') {
                    vhost.match_named_location(&new_target)
                } else {
                    vhost.match_location(ctx.uri.path(), true)
                };
                if let Some(nl) = next_loc {
                    execute_location(state, vhost, nl, ctx, body, meta, depth + 1).await
                } else {
                    build_error_page(StatusCode::NOT_FOUND, &state.config.http.server_tokens)
                }
            }
            _ => build_error_page(StatusCode::NOT_FOUND, &state.config.http.server_tokens),
        }
    })
}

#[derive(Debug, Clone)]
struct ParsedPassTarget {
    is_tls: bool,
    force_http2: bool,
    cluster_or_host: String,
    uri_replacement_prefix: Option<String>,
}

fn parse_pass_target(raw: &str, is_grpc: bool) -> ParsedPassTarget {
    let (is_tls, force_http2, rest) = if let Some(r) = raw.strip_prefix("https://") {
        (true, is_grpc, r)
    } else if let Some(r) = raw.strip_prefix("http://") {
        (false, is_grpc, r)
    } else if let Some(r) = raw.strip_prefix("grpcs://") {
        (true, true, r)
    } else if let Some(r) = raw.strip_prefix("grpc://") {
        (false, true, r)
    } else {
        (false, is_grpc, raw)
    };

    if let Some(slash_idx) = rest.find('/') {
        ParsedPassTarget {
            is_tls,
            force_http2,
            cluster_or_host: rest[..slash_idx].to_owned(),
            uri_replacement_prefix: Some(rest[slash_idx..].to_owned()),
        }
    } else {
        ParsedPassTarget {
            is_tls,
            force_http2,
            cluster_or_host: rest.to_owned(),
            uri_replacement_prefix: None,
        }
    }
}

async fn execute_reverse_proxy(
    state: &Arc<ProxyRuntimeState>,
    loc: &LocationConfig,
    raw_pass: &str,
    is_grpc: bool,
    ctx: &mut RequestContext,
    body: &Bytes,
    meta: &mut IncomingMeta,
) -> Response<Bytes> {
    let interpolated_pass = ctx.interpolate(raw_pass);
    let target = parse_pass_target(&interpolated_pass, is_grpc);
    ctx.custom_vars
        .insert("proxy_host".into(), target.cluster_or_host.clone());

    // Envoy Fire-and-Forget Traffic Mirroring / Shadowing (`mirror`)
    if let Some(ref mirror_target) = loc.mirror_uri
        && !mirror_target.is_empty()
        && rand::thread_rng().gen_range(0.0..100.0) < loc.shadow_sample_percent
    {
        let shadow_state = Arc::clone(state);
        let shadow_url = ctx.interpolate(mirror_target);
        let shadow_method = ctx.method.clone();
        let shadow_headers = ctx.headers.clone();
        let shadow_body = if loc.mirror_request_body {
            body.clone()
        } else {
            Bytes::new()
        };
        let shadow_pq = ctx
            .uri
            .path_and_query()
            .map(|p| p.as_str().to_owned())
            .unwrap_or_else(|| ctx.uri.path().to_owned());
        tokio::spawn(async move {
            dispatch_shadow_mirror(
                shadow_state,
                &shadow_url,
                shadow_method,
                &shadow_pq,
                shadow_headers,
                shadow_body,
            )
            .await;
        });
    }

    // Check Response Cache (`proxy_cache`) & NGINX+ `PURGE`
    let cache_zone = loc
        .proxy_cache_zone
        .as_deref()
        .and_then(|zn| state.caches.zone(zn));

    if let Some(ref cz) = cache_zone {
        let cache_key = ctx.interpolate(&loc.proxy_cache_key);

        if loc.proxy_cache_purge && ctx.method.as_str().eq_ignore_ascii_case("PURGE") {
            let purged = cz.purge(&cache_key);
            let status = if purged > 0 {
                StatusCode::OK
            } else {
                StatusCode::NOT_FOUND
            };
            return Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Bytes::from(format!(
                    "{{\"purged\":{purged},\"key\":\"{cache_key}\"}}\n"
                )))
                .expect("purge response");
        }

        let bypass = loc.proxy_cache_bypass_vars.iter().any(|v| {
            let val = ctx.interpolate(v);
            !val.is_empty() && val != "0"
        });
        let method_cacheable = loc
            .proxy_cache_methods
            .iter()
            .any(|m| m.eq_ignore_ascii_case(ctx.method.as_str()));

        if bypass {
            cz.stats.bypass.fetch_add(1, Ordering::Relaxed);
            ctx.cache_status = Some("BYPASS");
        } else if method_cacheable {
            match cz
                .lookup(
                    &cache_key,
                    loc.proxy_cache_lock,
                    loc.proxy_cache_lock_timeout,
                )
                .await
            {
                CacheLookup::Hit(cached) => {
                    ctx.cache_status = Some("HIT");
                    return build_response_from_cache(&cached, "HIT");
                }
                CacheLookup::Miss {
                    stale_candidate,
                    lock_owner,
                } => {
                    ctx.cache_status = Some(if stale_candidate.is_some() {
                        "EXPIRED"
                    } else {
                        "MISS"
                    });
                    let upstream_resp =
                        forward_to_upstream_with_retries(state, loc, &target, ctx, body, meta)
                            .await;

                    match upstream_resp {
                        Ok(mut resp) => {
                            let no_cache = loc.proxy_no_cache_vars.iter().any(|v| {
                                let val = ctx.interpolate(v);
                                !val.is_empty() && val != "0"
                            });
                            let cc_hdr = resp
                                .headers()
                                .get(header::CACHE_CONTROL)
                                .and_then(|v| v.to_str().ok());
                            if !no_cache
                                && let Some(ttl) = resolve_cache_ttl(
                                    resp.status().as_u16(),
                                    cc_hdr,
                                    &loc.proxy_cache_valid,
                                )
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or(Duration::ZERO)
                                    .as_millis() as u64;
                                let headers_vec: Vec<(String, String)> = resp
                                    .headers()
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        v.to_str()
                                            .ok()
                                            .map(|vs| (k.as_str().to_owned(), vs.to_owned()))
                                    })
                                    .collect();
                                cz.put(CachedResponse {
                                    key: cache_key,
                                    status: resp.status().as_u16(),
                                    headers: headers_vec,
                                    body: resp.body().clone(),
                                    etag: resp
                                        .headers()
                                        .get(header::ETAG)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    last_modified: resp
                                        .headers()
                                        .get(header::LAST_MODIFIED)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    created_ms: now,
                                    expires_ms: now + (ttl.as_millis() as u64),
                                });
                            }
                            drop(lock_owner);
                            resp.headers_mut().insert(
                                HeaderName::from_static("x-cache-status"),
                                HeaderValue::from_static(ctx.cache_status.unwrap_or("MISS")),
                            );
                            return resp;
                        }
                        Err(err_status) => {
                            drop(lock_owner);
                            if let Some(stale) = stale_candidate
                                && should_serve_stale(err_status, &loc.proxy_cache_use_stale)
                            {
                                cz.stats.stale.fetch_add(1, Ordering::Relaxed);
                                ctx.cache_status = Some("STALE");
                                return build_response_from_cache(&stale, "STALE");
                            }
                            return build_error_page(err_status, &state.config.http.server_tokens);
                        }
                    }
                }
            }
        }
    }

    match forward_to_upstream_with_retries(state, loc, &target, ctx, body, meta).await {
        Ok(mut resp) => {
            if let Some(cs) = ctx.cache_status
                && let Ok(hv) = HeaderValue::from_str(cs)
            {
                resp.headers_mut()
                    .insert(HeaderName::from_static("x-cache-status"), hv);
            }
            resp
        }
        Err(err_status) => build_error_page(err_status, &state.config.http.server_tokens),
    }
}

fn should_serve_stale(err_status: StatusCode, allow_list: &[String]) -> bool {
    for cond in allow_list {
        match cond.as_str() {
            "error" if err_status == StatusCode::BAD_GATEWAY => return true,
            "timeout" if err_status == StatusCode::GATEWAY_TIMEOUT => return true,
            "http_500" if err_status == StatusCode::INTERNAL_SERVER_ERROR => return true,
            "http_502" if err_status == StatusCode::BAD_GATEWAY => return true,
            "http_503" if err_status == StatusCode::SERVICE_UNAVAILABLE => return true,
            "http_504" if err_status == StatusCode::GATEWAY_TIMEOUT => return true,
            _ => {}
        }
    }
    false
}

fn build_response_from_cache(cached: &CachedResponse, label: &'static str) -> Response<Bytes> {
    let mut builder =
        Response::builder().status(StatusCode::from_u16(cached.status).unwrap_or(StatusCode::OK));
    for (k, v) in &cached.headers {
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(k.as_bytes()),
            HeaderValue::from_str(v),
        ) {
            builder = builder.header(hn, hv);
        }
    }
    builder = builder.header(
        HeaderName::from_static("x-cache-status"),
        HeaderValue::from_static(label),
    );
    builder.body(cached.body.clone()).expect("cached response")
}

async fn forward_to_upstream_with_retries(
    state: &Arc<ProxyRuntimeState>,
    loc: &LocationConfig,
    target: &ParsedPassTarget,
    ctx: &mut RequestContext,
    body: &Bytes,
    meta: &mut IncomingMeta,
) -> std::result::Result<Response<Bytes>, StatusCode> {
    let upstream_path_and_query = build_upstream_uri(loc, target, &ctx.uri);
    let cluster_opt = state.upstreams.get_http(&target.cluster_or_host);

    // Direct single-host `proxy_pass http://127.0.0.1:9000` (not referencing a named `upstream {}`)
    let Some(cluster) = cluster_opt else {
        let t0 = Instant::now();
        return match send_single_backend_request(
            state,
            loc,
            target,
            &target.cluster_or_host,
            &upstream_path_and_query,
            ctx,
            body,
            meta.client_upgrade.take(),
        )
        .await
        {
            Ok(resp) => {
                ctx.upstream_addr = Some(target.cluster_or_host.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                Ok(resp)
            }
            Err(sc) => Err(sc),
        };
    };

    // Named `upstream` cluster with Load Balancing, Sticky Affinity, Retries, and Envoy Hedging!
    let sticky_token = extract_sticky_token(&cluster, ctx);
    let hash_key = match &cluster.method {
        servu_config::LoadBalanceMethod::Hash { key_template, .. } => {
            Some(ctx.interpolate(key_template))
        }
        _ => None,
    };

    let is_upgrade = is_websocket_upgrade(&ctx.headers);

    // Envoy Hedged Requests (`hedged_requests on;`) for idempotent non-upgrade requests
    if loc.hedged_requests && !is_upgrade && matches!(ctx.method, Method::GET | Method::HEAD) {
        return execute_hedged_cluster_request(
            state,
            loc,
            target,
            &cluster,
            &upstream_path_and_query,
            sticky_token.as_deref(),
            hash_key.as_deref(),
            ctx,
            body,
        )
        .await;
    }

    let max_tries = loc.proxy_next_upstream_tries.max(1);
    let mut excluded_ids: Vec<u64> = Vec::with_capacity(max_tries);
    let overall_start = Instant::now();
    let mut last_err = StatusCode::BAD_GATEWAY;

    for attempt in 0..max_tries {
        if attempt > 0 {
            if !loc.proxy_next_upstream_timeout.is_zero()
                && overall_start.elapsed() >= loc.proxy_next_upstream_timeout
            {
                break;
            }
            if !cluster.try_acquire_retry_slot() {
                break;
            }
            // Jittered exponential backoff (`retry_backoff_base` .. `retry_backoff_max`)
            let base_ms = loc.retry_backoff_base.as_millis() as u64;
            if base_ms > 0 {
                let cap_ms = loc.retry_backoff_max.as_millis().max(u128::from(base_ms)) as u64;
                let max_sleep = base_ms.saturating_mul(1_u64 << attempt.min(5)).min(cap_ms);
                let jittered = rand::thread_rng().gen_range(0..=max_sleep);
                tokio::time::sleep(Duration::from_millis(jittered)).await;
            }
        }

        let lease_res = cluster
            .acquire_peer(SelectionInput {
                client_ip: Some(ctx.remote_addr.ip()),
                hash_key: hash_key.as_deref(),
                sticky_token: sticky_token.as_deref(),
                excluded_peer_ids: &excluded_ids,
            })
            .await;

        let lease = match lease_res {
            Ok(l) => l,
            Err(servu_core::ServuError::CircuitBreakerOpen(_)) => {
                if attempt > 0 {
                    cluster.release_retry_slot();
                }
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            Err(_) => {
                if attempt > 0 {
                    cluster.release_retry_slot();
                }
                return Err(last_err);
            }
        };

        excluded_ids.push(lease.peer.id);
        let peer_addr = lease.peer.address.clone();
        let attempt_t0 = Instant::now();
        let upgrade_handle = if attempt == 0 && is_upgrade {
            meta.client_upgrade.take()
        } else {
            None
        };

        let result = send_single_backend_request(
            state,
            loc,
            target,
            &peer_addr,
            &upstream_path_and_query,
            ctx,
            body,
            upgrade_handle,
        )
        .await;

        if attempt > 0 {
            cluster.release_retry_slot();
        }

        let elapsed = attempt_t0.elapsed();
        match result {
            Ok(mut resp) => {
                let code = resp.status().as_u16();
                cluster.record_outcome(
                    &lease.peer,
                    Some(code),
                    elapsed,
                    body.len() as u64,
                    resp.body().len() as u64,
                    false,
                );
                ctx.upstream_addr = Some(peer_addr);
                ctx.upstream_status = Some(code);
                ctx.upstream_response_time_secs = Some(elapsed.as_secs_f64());

                if attempt + 1 < max_tries
                    && should_retry_status(code, &ctx.method, &loc.proxy_next_upstream)
                {
                    last_err = resp.status();
                    continue;
                }

                if let Some(ref set_cookie) = lease.set_sticky_cookie
                    && let Ok(hv) = HeaderValue::from_str(set_cookie)
                {
                    resp.headers_mut().append(header::SET_COOKIE, hv);
                }
                return Ok(resp);
            }
            Err(err_sc) => {
                cluster.record_outcome(&lease.peer, None, elapsed, body.len() as u64, 0, true);
                last_err = err_sc;
                if !should_retry_transport(err_sc, &ctx.method, &loc.proxy_next_upstream) {
                    return Err(err_sc);
                }
            }
        }
    }

    Err(last_err)
}

#[allow(clippy::too_many_arguments)]
async fn execute_hedged_cluster_request(
    state: &Arc<ProxyRuntimeState>,
    loc: &LocationConfig,
    target: &ParsedPassTarget,
    cluster: &Arc<UpstreamCluster>,
    upstream_pq: &str,
    sticky_token: Option<&str>,
    hash_key: Option<&str>,
    ctx: &mut RequestContext,
    body: &Bytes,
) -> std::result::Result<Response<Bytes>, StatusCode> {
    let lease1 = cluster
        .acquire_peer(SelectionInput {
            client_ip: Some(ctx.remote_addr.ip()),
            hash_key,
            sticky_token,
            excluded_peer_ids: &[],
        })
        .await
        .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;

    let excluded = [lease1.peer.id];
    let t0 = Instant::now();

    let state1 = Arc::clone(state);
    let loc1 = loc.clone();
    let target1 = target.clone();
    let pq1 = upstream_pq.to_owned();
    let ctx1 = ctx.clone();
    let body1 = body.clone();
    let peer1_addr = lease1.peer.address.clone();

    let mut primary_fut = Box::pin(async move {
        let res = send_single_backend_request(
            &state1,
            &loc1,
            &target1,
            &peer1_addr,
            &pq1,
            &ctx1,
            &body1,
            None,
        )
        .await;
        (res, lease1)
    });

    tokio::select! {
        (res1, l1) = &mut primary_fut => {
            let elapsed = t0.elapsed();
            match res1 {
                Ok(resp) => {
                    cluster.record_outcome(&l1.peer, Some(resp.status().as_u16()), elapsed, body.len() as u64, resp.body().len() as u64, false);
                    ctx.upstream_addr = Some(l1.peer.address.clone());
                    ctx.upstream_status = Some(resp.status().as_u16());
                    ctx.upstream_response_time_secs = Some(elapsed.as_secs_f64());
                    return Ok(resp);
                }
                Err(sc) => {
                    cluster.record_outcome(&l1.peer, None, elapsed, body.len() as u64, 0, true);
                    if let Ok(l2) = cluster.acquire_peer(SelectionInput {
                        client_ip: Some(ctx.remote_addr.ip()),
                        hash_key,
                        sticky_token: None,
                        excluded_peer_ids: &excluded,
                    }).await {
                        let t2 = Instant::now();
                        if let Ok(resp2) = send_single_backend_request(state, loc, target, &l2.peer.address, upstream_pq, ctx, body, None).await {
                            cluster.record_outcome(&l2.peer, Some(resp2.status().as_u16()), t2.elapsed(), body.len() as u64, resp2.body().len() as u64, false);
                            ctx.upstream_addr = Some(l2.peer.address.clone());
                            ctx.upstream_status = Some(resp2.status().as_u16());
                            ctx.upstream_response_time_secs = Some(t2.elapsed().as_secs_f64());
                            return Ok(resp2);
                        }
                    }
                    return Err(sc);
                }
            }
        }
        _ = tokio::time::sleep(loc.hedge_delay) => {}
    }

    // Primary exceeded `hedge_delay`: race primary against speculative hedge peer!
    let Ok(lease2) = cluster
        .acquire_peer(SelectionInput {
            client_ip: Some(ctx.remote_addr.ip()),
            hash_key,
            sticky_token: None,
            excluded_peer_ids: &excluded,
        })
        .await
    else {
        let (res1, l1) = primary_fut.await;
        return match res1 {
            Ok(resp) => {
                cluster.record_outcome(
                    &l1.peer,
                    Some(resp.status().as_u16()),
                    t0.elapsed(),
                    body.len() as u64,
                    resp.body().len() as u64,
                    false,
                );
                ctx.upstream_addr = Some(l1.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                Ok(resp)
            }
            Err(sc) => Err(sc),
        };
    };

    let t_hedge = Instant::now();
    let state2 = Arc::clone(state);
    let loc2 = loc.clone();
    let target2 = target.clone();
    let pq2 = upstream_pq.to_owned();
    let ctx2 = ctx.clone();
    let body2 = body.clone();
    let peer2_addr = lease2.peer.address.clone();

    let mut hedge_fut = Box::pin(async move {
        let res = send_single_backend_request(
            &state2,
            &loc2,
            &target2,
            &peer2_addr,
            &pq2,
            &ctx2,
            &body2,
            None,
        )
        .await;
        (res, lease2)
    });

    tokio::select! {
        (res1, l1) = &mut primary_fut => {
            if let Ok(resp) = res1 {
                cluster.record_outcome(&l1.peer, Some(resp.status().as_u16()), t0.elapsed(), body.len() as u64, resp.body().len() as u64, false);
                ctx.upstream_addr = Some(l1.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                Ok(resp)
            } else {
                let (res2, l2) = hedge_fut.await;
                let resp = res2?;
                cluster.record_outcome(&l2.peer, Some(resp.status().as_u16()), t_hedge.elapsed(), body.len() as u64, resp.body().len() as u64, false);
                ctx.upstream_addr = Some(l2.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t_hedge.elapsed().as_secs_f64());
                Ok(resp)
            }
        }
        (res2, l2) = &mut hedge_fut => {
            if let Ok(mut resp) = res2 {
                cluster.record_outcome(&l2.peer, Some(resp.status().as_u16()), t_hedge.elapsed(), body.len() as u64, resp.body().len() as u64, false);
                resp.headers_mut().insert(
                    HeaderName::from_static("x-envoy-hedged"),
                    HeaderValue::from_static("true"),
                );
                ctx.upstream_addr = Some(l2.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t_hedge.elapsed().as_secs_f64());
                Ok(resp)
            } else {
                let (res1, l1) = primary_fut.await;
                let resp = res1?;
                cluster.record_outcome(&l1.peer, Some(resp.status().as_u16()), t0.elapsed(), body.len() as u64, resp.body().len() as u64, false);
                ctx.upstream_addr = Some(l1.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                Ok(resp)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_single_backend_request(
    state: &Arc<ProxyRuntimeState>,
    loc: &LocationConfig,
    target: &ParsedPassTarget,
    peer_addr: &str,
    upstream_pq: &str,
    ctx: &RequestContext,
    body: &Bytes,
    client_upgrade: Option<OnUpgrade>,
) -> std::result::Result<Response<Bytes>, StatusCode> {
    let want_h2 = target.force_http2 || loc.proxy_http_version == "2";
    let want_upgrade = client_upgrade.is_some() && is_websocket_upgrade(&ctx.headers);
    let use_fast_http1_pool = !target.is_tls
        && !want_h2
        && !want_upgrade
        && loc.proxy_protocol_outbound == OutboundProxyProtocol::Off;

    let mut out_headers = build_outbound_headers(state, loc, ctx, peer_addr, want_upgrade);

    if use_fast_http1_pool {
        let full_url = format!("http://{peer_addr}{upstream_pq}");
        let uri: Uri = full_url.parse().map_err(|_| StatusCode::BAD_GATEWAY)?;
        let mut req = Request::builder()
            .method(ctx.method.clone())
            .uri(uri)
            .body(Full::new(body.clone()))
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        *req.headers_mut() = out_headers;

        let resp = tokio::time::timeout(loc.proxy_read_timeout, state.http_pool.request(req))
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_GATEWAY)?;

        let (parts, incoming_body) = resp.into_parts();
        let collected = tokio::time::timeout(loc.proxy_read_timeout, incoming_body.collect())
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_GATEWAY)?;

        let mut out_resp = Response::from_parts(parts, collected.to_bytes());
        strip_hidden_upstream_headers(loc, &mut out_resp);
        return Ok(out_resp);
    }

    // Dedicated transport path: supports HTTPS (`rustls`), HTTP/2 (`grpc_pass` / h2c),
    // outbound PROXY protocol v1/v2, and WebSocket `101 Switching Protocols` bidirectional upgrades!
    let tcp = tokio::time::timeout(loc.proxy_connect_timeout, TcpStream::connect(peer_addr))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;
    let _ = tcp.set_nodelay(state.config.http.tcp_nodelay);

    let mut tcp = tcp;
    match loc.proxy_protocol_outbound {
        OutboundProxyProtocol::Off => {}
        OutboundProxyProtocol::V1 => {
            let hdr = encode_proxy_v1(ctx.remote_addr, ctx.local_addr);
            tcp.write_all(&hdr)
                .await
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
        }
        OutboundProxyProtocol::V2 => {
            let hdr = encode_proxy_v2(ctx.remote_addr, ctx.local_addr, false);
            tcp.write_all(&hdr)
                .await
                .map_err(|_| StatusCode::BAD_GATEWAY)?;
        }
    }

    if target.is_tls {
        let sni_host = loc
            .proxy_ssl_name
            .as_deref()
            .unwrap_or_else(|| peer_addr.split(':').next().unwrap_or("localhost"));
        let server_name = ServerName::try_from(sni_host.to_owned())
            .unwrap_or_else(|_| ServerName::try_from("localhost".to_owned()).expect("localhost"));
        let tls_cfg = if loc.proxy_ssl_verify {
            Arc::clone(&state.tls_client_verify)
        } else {
            Arc::clone(&state.tls_client_noverify)
        };
        let connector = TlsConnector::from(tls_cfg);
        let tls_stream = tokio::time::timeout(
            loc.proxy_connect_timeout,
            connector.connect(server_name, tcp),
        )
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

        let alpn_h2 = tls_stream.get_ref().1.alpn_protocol() == Some(b"h2");
        if want_h2 || alpn_h2 {
            out_headers.remove(header::HOST);
            return drive_h2_upstream(
                tls_stream,
                ctx.method.clone(),
                &format!("https://{peer_addr}{upstream_pq}"),
                out_headers,
                body.clone(),
                loc,
            )
            .await;
        }
        return drive_h1_upstream(
            tls_stream,
            ctx.method.clone(),
            upstream_pq,
            out_headers,
            body.clone(),
            loc,
            client_upgrade,
        )
        .await;
    }

    if want_h2 {
        out_headers.remove(header::HOST);
        drive_h2_upstream(
            tcp,
            ctx.method.clone(),
            &format!("http://{peer_addr}{upstream_pq}"),
            out_headers,
            body.clone(),
            loc,
        )
        .await
    } else {
        drive_h1_upstream(
            tcp,
            ctx.method.clone(),
            upstream_pq,
            out_headers,
            body.clone(),
            loc,
            client_upgrade,
        )
        .await
    }
}

async fn drive_h1_upstream<S>(
    stream: S,
    method: Method,
    upstream_pq: &str,
    headers: HeaderMap,
    body: Bytes,
    loc: &LocationConfig,
    client_upgrade: Option<OnUpgrade>,
) -> std::result::Result<Response<Bytes>, StatusCode>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let uri: Uri = upstream_pq.parse().map_err(|_| StatusCode::BAD_GATEWAY)?;
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .body(Full::new(body))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *req.headers_mut() = headers;

    let mut resp = tokio::time::timeout(loc.proxy_read_timeout, sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    // WebSocket / HTTP `101 Switching Protocols` bidirectional zero-copy tunnel!
    if resp.status() == StatusCode::SWITCHING_PROTOCOLS
        && let Some(client_up) = client_upgrade
    {
        let upstream_up = hyper::upgrade::on(&mut resp);
        tokio::spawn(async move {
            if let (Ok(c_io), Ok(u_io)) = tokio::join!(client_up, upstream_up) {
                let mut c_tok = TokioIo::new(c_io);
                let mut u_tok = TokioIo::new(u_io);
                let _ = tokio::io::copy_bidirectional(&mut c_tok, &mut u_tok).await;
            }
        });
        let (parts, _) = resp.into_parts();
        return Ok(Response::from_parts(parts, Bytes::new()));
    }

    let (parts, incoming) = resp.into_parts();
    let collected = tokio::time::timeout(loc.proxy_read_timeout, incoming.collect())
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    let mut out_resp = Response::from_parts(parts, collected.to_bytes());
    strip_hidden_upstream_headers(loc, &mut out_resp);
    Ok(out_resp)
}

async fn drive_h2_upstream<S>(
    stream: S,
    method: Method,
    full_uri: &str,
    headers: HeaderMap,
    body: Bytes,
    loc: &LocationConfig,
) -> std::result::Result<Response<Bytes>, StatusCode>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let (mut sender, conn) =
        hyper::client::conn::http2::handshake(TokioExecutor::new(), TokioIo::new(stream))
            .await
            .map_err(|_| StatusCode::BAD_GATEWAY)?;

    tokio::spawn(async move {
        let _ = conn.await;
    });

    let uri: Uri = full_uri.parse().map_err(|_| StatusCode::BAD_GATEWAY)?;
    let mut req = Request::builder()
        .method(method)
        .uri(uri)
        .version(Version::HTTP_2)
        .body(Full::new(body))
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *req.headers_mut() = headers;

    let resp = tokio::time::timeout(loc.proxy_read_timeout, sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    let (mut parts, incoming) = resp.into_parts();
    let collected = tokio::time::timeout(loc.proxy_read_timeout, incoming.collect())
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    // Preserve HTTP/2 / gRPC trailers (e.g. `grpc-status`, `grpc-message`)
    if let Some(trailers) = collected.trailers() {
        for (k, v) in trailers {
            parts.headers.append(k.clone(), v.clone());
        }
    }

    let mut out_resp = Response::from_parts(parts, collected.to_bytes());
    strip_hidden_upstream_headers(loc, &mut out_resp);
    Ok(out_resp)
}

fn build_outbound_headers(
    state: &ProxyRuntimeState,
    loc: &LocationConfig,
    ctx: &RequestContext,
    peer_addr: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    let mut hdrs = ctx.headers.clone();

    if !keep_upgrade {
        for hop in [
            "connection",
            "keep-alive",
            "proxy-authenticate",
            "proxy-authorization",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
        ] {
            hdrs.remove(hop);
        }
    }

    // Standard reverse proxy forwarding & Envoy W3C/B3 distributed tracing headers
    if state.config.http.option_forwardfor {
        let client_ip = ctx.remote_addr.ip().to_string();
        let xff = match hdrs.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            Some(prev) if !prev.is_empty() => format!("{prev}, {client_ip}"),
            _ => client_ip.clone(),
        };
        if let Ok(hv) = HeaderValue::from_str(&xff) {
            hdrs.insert(HeaderName::from_static("x-forwarded-for"), hv);
        }
        if let Ok(hv) = HeaderValue::from_str(&client_ip) {
            hdrs.entry(HeaderName::from_static("x-real-ip"))
                .or_insert(hv);
        }
    }

    if let Ok(hv) = HeaderValue::from_str(ctx.scheme) {
        hdrs.insert(HeaderName::from_static("x-forwarded-proto"), hv);
    }

    if state.config.http.generate_request_id
        && let Ok(hv) = HeaderValue::from_str(&ctx.request_id)
    {
        hdrs.insert(HeaderName::from_static("x-request-id"), hv);
    }

    if state.config.http.tracing_propagate_w3c
        && let Ok(hv) = HeaderValue::from_str(&ctx.traceparent)
    {
        hdrs.insert(HeaderName::from_static("traceparent"), hv);
    }

    if state.config.http.tracing_propagate_b3 {
        let parts: Vec<&str> = ctx.traceparent.split('-').collect();
        if parts.len() == 4 {
            if let Ok(hv) = HeaderValue::from_str(parts[1]) {
                hdrs.entry(HeaderName::from_static("x-b3-traceid"))
                    .or_insert(hv);
            }
            if let Ok(hv) = HeaderValue::from_str(parts[2]) {
                hdrs.entry(HeaderName::from_static("x-b3-spanid"))
                    .or_insert(hv);
            }
            hdrs.entry(HeaderName::from_static("x-b3-sampled"))
                .or_insert(HeaderValue::from_static("1"));
        }
    }

    // Default `Host` to `$proxy_host` unless overridden by `proxy_set_header Host ...`
    if !hdrs.contains_key(header::HOST)
        && let Ok(hv) = HeaderValue::from_str(peer_addr)
    {
        hdrs.insert(header::HOST, hv);
    }

    // Apply user `proxy_set_header` directives (empty value removes the header, matching NGINX!)
    for (name, tmpl) in &loc.proxy_set_headers {
        let rendered = ctx.interpolate(tmpl);
        if let Ok(hn) = HeaderName::from_bytes(name.as_bytes()) {
            if rendered.is_empty() {
                hdrs.remove(&hn);
            } else if let Ok(hv) = HeaderValue::from_str(&rendered) {
                hdrs.insert(hn, hv);
            }
        }
    }

    hdrs
}

fn strip_hidden_upstream_headers(loc: &LocationConfig, resp: &mut Response<Bytes>) {
    for h in &loc.proxy_hide_headers {
        if !loc
            .proxy_pass_headers
            .iter()
            .any(|p| p.eq_ignore_ascii_case(h))
        {
            resp.headers_mut().remove(h.as_str());
        }
    }
}

fn build_upstream_uri(loc: &LocationConfig, target: &ParsedPassTarget, orig_uri: &Uri) -> String {
    let orig_path = orig_uri.path();
    let new_path = if let Some(ref rep_prefix) = target.uri_replacement_prefix {
        let stripped = orig_path.strip_prefix(&loc.pattern).unwrap_or(orig_path);
        if rep_prefix.ends_with('/') && stripped.starts_with('/') {
            format!("{}{}", rep_prefix, &stripped[1..])
        } else {
            format!("{rep_prefix}{stripped}")
        }
    } else {
        orig_path.to_owned()
    };

    match orig_uri.query() {
        Some(q) => format!("{new_path}?{q}"),
        None => new_path,
    }
}

fn extract_sticky_token(cluster: &UpstreamCluster, ctx: &RequestContext) -> Option<String> {
    match cluster.sticky.as_ref()? {
        StickyConfig::Cookie { name, .. } => {
            let v = ctx.get_var(&format!("cookie_{name}"));
            if v.is_empty() { None } else { Some(v) }
        }
        StickyConfig::Route { variables } => {
            for var_tmpl in variables {
                let v = ctx.interpolate(var_tmpl);
                if !v.is_empty() {
                    return Some(v);
                }
            }
            None
        }
        StickyConfig::Learn { lookup_var, .. } => {
            let v = ctx.interpolate(lookup_var);
            if v.is_empty() { None } else { Some(v) }
        }
    }
}

fn should_retry_status(status: u16, method: &Method, policies: &[String]) -> bool {
    let non_idempotent = matches!(*method, Method::POST | Method::PATCH);
    if non_idempotent && !policies.iter().any(|p| p == "non_idempotent") {
        return false;
    }
    for p in policies {
        match p.as_str() {
            "http_500" if status == 500 => return true,
            "http_502" if status == 502 => return true,
            "http_503" if status == 503 => return true,
            "http_504" if status == 504 => return true,
            "http_429" if status == 429 => return true,
            "http_403" if status == 403 => return true,
            "http_404" if status == 404 => return true,
            _ => {}
        }
    }
    false
}

fn should_retry_transport(err_sc: StatusCode, method: &Method, policies: &[String]) -> bool {
    if policies.iter().any(|p| p == "off") {
        return false;
    }
    let non_idempotent = matches!(*method, Method::POST | Method::PATCH);
    if non_idempotent && !policies.iter().any(|p| p == "non_idempotent") {
        return false;
    }
    if err_sc == StatusCode::GATEWAY_TIMEOUT {
        return policies.iter().any(|p| p == "timeout" || p == "error");
    }
    policies.iter().any(|p| p == "error")
}

fn is_websocket_upgrade(headers: &HeaderMap) -> bool {
    headers
        .get(header::UPGRADE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|u| u.eq_ignore_ascii_case("websocket"))
}

async fn dispatch_shadow_mirror(
    state: Arc<ProxyRuntimeState>,
    shadow_base: &str,
    method: Method,
    path_and_query: &str,
    mut headers: HeaderMap,
    body: Bytes,
) {
    let target = parse_pass_target(shadow_base, false);
    let host = if let Some(cluster) = state.upstreams.get_http(&target.cluster_or_host) {
        if let Ok(lease) = cluster.acquire_peer(SelectionInput::default()).await {
            lease.peer.address.clone()
        } else {
            return;
        }
    } else {
        target.cluster_or_host
    };

    if let Ok(hv) = HeaderValue::from_str(&format!("{}-shadow", host)) {
        headers.insert(header::HOST, hv);
    }
    let url = format!("http://{host}{path_and_query}");
    if let Ok(uri) = url.parse::<Uri>()
        && let Ok(mut req) = Request::builder()
            .method(method)
            .uri(uri)
            .body(Full::new(body))
    {
        *req.headers_mut() = headers;
        let _ = tokio::time::timeout(Duration::from_secs(3), state.http_pool.request(req)).await;
    }
}

fn render_return_action(ret: &servu_config::ReturnAction, ctx: &RequestContext) -> Response<Bytes> {
    let status = StatusCode::from_u16(ret.status).unwrap_or(StatusCode::OK);
    let text = ret
        .body_or_url
        .as_deref()
        .map(|t| ctx.interpolate(t))
        .unwrap_or_default();

    if matches!(ret.status, 301 | 302 | 303 | 307 | 308) {
        return redirect_response(status, &text);
    }

    let ct = if text.trim_start().starts_with('{') || text.trim_start().starts_with('[') {
        "application/json; charset=utf-8"
    } else {
        "text/plain; charset=utf-8"
    };

    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, ct)
        .body(Bytes::from(text))
        .expect("return response")
}

fn redirect_response(status: StatusCode, location_url: &str) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .header(header::LOCATION, location_url)
        .body(Bytes::new())
        .expect("redirect")
}

fn apply_location_headers(loc: &LocationConfig, ctx: &RequestContext, resp: &mut Response<Bytes>) {
    let code = resp.status().as_u16();
    let is_success_code = matches!(
        code,
        200 | 201 | 204 | 206 | 301 | 302 | 303 | 304 | 307 | 308
    );

    if let Some(ref origin) = loc.cors_allow_origin
        && let Ok(hv) = HeaderValue::from_str(origin)
    {
        resp.headers_mut()
            .insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, hv);
    }

    for ah in &loc.add_headers {
        if !ah.always && !is_success_code {
            continue;
        }
        let val = ctx.interpolate(&ah.value_template);
        if let (Ok(hn), Ok(hv)) = (
            HeaderName::from_bytes(ah.name.as_bytes()),
            HeaderValue::from_str(&val),
        ) {
            resp.headers_mut().append(hn, hv);
        }
    }
}

fn finalize_common_headers(
    state: &ProxyRuntimeState,
    ctx: &RequestContext,
    advertise_h3_port: Option<u16>,
    resp: &mut Response<Bytes>,
) {
    let server_val = match &state.config.http.server_tokens {
        ServerTokens::On => Some(format!("servu/{}", env!("CARGO_PKG_VERSION"))),
        ServerTokens::Build => Some(format!("servu/{} (pure-rust)", env!("CARGO_PKG_VERSION"))),
        ServerTokens::Off => Some("servu".into()),
        ServerTokens::Custom(s) => {
            if s.is_empty() {
                None
            } else {
                Some(s.clone())
            }
        }
    };

    if let Some(sv) = server_val
        && let Ok(hv) = HeaderValue::from_str(&sv)
    {
        resp.headers_mut().entry(header::SERVER).or_insert(hv);
    }

    if state.config.http.generate_request_id
        && let Ok(hv) = HeaderValue::from_str(&ctx.request_id)
    {
        resp.headers_mut()
            .entry(HeaderName::from_static("x-request-id"))
            .or_insert(hv);
    }

    if let Some(h3_port) = advertise_h3_port
        && let Ok(hv) = HeaderValue::from_str(&format!("h3=\":{h3_port}\"; ma=86400"))
    {
        resp.headers_mut().entry(header::ALT_SVC).or_insert(hv);
    }
}

fn maybe_gzip_compress(
    state: &ProxyRuntimeState,
    req_headers: &HeaderMap,
    method: &Method,
    resp: &mut Response<Bytes>,
) {
    if !state.config.http.gzip || *method == Method::HEAD {
        return;
    }
    if resp.body().len() < state.config.http.gzip_min_length {
        return;
    }
    if resp.headers().contains_key(header::CONTENT_ENCODING) {
        return;
    }
    let accepts_gzip = req_headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ae| ae.contains("gzip"));
    if !accepts_gzip {
        return;
    }

    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mime_base = ct.split(';').next().unwrap_or("").trim();
    let matches_type = state
        .config
        .http
        .gzip_types
        .iter()
        .any(|t| t == "*" || t.eq_ignore_ascii_case(mime_base));
    if !matches_type {
        return;
    }

    let level = Compression::new(state.config.http.gzip_comp_level);
    let mut encoder = GzEncoder::new(Vec::with_capacity(resp.body().len() / 2), level);
    if encoder.write_all(resp.body()).is_ok()
        && let Ok(compressed) = encoder.finish()
        && compressed.len() < resp.body().len()
    {
        let len = compressed.len();
        *resp.body_mut() = Bytes::from(compressed);
        resp.headers_mut()
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
            resp.headers_mut().insert(header::CONTENT_LENGTH, hv);
        }
        if state.config.http.gzip_vary {
            resp.headers_mut()
                .insert(header::VARY, HeaderValue::from_static("Accept-Encoding"));
        }
    }
}

fn update_ctx_uri(ctx: &mut RequestContext, new_target: &str) {
    if new_target.starts_with('@') {
        if let Ok(u) = Uri::builder().path_and_query(new_target).build() {
            ctx.uri = u;
        }
        return;
    }
    let final_pq = if new_target.contains('?') {
        new_target.to_owned()
    } else if let Some(existing_q) = ctx.uri.query() {
        format!("{new_target}?{existing_q}")
    } else {
        new_target.to_owned()
    };
    if let Ok(parsed) = final_pq.parse::<Uri>() {
        ctx.uri = parsed;
    }
}

fn collapse_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let mut prev_slash = false;
    for ch in path.chars() {
        if ch == '/' {
            if !prev_slash {
                out.push('/');
            }
            prev_slash = true;
        } else {
            prev_slash = false;
            out.push(ch);
        }
    }
    out
}

pub fn build_error_page(status: StatusCode, tokens: &ServerTokens) -> Response<Bytes> {
    let footer = match tokens {
        ServerTokens::On | ServerTokens::Build => format!("servu/{}", env!("CARGO_PKG_VERSION")),
        ServerTokens::Off => "servu".into(),
        ServerTokens::Custom(s) => s.clone(),
    };
    let html = format!(
        "<html>\n<head><title>{status}</title></head>\n<body>\n<center><h1>{status}</h1></center>\n<hr><center>{footer}</center>\n</body>\n</html>\n"
    );
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Bytes::from(html))
        .expect("error page")
}
