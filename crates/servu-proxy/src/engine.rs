//! Lock-free L7 HTTP/1.1, HTTP/2, HTTP/3, WebSocket, gRPC, and FastCGI streaming pipeline
//! with `sub_filter`, `auth_request`, response caching, Envoy hedging/mirroring/faults,
//! and constant-memory body streaming.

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
use http_body::Body as _;
use hyper::upgrade::OnUpgrade;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::{TokioExecutor, TokioIo};
use parking_lot::Mutex;
use rand::Rng;
use rustls::ClientConfig;
use rustls_pki_types::ServerName;
use servu_api::{
    ApiContext, RuntimeConfigController, handle_angie_status, handle_haproxy_stats,
    handle_nginx_plus_api_async, handle_prometheus_metrics, handle_stub_status,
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

use crate::body::{ServuBody, collect_body_bytes, empty_body, full_body, incoming_to_servu_body};
use crate::fastcgi::execute_fastcgi;
use crate::router::{CompiledHttpRouter, CompiledLocation, CompiledVirtualServer, apply_rewrite};
use crate::static_files::{StaticServeOutcome, serve_static_location};
use crate::tls::{SniCertResolver, build_upstream_tls_client_config};

/// Maximum response body size eligible for in-memory gzip / `sub_filter` (2 MiB).
/// Larger responses stream straight through with constant memory.
const MAX_TRANSFORM_BUFFER_BYTES: u64 = 2 * 1024 * 1024;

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
    pub cert_resolver: Arc<SniCertResolver>,
    pub http_pool: Client<HttpConnector, ServuBody>,
    pub tls_client_noverify: Arc<ClientConfig>,
    pub tls_client_verify: Arc<ClientConfig>,
    pub max_body_limit: usize,
    pub server_header_value: Option<HeaderValue>,
    pub access_loggers: Mutex<HashMap<PathBuf, Arc<Mutex<File>>>>,
    pub controller: Option<Arc<dyn RuntimeConfigController>>,
}

impl ProxyRuntimeState {
    pub fn build(
        config: Arc<ServuConfig>,
        telemetry: Arc<TelemetryRegistry>,
        upstreams: Arc<UpstreamManager>,
        caches: Arc<CacheManager>,
        security: Arc<SecurityManager>,
        keyvals: Arc<KeyValStore>,
        cert_resolver: Arc<SniCertResolver>,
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

        let router = CompiledHttpRouter::compile(&config.http, &telemetry);
        let max_body_limit = compute_max_request_body(&config);
        let server_header_value = match &config.http.server_tokens {
            ServerTokens::On => {
                HeaderValue::from_str(&format!("servu/{}", env!("CARGO_PKG_VERSION"))).ok()
            }
            ServerTokens::Build => {
                HeaderValue::from_str(&format!("servu/{} (pure-rust)", env!("CARGO_PKG_VERSION")))
                    .ok()
            }
            ServerTokens::Off => Some(HeaderValue::from_static("servu")),
            ServerTokens::Custom(s) => {
                if s.is_empty() {
                    None
                } else {
                    HeaderValue::from_str(s).ok()
                }
            }
        };

        Arc::new(Self {
            config,
            router,
            telemetry,
            upstreams,
            caches,
            security,
            keyvals,
            cert_resolver,
            http_pool,
            tls_client_noverify: build_upstream_tls_client_config(false),
            tls_client_verify: build_upstream_tls_client_config(true),
            max_body_limit,
            server_header_value,
            access_loggers: Mutex::new(HashMap::new()),
            controller: None,
        })
    }

    pub fn with_controller(
        mut self_arc: Arc<Self>,
        ctrl: Arc<dyn RuntimeConfigController>,
    ) -> Arc<Self> {
        if let Some(inner) = Arc::get_mut(&mut self_arc) {
            inner.controller = Some(ctrl);
        }
        self_arc
    }

    pub fn api_context(&self) -> ApiContext {
        ApiContext {
            config: Arc::clone(&self.config),
            telemetry: Arc::clone(&self.telemetry),
            upstreams: Arc::clone(&self.upstreams),
            caches: Arc::clone(&self.caches),
            security: Arc::clone(&self.security),
            keyvals: Arc::clone(&self.keyvals),
            controller: self.controller.clone(),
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
            if line.contains(['\r', '\n']) {
                let clean = line.replace(['\r', '\n'], " ");
                let _ = f.write_all(clean.as_bytes());
            } else {
                let _ = f.write_all(line.as_bytes());
            }
            let _ = f.write_all(b"\n");
        }
    }
}

/// Incoming client body: kept streaming until a handler explicitly needs buffering.
#[derive(Debug)]
pub enum RequestBody {
    Streaming(ServuBody),
    Buffered(Bytes),
}

impl RequestBody {
    pub fn known_len(&self) -> Option<u64> {
        match self {
            Self::Buffered(b) => Some(b.len() as u64),
            Self::Streaming(s) => s.size_hint().exact(),
        }
    }

    pub fn into_servu_body(self) -> ServuBody {
        match self {
            Self::Streaming(s) => s,
            Self::Buffered(b) => full_body(b),
        }
    }

    pub async fn materialize(self, max_bytes: u64) -> std::result::Result<Bytes, StatusCode> {
        match self {
            Self::Buffered(b) => {
                if max_bytes > 0 && (b.len() as u64) > max_bytes {
                    Err(StatusCode::PAYLOAD_TOO_LARGE)
                } else {
                    Ok(b)
                }
            }
            Self::Streaming(s) => {
                let bytes = collect_body_bytes(s)
                    .await
                    .map_err(|_| StatusCode::PAYLOAD_TOO_LARGE)?;
                if max_bytes > 0 && (bytes.len() as u64) > max_bytes {
                    Err(StatusCode::PAYLOAD_TOO_LARGE)
                } else {
                    Ok(bytes)
                }
            }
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

/// Process a unified HTTP request and return a streaming `Response<ServuBody>`.
pub async fn process_http_request(
    state: Arc<ProxyRuntimeState>,
    method: Method,
    mut uri: Uri,
    version: Version,
    headers: HeaderMap,
    body: RequestBody,
    mut meta: IncomingMeta,
) -> Response<ServuBody> {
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
    struct CurrentReqGuard(Arc<ProxyRuntimeState>);
    impl Drop for CurrentReqGuard {
        fn drop(&mut self) {
            self.0
                .telemetry
                .global
                .requests_current
                .fetch_sub(1, Ordering::Relaxed);
        }
    }
    let _req_guard = CurrentReqGuard(Arc::clone(&state));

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

    let need_trace = state.config.http.generate_request_id
        || state.config.http.tracing_propagate_w3c
        || state.config.http.tracing_propagate_b3;
    let (request_id, traceparent) = if need_trace {
        let incoming_req_id = if state.config.http.preserve_external_request_id {
            headers.get("x-request-id").and_then(|v| v.to_str().ok())
        } else {
            None
        };
        let incoming_tp = headers.get("traceparent").and_then(|v| v.to_str().ok());
        generate_trace_ids(incoming_req_id, incoming_tp)
    } else {
        (String::new(), String::new())
    };

    let server_name = vhost
        .config
        .server_names
        .first()
        .cloned()
        .unwrap_or_else(|| "_".into());

    let content_len_hdr = headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0);
    let req_bytes_approx = body.known_len().unwrap_or(content_len_hdr)
        + (uri.path().len() + headers.len() * 32) as u64;

    let mut ctx = RequestContext {
        request_id,
        traceparent,
        remote_addr: meta.remote_addr,
        local_addr: meta.local_addr,
        scheme: if meta.is_tls { "https" } else { "http" },
        server_name: server_name.clone(),
        method: method.clone(),
        uri,
        version,
        headers,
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

    let srv_zone = &vhost.server_zone;
    srv_zone.on_request_start(req_bytes_approx);

    let mut loc_zone_tracker = None;
    let mut response = execute_vhost_pipeline(
        &state,
        vhost,
        &mut ctx,
        body,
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
            let expanded = ctx.interpolate(err_target);
            response = redirect_response(StatusCode::FOUND, &expanded);
        } else if let Some(named_loc) = vhost
            .match_named_location(err_target)
            .or_else(|| vhost.match_location(err_target, true))
        {
            let orig_status = response.status();
            update_ctx_uri(&mut ctx, err_target);
            if !err_target.starts_with('@')
                && ctx.method != Method::GET
                && ctx.method != Method::HEAD
            {
                ctx.method = Method::GET;
            }
            let mut fallback_resp = execute_location(
                &state,
                vhost,
                named_loc,
                &mut ctx,
                RequestBody::Buffered(Bytes::new()),
                &mut meta,
                1,
            )
            .await;
            if !err_target.starts_with('@') {
                *fallback_resp.status_mut() = orig_status;
            }
            response = fallback_resp;
        }
    }

    finalize_common_headers(&state, &ctx, meta.advertise_h3_port, &mut response);

    // Optional pure-Rust Gzip compression (only buffers small eligible text/JSON responses!)
    response = maybe_gzip_compress(&state, &ctx.headers, &method, response).await;

    let final_status = response.status().as_u16();
    let sent_bytes = response
        .body()
        .size_hint()
        .exact()
        .or_else(|| {
            response
                .headers()
                .get(header::CONTENT_LENGTH)
                .and_then(|v| v.to_str().ok())
                .and_then(|s| s.parse::<u64>().ok())
        })
        .unwrap_or(0);
    ctx.status = final_status;
    ctx.body_bytes_sent = sent_bytes;
    ctx.request_time_secs = start_instant.elapsed().as_secs_f64();

    srv_zone.on_request_finish(final_status, sent_bytes);
    if let Some(lz) = loc_zone_tracker {
        lz.on_request_finish(final_status, sent_bytes);
    }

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

    response
}

async fn execute_vhost_pipeline(
    state: &Arc<ProxyRuntimeState>,
    vhost: &CompiledVirtualServer,
    ctx: &mut RequestContext,
    body: RequestBody,
    meta: &mut IncomingMeta,
    loc_zone_out: &mut Option<Arc<servu_core::telemetry::HttpZoneStats>>,
) -> Response<ServuBody> {
    if let Some(ref ret) = vhost.config.return_action {
        return render_return_action(ret, ctx);
    }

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

    // ACME HTTP-01 challenge responder (`/.well-known/acme-challenge/<token>`)
    if let Some(token) = ctx.uri.path().strip_prefix("/.well-known/acme-challenge/")
        && crate::acme::is_valid_acme_token(token)
        && let Some(ref acme_name) = vhost.config.acme_client
        && let Some(acme_cfg) = state.config.http.acme_clients.get(acme_name)
    {
        let token_file = acme_cfg.state_path.join("challenges").join(token);
        if let Ok(key_auth) = tokio::fs::read(token_file).await {
            return Response::builder()
                .status(StatusCode::OK)
                .header(header::CONTENT_TYPE, "application/octet-stream")
                .body(full_body(key_auth))
                .unwrap_or_else(|_| {
                    build_error_page(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        &state.config.http.server_tokens,
                    )
                });
        }
    }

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

        for (k, tmpl) in &loc.config.set_vars {
            let v = ctx.interpolate(tmpl);
            ctx.custom_vars.insert(k.clone(), v);
        }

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
    body: RequestBody,
    meta: &'a mut IncomingMeta,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Response<ServuBody>> + Send + 'a>> {
    Box::pin(async move {
        let cfg = &loc.config;

        // 1. Fast-reject `Content-Length` > `client_max_body_size` and enforce per-location cap on streams
        let max_body = cfg
            .client_max_body_size
            .unwrap_or(state.config.http.client_max_body_size);
        let declared_len = ctx
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok())
            .or_else(|| body.known_len())
            .unwrap_or(0);
        if max_body > 0 && declared_len > max_body {
            return build_error_page(
                StatusCode::PAYLOAD_TOO_LARGE,
                &state.config.http.server_tokens,
            );
        }
        let body = match body {
            RequestBody::Streaming(s) if max_body > 0 => RequestBody::Streaming(
                crate::body::limit_servu_body(s, max_body.min(usize::MAX as u64) as usize),
            ),
            other => other,
        };

        // 2. IP/CIDR Access Control (always runs before CORS preflight so OPTIONS cannot bypass ACLs)
        if !cfg.access_rules.is_empty()
            && !evaluate_access_rules(&cfg.access_rules, ctx.remote_addr.ip())
        {
            return build_error_page(StatusCode::FORBIDDEN, &state.config.http.server_tokens);
        }

        // 3. CORS preflight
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
            return resp.body(empty_body()).unwrap_or_else(|_| {
                build_error_page(StatusCode::BAD_REQUEST, &state.config.http.server_tokens)
            });
        }

        // 4. Edge WAF inspection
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

        // 5. HTTP Basic Auth
        if let (Some(realm), Some(user_file)) = (&cfg.auth_basic_realm, &cfg.auth_basic_user_file) {
            let auth_hdr = ctx
                .headers
                .get(header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok());
            if !verify_basic_auth(auth_hdr, user_file) {
                let safe_realm = realm.replace(['"', '\r', '\n'], "");
                return Response::builder()
                    .status(StatusCode::UNAUTHORIZED)
                    .header(
                        header::WWW_AUTHENTICATE,
                        format!("Basic realm=\"{safe_realm}\""),
                    )
                    .body(full_body("401 Authorization Required\n"))
                    .unwrap_or_else(|_| {
                        build_error_page(StatusCode::UNAUTHORIZED, &state.config.http.server_tokens)
                    });
            }
        }

        // 6. NGINX Plus JWT Auth
        if let Some(ref realm) = cfg.auth_jwt_realm {
            let secret_bytes = if let Some(ref s) = cfg.auth_jwt_secret {
                Some(s.as_bytes().to_vec())
            } else if let Some(ref kf) = cfg.auth_jwt_key_file {
                std::fs::read(kf)
                    .map(|v| String::from_utf8_lossy(&v).trim().as_bytes().to_vec())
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
                    let safe_realm = realm.replace(['"', '\r', '\n'], "");
                    return Response::builder()
                        .status(StatusCode::UNAUTHORIZED)
                        .header(
                            header::WWW_AUTHENTICATE,
                            format!("Bearer realm=\"{safe_realm}\""),
                        )
                        .body(full_body("401 Unauthorized (Invalid JWT)\n"))
                        .unwrap_or_else(|_| {
                            build_error_page(
                                StatusCode::UNAUTHORIZED,
                                &state.config.http.server_tokens,
                            )
                        });
                }
            }
        }

        // 6b. NGINX `auth_request` internal subrequest authentication (strictly fail-closed)
        if let Some(ref auth_uri_str) = cfg.auth_request_uri {
            if depth >= 6 {
                return build_error_page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &state.config.http.server_tokens,
                );
            }
            let Some(auth_loc) = vhost
                .match_named_location(auth_uri_str)
                .or_else(|| vhost.match_location(auth_uri_str, true))
            else {
                return build_error_page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &state.config.http.server_tokens,
                );
            };
            let mut sub_ctx = ctx.clone();
            sub_ctx.method = Method::GET;
            if let Ok(parsed_auth_uri) = auth_uri_str.parse::<Uri>() {
                sub_ctx.uri = parsed_auth_uri;
            }
            sub_ctx.headers.remove(header::CONTENT_LENGTH);
            let mut sub_meta = IncomingMeta {
                remote_addr: meta.remote_addr,
                local_addr: meta.local_addr,
                is_tls: meta.is_tls,
                ssl_protocol: meta.ssl_protocol,
                advertise_h3_port: None,
                client_upgrade: None,
            };
            let auth_resp = execute_location(
                state,
                vhost,
                auth_loc,
                &mut sub_ctx,
                RequestBody::Buffered(Bytes::new()),
                &mut sub_meta,
                depth + 1,
            )
            .await;

            // Populate `$upstream_http_<header>` variables for `auth_request_set`
            for (k, v) in auth_resp.headers() {
                if let Ok(vs) = v.to_str() {
                    let var_key = format!("upstream_http_{}", k.as_str().replace('-', "_"));
                    sub_ctx.custom_vars.insert(var_key, vs.to_owned());
                }
            }
            for (var_name, tmpl) in &cfg.auth_request_set {
                let val = sub_ctx.interpolate(tmpl);
                ctx.custom_vars.insert(var_name.clone(), val);
            }

            let code = auth_resp.status();
            if !code.is_success() {
                if code == StatusCode::UNAUTHORIZED || code == StatusCode::FORBIDDEN {
                    let mut deny = build_error_page(code, &state.config.http.server_tokens);
                    if let Some(www_auth) = auth_resp.headers().get(header::WWW_AUTHENTICATE) {
                        deny.headers_mut()
                            .insert(header::WWW_AUTHENTICATE, www_auth.clone());
                    }
                    return deny;
                }
                return build_error_page(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &state.config.http.server_tokens,
                );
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

        // 10. Built-in Special Handlers
        if let Some(ref special) = cfg.special_handler {
            let api_ctx = state.api_context();
            let mut resp = match special {
                SpecialHandler::AngieStatus => bytes_resp_to_streaming(handle_angie_status(
                    &api_ctx,
                    &cfg.pattern,
                    ctx.uri.path(),
                )),
                SpecialHandler::NginxPlusApi { write } => {
                    let req_bytes = match body.materialize(max_body).await {
                        Ok(b) => b,
                        Err(sc) => return build_error_page(sc, &state.config.http.server_tokens),
                    };
                    bytes_resp_to_streaming(
                        handle_nginx_plus_api_async(
                            &api_ctx,
                            &cfg.pattern,
                            &ctx.method,
                            ctx.uri.path(),
                            ctx.uri.query(),
                            &req_bytes,
                            *write,
                        )
                        .await,
                    )
                }
                SpecialHandler::PrometheusMetrics => {
                    bytes_resp_to_streaming(handle_prometheus_metrics(&api_ctx))
                }
                SpecialHandler::HaproxyStats => {
                    bytes_resp_to_streaming(handle_haproxy_stats(&api_ctx, ctx.uri.query()))
                }
                SpecialHandler::StubStatus => bytes_resp_to_streaming(handle_stub_status(&api_ctx)),
                SpecialHandler::HealthEndpoint => Response::builder()
                    .status(StatusCode::OK)
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(full_body("{\"status\":\"healthy\"}\n"))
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

        // 11. Envoy Fault Injection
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

        // 12a. FastCGI (`fastcgi_pass`)
        if let Some(ref fcgi_target) = cfg.fastcgi_pass {
            let stdin_bytes = match body.materialize(max_body).await {
                Ok(b) => b,
                Err(sc) => return build_error_page(sc, &state.config.http.server_tokens),
            };
            let addr = ctx.interpolate(fcgi_target);
            let target_addr = if let Some(cluster) = state.upstreams.get_http(&addr) {
                match cluster.acquire_peer(SelectionInput::default()).await {
                    Ok(lease) => lease.peer.address.clone(),
                    Err(_) => {
                        return build_error_page(
                            StatusCode::BAD_GATEWAY,
                            &state.config.http.server_tokens,
                        );
                    }
                }
            } else {
                addr
            };
            let t0 = Instant::now();
            let mut resp = match execute_fastcgi(&target_addr, cfg, ctx, &stdin_bytes).await {
                Ok(r) => {
                    ctx.upstream_addr = Some(target_addr);
                    ctx.upstream_status = Some(r.status().as_u16());
                    ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                    bytes_resp_to_streaming(r)
                }
                Err(sc) => build_error_page(sc, &state.config.http.server_tokens),
            };
            resp = maybe_apply_sub_filters(cfg, ctx, resp).await;
            apply_location_headers(cfg, ctx, &mut resp);
            return resp;
        }

        // 12b. Reverse Proxy / gRPC Proxy (`proxy_pass` / `grpc_pass`)
        if let Some(target_pass) = cfg.proxy_pass.as_ref().or(cfg.grpc_pass.as_ref()) {
            let is_grpc = cfg.grpc_pass.is_some();
            let mut resp =
                execute_reverse_proxy(state, cfg, target_pass, is_grpc, ctx, body, max_body, meta)
                    .await;

            if let Some(ref st_name) = cfg.stick_table_track
                && let Some(st) = state.security.stick_tables.get(st_name)
            {
                let out_len = resp.body().size_hint().exact().unwrap_or(0);
                st.record(
                    &ctx.remote_addr.ip().to_string(),
                    resp.status().as_u16(),
                    ctx.request_length,
                    out_len,
                );
            }

            resp = maybe_apply_sub_filters(cfg, ctx, resp).await;
            apply_location_headers(cfg, ctx, &mut resp);
            return resp;
        }

        // 13. Streaming Static File Server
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
                resp = maybe_apply_sub_filters(cfg, ctx, resp).await;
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

fn bytes_resp_to_streaming(resp: Response<Bytes>) -> Response<ServuBody> {
    let (parts, body) = resp.into_parts();
    Response::from_parts(parts, full_body(body))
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

#[allow(clippy::too_many_arguments)]
async fn execute_reverse_proxy(
    state: &Arc<ProxyRuntimeState>,
    loc: &LocationConfig,
    raw_pass: &str,
    is_grpc: bool,
    ctx: &mut RequestContext,
    body: RequestBody,
    max_body: u64,
    meta: &mut IncomingMeta,
) -> Response<ServuBody> {
    let interpolated_pass = ctx.interpolate(raw_pass);
    let target = parse_pass_target(&interpolated_pass, is_grpc);
    ctx.custom_vars
        .insert("proxy_host".into(), target.cluster_or_host.clone());

    let want_mirror = loc.mirror_uri.as_ref().is_some_and(|m| !m.is_empty())
        && rand::thread_rng().gen_range(0.0..100.0) < loc.shadow_sample_percent;

    // Decide whether we can stream the request body straight to upstream in O(1) memory:
    // Any non-mirror, non-hedged upload (`POST`/`PUT`/`PATCH`) or direct host proxy streams directly!
    let cluster_opt = state.upstreams.get_http(&target.cluster_or_host);
    let can_stream_req = !want_mirror
        && !loc.hedged_requests
        && (cluster_opt.is_none()
            || loc.proxy_next_upstream_tries <= 1
            || (matches!(ctx.method, Method::POST | Method::PUT | Method::PATCH)
                && !loc
                    .proxy_next_upstream
                    .iter()
                    .any(|p| p == "non_idempotent")));

    if can_stream_req && loc.proxy_cache_zone.is_none() {
        let upstream_pq = build_upstream_uri(loc, &target, &ctx.uri);
        if let Some(cluster) = cluster_opt {
            let sticky_token = extract_sticky_token(&cluster, ctx);
            let hash_key = match &cluster.method {
                servu_config::LoadBalanceMethod::Hash { key_template, .. } => {
                    Some(ctx.interpolate(key_template))
                }
                _ => None,
            };
            let lease = match cluster
                .acquire_peer(SelectionInput {
                    client_ip: Some(ctx.remote_addr.ip()),
                    hash_key: hash_key.as_deref(),
                    sticky_token: sticky_token.as_deref(),
                    excluded_peer_ids: &[],
                })
                .await
            {
                Ok(l) => l,
                Err(servu_core::ServuError::CircuitBreakerOpen(_)) => {
                    return build_error_page(
                        StatusCode::SERVICE_UNAVAILABLE,
                        &state.config.http.server_tokens,
                    );
                }
                Err(_) => {
                    return build_error_page(
                        StatusCode::BAD_GATEWAY,
                        &state.config.http.server_tokens,
                    );
                }
            };
            let peer_addr = lease.peer.address.clone();
            let t0 = Instant::now();
            return match send_streaming_backend_request(
                state,
                loc,
                &target,
                &peer_addr,
                &upstream_pq,
                ctx,
                body.into_servu_body(),
                meta.client_upgrade.take(),
            )
            .await
            {
                Ok(mut resp) => {
                    let code = resp.status().as_u16();
                    let resp_len = resp.body().size_hint().exact().unwrap_or(0);
                    cluster.record_outcome(
                        &lease.peer,
                        Some(code),
                        t0.elapsed(),
                        ctx.request_length,
                        resp_len,
                        false,
                    );
                    ctx.upstream_addr = Some(peer_addr);
                    ctx.upstream_status = Some(code);
                    ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                    if let Some(ref set_cookie) = lease.set_sticky_cookie
                        && let Ok(hv) = HeaderValue::from_str(set_cookie)
                    {
                        resp.headers_mut().append(header::SET_COOKIE, hv);
                    }
                    resp
                }
                Err(sc) => {
                    cluster.record_outcome(
                        &lease.peer,
                        None,
                        t0.elapsed(),
                        ctx.request_length,
                        0,
                        true,
                    );
                    build_error_page(sc, &state.config.http.server_tokens)
                }
            };
        } else {
            let t0 = Instant::now();
            return match send_streaming_backend_request(
                state,
                loc,
                &target,
                &target.cluster_or_host,
                &upstream_pq,
                ctx,
                body.into_servu_body(),
                meta.client_upgrade.take(),
            )
            .await
            {
                Ok(resp) => {
                    ctx.upstream_addr = Some(target.cluster_or_host.clone());
                    ctx.upstream_status = Some(resp.status().as_u16());
                    ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                    resp
                }
                Err(sc) => build_error_page(sc, &state.config.http.server_tokens),
            };
        }
    }

    // Materialize request body for replayable routes (retries, hedging, mirroring, cache)
    let body_bytes = match body.materialize(max_body).await {
        Ok(b) => b,
        Err(sc) => return build_error_page(sc, &state.config.http.server_tokens),
    };

    // Envoy Fire-and-Forget Traffic Mirroring / Shadowing (`mirror`)
    if want_mirror && let Some(ref mirror_target) = loc.mirror_uri {
        let shadow_state = Arc::clone(state);
        let shadow_url = ctx.interpolate(mirror_target);
        let shadow_method = ctx.method.clone();
        let shadow_headers = ctx.headers.clone();
        let shadow_body = if loc.mirror_request_body {
            body_bytes.clone()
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

    // Response Cache (`proxy_cache`) & NGINX+ `PURGE`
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
            let payload = serde_json::json!({
                "purged": purged,
                "key": cache_key,
            });
            return Response::builder()
                .status(status)
                .header(header::CONTENT_TYPE, "application/json")
                .body(full_body(format!("{payload}\n")))
                .unwrap_or_else(|_| build_error_page(status, &state.config.http.server_tokens));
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
                    let upstream_resp = forward_to_upstream_with_retries(
                        state,
                        loc,
                        &target,
                        ctx,
                        &body_bytes,
                        meta,
                    )
                    .await;

                    match upstream_resp {
                        Ok(resp) => {
                            let (parts, resp_body) = resp.into_parts();
                            let cache_cap = if cz.config.max_size_bytes > 0 {
                                cz.config.max_size_bytes.min(64 * 1024 * 1024) as usize
                            } else {
                                64 * 1024 * 1024
                            };
                            let collected =
                                match crate::body::collect_body_bytes_limited(resp_body, cache_cap)
                                    .await
                                {
                                    Ok(b) => b,
                                    Err(_) => {
                                        drop(lock_owner);
                                        return build_error_page(
                                            StatusCode::BAD_GATEWAY,
                                            &state.config.http.server_tokens,
                                        );
                                    }
                                };
                            let no_cache = loc.proxy_no_cache_vars.iter().any(|v| {
                                let val = ctx.interpolate(v);
                                !val.is_empty() && val != "0"
                            });
                            let has_set_cookie = parts.headers.contains_key(header::SET_COOKIE);
                            let vary_star = parts
                                .headers
                                .get(header::VARY)
                                .and_then(|v| v.to_str().ok())
                                .is_some_and(|v| v.split(',').any(|p| p.trim() == "*"));
                            let cc_hdr = parts
                                .headers
                                .get(header::CACHE_CONTROL)
                                .and_then(|v| v.to_str().ok());
                            if !no_cache
                                && !has_set_cookie
                                && !vary_star
                                && let Some(ttl) = resolve_cache_ttl(
                                    parts.status.as_u16(),
                                    cc_hdr,
                                    &loc.proxy_cache_valid,
                                )
                            {
                                let now = SystemTime::now()
                                    .duration_since(UNIX_EPOCH)
                                    .unwrap_or(Duration::ZERO)
                                    .as_millis() as u64;
                                let headers_vec: Vec<(String, String)> = parts
                                    .headers
                                    .iter()
                                    .filter_map(|(k, v)| {
                                        v.to_str()
                                            .ok()
                                            .map(|vs| (k.as_str().to_owned(), vs.to_owned()))
                                    })
                                    .collect();
                                cz.put(CachedResponse {
                                    key: cache_key,
                                    status: parts.status.as_u16(),
                                    headers: headers_vec,
                                    body: collected.clone(),
                                    etag: parts
                                        .headers
                                        .get(header::ETAG)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    last_modified: parts
                                        .headers
                                        .get(header::LAST_MODIFIED)
                                        .and_then(|v| v.to_str().ok())
                                        .map(str::to_owned),
                                    created_ms: now,
                                    expires_ms: now + (ttl.as_millis() as u64),
                                });
                            }
                            drop(lock_owner);
                            let mut out = Response::from_parts(parts, full_body(collected));
                            out.headers_mut().insert(
                                HeaderName::from_static("x-cache-status"),
                                HeaderValue::from_static(ctx.cache_status.unwrap_or("MISS")),
                            );
                            return out;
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

    match forward_to_upstream_with_retries(state, loc, &target, ctx, &body_bytes, meta).await {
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

fn build_response_from_cache(cached: &CachedResponse, label: &'static str) -> Response<ServuBody> {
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
    builder
        .body(full_body(cached.body.clone()))
        .expect("cached response")
}

async fn forward_to_upstream_with_retries(
    state: &Arc<ProxyRuntimeState>,
    loc: &LocationConfig,
    target: &ParsedPassTarget,
    ctx: &mut RequestContext,
    body: &Bytes,
    meta: &mut IncomingMeta,
) -> std::result::Result<Response<ServuBody>, StatusCode> {
    let upstream_path_and_query = build_upstream_uri(loc, target, &ctx.uri);
    let cluster_opt = state.upstreams.get_http(&target.cluster_or_host);

    let Some(cluster) = cluster_opt else {
        let t0 = Instant::now();
        return match send_streaming_backend_request(
            state,
            loc,
            target,
            &target.cluster_or_host,
            &upstream_path_and_query,
            ctx,
            full_body(body.clone()),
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

    let sticky_token = extract_sticky_token(&cluster, ctx);
    let hash_key = match &cluster.method {
        servu_config::LoadBalanceMethod::Hash { key_template, .. } => {
            Some(ctx.interpolate(key_template))
        }
        _ => None,
    };

    let is_upgrade = is_websocket_upgrade(&ctx.headers);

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

        let result = send_streaming_backend_request(
            state,
            loc,
            target,
            &peer_addr,
            &upstream_path_and_query,
            ctx,
            full_body(body.clone()),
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
                let resp_len = resp.body().size_hint().exact().unwrap_or(0);
                cluster.record_outcome(
                    &lease.peer,
                    Some(code),
                    elapsed,
                    body.len() as u64,
                    resp_len,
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
) -> std::result::Result<Response<ServuBody>, StatusCode> {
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
        let res = send_streaming_backend_request(
            &state1,
            &loc1,
            &target1,
            &peer1_addr,
            &pq1,
            &ctx1,
            full_body(body1),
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
                    cluster.record_outcome(&l1.peer, Some(resp.status().as_u16()), elapsed, body.len() as u64, resp.body().size_hint().exact().unwrap_or(0), false);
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
                        if let Ok(resp2) = send_streaming_backend_request(state, loc, target, &l2.peer.address, upstream_pq, ctx, full_body(body.clone()), None).await {
                            cluster.record_outcome(&l2.peer, Some(resp2.status().as_u16()), t2.elapsed(), body.len() as u64, resp2.body().size_hint().exact().unwrap_or(0), false);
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
                    resp.body().size_hint().exact().unwrap_or(0),
                    false,
                );
                ctx.upstream_addr = Some(l1.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                Ok(resp)
            }
            Err(sc) => {
                cluster.record_outcome(&l1.peer, None, t0.elapsed(), body.len() as u64, 0, true);
                Err(sc)
            }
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
        let res = send_streaming_backend_request(
            &state2,
            &loc2,
            &target2,
            &peer2_addr,
            &pq2,
            &ctx2,
            full_body(body2),
            None,
        )
        .await;
        (res, lease2)
    });

    tokio::select! {
        (res1, l1) = &mut primary_fut => {
            if let Ok(mut resp) = res1 {
                cluster.record_outcome(&l1.peer, Some(resp.status().as_u16()), t0.elapsed(), body.len() as u64, resp.body().size_hint().exact().unwrap_or(0), false);
                if let Some(ref sc) = l1.set_sticky_cookie
                    && let Ok(hv) = HeaderValue::from_str(sc)
                {
                    resp.headers_mut().append(header::SET_COOKIE, hv);
                }
                ctx.upstream_addr = Some(l1.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                Ok(resp)
            } else {
                cluster.record_outcome(&l1.peer, None, t0.elapsed(), body.len() as u64, 0, true);
                let (res2, l2) = hedge_fut.await;
                let mut resp = match res2 {
                    Ok(r) => r,
                    Err(sc) => {
                        cluster.record_outcome(&l2.peer, None, t_hedge.elapsed(), body.len() as u64, 0, true);
                        return Err(sc);
                    }
                };
                cluster.record_outcome(&l2.peer, Some(resp.status().as_u16()), t_hedge.elapsed(), body.len() as u64, resp.body().size_hint().exact().unwrap_or(0), false);
                if let Some(ref sc) = l2.set_sticky_cookie
                    && let Ok(hv) = HeaderValue::from_str(sc)
                {
                    resp.headers_mut().append(header::SET_COOKIE, hv);
                }
                ctx.upstream_addr = Some(l2.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t_hedge.elapsed().as_secs_f64());
                Ok(resp)
            }
        }
        (res2, l2) = &mut hedge_fut => {
            if let Ok(mut resp) = res2 {
                cluster.record_outcome(&l2.peer, Some(resp.status().as_u16()), t_hedge.elapsed(), body.len() as u64, resp.body().size_hint().exact().unwrap_or(0), false);
                if let Some(ref sc) = l2.set_sticky_cookie
                    && let Ok(hv) = HeaderValue::from_str(sc)
                {
                    resp.headers_mut().append(header::SET_COOKIE, hv);
                }
                resp.headers_mut().insert(
                    HeaderName::from_static("x-envoy-hedged"),
                    HeaderValue::from_static("true"),
                );
                ctx.upstream_addr = Some(l2.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t_hedge.elapsed().as_secs_f64());
                Ok(resp)
            } else {
                cluster.record_outcome(&l2.peer, None, t_hedge.elapsed(), body.len() as u64, 0, true);
                let (res1, l1) = primary_fut.await;
                let mut resp = match res1 {
                    Ok(r) => r,
                    Err(sc) => {
                        cluster.record_outcome(&l1.peer, None, t0.elapsed(), body.len() as u64, 0, true);
                        return Err(sc);
                    }
                };
                cluster.record_outcome(&l1.peer, Some(resp.status().as_u16()), t0.elapsed(), body.len() as u64, resp.body().size_hint().exact().unwrap_or(0), false);
                if let Some(ref sc) = l1.set_sticky_cookie
                    && let Ok(hv) = HeaderValue::from_str(sc)
                {
                    resp.headers_mut().append(header::SET_COOKIE, hv);
                }
                ctx.upstream_addr = Some(l1.peer.address.clone());
                ctx.upstream_status = Some(resp.status().as_u16());
                ctx.upstream_response_time_secs = Some(t0.elapsed().as_secs_f64());
                Ok(resp)
            }
        }
    }
}

/// Send a streaming HTTP/1.1, HTTP/2 (gRPC), HTTPS, WebSocket, or PROXY-protocol request
/// to a single upstream backend peer and return a streaming `Response<ServuBody>`.
#[allow(clippy::too_many_arguments)]
async fn send_streaming_backend_request(
    state: &Arc<ProxyRuntimeState>,
    loc: &LocationConfig,
    target: &ParsedPassTarget,
    peer_addr: &str,
    upstream_pq: &str,
    ctx: &RequestContext,
    body: ServuBody,
    client_upgrade: Option<OnUpgrade>,
) -> std::result::Result<Response<ServuBody>, StatusCode> {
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
            .body(body)
            .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
        *req.headers_mut() = out_headers;

        let resp = tokio::time::timeout(loc.proxy_read_timeout, state.http_pool.request(req))
            .await
            .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
            .map_err(|_| StatusCode::BAD_GATEWAY)?;

        let (parts, incoming_body) = resp.into_parts();
        let mut out_resp = Response::from_parts(parts, incoming_to_servu_body(incoming_body));
        strip_hidden_upstream_headers(loc, &mut out_resp);
        return Ok(out_resp);
    }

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
        let sni_host = loc.proxy_ssl_name.as_deref().unwrap_or_else(|| {
            let stripped = servu_core::variables::strip_host_port(peer_addr);
            stripped
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .unwrap_or(stripped)
        });
        let server_name =
            ServerName::try_from(sni_host.to_owned()).map_err(|_| StatusCode::BAD_GATEWAY)?;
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
                body,
                loc,
            )
            .await;
        }
        return drive_h1_upstream(
            tls_stream,
            ctx.method.clone(),
            upstream_pq,
            out_headers,
            body,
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
            body,
            loc,
        )
        .await
    } else {
        drive_h1_upstream(
            tcp,
            ctx.method.clone(),
            upstream_pq,
            out_headers,
            body,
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
    body: ServuBody,
    loc: &LocationConfig,
    client_upgrade: Option<OnUpgrade>,
) -> std::result::Result<Response<ServuBody>, StatusCode>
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
        .body(body)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *req.headers_mut() = headers;

    let mut resp = tokio::time::timeout(loc.proxy_read_timeout, sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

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
        return Ok(Response::from_parts(parts, empty_body()));
    }

    let (parts, incoming) = resp.into_parts();
    let mut out_resp = Response::from_parts(parts, incoming_to_servu_body(incoming));
    strip_hidden_upstream_headers(loc, &mut out_resp);
    Ok(out_resp)
}

async fn drive_h2_upstream<S>(
    stream: S,
    method: Method,
    full_uri: &str,
    headers: HeaderMap,
    body: ServuBody,
    loc: &LocationConfig,
) -> std::result::Result<Response<ServuBody>, StatusCode>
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
        .body(body)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    *req.headers_mut() = headers;

    let resp = tokio::time::timeout(loc.proxy_read_timeout, sender.send_request(req))
        .await
        .map_err(|_| StatusCode::GATEWAY_TIMEOUT)?
        .map_err(|_| StatusCode::BAD_GATEWAY)?;

    let (parts, incoming) = resp.into_parts();
    let mut out_resp = Response::from_parts(parts, incoming_to_servu_body(incoming));
    strip_hidden_upstream_headers(loc, &mut out_resp);
    Ok(out_resp)
}

/// Apply NGINX `sub_filter` replacements to matching text/HTML responses.
async fn maybe_apply_sub_filters(
    loc: &LocationConfig,
    ctx: &RequestContext,
    resp: Response<ServuBody>,
) -> Response<ServuBody> {
    if loc.sub_filters.is_empty() {
        return resp;
    }
    if resp.headers().contains_key(header::CONTENT_ENCODING) {
        return resp;
    }
    let ct = resp
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let mime = ct.split(';').next().unwrap_or("").trim();
    let type_ok = loc
        .sub_filter_types
        .iter()
        .any(|t| t == "*" || t.eq_ignore_ascii_case(mime));
    if !type_ok {
        return resp;
    }
    if let Some(exact) = resp.body().size_hint().exact()
        && exact > MAX_TRANSFORM_BUFFER_BYTES
    {
        return resp;
    }

    let (mut parts, body) = resp.into_parts();
    let Ok(bytes) =
        crate::body::collect_body_bytes_limited(body, MAX_TRANSFORM_BUFFER_BYTES as usize).await
    else {
        return Response::from_parts(parts, empty_body());
    };
    let mut text = String::from_utf8_lossy(&bytes).into_owned();
    let mut modified = false;

    for (search_tmpl, rep_tmpl) in &loc.sub_filters {
        let needle = ctx.interpolate(search_tmpl);
        if needle.is_empty() {
            continue;
        }
        let replacement = ctx.interpolate(rep_tmpl);
        if text.contains(&needle) {
            if loc.sub_filter_once {
                text = text.replacen(&needle, &replacement, 1);
            } else {
                text = text.replace(&needle, &replacement);
            }
            modified = true;
        }
    }

    if modified {
        let new_bytes = Bytes::from(text);
        if let Ok(hv) = HeaderValue::from_str(&new_bytes.len().to_string()) {
            parts.headers.insert(header::CONTENT_LENGTH, hv);
        }
        parts.headers.remove(header::ETAG);
        if !loc.sub_filter_last_modified {
            parts.headers.remove(header::LAST_MODIFIED);
        }
        Response::from_parts(parts, full_body(new_bytes))
    } else {
        Response::from_parts(parts, full_body(bytes))
    }
}

fn build_outbound_headers(
    state: &ProxyRuntimeState,
    loc: &LocationConfig,
    ctx: &RequestContext,
    peer_addr: &str,
    keep_upgrade: bool,
) -> HeaderMap {
    let mut hdrs = ctx.headers.clone();

    // Strip RFC 9110 §7.6.1 Connection-nominated hop-by-hop headers first
    let nominated: Vec<String> = hdrs
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|tok| tok.trim().to_ascii_lowercase())
        .filter(|tok| !tok.is_empty())
        .collect();
    for name in nominated {
        if keep_upgrade && name == "upgrade" {
            continue;
        }
        hdrs.remove(name.as_str());
    }

    for hop in [
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailer",
        "transfer-encoding",
    ] {
        hdrs.remove(hop);
    }
    if !keep_upgrade {
        hdrs.remove(header::CONNECTION);
        hdrs.remove(header::UPGRADE);
    } else {
        hdrs.insert(header::CONNECTION, HeaderValue::from_static("Upgrade"));
    }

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
            // Unconditionally overwrite X-Real-IP to prevent client IP spoofing
            hdrs.insert(HeaderName::from_static("x-real-ip"), hv);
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

    if !hdrs.contains_key(header::HOST)
        && let Ok(hv) = HeaderValue::from_str(peer_addr)
    {
        hdrs.insert(header::HOST, hv);
    }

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

fn strip_hidden_upstream_headers(loc: &LocationConfig, resp: &mut Response<ServuBody>) {
    // Strip hop-by-hop headers from upstream responses (RFC 9110 §7.6.1 / RFC 9113 §8.2.2)
    let nominated: Vec<String> = resp
        .headers()
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|s| s.split(','))
        .map(|tok| tok.trim().to_ascii_lowercase())
        .filter(|tok| !tok.is_empty())
        .collect();
    for name in nominated {
        resp.headers_mut().remove(name.as_str());
    }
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
        resp.headers_mut().remove(hop);
    }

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

    if let Ok(hv) = HeaderValue::from_str(&format!("{host}-shadow")) {
        headers.insert(header::HOST, hv);
    }
    let url = format!("http://{host}{path_and_query}");
    if let Ok(uri) = url.parse::<Uri>()
        && let Ok(mut req) = Request::builder()
            .method(method)
            .uri(uri)
            .body(full_body(body))
    {
        *req.headers_mut() = headers;
        let _ = tokio::time::timeout(Duration::from_secs(3), state.http_pool.request(req)).await;
    }
}

fn render_return_action(
    ret: &servu_config::ReturnAction,
    ctx: &RequestContext,
) -> Response<ServuBody> {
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
        .body(full_body(text))
        .unwrap_or_else(|_| build_error_page(StatusCode::INTERNAL_SERVER_ERROR, &ServerTokens::Off))
}

fn redirect_response(status: StatusCode, location_url: &str) -> Response<ServuBody> {
    let Ok(hv) = HeaderValue::from_str(location_url) else {
        return build_error_page(StatusCode::BAD_REQUEST, &ServerTokens::Off);
    };
    Response::builder()
        .status(status)
        .header(header::LOCATION, hv)
        .body(empty_body())
        .unwrap_or_else(|_| build_error_page(StatusCode::BAD_REQUEST, &ServerTokens::Off))
}

fn apply_location_headers(
    loc: &LocationConfig,
    ctx: &RequestContext,
    resp: &mut Response<ServuBody>,
) {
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

fn compute_max_request_body(cfg: &ServuConfig) -> usize {
    const HARD_CAP: u64 = 1 << 30;
    let mut max = cfg.http.client_max_body_size;
    let mut unlimited = max == 0;
    for srv in &cfg.http.servers {
        for v in std::iter::once(srv.client_max_body_size)
            .chain(srv.locations.iter().map(|l| l.client_max_body_size))
            .flatten()
        {
            unlimited |= v == 0;
            max = max.max(v);
        }
    }
    if unlimited {
        HARD_CAP as usize
    } else {
        max.min(HARD_CAP) as usize
    }
}

fn finalize_common_headers(
    state: &ProxyRuntimeState,
    ctx: &RequestContext,
    advertise_h3_port: Option<u16>,
    resp: &mut Response<ServuBody>,
) {
    if let Some(ref hv) = state.server_header_value {
        resp.headers_mut()
            .entry(header::SERVER)
            .or_insert_with(|| hv.clone());
    }

    if state.config.http.generate_request_id
        && !ctx.request_id.is_empty()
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

async fn maybe_gzip_compress(
    state: &ProxyRuntimeState,
    req_headers: &HeaderMap,
    method: &Method,
    resp: Response<ServuBody>,
) -> Response<ServuBody> {
    if !state.config.http.gzip || *method == Method::HEAD {
        return resp;
    }
    if resp.headers().contains_key(header::CONTENT_ENCODING) {
        return resp;
    }
    let accepts_gzip = req_headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(client_accepts_gzip);
    if !accepts_gzip {
        return resp;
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
        return resp;
    }

    // Never buffer large downloads (> 2 MiB) just to gzip them; keep them streaming!
    let known = resp.body().size_hint().exact();
    if let Some(sz) = known {
        if sz < state.config.http.gzip_min_length as u64 || sz > MAX_TRANSFORM_BUFFER_BYTES {
            return resp;
        }
    } else {
        // Unknown-length streaming responses stay streaming!
        return resp;
    }

    let (mut parts, body) = resp.into_parts();
    let Ok(raw_bytes) = collect_body_bytes(body).await else {
        return Response::from_parts(parts, empty_body());
    };
    if raw_bytes.len() < state.config.http.gzip_min_length {
        return Response::from_parts(parts, full_body(raw_bytes));
    }

    let level = Compression::new(state.config.http.gzip_comp_level);
    let mut encoder = GzEncoder::new(Vec::with_capacity(raw_bytes.len() / 2), level);
    if encoder.write_all(&raw_bytes).is_ok()
        && let Ok(compressed) = encoder.finish()
        && compressed.len() < raw_bytes.len()
    {
        let len = compressed.len();
        parts
            .headers
            .insert(header::CONTENT_ENCODING, HeaderValue::from_static("gzip"));
        if let Ok(hv) = HeaderValue::from_str(&len.to_string()) {
            parts.headers.insert(header::CONTENT_LENGTH, hv);
        }
        // RFC 9110 §8.8.3: weaken strong ETag when applying content coding
        if let Some(etag_val) = parts
            .headers
            .get(header::ETAG)
            .and_then(|v| v.to_str().ok())
            .map(str::to_owned)
            && !etag_val.starts_with("W/")
            && let Ok(weak) = HeaderValue::from_str(&format!("W/{etag_val}"))
        {
            parts.headers.insert(header::ETAG, weak);
        }
        if state.config.http.gzip_vary {
            let already_has_ae = parts
                .headers
                .get_all(header::VARY)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|s| {
                    s.split(',')
                        .any(|tok| tok.trim().eq_ignore_ascii_case("accept-encoding"))
                });
            if !already_has_ae {
                parts
                    .headers
                    .append(header::VARY, HeaderValue::from_static("Accept-Encoding"));
            }
        }
        return Response::from_parts(parts, full_body(compressed));
    }

    Response::from_parts(parts, full_body(raw_bytes))
}

fn client_accepts_gzip(ae: &str) -> bool {
    for part in ae.split(',') {
        let mut segs = part.split(';');
        let encoding = segs.next().unwrap_or("").trim();
        if !encoding.eq_ignore_ascii_case("gzip") && !encoding.eq_ignore_ascii_case("x-gzip") {
            continue;
        }
        let mut q: f32 = 1.0;
        for param in segs {
            if let Some(qv) = param.trim().strip_prefix("q=")
                && let Ok(parsed) = qv.trim().parse::<f32>()
            {
                q = parsed;
            }
        }
        if q > 0.0 {
            return true;
        }
    }
    false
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

fn escape_html(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            _ => out.push(ch),
        }
    }
    out
}

pub fn build_error_page(status: StatusCode, tokens: &ServerTokens) -> Response<ServuBody> {
    let footer = escape_html(&match tokens {
        ServerTokens::On | ServerTokens::Build => format!("servu/{}", env!("CARGO_PKG_VERSION")),
        ServerTokens::Off => "servu".into(),
        ServerTokens::Custom(s) => s.clone(),
    });
    let code = status.as_u16();
    let title = status.canonical_reason().unwrap_or("Error");
    let detail = match status {
        StatusCode::UNAUTHORIZED => "Authentication is required.",
        StatusCode::NOT_FOUND => "The requested resource does not exist.",
        _ => "The request could not be completed.",
    };
    let html = format!(
        "<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content=\"width=device-width,initial-scale=1\"><title>{code} {title}</title><style>:root{{color-scheme:dark light}}body{{margin:0;min-height:100vh;display:grid;place-items:center;padding:24px;background:#0b0f14;color:#e6edf3;font:14px/1.5 system-ui,sans-serif}}main{{max-width:340px;width:100%;padding:24px;border:1px solid #243040;border-radius:12px;background:#121821}}b{{font:600 13px ui-monospace,monospace;color:#60a5fa}}h1{{margin:6px 0;font-size:20px;font-weight:600}}p{{margin:0 0 16px;color:#8b98a8}}footer{{font-size:11px;color:#6b7785;border-top:1px solid #243040;padding-top:10px}}@media(prefers-color-scheme:light){{body{{background:#f6f8fa;color:#111827}}main{{background:#fff;border-color:#d8dee6}}b{{color:#2563eb}}p,footer{{color:#5b6472}}footer{{border-color:#d8dee6}}}}</style><main><b>{code}</b><h1>{title}</h1><p>{detail}</p><footer>{footer}</footer></main></html>"
    );
    let mut res = Response::new(full_body(html));
    *res.status_mut() = status;
    res.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    res
}

#[cfg(test)]
mod error_page_tests {
    use super::*;
    use http_body_util::BodyExt;

    #[tokio::test]
    async fn error_pages_are_under_1kb_and_escaped() {
        for status in [StatusCode::UNAUTHORIZED, StatusCode::NOT_FOUND] {
            let resp = build_error_page(status, &ServerTokens::Off);
            assert_eq!(resp.status(), status);
            let bytes = resp.into_body().collect().await.unwrap().to_bytes();
            assert!(
                bytes.len() < 1024,
                "{status} page was {} bytes (must be < 1024)",
                bytes.len()
            );
            let html = std::str::from_utf8(&bytes).unwrap();
            assert!(html.contains(&status.as_u16().to_string()));
        }
        let xss = build_error_page(
            StatusCode::NOT_FOUND,
            &ServerTokens::Custom("<script>x</script>".into()),
        );
        let html = std::str::from_utf8(&xss.into_body().collect().await.unwrap().to_bytes())
            .unwrap()
            .to_owned();
        assert!(!html.contains("<script>"));
        assert!(html.contains("&lt;script&gt;"));
    }
}
