//! Management & observability control plane:
//! - Angie `/status/*` JSON tree API
//! - NGINX Plus `/api/9/*` dynamic upstream & keyval REST API
//! - Prometheus `/metrics` OpenMetrics exporter
//! - HAProxy `/stats` HTML & JSON dashboard
//! - Classic NGINX `stub_status` text output

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use chrono::{TimeZone, Utc};
use http::{Method, Response, StatusCode, header};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use servu_cache::CacheManager;
use servu_config::{
    HttpServerConfig, ListenConfig, LocationConfig, ServuConfig, StreamServerConfig,
    UpstreamConfig, UpstreamServerConfig,
};
use servu_core::net::parse_duration;
use servu_core::telemetry::TelemetryRegistry;
use servu_core::variables::KeyValStore;
use servu_security::SecurityManager;
use servu_upstream::{PeerPatch, UpstreamCluster, UpstreamManager};

/// Boxed `Send` future for async runtime control-plane operations.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Summary returned when a live configuration change is applied without restart.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ConfigApplyResult {
    pub generation: u64,
    pub http_servers: usize,
    pub http_upstreams: usize,
    pub stream_servers: usize,
}

/// Optional parameters for `/api/9/servu/containers/{generate|sync}`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContainerSyncPayload {
    pub socket: Option<String>,
    pub exposed_by_default: Option<bool>,
    pub network: Option<String>,
}

/// Live runtime controller enabling zero-restart config tweaks and Docker/Podman sync.
pub trait RuntimeConfigController: Send + Sync + std::fmt::Debug {
    fn current_config(&self) -> Arc<ServuConfig>;
    fn apply_config(
        &self,
        new_config: ServuConfig,
    ) -> BoxFuture<'_, Result<ConfigApplyResult, String>>;
    fn reload_from_disk(&self) -> BoxFuture<'_, Result<ConfigApplyResult, String>>;
    fn render_conf(&self, cfg: &ServuConfig) -> String;
    fn list_containers(&self) -> BoxFuture<'_, Result<Value, String>>;
    fn generate_containers(
        &self,
        req: ContainerSyncPayload,
    ) -> BoxFuture<'_, Result<Value, String>>;
    fn sync_containers(&self, req: ContainerSyncPayload) -> BoxFuture<'_, Result<Value, String>>;
    fn patch_container_override(
        &self,
        id_or_name: String,
        patch: Value,
    ) -> BoxFuture<'_, Result<Value, String>>;
}

/// Shared control-plane state exposed to management & metrics endpoints.
#[derive(Debug, Clone)]
pub struct ApiContext {
    pub config: Arc<ServuConfig>,
    pub telemetry: Arc<TelemetryRegistry>,
    pub upstreams: Arc<UpstreamManager>,
    pub caches: Arc<CacheManager>,
    pub security: Arc<SecurityManager>,
    pub keyvals: Arc<KeyValStore>,
    pub controller: Option<Arc<dyn RuntimeConfigController>>,
}

/// JSON payload for `POST /api/9/http/upstreams/{name}/servers`.
#[derive(Debug, Deserialize)]
struct AddServerPayload {
    server: String,
    weight: Option<u32>,
    max_conns: Option<u32>,
    max_fails: Option<u32>,
    fail_timeout: Option<String>,
    slow_start: Option<String>,
    backup: Option<bool>,
    down: Option<bool>,
    drain: Option<bool>,
    route: Option<String>,
}

impl AddServerPayload {
    fn try_into_config(self) -> std::result::Result<UpstreamServerConfig, String> {
        let trimmed = self.server.trim();
        if trimmed.is_empty()
            || trimmed.len() > 255
            || trimmed
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return Err("invalid upstream server address".into());
        }
        // Require host:port (or [ipv6]:port)
        let has_port = if let Some(rest) = trimmed.strip_prefix('[') {
            rest.split_once("]:")
                .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        } else {
            trimmed
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok())
        };
        if !has_port {
            return Err("server must be in host:port format".into());
        }
        let mut cfg = UpstreamServerConfig::new(trimmed);
        if let Some(w) = self.weight {
            cfg.weight = w.max(1);
        }
        if let Some(mc) = self.max_conns {
            cfg.max_conns = mc;
        }
        if let Some(mf) = self.max_fails {
            cfg.max_fails = mf;
        }
        if let Some(ref ft) = self.fail_timeout {
            cfg.fail_timeout =
                parse_duration(ft).map_err(|e| format!("invalid fail_timeout: {e}"))?;
        }
        if let Some(ref ss) = self.slow_start {
            cfg.slow_start = parse_duration(ss).map_err(|e| format!("invalid slow_start: {e}"))?;
        }
        if let Some(b) = self.backup {
            cfg.backup = b;
        }
        if let Some(dn) = self.down {
            cfg.down = dn;
        }
        if let Some(dr) = self.drain {
            cfg.drain = dr;
        }
        if let Some(ref route) = self.route
            && route
                .bytes()
                .any(|b| b == b'\r' || b == b'\n' || b == b';' || b.is_ascii_control())
        {
            return Err("invalid route token".into());
        }
        cfg.route = self.route;
        Ok(cfg)
    }
}

fn html_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            c => out.push(c),
        }
    }
    out
}

fn prom_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => {}
            c => out.push(c),
        }
    }
    out
}

fn json_response(status: StatusCode, body: &Value) -> Response<Bytes> {
    let payload = serde_json::to_vec_pretty(body).unwrap_or_else(|_| b"{}".to_vec());
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, "application/json; charset=utf-8")
        .header(header::CACHE_CONTROL, "no-store")
        .body(Bytes::from(payload))
        .expect("valid json response")
}

fn text_response(status: StatusCode, content_type: &'static str, body: String) -> Response<Bytes> {
    Response::builder()
        .status(status)
        .header(header::CONTENT_TYPE, content_type)
        .header(header::CACHE_CONTROL, "no-store")
        .body(Bytes::from(body))
        .expect("valid text response")
}

/// Build the complete Angie `/status/` JSON document.
pub fn build_angie_status_tree(ctx: &ApiContext) -> Value {
    let g = &ctx.telemetry.global;
    let load_ts = Utc
        .timestamp_millis_opt(g.last_reload_epoch_ms.load(Ordering::Relaxed) as i64)
        .single()
        .map(|dt| dt.to_rfc3339())
        .unwrap_or_default();

    let mut server_zones = serde_json::Map::new();
    for entry in ctx.telemetry.http_server_zones.iter() {
        server_zones.insert(
            entry.key().clone(),
            serde_json::to_value(entry.value().snapshot()).unwrap_or(Value::Null),
        );
    }

    let mut location_zones = serde_json::Map::new();
    for entry in ctx.telemetry.http_location_zones.iter() {
        location_zones.insert(
            entry.key().clone(),
            serde_json::to_value(entry.value().snapshot()).unwrap_or(Value::Null),
        );
    }

    let mut http_upstreams = serde_json::Map::new();
    for entry in ctx.upstreams.http_clusters.iter() {
        http_upstreams.insert(
            entry.key().clone(),
            serde_json::to_value(entry.value().snapshot()).unwrap_or(Value::Null),
        );
    }

    let mut caches = serde_json::Map::new();
    for entry in ctx.telemetry.cache_zones.iter() {
        let st = entry.value();
        caches.insert(
            entry.key().clone(),
            json!({
                "size": st.size_bytes.load(Ordering::Relaxed),
                "max_size": st.max_size_bytes.load(Ordering::Relaxed),
                "hit": {
                    "responses": st.hits.load(Ordering::Relaxed),
                    "bytes": st.bytes_served.load(Ordering::Relaxed),
                },
                "miss": {
                    "responses": st.misses.load(Ordering::Relaxed),
                    "bytes_written": st.bytes_written.load(Ordering::Relaxed),
                },
                "expired": { "responses": st.expired.load(Ordering::Relaxed) },
                "stale": { "responses": st.stale.load(Ordering::Relaxed) },
                "bypass": { "responses": st.bypass.load(Ordering::Relaxed) },
                "purged": st.purged.load(Ordering::Relaxed),
            }),
        );
    }

    let mut limit_reqs = serde_json::Map::new();
    for entry in ctx.telemetry.limit_req_zones.iter() {
        let st = entry.value();
        limit_reqs.insert(
            entry.key().clone(),
            json!({
                "passed": st.passed.load(Ordering::Relaxed),
                "delayed": st.delayed.load(Ordering::Relaxed),
                "rejected": st.rejected.load(Ordering::Relaxed),
                "delayed_dry_run": st.delayed_dry_run.load(Ordering::Relaxed),
                "rejected_dry_run": st.rejected_dry_run.load(Ordering::Relaxed),
            }),
        );
    }

    let mut limit_conns = serde_json::Map::new();
    for entry in ctx.telemetry.limit_conn_zones.iter() {
        let st = entry.value();
        limit_conns.insert(
            entry.key().clone(),
            json!({
                "passed": st.passed.load(Ordering::Relaxed),
                "rejected": st.rejected.load(Ordering::Relaxed),
                "rejected_dry_run": st.rejected_dry_run.load(Ordering::Relaxed),
            }),
        );
    }

    let mut stream_zones = serde_json::Map::new();
    for entry in ctx.telemetry.stream_server_zones.iter() {
        stream_zones.insert(
            entry.key().clone(),
            serde_json::to_value(entry.value().snapshot()).unwrap_or(Value::Null),
        );
    }

    let mut stream_upstreams = serde_json::Map::new();
    for entry in ctx.upstreams.stream_clusters.iter() {
        stream_upstreams.insert(
            entry.key().clone(),
            serde_json::to_value(entry.value().snapshot()).unwrap_or(Value::Null),
        );
    }

    let mut stick_tables = serde_json::Map::new();
    for entry in ctx.security.stick_tables.iter() {
        stick_tables.insert(
            entry.key().clone(),
            serde_json::to_value(entry.value().dump()).unwrap_or(Value::Null),
        );
    }

    let info_obj = json!({
        "version": env!("CARGO_PKG_VERSION"),
        "build": "servu-pure-rust",
        "address": ctx.config.global.envoy_node_id,
        "generation": g.reload_generation.load(Ordering::Relaxed),
        "load_time": load_ts,
        "pid": std::process::id(),
    });

    json!({
        "servu": info_obj.clone(),
        "angie": info_obj.clone(),
        "nginx": info_obj,
        "config_files": ctx.config.loaded_files,
        "connections": {
            "accepted": g.connections_accepted.load(Ordering::Relaxed),
            "dropped": g.connections_dropped.load(Ordering::Relaxed),
            "active": g.connections_active.load(Ordering::Relaxed),
            "idle": g.connections_idle.load(Ordering::Relaxed),
        },
        "ssl": {
            "handshakes": g.ssl_handshakes.load(Ordering::Relaxed),
            "handshakes_failed": g.ssl_handshakes_failed.load(Ordering::Relaxed),
            "session_reuses": g.ssl_session_reuses.load(Ordering::Relaxed),
        },
        "http": {
            "requests": {
                "total": g.requests_total.load(Ordering::Relaxed),
                "current": g.requests_current.load(Ordering::Relaxed),
            },
            "server_zones": server_zones,
            "location_zones": location_zones,
            "upstreams": http_upstreams,
            "caches": caches,
            "limit_reqs": limit_reqs,
            "limit_conns": limit_conns,
            "stick_tables": stick_tables,
        },
        "stream": {
            "server_zones": stream_zones,
            "upstreams": stream_upstreams,
        }
    })
}

/// Handle Angie `/status/...` requests with arbitrary JSON pointer path traversal.
pub fn handle_angie_status(
    ctx: &ApiContext,
    location_prefix: &str,
    uri_path: &str,
) -> Response<Bytes> {
    let root = build_angie_status_tree(ctx);
    let rel = uri_path
        .strip_prefix(location_prefix)
        .unwrap_or(uri_path)
        .trim_matches('/');

    if rel.is_empty() {
        return json_response(StatusCode::OK, &root);
    }

    let mut cursor = &root;
    for seg in rel.split('/').filter(|s| !s.is_empty()) {
        match cursor {
            Value::Object(map) => {
                if let Some(next) = map.get(seg) {
                    cursor = next;
                } else {
                    return json_response(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": "PathNotFound", "segment": seg }),
                    );
                }
            }
            Value::Array(arr) => {
                if let Ok(idx) = seg.parse::<usize>()
                    && let Some(next) = arr.get(idx)
                {
                    cursor = next;
                } else {
                    return json_response(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": "IndexNotFound", "segment": seg }),
                    );
                }
            }
            _ => {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": "LeafReached", "segment": seg }),
                );
            }
        }
    }

    json_response(StatusCode::OK, cursor)
}

/// Handle NGINX Plus `/api/...` read and dynamic write operations (synchronous subset).
pub fn handle_nginx_plus_api(
    ctx: &ApiContext,
    location_prefix: &str,
    method: &Method,
    uri_path: &str,
    body: &[u8],
    write_enabled: bool,
) -> Response<Bytes> {
    handle_nginx_plus_api_sync_inner(ctx, location_prefix, method, uri_path, body, write_enabled)
}

/// Handle NGINX Plus `/api/...` and Servu live control-plane `/api/9/servu/...` operations.
pub async fn handle_nginx_plus_api_async(
    ctx: &ApiContext,
    location_prefix: &str,
    method: &Method,
    uri_path: &str,
    query: Option<&str>,
    body: &[u8],
    write_enabled: bool,
) -> Response<Bytes> {
    let rel = uri_path
        .strip_prefix(location_prefix)
        .unwrap_or(uri_path)
        .trim_matches('/');

    if !rel.is_empty() {
        let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
        if let Some((&ver_str, rest)) = segments.split_first()
            && ver_str
                .parse::<u8>()
                .ok()
                .is_some_and(|v| (1..=9).contains(&v))
            && rest.first() == Some(&"servu")
        {
            if *method != Method::GET && !write_enabled {
                return json_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &json!({ "error": { "status": 405, "text": "API write mode disabled (set 'api write=on;')", "code": "MethodDisabled" } }),
                );
            }
            return handle_servu_live_api(ctx, method, &rest[1..], query, body).await;
        }
    }

    handle_nginx_plus_api_sync_inner(ctx, location_prefix, method, uri_path, body, write_enabled)
}

fn handle_nginx_plus_api_sync_inner(
    ctx: &ApiContext,
    location_prefix: &str,
    method: &Method,
    uri_path: &str,
    body: &[u8],
    write_enabled: bool,
) -> Response<Bytes> {
    let rel = uri_path
        .strip_prefix(location_prefix)
        .unwrap_or(uri_path)
        .trim_matches('/');

    if rel.is_empty() {
        return json_response(StatusCode::OK, &json!([1, 2, 3, 4, 5, 6, 7, 8, 9]));
    }

    let segments: Vec<&str> = rel.split('/').filter(|s| !s.is_empty()).collect();
    let Some((&ver_str, rest)) = segments.split_first() else {
        return json_response(StatusCode::OK, &json!([1, 2, 3, 4, 5, 6, 7, 8, 9]));
    };

    if ver_str
        .parse::<u8>()
        .ok()
        .is_none_or(|v| !(1..=9).contains(&v))
    {
        return json_response(
            StatusCode::NOT_FOUND,
            &json!({ "error": { "status": 404, "text": "Unsupported API version", "code": "VersionNotFound" } }),
        );
    }

    if rest.is_empty() {
        return json_response(
            StatusCode::OK,
            &json!([
                "nginx",
                "servu",
                "processes",
                "connections",
                "ssl",
                "http",
                "stream"
            ]),
        );
    }

    if *method != Method::GET && !write_enabled {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": { "status": 405, "text": "API write mode disabled (set 'api write=on;')", "code": "MethodDisabled" } }),
        );
    }

    // Dynamic HTTP or Stream Upstream Servers CRUD:
    // /api/9/{http|stream}/upstreams/{cluster}/servers[/{id}]
    if rest.len() >= 3 && (rest[0] == "http" || rest[0] == "stream") && rest[1] == "upstreams" {
        let is_http = rest[0] == "http";
        let cluster_name = rest[2];
        let cluster = if is_http {
            ctx.upstreams.get_http(cluster_name)
        } else {
            ctx.upstreams.get_stream(cluster_name)
        };
        let Some(cluster) = cluster else {
            return json_response(
                StatusCode::NOT_FOUND,
                &json!({ "error": { "status": 404, "text": "UpstreamNotFound" } }),
            );
        };

        if rest.len() == 3 && *method == Method::GET {
            return json_response(
                StatusCode::OK,
                &serde_json::to_value(cluster.snapshot()).unwrap_or(Value::Null),
            );
        }

        if rest.get(3) == Some(&"servers") {
            return handle_upstream_servers_crud(&cluster, method, rest.get(4).copied(), body);
        }
    }

    // Dynamic KeyVal store CRUD: /api/9/http/keyvals[/{zone}]
    if rest.len() >= 2 && rest[0] == "http" && rest[1] == "keyvals" {
        return handle_keyvals_crud(&ctx.keyvals, method, rest.get(2).copied(), body);
    }

    // Read-only fallback into unified telemetry tree (GET only)
    if *method != Method::GET {
        return json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": { "status": 405, "text": "MethodNotAllowed" } }),
        );
    }
    let tree = build_angie_status_tree(ctx);
    let mut cursor = &tree;
    for &seg in rest {
        if let Value::Object(map) = cursor
            && let Some(next) = map.get(seg)
        {
            cursor = next;
        } else {
            return json_response(
                StatusCode::NOT_FOUND,
                &json!({ "error": { "status": 404, "text": "PathNotFound", "path": rel } }),
            );
        }
    }
    json_response(StatusCode::OK, cursor)
}

fn json_merge_patch(target: &mut Value, patch: Value) {
    match (target, patch) {
        (Value::Object(t_map), Value::Object(p_map)) => {
            for (k, v) in p_map {
                if v.is_null() {
                    t_map.remove(&k);
                } else {
                    let entry = t_map.entry(k).or_insert(Value::Null);
                    json_merge_patch(entry, v);
                }
            }
        }
        (t, p) => *t = p,
    }
}

fn merge_onto_default<T: Default + Serialize + DeserializeOwned>(
    patch: Value,
) -> Result<T, String> {
    let mut base = serde_json::to_value(T::default()).map_err(|e| e.to_string())?;
    json_merge_patch(&mut base, patch);
    serde_json::from_value(base).map_err(|e| format!("invalid config payload: {e}"))
}

fn parse_http_server_patch(mut patch: Value) -> Result<HttpServerConfig, String> {
    if let Some(obj) = patch.as_object_mut() {
        if let Some(Value::Array(listens)) = obj.get_mut("listens") {
            for l in listens.iter_mut() {
                let mut base =
                    serde_json::to_value(ListenConfig::default()).map_err(|e| e.to_string())?;
                json_merge_patch(&mut base, l.clone());
                *l = base;
            }
        }
        if let Some(Value::Array(locs)) = obj.get_mut("locations") {
            for loc in locs.iter_mut() {
                let mut base =
                    serde_json::to_value(LocationConfig::default()).map_err(|e| e.to_string())?;
                json_merge_patch(&mut base, loc.clone());
                *loc = base;
            }
        }
    }
    merge_onto_default(patch)
}

fn parse_stream_server_patch(mut patch: Value) -> Result<StreamServerConfig, String> {
    if let Some(obj) = patch.as_object_mut()
        && let Some(Value::Array(listens)) = obj.get_mut("listens")
    {
        for l in listens.iter_mut() {
            let mut base =
                serde_json::to_value(ListenConfig::default()).map_err(|e| e.to_string())?;
            json_merge_patch(&mut base, l.clone());
            *l = base;
        }
    }
    merge_onto_default(patch)
}

async fn handle_servu_live_api(
    ctx: &ApiContext,
    method: &Method,
    rest: &[&str],
    query: Option<&str>,
    body: &[u8],
) -> Response<Bytes> {
    let Some(ref ctrl) = ctx.controller else {
        return json_response(
            StatusCode::NOT_IMPLEMENTED,
            &json!({ "error": "LiveRuntimeControllerUnavailable" }),
        );
    };

    if rest.is_empty() {
        return json_response(
            StatusCode::OK,
            &json!(["config", "http", "stream", "containers"]),
        );
    }

    match rest[0] {
        "config" => handle_servu_config_api(ctrl.as_ref(), method, &rest[1..], query, body).await,
        "http" => handle_servu_http_api(ctrl.as_ref(), method, &rest[1..], body).await,
        "stream" => handle_servu_stream_api(ctrl.as_ref(), method, &rest[1..], body).await,
        "containers" => handle_servu_containers_api(ctrl.as_ref(), method, &rest[1..], body).await,
        _ => json_response(StatusCode::NOT_FOUND, &json!({ "error": "PathNotFound" })),
    }
}

async fn handle_servu_config_api(
    ctrl: &dyn RuntimeConfigController,
    method: &Method,
    rest: &[&str],
    query: Option<&str>,
    body: &[u8],
) -> Response<Bytes> {
    if rest == ["reload"] {
        if *method != Method::POST {
            return json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({ "error": "MethodNotAllowed" }),
            );
        }
        return match ctrl.reload_from_disk().await {
            Ok(res) => json_response(
                StatusCode::OK,
                &serde_json::to_value(res).unwrap_or(Value::Null),
            ),
            Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
        };
    }

    if !rest.is_empty() {
        return json_response(StatusCode::NOT_FOUND, &json!({ "error": "PathNotFound" }));
    }

    match *method {
        Method::GET => {
            let cfg = ctrl.current_config();
            let want_conf =
                query.is_some_and(|q| q.split('&').any(|p| p.eq_ignore_ascii_case("format=conf")));
            if want_conf {
                text_response(
                    StatusCode::OK,
                    "text/plain; charset=utf-8",
                    ctrl.render_conf(&cfg),
                )
            } else {
                json_response(
                    StatusCode::OK,
                    &serde_json::to_value(cfg.as_ref()).unwrap_or(Value::Null),
                )
            }
        }
        Method::PUT => {
            let trimmed = std::str::from_utf8(body).unwrap_or_default().trim();
            let new_cfg = if trimmed.starts_with('{') {
                match serde_json::from_str::<ServuConfig>(trimmed) {
                    Ok(c) => c,
                    Err(e) => {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": format!("invalid ServuConfig JSON: {e}") }),
                        );
                    }
                }
            } else {
                let base_dir = ctrl
                    .current_config()
                    .root_file
                    .parent()
                    .unwrap_or_else(|| Path::new("."))
                    .to_path_buf();
                match servu_config::compile_str(trimmed, &base_dir) {
                    Ok(c) => c,
                    Err(e) => {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": format!("config compile failed: {e}") }),
                        );
                    }
                }
            };
            match ctrl.apply_config(new_cfg).await {
                Ok(res) => json_response(
                    StatusCode::OK,
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
            }
        }
        Method::PATCH => {
            let Ok(patch) = serde_json::from_slice::<Value>(body) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "InvalidPatchJson" }),
                );
            };
            let cur = ctrl.current_config();
            let Ok(mut base) = serde_json::to_value(cur.as_ref()) else {
                return json_response(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &json!({ "error": "SerializeFailed" }),
                );
            };
            json_merge_patch(&mut base, patch);
            let new_cfg: ServuConfig = match serde_json::from_value(base) {
                Ok(c) => c,
                Err(e) => {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({ "error": format!("patched config invalid: {e}") }),
                    );
                }
            };
            match ctrl.apply_config(new_cfg).await {
                Ok(res) => json_response(
                    StatusCode::OK,
                    &serde_json::to_value(res).unwrap_or(Value::Null),
                ),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
            }
        }
        _ => json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": "MethodNotAllowed" }),
        ),
    }
}

async fn handle_servu_http_api(
    ctrl: &dyn RuntimeConfigController,
    method: &Method,
    rest: &[&str],
    body: &[u8],
) -> Response<Bytes> {
    let mut cfg = (*ctrl.current_config()).clone();
    match rest {
        ["servers"] => match *method {
            Method::GET => json_response(
                StatusCode::OK,
                &serde_json::to_value(&cfg.http.servers).unwrap_or(Value::Null),
            ),
            Method::POST => {
                let srv = if let Ok(v) = serde_json::from_slice::<Value>(body) {
                    match parse_http_server_patch(v) {
                        Ok(s) => s,
                        Err(e) => {
                            return json_response(StatusCode::BAD_REQUEST, &json!({ "error": e }));
                        }
                    }
                } else {
                    let snippet =
                        format!("events {{}} http {{ {} }}", String::from_utf8_lossy(body));
                    match servu_config::compile_str(&snippet, Path::new(".")) {
                        Ok(mut parsed) if !parsed.http.servers.is_empty() => {
                            parsed.http.servers.remove(0)
                        }
                        Ok(_) => {
                            return json_response(
                                StatusCode::BAD_REQUEST,
                                &json!({ "error": "no server block found" }),
                            );
                        }
                        Err(e) => {
                            return json_response(
                                StatusCode::BAD_REQUEST,
                                &json!({ "error": e.to_string() }),
                            );
                        }
                    }
                };
                cfg.http.servers.push(srv);
                let idx = cfg.http.servers.len() - 1;
                match ctrl.apply_config(cfg).await {
                    Ok(res) => json_response(
                        StatusCode::CREATED,
                        &json!({ "index": idx, "applied": res }),
                    ),
                    Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                }
            }
            _ => json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({ "error": "MethodNotAllowed" }),
            ),
        },
        ["servers", idx_str] => {
            let Ok(idx) = idx_str.parse::<usize>() else {
                return json_response(StatusCode::BAD_REQUEST, &json!({ "error": "InvalidIndex" }));
            };
            if idx >= cfg.http.servers.len() {
                return json_response(StatusCode::NOT_FOUND, &json!({ "error": "ServerNotFound" }));
            }
            match *method {
                Method::GET => json_response(
                    StatusCode::OK,
                    &serde_json::to_value(&cfg.http.servers[idx]).unwrap_or(Value::Null),
                ),
                Method::PUT => {
                    let Ok(v) = serde_json::from_slice::<Value>(body) else {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": "InvalidJsonBody" }),
                        );
                    };
                    let srv = match parse_http_server_patch(v) {
                        Ok(s) => s,
                        Err(e) => {
                            return json_response(StatusCode::BAD_REQUEST, &json!({ "error": e }));
                        }
                    };
                    cfg.http.servers[idx] = srv;
                    match ctrl.apply_config(cfg).await {
                        Ok(res) => {
                            json_response(StatusCode::OK, &json!({ "index": idx, "applied": res }))
                        }
                        Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                    }
                }
                Method::PATCH => {
                    let Ok(patch) = serde_json::from_slice::<Value>(body) else {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": "InvalidPatchJson" }),
                        );
                    };
                    let mut base =
                        serde_json::to_value(&cfg.http.servers[idx]).unwrap_or(Value::Null);
                    json_merge_patch(&mut base, patch);
                    let updated: HttpServerConfig = match serde_json::from_value(base) {
                        Ok(s) => s,
                        Err(e) => {
                            return json_response(
                                StatusCode::BAD_REQUEST,
                                &json!({ "error": format!("invalid server patch: {e}") }),
                            );
                        }
                    };
                    cfg.http.servers[idx] = updated;
                    match ctrl.apply_config(cfg).await {
                        Ok(res) => {
                            json_response(StatusCode::OK, &json!({ "index": idx, "applied": res }))
                        }
                        Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                    }
                }
                Method::DELETE => {
                    cfg.http.servers.remove(idx);
                    match ctrl.apply_config(cfg).await {
                        Ok(res) => json_response(
                            StatusCode::OK,
                            &json!({ "deleted": idx, "applied": res }),
                        ),
                        Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                    }
                }
                _ => json_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &json!({ "error": "MethodNotAllowed" }),
                ),
            }
        }
        ["servers", idx_str, "locations"] => {
            let Ok(idx) = idx_str.parse::<usize>() else {
                return json_response(StatusCode::BAD_REQUEST, &json!({ "error": "InvalidIndex" }));
            };
            if idx >= cfg.http.servers.len() {
                return json_response(StatusCode::NOT_FOUND, &json!({ "error": "ServerNotFound" }));
            }
            match *method {
                Method::GET => json_response(
                    StatusCode::OK,
                    &serde_json::to_value(&cfg.http.servers[idx].locations).unwrap_or(Value::Null),
                ),
                Method::POST => {
                    let Ok(v) = serde_json::from_slice::<Value>(body) else {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": "InvalidJsonBody" }),
                        );
                    };
                    let loc: LocationConfig = match merge_onto_default(v) {
                        Ok(l) => l,
                        Err(e) => {
                            return json_response(StatusCode::BAD_REQUEST, &json!({ "error": e }));
                        }
                    };
                    cfg.http.servers[idx].locations.push(loc);
                    let loc_idx = cfg.http.servers[idx].locations.len() - 1;
                    match ctrl.apply_config(cfg).await {
                        Ok(res) => json_response(
                            StatusCode::CREATED,
                            &json!({ "server_index": idx, "location_index": loc_idx, "applied": res }),
                        ),
                        Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                    }
                }
                _ => json_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &json!({ "error": "MethodNotAllowed" }),
                ),
            }
        }
        ["servers", idx_str, "locations", loc_idx_str] => {
            let (Ok(idx), Ok(loc_idx)) = (idx_str.parse::<usize>(), loc_idx_str.parse::<usize>())
            else {
                return json_response(StatusCode::BAD_REQUEST, &json!({ "error": "InvalidIndex" }));
            };
            if idx >= cfg.http.servers.len() || loc_idx >= cfg.http.servers[idx].locations.len() {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": "LocationNotFound" }),
                );
            }
            match *method {
                Method::PATCH => {
                    let Ok(patch) = serde_json::from_slice::<Value>(body) else {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": "InvalidPatchJson" }),
                        );
                    };
                    let mut base = serde_json::to_value(&cfg.http.servers[idx].locations[loc_idx])
                        .unwrap_or(Value::Null);
                    json_merge_patch(&mut base, patch);
                    let updated: LocationConfig = match serde_json::from_value(base) {
                        Ok(l) => l,
                        Err(e) => {
                            return json_response(
                                StatusCode::BAD_REQUEST,
                                &json!({ "error": format!("invalid location patch: {e}") }),
                            );
                        }
                    };
                    cfg.http.servers[idx].locations[loc_idx] = updated;
                    match ctrl.apply_config(cfg).await {
                        Ok(res) => json_response(StatusCode::OK, &json!({ "applied": res })),
                        Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                    }
                }
                Method::DELETE => {
                    cfg.http.servers[idx].locations.remove(loc_idx);
                    match ctrl.apply_config(cfg).await {
                        Ok(res) => json_response(
                            StatusCode::OK,
                            &json!({ "deleted": loc_idx, "applied": res }),
                        ),
                        Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                    }
                }
                _ => json_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &json!({ "error": "MethodNotAllowed" }),
                ),
            }
        }
        ["upstreams"] => match *method {
            Method::GET => json_response(
                StatusCode::OK,
                &serde_json::to_value(&cfg.http.upstreams).unwrap_or(Value::Null),
            ),
            Method::POST => {
                let Ok(mut v) = serde_json::from_slice::<Value>(body) else {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({ "error": "InvalidJsonBody" }),
                    );
                };
                if let Some(obj) = v.as_object_mut()
                    && let Some(Value::Array(servers)) = obj.get_mut("servers")
                {
                    for s in servers.iter_mut() {
                        if let Some(addr) = s.get("address").and_then(Value::as_str) {
                            let mut base = serde_json::to_value(UpstreamServerConfig::new(addr))
                                .unwrap_or(Value::Null);
                            json_merge_patch(&mut base, s.clone());
                            *s = base;
                        }
                    }
                }
                let up: UpstreamConfig = match merge_onto_default(v) {
                    Ok(u) => u,
                    Err(e) => {
                        return json_response(StatusCode::BAD_REQUEST, &json!({ "error": e }));
                    }
                };
                if up.name.trim().is_empty() {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({ "error": "upstream name is required" }),
                    );
                }
                let name = up.name.clone();
                cfg.http.upstreams.insert(name.clone(), up);
                match ctrl.apply_config(cfg).await {
                    Ok(res) => json_response(
                        StatusCode::CREATED,
                        &json!({ "upstream": name, "applied": res }),
                    ),
                    Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                }
            }
            _ => json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({ "error": "MethodNotAllowed" }),
            ),
        },
        ["upstreams", name] => match *method {
            Method::DELETE => {
                if cfg.http.upstreams.remove(*name).is_none() {
                    return json_response(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": "UpstreamNotFound" }),
                    );
                }
                match ctrl.apply_config(cfg).await {
                    Ok(res) => {
                        json_response(StatusCode::OK, &json!({ "deleted": name, "applied": res }))
                    }
                    Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                }
            }
            _ => json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({ "error": "MethodNotAllowed" }),
            ),
        },
        _ => json_response(StatusCode::NOT_FOUND, &json!({ "error": "PathNotFound" })),
    }
}

async fn handle_servu_stream_api(
    ctrl: &dyn RuntimeConfigController,
    method: &Method,
    rest: &[&str],
    body: &[u8],
) -> Response<Bytes> {
    let mut cfg = (*ctrl.current_config()).clone();
    match rest {
        ["servers"] => match *method {
            Method::GET => json_response(
                StatusCode::OK,
                &serde_json::to_value(&cfg.stream.servers).unwrap_or(Value::Null),
            ),
            Method::POST => {
                let Ok(v) = serde_json::from_slice::<Value>(body) else {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({ "error": "InvalidJsonBody" }),
                    );
                };
                let srv = match parse_stream_server_patch(v) {
                    Ok(s) => s,
                    Err(e) => {
                        return json_response(StatusCode::BAD_REQUEST, &json!({ "error": e }));
                    }
                };
                cfg.stream.servers.push(srv);
                let idx = cfg.stream.servers.len() - 1;
                match ctrl.apply_config(cfg).await {
                    Ok(res) => json_response(
                        StatusCode::CREATED,
                        &json!({ "index": idx, "applied": res }),
                    ),
                    Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                }
            }
            _ => json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({ "error": "MethodNotAllowed" }),
            ),
        },
        ["servers", idx_str] => {
            let Ok(idx) = idx_str.parse::<usize>() else {
                return json_response(StatusCode::BAD_REQUEST, &json!({ "error": "InvalidIndex" }));
            };
            if idx >= cfg.stream.servers.len() {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": "StreamServerNotFound" }),
                );
            }
            match *method {
                Method::DELETE => {
                    cfg.stream.servers.remove(idx);
                    match ctrl.apply_config(cfg).await {
                        Ok(res) => json_response(
                            StatusCode::OK,
                            &json!({ "deleted": idx, "applied": res }),
                        ),
                        Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
                    }
                }
                _ => json_response(
                    StatusCode::METHOD_NOT_ALLOWED,
                    &json!({ "error": "MethodNotAllowed" }),
                ),
            }
        }
        _ => json_response(StatusCode::NOT_FOUND, &json!({ "error": "PathNotFound" })),
    }
}

async fn handle_servu_containers_api(
    ctrl: &dyn RuntimeConfigController,
    method: &Method,
    rest: &[&str],
    body: &[u8],
) -> Response<Bytes> {
    match rest {
        [] if *method == Method::GET => match ctrl.list_containers().await {
            Ok(v) => json_response(StatusCode::OK, &v),
            Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
        },
        ["generate"] if *method == Method::POST => {
            let req = if body.is_empty() {
                ContainerSyncPayload::default()
            } else {
                match serde_json::from_slice::<ContainerSyncPayload>(body) {
                    Ok(r) => r,
                    Err(e) => {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": format!("invalid request JSON: {e}") }),
                        );
                    }
                }
            };
            match ctrl.generate_containers(req).await {
                Ok(v) => json_response(StatusCode::OK, &v),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
            }
        }
        ["sync"] if *method == Method::POST => {
            let req = if body.is_empty() {
                ContainerSyncPayload::default()
            } else {
                match serde_json::from_slice::<ContainerSyncPayload>(body) {
                    Ok(r) => r,
                    Err(e) => {
                        return json_response(
                            StatusCode::BAD_REQUEST,
                            &json!({ "error": format!("invalid request JSON: {e}") }),
                        );
                    }
                }
            };
            match ctrl.sync_containers(req).await {
                Ok(v) => json_response(StatusCode::OK, &v),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
            }
        }
        [id_or_name] if *method == Method::PATCH => {
            let Ok(patch) = serde_json::from_slice::<Value>(body) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "InvalidPatchJson" }),
                );
            };
            match ctrl
                .patch_container_override((*id_or_name).to_string(), patch)
                .await
            {
                Ok(v) => json_response(StatusCode::OK, &v),
                Err(e) => json_response(StatusCode::BAD_REQUEST, &json!({ "error": e })),
            }
        }
        _ => json_response(StatusCode::NOT_FOUND, &json!({ "error": "PathNotFound" })),
    }
}

fn handle_upstream_servers_crud(
    cluster: &Arc<UpstreamCluster>,
    method: &Method,
    id_seg: Option<&str>,
    body: &[u8],
) -> Response<Bytes> {
    match (*method).clone() {
        Method::GET => {
            let snap = cluster.snapshot();
            if let Some(id_str) = id_seg {
                let Ok(id) = id_str.parse::<u64>() else {
                    return json_response(
                        StatusCode::BAD_REQUEST,
                        &json!({ "error": "InvalidServerId" }),
                    );
                };
                if let Some(peer) = snap.peers.into_iter().find(|p| p.id == id) {
                    json_response(
                        StatusCode::OK,
                        &serde_json::to_value(peer).unwrap_or(Value::Null),
                    )
                } else {
                    json_response(
                        StatusCode::NOT_FOUND,
                        &json!({ "error": "UpstreamServerNotFound" }),
                    )
                }
            } else {
                json_response(
                    StatusCode::OK,
                    &serde_json::to_value(snap.peers).unwrap_or(Value::Null),
                )
            }
        }
        Method::POST if id_seg.is_none() => {
            let Ok(payload) = serde_json::from_slice::<AddServerPayload>(body) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "InvalidJsonBody" }),
                );
            };
            if cluster.peers_snapshot_list().len() >= 1024 {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "MaxUpstreamPeersExceeded" }),
                );
            }
            let cfg = match payload.try_into_config() {
                Ok(c) => c,
                Err(msg) => {
                    return json_response(StatusCode::BAD_REQUEST, &json!({ "error": msg }));
                }
            };
            let created = cluster.add_dynamic_peer(cfg);
            json_response(
                StatusCode::CREATED,
                &serde_json::to_value(created).unwrap_or(Value::Null),
            )
        }
        Method::PATCH => {
            let Some(id_str) = id_seg else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "MissingServerId" }),
                );
            };
            let Ok(id) = id_str.parse::<u64>() else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "InvalidServerId" }),
                );
            };
            let Ok(patch) = serde_json::from_slice::<PeerPatch>(body) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "InvalidPatchJson" }),
                );
            };
            match cluster.patch_dynamic_peer(id, patch) {
                Ok(Some(updated)) => json_response(
                    StatusCode::OK,
                    &serde_json::to_value(updated).unwrap_or(Value::Null),
                ),
                Ok(None) => json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": "UpstreamServerNotFound" }),
                ),
                Err(e) => {
                    json_response(StatusCode::BAD_REQUEST, &json!({ "error": e.to_string() }))
                }
            }
        }
        Method::DELETE => {
            let Some(id_str) = id_seg else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "MissingServerId" }),
                );
            };
            let Ok(id) = id_str.parse::<u64>() else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "InvalidServerId" }),
                );
            };
            if cluster.remove_dynamic_peer(id) {
                let snap = cluster.snapshot();
                json_response(
                    StatusCode::OK,
                    &serde_json::to_value(snap.peers).unwrap_or(Value::Null),
                )
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": "UpstreamServerNotFound" }),
                )
            }
        }
        _ => json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": "UnsupportedMethod" }),
        ),
    }
}

fn handle_keyvals_crud(
    store: &KeyValStore,
    method: &Method,
    zone_seg: Option<&str>,
    body: &[u8],
) -> Response<Bytes> {
    if zone_seg.is_none() {
        if *method != Method::GET {
            return json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                &json!({ "error": "UnsupportedMethod" }),
            );
        }
        let mut all = serde_json::Map::new();
        for z in store.zones.iter() {
            let mut m = serde_json::Map::new();
            for kv in z.value().iter() {
                m.insert(kv.key().clone(), Value::String(kv.value().clone()));
            }
            all.insert(z.key().clone(), Value::Object(m));
        }
        return json_response(StatusCode::OK, &Value::Object(all));
    }

    let zone = zone_seg.unwrap_or_default();
    match (*method).clone() {
        Method::GET => {
            let Some(z) = store.zones.get(zone) else {
                return json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": "KeyValZoneNotFound" }),
                );
            };
            let mut m = serde_json::Map::new();
            for kv in z.value().iter() {
                m.insert(kv.key().clone(), Value::String(kv.value().clone()));
            }
            json_response(StatusCode::OK, &Value::Object(m))
        }
        Method::POST | Method::PATCH => {
            let Ok(pairs) = serde_json::from_slice::<BTreeMap<String, Option<String>>>(body) else {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "InvalidKeyValJson" }),
                );
            };
            if store.zones.len() >= 128 && !store.zones.contains_key(zone) {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "MaxKeyValZonesExceeded" }),
                );
            }
            store.ensure_zone(zone);
            if let Some(z) = store.zones.get(zone)
                && z.len().saturating_add(pairs.len()) > 65_536
            {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    &json!({ "error": "MaxKeyValEntriesExceeded" }),
                );
            }
            for (k, val_opt) in pairs {
                match val_opt {
                    Some(v) => store.set(zone, k, v),
                    None => {
                        store.remove(zone, &k);
                    }
                }
            }
            let status = if *method == Method::POST {
                StatusCode::CREATED
            } else {
                StatusCode::NO_CONTENT
            };
            if status == StatusCode::NO_CONTENT {
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Bytes::new())
                    .expect("204")
            } else {
                json_response(StatusCode::CREATED, &json!({ "status": "ok" }))
            }
        }
        Method::DELETE => {
            if let Some(z) = store.zones.get(zone) {
                z.clear();
                Response::builder()
                    .status(StatusCode::NO_CONTENT)
                    .body(Bytes::new())
                    .expect("204")
            } else {
                json_response(
                    StatusCode::NOT_FOUND,
                    &json!({ "error": "KeyValZoneNotFound" }),
                )
            }
        }
        _ => json_response(
            StatusCode::METHOD_NOT_ALLOWED,
            &json!({ "error": "UnsupportedMethod" }),
        ),
    }
}

/// Render Prometheus / OpenMetrics exposition text (`prometheus;` / `prometheus_all;`).
pub fn handle_prometheus_metrics(ctx: &ApiContext) -> Response<Bytes> {
    let mut out = String::with_capacity(8192);
    let g = &ctx.telemetry.global;

    out.push_str("# HELP servu_up Whether the Servu proxy engine is healthy (1 = up).\n");
    out.push_str("# TYPE servu_up gauge\nservu_up 1\n");

    out.push_str(&format!(
        "# HELP servu_build_info Servu version and node metadata.\n# TYPE servu_build_info gauge\nservu_build_info{{version=\"{}\",node=\"{}\"}} 1\n",
        env!("CARGO_PKG_VERSION"),
        prom_escape(&ctx.config.global.envoy_node_id)
    ));

    out.push_str(&format!(
        "# TYPE servu_reload_generation gauge\nservu_reload_generation {}\n",
        g.reload_generation.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_connections_accepted_total counter\nservu_connections_accepted_total {}\n",
        g.connections_accepted.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_connections_dropped_total counter\nservu_connections_dropped_total {}\n",
        g.connections_dropped.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_connections_active gauge\nservu_connections_active {}\n",
        g.connections_active.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_connections_idle gauge\nservu_connections_idle {}\n",
        g.connections_idle.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_http_requests_total counter\nservu_http_requests_total {}\n",
        g.requests_total.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_http_requests_current gauge\nservu_http_requests_current {}\n",
        g.requests_current.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_ssl_handshakes_total counter\nservu_ssl_handshakes_total {}\n",
        g.ssl_handshakes.load(Ordering::Relaxed)
    ));
    out.push_str(&format!(
        "# TYPE servu_ssl_handshakes_failed_total counter\nservu_ssl_handshakes_failed_total {}\n",
        g.ssl_handshakes_failed.load(Ordering::Relaxed)
    ));

    for entry in ctx.telemetry.http_server_zones.iter() {
        let z = prom_escape(entry.key());
        let snap = entry.value().snapshot();
        out.push_str(&format!(
            "servu_http_server_zone_requests_total{{zone=\"{z}\"}} {}\n",
            snap.requests
        ));
        out.push_str(&format!(
            "servu_http_server_zone_processing{{zone=\"{z}\"}} {}\n",
            snap.processing
        ));
        out.push_str(&format!(
            "servu_http_server_zone_bytes_received_total{{zone=\"{z}\"}} {}\n",
            snap.received
        ));
        out.push_str(&format!(
            "servu_http_server_zone_bytes_sent_total{{zone=\"{z}\"}} {}\n",
            snap.sent
        ));
        for (cls, cnt) in [
            ("1xx", snap.responses.r1xx),
            ("2xx", snap.responses.r2xx),
            ("3xx", snap.responses.r3xx),
            ("4xx", snap.responses.r4xx),
            ("5xx", snap.responses.r5xx),
        ] {
            out.push_str(&format!(
                "servu_http_server_zone_responses_total{{zone=\"{z}\",class=\"{cls}\"}} {cnt}\n"
            ));
        }
    }

    for entry in ctx.upstreams.http_clusters.iter() {
        let u = prom_escape(entry.key());
        let snap = entry.value().snapshot();
        out.push_str(&format!(
            "servu_http_upstream_circuit_breaker_overflows_total{{upstream=\"{u}\"}} {}\n",
            snap.circuit_breaker.overflows
        ));
        out.push_str(&format!(
            "servu_http_upstream_queue_size{{upstream=\"{u}\"}} {}\n",
            snap.queue.size
        ));
        for peer in &snap.peers {
            let srv_lbl = prom_escape(&peer.server);
            let up_val = u8::from(peer.state == "up" || peer.state == "recovering");
            out.push_str(&format!(
                "servu_http_upstream_peer_up{{upstream=\"{u}\",server=\"{srv_lbl}\"}} {up_val}\n"
            ));
            out.push_str(&format!(
                "servu_http_upstream_peer_active{{upstream=\"{u}\",server=\"{srv_lbl}\"}} {}\n",
                peer.active
            ));
            out.push_str(&format!(
                "servu_http_upstream_peer_requests_total{{upstream=\"{u}\",server=\"{srv_lbl}\"}} {}\n",
                peer.requests
            ));
            out.push_str(&format!(
                "servu_http_upstream_peer_ewma_latency_microseconds{{upstream=\"{u}\",server=\"{srv_lbl}\"}} {}\n",
                peer.ewma_latency_us
            ));
            out.push_str(&format!(
                "servu_http_upstream_peer_outlier_ejections_total{{upstream=\"{u}\",server=\"{srv_lbl}\"}} {}\n",
                peer.outlier_ejections
            ));
        }
    }

    for entry in ctx.telemetry.cache_zones.iter() {
        let z = prom_escape(entry.key());
        let st = entry.value();
        out.push_str(&format!(
            "servu_cache_hits_total{{zone=\"{z}\"}} {}\n",
            st.hits.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "servu_cache_misses_total{{zone=\"{z}\"}} {}\n",
            st.misses.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "servu_cache_size_bytes{{zone=\"{z}\"}} {}\n",
            st.size_bytes.load(Ordering::Relaxed)
        ));
    }

    for entry in ctx.telemetry.limit_req_zones.iter() {
        let z = prom_escape(entry.key());
        let st = entry.value();
        out.push_str(&format!(
            "servu_limit_req_passed_total{{zone=\"{z}\"}} {}\n",
            st.passed.load(Ordering::Relaxed)
        ));
        out.push_str(&format!(
            "servu_limit_req_rejected_total{{zone=\"{z}\"}} {}\n",
            st.rejected.load(Ordering::Relaxed)
        ));
    }

    for entry in ctx.telemetry.stream_server_zones.iter() {
        let z = prom_escape(entry.key());
        let snap = entry.value().snapshot();
        out.push_str(&format!(
            "servu_stream_server_zone_connections_total{{zone=\"{z}\"}} {}\n",
            snap.connections
        ));
        out.push_str(&format!(
            "servu_stream_server_zone_bytes_received_total{{zone=\"{z}\"}} {}\n",
            snap.received
        ));
        out.push_str(&format!(
            "servu_stream_server_zone_bytes_sent_total{{zone=\"{z}\"}} {}\n",
            snap.sent
        ));
    }

    text_response(
        StatusCode::OK,
        "text/plain; version=0.0.4; charset=utf-8",
        out,
    )
}

/// Classic NGINX `stub_status` text response.
pub fn handle_stub_status(ctx: &ApiContext) -> Response<Bytes> {
    let g = &ctx.telemetry.global;
    let active = g.connections_active.load(Ordering::Relaxed);
    let accepted = g.connections_accepted.load(Ordering::Relaxed);
    let handled = accepted.saturating_sub(g.connections_dropped.load(Ordering::Relaxed));
    let requests = g.requests_total.load(Ordering::Relaxed);
    let writing = g.requests_current.load(Ordering::Relaxed);
    let waiting = g.connections_idle.load(Ordering::Relaxed);

    let body = format!(
        "Active connections: {active} \nserver accepts handled requests\n {accepted} {handled} {requests} \nReading: 0 Writing: {writing} Waiting: {waiting} \n"
    );
    text_response(StatusCode::OK, "text/plain; charset=utf-8", body)
}

/// HAProxy-style `/stats` HTML & JSON live dashboard (`haproxy_stats;`).
pub fn handle_haproxy_stats(ctx: &ApiContext, query: Option<&str>) -> Response<Bytes> {
    let want_json = query.is_some_and(|q| {
        q.split('&').any(|part| {
            part.eq_ignore_ascii_case("json") || part.eq_ignore_ascii_case("format=json")
        })
    });
    if want_json {
        return json_response(StatusCode::OK, &build_angie_status_tree(ctx));
    }

    let g = &ctx.telemetry.global;
    let uptime_secs = Duration::from_millis(
        (Utc::now().timestamp_millis().max(0) as u64).saturating_sub(g.start_epoch_ms),
    )
    .as_secs();

    let mut rows = String::new();
    for entry in ctx.upstreams.http_clusters.iter() {
        let cluster_name = html_escape(entry.key());
        let snap = entry.value().snapshot();
        for p in &snap.peers {
            let color = match p.state.as_str() {
                "up" => "#16a34a",
                "draining" | "recovering" => "#d97706",
                _ => "#dc2626",
            };
            rows.push_str(&format!(
                "<tr><td>{cluster_name}</td><td>{}</td><td style='color:{color};font-weight:700'>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{} us</td><td>{}</td><td>{}</td></tr>",
                html_escape(&p.server),
                html_escape(&p.state.to_uppercase()),
                p.weight,
                p.active,
                p.requests,
                p.ewma_latency_us,
                p.fails,
                p.outlier_ejections,
            ));
        }
    }

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>Servu Unified Proxy Statistics</title>
<style>
body {{ font-family: system-ui, -apple-system, sans-serif; background: #0f172a; color: #e2e8f0; margin: 2rem; }}
h1 {{ color: #38bdf8; margin-bottom: 0.25rem; }}
.meta {{ color: #94a3b8; margin-bottom: 1.5rem; font-size: 0.9rem; }}
table {{ width: 100%; border-collapse: collapse; background: #1e293b; border-radius: 8px; overflow: hidden; }}
th, td {{ padding: 0.65rem 0.9rem; text-align: left; border-bottom: 1px solid #334155; font-size: 0.88rem; }}
th {{ background: #0284c7; color: #fff; text-transform: uppercase; font-size: 0.78rem; letter-spacing: 0.04em; }}
.cards {{ display: flex; gap: 1rem; margin-bottom: 1.5rem; flex-wrap: wrap; }}
.card {{ background: #1e293b; padding: 1rem 1.4rem; border-radius: 8px; border: 1px solid #334155; min-width: 150px; }}
.card .val {{ font-size: 1.5rem; font-weight: 700; color: #38bdf8; }}
.card .lbl {{ font-size: 0.78rem; color: #94a3b8; text-transform: uppercase; }}
</style>
</head>
<body>
<h1>Servu v{ver} — Unified Angie / NGINX+ / HAProxy / Envoy Telemetry</h1>
<div class="meta">Node: <b>{node}</b> | PID: <b>{pid}</b> | Generation: <b>#{gen_num}</b> | Uptime: <b>{uptime_secs}s</b></div>
<div class="cards">
  <div class="card"><div class="lbl">Active Conns</div><div class="val">{active}</div></div>
  <div class="card"><div class="lbl">Accepted Conns</div><div class="val">{accepted}</div></div>
  <div class="card"><div class="lbl">Total Requests</div><div class="val">{reqs}</div></div>
  <div class="card"><div class="lbl">TLS Handshakes</div><div class="val">{tls}</div></div>
</div>
<table>
<thead><tr><th>Cluster</th><th>Server</th><th>State</th><th>Weight</th><th>Active</th><th>Requests</th><th>Peak EWMA</th><th>Fails</th><th>Outlier Ejections</th></tr></thead>
<tbody>{rows}</tbody>
</table>
</body>
</html>"#,
        ver = env!("CARGO_PKG_VERSION"),
        node = html_escape(&ctx.config.global.envoy_node_id),
        pid = std::process::id(),
        gen_num = g.reload_generation.load(Ordering::Relaxed),
        active = g.connections_active.load(Ordering::Relaxed),
        accepted = g.connections_accepted.load(Ordering::Relaxed),
        reqs = g.requests_total.load(Ordering::Relaxed),
        tls = g.ssl_handshakes.load(Ordering::Relaxed),
    );

    text_response(StatusCode::OK, "text/html; charset=utf-8", html)
}
