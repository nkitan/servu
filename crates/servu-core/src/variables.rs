//! Fast NGINX variable interpolation (`$host`, `$remote_addr`, `$http_*`, `$arg_*`,
//! `$cookie_*`, `$upstream_*`, `$request_id`, W3C `traceparent`) and dynamic key-value tables.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use ahash::RandomState;
use chrono::Utc;
use dashmap::DashMap;
use http::{HeaderMap, Method, Uri, Version};

/// Per-request context used for NGINX `$variable` evaluation, access logs, and header templates.
#[derive(Debug, Clone)]
pub struct RequestContext {
    pub request_id: String,
    pub traceparent: String,
    pub remote_addr: SocketAddr,
    pub local_addr: SocketAddr,
    pub scheme: &'static str,
    pub server_name: String,
    pub method: Method,
    pub uri: Uri,
    pub version: Version,
    pub headers: HeaderMap,
    pub ssl_protocol: Option<&'static str>,
    pub ssl_cipher: Option<String>,
    pub status: u16,
    pub body_bytes_sent: u64,
    pub request_length: u64,
    pub request_time_secs: f64,
    pub upstream_addr: Option<String>,
    pub upstream_status: Option<u16>,
    pub upstream_response_time_secs: Option<f64>,
    pub cache_status: Option<&'static str>,
    pub custom_vars: HashMap<String, String>,
}

/// Shared NGINX+ `keyval_zone` dynamic key-value store.
#[derive(Debug, Default)]
pub struct KeyValStore {
    pub zones: DashMap<String, DashMap<String, String, RandomState>, RandomState>,
}

impl KeyValStore {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    pub fn ensure_zone(&self, zone: &str) {
        self.zones.entry(zone.to_owned()).or_default();
    }

    pub fn get(&self, zone: &str, key: &str) -> Option<String> {
        self.zones
            .get(zone)
            .and_then(|z| z.get(key).map(|v| v.value().clone()))
    }

    pub fn set(&self, zone: &str, key: String, val: String) {
        self.zones
            .entry(zone.to_owned())
            .or_default()
            .insert(key, val);
    }

    pub fn remove(&self, zone: &str, key: &str) -> bool {
        self.zones.get(zone).and_then(|z| z.remove(key)).is_some()
    }
}

/// Fast lock-free 128-bit request ID & W3C `traceparent` generator using thread-local
/// `splitmix64` state seeded from OS entropy (zero cross-core atomic contention).
pub fn generate_trace_ids(
    incoming_request_id: Option<&str>,
    incoming_traceparent: Option<&str>,
) -> (String, String) {
    use std::cell::Cell;
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};

    static THREAD_SEED: OnceLock<AtomicU64> = OnceLock::new();

    thread_local! {
        static LOCAL_SEQ: Cell<u64> = Cell::new(
            THREAD_SEED
                .get_or_init(|| AtomicU64::new(rand::random::<u64>()))
                .fetch_add(0x517c_c1b7_2722_0a95, Ordering::Relaxed)
        );
    }

    #[inline]
    fn splitmix64(mut x: u64) -> u64 {
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    let seq = LOCAL_SEQ.with(|c| {
        let v = c.get().wrapping_add(1);
        c.set(v);
        v
    });
    let mut hi = splitmix64(seq);
    let lo = splitmix64(seq.wrapping_add(0x517c_c1b7_2722_0a95));
    if hi == 0 && lo == 0 {
        hi = 1;
    }
    let mut span = splitmix64(seq.wrapping_add(0xa24b_aed4_963e_e407));
    if span == 0 {
        span = 1;
    }

    let mut trace_bytes = [0_u8; 16];
    trace_bytes[..8].copy_from_slice(&hi.to_be_bytes());
    trace_bytes[8..].copy_from_slice(&lo.to_be_bytes());
    let span_bytes = span.to_be_bytes();

    let trace_hex = hex_encode(&trace_bytes);
    let span_hex = hex_encode(&span_bytes);

    let req_id = match incoming_request_id {
        Some(existing) if is_valid_request_id(existing) => existing.to_owned(),
        _ => trace_hex.clone(),
    };

    let traceparent = match incoming_traceparent.and_then(parse_valid_traceparent) {
        Some((ver, trace_id, flags)) => format!("{ver}-{trace_id}-{span_hex}-{flags}"),
        None => format!("00-{trace_hex}-{span_hex}-01"),
    };

    (req_id, traceparent)
}

#[inline]
fn is_valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':'))
}

#[inline]
fn is_lower_hex(s: &str) -> bool {
    s.bytes()
        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_valid_traceparent(tp: &str) -> Option<(&str, &str, &str)> {
    let mut parts = tp.split('-');
    let ver = parts.next()?;
    let trace_id = parts.next()?;
    let parent_id = parts.next()?;
    let flags = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    if ver.len() != 2 || !is_lower_hex(ver) || ver == "ff" {
        return None;
    }
    if trace_id.len() != 32 || !is_lower_hex(trace_id) || !trace_id.bytes().any(|b| b != b'0') {
        return None;
    }
    if parent_id.len() != 16 || !is_lower_hex(parent_id) || !parent_id.bytes().any(|b| b != b'0') {
        return None;
    }
    if flags.len() != 2 || !is_lower_hex(flags) {
        return None;
    }
    Some((ver, trace_id, flags))
}

/// Strip an optional `:port` suffix from an HTTP `Host` header value while preserving IPv6 literals.
#[inline]
pub fn strip_host_port(host: &str) -> &str {
    let trimmed = host.trim();
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some(close) = rest.find(']') {
            return &trimmed[..=close + 1];
        }
        return trimmed;
    }
    trimmed.split(':').next().unwrap_or(trimmed)
}

#[inline]
pub fn hex_encode(bytes: &[u8]) -> String {
    const LUT: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(LUT[(b >> 4) as usize] as char);
        out.push(LUT[(b & 0x0f) as usize] as char);
    }
    out
}

impl RequestContext {
    /// Look up any NGINX/Angie built-in or dynamic variable by name (without leading `$`).
    pub fn get_var(&self, name: &str) -> String {
        if let Some(val) = self.custom_vars.get(name) {
            return val.clone();
        }
        match name {
            "request_id" => self.request_id.clone(),
            "traceparent" => self.traceparent.clone(),
            "remote_addr" => self.remote_addr.ip().to_string(),
            "remote_port" => self.remote_addr.port().to_string(),
            "server_addr" => self.local_addr.ip().to_string(),
            "server_port" => self.local_addr.port().to_string(),
            "server_name" => self.server_name.clone(),
            "host" => self
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(|h| strip_host_port(h).to_ascii_lowercase())
                .unwrap_or_else(|| self.server_name.to_ascii_lowercase()),
            "http_host" => self
                .headers
                .get(http::header::HOST)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned)
                .unwrap_or_else(|| self.server_name.clone()),
            "scheme" => self.scheme.to_owned(),
            "https" => if self.scheme == "https" { "on" } else { "" }.to_owned(),
            "request_method" => self.method.as_str().to_owned(),
            "uri" | "document_uri" => self.uri.path().to_owned(),
            "request_uri" => self
                .uri
                .path_and_query()
                .map(|pq| pq.as_str().to_owned())
                .unwrap_or_else(|| self.uri.path().to_owned()),
            "args" | "query_string" => self.uri.query().unwrap_or("").to_owned(),
            "is_args" => if self.uri.query().is_some() { "?" } else { "" }.to_owned(),
            "server_protocol" => format!("{:?}", self.version),
            "request" => format!(
                "{} {} {:?}",
                self.method,
                self.uri
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or(self.uri.path()),
                self.version
            ),
            "status" => self.status.to_string(),
            "body_bytes_sent" | "bytes_sent" => self.body_bytes_sent.to_string(),
            "request_length" => self.request_length.to_string(),
            "request_time" => format!("{:.3}", self.request_time_secs),
            "upstream_addr" => self.upstream_addr.clone().unwrap_or_else(|| "-".into()),
            "upstream_status" => self
                .upstream_status
                .map(|s| s.to_string())
                .unwrap_or_else(|| "-".into()),
            "upstream_response_time" => self
                .upstream_response_time_secs
                .map(|t| format!("{t:.3}"))
                .unwrap_or_else(|| "-".into()),
            "upstream_cache_status" => self.cache_status.unwrap_or("-").to_owned(),
            "ssl_protocol" => self.ssl_protocol.unwrap_or("-").to_owned(),
            "ssl_cipher" => self.ssl_cipher.clone().unwrap_or_else(|| "-".into()),
            "time_iso8601" => Utc::now().to_rfc3339(),
            "time_local" => Utc::now().format("%d/%b/%Y:%H:%M:%S +0000").to_string(),
            "servu_version" | "nginx_version" | "angie_version" => {
                env!("CARGO_PKG_VERSION").to_owned()
            }
            _ => {
                if let Some(hdr) = name.strip_prefix("http_") {
                    let header_name = hdr.replace('_', "-");
                    let sep = if header_name.eq_ignore_ascii_case("cookie") {
                        "; "
                    } else {
                        ", "
                    };
                    let mut out = String::new();
                    for val in self.headers.get_all(header_name.as_str()) {
                        if let Ok(s) = val.to_str() {
                            if !out.is_empty() {
                                out.push_str(sep);
                            }
                            out.push_str(s);
                        }
                    }
                    return out;
                }
                if let Some(arg_key) = name.strip_prefix("arg_") {
                    if let Some(query) = self.uri.query() {
                        for pair in query.split('&') {
                            let mut kv = pair.splitn(2, '=');
                            if let Some(k) = kv.next()
                                && k.eq_ignore_ascii_case(arg_key)
                            {
                                return kv.next().unwrap_or("").to_owned();
                            }
                        }
                    }
                    return String::new();
                }
                if let Some(cookie_name) = name.strip_prefix("cookie_") {
                    for cookie_hdr in self
                        .headers
                        .get_all(http::header::COOKIE)
                        .iter()
                        .filter_map(|v| v.to_str().ok())
                    {
                        for part in cookie_hdr.split(';') {
                            let mut kv = part.trim().splitn(2, '=');
                            if let Some(k) = kv.next()
                                && k == cookie_name
                            {
                                return kv.next().unwrap_or("").to_owned();
                            }
                        }
                    }
                    return String::new();
                }
                String::new()
            }
        }
    }

    /// Interpolate NGINX `$var` and `${var}` placeholders inside `template`.
    /// Fast path returns `template` unchanged with zero extra scanning if `$` is absent.
    pub fn interpolate(&self, template: &str) -> String {
        if !template.contains('$') {
            return template.to_owned();
        }
        let mut out = String::with_capacity(template.len() + 32);
        let bytes = template.as_bytes();
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'$' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                    if let Some(end_rel) = template[i + 2..].find('}') {
                        let var_name = &template[i + 2..i + 2 + end_rel];
                        out.push_str(&self.get_var(var_name));
                        i += 3 + end_rel;
                        continue;
                    }
                } else {
                    let start = i + 1;
                    let mut end = start;
                    while end < bytes.len()
                        && (bytes[end].is_ascii_alphanumeric() || bytes[end] == b'_')
                    {
                        end += 1;
                    }
                    if end > start {
                        let var_name = &template[start..end];
                        out.push_str(&self.get_var(var_name));
                        i = end;
                        continue;
                    }
                }
            }
            let ch = template[i..].chars().next().unwrap_or('$');
            out.push(ch);
            i += ch.len_utf8();
        }
        out
    }
}
