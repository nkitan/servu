//! Pre-compiled O(1) + wildcard + regex NGINX Virtual Host and Location routing tables,
//! plus pre-compiled `map`, `geo`, `split_clients`, and `rewrite` evaluators.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use ahash::AHashMap;
use ipnet::IpNet;
use regex::Regex;
use servu_config::{
    GeoConfig, HttpConfig, HttpServerConfig, LocationConfig, LocationModifier, MapConfig,
    RewriteFlag, RewriteRule, SplitClientsConfig,
};
use servu_core::net::normalize_ip;
use servu_core::telemetry::{HttpZoneStats, TelemetryRegistry};
use servu_core::variables::RequestContext;

/// Pre-compiled rewrite rule with zero runtime regex compilation overhead.
#[derive(Debug, Clone)]
pub struct CompiledRewrite {
    pub regex: Regex,
    pub replacement: String,
    pub flag: RewriteFlag,
}

impl CompiledRewrite {
    pub fn from_config(cfg: &RewriteRule) -> Option<Self> {
        let regex = Regex::new(&cfg.regex).ok()?;
        Some(Self {
            regex,
            replacement: cfg.replacement.clone(),
            flag: cfg.flag,
        })
    }
}

/// Pre-compiled location node inside a virtual server.
#[derive(Debug, Clone)]
pub struct CompiledLocation {
    pub config: LocationConfig,
    pub regex: Option<Regex>,
    pub rewrites: Vec<CompiledRewrite>,
}

/// Pre-compiled virtual server (`server { ... }`).
#[derive(Debug, Clone)]
pub struct CompiledVirtualServer {
    pub config: HttpServerConfig,
    pub primary_server_name: String,
    pub server_zone: Arc<HttpZoneStats>,
    pub rewrites: Vec<CompiledRewrite>,
    pub locations: Vec<CompiledLocation>,
    exact_locations: AHashMap<String, usize>,
    /// `(prefix, location_idx, is_preferential_^~)` sorted longest-prefix first.
    prefix_locations: Vec<(String, usize, bool)>,
    regex_locations: Vec<usize>,
    named_locations: AHashMap<String, usize>,
}

impl CompiledVirtualServer {
    pub fn compile(cfg: &HttpServerConfig, telemetry: &TelemetryRegistry) -> Self {
        let primary_server_name = cfg
            .server_names
            .first()
            .cloned()
            .unwrap_or_else(|| "_".into());
        let zone_name = cfg
            .status_zone
            .as_deref()
            .unwrap_or(primary_server_name.as_str());
        let server_zone = telemetry.server_zone(zone_name);
        let rewrites = cfg
            .rewrites
            .iter()
            .filter_map(CompiledRewrite::from_config)
            .collect();

        let mut locations = Vec::with_capacity(cfg.locations.len());
        let mut exact_locations = AHashMap::new();
        let mut prefix_locations = Vec::new();
        let mut regex_locations = Vec::new();
        let mut named_locations = AHashMap::new();

        for (idx, loc) in cfg.locations.iter().enumerate() {
            let compiled_regex = match loc.modifier {
                LocationModifier::RegexCaseSensitive => Regex::new(&loc.pattern).ok(),
                LocationModifier::RegexCaseInsensitive => {
                    Regex::new(&format!("(?i){}", loc.pattern)).ok()
                }
                _ => None,
            };
            let loc_rewrites = loc
                .rewrites
                .iter()
                .filter_map(CompiledRewrite::from_config)
                .collect();

            match loc.modifier {
                LocationModifier::Exact => {
                    exact_locations.insert(loc.pattern.clone(), idx);
                }
                LocationModifier::Prefix => {
                    prefix_locations.push((loc.pattern.clone(), idx, false));
                }
                LocationModifier::PreferentialPrefix => {
                    prefix_locations.push((loc.pattern.clone(), idx, true));
                }
                LocationModifier::RegexCaseSensitive | LocationModifier::RegexCaseInsensitive => {
                    regex_locations.push(idx);
                }
                LocationModifier::Named => {
                    named_locations.insert(loc.pattern.clone(), idx);
                }
            }

            locations.push(CompiledLocation {
                config: loc.clone(),
                regex: compiled_regex,
                rewrites: loc_rewrites,
            });
        }

        // Longest prefix first for immediate first-hit longest-prefix matching!
        prefix_locations.sort_by_key(|a| std::cmp::Reverse(a.0.len()));

        Self {
            config: cfg.clone(),
            primary_server_name,
            server_zone,
            rewrites,
            locations,
            exact_locations,
            prefix_locations,
            regex_locations,
            named_locations,
        }
    }

    /// Match a URI path following NGINX's exact 5-step location precedence algorithm.
    #[inline]
    pub fn match_location(
        &self,
        uri_path: &str,
        allow_internal: bool,
    ) -> Option<&CompiledLocation> {
        // 1. Exact `location = /path`
        if let Some(&idx) = self.exact_locations.get(uri_path) {
            let loc = &self.locations[idx];
            if allow_internal || !loc.config.internal {
                return Some(loc);
            }
        }

        // 2. Longest prefix match (`^~` short-circuits regex evaluation)
        let mut best_prefix_idx: Option<usize> = None;
        for (prefix, idx, is_pref) in &self.prefix_locations {
            if uri_path.starts_with(prefix.as_str()) {
                let loc = &self.locations[*idx];
                if !allow_internal && loc.config.internal {
                    continue;
                }
                if *is_pref {
                    return Some(loc);
                }
                best_prefix_idx = Some(*idx);
                break; // sorted descending by prefix length!
            }
        }

        // 3. Regex locations in config declaration order
        for &idx in &self.regex_locations {
            let loc = &self.locations[idx];
            if !allow_internal && loc.config.internal {
                continue;
            }
            if let Some(ref re) = loc.regex
                && re.is_match(uri_path)
            {
                return Some(loc);
            }
        }

        // 4. Fallback to longest standard prefix match
        best_prefix_idx.map(|idx| &self.locations[idx])
    }

    #[inline]
    pub fn match_named_location(&self, name: &str) -> Option<&CompiledLocation> {
        self.named_locations
            .get(name)
            .map(|&idx| &self.locations[idx])
    }
}

/// Per-port Virtual Host dispatcher implementing NGINX's `server_name` precedence:
/// 1. Exact match (`AHashMap`)
/// 2. Longest leading wildcard (`*.example.com`)
/// 3. Longest trailing wildcard (`www.example.*`)
/// 4. First regex match (`~^...`)
/// 5. Default server for this listener port.
#[derive(Debug, Clone)]
pub struct PortVhostTable {
    pub default_server_idx: usize,
    exact: AHashMap<String, usize>,
    leading_wildcards: Vec<(String, usize)>,
    trailing_wildcards: Vec<(String, usize)>,
    regexes: Vec<(Regex, usize)>,
}

impl PortVhostTable {
    fn new(default_server_idx: usize) -> Self {
        Self {
            default_server_idx,
            exact: AHashMap::new(),
            leading_wildcards: Vec::new(),
            trailing_wildcards: Vec::new(),
            regexes: Vec::new(),
        }
    }

    #[inline]
    pub fn resolve(&self, host_header: &str) -> usize {
        let host = servu_core::variables::strip_host_port(host_header)
            .trim_end_matches('.')
            .to_ascii_lowercase();

        if !host.is_empty() {
            if let Some(&idx) = self.exact.get(&host) {
                return idx;
            }
            for (suffix, idx) in &self.leading_wildcards {
                if host.ends_with(suffix.as_str()) && host.len() > suffix.len() {
                    return *idx;
                }
            }
            for (prefix, idx) in &self.trailing_wildcards {
                if host.starts_with(prefix.as_str()) && host.len() > prefix.len() {
                    return *idx;
                }
            }
            for (re, idx) in &self.regexes {
                if re.is_match(&host) {
                    return *idx;
                }
            }
        }
        self.default_server_idx
    }
}

#[derive(Debug, Clone)]
pub struct CompiledMap {
    pub source_template: String,
    pub target_var: String,
    pub default_value: String,
    pub exact: AHashMap<String, String>,
    pub regexes: Vec<(Regex, String)>,
}

/// Complete pre-compiled HTTP routing & variable table swapped atomically on `SIGHUP`.
#[derive(Debug, Clone)]
pub struct CompiledHttpRouter {
    pub servers: Vec<CompiledVirtualServer>,
    pub by_port: HashMap<u16, PortVhostTable>,
    pub fallback_server_idx: Option<usize>,
    pub maps: Vec<CompiledMap>,
    pub geos: Vec<GeoConfig>,
    pub split_clients: Vec<SplitClientsConfig>,
}

impl CompiledHttpRouter {
    pub fn compile(http: &HttpConfig, telemetry: &TelemetryRegistry) -> Self {
        let mut servers = Vec::with_capacity(http.servers.len());
        let mut by_port: HashMap<u16, PortVhostTable> = HashMap::new();

        for (srv_idx, srv_cfg) in http.servers.iter().enumerate() {
            servers.push(CompiledVirtualServer::compile(srv_cfg, telemetry));

            for listen in &srv_cfg.listens {
                let port = listen.addr.port();
                let table = by_port
                    .entry(port)
                    .or_insert_with(|| PortVhostTable::new(srv_idx));
                if listen.default_server {
                    table.default_server_idx = srv_idx;
                }

                for raw_name in &srv_cfg.server_names {
                    if raw_name == "_" || raw_name.is_empty() {
                        continue;
                    }
                    if let Some(pat) = raw_name.strip_prefix('~') {
                        if let Ok(re) = Regex::new(pat) {
                            table.regexes.push((re, srv_idx));
                        }
                    } else if let Some(rest) = raw_name.strip_prefix("*.") {
                        table
                            .leading_wildcards
                            .push((format!(".{}", rest.to_ascii_lowercase()), srv_idx));
                    } else if let Some(rest) = raw_name.strip_suffix(".*") {
                        table
                            .trailing_wildcards
                            .push((format!("{}.", rest.to_ascii_lowercase()), srv_idx));
                    } else {
                        table
                            .exact
                            .entry(raw_name.to_ascii_lowercase())
                            .or_insert(srv_idx);
                    }
                }
            }
        }

        for table in by_port.values_mut() {
            table
                .leading_wildcards
                .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
            table
                .trailing_wildcards
                .sort_by_key(|a| std::cmp::Reverse(a.0.len()));
        }

        let maps = http.maps.iter().map(compile_single_map).collect();

        Self {
            fallback_server_idx: if servers.is_empty() { None } else { Some(0) },
            servers,
            by_port,
            maps,
            geos: http.geos.clone(),
            split_clients: http.split_clients.clone(),
        }
    }

    #[inline]
    pub fn select_vhost(
        &self,
        local_port: u16,
        host_header: &str,
    ) -> Option<&CompiledVirtualServer> {
        if let Some(table) = self.by_port.get(&local_port) {
            let idx = table.resolve(host_header);
            return self.servers.get(idx);
        }
        self.fallback_server_idx
            .and_then(|idx| self.servers.get(idx))
    }

    /// Evaluate `geo`, `map`, and `split_clients` blocks into `ctx.custom_vars`.
    pub fn evaluate_dynamic_variables(&self, ctx: &mut RequestContext) {
        for geo in &self.geos {
            let ip_opt: Option<IpAddr> = if geo.source_var == "$remote_addr" {
                Some(normalize_ip(ctx.remote_addr.ip()))
            } else {
                ctx.interpolate(&geo.source_var)
                    .parse::<IpAddr>()
                    .ok()
                    .map(normalize_ip)
            };
            let mut matched = None;
            if let Some(ip) = ip_opt {
                let mut best_prefix = 0_u8;
                for (net, val) in &geo.ranges {
                    if net.contains(&ip) && prefix_len(net) >= best_prefix {
                        best_prefix = prefix_len(net);
                        matched = Some(val.clone());
                    }
                }
            }
            let final_val = matched
                .or_else(|| geo.default_value.clone())
                .unwrap_or_default();
            ctx.custom_vars.insert(geo.target_var.clone(), final_val);
        }

        for m in &self.maps {
            let input = ctx.interpolate(&m.source_template);
            let val = if let Some(exact) = m.exact.get(&input) {
                exact.clone()
            } else if let Some((_, rv)) = m.regexes.iter().find(|(re, _)| re.is_match(&input)) {
                rv.clone()
            } else {
                m.default_value.clone()
            };
            ctx.custom_vars.insert(m.target_var.clone(), val);
        }

        for sc in &self.split_clients {
            let seed = ctx.interpolate(&sc.seed_template);
            let mut h: u32 = 2_166_136_261;
            for &b in seed.as_bytes() {
                h ^= u32::from(b);
                h = h.wrapping_mul(16_777_619);
            }
            let pct = (f64::from(h) / f64::from(u32::MAX)) * 100.0;
            let mut accum = 0.0;
            for (bucket_pct, val) in &sc.buckets {
                accum += *bucket_pct;
                if pct <= accum {
                    ctx.custom_vars.insert(sc.target_var.clone(), val.clone());
                    break;
                }
            }
        }
    }
}

fn prefix_len(net: &IpNet) -> u8 {
    match net {
        IpNet::V4(v4) => v4.prefix_len(),
        IpNet::V6(v6) => v6.prefix_len(),
    }
}

fn compile_single_map(cfg: &MapConfig) -> CompiledMap {
    let mut exact = AHashMap::new();
    let mut regexes = Vec::new();
    for (pat, val) in &cfg.entries {
        if let Some(re_str) = pat.strip_prefix("~*") {
            if let Ok(re) = Regex::new(&format!("(?i){re_str}")) {
                regexes.push((re, val.clone()));
            }
        } else if let Some(re_str) = pat.strip_prefix('~') {
            if let Ok(re) = Regex::new(re_str) {
                regexes.push((re, val.clone()));
            }
        } else {
            exact.insert(pat.clone(), val.clone());
        }
    }
    CompiledMap {
        source_template: cfg.source_template.clone(),
        target_var: cfg.target_var.clone(),
        default_value: cfg.default_value.clone().unwrap_or_default(),
        exact,
        regexes,
    }
}

/// Apply NGINX `rewrite` regex replacement supporting `$1..$9` capture groups and `$var` context interpolation
/// in a single pass so attacker-controlled capture text is never re-interpolated as `$var`.
pub fn apply_rewrite(
    rule: &CompiledRewrite,
    current_path: &str,
    ctx: &RequestContext,
) -> Option<String> {
    let caps = rule.regex.captures(current_path)?;
    let tmpl = &rule.replacement;
    if !tmpl.contains('$') {
        return Some(tmpl.clone());
    }
    let bytes = tmpl.as_bytes();
    let mut out = String::with_capacity(tmpl.len() + 32);
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            if i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
                let digit = (bytes[i + 1] - b'0') as usize;
                if let Some(m) = caps.get(digit) {
                    out.push_str(m.as_str());
                }
                i += 2;
                continue;
            }
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                if let Some(end_rel) = tmpl[i + 2..].find('}') {
                    let var_name = &tmpl[i + 2..i + 2 + end_rel];
                    if let Ok(idx) = var_name.parse::<usize>() {
                        if let Some(m) = caps.get(idx) {
                            out.push_str(m.as_str());
                        }
                    } else {
                        out.push_str(&ctx.get_var(var_name));
                    }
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
                    let var_name = &tmpl[start..end];
                    out.push_str(&ctx.get_var(var_name));
                    i = end;
                    continue;
                }
            }
        }
        let ch = tmpl[i..].chars().next().unwrap_or('$');
        out.push(ch);
        i += ch.len_utf8();
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, HeaderValue, Method, Uri, Version};
    use std::net::SocketAddr;

    #[test]
    fn apply_rewrite_prevents_variable_injection_from_captures() {
        let rule = CompiledRewrite {
            regex: Regex::new("^/go/(.*)$").expect("re"),
            replacement: "/dest/$1/$host".into(),
            flag: servu_config::RewriteFlag::None,
        };
        let mut headers = HeaderMap::new();
        headers.insert(http::header::HOST, HeaderValue::from_static("app.local"));
        headers.insert(
            http::header::AUTHORIZATION,
            HeaderValue::from_static("Bearer TOPSECRET"),
        );
        let ctx = RequestContext {
            request_id: "id".into(),
            traceparent: "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".into(),
            remote_addr: "127.0.0.1:1234".parse::<SocketAddr>().expect("sa"),
            local_addr: "127.0.0.1:80".parse::<SocketAddr>().expect("sa"),
            scheme: "http",
            server_name: "app.local".into(),
            method: Method::GET,
            uri: Uri::from_static("/go/$http_authorization"),
            version: Version::HTTP_11,
            headers,
            ssl_protocol: None,
            ssl_cipher: None,
            status: 200,
            body_bytes_sent: 0,
            request_length: 0,
            request_time_secs: 0.0,
            upstream_addr: None,
            upstream_status: None,
            upstream_response_time_secs: None,
            cache_status: None,
            custom_vars: Default::default(),
        };
        let out = apply_rewrite(&rule, "/go/$http_authorization", &ctx).expect("rewrite");
        assert_eq!(out, "/dest/$http_authorization/app.local");
        assert!(!out.contains("TOPSECRET"));
    }
}
