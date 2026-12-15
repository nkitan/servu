//! Docker & Podman Engine API discovery, label-to-configuration generation,
//! `.conf` rendering, and live container event watching.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::path::PathBuf;

use bytes::Bytes;
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Empty};
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use serde::{Deserialize, Serialize};
use servu_config::{
    AddHeaderConfig, HttpServerConfig, ListenConfig, LoadBalanceMethod, LocationConfig,
    LocationModifier, OutboundProxyProtocol, RandomSubStrategy, RewriteFlag, RewriteRule,
    ServuConfig, StreamServerConfig, UpstreamConfig, UpstreamServerConfig,
};
use servu_core::net::{parse_duration, parse_size_bytes};
use tokio::net::{TcpStream, UnixStream};
use tracing::warn;

/// Resolved Docker or Podman Engine API endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ContainerEndpoint {
    Unix(PathBuf),
    Tcp(String),
}

impl ContainerEndpoint {
    pub fn display_str(&self) -> String {
        match self {
            Self::Unix(p) => format!("unix://{}", p.display()),
            Self::Tcp(addr) => format!("http://{addr}"),
        }
    }
}

/// Resolve a socket/endpoint specification (`"auto"`, `"docker"`, `"podman"`,
/// `unix:///...`, `/path/to.sock`, `tcp://host:port`, or `http://host:port`).
pub fn resolve_endpoint(spec: Option<&str>) -> std::result::Result<ContainerEndpoint, String> {
    let raw = spec.unwrap_or("auto").trim();
    if raw.is_empty() || raw.eq_ignore_ascii_case("auto") {
        return auto_detect_endpoint(&["podman", "docker"]);
    }
    if raw.eq_ignore_ascii_case("podman") {
        return auto_detect_endpoint(&["podman"]);
    }
    if raw.eq_ignore_ascii_case("docker") {
        return auto_detect_endpoint(&["docker"]);
    }
    parse_explicit_endpoint(raw)
}

fn parse_explicit_endpoint(raw: &str) -> std::result::Result<ContainerEndpoint, String> {
    if let Some(path) = raw.strip_prefix("unix://") {
        if path.is_empty() {
            return Err("empty unix:// socket path".into());
        }
        return Ok(ContainerEndpoint::Unix(PathBuf::from(path)));
    }
    if let Some(rest) = raw
        .strip_prefix("tcp://")
        .or_else(|| raw.strip_prefix("http://"))
    {
        let host_port = rest.trim_end_matches('/');
        if host_port.is_empty() {
            return Err("empty TCP endpoint".into());
        }
        return Ok(ContainerEndpoint::Tcp(host_port.to_string()));
    }
    if raw.starts_with('/') {
        return Ok(ContainerEndpoint::Unix(PathBuf::from(raw)));
    }
    Err(format!("unsupported container endpoint: {raw}"))
}

fn auto_detect_endpoint(order: &[&str]) -> std::result::Result<ContainerEndpoint, String> {
    if let Ok(docker_host) = std::env::var("DOCKER_HOST")
        && !docker_host.trim().is_empty()
    {
        return parse_explicit_endpoint(docker_host.trim());
    }

    let mut candidates: Vec<PathBuf> = Vec::new();
    for kind in order {
        match *kind {
            "podman" => {
                candidates.push(PathBuf::from("/run/podman/podman.sock"));
                if let Ok(xdg) = std::env::var("XDG_RUNTIME_DIR")
                    && !xdg.trim().is_empty()
                {
                    candidates.push(PathBuf::from(xdg).join("podman/podman.sock"));
                }
            }
            "docker" => {
                candidates.push(PathBuf::from("/var/run/docker.sock"));
                candidates.push(PathBuf::from("/run/docker.sock"));
            }
            _ => {}
        }
    }

    for c in &candidates {
        if c.exists() {
            return Ok(ContainerEndpoint::Unix(c.clone()));
        }
    }

    Err(format!(
        "no Docker/Podman socket found (checked: {})",
        candidates
            .iter()
            .map(|p| p.display().to_string())
            .collect::<Vec<_>>()
            .join(", ")
    ))
}

/// Docker/Podman `/containers/json` summary item.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ContainerSummary {
    pub id: String,
    pub names: Vec<String>,
    pub image: String,
    pub state: String,
    pub status: String,
    pub labels: HashMap<String, String>,
    pub ports: Vec<ContainerPort>,
    pub network_settings: Option<ContainerNetworkSettings>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ContainerPort {
    #[serde(rename = "IP")]
    pub ip: Option<String>,
    pub private_port: u16,
    pub public_port: Option<u16>,
    #[serde(rename = "Type")]
    pub kind: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ContainerNetworkSettings {
    pub networks: HashMap<String, ContainerNetwork>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase", default)]
pub struct ContainerNetwork {
    #[serde(rename = "IPAddress")]
    pub ip_address: String,
}

/// Options controlling how container labels are converted to Servu configuration.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContainerDiscoveryOptions {
    #[serde(default)]
    pub exposed_by_default: bool,
    #[serde(default)]
    pub preferred_network: Option<String>,
    #[serde(default)]
    pub default_listen: Option<ListenConfig>,
}

/// On-the-fly API override for a specific discovered container.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ContainerOverride {
    pub enabled: Option<bool>,
    pub host: Option<String>,
    pub path: Option<String>,
    pub port: Option<u16>,
    pub weight: Option<u32>,
    pub down: Option<bool>,
    pub drain: Option<bool>,
    pub strip_prefix: Option<bool>,
    pub websocket: Option<bool>,
    pub timeout: Option<String>,
    pub add_headers: Option<BTreeMap<String, String>>,
}

/// Summary of a discovered container and the routes/upstreams generated for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredContainerView {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub enabled: bool,
    pub target_addr: Option<String>,
    pub hosts: Vec<String>,
    pub upstreams: Vec<String>,
    pub labels: BTreeMap<String, String>,
}

/// Complete configuration generated from a set of Docker/Podman containers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GeneratedContainerConfig {
    pub http_upstreams: BTreeMap<String, UpstreamConfig>,
    pub http_servers: Vec<HttpServerConfig>,
    pub stream_upstreams: BTreeMap<String, UpstreamConfig>,
    pub stream_servers: Vec<StreamServerConfig>,
    pub containers: Vec<DiscoveredContainerView>,
    pub conf_text: String,
}

/// Query `/containers/json` from a Docker or Podman Engine API endpoint.
pub async fn fetch_containers(
    endpoint: &ContainerEndpoint,
) -> std::result::Result<Vec<ContainerSummary>, String> {
    let body = http_get_endpoint(endpoint, "/containers/json").await?;
    serde_json::from_slice::<Vec<ContainerSummary>>(&body)
        .map_err(|e| format!("invalid /containers/json response: {e}"))
}

async fn http_get_endpoint(
    endpoint: &ContainerEndpoint,
    path_and_query: &str,
) -> std::result::Result<Bytes, String> {
    let uri: Uri = path_and_query
        .parse()
        .map_err(|e| format!("invalid URI {path_and_query}: {e}"))?;
    let req = Request::builder()
        .method(Method::GET)
        .uri(uri)
        .header(http::header::HOST, "localhost")
        .header(http::header::ACCEPT, "application/json")
        .body(Empty::<Bytes>::new())
        .map_err(|e| format!("request build error: {e}"))?;

    match endpoint {
        ContainerEndpoint::Unix(path) => {
            let stream = UnixStream::connect(path)
                .await
                .map_err(|e| format!("connect unix://{} failed: {e}", path.display()))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| format!("http1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    warn!(error = %e, "container socket connection closed with error");
                }
            });
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| format!("send_request failed: {e}"))?;
            let status = resp.status();
            let collected = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| format!("read response body failed: {e}"))?
                .to_bytes();
            if !status.is_success() {
                return Err(format!(
                    "container engine returned HTTP {}: {}",
                    status.as_u16(),
                    String::from_utf8_lossy(&collected)
                ));
            }
            Ok(collected)
        }
        ContainerEndpoint::Tcp(addr) => {
            let stream = TcpStream::connect(addr)
                .await
                .map_err(|e| format!("connect tcp://{addr} failed: {e}"))?;
            let (mut sender, conn) = http1::handshake(TokioIo::new(stream))
                .await
                .map_err(|e| format!("http1 handshake failed: {e}"))?;
            tokio::spawn(async move {
                if let Err(e) = conn.await {
                    warn!(error = %e, "container tcp connection closed with error");
                }
            });
            let resp = sender
                .send_request(req)
                .await
                .map_err(|e| format!("send_request failed: {e}"))?;
            let status = resp.status();
            let collected = resp
                .into_body()
                .collect()
                .await
                .map_err(|e| format!("read response body failed: {e}"))?
                .to_bytes();
            if !status.is_success() {
                return Err(format!(
                    "container engine returned HTTP {}: {}",
                    status.as_u16(),
                    String::from_utf8_lossy(&collected)
                ));
            }
            Ok(collected)
        }
    }
}

fn sanitize_ident(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || ch == '_' || ch == '-' {
            out.push(ch);
        } else {
            out.push('_');
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        "container".to_string()
    } else {
        trimmed.to_string()
    }
}

fn parse_bool_label(v: &str) -> Option<bool> {
    match v.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

fn container_name(c: &ContainerSummary) -> String {
    c.names
        .first()
        .map(|n| n.trim_start_matches('/').to_string())
        .filter(|n| !n.is_empty())
        .unwrap_or_else(|| c.id.chars().take(12).collect())
}

fn resolve_container_addr(
    c: &ContainerSummary,
    preferred_network: Option<&str>,
    explicit_port: Option<u16>,
) -> Option<String> {
    let port = explicit_port
        .or_else(|| {
            c.ports
                .iter()
                .find(|p| p.kind.eq_ignore_ascii_case("tcp") && p.private_port > 0)
                .map(|p| p.private_port)
        })
        .or_else(|| {
            c.ports
                .iter()
                .find(|p| p.private_port > 0)
                .map(|p| p.private_port)
        })
        .unwrap_or(80);

    if let Some(ref net_settings) = c.network_settings {
        if let Some(pref) = preferred_network
            && let Some(net) = net_settings.networks.get(pref)
            && !net.ip_address.trim().is_empty()
        {
            return Some(format_host_port(net.ip_address.trim(), port));
        }
        // Prefer deterministic network order
        let mut nets: Vec<(&String, &ContainerNetwork)> = net_settings.networks.iter().collect();
        nets.sort_by(|a, b| a.0.cmp(b.0));
        for (_, net) in nets {
            if !net.ip_address.trim().is_empty() {
                return Some(format_host_port(net.ip_address.trim(), port));
            }
        }
    }

    // Fallback to published host port if container IP is unavailable (e.g. rootless Podman slirp4netns/pasta)
    if let Some(p) = c.ports.iter().find(|p| {
        p.public_port.is_some()
            && (explicit_port.is_none() || explicit_port == Some(p.private_port))
    }) && let Some(pub_port) = p.public_port
    {
        let host_ip =
            p.ip.as_deref()
                .filter(|ip| !ip.is_empty() && *ip != "0.0.0.0" && *ip != "::")
                .unwrap_or("127.0.0.1");
        return Some(format_host_port(host_ip, pub_port));
    }

    None
}

fn format_host_port(ip: &str, port: u16) -> String {
    if ip.contains(':') && !ip.starts_with('[') {
        format!("[{ip}]:{port}")
    } else {
        format!("{ip}:{port}")
    }
}

/// Extract Traefik-style `Host(\`a.com\`)` and `PathPrefix(\`/api\`)` from a rule string.
fn parse_traefik_rule(rule: &str) -> (Vec<String>, Option<String>) {
    let mut hosts = Vec::new();
    let mut path = None;
    let mut rest = rule;
    while let Some(idx) = rest.find("Host(") {
        let after = &rest[idx + 5..];
        if let Some(end) = after.find(')') {
            let inner = &after[..end];
            for part in inner.split(',') {
                let cleaned = part
                    .trim()
                    .trim_matches('`')
                    .trim_matches('"')
                    .trim_matches('\'');
                if !cleaned.is_empty() {
                    hosts.push(cleaned.to_string());
                }
            }
            rest = &after[end + 1..];
        } else {
            break;
        }
    }
    if let Some(idx) = rule.find("PathPrefix(") {
        let after = &rule[idx + 11..];
        if let Some(end) = after.find(')') {
            let cleaned = after[..end]
                .trim()
                .trim_matches('`')
                .trim_matches('"')
                .trim_matches('\'');
            if !cleaned.is_empty() {
                path = Some(cleaned.to_string());
            }
        }
    }
    (hosts, path)
}

fn parse_listen_spec(raw: &str) -> Option<ListenConfig> {
    let mut cfg = ListenConfig::default();
    let tokens: Vec<&str> = raw.split_whitespace().collect();
    let first = tokens.first()?;
    if let Ok(port) = first.parse::<u16>() {
        cfg.addr = SocketAddr::from(([0, 0, 0, 0], port));
    } else if let Ok(sa) = first.parse::<SocketAddr>() {
        cfg.addr = sa;
    } else {
        return None;
    }
    for tok in &tokens[1..] {
        match tok.to_ascii_lowercase().as_str() {
            "ssl" => cfg.ssl = true,
            "http2" => cfg.http2 = true,
            "http3" => cfg.http3 = true,
            "reuseport" => cfg.reuseport = true,
            "proxy_protocol" => cfg.proxy_protocol = true,
            "default_server" => cfg.default_server = true,
            "udp" => cfg.udp = true,
            _ => {}
        }
    }
    Some(cfg)
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct ServerGroupKey {
    listen_str: String,
    hosts: Vec<String>,
}

/// Generate Servu configuration (`ServuConfig` components + rendered `.conf`) from
/// inspected Docker/Podman containers and optional runtime overrides.
pub fn generate_from_containers(
    containers: &[ContainerSummary],
    options: &ContainerDiscoveryOptions,
    overrides: &HashMap<String, ContainerOverride>,
) -> GeneratedContainerConfig {
    let mut http_upstreams: BTreeMap<String, UpstreamConfig> = BTreeMap::new();
    let mut stream_upstreams: BTreeMap<String, UpstreamConfig> = BTreeMap::new();
    let mut stream_servers: Vec<StreamServerConfig> = Vec::new();
    let mut views: Vec<DiscoveredContainerView> = Vec::new();

    // Group locations by (listen, sorted server_names) so multiple containers or routes
    // for the same virtual host share one `server { ... }` block.
    let mut server_groups: BTreeMap<ServerGroupKey, (HttpServerConfig, Vec<LocationConfig>)> =
        BTreeMap::new();

    let default_listen = options
        .default_listen
        .clone()
        .unwrap_or_else(|| ListenConfig {
            addr: SocketAddr::from(([0, 0, 0, 0], 80)),
            ..ListenConfig::default()
        });

    for c in containers {
        let name = container_name(c);
        let ov = overrides.get(&c.id).or_else(|| overrides.get(&name));

        let enabled_by_label = c
            .labels
            .get("servu.enable")
            .and_then(|v| parse_bool_label(v));
        let enabled = ov
            .and_then(|o| o.enabled)
            .unwrap_or_else(|| enabled_by_label.unwrap_or(options.exposed_by_default));

        let explicit_port = ov
            .and_then(|o| o.port)
            .or_else(|| c.labels.get("servu.port").and_then(|v| v.parse().ok()))
            .or_else(|| c.labels.get("VIRTUAL_PORT").and_then(|v| v.parse().ok()));

        let preferred_net = c
            .labels
            .get("servu.network")
            .map(|s| s.as_str())
            .or(options.preferred_network.as_deref());

        let target_addr = resolve_container_addr(c, preferred_net, explicit_port);

        let mut sorted_labels = BTreeMap::new();
        for (k, v) in &c.labels {
            if k.starts_with("servu.")
                || k.starts_with("traefik.http.")
                || k == "VIRTUAL_HOST"
                || k == "VIRTUAL_PORT"
            {
                sorted_labels.insert(k.clone(), v.clone());
            }
        }

        if !enabled {
            views.push(DiscoveredContainerView {
                id: c.id.clone(),
                name,
                image: c.image.clone(),
                state: c.state.clone(),
                enabled: false,
                target_addr,
                hosts: Vec::new(),
                upstreams: Vec::new(),
                labels: sorted_labels,
            });
            continue;
        }

        // L4 stream route if `servu.stream.listen` is present
        if let Some(stream_listen_raw) = c.labels.get("servu.stream.listen")
            && let Some(listen_cfg) = parse_listen_spec(stream_listen_raw)
        {
            let stream_port = c
                .labels
                .get("servu.stream.port")
                .and_then(|v| v.parse::<u16>().ok())
                .or(explicit_port);
            if let Some(stream_target) = resolve_container_addr(c, preferred_net, stream_port) {
                let up_name = format!("docker_stream_{}", sanitize_ident(&name));
                let up = UpstreamConfig {
                    name: up_name.clone(),
                    servers: vec![UpstreamServerConfig::new(stream_target)],
                    ..Default::default()
                };
                stream_upstreams.insert(up_name.clone(), up);

                let mut ss = StreamServerConfig {
                    listens: vec![listen_cfg],
                    proxy_pass: up_name.clone(),
                    status_zone: Some(format!("docker_stream_{}", sanitize_ident(&name))),
                    ..Default::default()
                };
                if let Some(pp) = c.labels.get("servu.stream.proxy_protocol") {
                    ss.proxy_protocol_outbound = match pp.to_ascii_lowercase().as_str() {
                        "v1" | "on" => OutboundProxyProtocol::V1,
                        "v2" => OutboundProxyProtocol::V2,
                        _ => OutboundProxyProtocol::Off,
                    };
                }
                stream_servers.push(ss);
            }
        }

        let Some(ref backend_addr) = target_addr else {
            views.push(DiscoveredContainerView {
                id: c.id.clone(),
                name,
                image: c.image.clone(),
                state: c.state.clone(),
                enabled: true,
                target_addr: None,
                hosts: Vec::new(),
                upstreams: Vec::new(),
                labels: sorted_labels,
            });
            continue;
        };

        // Determine hosts & path
        let mut hosts: Vec<String> = Vec::new();
        let mut path_from_rule: Option<String> = None;

        if let Some(ov_host) = ov.and_then(|o| o.host.as_ref()) {
            hosts.extend(
                ov_host
                    .split([',', ' '])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
            );
        } else if let Some(h) = c
            .labels
            .get("servu.host")
            .or_else(|| c.labels.get("servu.server_name"))
            .or_else(|| c.labels.get("VIRTUAL_HOST"))
        {
            hosts.extend(
                h.split([',', ' '])
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned),
            );
        } else {
            // Check traefik.http.routers.*.rule
            for (k, v) in &c.labels {
                if k.starts_with("traefik.http.routers.") && k.ends_with(".rule") {
                    let (th, tp) = parse_traefik_rule(v);
                    hosts.extend(th);
                    if path_from_rule.is_none() {
                        path_from_rule = tp;
                    }
                }
            }
        }

        if hosts.is_empty() {
            if options.exposed_by_default || enabled_by_label == Some(true) {
                hosts.push(format!("{}.localhost", sanitize_ident(&name)));
            } else {
                views.push(DiscoveredContainerView {
                    id: c.id.clone(),
                    name,
                    image: c.image.clone(),
                    state: c.state.clone(),
                    enabled: true,
                    target_addr: Some(backend_addr.clone()),
                    hosts: Vec::new(),
                    upstreams: Vec::new(),
                    labels: sorted_labels,
                });
                continue;
            }
        }

        let path_str = ov
            .and_then(|o| o.path.clone())
            .or_else(|| c.labels.get("servu.path").cloned())
            .or_else(|| c.labels.get("servu.location").cloned())
            .or(path_from_rule)
            .unwrap_or_else(|| "/".to_string());

        let scheme = c
            .labels
            .get("servu.scheme")
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_else(|| "http".to_string());

        // Group upstream by explicit `servu.upstream` or by (host, path) so replicas load-balance
        let upstream_name = c
            .labels
            .get("servu.upstream")
            .map(|s| sanitize_ident(s))
            .unwrap_or_else(|| {
                let primary_host = hosts.first().map(String::as_str).unwrap_or("default");
                let path_part = if path_str == "/" {
                    ""
                } else {
                    path_str.as_str()
                };
                format!(
                    "docker_{}{}",
                    sanitize_ident(primary_host),
                    if path_part.is_empty() {
                        String::new()
                    } else {
                        format!("_{}", sanitize_ident(path_part))
                    }
                )
            });

        let up_entry = http_upstreams
            .entry(upstream_name.clone())
            .or_insert_with(|| {
                let mut u = UpstreamConfig {
                    name: upstream_name.clone(),
                    zone_name: Some(upstream_name.clone()),
                    zone_size_bytes: 1024 * 1024,
                    ..Default::default()
                };
                if let Some(lb) = c.labels.get("servu.lb_method") {
                    u.method = match lb.to_ascii_lowercase().as_str() {
                        "least_conn" => LoadBalanceMethod::LeastConn,
                        "ip_hash" => LoadBalanceMethod::IpHash,
                        "peak_ewma" => LoadBalanceMethod::PeakEwma,
                        "random" => LoadBalanceMethod::Random {
                            two: false,
                            sub_strategy: RandomSubStrategy::LeastConn,
                        },
                        _ => LoadBalanceMethod::RoundRobin,
                    };
                }
                if let Some(hc) = c.labels.get("servu.health_check") {
                    u.health_check.enabled = true;
                    u.health_check.uri = if hc.starts_with('/') {
                        hc.clone()
                    } else {
                        "/healthz".into()
                    };
                }
                u
            });

        let mut peer = UpstreamServerConfig::new(backend_addr.clone());
        if let Some(w) = ov
            .and_then(|o| o.weight)
            .or_else(|| c.labels.get("servu.weight").and_then(|v| v.parse().ok()))
        {
            peer.weight = w.max(1);
        }
        if let Some(mc) = c.labels.get("servu.max_conns").and_then(|v| v.parse().ok()) {
            peer.max_conns = mc;
        }
        if let Some(dn) = ov.and_then(|o| o.down) {
            peer.down = dn;
        }
        if let Some(dr) = ov.and_then(|o| o.drain) {
            peer.drain = dr;
        }
        if !up_entry.servers.iter().any(|s| s.address == peer.address) {
            up_entry.servers.push(peer);
        }

        // Build ListenConfig
        let mut listen = c
            .labels
            .get("servu.listen")
            .and_then(|raw| parse_listen_spec(raw))
            .unwrap_or_else(|| default_listen.clone());

        let tls_enabled = c
            .labels
            .get("servu.tls")
            .and_then(|v| parse_bool_label(v))
            .unwrap_or(false)
            || c.labels.contains_key("servu.tls.cert")
            || c.labels.contains_key("servu.acme");
        if tls_enabled && !c.labels.contains_key("servu.listen") {
            listen.addr = SocketAddr::from(([0, 0, 0, 0], 443));
            listen.ssl = true;
            listen.http2 = true;
        }

        let listen_str = format!(
            "{}{}{}{}",
            listen.addr,
            if listen.ssl { " ssl" } else { "" },
            if listen.http2 { " http2" } else { "" },
            if listen.http3 { " http3" } else { "" },
        );

        let mut sorted_hosts = hosts.clone();
        sorted_hosts.sort();
        let group_key = ServerGroupKey {
            listen_str,
            hosts: sorted_hosts,
        };

        let (srv, locs) = server_groups.entry(group_key).or_insert_with(|| {
            let mut s = HttpServerConfig::default();
            s.listens.push(listen.clone());
            s.server_names = hosts.clone();
            s.status_zone = Some(format!(
                "docker_{}",
                sanitize_ident(hosts.first().map(String::as_str).unwrap_or(&name))
            ));
            if let Some(cert) = c.labels.get("servu.tls.cert") {
                s.ssl_certificate = Some(PathBuf::from(cert));
            }
            if let Some(key) = c.labels.get("servu.tls.key") {
                s.ssl_certificate_key = Some(PathBuf::from(key));
            }
            if let Some(acme) = c.labels.get("servu.acme") {
                s.acme_client = Some(acme.clone());
            }
            if let Some(max_body) = c
                .labels
                .get("servu.client_max_body_size")
                .and_then(|v| parse_size_bytes(v).ok())
            {
                s.client_max_body_size = Some(max_body);
            }
            (s, Vec::new())
        });

        // Avoid duplicate location for same (modifier, pattern) in same server group
        let (modifier, pattern) = if let Some(p) = path_str.strip_prefix("= ") {
            (LocationModifier::Exact, p.trim().to_string())
        } else if let Some(p) = path_str.strip_prefix("^~ ") {
            (LocationModifier::PreferentialPrefix, p.trim().to_string())
        } else {
            (LocationModifier::Prefix, path_str.clone())
        };

        if !locs
            .iter()
            .any(|l| l.modifier == modifier && l.pattern == pattern)
        {
            let mut loc = LocationConfig {
                modifier,
                pattern: pattern.clone(),
                status_zone: Some(format!("docker_{}", sanitize_ident(&name))),
                ..Default::default()
            };

            if scheme == "grpc" || scheme == "grpcs" {
                loc.grpc_pass = Some(format!("{scheme}://{upstream_name}"));
            } else {
                loc.proxy_pass = Some(format!("{scheme}://{upstream_name}"));
            }

            // Standard reverse-proxy headers
            loc.proxy_set_headers.push(("Host".into(), "$host".into()));
            loc.proxy_set_headers
                .push(("X-Real-IP".into(), "$remote_addr".into()));
            loc.proxy_set_headers.push((
                "X-Forwarded-For".into(),
                "$proxy_add_x_forwarded_for".into(),
            ));
            loc.proxy_set_headers
                .push(("X-Forwarded-Proto".into(), "$scheme".into()));

            let ws = ov
                .and_then(|o| o.websocket)
                .or_else(|| {
                    c.labels
                        .get("servu.websocket")
                        .and_then(|v| parse_bool_label(v))
                })
                .unwrap_or(false);
            if ws {
                loc.proxy_http_version = "1.1".into();
                loc.proxy_set_headers
                    .push(("Upgrade".into(), "$http_upgrade".into()));
                loc.proxy_set_headers
                    .push(("Connection".into(), "upgrade".into()));
            }

            let strip = ov
                .and_then(|o| o.strip_prefix)
                .or_else(|| {
                    c.labels
                        .get("servu.strip_prefix")
                        .and_then(|v| parse_bool_label(v))
                })
                .unwrap_or(false);
            if strip && pattern != "/" {
                let p = pattern.trim_end_matches('/');
                loc.rewrites.push(RewriteRule {
                    regex: format!("^{p}(/.*)$"),
                    replacement: "$1".into(),
                    flag: RewriteFlag::Break,
                });
            }

            if let Some(timeout_str) = ov
                .and_then(|o| o.timeout.as_deref())
                .or_else(|| c.labels.get("servu.timeout").map(String::as_str))
                && let Ok(dur) = parse_duration(timeout_str)
            {
                loc.proxy_read_timeout = dur;
                loc.proxy_send_timeout = dur;
            }

            if c.labels
                .get("servu.cors")
                .and_then(|v| parse_bool_label(v))
                .unwrap_or(false)
            {
                loc.add_headers.push(AddHeaderConfig {
                    name: "Access-Control-Allow-Origin".into(),
                    value_template: "*".into(),
                    always: true,
                });
                loc.add_headers.push(AddHeaderConfig {
                    name: "Access-Control-Allow-Methods".into(),
                    value_template: "GET, POST, PUT, PATCH, DELETE, OPTIONS".into(),
                    always: true,
                });
            }

            for (lk, lv) in &c.labels {
                if let Some(hdr) = lk.strip_prefix("servu.add_header.") {
                    loc.add_headers.push(AddHeaderConfig {
                        name: hdr.to_string(),
                        value_template: lv.clone(),
                        always: true,
                    });
                } else if let Some(hdr) = lk.strip_prefix("servu.proxy_set_header.") {
                    loc.proxy_set_headers.push((hdr.to_string(), lv.clone()));
                }
            }
            if let Some(extra_hdrs) = ov.and_then(|o| o.add_headers.as_ref()) {
                for (hk, hv) in extra_hdrs {
                    loc.add_headers.push(AddHeaderConfig {
                        name: hk.clone(),
                        value_template: hv.clone(),
                        always: true,
                    });
                }
            }

            locs.push(loc);
        }

        let _ = srv;
        views.push(DiscoveredContainerView {
            id: c.id.clone(),
            name,
            image: c.image.clone(),
            state: c.state.clone(),
            enabled: true,
            target_addr: Some(backend_addr.clone()),
            hosts,
            upstreams: vec![upstream_name],
            labels: sorted_labels,
        });
    }

    let mut http_servers: Vec<HttpServerConfig> = server_groups
        .into_values()
        .map(|(mut srv, locs)| {
            srv.locations = locs;
            srv
        })
        .collect();

    // Sort locations inside each server so longest/exact paths come cleanly
    for srv in &mut http_servers {
        srv.locations.sort_by(|a, b| a.pattern.cmp(&b.pattern));
    }

    let conf_text = render_generated_conf(
        &http_upstreams,
        &http_servers,
        &stream_upstreams,
        &stream_servers,
    );

    GeneratedContainerConfig {
        http_upstreams,
        http_servers,
        stream_upstreams,
        stream_servers,
        containers: views,
        conf_text,
    }
}

/// Render generated container upstreams and servers into a valid `servu.conf` document.
pub fn render_generated_conf(
    http_upstreams: &BTreeMap<String, UpstreamConfig>,
    http_servers: &[HttpServerConfig],
    stream_upstreams: &BTreeMap<String, UpstreamConfig>,
    stream_servers: &[StreamServerConfig],
) -> String {
    let mut out = String::new();
    out.push_str("# Auto-generated by servu from Docker/Podman containers\n\n");
    out.push_str("events {\n    worker_connections 65535;\n}\n\n");
    out.push_str("http {\n");

    for (name, up) in http_upstreams {
        out.push_str(&format!("    upstream {name} {{\n"));
        if let Some(ref z) = up.zone_name {
            out.push_str(&format!("        zone {z} 1m;\n"));
        }
        match up.method {
            LoadBalanceMethod::LeastConn => out.push_str("        least_conn;\n"),
            LoadBalanceMethod::IpHash => out.push_str("        ip_hash;\n"),
            LoadBalanceMethod::PeakEwma => out.push_str("        peak_ewma;\n"),
            LoadBalanceMethod::Random { .. } => out.push_str("        random;\n"),
            _ => {}
        }
        for peer in &up.servers {
            out.push_str(&format!("        server {}", peer.address));
            if peer.weight != 1 {
                out.push_str(&format!(" weight={}", peer.weight));
            }
            if peer.max_conns > 0 {
                out.push_str(&format!(" max_conns={}", peer.max_conns));
            }
            if peer.backup {
                out.push_str(" backup");
            }
            if peer.down {
                out.push_str(" down");
            }
            out.push_str(";\n");
        }
        out.push_str("    }\n\n");
    }

    for srv in http_servers {
        out.push_str("    server {\n");
        for l in &srv.listens {
            out.push_str(&format!("        listen {}", l.addr));
            if l.ssl {
                out.push_str(" ssl");
            }
            if l.http2 {
                out.push_str(" http2");
            }
            if l.http3 {
                out.push_str(" http3");
            }
            if l.default_server {
                out.push_str(" default_server");
            }
            out.push_str(";\n");
        }
        if !srv.server_names.is_empty() {
            out.push_str(&format!(
                "        server_name {};\n",
                srv.server_names.join(" ")
            ));
        }
        if let Some(ref cert) = srv.ssl_certificate {
            out.push_str(&format!("        ssl_certificate {};\n", cert.display()));
        }
        if let Some(ref key) = srv.ssl_certificate_key {
            out.push_str(&format!("        ssl_certificate_key {};\n", key.display()));
        }
        if let Some(max_body) = srv.client_max_body_size {
            out.push_str(&format!("        client_max_body_size {max_body};\n"));
        }
        for loc in &srv.locations {
            let mod_prefix = match loc.modifier {
                LocationModifier::Exact => "= ",
                LocationModifier::PreferentialPrefix => "^~ ",
                LocationModifier::RegexCaseSensitive => "~ ",
                LocationModifier::RegexCaseInsensitive => "~* ",
                LocationModifier::Prefix | LocationModifier::Named => "",
            };
            out.push_str(&format!(
                "        location {mod_prefix}{} {{\n",
                loc.pattern
            ));
            for rw in &loc.rewrites {
                out.push_str(&format!(
                    "            rewrite {} {} break;\n",
                    rw.regex, rw.replacement
                ));
            }
            for (k, v) in &loc.proxy_set_headers {
                out.push_str(&format!("            proxy_set_header {k} \"{v}\";\n"));
            }
            for ah in &loc.add_headers {
                out.push_str(&format!(
                    "            add_header {} \"{}\"{};\n",
                    ah.name,
                    ah.value_template,
                    if ah.always { " always" } else { "" }
                ));
            }
            if let Some(ref pp) = loc.proxy_pass {
                out.push_str(&format!("            proxy_pass {pp};\n"));
            } else if let Some(ref gp) = loc.grpc_pass {
                out.push_str(&format!("            grpc_pass {gp};\n"));
            }
            out.push_str("        }\n");
        }
        out.push_str("    }\n\n");
    }
    out.push_str("}\n");

    if !stream_servers.is_empty() {
        out.push_str("\nstream {\n");
        for (name, up) in stream_upstreams {
            out.push_str(&format!("    upstream {name} {{\n"));
            for peer in &up.servers {
                out.push_str(&format!("        server {};\n", peer.address));
            }
            out.push_str("    }\n");
        }
        for ss in stream_servers {
            out.push_str("    server {\n");
            for l in &ss.listens {
                out.push_str(&format!(
                    "        listen {}{};\n",
                    l.addr,
                    if l.udp { " udp" } else { "" }
                ));
            }
            out.push_str(&format!("        proxy_pass {};\n", ss.proxy_pass));
            out.push_str("    }\n");
        }
        out.push_str("}\n");
    }

    out
}

/// Merge newly generated container upstreams and servers into a base `ServuConfig`,
/// replacing any previously tracked container-generated entries without touching static routes.
pub fn merge_generated_config(
    base: &ServuConfig,
    generated: &GeneratedContainerConfig,
    prev_upstream_names: &HashSet<String>,
    prev_stream_upstream_names: &HashSet<String>,
) -> ServuConfig {
    let mut next = base.clone();

    // Remove previously generated HTTP upstreams, then insert current ones
    for old_name in prev_upstream_names {
        next.http.upstreams.remove(old_name);
    }
    for (name, up) in &generated.http_upstreams {
        next.http.upstreams.insert(name.clone(), up.clone());
    }

    // Remove previously generated HTTP servers (identified by `docker_` status_zone prefix)
    next.http.servers.retain(|s| {
        !s.status_zone
            .as_deref()
            .is_some_and(|z| z.starts_with("docker_"))
    });
    next.http.servers.extend(generated.http_servers.clone());

    // Stream upstreams & servers
    for old_name in prev_stream_upstream_names {
        next.stream.upstreams.remove(old_name);
    }
    for (name, up) in &generated.stream_upstreams {
        next.stream.upstreams.insert(name.clone(), up.clone());
    }
    next.stream.servers.retain(|s| {
        !s.status_zone
            .as_deref()
            .is_some_and(|z| z.starts_with("docker_stream_"))
    });
    next.stream.servers.extend(generated.stream_servers.clone());

    next
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixListener;

    #[test]
    fn generates_valid_servu_conf_from_container_labels() {
        let containers = vec![
            ContainerSummary {
                id: "aaa111".into(),
                names: vec!["/web-1".into()],
                image: "nginx:alpine".into(),
                state: "running".into(),
                labels: HashMap::from([
                    ("servu.enable".into(), "true".into()),
                    ("servu.host".into(), "app.example.com".into()),
                    ("servu.port".into(), "8080".into()),
                    ("servu.weight".into(), "3".into()),
                    ("servu.websocket".into(), "true".into()),
                ]),
                network_settings: Some(ContainerNetworkSettings {
                    networks: HashMap::from([(
                        "bridge".into(),
                        ContainerNetwork {
                            ip_address: "172.17.0.2".into(),
                        },
                    )]),
                }),
                ..Default::default()
            },
            ContainerSummary {
                id: "bbb222".into(),
                names: vec!["/web-2".into()],
                image: "nginx:alpine".into(),
                state: "running".into(),
                labels: HashMap::from([
                    ("servu.enable".into(), "true".into()),
                    ("servu.host".into(), "app.example.com".into()),
                    ("servu.port".into(), "8080".into()),
                    ("servu.weight".into(), "1".into()),
                ]),
                network_settings: Some(ContainerNetworkSettings {
                    networks: HashMap::from([(
                        "bridge".into(),
                        ContainerNetwork {
                            ip_address: "172.17.0.3".into(),
                        },
                    )]),
                }),
                ..Default::default()
            },
            ContainerSummary {
                id: "ccc333".into(),
                names: vec!["/ignored".into()],
                image: "busybox".into(),
                state: "running".into(),
                labels: HashMap::new(),
                ..Default::default()
            },
        ];

        let generated = generate_from_containers(
            &containers,
            &ContainerDiscoveryOptions::default(),
            &HashMap::new(),
        );
        assert_eq!(generated.http_upstreams.len(), 1);
        let up = generated.http_upstreams.values().next().unwrap();
        assert_eq!(up.servers.len(), 2);
        assert_eq!(up.servers[0].address, "172.17.0.2:8080");
        assert_eq!(up.servers[0].weight, 3);
        assert_eq!(up.servers[1].address, "172.17.0.3:8080");

        assert_eq!(generated.http_servers.len(), 1);
        assert_eq!(
            generated.http_servers[0].server_names,
            vec!["app.example.com"]
        );
        assert_eq!(generated.http_servers[0].locations.len(), 1);

        // Generated .conf text must compile cleanly with servu_config::compile_str!
        let compiled = servu_config::compile_str(&generated.conf_text, std::path::Path::new("."))
            .expect("compile");
        assert_eq!(compiled.http.servers.len(), 1);
        assert_eq!(compiled.http.upstreams.len(), 1);
    }

    #[tokio::test]
    async fn fetches_containers_from_mock_unix_socket() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("podman.sock");
        let listener = UnixListener::bind(&sock_path).unwrap();

        let payload = serde_json::to_string(&vec![ContainerSummary {
            id: "pod1".into(),
            names: vec!["/api".into()],
            image: "api:latest".into(),
            state: "running".into(),
            labels: HashMap::from([
                ("servu.enable".into(), "true".into()),
                ("servu.host".into(), "api.local".into()),
                ("servu.port".into(), "3000".into()),
            ]),
            network_settings: Some(ContainerNetworkSettings {
                networks: HashMap::from([(
                    "podman".into(),
                    ContainerNetwork {
                        ip_address: "10.88.0.5".into(),
                    },
                )]),
            }),
            ..Default::default()
        }])
        .unwrap();

        tokio::spawn(async move {
            if let Ok((mut stream, _)) = listener.accept().await {
                let mut buf = [0u8; 1024];
                let _ = stream.read(&mut buf).await;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    payload.len(),
                    payload
                );
                let _ = stream.write_all(resp.as_bytes()).await;
            }
        });

        let ep = resolve_endpoint(Some(&format!("unix://{}", sock_path.display()))).unwrap();
        let list = fetch_containers(&ep).await.unwrap();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "pod1");
    }
}
