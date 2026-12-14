//! Envoy-style xDS dynamic endpoint discovery (`dynamic_endpoints_file` file-watch EDS
//! and `xds_bootstrap_file` HTTP/JSON EDS polling) hot-updating `UpstreamCluster` peers
//! with zero dropped connections.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use bytes::Bytes;
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use serde::Deserialize;
use servu_config::{GlobalConfig, UpstreamServerConfig};
use servu_upstream::UpstreamManager;
use tokio::sync::watch;
use tracing::{info, warn};

/// JSON schema for `dynamic_endpoints_file` or HTTP xDS EDS responses:
/// `{ "clusters": { "backend_pool": [ { "address": "10.0.0.1:8080", "weight": 3 } ] } }`
#[derive(Debug, Deserialize)]
pub struct DynamicEndpointsDoc {
    pub clusters: HashMap<String, Vec<DynamicEndpointItem>>,
}

#[derive(Debug, Deserialize)]
pub struct DynamicEndpointItem {
    pub address: String,
    pub weight: Option<u32>,
    pub max_conns: Option<u32>,
    pub backup: Option<bool>,
    pub down: Option<bool>,
    pub drain: Option<bool>,
}

/// JSON schema for `xds_bootstrap_file`:
/// `{ "eds_url": "http://control-plane:18000/v3/discovery:endpoints", "poll_interval_ms": 2000 }`
#[derive(Debug, Deserialize)]
pub struct XdsBootstrapConfig {
    pub eds_url: String,
    #[serde(default = "default_poll_ms")]
    pub poll_interval_ms: u64,
}

fn default_poll_ms() -> u64 {
    2000
}

fn apply_endpoints_doc(doc: DynamicEndpointsDoc, upstreams: &UpstreamManager) {
    for (cluster_name, items) in doc.clusters {
        let configs: Vec<UpstreamServerConfig> = items
            .into_iter()
            .map(|item| {
                let mut c = UpstreamServerConfig::new(item.address);
                if let Some(w) = item.weight {
                    c.weight = w.max(1);
                }
                if let Some(mc) = item.max_conns {
                    c.max_conns = mc;
                }
                if let Some(b) = item.backup {
                    c.backup = b;
                }
                if let Some(d) = item.down {
                    c.down = d;
                }
                if let Some(dr) = item.drain {
                    c.drain = dr;
                }
                c
            })
            .collect();

        if let Some(cluster) = upstreams.get_http(&cluster_name) {
            info!(
                cluster = %cluster_name,
                endpoints = configs.len(),
                "xDS EDS updated HTTP upstream cluster"
            );
            cluster.sync_endpoints(configs.clone());
        }
        if let Some(cluster) = upstreams.get_stream(&cluster_name) {
            info!(
                cluster = %cluster_name,
                endpoints = configs.len(),
                "xDS EDS updated Stream upstream cluster"
            );
            cluster.sync_endpoints(configs);
        }
    }
}

/// Spawn background xDS file-watcher (`dynamic_endpoints_file`) and/or HTTP EDS poller
/// (`xds_bootstrap_file`) tasks.
pub fn spawn_xds_watchers(
    global: &GlobalConfig,
    upstreams: Arc<UpstreamManager>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    if let Some(path) = global.dynamic_endpoints_file.clone() {
        let up = Arc::clone(&upstreams);
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            watch_endpoints_file(path, up, &mut rx).await;
        });
    }

    if let Some(boot_path) = global.xds_bootstrap_file.clone() {
        let up = Arc::clone(&upstreams);
        let mut rx = shutdown_rx.clone();
        tokio::spawn(async move {
            poll_xds_http(boot_path, up, &mut rx).await;
        });
    }

    let _ = shutdown_rx.borrow_and_update();
}

async fn watch_endpoints_file(
    path: PathBuf,
    upstreams: Arc<UpstreamManager>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let mut last_sig: Option<(SystemTime, u64)> = None;
    let mut last_raw: Option<String> = None;
    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Ok(meta) = tokio::fs::metadata(&path).await
            && let Ok(mtime) = meta.modified()
        {
            let sig = (mtime, meta.len());
            if last_sig.is_none_or(|prev| prev != sig) {
                match tokio::fs::read_to_string(&path).await {
                    Ok(raw) => {
                        if last_raw.as_deref() != Some(raw.as_str()) {
                            match serde_json::from_str::<DynamicEndpointsDoc>(&raw) {
                                Ok(doc) => {
                                    apply_endpoints_doc(doc, &upstreams);
                                    last_raw = Some(raw);
                                    last_sig = Some(sig);
                                }
                                Err(e) => {
                                    warn!(path = %path.display(), error = %e, "invalid dynamic_endpoints_file JSON");
                                }
                            }
                        } else {
                            last_sig = Some(sig);
                        }
                    }
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "failed reading dynamic_endpoints_file");
                    }
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

async fn poll_xds_http(
    boot_path: PathBuf,
    upstreams: Arc<UpstreamManager>,
    shutdown: &mut watch::Receiver<bool>,
) {
    let Ok(raw) = tokio::fs::read_to_string(&boot_path).await else {
        warn!(path = %boot_path.display(), "cannot read xds_bootstrap_file");
        return;
    };
    let Ok(boot) = serde_json::from_str::<XdsBootstrapConfig>(&raw) else {
        warn!(path = %boot_path.display(), "invalid xds_bootstrap_file JSON");
        return;
    };

    let mut connector = HttpConnector::new();
    connector.enforce_http(false);
    let client: Client<HttpConnector, Full<Bytes>> =
        Client::builder(TokioExecutor::new()).build(connector);
    let interval = Duration::from_millis(boot.poll_interval_ms.max(200));

    loop {
        if *shutdown.borrow() {
            break;
        }
        match boot.eds_url.parse::<Uri>() {
            Ok(uri) => {
                if let Ok(req) = Request::builder()
                    .method(Method::GET)
                    .uri(uri)
                    .body(Full::new(Bytes::new()))
                {
                    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
                    match tokio::time::timeout_at(deadline, client.request(req)).await {
                        Ok(Ok(resp)) if resp.status().is_success() => {
                            let limited =
                                http_body_util::Limited::new(resp.into_body(), 8 * 1024 * 1024);
                            match tokio::time::timeout_at(deadline, limited.collect()).await {
                                Ok(Ok(col)) => {
                                    match serde_json::from_slice::<DynamicEndpointsDoc>(
                                        &col.to_bytes(),
                                    ) {
                                        Ok(doc) => apply_endpoints_doc(doc, &upstreams),
                                        Err(e) => {
                                            warn!(url = %boot.eds_url, error = %e, "xDS EDS JSON parse error")
                                        }
                                    }
                                }
                                Ok(Err(e)) => {
                                    warn!(url = %boot.eds_url, error = %e, "xDS EDS body read error");
                                }
                                Err(_) => {
                                    warn!(url = %boot.eds_url, "xDS EDS body read timed out");
                                }
                            }
                        }
                        Ok(Ok(resp)) => {
                            warn!(url = %boot.eds_url, status = %resp.status(), "xDS EDS poll non-2xx status");
                        }
                        Ok(Err(e)) => {
                            warn!(url = %boot.eds_url, error = %e, "xDS EDS HTTP request failed");
                        }
                        Err(_) => {
                            warn!(url = %boot.eds_url, "xDS EDS HTTP request timed out");
                        }
                    }
                }
            }
            Err(e) => {
                warn!(url = %boot.eds_url, error = %e, "invalid xDS EDS URL");
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}
