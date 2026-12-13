//! Envoy-style xDS dynamic endpoint discovery (`dynamic_endpoints_file` file-watch EDS
//! and `xds_bootstrap_file` HTTP/JSON EDS polling) hot-updating `UpstreamCluster` peers
//! with zero dropped connections.

use std::collections::HashMap;
use std::fs;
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
    let mut last_mtime: Option<SystemTime> = None;
    loop {
        if *shutdown.borrow() {
            break;
        }
        if let Ok(meta) = fs::metadata(&path)
            && let Ok(mtime) = meta.modified()
            && last_mtime.is_none_or(|prev| mtime > prev)
        {
            match fs::read_to_string(&path) {
                Ok(raw) => match serde_json::from_str::<DynamicEndpointsDoc>(&raw) {
                    Ok(doc) => {
                        apply_endpoints_doc(doc, &upstreams);
                        last_mtime = Some(mtime);
                    }
                    Err(e) => {
                        warn!(path = %path.display(), error = %e, "invalid dynamic_endpoints_file JSON");
                    }
                },
                Err(e) => {
                    warn!(path = %path.display(), error = %e, "failed reading dynamic_endpoints_file");
                }
            }
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_millis(250)) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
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
    let Ok(raw) = fs::read_to_string(&boot_path) else {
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
        if let Ok(uri) = boot.eds_url.parse::<Uri>()
            && let Ok(req) = Request::builder()
                .method(Method::GET)
                .uri(uri)
                .body(Full::new(Bytes::new()))
            && let Ok(Ok(resp)) =
                tokio::time::timeout(Duration::from_secs(5), client.request(req)).await
            && resp.status().is_success()
            && let Ok(col) = resp.into_body().collect().await
            && let Ok(doc) = serde_json::from_slice::<DynamicEndpointsDoc>(&col.to_bytes())
        {
            apply_endpoints_doc(doc, &upstreams);
        }
        tokio::select! {
            _ = tokio::time::sleep(interval) => {}
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}
