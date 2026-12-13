//! Active L4 TCP and L7 HTTP health probing tasks with `match` assertions and jitter.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use rand::Rng;
use regex::Regex;
use servu_config::HealthMatchConfig;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::watch;

use crate::cluster::UpstreamCluster;
use crate::peer::{UpstreamPeer, now_epoch_ms};

/// Spawn background active health probes for all clusters that have `health_check` enabled.
pub fn spawn_health_checkers(
    clusters: Vec<(Arc<UpstreamCluster>, bool)>, // `(cluster, is_http)`
    matches: HashMap<String, HealthMatchConfig>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    for (cluster, is_http) in clusters {
        if !cluster.health_check.enabled {
            continue;
        }
        let match_rule = cluster
            .health_check
            .match_name
            .as_ref()
            .and_then(|n| matches.get(n))
            .cloned();
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            let interval = cluster
                .health_check
                .interval
                .max(Duration::from_millis(100));
            let jitter_ms = cluster.health_check.jitter.as_millis() as u64;

            loop {
                if *rx.borrow() {
                    break;
                }
                let peers = cluster.peers_snapshot_list();
                for peer in peers {
                    if peer.admin_down.load(Ordering::Relaxed) {
                        continue;
                    }
                    let passed =
                        probe_single_peer(&cluster, &peer, is_http, match_rule.as_ref()).await;
                    apply_probe_result(&cluster, &peer, passed);
                }

                let extra_ms = if jitter_ms > 0 {
                    rand::thread_rng().gen_range(0..=jitter_ms)
                } else {
                    0
                };
                let sleep_dur = interval + Duration::from_millis(extra_ms);

                tokio::select! {
                    _ = tokio::time::sleep(sleep_dur) => {}
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });
    }

    // Keep receiver alive across spawn loop without unused warning
    let _ = shutdown_rx.borrow_and_update();
}

async fn probe_single_peer(
    cluster: &UpstreamCluster,
    peer: &UpstreamPeer,
    is_http: bool,
    match_rule: Option<&HealthMatchConfig>,
) -> bool {
    let target_addr = override_port(&peer.address, cluster.health_check.port);
    let timeout = cluster.health_check.timeout.max(Duration::from_millis(100));

    let Ok(Ok(mut stream)) = tokio::time::timeout(timeout, connect_host_port(&target_addr)).await
    else {
        return false;
    };

    if !is_http {
        return true;
    }

    let host_hdr = peer.address.split(':').next().unwrap_or(&peer.address);
    let req = format!(
        "GET {} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: servu-healthcheck/1.0\r\nConnection: close\r\n\r\n",
        cluster.health_check.uri
    );

    if tokio::time::timeout(timeout, stream.write_all(req.as_bytes()))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return false;
    }

    let mut buf = vec![0_u8; 8192];
    let Ok(Ok(n)) = tokio::time::timeout(timeout, stream.read(&mut buf)).await else {
        return false;
    };
    if n == 0 {
        return false;
    }

    let resp_str = String::from_utf8_lossy(&buf[..n]);
    evaluate_http_probe_response(&resp_str, match_rule)
}

async fn connect_host_port(addr: &str) -> std::io::Result<TcpStream> {
    if let Ok(sa) = addr.parse::<SocketAddr>() {
        TcpStream::connect(sa).await
    } else {
        TcpStream::connect(addr).await
    }
}

fn override_port(address: &str, custom_port: Option<u16>) -> String {
    let Some(port) = custom_port else {
        return address.to_owned();
    };
    if let Ok(mut sa) = address.parse::<SocketAddr>() {
        sa.set_port(port);
        sa.to_string()
    } else if let Some((host, _)) = address.rsplit_once(':') {
        format!("{host}:{port}")
    } else {
        format!("{address}:{port}")
    }
}

fn evaluate_http_probe_response(raw: &str, match_rule: Option<&HealthMatchConfig>) -> bool {
    let mut lines = raw.lines();
    let Some(status_line) = lines.next() else {
        return false;
    };
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let Some(rule) = match_rule else {
        return (200..400).contains(&status_code);
    };

    let in_range = status_code >= rule.expect_status_min && status_code <= rule.expect_status_max;
    let status_ok = if rule.expect_status_negated {
        !in_range
    } else {
        in_range
    };
    if !status_ok {
        return false;
    }

    let (headers_part, body_part) = raw.split_once("\r\n\r\n").unwrap_or((raw, ""));
    let headers_lower = headers_part.to_ascii_lowercase();

    for (k, expected_val) in &rule.required_headers {
        let k_low = format!("{}:", k.to_ascii_lowercase());
        let found_line = headers_lower
            .lines()
            .find(|l| l.trim_start().starts_with(&k_low));
        match (found_line, expected_val) {
            (None, _) => return false,
            (Some(line), Some(val)) => {
                if !line.contains(&val.to_ascii_lowercase()) {
                    return false;
                }
            }
            (Some(_), None) => {}
        }
    }

    if let Some(ref pat) = rule.body_regex
        && let Ok(re) = Regex::new(pat)
        && !re.is_match(body_part)
    {
        return false;
    }

    true
}

fn apply_probe_result(cluster: &UpstreamCluster, peer: &UpstreamPeer, passed: bool) {
    let now_ms = now_epoch_ms();
    peer.hc_checks_total.fetch_add(1, Ordering::Relaxed);
    peer.hc_last_passed.store(passed, Ordering::Relaxed);

    if passed {
        peer.hc_consecutive_fails.store(0, Ordering::Relaxed);
        let passes = peer.hc_consecutive_passes.fetch_add(1, Ordering::Relaxed) + 1;
        if passes >= cluster.health_check.passes.max(1) {
            let was_healthy = peer.active_healthy.swap(true, Ordering::Relaxed);
            if !was_healthy {
                peer.recovered_at_ms.store(now_ms, Ordering::Relaxed);
                let ds = peer.downstart_ms.swap(0, Ordering::Relaxed);
                if ds > 0 {
                    peer.downtime_accum_ms
                        .fetch_add(now_ms.saturating_sub(ds), Ordering::Relaxed);
                }
            }
        }
    } else {
        peer.hc_fails_total.fetch_add(1, Ordering::Relaxed);
        peer.hc_consecutive_passes.store(0, Ordering::Relaxed);
        let fails = peer.hc_consecutive_fails.fetch_add(1, Ordering::Relaxed) + 1;
        if fails >= cluster.health_check.fails.max(1) {
            let was_healthy = peer.active_healthy.swap(false, Ordering::Relaxed);
            if was_healthy {
                peer.hc_unhealthy_transitions
                    .fetch_add(1, Ordering::Relaxed);
                peer.downstart_ms.store(now_ms, Ordering::Relaxed);
            }
        }
    }
}
