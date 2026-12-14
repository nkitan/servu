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

/// Compiled active health check match assertions.
struct CompiledHealthMatch {
    rule: HealthMatchConfig,
    body_regex: Option<Result<Regex, String>>,
}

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
            .map(|rule| {
                let body_regex = rule
                    .body_regex
                    .as_ref()
                    .map(|pat| Regex::new(pat).map_err(|e| e.to_string()));
                Arc::new(CompiledHealthMatch {
                    rule: rule.clone(),
                    body_regex,
                })
            });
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
                let mut probe_tasks = tokio::task::JoinSet::new();
                for peer in peers {
                    if peer.admin_down.load(Ordering::Relaxed) {
                        continue;
                    }
                    let c = Arc::clone(&cluster);
                    let mr = match_rule.clone();
                    probe_tasks.spawn(async move {
                        let passed = probe_single_peer(&c, &peer, is_http, mr.as_deref()).await;
                        apply_probe_result(&c, &peer, passed);
                    });
                }

                // Wait for concurrent peer probes while staying responsive to shutdown/reload.
                let mut cancelled = false;
                loop {
                    tokio::select! {
                        next = probe_tasks.join_next() => {
                            if next.is_none() {
                                break;
                            }
                        }
                        res = rx.changed() => {
                            if res.is_err() || *rx.borrow() {
                                probe_tasks.abort_all();
                                cancelled = true;
                                break;
                            }
                        }
                    }
                }
                if cancelled {
                    break;
                }

                let extra_ms = if jitter_ms > 0 {
                    rand::thread_rng().gen_range(0..=jitter_ms)
                } else {
                    0
                };
                let sleep_dur = interval + Duration::from_millis(extra_ms);

                tokio::select! {
                    _ = tokio::time::sleep(sleep_dur) => {}
                    res = rx.changed() => {
                        if res.is_err() || *rx.borrow() {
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
    match_rule: Option<&CompiledHealthMatch>,
) -> bool {
    let target_addr = override_port(&peer.address, cluster.health_check.port);
    let timeout = cluster.health_check.timeout.max(Duration::from_millis(100));
    let deadline = tokio::time::Instant::now() + timeout;

    let Ok(Ok(mut stream)) =
        tokio::time::timeout_at(deadline, connect_host_port(&target_addr)).await
    else {
        return false;
    };

    if !is_http {
        return true;
    }

    let uri = &cluster.health_check.uri;
    if uri.bytes().any(|b| b == b'\r' || b == b'\n' || b == b' ') {
        return false;
    }

    let host_hdr = servu_core::variables::strip_host_port(&peer.address);
    let req = format!(
        "GET {uri} HTTP/1.1\r\nHost: {host_hdr}\r\nUser-Agent: servu-healthcheck/1.0\r\nConnection: close\r\n\r\n",
    );

    if tokio::time::timeout_at(deadline, stream.write_all(req.as_bytes()))
        .await
        .ok()
        .and_then(Result::ok)
        .is_none()
    {
        return false;
    }

    const MAX_PROBE_RESP: usize = 64 * 1024;
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0_u8; 4096];
    while buf.len() < MAX_PROBE_RESP {
        let to_read = (MAX_PROBE_RESP - buf.len()).min(chunk.len());
        match tokio::time::timeout_at(deadline, stream.read(&mut chunk[..to_read])).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            _ => {
                if buf.is_empty() {
                    return false;
                }
                break;
            }
        }
    }
    if buf.is_empty() {
        return false;
    }

    let resp_str = String::from_utf8_lossy(&buf);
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

fn evaluate_http_probe_response(raw: &str, match_rule: Option<&CompiledHealthMatch>) -> bool {
    let mut lines = raw.lines();
    let Some(status_line) = lines.next() else {
        return false;
    };
    let status_code = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);

    let Some(compiled) = match_rule else {
        return (200..400).contains(&status_code);
    };
    let rule = &compiled.rule;

    let in_range = status_code >= rule.expect_status_min && status_code <= rule.expect_status_max;
    let status_ok = if rule.expect_status_negated {
        !in_range
    } else {
        in_range
    };
    if !status_ok {
        return false;
    }

    let (headers_part, body_part) = raw
        .split_once("\r\n\r\n")
        .or_else(|| raw.split_once("\n\n"))
        .unwrap_or((raw, ""));

    for (k, expected_val) in &rule.required_headers {
        let found_val = headers_part.lines().skip(1).find_map(|line| {
            let (name, val) = line.split_once(':')?;
            if name.trim().eq_ignore_ascii_case(k) {
                Some(val.trim())
            } else {
                None
            }
        });
        match (found_val, expected_val) {
            (None, _) => return false,
            (Some(actual_val), Some(val)) => {
                if !actual_val
                    .to_ascii_lowercase()
                    .contains(&val.to_ascii_lowercase())
                {
                    return false;
                }
            }
            (Some(_), None) => {}
        }
    }

    if let Some(ref compiled_re) = compiled.body_regex {
        match compiled_re {
            Ok(re) => {
                if !re.is_match(body_part) {
                    return false;
                }
            }
            Err(_) => return false, // Fail closed on invalid regex
        }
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
