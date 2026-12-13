//! L4 TCP/UDP stream proxy: load-balanced upstreams, TLS SNI routing (`ssl_preread`),
//! ACLs, connection limits, and outbound PROXY protocol v1/v2.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use servu_config::{OutboundProxyProtocol, StreamServerConfig};
use servu_core::net::evaluate_access_rules;
use servu_core::proxy_protocol::{encode_proxy_v1, encode_proxy_v2};
use servu_core::telemetry::{StreamZoneStats, TelemetryRegistry};
use servu_core::{Result, ServuError};
use servu_upstream::{SelectionInput, UpstreamManager};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, watch};
use tracing::{debug, info, warn};

/// Extract the SNI host name from a TLS ClientHello record, if present.
pub fn parse_sni(buf: &[u8]) -> Option<String> {
    // Record header: type(1)=22, version(2), length(2)
    if buf.len() < 5 || buf[0] != 22 {
        return None;
    }
    let mut p = 5;
    // Handshake header: type(1)=1 ClientHello, length(3)
    if *buf.get(p)? != 1 {
        return None;
    }
    p += 4;
    p += 2 + 32; // client version + random
    let sid_len = *buf.get(p)? as usize;
    p += 1 + sid_len;
    let cs_len = u16::from_be_bytes([*buf.get(p)?, *buf.get(p + 1)?]) as usize;
    p += 2 + cs_len;
    let comp_len = *buf.get(p)? as usize;
    p += 1 + comp_len;
    let ext_total = u16::from_be_bytes([*buf.get(p)?, *buf.get(p + 1)?]) as usize;
    p += 2;
    let end = (p + ext_total).min(buf.len());
    while p + 4 <= end {
        let ext_type = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let ext_len = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        p += 4;
        if ext_type == 0 {
            // server_name_list: list_len(2), name_type(1), name_len(2), name
            let name_len = u16::from_be_bytes([*buf.get(p + 3)?, *buf.get(p + 4)?]) as usize;
            let name = buf.get(p + 5..p + 5 + name_len)?;
            return std::str::from_utf8(name).ok().map(str::to_ascii_lowercase);
        }
        p += ext_len;
    }
    None
}

/// Spawn all configured stream listeners (TCP and UDP).
pub fn spawn_stream_listeners(
    servers: &[StreamServerConfig],
    upstreams: Arc<UpstreamManager>,
    telemetry: Arc<TelemetryRegistry>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>> {
    let mut bound = Vec::new();
    for srv in servers {
        let srv = Arc::new(srv.clone());
        let zone = telemetry.stream_zone(srv.status_zone.as_deref().unwrap_or(&srv.proxy_pass));
        for listen in &srv.listens {
            if listen.udp {
                let sock = std::net::UdpSocket::bind(listen.addr)
                    .map_err(|e| ServuError::io(format!("binding UDP '{}'", listen.addr), e))?;
                sock.set_nonblocking(true)
                    .map_err(|e| ServuError::io("udp nonblocking", e))?;
                bound.push(
                    sock.local_addr()
                        .map_err(|e| ServuError::io("udp local_addr", e))?,
                );
                let sock = UdpSocket::from_std(sock).map_err(|e| ServuError::io("udp tokio", e))?;
                tokio::spawn(run_udp(
                    Arc::new(sock),
                    Arc::clone(&srv),
                    Arc::clone(&upstreams),
                    Arc::clone(&zone),
                    shutdown_rx.clone(),
                ));
            } else {
                let std_l = std::net::TcpListener::bind(listen.addr)
                    .map_err(|e| ServuError::io(format!("binding TCP '{}'", listen.addr), e))?;
                std_l
                    .set_nonblocking(true)
                    .map_err(|e| ServuError::io("tcp nonblocking", e))?;
                bound.push(
                    std_l
                        .local_addr()
                        .map_err(|e| ServuError::io("tcp local_addr", e))?,
                );
                let l = TcpListener::from_std(std_l).map_err(|e| ServuError::io("tcp tokio", e))?;
                info!(addr = %listen.addr, "Bound Servu stream TCP listener");
                tokio::spawn(run_tcp(
                    l,
                    Arc::clone(&srv),
                    Arc::clone(&upstreams),
                    Arc::clone(&zone),
                    shutdown_rx.clone(),
                ));
            }
        }
    }
    Ok(bound)
}

async fn run_tcp(
    listener: TcpListener,
    srv: Arc<StreamServerConfig>,
    upstreams: Arc<UpstreamManager>,
    zone: Arc<StreamZoneStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            res = listener.accept() => {
                let Ok((stream, peer)) = res else { continue };
                let (srv, up, zone) = (Arc::clone(&srv), Arc::clone(&upstreams), Arc::clone(&zone));
                tokio::spawn(async move {
                    zone.connections.fetch_add(1, Ordering::Relaxed);
                    zone.processing.fetch_add(1, Ordering::Relaxed);
                    let code = handle_tcp(stream, peer, &srv, &up, &zone).await;
                    zone.processing.fetch_sub(1, Ordering::Relaxed);
                    let ctr = match code {
                        200 => &zone.sessions_2xx,
                        403 => &zone.sessions_4xx,
                        _ => &zone.sessions_5xx,
                    };
                    ctr.fetch_add(1, Ordering::Relaxed);
                });
            }
            _ = shutdown.changed() => if *shutdown.borrow() { break; }
        }
    }
}

/// Resolve `proxy_pass` target to a concrete backend address (`$ssl_preread_server_name` aware).
async fn pick_backend(
    srv: &StreamServerConfig,
    upstreams: &UpstreamManager,
    sni: Option<&str>,
    peer: SocketAddr,
) -> Option<(String, Option<servu_upstream::PeerLease>)> {
    let mut target = srv.proxy_pass.clone();
    if target.contains("$ssl_preread_server_name") {
        let name = sni.unwrap_or("");
        let mapped = srv.sni_map.get(name).or_else(|| srv.sni_map.get("default"));
        target = match mapped {
            Some(m) => m.clone(),
            None => target.replace("$ssl_preread_server_name", name),
        };
    }
    if let Some(cluster) = upstreams.get_stream(&target) {
        let lease = cluster
            .acquire_peer(SelectionInput {
                client_ip: Some(peer.ip()),
                hash_key: Some(&peer.ip().to_string()),
                ..SelectionInput::default()
            })
            .await
            .ok()?;
        Some((lease.peer.address.clone(), Some(lease)))
    } else {
        Some((target, None))
    }
}

async fn handle_tcp(
    mut client: TcpStream,
    peer: SocketAddr,
    srv: &StreamServerConfig,
    upstreams: &UpstreamManager,
    zone: &StreamZoneStats,
) -> u16 {
    if !evaluate_access_rules(&srv.access_rules, peer.ip()) {
        return 403;
    }
    let mut sni = None;
    if srv.ssl_preread {
        let mut buf = vec![0_u8; 4096];
        if let Ok(Ok(n)) = tokio::time::timeout(Duration::from_secs(5), client.peek(&mut buf)).await
        {
            sni = parse_sni(&buf[..n]);
        }
    }
    let Some((addr, lease)) = pick_backend(srv, upstreams, sni.as_deref(), peer).await else {
        return 502;
    };
    let t0 = Instant::now();
    let connect = tokio::time::timeout(srv.proxy_connect_timeout, TcpStream::connect(&addr)).await;
    let Ok(Ok(mut backend)) = connect else {
        if let Some(l) = &lease {
            l.cluster
                .record_outcome(&l.peer, None, t0.elapsed(), 0, 0, true);
        }
        return 502;
    };
    let _ = backend.set_nodelay(true);
    let local = client.local_addr().unwrap_or(peer);
    match srv.proxy_protocol_outbound {
        OutboundProxyProtocol::Off => {}
        OutboundProxyProtocol::V1 => {
            if backend
                .write_all(&encode_proxy_v1(peer, local))
                .await
                .is_err()
            {
                return 502;
            }
        }
        OutboundProxyProtocol::V2 => {
            if backend
                .write_all(&encode_proxy_v2(peer, local, false))
                .await
                .is_err()
            {
                return 502;
            }
        }
    }
    // `proxy_timeout` is an idle timeout in NGINX; sessions are capped at 24h here.
    let copy = tokio::io::copy_bidirectional(&mut client, &mut backend);
    let (sent, recv) = match tokio::time::timeout(Duration::from_secs(86_400), copy).await {
        Ok(Ok((c2b, b2c))) => (c2b, b2c),
        _ => (0, 0),
    };
    zone.received_bytes.fetch_add(sent, Ordering::Relaxed);
    zone.sent_bytes.fetch_add(recv, Ordering::Relaxed);
    if let Some(l) = &lease {
        l.cluster
            .record_outcome(&l.peer, None, t0.elapsed(), sent, recv, false);
    }
    200
}

async fn run_udp(
    sock: Arc<UdpSocket>,
    srv: Arc<StreamServerConfig>,
    upstreams: Arc<UpstreamManager>,
    zone: Arc<StreamZoneStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    let sessions: Arc<Mutex<HashMap<SocketAddr, Arc<UdpSocket>>>> = Arc::default();
    let mut buf = vec![0_u8; 65_535];
    loop {
        tokio::select! {
            res = sock.recv_from(&mut buf) => {
                let Ok((n, peer)) = res else { continue };
                if !evaluate_access_rules(&srv.access_rules, peer.ip()) {
                    continue;
                }
                zone.received_bytes.fetch_add(n as u64, Ordering::Relaxed);
                let existing = sessions.lock().await.get(&peer).cloned();
                let up_sock = if let Some(s) = existing { s } else {
                    if sessions.lock().await.len() >= 16_384 {
                        zone.discarded.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Some((addr, _lease)) = pick_backend(&srv, &upstreams, None, peer).await else {
                        continue;
                    };
                    let Ok(s) = UdpSocket::bind("0.0.0.0:0").await else { continue };
                    if s.connect(&addr).await.is_err() { continue; }
                    let s = Arc::new(s);
                    sessions.lock().await.insert(peer, Arc::clone(&s));
                    zone.connections.fetch_add(1, Ordering::Relaxed);
                    // Reply pump for this client session.
                    let (front, back, sess, z) = (Arc::clone(&sock), Arc::clone(&s), Arc::clone(&sessions), Arc::clone(&zone));
                    let idle = srv.proxy_timeout;
                    let max_resp = srv.proxy_responses;
                    tokio::spawn(async move {
                        let mut b = vec![0_u8; 65_535];
                        let mut got = 0_u32;
                        while let Ok(Ok(m)) = tokio::time::timeout(idle, back.recv(&mut b)).await {
                            if front.send_to(&b[..m], peer).await.is_err() { break; }
                            z.sent_bytes.fetch_add(m as u64, Ordering::Relaxed);
                            got += 1;
                            if max_resp.is_some_and(|r| got >= r) { break; }
                        }
                        z.sessions_2xx.fetch_add(1, Ordering::Relaxed);
                        sess.lock().await.remove(&peer);
                        debug!(%peer, "UDP session closed");
                    });
                    s
                };
                if let Err(e) = up_sock.send(&buf[..n]).await {
                    warn!(error = %e, "UDP upstream send failed");
                }
            }
            _ = shutdown.changed() => if *shutdown.borrow() { break; }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::parse_sni;

    #[test]
    fn rejects_non_tls() {
        assert_eq!(parse_sni(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn parses_minimal_client_hello() {
        let host = b"example.com";
        let mut sni_ext = vec![0, 0];
        let list_len = (host.len() + 3) as u16;
        sni_ext.extend((list_len + 2).to_be_bytes());
        sni_ext.extend(list_len.to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend((host.len() as u16).to_be_bytes());
        sni_ext.extend(host);
        let mut body = vec![3, 3];
        body.extend([0; 32]);
        body.push(0); // session id
        body.extend([0, 2, 0x13, 0x01]); // ciphers
        body.extend([1, 0]); // compression
        body.extend((sni_ext.len() as u16).to_be_bytes());
        body.extend(&sni_ext);
        let mut hs = vec![1, 0];
        hs.extend((body.len() as u16).to_be_bytes());
        hs.extend(&body);
        let mut rec = vec![22, 3, 1];
        rec.extend((hs.len() as u16).to_be_bytes());
        rec.extend(&hs);
        assert_eq!(parse_sni(&rec).as_deref(), Some("example.com"));
    }
}
