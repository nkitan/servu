//! L4 TCP/UDP stream proxy: load-balanced upstreams, TLS SNI routing (`ssl_preread`),
//! ACLs, connection limits, and outbound PROXY protocol v1/v2.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use servu_config::{OutboundProxyProtocol, StreamServerConfig};
use servu_core::net::evaluate_access_rules;
use servu_core::proxy_protocol::{encode_proxy_v1, encode_proxy_v2, parse_proxy_protocol};
use servu_core::telemetry::{StreamZoneStats, TelemetryRegistry};
use servu_core::{Result, ServuError};
use servu_security::SecurityManager;
use servu_upstream::{SelectionInput, UpstreamManager};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{Mutex, watch};
use tracing::{debug, info, warn};

/// Extract the SNI host name from a TLS ClientHello record, if present.
pub fn parse_sni(buf: &[u8]) -> Option<String> {
    // Record header: type(1)=22, version(2), length(2)
    if buf.len() < 5 || buf[0] != 22 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let rec_end = (5 + rec_len).min(buf.len());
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
    let end = (p + ext_total).min(rec_end);
    while p + 4 <= end {
        let ext_type = u16::from_be_bytes([buf[p], buf[p + 1]]);
        let ext_len = u16::from_be_bytes([buf[p + 2], buf[p + 3]]) as usize;
        p += 4;
        let ext_end = p.checked_add(ext_len)?;
        if ext_end > end {
            return None;
        }
        if ext_type == 0 {
            // server_name_list: list_len(2), name_type(1), name_len(2), name
            if ext_len < 5 {
                return None;
            }
            let list_len = u16::from_be_bytes([buf[p], buf[p + 1]]) as usize;
            if list_len + 2 > ext_len || list_len < 3 {
                return None;
            }
            let name_type = buf[p + 2];
            if name_type != 0 {
                return None;
            }
            let name_len = u16::from_be_bytes([buf[p + 3], buf[p + 4]]) as usize;
            if 3 + name_len > list_len {
                return None;
            }
            let name = buf.get(p + 5..p + 5 + name_len)?;
            return std::str::from_utf8(name).ok().map(str::to_ascii_lowercase);
        }
        p = ext_end;
    }
    None
}

/// Combine bytes already consumed after a PROXY v1/v2 header with bytes peeked from the
/// socket, so a ClientHello split across that boundary is still parsed as one record.
fn combine_prefix(prefix: &[u8], tail: &[u8]) -> Vec<u8> {
    let mut combined = Vec::with_capacity(prefix.len() + tail.len());
    combined.extend_from_slice(prefix);
    combined.extend_from_slice(tail);
    combined
}

/// Manages active L4 stream listeners so `SIGHUP` can cleanly replace stream servers & upstreams.
#[derive(Debug, Default)]
pub struct StreamListenerManager {
    active_shutdown: Option<watch::Sender<bool>>,
}

impl StreamListenerManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Replace all stream listeners with the new configuration.
    pub fn sync(
        &mut self,
        servers: &[StreamServerConfig],
        upstreams: Arc<UpstreamManager>,
        security: Option<Arc<SecurityManager>>,
        telemetry: Arc<TelemetryRegistry>,
    ) -> Result<Vec<SocketAddr>> {
        if let Some(prev) = self.active_shutdown.take() {
            let _ = prev.send(true);
        }
        if servers.is_empty() {
            return Ok(Vec::new());
        }
        let (tx, rx) = watch::channel(false);
        let bound =
            spawn_stream_listeners_with_security(servers, upstreams, security, telemetry, rx)?;
        self.active_shutdown = Some(tx);
        Ok(bound)
    }

    pub fn shutdown_all(&mut self) {
        if let Some(prev) = self.active_shutdown.take() {
            let _ = prev.send(true);
        }
    }
}

/// Spawn all configured stream listeners (TCP and UDP).
pub fn spawn_stream_listeners(
    servers: &[StreamServerConfig],
    upstreams: Arc<UpstreamManager>,
    telemetry: Arc<TelemetryRegistry>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<Vec<SocketAddr>> {
    spawn_stream_listeners_with_security(servers, upstreams, None, telemetry, shutdown_rx)
}

/// Spawn all configured stream listeners (TCP and UDP) with optional `SecurityManager` for `limit_conn`.
pub fn spawn_stream_listeners_with_security(
    servers: &[StreamServerConfig],
    upstreams: Arc<UpstreamManager>,
    security: Option<Arc<SecurityManager>>,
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
                    listen.proxy_protocol,
                    Arc::clone(&srv),
                    Arc::clone(&upstreams),
                    security.clone(),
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
    inbound_proxy_protocol: bool,
    srv: Arc<StreamServerConfig>,
    upstreams: Arc<UpstreamManager>,
    security: Option<Arc<SecurityManager>>,
    zone: Arc<StreamZoneStats>,
    mut shutdown: watch::Receiver<bool>,
) {
    loop {
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            res = listener.accept() => {
                let (stream, peer) = match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "Stream TCP accept error; backing off briefly");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                let (srv, up, sec, zone) = (
                    Arc::clone(&srv),
                    Arc::clone(&upstreams),
                    security.clone(),
                    Arc::clone(&zone),
                );
                tokio::spawn(async move {
                    zone.connections.fetch_add(1, Ordering::Relaxed);
                    zone.processing.fetch_add(1, Ordering::Relaxed);
                    struct ProcessingGuard(Arc<StreamZoneStats>);
                    impl Drop for ProcessingGuard {
                        fn drop(&mut self) {
                            self.0.processing.fetch_sub(1, Ordering::Relaxed);
                        }
                    }
                    let _proc_guard = ProcessingGuard(Arc::clone(&zone));
                    let code = handle_tcp(
                        stream,
                        peer,
                        inbound_proxy_protocol,
                        &srv,
                        &up,
                        sec.as_deref(),
                        &zone,
                    )
                    .await;
                    let ctr = match code {
                        200 => &zone.sessions_2xx,
                        403 | 429 => &zone.sessions_4xx,
                        _ => &zone.sessions_5xx,
                    };
                    ctr.fetch_add(1, Ordering::Relaxed);
                });
            }
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

/// Resolve `proxy_pass` target to a concrete backend address (`$ssl_preread_server_name` aware).
/// Never dials an arbitrary attacker-supplied SNI hostname directly; unmapped SNI must match
/// a declared stream upstream or is rejected.
async fn pick_backend(
    srv: &StreamServerConfig,
    upstreams: &UpstreamManager,
    sni: Option<&str>,
    peer: SocketAddr,
) -> Option<(String, Option<servu_upstream::PeerLease>)> {
    let mut target = srv.proxy_pass.clone();
    let mut used_sni = false;
    if target.contains("$ssl_preread_server_name") {
        used_sni = true;
        let name = sni.unwrap_or("");
        let mapped = srv.sni_map.get(name).or_else(|| srv.sni_map.get("default"));
        target = match mapped {
            Some(m) => m.clone(),
            None => {
                // Only allow unmapped SNI if it matches a declared named stream upstream.
                if !name.is_empty() && upstreams.get_stream(name).is_some() {
                    name.to_owned()
                } else {
                    return None;
                }
            }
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
    } else if used_sni && target.is_empty() {
        None
    } else {
        Some((target, None))
    }
}

async fn handle_tcp(
    mut client: TcpStream,
    mut peer: SocketAddr,
    inbound_proxy_protocol: bool,
    srv: &StreamServerConfig,
    upstreams: &UpstreamManager,
    security: Option<&SecurityManager>,
    zone: &StreamZoneStats,
) -> u16 {
    let mut initial_bytes: Vec<u8> = Vec::new();
    if inbound_proxy_protocol {
        let mut pp_buf = Vec::with_capacity(128);
        let mut tmp = [0_u8; 536];
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(deadline, client.read(&mut tmp)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => return 400,
                Ok(Ok(n)) => {
                    pp_buf.extend_from_slice(&tmp[..n]);
                    match parse_proxy_protocol(&pp_buf) {
                        Ok(Some(parsed)) => {
                            if let Some(c) = parsed.client_addr {
                                peer = c;
                            }
                            if parsed.consumed < pp_buf.len() {
                                initial_bytes.extend_from_slice(&pp_buf[parsed.consumed..]);
                            }
                            break;
                        }
                        Ok(None) if pp_buf.len() < 4096 => continue,
                        _ => return 400,
                    }
                }
            }
        }
    }

    if !evaluate_access_rules(&srv.access_rules, peer.ip()) {
        return 403;
    }

    let _conn_guard = if let Some(ref lc) = srv.limit_conn
        && let Some(sec) = security
        && let Some(c_zone) = sec.conn_zones.get(&lc.zone)
    {
        let key = peer.ip().to_string();
        match c_zone.try_acquire(&key, lc.max_conns, lc.dry_run) {
            Some(g) => Some(g),
            None => return 429,
        }
    } else {
        None
    };

    let mut sni = None;
    if srv.ssl_preread {
        if !initial_bytes.is_empty() {
            sni = parse_sni(&initial_bytes);
        }
        if sni.is_none() {
            let mut buf = vec![0_u8; 16_384];
            let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
            loop {
                match tokio::time::timeout_at(deadline, client.peek(&mut buf)).await {
                    Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                    Ok(Ok(n)) => {
                        let combined = combine_prefix(&initial_bytes, &buf[..n]);
                        if let Some(parsed_sni) = parse_sni(&combined) {
                            sni = Some(parsed_sni);
                            break;
                        }
                        if combined.len() >= 5 && combined[0] == 22 {
                            let need = 5 + u16::from_be_bytes([combined[3], combined[4]]) as usize;
                            if combined.len() >= need || need > 16_384 + initial_bytes.len() {
                                break;
                            }
                            tokio::time::sleep(Duration::from_millis(5)).await;
                        } else {
                            break;
                        }
                    }
                }
            }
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
                if let Some(l) = &lease {
                    l.cluster
                        .record_outcome(&l.peer, None, t0.elapsed(), 0, 0, true);
                }
                return 502;
            }
        }
        OutboundProxyProtocol::V2 => {
            if backend
                .write_all(&encode_proxy_v2(peer, local, false))
                .await
                .is_err()
            {
                if let Some(l) = &lease {
                    l.cluster
                        .record_outcome(&l.peer, None, t0.elapsed(), 0, 0, true);
                }
                return 502;
            }
        }
    }

    if !initial_bytes.is_empty() && backend.write_all(&initial_bytes).await.is_err() {
        if let Some(l) = &lease {
            l.cluster
                .record_outcome(&l.peer, None, t0.elapsed(), 0, 0, true);
        }
        return 502;
    }

    let idle_timeout = srv.proxy_timeout.max(Duration::from_secs(1));
    let (sent, recv, failed) = copy_bidirectional_idle(
        &mut client,
        &mut backend,
        idle_timeout,
        srv.proxy_buffer_size.clamp(4096, 65_536),
    )
    .await;
    let total_sent = sent.saturating_add(initial_bytes.len() as u64);
    zone.received_bytes.fetch_add(total_sent, Ordering::Relaxed);
    zone.sent_bytes.fetch_add(recv, Ordering::Relaxed);
    if let Some(l) = &lease {
        l.cluster
            .record_outcome(&l.peer, None, t0.elapsed(), total_sent, recv, failed);
    }
    if failed { 502 } else { 200 }
}

async fn copy_bidirectional_idle(
    client: &mut TcpStream,
    backend: &mut TcpStream,
    idle_timeout: Duration,
    buf_size: usize,
) -> (u64, u64, bool) {
    let (mut cr, mut cw) = client.split();
    let (mut br, mut bw) = backend.split();
    let mut c_buf = vec![0_u8; buf_size];
    let mut b_buf = vec![0_u8; buf_size];
    let mut c2b: u64 = 0;
    let mut b2c: u64 = 0;
    let mut c_eof = false;
    let mut b_eof = false;

    while !(c_eof && b_eof) {
        let sleep = tokio::time::sleep(idle_timeout);
        tokio::pin!(sleep);

        tokio::select! {
            res = cr.read(&mut c_buf), if !c_eof => {
                match res {
                    Ok(0) => {
                        c_eof = true;
                        let _ = bw.shutdown().await;
                    }
                    Ok(n) => {
                        if bw.write_all(&c_buf[..n]).await.is_err() {
                            return (c2b, b2c, true);
                        }
                        c2b += n as u64;
                    }
                    Err(_) => return (c2b, b2c, true),
                }
            }
            res = br.read(&mut b_buf), if !b_eof => {
                match res {
                    Ok(0) => {
                        b_eof = true;
                        let _ = cw.shutdown().await;
                    }
                    Ok(n) => {
                        if cw.write_all(&b_buf[..n]).await.is_err() {
                            return (c2b, b2c, true);
                        }
                        b2c += n as u64;
                    }
                    Err(_) => return (c2b, b2c, true),
                }
            }
            () = &mut sleep => {
                return (c2b, b2c, false);
            }
        }
    }
    (c2b, b2c, false)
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
        if *shutdown.borrow() {
            break;
        }
        tokio::select! {
            res = sock.recv_from(&mut buf) => {
                let (n, peer) = match res {
                    Ok(pair) => pair,
                    Err(e) => {
                        warn!(error = %e, "Stream UDP recv_from error; backing off briefly");
                        tokio::time::sleep(Duration::from_millis(10)).await;
                        continue;
                    }
                };
                if !evaluate_access_rules(&srv.access_rules, peer.ip()) {
                    continue;
                }
                zone.received_bytes.fetch_add(n as u64, Ordering::Relaxed);
                let existing = sessions.lock().await.get(&peer).cloned();
                let up_sock = if let Some(s) = existing { s } else {
                    if sessions.lock().await.len() >= 4_096 {
                        zone.discarded.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    let Some((addr, lease)) = pick_backend(&srv, &upstreams, None, peer).await else {
                        continue;
                    };
                    let bind_addr = if addr.parse::<SocketAddr>().is_ok_and(|sa| sa.is_ipv6())
                        || addr.starts_with('[')
                    {
                        "[::]:0"
                    } else {
                        "0.0.0.0:0"
                    };
                    let Ok(s) = UdpSocket::bind(bind_addr).await else { continue };
                    if s.connect(&addr).await.is_err() { continue; }
                    let s = Arc::new(s);
                    zone.connections.fetch_add(1, Ordering::Relaxed);
                    if srv.proxy_responses == Some(0) {
                        if let Err(e) = s.send(&buf[..n]).await {
                            warn!(error = %e, "UDP upstream send failed");
                        }
                        if let Some(l) = lease {
                            l.cluster.record_outcome(&l.peer, None, Duration::ZERO, n as u64, 0, false);
                        }
                        zone.sessions_2xx.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                    sessions.lock().await.insert(peer, Arc::clone(&s));
                    // Reply pump for this client session (holds PeerLease for session lifetime).
                    let (front, back, sess, z) = (Arc::clone(&sock), Arc::clone(&s), Arc::clone(&sessions), Arc::clone(&zone));
                    let idle = srv.proxy_timeout;
                    let max_resp = srv.proxy_responses;
                    let t0 = Instant::now();
                    tokio::spawn(async move {
                        let mut b = vec![0_u8; 65_535];
                        let mut got = 0_u32;
                        let mut sent_back = 0_u64;
                        while let Ok(Ok(m)) = tokio::time::timeout(idle, back.recv(&mut b)).await {
                            if front.send_to(&b[..m], peer).await.is_err() { break; }
                            z.sent_bytes.fetch_add(m as u64, Ordering::Relaxed);
                            sent_back += m as u64;
                            got += 1;
                            if max_resp.is_some_and(|r| got >= r) { break; }
                        }
                        if let Some(l) = lease {
                            l.cluster.record_outcome(&l.peer, None, t0.elapsed(), 0, sent_back, false);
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
            res = shutdown.changed() => {
                if res.is_err() || *shutdown.borrow() {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{combine_prefix, parse_sni};

    fn client_hello(host: &str) -> Vec<u8> {
        let mut sni_ext = vec![0, 0];
        let list_len = (host.len() + 3) as u16;
        sni_ext.extend((list_len + 2).to_be_bytes());
        sni_ext.extend(list_len.to_be_bytes());
        sni_ext.push(0);
        sni_ext.extend((host.len() as u16).to_be_bytes());
        sni_ext.extend(host.as_bytes());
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
        rec
    }

    #[test]
    fn rejects_non_tls() {
        assert_eq!(parse_sni(b"GET / HTTP/1.1\r\n"), None);
    }

    #[test]
    fn parses_minimal_client_hello() {
        assert_eq!(
            parse_sni(&client_hello("example.com")).as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn parses_client_hello_split_after_proxy_protocol_boundary() {
        let hello = client_hello("split.example.com");
        let (prefix, tail) = hello.split_at(11);
        let combined = combine_prefix(prefix, tail);
        assert_eq!(parse_sni(&combined).as_deref(), Some("split.example.com"));
        // Neither half alone is a complete ClientHello.
        assert_eq!(parse_sni(prefix), None);
        assert_eq!(parse_sni(tail), None);
    }
}
