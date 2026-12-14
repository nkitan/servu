//! L7 HTTP/1.1, HTTP/2, and HTTP/3 (QUIC) streaming listener manager with `ArcSwap` hot reload,
//! dynamic listener rebinding on `SIGHUP`, `SO_REUSEPORT` / `TCP_NODELAY` tuning,
//! inbound PROXY protocol v1/v2, pure-Rust `rustls-rustcrypto` TLS, FastCGI, ACME, and xDS.

pub mod acme;
pub mod body;
pub mod containers;
pub mod engine;
pub mod fastcgi;
pub mod router;
pub mod static_files;
pub mod tls;
pub mod xds;

use std::collections::{BTreeMap, HashMap, HashSet};
use std::convert::Infallible;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::{Buf, Bytes, BytesMut};
use http::{Request, Response, Version};
use http_body::Body as _;
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};
use hyper_util::server::conn::auto::Builder as AutoServerBuilder;
use servu_config::{HttpConfig, ListenConfig};
use servu_core::proxy_protocol::parse_proxy_protocol;
use servu_core::{Result, ServuError};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::TlsAcceptor;
use tracing::{error, info, warn};

pub use acme::{AcmeClient, spawn_acme_workers};
pub use body::{ServuBody, empty_body, full_body};
pub use engine::{IncomingMeta, ProxyRuntimeState, RequestBody, process_http_request};
pub use tls::{DynamicSniResolver, SniCertResolver, build_quic_tls_config, build_tcp_tls_config};
pub use xds::spawn_xds_watchers;

#[derive(Debug, Clone)]
struct MergedListenerSpec {
    listen: ListenConfig,
    advertise_h3_port: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ListenerKey {
    addr: SocketAddr,
    is_quic: bool,
    ssl: bool,
    http2: bool,
    proxy_protocol: bool,
}

/// Manages active TCP & QUIC HTTP listeners and supports live `SIGHUP` rebinding:
/// adds newly configured `listen` sockets, gracefully stops removed sockets, hot-swaps
/// TLS certificates/OCSP staples on unchanged sockets, and keeps connections alive.
#[derive(Debug, Default)]
pub struct HttpListenerManager {
    active: HashMap<ListenerKey, (SocketAddr, watch::Sender<bool>)>,
    dynamic_resolver: Option<Arc<DynamicSniResolver>>,
}

impl HttpListenerManager {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reconcile running listeners with the current config in `runtime_state`.
    pub fn sync(
        &mut self,
        runtime_state: &Arc<ArcSwap<ProxyRuntimeState>>,
        global_shutdown: &watch::Receiver<bool>,
    ) -> Result<Vec<SocketAddr>> {
        let snap = runtime_state.load_full();
        let dyn_resolver = match &self.dynamic_resolver {
            Some(r) => {
                r.swap(Arc::clone(&snap.cert_resolver));
                Arc::clone(r)
            }
            None => {
                let r = DynamicSniResolver::new(Arc::clone(&snap.cert_resolver));
                self.dynamic_resolver = Some(Arc::clone(&r));
                r
            }
        };
        let (tcp_specs, quic_specs) = collect_listener_specs(&snap.config.http);

        let mut desired: HashSet<ListenerKey> = HashSet::new();
        for spec in tcp_specs.values() {
            desired.insert(ListenerKey {
                addr: spec.listen.addr,
                is_quic: false,
                ssl: spec.listen.ssl,
                http2: spec.listen.http2,
                proxy_protocol: spec.listen.proxy_protocol,
            });
        }
        for q in quic_specs.values() {
            desired.insert(ListenerKey {
                addr: q.addr,
                is_quic: true,
                ssl: true,
                http2: false,
                proxy_protocol: false,
            });
        }

        // 1. Stop listeners removed (or whose SSL/HTTP2/PP mode changed) in the reloaded config
        let to_remove: Vec<ListenerKey> = self
            .active
            .keys()
            .filter(|k| !desired.contains(k))
            .copied()
            .collect();
        for key in to_remove {
            if let Some((bound, stop_tx)) = self.active.remove(&key) {
                info!(addr = %bound, quic = key.is_quic, "Stopping removed HTTP listener on reload");
                let _ = stop_tx.send(true);
            }
        }

        // 2. Bind and spawn newly added TCP listeners
        for (_, spec) in tcp_specs {
            let key = ListenerKey {
                addr: spec.listen.addr,
                is_quic: false,
                ssl: spec.listen.ssl,
                http2: spec.listen.http2,
                proxy_protocol: spec.listen.proxy_protocol,
            };
            if self.active.contains_key(&key) {
                continue;
            }
            let (stop_tx, stop_rx) = watch::channel(false);
            let local_addr = spawn_single_tcp_listener(
                spec,
                Arc::clone(&dyn_resolver),
                Arc::clone(runtime_state),
                stop_rx,
                global_shutdown.clone(),
            )?;
            self.active.insert(key, (local_addr, stop_tx));
        }

        // 3. Bind and spawn newly added QUIC / HTTP/3 listeners
        for (_, q_listen) in quic_specs {
            let key = ListenerKey {
                addr: q_listen.addr,
                is_quic: true,
                ssl: true,
                http2: false,
                proxy_protocol: false,
            };
            if self.active.contains_key(&key) {
                continue;
            }
            let (stop_tx, stop_rx) = watch::channel(false);
            let local_addr = spawn_single_quic_listener(
                q_listen,
                Arc::clone(&dyn_resolver),
                Arc::clone(runtime_state),
                stop_rx,
                global_shutdown.clone(),
            )?;
            self.active.insert(key, (local_addr, stop_tx));
        }

        Ok(self.active.values().map(|(a, _)| *a).collect())
    }

    pub fn shutdown_all(&mut self) {
        for (_, (_, tx)) in self.active.drain() {
            let _ = tx.send(true);
        }
    }
}

/// Convenience wrapper for spawning initial HTTP listeners.
pub fn spawn_http_listeners(
    runtime_state: Arc<ArcSwap<ProxyRuntimeState>>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(HttpListenerManager, Vec<SocketAddr>)> {
    let mut mgr = HttpListenerManager::new();
    let addrs = mgr.sync(&runtime_state, &shutdown_rx)?;
    Ok((mgr, addrs))
}

fn collect_listener_specs(
    http: &HttpConfig,
) -> (
    BTreeMap<SocketAddr, MergedListenerSpec>,
    BTreeMap<SocketAddr, ListenConfig>,
) {
    let mut tcp_specs: BTreeMap<SocketAddr, MergedListenerSpec> = BTreeMap::new();
    let mut quic_specs: BTreeMap<SocketAddr, ListenConfig> = BTreeMap::new();

    for srv in &http.servers {
        let srv_h3_port = srv.listens.iter().find(|l| l.http3).map(|l| l.addr.port());
        for l in &srv.listens {
            if l.http3 || l.udp {
                quic_specs.entry(l.addr).or_insert_with(|| l.clone());
            } else {
                let entry = tcp_specs
                    .entry(l.addr)
                    .or_insert_with(|| MergedListenerSpec {
                        listen: l.clone(),
                        advertise_h3_port: srv_h3_port,
                    });
                entry.listen.ssl |= l.ssl;
                entry.listen.http2 |= l.http2;
                entry.listen.reuseport |= l.reuseport;
                entry.listen.proxy_protocol |= l.proxy_protocol;
                if entry.advertise_h3_port.is_none() {
                    entry.advertise_h3_port = srv_h3_port;
                }
            }
        }
    }
    (tcp_specs, quic_specs)
}

fn spawn_single_tcp_listener(
    spec: MergedListenerSpec,
    resolver: Arc<DynamicSniResolver>,
    state_swap: Arc<ArcSwap<ProxyRuntimeState>>,
    mut listener_stop: watch::Receiver<bool>,
    mut global_stop: watch::Receiver<bool>,
) -> Result<SocketAddr> {
    let std_listener = bind_tuned_tcp_listener(&spec.listen)?;
    let local_addr = std_listener
        .local_addr()
        .map_err(|e| ServuError::io("reading bound TCP listener local_addr", e))?;
    let tcp_listener = TcpListener::from_std(std_listener)
        .map_err(|e| ServuError::io("converting std TcpListener to tokio", e))?;

    let tls_acceptor = if spec.listen.ssl {
        let tls_cfg = build_tcp_tls_config(resolver, spec.listen.http2);
        Some(TlsAcceptor::from(tls_cfg))
    } else {
        None
    };

    info!(
        addr = %local_addr,
        ssl = spec.listen.ssl,
        http2 = spec.listen.http2,
        proxy_protocol = spec.listen.proxy_protocol,
        "Bound Servu L7 TCP listener"
    );

    let listen_cfg = spec.listen;
    let adv_h3 = spec.advertise_h3_port;

    tokio::spawn(async move {
        loop {
            tokio::select! {
                accept_res = tcp_listener.accept() => {
                    match accept_res {
                        Ok((stream, peer_addr)) => {
                            let state_now = state_swap.load_full();
                            let max_downstream = state_now.config.global.overload_max_active_downstream_connections as u64;
                            let active_now = state_now.telemetry.global.connections_active.load(Ordering::Relaxed);
                            if max_downstream > 0 && active_now >= max_downstream {
                                state_now.telemetry.global.connections_dropped.fetch_add(1, Ordering::Relaxed);
                                drop(stream);
                                continue;
                            }

                            let _ = stream.set_nodelay(state_now.config.http.tcp_nodelay);
                            state_now.telemetry.global.connections_accepted.fetch_add(1, Ordering::Relaxed);
                            state_now.telemetry.global.connections_active.fetch_add(1, Ordering::Relaxed);

                            let conn_swap = Arc::clone(&state_swap);
                            let acceptor = tls_acceptor.clone();
                            let expect_pp = listen_cfg.proxy_protocol;

                            tokio::spawn(async move {
                                struct ActiveConnGuard(Arc<ArcSwap<ProxyRuntimeState>>);
                                impl Drop for ActiveConnGuard {
                                    fn drop(&mut self) {
                                        self.0
                                            .load()
                                            .telemetry
                                            .global
                                            .connections_active
                                            .fetch_sub(1, Ordering::Relaxed);
                                    }
                                }
                                let _conn_guard = ActiveConnGuard(Arc::clone(&conn_swap));
                                handle_tcp_connection(
                                    stream,
                                    peer_addr,
                                    local_addr,
                                    expect_pp,
                                    acceptor,
                                    adv_h3,
                                    conn_swap,
                                )
                                .await;
                            });
                        }
                        Err(e) => warn!(error = %e, "TCP accept error"),
                    }
                }
                _ = listener_stop.changed() => {
                    if *listener_stop.borrow() { break; }
                }
                _ = global_stop.changed() => {
                    if *global_stop.borrow() { break; }
                }
            }
        }
    });

    Ok(local_addr)
}

fn spawn_single_quic_listener(
    q_listen: ListenConfig,
    resolver: Arc<DynamicSniResolver>,
    state_swap: Arc<ArcSwap<ProxyRuntimeState>>,
    mut listener_stop: watch::Receiver<bool>,
    mut global_stop: watch::Receiver<bool>,
) -> Result<SocketAddr> {
    let snap = state_swap.load_full();
    let rustls_quic = build_quic_tls_config(resolver)?;
    let quic_crypto = quinn::crypto::rustls::QuicServerConfig::try_from(rustls_quic)
        .map_err(|e| ServuError::Tls(format!("QUIC crypto config error: {e}")))?;
    let mut server_cfg = quinn::ServerConfig::with_crypto(Arc::new(quic_crypto));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(snap.config.http.http3_max_concurrent_streams.into());
    server_cfg.transport_config(Arc::new(transport));

    let endpoint = quinn::Endpoint::server(server_cfg, q_listen.addr)
        .map_err(|e| ServuError::io(format!("binding QUIC/HTTP3 UDP '{}'", q_listen.addr), e))?;
    let local_quic_addr = endpoint
        .local_addr()
        .map_err(|e| ServuError::io("reading QUIC local_addr", e))?;

    info!(addr = %local_quic_addr, "Bound Servu HTTP/3 QUIC UDP listener");

    tokio::spawn(async move {
        loop {
            tokio::select! {
                Some(incoming) = endpoint.accept() => {
                    let conn_swap = Arc::clone(&state_swap);
                    tokio::spawn(async move {
                        let state_now = conn_swap.load_full();
                        let max_downstream = state_now
                            .config
                            .global
                            .overload_max_active_downstream_connections
                            as u64;
                        let active_now = state_now
                            .telemetry
                            .global
                            .connections_active
                            .load(Ordering::Relaxed);
                        if max_downstream > 0 && active_now >= max_downstream {
                            state_now
                                .telemetry
                                .global
                                .connections_dropped
                                .fetch_add(1, Ordering::Relaxed);
                            incoming.refuse();
                            return;
                        }
                        if let Ok(quinn_conn) = incoming.await {
                            state_now
                                .telemetry
                                .global
                                .connections_accepted
                                .fetch_add(1, Ordering::Relaxed);
                            state_now
                                .telemetry
                                .global
                                .connections_active
                                .fetch_add(1, Ordering::Relaxed);
                            struct H3ConnGuard(Arc<ArcSwap<ProxyRuntimeState>>);
                            impl Drop for H3ConnGuard {
                                fn drop(&mut self) {
                                    self.0
                                        .load()
                                        .telemetry
                                        .global
                                        .connections_active
                                        .fetch_sub(1, Ordering::Relaxed);
                                }
                            }
                            let _h3_guard = H3ConnGuard(Arc::clone(&conn_swap));
                            handle_http3_connection(quinn_conn, local_quic_addr, conn_swap).await;
                        }
                    });
                }
                _ = listener_stop.changed() => {
                    if *listener_stop.borrow() {
                        endpoint.close(0_u32.into(), b"servu reload listener stop");
                        break;
                    }
                }
                _ = global_stop.changed() => {
                    if *global_stop.borrow() {
                        endpoint.close(0_u32.into(), b"servu graceful shutdown");
                        break;
                    }
                }
            }
        }
    });

    Ok(local_quic_addr)
}

fn bind_tuned_tcp_listener(listen: &ListenConfig) -> Result<std::net::TcpListener> {
    let domain = if listen.addr.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let sock = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))
        .map_err(|e| ServuError::io("creating TCP socket", e))?;

    let _ = sock.set_reuse_address(true);
    #[cfg(unix)]
    if listen.reuseport || std::env::var_os("SERVU_FORCE_REUSEPORT").is_some() {
        let _ = sock.set_reuse_port(true);
    }
    let _ = sock.set_keepalive(listen.so_keepalive);
    if let Some(rcv) = listen.rcvbuf {
        let _ = sock.set_recv_buffer_size(rcv);
    }
    if let Some(snd) = listen.sndbuf {
        let _ = sock.set_send_buffer_size(snd);
    }
    let _ = sock.set_nonblocking(true);

    sock.bind(&listen.addr.into())
        .map_err(|e| ServuError::io(format!("binding TCP '{}'", listen.addr), e))?;
    sock.listen(listen.backlog.max(128))
        .map_err(|e| ServuError::io(format!("listening on '{}'", listen.addr), e))?;

    Ok(sock.into())
}

async fn handle_tcp_connection(
    mut stream: TcpStream,
    mut peer_addr: SocketAddr,
    mut local_addr: SocketAddr,
    expect_proxy_protocol: bool,
    tls_acceptor: Option<TlsAcceptor>,
    advertise_h3_port: Option<u16>,
    state_swap: Arc<ArcSwap<ProxyRuntimeState>>,
) {
    let mut prefix_bytes = Bytes::new();

    if expect_proxy_protocol {
        let mut buf = BytesMut::with_capacity(256);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(deadline, stream.read_buf(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return,
                Ok(Ok(_)) => match parse_proxy_protocol(&buf) {
                    Ok(Some(parsed)) => {
                        if let Some(c) = parsed.client_addr {
                            peer_addr = c;
                        }
                        if let Some(d) = parsed.dest_addr {
                            local_addr = d;
                        }
                        let _ = buf.split_to(parsed.consumed);
                        prefix_bytes = buf.freeze();
                        break;
                    }
                    Ok(None) => continue,
                    Err(_) => return,
                },
            }
        }
    }

    let prefixed = PrefixedIo::new(prefix_bytes, stream);

    if let Some(acceptor) = tls_acceptor {
        let g = &state_swap.load().telemetry.global;
        match tokio::time::timeout(Duration::from_secs(10), acceptor.accept(prefixed)).await {
            Ok(Ok(tls_stream)) => {
                g.ssl_handshakes.fetch_add(1, Ordering::Relaxed);
                let proto_label = match tls_stream.get_ref().1.protocol_version() {
                    Some(rustls::ProtocolVersion::TLSv1_3) => Some("TLSv1.3"),
                    Some(rustls::ProtocolVersion::TLSv1_2) => Some("TLSv1.2"),
                    _ => Some("TLS"),
                };
                serve_hyper_stream(
                    tls_stream,
                    peer_addr,
                    local_addr,
                    true,
                    proto_label,
                    advertise_h3_port,
                    state_swap,
                )
                .await;
            }
            _ => {
                g.ssl_handshakes_failed.fetch_add(1, Ordering::Relaxed);
            }
        }
    } else {
        serve_hyper_stream(
            prefixed, peer_addr, local_addr, false, None, None, state_swap,
        )
        .await;
    }
}

async fn serve_hyper_stream<S>(
    io: S,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    is_tls: bool,
    ssl_protocol: Option<&'static str>,
    advertise_h3_port: Option<u16>,
    state_swap: Arc<ArcSwap<ProxyRuntimeState>>,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let max_streams = state_swap.load().config.http.http2_max_concurrent_streams;
    let svc = service_fn(move |mut req: Request<Incoming>| {
        let state = state_swap.load_full();
        async move {
            let client_upgrade = if req.headers().contains_key(http::header::UPGRADE) {
                Some(hyper::upgrade::on(&mut req))
            } else {
                None
            };
            let (parts, incoming) = req.into_parts();
            let req_body = if incoming.size_hint().exact() == Some(0) {
                RequestBody::Buffered(Bytes::new())
            } else {
                RequestBody::Streaming(body::limited_incoming_body(incoming, state.max_body_limit))
            };

            let resp = process_http_request(
                state,
                parts.method,
                parts.uri,
                parts.version,
                parts.headers,
                req_body,
                IncomingMeta {
                    remote_addr: peer_addr,
                    local_addr,
                    is_tls,
                    ssl_protocol,
                    advertise_h3_port,
                    client_upgrade,
                },
            )
            .await;

            Ok::<_, Infallible>(resp)
        }
    });

    let mut builder = AutoServerBuilder::new(TokioExecutor::new());
    builder.http2().max_concurrent_streams(max_streams);

    if let Err(err) = builder
        .serve_connection_with_upgrades(TokioIo::new(io), svc)
        .await
    {
        error!(error = %err, "HTTP connection error");
    }
}

async fn handle_http3_connection(
    quinn_conn: quinn::Connection,
    local_addr: SocketAddr,
    state_swap: Arc<ArcSwap<ProxyRuntimeState>>,
) {
    let peer_addr = quinn_conn.remote_address();
    state_swap
        .load()
        .telemetry
        .global
        .ssl_handshakes
        .fetch_add(1, Ordering::Relaxed);

    let Ok(mut h3_conn) = h3::server::Connection::new(h3_quinn::Connection::new(quinn_conn)).await
    else {
        return;
    };

    while let Ok(Some(resolver)) = h3_conn.accept().await {
        let state = state_swap.load_full();
        tokio::spawn(async move {
            let Ok((req, mut stream)) = resolver.resolve_request().await else {
                return;
            };
            let mut body_buf = BytesMut::new();
            let limit = state.max_body_limit;
            while let Ok(Some(mut chunk)) = stream.recv_data().await {
                if body_buf.len() + chunk.remaining() > limit {
                    let (p, mut b) = engine::build_error_page(
                        http::StatusCode::PAYLOAD_TOO_LARGE,
                        &state.config.http.server_tokens,
                    )
                    .into_parts();
                    if stream
                        .send_response(Response::from_parts(p, ()))
                        .await
                        .is_ok()
                    {
                        while let Some(Ok(frame)) = b.frame().await {
                            if let Ok(data) = frame.into_data()
                                && !data.is_empty()
                            {
                                let _ = stream.send_data(data).await;
                            }
                        }
                        let _ = stream.finish().await;
                    }
                    return;
                }
                body_buf.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
            }
            let (parts, ()) = req.into_parts();
            let resp = process_http_request(
                state,
                parts.method,
                parts.uri,
                Version::HTTP_3,
                parts.headers,
                RequestBody::Buffered(body_buf.freeze()),
                IncomingMeta {
                    remote_addr: peer_addr,
                    local_addr,
                    is_tls: true,
                    ssl_protocol: Some("QUIC/TLSv1.3"),
                    advertise_h3_port: Some(local_addr.port()),
                    client_upgrade: None,
                },
            )
            .await;

            // Stream response frames (including HTTP/3 trailers for gRPC) chunk-by-chunk!
            let (r_parts, mut r_body) = resp.into_parts();
            let head_resp = Response::from_parts(r_parts, ());
            if stream.send_response(head_resp).await.is_ok() {
                let mut sent_trailers = false;
                while let Some(Ok(frame)) = r_body.frame().await {
                    match frame.into_data() {
                        Ok(data) => {
                            if !data.is_empty() && stream.send_data(data).await.is_err() {
                                break;
                            }
                        }
                        Err(frame) => {
                            if let Ok(trailers) = frame.into_trailers() {
                                let _ = stream.send_trailers(trailers).await;
                                sent_trailers = true;
                                break;
                            }
                        }
                    }
                }
                if !sent_trailers {
                    let _ = stream.finish().await;
                }
            }
        });
    }
}

/// Zero-overhead stream wrapper replaying any leftover bytes read after inbound PROXY protocol parsing.
struct PrefixedIo<S> {
    prefix: Bytes,
    inner: S,
}

impl<S> PrefixedIo<S> {
    fn new(prefix: Bytes, inner: S) -> Self {
        Self { prefix, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedIo<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.prefix.is_empty() {
            let to_copy = self.prefix.len().min(buf.remaining());
            let chunk = self.prefix.split_to(to_copy);
            buf.put_slice(&chunk);
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedIo<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
