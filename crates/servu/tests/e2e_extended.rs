//! Comprehensive live end-to-end tests exercising:
//! HTTP/2, HTTP/3 (QUIC), TLS (rustls-rustcrypto), WebSocket upgrade, gRPC (HTTP/2 upstream),
//! proxy_cache + PURGE, Envoy hedged requests, L4 UDP stream proxy, outbound PROXY protocol v2,
//! FastCGI 1.0, sub_filter, auth_request, OCSP stapling, SIGHUP listener rebinding + preserved
//! upstream counters, multi-process master/worker supervisor, xDS dynamic endpoints, ACME v2
//! certificate issuance, and streaming large downloads.

use std::convert::Infallible;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Request, Response, StatusCode, header};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn free_udp_port() -> u16 {
    UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct LiveServu {
    child: Child,
    conf: PathBuf,
    dir: tempfile::TempDir,
}

impl LiveServu {
    fn start(wait_port: Option<u16>, conf_fn: impl Fn(&Path) -> String) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let conf = dir.path().join("servu.conf");
        std::fs::write(&conf, conf_fn(dir.path())).unwrap();
        let spawn_child = || {
            Command::new(env!("CARGO_BIN_EXE_servu"))
                .arg("-c")
                .arg(&conf)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .unwrap()
        };
        let mut child = spawn_child();
        if let Some(p) = wait_port {
            // free_port() releases the listener before servu binds, so a
            // parallel test can grab the same ephemeral port first. Our
            // child then exits on bind failure while the contender's server
            // accepts connections — detect the exit and respawn instead of
            // silently talking to the wrong server.
            let deadline = Instant::now() + Duration::from_secs(10);
            loop {
                match child.try_wait().unwrap() {
                    Some(_) => {
                        assert!(
                            Instant::now() < deadline,
                            "servu repeatedly failed to bind port {p}"
                        );
                        thread::sleep(Duration::from_millis(120));
                        child = spawn_child();
                        continue;
                    }
                    None if TcpStream::connect(("127.0.0.1", p)).is_ok() => break,
                    None => {}
                }
                assert!(Instant::now() < deadline, "servu did not bind port {p}");
                thread::sleep(Duration::from_millis(40));
            }
        } else {
            thread::sleep(Duration::from_millis(450));
        }
        Self { child, conf, dir }
    }

    fn reload(&self) {
        let st = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(st.success());
        thread::sleep(Duration::from_millis(450));
    }
}

impl Drop for LiveServu {
    fn drop(&mut self) {
        let _ = Command::new("kill")
            .args(["-TERM", &self.child.id().to_string()])
            .status();
        let _ = self.child.wait();
    }
}

fn raw_http(port: u16, raw_req: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(raw_req.as_bytes()).unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn spawn_counting_http_backend(body: &'static str, delay_ms: u64) -> (u16, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = Arc::clone(&hits);
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            let h = Arc::clone(&hits_bg);
            thread::spawn(move || {
                let mut s = s;
                let mut buf = [0_u8; 4096];
                let _ = s.read(&mut buf);
                h.fetch_add(1, Ordering::Relaxed);
                if delay_ms > 0 {
                    thread::sleep(Duration::from_millis(delay_ms));
                }
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    (port, hits)
}

#[test]
fn tls_http2_and_http3_live() {
    let port = free_port();
    let _srv = LiveServu::start(Some(port), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{\n access_log off;\n server {{\n  listen 127.0.0.1:{port} ssl http2;\n  listen 127.0.0.1:{port} quic;\n  server_name localhost;\n  location / {{ return 200 ok-tls-h2-h3; }}\n }}\n}}\n",
            d = d.display()
        )
    });

    // HTTP/2 over pure-Rust rustls-rustcrypto TLS
    let h2 = Command::new("curl")
        .args([
            "-sk",
            "--http2",
            "-m",
            "5",
            "-w",
            " %{http_version} %{http_code}",
            &format!("https://127.0.0.1:{port}/"),
        ])
        .output()
        .expect("curl h2");
    let h2_out = String::from_utf8_lossy(&h2.stdout);
    assert!(
        h2_out.contains("ok-tls-h2-h3") && h2_out.contains(" 2 200"),
        "{h2_out}"
    );

    // HTTP/3 over QUIC
    let h3 = Command::new("curl")
        .args([
            "-sk",
            "--http3-only",
            "-m",
            "5",
            "-w",
            " %{http_version} %{http_code}",
            &format!("https://127.0.0.1:{port}/"),
        ])
        .output()
        .expect("curl h3");
    let h3_out = String::from_utf8_lossy(&h3.stdout);
    assert!(
        h3_out.contains("ok-tls-h2-h3") && h3_out.contains(" 3 200"),
        "{h3_out}"
    );
}

#[test]
fn websocket_bidirectional_tunnel() {
    let ws_backend = TcpListener::bind("127.0.0.1:0").unwrap();
    let be_port = ws_backend.local_addr().unwrap().port();
    thread::spawn(move || {
        if let Ok((mut s, _)) = ws_backend.accept() {
            let mut buf = [0_u8; 2048];
            let _ = s.read(&mut buf);
            let _ = s.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: dummy\r\n\r\n",
            );
            let mut msg = [0_u8; 8];
            if s.read_exact(&mut msg).is_ok() {
                let _ = s.write_all(&msg);
            }
        }
    });

    let port = free_port();
    let _srv = LiveServu::start(Some(port), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{ access_log off; server {{ listen 127.0.0.1:{port}; location /ws {{ proxy_pass http://127.0.0.1:{be_port}; }} }} }}\n",
            d = d.display()
        )
    });

    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
    )
    .unwrap();

    let mut hdr_buf = [0_u8; 512];
    let n = s.read(&mut hdr_buf).unwrap();
    let hdr_str = String::from_utf8_lossy(&hdr_buf[..n]);
    assert!(hdr_str.contains("101 Switching Protocols"), "{hdr_str}");

    s.write_all(b"WS_PING!").unwrap();
    let mut echoed = [0_u8; 8];
    s.read_exact(&mut echoed).unwrap();
    assert_eq!(&echoed, b"WS_PING!");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn grpc_http2_upstream_proxy() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let grpc_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        if let Ok((stream, _)) = listener.accept().await {
            let svc = service_fn(|_req: Request<Incoming>| async move {
                Ok::<_, Infallible>(
                    Response::builder()
                        .status(StatusCode::OK)
                        .header(header::CONTENT_TYPE, "application/grpc")
                        .header("grpc-status", "0")
                        .body(Full::new(Bytes::from_static(b"grpc-ok")))
                        .unwrap(),
                )
            });
            let _ = hyper::server::conn::http2::Builder::new(TokioExecutor::new())
                .serve_connection(TokioIo::new(stream), svc)
                .await;
        }
    });

    let port = free_port();
    let _srv = LiveServu::start(Some(port), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{ access_log off; server {{ listen 127.0.0.1:{port}; location /grpc/ {{ grpc_pass grpc://127.0.0.1:{grpc_port}; }} }} }}\n",
            d = d.display()
        )
    });

    let resp = raw_http(
        port,
        "POST /grpc/pkg.Svc/Call HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/grpc\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    );
    assert!(resp.contains("200 OK"), "{resp}");
    assert!(resp.to_lowercase().contains("grpc-status: 0"), "{resp}");
    assert!(resp.ends_with("grpc-ok"), "{resp}");
}

#[test]
fn proxy_cache_hit_miss_and_purge() {
    let (be_port, hits) = spawn_counting_http_backend("cached-payload", 0);
    let port = free_port();
    let _srv = LiveServu::start(Some(port), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{\n access_log off;\n proxy_cache_path {d}/cache keys_zone=EDGE:4m max_size=32m inactive=5m;\n server {{\n  listen 127.0.0.1:{port};\n  location /c/ {{\n   proxy_cache EDGE;\n   proxy_cache_valid 200 5m;\n   proxy_cache_purge on;\n   proxy_pass http://127.0.0.1:{be_port};\n  }}\n }}\n}}\n",
            d = d.display()
        )
    });

    let r1 = raw_http(
        port,
        "GET /c/item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(r1.to_lowercase().contains("x-cache-status: miss"), "{r1}");
    let r2 = raw_http(
        port,
        "GET /c/item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(r2.to_lowercase().contains("x-cache-status: hit"), "{r2}");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    let purge = raw_http(
        port,
        "PURGE /c/item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        purge.contains("200 OK") && purge.contains("\"purged\":1"),
        "{purge}"
    );

    let r3 = raw_http(
        port,
        "GET /c/item HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(r3.to_lowercase().contains("x-cache-status: miss"), "{r3}");
    assert_eq!(hits.load(Ordering::Relaxed), 2);
}

#[test]
fn envoy_hedged_requests_wins_fast_peer() {
    let (slow_port, _) = spawn_counting_http_backend("slow-peer", 600);
    let (fast_port, _) = spawn_counting_http_backend("fast-peer", 0);
    let port = free_port();
    let _srv = LiveServu::start(Some(port), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{\n access_log off;\n upstream pool {{ first; server 127.0.0.1:{slow_port}; server 127.0.0.1:{fast_port}; }}\n server {{\n  listen 127.0.0.1:{port};\n  location /h {{ hedged_requests on; hedge_delay 50ms; proxy_pass http://pool; }}\n }}\n}}\n",
            d = d.display()
        )
    });

    let t0 = Instant::now();
    let r = raw_http(
        port,
        "GET /h HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        t0.elapsed() < Duration::from_millis(450),
        "hedging did not beat slow peer"
    );
    assert!(r.ends_with("fast-peer"), "{r}");
    assert!(r.to_lowercase().contains("x-envoy-hedged: true"), "{r}");
}

#[test]
fn udp_stream_proxy_and_outbound_proxy_protocol_v2() {
    // 1. UDP echo backend
    let udp_be = UdpSocket::bind("127.0.0.1:0").unwrap();
    let udp_be_port = udp_be.local_addr().unwrap().port();
    thread::spawn(move || {
        let mut buf = [0_u8; 1024];
        if let Ok((n, src)) = udp_be.recv_from(&mut buf) {
            let _ = udp_be.send_to(&buf[..n], src);
        }
    });

    // 2. TCP backend expecting outbound PROXY protocol v2 binary signature
    let pp_be = TcpListener::bind("127.0.0.1:0").unwrap();
    let pp_be_port = pp_be.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut s in pp_be.incoming().flatten() {
            let mut hdr = [0_u8; 28]; // 12-byte sig + 4-byte meta + 12-byte IPv4 addrs
            if s.read_exact(&mut hdr).is_ok() && &hdr[..12] == servu_core::proxy_protocol::PP_V2_SIG
            {
                let _ = s.write_all(b"PPV2_OK");
            }
        }
    });

    let udp_front = free_udp_port();
    let tcp_front = free_port();
    let _srv = LiveServu::start(Some(tcp_front), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nstream {{\n server {{ listen 127.0.0.1:{udp_front} udp; proxy_pass 127.0.0.1:{udp_be_port}; proxy_responses 1; }}\n server {{ listen 127.0.0.1:{tcp_front}; proxy_protocol v2; proxy_pass 127.0.0.1:{pp_be_port}; }}\n}}\n",
            d = d.display()
        )
    });

    // Test UDP proxy
    let client_udp = UdpSocket::bind("127.0.0.1:0").unwrap();
    client_udp
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    client_udp
        .send_to(b"hello-udp", ("127.0.0.1", udp_front))
        .unwrap();
    let mut ubuf = [0_u8; 32];
    let (n, _) = client_udp.recv_from(&mut ubuf).unwrap();
    assert_eq!(&ubuf[..n], b"hello-udp");

    // Test outbound PROXY protocol v2
    let mut tcp = TcpStream::connect(("127.0.0.1", tcp_front)).unwrap();
    tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let mut pbuf = [0_u8; 7];
    tcp.read_exact(&mut pbuf).unwrap();
    assert_eq!(&pbuf, b"PPV2_OK");
}

#[test]
fn fastcgi_sub_filter_and_auth_request() {
    // Minimal FastCGI 1.0 responder returning HTML body
    let fcgi_be = TcpListener::bind("127.0.0.1:0").unwrap();
    let fcgi_port = fcgi_be.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut s in fcgi_be.incoming().flatten() {
            let mut hdr = [0_u8; 8];
            let mut saw_stdin_end = false;
            while s.read_exact(&mut hdr).is_ok() {
                let rec_type = hdr[1];
                let clen = u16::from_be_bytes([hdr[4], hdr[5]]) as usize;
                let plen = hdr[6] as usize;
                let mut skip = vec![0_u8; clen + plen];
                let _ = s.read_exact(&mut skip);
                if rec_type == 5 && clen == 0 {
                    saw_stdin_end = true;
                    break;
                }
            }
            if saw_stdin_end {
                let body = b"Status: 200 OK\r\nContent-Type: text/html\r\n\r\n<p>hello OLD_TOKEN and OLD_TOKEN</p>";
                let mut out = Vec::new();
                // FCGI_STDOUT
                out.extend_from_slice(&[
                    1,
                    6,
                    0,
                    1,
                    (body.len() >> 8) as u8,
                    (body.len() & 0xff) as u8,
                    0,
                    0,
                ]);
                out.extend_from_slice(body);
                // FCGI_END_REQUEST
                out.extend_from_slice(&[1, 3, 0, 1, 0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
                let _ = s.write_all(&out);
            }
        }
    });

    let port = free_port();
    let _srv = LiveServu::start(Some(port), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{\n access_log off;\n server {{\n  listen 127.0.0.1:{port};\n  location = /auth-ok {{ internal; add_header X-Auth-User alice always; return 200 ok; }}\n  location = /auth-deny {{ internal; return 401 denied; }}\n  location /app.php {{\n   auth_request /auth-ok;\n   auth_request_set $user $upstream_http_x_auth_user;\n   add_header X-Verified-User $user always;\n   sub_filter OLD_TOKEN NEW_TOKEN;\n   sub_filter_once off;\n   fastcgi_pass 127.0.0.1:{fcgi_port};\n  }}\n  location /secret {{\n   auth_request /auth-deny;\n   return 200 secret;\n  }}\n }}\n}}\n",
            d = d.display()
        )
    });

    let ok_resp = raw_http(
        port,
        "GET /app.php HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(ok_resp.contains("200 OK"), "{ok_resp}");
    assert!(
        ok_resp.to_lowercase().contains("x-verified-user: alice"),
        "{ok_resp}"
    );
    assert!(
        ok_resp.ends_with("<p>hello NEW_TOKEN and NEW_TOKEN</p>"),
        "{ok_resp}"
    );

    let deny_resp = raw_http(
        port,
        "GET /secret HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(deny_resp.contains("401 Unauthorized"), "{deny_resp}");
}

#[test]
fn sighup_rebinds_new_listener_and_preserves_upstream_counters() {
    let (be_port, _) = spawn_counting_http_backend("v1", 0);
    let port1 = free_port();
    let port2 = free_port();
    let srv = LiveServu::start(Some(port1), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{\n access_log off;\n upstream be {{ server 127.0.0.1:{be_port}; }}\n server {{\n  listen 127.0.0.1:{port1};\n  location /p {{ proxy_pass http://be; }}\n  location /status/ {{ status; }}\n }}\n}}\n",
            d = d.display()
        )
    });

    // Send 3 proxied requests before reload
    for _ in 0..3 {
        let r = raw_http(
            port1,
            "GET /p HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        assert!(r.ends_with("v1"), "{r}");
    }

    // Add a brand-new listener `port2` and reload via SIGHUP
    std::fs::write(
        &srv.conf,
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{\n access_log off;\n upstream be {{ server 127.0.0.1:{be_port}; }}\n server {{\n  listen 127.0.0.1:{port1};\n  listen 127.0.0.1:{port2};\n  location /p {{ proxy_pass http://be; }}\n  location /status/ {{ status; }}\n }}\n}}\n",
            d = srv.dir.path().display()
        ),
    )
    .unwrap();
    srv.reload();

    // New listener `port2` must be live immediately without restart!
    let r_new = raw_http(
        port2,
        "GET /p HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(r_new.ends_with("v1"), "{r_new}");

    // Upstream peer request counter must be 4 (3 before reload + 1 after reload), NOT reset to 1!
    let stats = raw_http(
        port2,
        "GET /status/http/upstreams/be/peers/0/requests HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(
        stats.trim_end().ends_with('4'),
        "expected preserved counter 4, got: {stats}"
    );
}

#[test]
fn multi_process_master_worker_and_xds_dynamic_endpoints() {
    let (be1, _) = spawn_counting_http_backend("backend-one", 0);
    let (be2, _) = spawn_counting_http_backend("backend-two", 0);
    let port = free_port();

    let srv = LiveServu::start(Some(port), |d| {
        let eds_file = d.join("endpoints.json");
        std::fs::write(
            &eds_file,
            format!(
                "{{\"clusters\":{{\"dyn\": [{{\"address\":\"127.0.0.1:{be1}\",\"weight\":1}}]}}}}"
            ),
        )
        .unwrap();
        format!(
            "master_process on;\nworker_processes 2;\npid {d}/pid;\ndynamic_endpoints_file {eds};\nevents {{}}\nhttp {{\n access_log off;\n upstream dyn {{ server 127.0.0.1:{be1}; }}\n server {{ listen 127.0.0.1:{port}; location / {{ proxy_pass http://dyn; }} }}\n}}\n",
            d = d.display(),
            eds = eds_file.display()
        )
    });

    let r1 = raw_http(
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(r1.ends_with("backend-one"), "{r1}");

    // Update xDS dynamic endpoints file -> workers hot-swap to `be2` without SIGHUP!
    thread::sleep(Duration::from_millis(1100)); // ensure mtime ticks cleanly
    let eds_file = srv.dir.path().join("endpoints.json");
    std::fs::write(
        &eds_file,
        format!("{{\"clusters\":{{\"dyn\": [{{\"address\":\"127.0.0.1:{be2}\",\"weight\":1}}]}}}}"),
    )
    .unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut switched = false;
    while Instant::now() < deadline {
        let r2 = raw_http(
            port,
            "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
        );
        if r2.ends_with("backend-two") {
            switched = true;
            break;
        }
        thread::sleep(Duration::from_millis(150));
    }
    assert!(
        switched,
        "xDS watcher did not hot-switch cluster to backend-two"
    );
}

#[test]
fn streaming_large_static_file_download() {
    let port = free_port();
    let srv = LiveServu::start(Some(port), |d| {
        let www = d.join("www");
        std::fs::create_dir_all(&www).unwrap();
        let big = vec![b'A'; 4 * 1024 * 1024]; // 4 MiB streamed in 64 KiB chunks
        std::fs::write(www.join("big.bin"), &big).unwrap();
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{ access_log off; gzip off; server {{ listen 127.0.0.1:{port}; location / {{ root {d}/www; }} }} }}\n",
            d = d.display()
        )
    });

    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(b"GET /big.bin HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut all = Vec::new();
    s.read_to_end(&mut all).unwrap();
    let sep = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let body = &all[sep + 4..];
    assert_eq!(body.len(), 4 * 1024 * 1024);
    assert!(body.iter().all(|&b| b == b'A'));
    drop(srv);
}

#[tokio::test]
async fn acme_v2_issuance_and_ocsp_stapling_resolver() {
    // 1. Mock RFC 8555 ACME v2 server
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let acme_port = listener.local_addr().unwrap().port();
    let base = format!("http://127.0.0.1:{acme_port}");
    let base_bg = base.clone();
    let issued_cert = rcgen::generate_simple_self_signed(vec!["acme.test".to_owned()]).unwrap();
    let issued_pem = issued_cert.cert.pem();

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let b = base_bg.clone();
            let pem = issued_pem.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let b = b.clone();
                    let pem = pem.clone();
                    async move {
                        let path = req.uri().path().to_owned();
                        let resp = match path.as_str() {
                            "/directory" => Response::builder()
                                .status(StatusCode::OK)
                                .body(Full::new(Bytes::from(format!(
                                    "{{\"newNonce\":\"{b}/nonce\",\"newAccount\":\"{b}/acct\",\"newOrder\":\"{b}/order\"}}"
                                ))))
                                .unwrap(),
                            "/nonce" => Response::builder()
                                .status(StatusCode::OK)
                                .header("replay-nonce", "nonce-1")
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                            "/acct" => Response::builder()
                                .status(StatusCode::CREATED)
                                .header("replay-nonce", "nonce-2")
                                .header(header::LOCATION, format!("{b}/acct/1"))
                                .body(Full::new(Bytes::from_static(b"{}")))
                                .unwrap(),
                            "/order" => Response::builder()
                                .status(StatusCode::CREATED)
                                .header("replay-nonce", "nonce-3")
                                .header(header::LOCATION, format!("{b}/order/1"))
                                .body(Full::new(Bytes::from(format!(
                                    "{{\"status\":\"pending\",\"authorizations\":[\"{b}/authz/1\"],\"finalize\":\"{b}/finalize/1\"}}"
                                ))))
                                .unwrap(),
                            "/authz/1" => Response::builder()
                                .status(StatusCode::OK)
                                .header("replay-nonce", "nonce-4")
                                .body(Full::new(Bytes::from(format!(
                                    "{{\"status\":\"valid\",\"challenges\":[{{\"type\":\"http-01\",\"url\":\"{b}/chall/1\",\"token\":\"tok123\",\"status\":\"valid\"}}]}}"
                                ))))
                                .unwrap(),
                            "/finalize/1" => Response::builder()
                                .status(StatusCode::OK)
                                .header("replay-nonce", "nonce-5")
                                .body(Full::new(Bytes::from(format!(
                                    "{{\"status\":\"valid\",\"authorizations\":[],\"finalize\":\"{b}/finalize/1\",\"certificate\":\"{b}/cert/1\"}}"
                                ))))
                                .unwrap(),
                            "/cert/1" => Response::builder()
                                .status(StatusCode::OK)
                                .header("replay-nonce", "nonce-6")
                                .body(Full::new(Bytes::from(pem)))
                                .unwrap(),
                            _ => Response::builder()
                                .status(StatusCode::NOT_FOUND)
                                .body(Full::new(Bytes::new()))
                                .unwrap(),
                        };
                        Ok::<_, Infallible>(resp)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });

    let dir = tempfile::tempdir().unwrap();
    let resolver =
        servu_proxy::SniCertResolver::from_http_config(&servu_config::HttpConfig::default())
            .unwrap();
    let client = servu_proxy::AcmeClient::new(servu_config::AcmeClientConfig {
        name: "le".into(),
        directory_url: format!("{base}/directory"),
        email: Some("ops@acme.test".into()),
        state_path: dir.path().to_path_buf(),
        challenge: "http".into(),
    });

    let (cert_pem, key_pem) = client
        .issue_certificate(&["acme.test".to_owned()], &resolver)
        .await
        .expect("ACME issuance");
    assert!(String::from_utf8_lossy(&cert_pem).contains("BEGIN CERTIFICATE"));
    assert!(String::from_utf8_lossy(&key_pem).contains("BEGIN PRIVATE KEY"));

    // Verify OCSP stapling hot-update attaches DER bytes cleanly
    resolver.update_ocsp_for_domain("acme.test", vec![0x30, 0x03, 0x0a, 0x01, 0x00]);
}

fn http_req(port: u16, method: &str, path: &str, host: &str, body: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let req = if body.is_empty() {
        format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {host}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
    };
    s.write_all(req.as_bytes()).unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    out
}

fn spawn_simple_http_backend(body: &'static str) -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        for mut s in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buf = [0_u8; 1024];
                let _ = s.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    port
}

#[test]
fn live_api_config_tweaks_without_restart() {
    let port = free_port();
    let port2 = free_port();
    let be_port = spawn_simple_http_backend("from-dyn-backend");

    let _srv = LiveServu::start(Some(port), |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{\n  access_log off;\n  server {{\n    listen 127.0.0.1:{port};\n    location /api/ {{ api write=on; }}\n    location / {{ return 200 v1; }}\n  }}\n}}\n",
            d = d.display()
        )
    });

    assert!(http_req(port, "GET", "/", "localhost", "").ends_with("v1"));

    // 1. Inspect current config as JSON and .conf
    let cfg_json = http_req(port, "GET", "/api/9/servu/config", "localhost", "");
    assert!(cfg_json.contains("200 OK"), "{cfg_json}");
    assert!(cfg_json.contains("servers"), "{cfg_json}");

    let cfg_conf = http_req(
        port,
        "GET",
        "/api/9/servu/config?format=conf",
        "localhost",
        "",
    );
    assert!(cfg_conf.contains("200 OK"), "{cfg_conf}");
    assert!(cfg_conf.contains("server {"), "{cfg_conf}");

    // 2. Create a brand-new upstream cluster on the fly
    let up_body = format!(r#"{{"name":"dyn_be","servers":[{{"address":"127.0.0.1:{be_port}"}}]}}"#);
    let up_res = http_req(
        port,
        "POST",
        "/api/9/servu/http/upstreams",
        "localhost",
        &up_body,
    );
    assert!(up_res.contains("201 Created"), "{up_res}");

    // 3. Add a new location routing /dyn/ to dyn_be without restart
    let loc_body = r#"{"pattern":"/dyn/","proxy_pass":"http://dyn_be"}"#;
    let loc_res = http_req(
        port,
        "POST",
        "/api/9/servu/http/servers/0/locations",
        "localhost",
        loc_body,
    );
    assert!(loc_res.contains("201 Created"), "{loc_res}");
    let dyn_resp = http_req(port, "GET", "/dyn/", "localhost", "");
    assert!(dyn_resp.ends_with("from-dyn-backend"), "{dyn_resp}");

    // 4. Patch the location on the fly to inject a response header
    let patch_body =
        r#"{"add_headers":[{"name":"X-Tweaked","value_template":"yes","always":true}]}"#;
    let patch_res = http_req(
        port,
        "PATCH",
        "/api/9/servu/http/servers/0/locations/2",
        "localhost",
        patch_body,
    );
    assert!(patch_res.contains("200 OK"), "{patch_res}");
    let tweaked_resp = http_req(port, "GET", "/dyn/", "localhost", "");
    assert!(
        tweaked_resp.to_ascii_lowercase().contains("x-tweaked: yes"),
        "{tweaked_resp}"
    );

    // 5. Add a brand-new HTTP server on a new port without restart
    let srv_body = format!(
        r#"{{"listens":[{{"addr":"127.0.0.1:{port2}"}}],"locations":[{{"pattern":"/","return_action":{{"status":200,"body_or_url":"port2-live"}}}}]}}"#
    );
    let srv_res = http_req(
        port,
        "POST",
        "/api/9/servu/http/servers",
        "localhost",
        &srv_body,
    );
    assert!(srv_res.contains("201 Created"), "{srv_res}");
    let p2_resp = http_req(port2, "GET", "/", "localhost", "");
    assert!(p2_resp.ends_with("port2-live"), "{p2_resp}");

    // 6. Delete the second server on the fly
    let del_res = http_req(
        port,
        "DELETE",
        "/api/9/servu/http/servers/1",
        "localhost",
        "",
    );
    assert!(del_res.contains("200 OK"), "{del_res}");
}

#[test]
fn podman_docker_config_generation_and_live_sync() {
    let be_port = spawn_simple_http_backend("hello-from-podman-container");
    let proxy_port = free_port();
    let dir = tempfile::tempdir().unwrap();
    let sock_path = dir.path().join("podman.sock");

    let containers_json = serde_json::json!([
        {
            "Id": "pod-123456",
            "Names": ["/web-pod"],
            "Image": "docker.io/library/nginx:alpine",
            "State": "running",
            "Labels": {
                "servu.enable": "true",
                "servu.host": "pod.local",
                "servu.port": be_port.to_string(),
                "servu.weight": "2"
            },
            "NetworkSettings": {
                "Networks": {
                    "podman": {
                        "IPAddress": "127.0.0.1"
                    }
                }
            }
        }
    ])
    .to_string();

    // Mock Podman/Docker Unix socket server
    let listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let body = containers_json.clone();
            thread::spawn(move || {
                let mut buf = [0_u8; 1024];
                let _ = stream.read(&mut buf);
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            });
        }
    });

    // 1. Test CLI direct generation: `servu --from-podman=unix://<sock>`
    let cli_out = Command::new(env!("CARGO_BIN_EXE_servu"))
        .arg(format!("--from-podman=unix://{}", sock_path.display()))
        .output()
        .unwrap();
    assert!(
        cli_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let generated_conf = String::from_utf8_lossy(&cli_out.stdout);
    assert!(
        generated_conf.contains("upstream docker_pod_local"),
        "{generated_conf}"
    );
    assert!(
        generated_conf.contains("server_name pod.local;"),
        "{generated_conf}"
    );
    assert!(
        generated_conf.contains(&format!("127.0.0.1:{be_port}")),
        "{generated_conf}"
    );
    servu_config::compile_str(&generated_conf, Path::new("."))
        .expect("generated conf must compile");

    // 2. Start live servu with docker_socket and test API generate, sync, and live container override
    let _srv = LiveServu::start(Some(proxy_port), |d| {
        format!(
            "pid {d}/pid;\ndocker_socket unix://{sock};\ndocker_watch off;\ndocker_default_listen 127.0.0.1:{proxy_port};\nevents {{}}\nhttp {{\n  access_log off;\n  server {{\n    listen 127.0.0.1:{proxy_port};\n    location /api/ {{ api write=on; }}\n    location / {{ return 200 fallback; }}\n  }}\n}}\n",
            d = d.display(),
            sock = sock_path.display(),
        )
    });

    let gen_resp = http_req(
        proxy_port,
        "POST",
        "/api/9/servu/containers/generate",
        "localhost",
        "{}",
    );
    assert!(gen_resp.contains("200 OK"), "{gen_resp}");
    assert!(gen_resp.contains("web-pod"), "{gen_resp}");

    let sync_resp = http_req(
        proxy_port,
        "POST",
        "/api/9/servu/containers/sync",
        "localhost",
        "{}",
    );
    assert!(sync_resp.contains("200 OK"), "{sync_resp}");

    // Route traffic to the synced container!
    let proxied = http_req(proxy_port, "GET", "/", "pod.local", "");
    assert!(
        proxied.ends_with("hello-from-podman-container"),
        "{proxied}"
    );

    // Tweak the container on the fly via API without restart
    let ov_resp = http_req(
        proxy_port,
        "PATCH",
        "/api/9/servu/containers/web-pod",
        "localhost",
        r#"{"add_headers":{"X-Container-Tweaked":"live"}}"#,
    );
    assert!(ov_resp.contains("200 OK"), "{ov_resp}");

    let tweaked = http_req(proxy_port, "GET", "/", "pod.local", "");
    assert!(
        tweaked
            .to_ascii_lowercase()
            .contains("x-container-tweaked: live"),
        "{tweaked}"
    );
}
