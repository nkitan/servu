//! End-to-end tests: spawn the real `servu` binary and talk to it over raw sockets.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// Minimal HTTP/1.0 backend answering every request with `body` and echoing the request line in a header.
fn spawn_backend(body: &'static str) -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in l.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                let mut buf = [0_u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let line = req.lines().next().unwrap_or("").replace(['\r', '\n'], "");
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nX-Req-Line: {line}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes());
            });
        }
    });
    port
}

struct Server {
    child: Child,
    port: u16,
    conf: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Server {
    fn start(port: u16, conf_body: impl Fn(&Path) -> String) -> Self {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("www")).unwrap();
        std::fs::write(dir.path().join("www/index.html"), "hello-static").unwrap();
        let conf = dir.path().join("servu.conf");
        std::fs::write(&conf, conf_body(dir.path())).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_servu"))
            .arg("-c")
            .arg(&conf)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        while TcpStream::connect(("127.0.0.1", port)).is_err() {
            assert!(Instant::now() < deadline, "servu did not start");
            thread::sleep(Duration::from_millis(50));
        }
        Self {
            child,
            port,
            conf,
            _dir: dir,
        }
    }

    fn reload(&self) {
        let st = Command::new("kill")
            .args(["-HUP", &self.child.id().to_string()])
            .status()
            .unwrap();
        assert!(st.success());
        thread::sleep(Duration::from_millis(400));
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn get(port: u16, path: &str, extra: &str) -> String {
    let mut s = TcpStream::connect(("127.0.0.1", port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: localhost\r\n{extra}Connection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    String::from_utf8_lossy(&out).into_owned()
}

fn status(resp: &str) -> u16 {
    resp.split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0)
}

fn base_conf(port: u16, dir: &Path, upstream: &str, extra_loc: &str) -> String {
    format!(
        "pid {d}/pid;\nevents {{}}\nhttp {{\n access_log off;\n limit_req_zone $remote_addr zone=rl:1m rate=1r/s;\n {upstream}\n server {{\n  listen 127.0.0.1:{port};\n  location / {{ root {d}/www; }}\n  {extra_loc}\n }}\n}}\n",
        d = dir.display()
    )
}

#[test]
fn serves_static_and_404() {
    let port = free_port();
    let srv = Server::start(port, |d| base_conf(port, d, "", ""));
    let r = get(srv.port, "/", "");
    assert_eq!(status(&r), 200, "{r}");
    assert!(r.ends_with("hello-static"));
    assert_eq!(status(&get(srv.port, "/missing", "")), 404);
    // path traversal must never escape the root
    let t = get(srv.port, "/../../../etc/passwd", "");
    assert_ne!(status(&t), 200, "{t}");
}

#[test]
fn proxies_and_fails_over_to_backup() {
    let primary = spawn_backend("primary");
    let backup = spawn_backend("backup");
    let dead = free_port();
    let port = free_port();
    let srv = Server::start(port, |d| {
        base_conf(
            port,
            d,
            &format!(
                "upstream be {{ server 127.0.0.1:{dead} max_fails=1; server 127.0.0.1:{primary} backup; server 127.0.0.1:{backup} backup; }}"
            ),
            "location /app/ { proxy_pass http://be/; proxy_next_upstream error timeout; proxy_next_upstream_tries 3; }",
        )
    });
    let r = get(srv.port, "/app/x", "");
    assert_eq!(status(&r), 200, "{r}");
    assert!(r.ends_with("primary") || r.ends_with("backup"));
    assert!(
        r.to_lowercase().contains("x-req-line: get /x "),
        "prefix not stripped: {r}"
    );
}

#[test]
fn rate_limit_returns_429() {
    let port = free_port();
    let be = spawn_backend("ok");
    let srv = Server::start(port, |d| {
        base_conf(
            port,
            d,
            "",
            &format!(
                "location /rl/ {{ limit_req zone=rl burst=0 nodelay; proxy_pass http://127.0.0.1:{be}/; }}"
            ),
        )
    });
    let codes: Vec<u16> = (0..4).map(|_| status(&get(srv.port, "/rl/", ""))).collect();
    assert!(codes.contains(&200), "{codes:?}");
    assert!(codes.contains(&429), "{codes:?}");
}

#[test]
fn status_api_and_reload() {
    let port = free_port();
    let srv = Server::start(port, |d| {
        base_conf(port, d, "", "location /status/ { status; }")
    });
    let r = get(srv.port, "/status/connections", "");
    assert_eq!(status(&r), 200, "{r}");
    assert!(r.contains("accepted"));

    // Change content of the config, reload, and observe the new route.
    let mut c = std::fs::read_to_string(&srv.conf).unwrap();
    c = c.replace(
        "location / {",
        "location /new { return 200 reloaded; }\n  location / {",
    );
    std::fs::write(&srv.conf, c).unwrap();
    srv.reload();
    assert!(get(srv.port, "/new", "").ends_with("reloaded"));

    // A broken config must be rejected and the old one kept.
    std::fs::write(&srv.conf, "events {} http { server { ").unwrap();
    srv.reload();
    assert_eq!(status(&get(srv.port, "/", "")), 200);
}

#[test]
fn inbound_proxy_protocol_sets_client_ip() {
    let port = free_port();
    let srv = Server::start(port, |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nhttp {{ access_log off; server {{ listen 127.0.0.1:{port} proxy_protocol; location / {{ return 200 $remote_addr; }} }} }}\n",
            d = d.display()
        )
    });
    let mut s = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    write!(s, "PROXY TCP4 203.0.113.9 10.0.0.1 5555 80\r\nGET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n").unwrap();
    let mut out = String::new();
    let _ = s.read_to_string(&mut out);
    assert!(out.ends_with("203.0.113.9"), "{out}");
}

#[test]
fn stream_tcp_proxy_relays_bytes() {
    let echo = TcpListener::bind("127.0.0.1:0").unwrap();
    let echo_port = echo.local_addr().unwrap().port();
    thread::spawn(move || {
        for s in echo.incoming().flatten() {
            thread::spawn(move || {
                let mut s = s;
                let mut b = [0_u8; 64];
                while let Ok(n) = s.read(&mut b) {
                    if n == 0 || s.write_all(&b[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    let port = free_port();
    let srv = Server::start(port, |d| {
        format!(
            "pid {d}/pid;\nevents {{}}\nstream {{ server {{ listen 127.0.0.1:{port}; proxy_pass 127.0.0.1:{echo_port}; }} }}\n",
            d = d.display()
        )
    });
    let mut s = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"ping").unwrap();
    let mut b = [0_u8; 4];
    s.read_exact(&mut b).unwrap();
    assert_eq!(&b, b"ping");
}

#[test]
fn config_test_flags() {
    let dir = tempfile::tempdir().unwrap();
    let ok = dir.path().join("ok.conf");
    std::fs::write(&ok, "events {} http { server { listen 1; } }").unwrap();
    let bad = dir.path().join("bad.conf");
    std::fs::write(&bad, "http { server { listen 1; ").unwrap();
    let run = |p: &Path, extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_servu"))
            .arg("-c")
            .arg(p)
            .args(extra)
            .output()
            .unwrap()
    };
    assert!(run(&ok, &["-t"]).status.success());
    assert!(!run(&bad, &["-t"]).status.success());
    let dump = run(&ok, &["-T", "-q"]);
    assert!(String::from_utf8_lossy(&dump.stdout).contains("# configuration file"));
}

#[test]
fn oversized_body_is_rejected_with_413() {
    let port = free_port();
    let be = spawn_backend("ok");
    let srv = Server::start(port, |d| {
        base_conf(
            port,
            d,
            "",
            &format!(
                "location /up/ {{ client_max_body_size 10; proxy_pass http://127.0.0.1:{be}/; }}"
            ),
        )
    });
    let mut s = TcpStream::connect(("127.0.0.1", srv.port)).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let big = "x".repeat(70 * 1024 * 1024);
    let head = format!(
        "POST /up/ HTTP/1.1\r\nHost: l\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        big.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    let _ = s.write_all(big.as_bytes()); // server may close early
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert_eq!(status(&String::from_utf8_lossy(&out)), 413);
}
