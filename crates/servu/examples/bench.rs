//! Reproducible HTTP/1.1 keep-alive load benchmark for `servu`.
//! Usage: `cargo run --release --example bench -- http://127.0.0.1:18080/ 64 5`

use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

#[tokio::main]
async fn main() {
    let args: Vec<String> = std::env::args().collect();
    let url = args
        .get(1)
        .map(String::as_str)
        .unwrap_or("http://127.0.0.1:18080/");
    let concurrency: usize = args.get(2).and_then(|s| s.parse().ok()).unwrap_or(64);
    let duration_secs: u64 = args.get(3).and_then(|s| s.parse().ok()).unwrap_or(5);

    let stripped = url.strip_prefix("http://").unwrap_or(url);
    let (host_port, path) = match stripped.find('/') {
        Some(idx) => (&stripped[..idx], &stripped[idx..]),
        None => (stripped, "/"),
    };

    let req_bytes: Arc<[u8]> =
        format!("GET {path} HTTP/1.1\r\nHost: {host_port}\r\nConnection: keep-alive\r\n\r\n")
            .into_bytes()
            .into();
    let addr: Arc<str> = host_port.into();

    let total_ok = Arc::new(AtomicU64::new(0));
    let total_err = Arc::new(AtomicU64::new(0));
    let latencies_us = Arc::new(parking_lot::Mutex::new(Vec::<u64>::with_capacity(200_000)));
    let deadline = Instant::now() + Duration::from_secs(duration_secs);
    let start = Instant::now();

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let addr = Arc::clone(&addr);
        let req = Arc::clone(&req_bytes);
        let ok = Arc::clone(&total_ok);
        let err = Arc::clone(&total_err);
        let lats = Arc::clone(&latencies_us);

        handles.push(tokio::spawn(async move {
            let mut local_lats = Vec::with_capacity(4096);
            let mut buf = vec![0_u8; 8192];

            let Ok(mut stream) = TcpStream::connect(addr.as_ref()).await else {
                err.fetch_add(1, Ordering::Relaxed);
                return;
            };
            let _ = stream.set_nodelay(true);

            while Instant::now() < deadline {
                let t0 = Instant::now();
                if stream.write_all(&req).await.is_err() {
                    err.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                let mut total_read = 0_usize;
                let mut content_len: Option<usize> = None;
                let mut header_end: Option<usize> = None;

                let mut failed = false;
                loop {
                    let Ok(n) = stream.read(&mut buf[total_read..]).await else {
                        failed = true;
                        break;
                    };
                    if n == 0 {
                        failed = true;
                        break;
                    }
                    total_read += n;
                    if header_end.is_none()
                        && let Some(pos) =
                            buf[..total_read].windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let hdr_str = String::from_utf8_lossy(&buf[..pos]);
                        for line in hdr_str.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse::<usize>().ok();
                            }
                        }
                    }
                    if let (Some(he), Some(cl)) = (header_end, content_len)
                        && total_read >= he + cl
                    {
                        break;
                    }
                    if total_read == buf.len() {
                        break;
                    }
                }
                if failed {
                    err.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                ok.fetch_add(1, Ordering::Relaxed);
                if local_lats.len() < 8192 {
                    local_lats.push(t0.elapsed().as_micros() as u64);
                }
            }

            lats.lock().extend(local_lats);
        }));
    }

    for h in handles {
        let _ = h.await;
    }

    let elapsed = start.elapsed().as_secs_f64();
    let ok_cnt = total_ok.load(Ordering::Relaxed);
    let err_cnt = total_err.load(Ordering::Relaxed);
    let rps = (ok_cnt as f64) / elapsed;

    let mut samples = latencies_us.lock();
    samples.sort_unstable();
    let pct = |p: f64| -> u64 {
        if samples.is_empty() {
            return 0;
        }
        let idx = (((samples.len() - 1) as f64) * p) as usize;
        samples[idx]
    };

    println!(
        "URL={url} concurrency={concurrency} duration={elapsed:.2}s ok={ok_cnt} err={err_cnt} rps={rps:.0} p50={}us p95={}us p99={}us",
        pct(0.50),
        pct(0.95),
        pct(0.99)
    );
}
