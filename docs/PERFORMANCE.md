# Performance and Benchmarks

## Release build profile

- `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`
- Stripped binary size: **8.7 MB** (`target/release/servu`)

## Hot-path architecture

- **Lock-free config reads:** live `ProxyRuntimeState` lives inside `ArcSwap`; requests read it without taking any lock.
- **Zero-false-sharing metrics:** hot counters (`connections_*`, `requests_*`, peer `active_conns` / `selected_total`) use `CachePadded<AtomicU64>` with relaxed ordering.
- **Constant-memory streaming:** static files (including `Range` 206 slices) stream via 64 KiB `ReaderStream` chunks (`ServuBody`), and reverse-proxy responses/uploads stream directly without buffering unless a transform (`proxy_cache`, `sub_filter`, or `gzip` <= 2 MiB) requires it.
- **Pre-compiled routing:** exact vhosts/locations use `ahash::AHashMap`, prefix locations are sorted longest-first, and all regexes (`server_name`, `location`, `rewrite`, `map`, WAF) are compiled once at config load.
- **Socket tuning:** `SO_REUSEPORT`, `TCP_NODELAY`, configurable `backlog`/`rcvbuf`/`sndbuf`, and pooled HTTP/1.1 keep-alive upstream connections.

## Measured benchmarks

Measured on loopback (`127.0.0.1`) with `target/release/servu` (`worker_processes auto; access_log off; gzip off;`) and the included keep-alive load generator (`cargo run --release --example bench`, 128 concurrent connections, 3 seconds per workload) on an **Intel Core i9-14900HX (32 logical cores)**:

| Workload | Throughput | p50 | p95 | p99 | Errors |
|----------|-----------|-----|-----|-----|--------|
| Inline `return 200` (`/ok`) | **360,820 req/s** | 332 µs | 632 µs | 813 µs | 0 / 1,085,017 |
| Reverse proxy + `proxy_cache HIT` (`/cached`) | **360,467 req/s** | 327 µs | 696 µs | 990 µs | 0 / 1,084,057 |
| Streamed 4 KiB static file (`/static/4k.txt`) | **42,651 req/s** | 2,765 µs | 5,909 µs | 7,620 µs | 0 / 128,075 |

### Reproducing

```sh
cargo build --release -p servu --bin servu --example bench
target/release/servu -c /path/to/servu.conf &
target/release/examples/bench http://127.0.0.1:18190/ok 128 5
```
