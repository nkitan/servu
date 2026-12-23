---
title: Servu Performance Notes
description: Optimization ledger covering caching, allocation, lock-free paths, and runtime tuning.
status: accepted
owner: servu
updated: 2026-12-23
tags: [performance, caching, rust]
source_of_truth_for: [performance design and benchmarks]
---

# Performance and Optimization Ledger

## Release build profile

- `opt-level = 3`, `lto = "fat"`, `codegen-units = 1`, `panic = "abort"`, `strip = "symbols"`
- Stripped binary size: **8.7 MB** (`target/release/servu`)

## Hot-path architecture

- **Lock-free config reads:** live `ProxyRuntimeState` lives inside `ArcSwap`; requests read it without taking any lock.
- **64-stripe sharded atomic counters (`ShardedCounter`):** hot telemetry counters (`requests_total`, `requests`, `responses_2xx`, `responses_total`, `received_bytes`, `sent_bytes`) shard across 64 cache-line-padded stripes indexed by thread-local shard ID, eliminating cross-core MESI cache-line bouncing.
- **Lock-free status code array:** `HttpZoneStats` tracks HTTP status codes `100..=599` in a flat `[AtomicU64; 500]` array (zero `DashMap` hashing on the hot path), and `CompiledVirtualServer` caches `Arc<HttpZoneStats>` once at config compile time.
- **Thread-local trace IDs:** `generate_trace_ids` uses thread-local `splitmix64` state (zero CSPRNG syscalls or shared-atomic contention per request).
- **Constant-memory streaming + `open_file_cache`:** files > 64 KiB stream in 64 KiB `ReaderStream` chunks (`ServuBody`); hot small files (≤ 64 KiB) use a single-syscall `open` + `fstat` + inline read backed by a bounded 200 ms `open_file_cache` with pre-formatted `ETag` and `Last-Modified` headers.
- **Zero-alloc empty-body fast path:** `GET`/`HEAD` requests with `size_hint().exact() == Some(0)` bypass `BoxBody` heap allocation, and `Server` `HeaderValue` + `max_body_limit` are pre-computed once per reload.
- **Socket tuning:** `SO_REUSEPORT`, `TCP_NODELAY`, configurable `backlog`/`rcvbuf`/`sndbuf`, and pooled HTTP/1.1 keep-alive upstream connections.

## Optimization Ledger

All runs measured on loopback (`127.0.0.1`) with `target/release/servu` (`worker_processes auto; access_log off; gzip off;`) using `cargo run --release --example bench` (3 seconds per workload, **0 errors** across every run) on an **Intel Core i9-14900HX (32 logical cores)**:

| Variant | Hypothesis / Change | Concurrency | `/ok` (req/s, p50) | `/static/4k.txt` (req/s, p50) | `/cached` (req/s, p50) | Verdict |
|---|---|---:|---|---|---|:-:|
| `baseline-0` | Initial release build (`fs::metadata` + `File::open` + `ReaderStream` on all static files) | 128 | 360,820 (332 µs) | 42,651 (2,765 µs) | 360,467 (327 µs) | baseline |
| `audit-1` | Single `spawn_blocking` `canonicalize` + `open` + `fstat` + inline read for ≤ 64 KiB static files + security/safety fixes | 128 | 359,079 (334 µs) | **357,014** (324 µs) | 366,300 (318 µs) | **kept (+737% static)** |
| `variant-1` | Flat `[AtomicU64; 500]` status codes, cached `server_zone`, cached `Server` header & `max_body_limit`, zero-alloc empty request body | 128 | 363,956 (329 µs) | 354,042 (328 µs) | 364,390 (321 µs) | **kept (lower p99)** |
| `variant-2` | Thread-local `splitmix64` trace IDs + 64-stripe `ShardedCounter` eliminating cross-core MESI contention | 128 / 256 | 367,882 / **467,070** (479 µs) | 352,113 / 347,932 (671 µs) | 365,968 / **442,788** (510 µs) | **kept (467k peak)** |
| `variant-3` | Bounded 200 ms `open_file_cache` for small assets (≤ 64 KiB) with pre-formatted `ETag`/`Last-Modified` | 256 | 454,191 (501 µs) | **407,617** (552 µs) | 434,444 (524 µs) | **kept (+17.2% static @ c=256, 9.56× vs baseline)** |

### Reproducing

```sh
cargo build --release -p servu --bin servu --example bench
target/release/servu -c /path/to/servu.conf &
target/release/examples/bench http://127.0.0.1:18190/ok 256 3
target/release/examples/bench http://127.0.0.1:18190/static/4k.txt 256 3
target/release/examples/bench http://127.0.0.1:18190/cached 256 3
```
