# Performance notes

Design choices that matter for throughput (not yet benchmarked, see COMPATIBILITY.md):

- Release profile: `opt-level=3`, fat LTO, `codegen-units=1`, `panic=abort`, stripped.
- Multi-threaded Tokio runtime sized by `worker_processes`.
- `SO_REUSEPORT` listeners (`listen ... reuseport`), `TCP_NODELAY`, tunable backlog and buffers.
- Lock-free reads of the live config (`ArcSwap`); cache-padded atomic counters; sharded `DashMap` for caches, limits and stick tables.
- Upstream keep-alive connection pool (HTTP/1.1 to plain upstreams).
- Pre-compiled routing and regexes; `ahash` for hash maps.

Known limits: bodies are buffered, TLS/h2 upstream connections are not pooled, access logging takes a
mutex per log file. Fixing body streaming and pooling are the next performance steps.

Suggested benchmark: `wrk -t8 -c512 -d30s http://127.0.0.1:18080/` against the smoke config in `target/smoke`.
