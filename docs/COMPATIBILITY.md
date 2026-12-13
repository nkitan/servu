# Compatibility and known gaps

The original request was a full clone of Angie/NGINX Plus plus HAProxy and Envoy. That is
years of work. This is what exists today, stated plainly.

## Implemented and tested
- Config parsing (including `include` globs, regex quantifiers, `-t`, `-T`, `-g`). Unit tests plus a live smoke test.
- HTTP/1.1 reverse proxy, static files, `/status`, `/metrics`, reload, graceful quit (smoke-tested).
- Smooth WRR, least_conn, consistent hash, bounded load, P2C, peak EWMA, backup failover, outlier ejection (unit-tested).
- GCRA rate limiting, JWT HS*, signature WAF (unit-tested), SNI parsing (unit-tested).

## Verified end to end
- Integration tests (`crates/servu/tests/e2e.rs`, run against the real binary): static files and path traversal, `proxy_pass` with prefix stripping,
  backup failover, `limit_req` 429, status API, SIGHUP reload (including rejecting a broken config), inbound PROXY protocol,
  L4 TCP relay, request-body limit (413), and the `-t/-T` flags.
- Checked manually with curl: TLS 1.3 + HTTP/2 (ALPN), HTTP/3 over QUIC with `Alt-Svc`, gzip.

## Implemented but NOT yet tested end to end
WebSocket upgrade, gRPC (h2 upstream), caching, hedging, mirroring, UDP stream proxy, sticky sessions, active health checks,
`api write=on`, `ssl_preread` routing on a live connection.

## Known gaps
- **Not a drop-in yet.** Many NGINX modules and directives are absent: `fastcgi/uwsgi/scgi`, `mail`, `sub_filter`, `ssi`, `image_filter`,
  `slice`, `secure_link`, `njs`/Lua, `ssl_stapling` (OCSP), `ssl_verify_client` enforcement, `ssl_ciphers` selection, `auth_request`,
  `limit_rate`, `sendfile` zero-copy, `aio/directio`, binary upgrade (`SIGUSR2`), multi-process master/worker model (Servu is one process, many Tokio threads), `user` privilege drop.
- Request and response bodies are fully buffered in memory (no streaming). Request bodies are now capped while being read (`client_max_body_size`, 1 GiB hard cap), but large responses still cost memory. This is the biggest performance limit today.
- `proxy_pass` cannot see `$request_uri`-style rewriting of the full URI in every NGINX edge case.
- Reload does not rebind listeners; upstream counters reset on reload.
- ACME: only the HTTP-01 challenge *responder* exists. There is no certificate issuance or renewal client.
- Auth: Basic supports `{SHA}`, `{SHA256}` and plaintext (no bcrypt/apr1). JWT supports HS256/384/512 only (no RS/ES, no JWKS).
- Brotli/zstd compression flags are parsed only. Passive health check `proxy_next_upstream` parsing is simplified.
- Envoy: no xDS, no Wasm/ext_authz, no adaptive concurrency, `overload_*` parsed only. HAProxy: no ACL language, no runtime socket.
- "Pure Rust": the TLS backend `ring` contains C and assembly. A strictly C-free build would need a RustCrypto-based provider.
- No benchmarks have been run, so "very high performance" is a design goal, not a measured result.
