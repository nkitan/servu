# Compatibility and Status

## Verified end to end (26 automated tests passing)

- **Unit tests (`servu-config`, `servu-security`, `servu-stream`, `servu-upstream`):**
  config parsing with `include` globs & regex quantifiers, GCRA rate limiting, JWT HS256/384/512,
  Edge WAF signatures, TLS ClientHello SNI parsing, Smooth WRR, backup failover, Ketama consistent
  hashing, and Envoy outlier ejection.
- **Live binary integration tests (`crates/servu/tests/e2e.rs` & `e2e_extended.rs`):**
  - Static files, path-traversal protection, 404s, and 4 MiB constant-memory streaming downloads
  - Reverse proxy with prefix stripping, backup failover, and oversized request body rejection (413)
  - TLS 1.3 + HTTP/2 (ALPN over pure-Rust `rustls-rustcrypto`) and HTTP/3 over QUIC (`Alt-Svc`)
  - WebSocket `101 Switching Protocols` bidirectional tunnel
  - gRPC / HTTP/2 upstream proxy (`grpc_pass`)
  - HTTP response caching (`proxy_cache`, `X-Cache-Status: MISS/HIT`) and NGINX Plus `PURGE`
  - Envoy hedged requests (`hedged_requests on; hedge_delay ...;`)
  - L4 TCP relay, L4 UDP stream proxy, inbound PROXY protocol v1, and outbound PROXY protocol v2
  - FastCGI 1.0 binary responder (`fastcgi_pass`, `fastcgi_param`), `sub_filter`, and `auth_request` / `auth_request_set`
  - Angie `/status/*`, NGINX Plus `/api/9/*`, Prometheus `/metrics`, and `-t` / `-T` CLI flags
  - `SIGHUP` hot reload: live rebinding of newly added/removed `listen` sockets, rejection of broken configs, and preservation of upstream peer counters across reloads
  - Multi-process master/worker supervisor (`master_process on; worker_processes N;`) with `SO_REUSEPORT`, crash respawning, and signal forwarding
  - Envoy xDS dynamic endpoint discovery (`dynamic_endpoints_file` hot-switching backends without `SIGHUP`)
  - RFC 8555 ACME v2 certificate issuance (`AcmeClient`, ECDSA P-256 JWS, HTTP-01, CSR finalization, live cert hot-install) and OCSP stapling (`ssl_stapling`, `ssl_stapling_file`, live OCSP updates)

## Remaining nuances and scope boundaries

- **Cryptography:** All TCP TLS 1.2/1.3 (HTTPS, HTTP/2, gRPC TLS, upstream TLS, OCSP, ACME) runs on the 100% pure-Rust `rustls-rustcrypto` provider. QUIC/HTTP/3 initial packet header protection currently uses `quinn`'s `rustls-ring` suite because `rustls-rustcrypto` `0.1.0-pre.0` does not yet implement `rustls::crypto::quic::Suite`.
- **Optional enterprise modules not yet implemented:** `uwsgi_pass`/`scgi_pass`, `mail` proxy, `ssi`, `image_filter`, `slice`, `secure_link`, `njs`/Lua scripting, `ssl_verify_client` mTLS chain verification, `limit_rate`, `SIGUSR2` live binary upgrade, `user` privilege drop (`setuid`/`setgid`), RS256/ES256 JWKS for `auth_jwt`, and gRPC-streaming xDS (file-watch + HTTP/JSON EDS polling are implemented).
- **Transform buffering cap:** Regular static files and reverse-proxy streams run in constant memory; `gzip` and `sub_filter` only buffer responses <= 2 MiB (larger responses stream unmodified).
