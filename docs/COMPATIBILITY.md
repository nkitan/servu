---
title: Servu Compatibility and Status
description: Verified NGINX/Angie/HAProxy/Envoy features, test coverage, and remaining scope boundaries.
status: accepted
owner: servu
updated: 2026-12-23
tags: [compatibility, nginx, testing, roadmap]
source_of_truth_for: [feature compatibility and known gaps]
---

# Compatibility and Status

## Verified end to end (47 automated tests passing)

- **Unit tests (`servu-core`, `servu-config`, `servu-cache`, `servu-security`, `servu-proxy`, `servu-stream`, `servu-upstream`):**
  - `servu-core`: OS-seeded trace IDs & strict W3C `traceparent` validation, IPv6 `$host`/`$http_host` & multi-header `$cookie_*`, strict PROXY protocol v1/v2 validation, finite duration/rate parsing, and IPv4-mapped IPv6 CIDR matching in both directions
  - `servu-config`: config parsing with `include` globs & regex quantifiers, recursive `strict_directives`, nesting depth cap, percentage/status/regex validation
  - `servu-cache`: RFC 9111 `Cache-Control` (`no-store`/`private`/`no-cache`, `s-maxage` precedence), binary disk persistence with atomic renames, `max_size_bytes` eviction, and disk-aware wildcard `PURGE`
  - `servu-security`: GCRA rate limiting with bounded memory cap, `limit_conn` race-free eviction, JWT HS256/384/512 (including float `exp`/`nbf` and empty-secret rejection), Basic Auth strict scheme verification, and percent-decoding Edge WAF signatures
  - `servu-proxy`: `rewrite` capture-group injection prevention, IPv6 vhost routing, weak/list `If-None-Match` matching, byte-range parsing, static path confinement, and FastCGI CGI response parsing
  - `servu-stream`: bounded TLS ClientHello SNI parsing (including ClientHello split across a PROXY protocol header boundary)
  - `servu-upstream`: Smooth WRR, backup failover, Ketama consistent hashing, and Envoy outlier ejection
- **Live binary integration tests (`crates/servu/tests/e2e.rs` & `e2e_extended.rs`):**
  - Static files, path-traversal protection, 404s, RFC 9110 `416` byte ranges, and 4 MiB constant-memory streaming downloads
  - Reverse proxy with prefix stripping, backup failover, RFC 9110/9113 hop-by-hop header stripping, and oversized request body rejection (413)
  - TLS 1.3 + HTTP/2 (ALPN over pure-Rust `rustls-rustcrypto`) and HTTP/3 over QUIC (`Alt-Svc` + trailers)
  - WebSocket `101 Switching Protocols` bidirectional tunnel
  - gRPC / HTTP/2 upstream proxy (`grpc_pass`)
  - HTTP response caching (`proxy_cache`, `X-Cache-Status: MISS/HIT`, `Set-Cookie`/`Vary: *` safety) and NGINX Plus `PURGE`
  - Envoy hedged requests (`hedged_requests on; hedge_delay ...;`)
  - L4 TCP relay (with idle `proxy_timeout`, `limit_conn`, and inbound PROXY protocol), L4 UDP stream proxy, inbound PROXY protocol v1, and outbound PROXY protocol v2
  - FastCGI 1.0 binary responder (`fastcgi_pass`, `fastcgi_param`, httpoxy protection), `sub_filter`, and fail-closed `auth_request` / `auth_request_set`
  - Angie `/status/*`, NGINX Plus `/api/9/*` (validated CRUD), Prometheus `/metrics` (escaped labels), and `-t` / `-T` CLI flags
  - `SIGHUP` hot reload: live rebinding of HTTP & stream `listen` sockets, hot-swapping TLS certs/OCSP staples, rejection of broken configs, and preservation of upstream peer counters across reloads
  - Multi-process master/worker supervisor (`master_process on; worker_processes N;`) with `SO_REUSEPORT`, backoff crash respawning, graceful `worker_shutdown_timeout` drain, and signal forwarding
  - Envoy xDS dynamic endpoint discovery (`dynamic_endpoints_file` hot-switching backends without `SIGHUP`)
  - RFC 8555 ACME v2 certificate issuance (`AcmeClient`, ECDSA P-256 JWS, validated HTTP-01 tokens, CSR finalization, `0600` private key persistence, live cert hot-install) and OCSP stapling (`ssl_stapling`, `ssl_stapling_file`, live OCSP updates)

## Remaining nuances and scope boundaries

- **Cryptography:** All TCP TLS 1.2/1.3 (HTTPS, HTTP/2, gRPC TLS, upstream TLS, OCSP, ACME) runs on the 100% pure-Rust `rustls-rustcrypto` provider. QUIC/HTTP/3 initial packet header protection currently uses `quinn`'s `rustls-ring` suite because `rustls-rustcrypto` `0.1.0-pre.0` does not yet implement `rustls::crypto::quic::Suite`.
- **Outbound TLS trust store:** `proxy_ssl_verify on;` currently initializes an empty `RootCertStore` (system CA bundle loading and `proxy_ssl_trusted_certificate` are not yet wired), and the built-in ACME/xDS HTTP clients currently use a plaintext `HttpConnector`.
- **Optional enterprise modules not yet implemented:** `uwsgi_pass`/`scgi_pass`, `mail` proxy, `ssi`, `image_filter`, `slice`, `secure_link`, `njs`/Lua scripting, `ssl_verify_client` mTLS chain verification, `limit_rate`, `SIGUSR2` live binary upgrade, in-process `user` privilege drop (`setuid`/`setgid` — use systemd `User=servu` or container `USER servu`), RS256/ES256 JWKS for `auth_jwt`, and gRPC-streaming xDS (file-watch + HTTP/JSON EDS polling are implemented).
- **Transform buffering cap:** Regular static files and reverse-proxy streams run in constant memory; `gzip` and `sub_filter` only buffer responses <= 2 MiB (larger responses stream unmodified).
