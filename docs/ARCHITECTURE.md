---
title: Servu Architecture
description: Workspace crates, request pipeline, configuration compiler, and runtime subsystems for the Servu proxy.
status: accepted
owner: servu
updated: 2026-12-23
tags: [architecture, rust, proxy, configuration]
source_of_truth_for: [servu architecture and crate boundaries]
---

# Architecture

| Crate | Responsibility |
|-------|----------------|
| `servu-core` | errors, size/duration/CIDR parsing, `$variable` interpolation, PROXY protocol v1/v2, lock-free telemetry |
| `servu-config` | lexer, parser, `include` globbing, typed schema, compiler and validator (`-t`, `-T`) |
| `servu-upstream` | peers, load balancing, circuit breakers, outlier detection, health checks, dynamic state |
| `servu-cache` | `proxy_cache` zones with disk persistence, singleflight lock, PURGE, stale serving |
| `servu-security` | GCRA `limit_req`, `limit_conn`, Basic auth, JWT (HS256/384/512), stick tables, signature WAF |
| `servu-api` | Angie `/status`, NGINX Plus `/api/N`, Prometheus, `stub_status`, HAProxy-style stats page |
| `servu-proxy` | HTTP/1.1, HTTP/2, HTTP/3 listeners, TLS (SNI), routing, static files, reverse proxy, WebSocket, gRPC |
| `servu-stream` | L4 TCP/UDP proxy, `ssl_preread` SNI routing, outbound PROXY protocol |
| `servu` | CLI, signals, hot reload |

## Request path

```mermaid
flowchart LR
  A[accept] --> B[PROXY protocol / TLS]
  B --> C[hyper h1/h2 or h3]
  C --> D[vhost select]
  D --> E[rewrite / location match]
  E --> F[ACL, WAF, auth, limits]
  F --> G{handler}
  G -->|proxy_pass| H[cache -> upstream LB -> retries / hedging]
  G -->|static| I[files]
  G -->|special| J[status / api / metrics]
```

## Hot-path design

- The runtime state (`ProxyRuntimeState`) sits in an `ArcSwap`. Requests load it without locking, and reload swaps it atomically.
- Routing tables (exact map, sorted prefixes, regexes) and `rewrite`/`map` regexes are compiled once per config load.
- Hot telemetry counters use 64-stripe `ShardedCounter` and flat `[AtomicU64; 500]` status arrays (`CachePadded`) to avoid false sharing.
- Load balancing picks a peer with atomic circuit-breaker and `max_conns` slot reservation. The consistent-hash ring is precomputed.
- Cache disk persistence uses a framed binary format (`SVC1` header + raw body bytes) with atomic temp-file renames off the async worker threads.
- `unsafe` code is denied workspace-wide.

## Reload semantics

`SIGHUP` re-parses and validates the config. If that fails, the old config keeps running. If it
succeeds:
- Routing, upstreams, caches, rate/conn limits, and security policies swap atomically.
- HTTP (`TCP` and `QUIC/HTTP3`) and L4 `stream` listeners reconcile live — newly added `listen`
  sockets are bound, removed sockets are stopped, and unchanged sockets stay open without dropping
  active connections.
- TLS certificates and OCSP staples hot-swap on unchanged listeners via `DynamicSniResolver`.
- Accumulated upstream peer telemetry counters, persistent active health state (`health_check persistent`),
  and non-expired `sticky learn` sessions are preserved across reloads.
- `SIGQUIT` drains active connections up to `worker_shutdown_timeout` before exiting.
