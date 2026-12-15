# Servu

A Rust reverse proxy, web server and L4 load balancer. It aims to be a drop-in
replacement for Angie / NGINX Plus, and also borrows features from HAProxy and Envoy.
It is built on Tokio, Hyper, Rustls and Quinn.

> Status: working core, not a finished 1:1 clone. See
> [docs/COMPATIBILITY.md](docs/COMPATIBILITY.md) for what is implemented and what is not.
> Please read it before using Servu in production.

## Build and run

```sh
cargo build --release          # binary: target/release/servu
cargo test --workspace
servu -t                       # test the configuration
servu                          # run with /etc/servu/servu.conf
servu -s reload                # SIGHUP: reload configuration
```

## CLI (NGINX-compatible)

`-?/-h  -v  -V  -t  -T  -q  -s stop|quit|reopen|reload  -p prefix  -c file  -g directives`

| Signal  | Action                                   |
|---------|------------------------------------------|
| SIGHUP  | reload configuration (hot swap)          |
| SIGUSR1 | reopen log files                         |
| SIGQUIT | graceful shutdown                        |
| SIGTERM / SIGINT | fast shutdown                   |

## Layout (mirrors NGINX, renamed to `servu`)

```
/etc/servu/servu.conf            main entry point
/etc/servu/server.conf           global engine tuning (NGINX + HAProxy + Envoy parameters)
/etc/servu/mime.types
/etc/servu/conf.d/*.conf
/etc/servu/sites-available/      one file per proxy / virtual host
/etc/servu/sites-enabled/        symlinks into sites-available
/etc/servu/modules-enabled/
/var/log/servu/  /var/cache/servu/  /var/lib/servu/  /run/servu.pid
```

The repository holds this tree under [`etc/servu`](etc/servu), plus a systemd unit in
[`packaging/systemd`](packaging/systemd).

## Docker

```sh
# Build the hardened non-root production image
docker build -t servu:local .

# Run standalone on port 8080
docker run --rm -p 8080:8080 --read-only --cap-drop=ALL servu:local

# Or launch the full load-balancing + HTTP/2 + HTTP/3 example stack
docker compose up --build
```

With `docker compose up` (bound to `127.0.0.1` for local safety), try:
- `http://localhost:8080/` (static site) and `http://localhost:8080/app/` (load-balanced & cached proxy to `backend-a` / `backend-b`)
- `https://localhost:8443/app/` (HTTP/2 & HTTP/3 QUIC)
- `http://localhost:8080/status/`, `http://localhost:8080/api/9/`, `http://localhost:8080/metrics`, `http://localhost:8080/stats`

## Features

- **Reverse proxy**: HTTP/1.1, HTTP/2 and HTTP/3 (QUIC via Quinn) upstreaming with failover.
- **Static file serving** with caching.
- **L4 (TCP/UDP) stream proxying**, including PROXY protocol support.
- **Load balancing** across upstream groups (see [docs/CONFIGURATION.md](docs/CONFIGURATION.md)).
- **Security**: rate limiting, request size limits, and related protections in `servu-security`.
- **Status/API endpoints** and Prometheus-style metrics (`/status/`, `/metrics`, `/stats` in the example stack).
- **Hot reload**: SIGHUP / `servu -s reload` swaps configuration without dropping connections.
- **Container discovery**: generate config from running Docker/Podman containers (`--from-docker` / `--from-podman`, see `-h`).

## Project Structure

```text
servu/
├── crates/
│   ├── servu/          # `servu` binary: NGINX-compatible CLI, signals, master process
│   ├── servu-core/     # Core types and shared infrastructure
│   ├── servu-config/   # Configuration parsing (NGINX-style syntax)
│   ├── servu-proxy/    # HTTP reverse proxy, static serving, HTTP/2 + HTTP/3
│   ├── servu-upstream/ # Upstream pools and load balancing
│   ├── servu-cache/    # Response/static caching
│   ├── servu-stream/   # L4 TCP stream proxying
│   ├── servu-security/ # Rate limiting and request protections
│   └── servu-api/      # Status API and metrics endpoints
├── etc/servu/          # Default configuration tree (mirrors /etc/servu at install time)
├── packaging/systemd/  # servu.service unit
├── docker/             # Example backend services for the compose stack
├── docs/               # ARCHITECTURE / CONFIGURATION / COMPATIBILITY / PERFORMANCE
├── Dockerfile          # Hardened non-root production image
└── docker-compose.yml  # Full example stack (load-balanced, HTTP/2 + HTTP/3)
```

## Development

```sh
cargo build --release                       # binary: target/release/servu
cargo test --workspace                      # unit + e2e tests (crates/servu/tests/e2e.rs)
cargo clippy --workspace --all-targets -- -D warnings
./target/release/servu -h                   # CLI help (also: -v, -V, -t)
```

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Compatibility and known gaps](docs/COMPATIBILITY.md)
- [Performance notes](docs/PERFORMANCE.md)

## License

BSD 2-Clause — see [LICENSE](LICENSE).
