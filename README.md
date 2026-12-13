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

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Configuration reference](docs/CONFIGURATION.md)
- [Compatibility and known gaps](docs/COMPATIBILITY.md)
- [Performance notes](docs/PERFORMANCE.md)
