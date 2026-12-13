# syntax=docker/dockerfile:1.7

# ---------------------------------------------------------------------------
# Stage 1: Build optimized release binary (fat LTO, stripped, single codegen)
# ---------------------------------------------------------------------------
FROM rust:1-slim-bookworm AS builder

WORKDIR /build

# Copy manifests first for Cargo dependency layer caching
COPY Cargo.toml Cargo.lock ./
COPY crates/servu-core/Cargo.toml crates/servu-core/Cargo.toml
COPY crates/servu-config/Cargo.toml crates/servu-config/Cargo.toml
COPY crates/servu-upstream/Cargo.toml crates/servu-upstream/Cargo.toml
COPY crates/servu-cache/Cargo.toml crates/servu-cache/Cargo.toml
COPY crates/servu-security/Cargo.toml crates/servu-security/Cargo.toml
COPY crates/servu-api/Cargo.toml crates/servu-api/Cargo.toml
COPY crates/servu-proxy/Cargo.toml crates/servu-proxy/Cargo.toml
COPY crates/servu-stream/Cargo.toml crates/servu-stream/Cargo.toml
COPY crates/servu/Cargo.toml crates/servu/Cargo.toml

# Pre-build workspace dependencies with stub targets
RUN set -eux; \
    for c in servu-core servu-config servu-upstream servu-cache servu-security servu-api servu-proxy servu-stream; do \
        mkdir -p "crates/${c}/src" && echo "" > "crates/${c}/src/lib.rs"; \
    done; \
    mkdir -p crates/servu/src && echo "fn main() {}" > crates/servu/src/main.rs; \
    cargo build --release --locked --bin servu; \
    rm -rf crates

# Copy real workspace sources and build the final release binary
COPY crates ./crates
RUN touch crates/*/src/*.rs && cargo build --release --locked --bin servu

# ---------------------------------------------------------------------------
# Stage 2: Minimal hardened non-root runtime image (Debian Bookworm Slim)
# ---------------------------------------------------------------------------
FROM debian:bookworm-slim AS runtime

ARG VERSION=1.0.0
LABEL org.opencontainers.image.title="Servu" \
      org.opencontainers.image.description="High-performance pure-Rust L4/L7 reverse proxy, web server, and gateway compatible with Angie & NGINX Plus" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="BSD-2-Clause"

RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends ca-certificates; \
    rm -rf /var/lib/apt/lists/*; \
    groupadd --system --gid 101 servu; \
    useradd --system --uid 101 --gid servu --no-create-home --shell /usr/sbin/nologin servu; \
    mkdir -p \
        /etc/servu/sites-available \
        /etc/servu/sites-enabled \
        /etc/servu/conf.d \
        /etc/servu/modules-enabled \
        /etc/servu/certs \
        /etc/servu/state \
        /usr/share/servu/html \
        /var/log/servu \
        /var/cache/servu \
        /var/lib/servu \
        /run/servu; \
    chown -R servu:servu \
        /etc/servu \
        /usr/share/servu \
        /var/log/servu \
        /var/cache/servu \
        /var/lib/servu \
        /run/servu

COPY --from=builder /build/target/release/servu /usr/sbin/servu
RUN ln -s /usr/sbin/servu /usr/sbin/nginx

COPY --chown=servu:servu etc/servu/ /etc/servu/
COPY --chown=servu:servu usr/share/servu/html/ /usr/share/servu/html/
COPY --chown=servu:servu docker/servu-docker.conf /etc/servu/servu-docker.conf
COPY --chown=servu:servu docker/sites-available/standalone.conf /etc/servu/sites-available/standalone.conf
COPY --chown=servu:servu docker/sites-available/compose-example.conf /etc/servu/sites-available/compose-example.conf
RUN ln -sfn ../sites-available/standalone.conf /etc/servu/sites-enabled/default

# Validate default configuration at image build time
RUN /usr/sbin/servu -t -q -c /etc/servu/servu-docker.conf

USER servu:servu

EXPOSE 8080/tcp 8443/tcp 8443/udp

# Graceful NGINX-compatible connection draining on `docker stop`
STOPSIGNAL SIGQUIT

HEALTHCHECK --interval=15s --timeout=3s --start-period=5s --retries=3 \
    CMD ["/bin/bash", "-c", "exec 3<>/dev/tcp/127.0.0.1/8080 && printf 'GET /healthz HTTP/1.0\\r\\nHost: localhost\\r\\n\\r\\n' >&3 && head -n1 <&3 | grep -q 200"]

ENTRYPOINT ["/usr/sbin/servu"]
CMD ["-c", "/etc/servu/servu-docker.conf"]
