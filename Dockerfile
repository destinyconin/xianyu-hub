# syntax=docker/dockerfile:1.7
# ==============================================================================
# Stage 1: Release 编译（带 BuildKit 缓存挂载，增量构建秒级完成）
# ==============================================================================
FROM rust:1-slim-bookworm AS builder

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY sidecar ./sidecar
COPY crates ./crates

RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/app/target \
    cargo test --workspace && \
    cargo build --release --bin xianyu-hub && \
    cp /app/target/release/xianyu-hub /usr/local/bin/xianyu-hub

# ==============================================================================
# Stage 2: 极简安全运行镜像（非 root 用户 + 仅含 ca-certificates & curl）
# ==============================================================================
FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home --shell /usr/sbin/nologin xianyu \
    && mkdir -p /data /app \
    && chown -R xianyu:xianyu /data /app

WORKDIR /app
COPY --from=builder /usr/local/bin/xianyu-hub /usr/local/bin/xianyu-hub

USER xianyu

ENV XIANYU_SERVER__BIND_ADDR=0.0.0.0:8080 \
    DATABASE_URL=sqlite:///data/xianyu-hub.db \
    RUST_LOG=info,xh_=info,xianyu_hub=info

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["xianyu-hub"]
CMD ["serve"]
