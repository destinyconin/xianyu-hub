# ==============================================================================
# Stage 1: 依赖缓存与 Release 编译（rustls 纯 Rust TLS，无 OpenSSL 动态库依赖）
# ==============================================================================
FROM rust:1.86-slim-bookworm AS builder

WORKDIR /app

# 仅安装编译 libsqlite3-sys 等 C 绑定所需的最小工具集
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    gcc \
    libc6-dev \
    && rm -rf /var/lib/apt/lists/*

# 先复制全部清单与源码进行构建
COPY Cargo.toml Cargo.lock ./
COPY migrations ./migrations
COPY crates ./crates

RUN cargo build --release --locked --bin xianyu-hub

# ==============================================================================
# Stage 2: 极简安全运行镜像（非 root 用户 + 仅含 ca-certificates）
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
COPY --from=builder /app/target/release/xianyu-hub /usr/local/bin/xianyu-hub

USER xianyu

ENV XIANYU_SERVER__BIND_ADDR=0.0.0.0:8080 \
    DATABASE_URL=sqlite:///data/xianyu-hub.db \
    RUST_LOG=info,xh_=debug,xianyu_hub=debug

EXPOSE 8080
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:8080/healthz || exit 1

ENTRYPOINT ["xianyu-hub"]
CMD ["serve"]
