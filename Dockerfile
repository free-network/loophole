# syntax=docker/dockerfile:1

# Supply Node.js 22 for Radica client-fold attack vectors (FDA-R-07/08/09).
FROM node:22-bookworm-slim AS node-bin

FROM rust:1-bookworm AS builder

ARG BUILD_SUBNET=true
ARG CARGO_BUILD_JOBS=""

RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential pkg-config libssl-dev zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Match runtime WORKDIR so compile-time CARGO_MANIFEST_DIR resolves to /app.
WORKDIR /app
COPY . .

RUN set -eu; \
    mkdir -p /out/bin; \
    jobs_arg=""; \
    if [ -n "${CARGO_BUILD_JOBS}" ]; then jobs_arg="-j ${CARGO_BUILD_JOBS}"; fi; \
    cargo build --release --locked ${jobs_arg}; \
    cp /app/target/release/freenet-loophole /out/bin/freenet-loophole; \
    if [ "${BUILD_SUBNET}" = "true" ]; then \
      CARGO_TARGET_DIR=/app/target/subnet-vendor \
      cargo build --manifest-path vendor/subagent-net/Cargo.toml -p subnet --no-default-features --locked --release ${jobs_arg}; \
      cp /app/target/subnet-vendor/release/subnet /out/bin/subnet; \
    fi

FROM debian:bookworm-slim AS runtime

ARG TARGETARCH
ARG FREENET_VERSION=v1.0.0

RUN apt-get update && apt-get install -y --no-install-recommends \
      ca-certificates curl git libssl3 zlib1g jq socat bubblewrap tini \
    && rm -rf /var/lib/apt/lists/*

# Official static musl binaries for isolated lab testnets (tarballs ship mode 0644).
RUN set -eu; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    case "${arch}" in \
      amd64|x86_64) triple="x86_64-unknown-linux-musl" ;; \
      arm64|aarch64) triple="aarch64-unknown-linux-musl" ;; \
      *) echo "Unsupported architecture: ${arch}" >&2; exit 1 ;; \
    esac; \
    base="https://github.com/freenet/freenet-core/releases/download/${FREENET_VERSION}"; \
    curl -fsSL "${base}/freenet-${triple}.tar.gz" | tar -xz -C /usr/local/bin freenet; \
    curl -fsSL "${base}/fdev-${triple}.tar.gz" | tar -xz -C /usr/local/bin fdev; \
    chmod 0755 /usr/local/bin/freenet /usr/local/bin/fdev

COPY --from=node-bin /usr/local/bin/node /usr/local/bin/node
COPY --from=builder /out/bin/ /usr/local/bin/

WORKDIR /app
COPY assets ./assets
COPY skills ./skills
COPY prompts/agent ./prompts/agent
COPY scripts/fetch-freenet-source.sh ./scripts/fetch-freenet-source.sh
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

RUN sed -i 's/\r$//' /usr/local/bin/docker-entrypoint.sh ./scripts/fetch-freenet-source.sh \
    && chmod 0755 /usr/local/bin/docker-entrypoint.sh ./scripts/fetch-freenet-source.sh \
    && mkdir -p /data

ENV PORT=8787 \
    LOOPHOLE_DATA_DIR=/data \
    LOOPHOLE_ASSETS_DIR=/app/assets \
    LOOPHOLE_SKILLS_DIR=/app/skills \
    LOOPHOLE_PROMPTS_DIR=/app/prompts/agent \
    LOOPHOLE_SUBNET_DIR=/data/subnet \
    LOOPHOLE_FREENET_SRC=/data/freenet-source \
    LOOPHOLE_CRATE_CACHE=/data/crate-cache \
    LOOPHOLE_REAL_NODE_URL=ws://127.0.0.1:7509/v1/contract/command \
    FREENET_BIN=/usr/local/bin/freenet \
    FDEV_BIN=/usr/local/bin/fdev \
    SUBNET_BIN=/usr/local/bin/subnet \
    BWRAP_BIN=/usr/bin/bwrap \
    RUST_LOG=info,freenet_loophole=info

EXPOSE 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD curl -fsS "http://127.0.0.1:${PORT:-8787}/api/health" >/dev/null || exit 1

ENTRYPOINT ["/usr/bin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
