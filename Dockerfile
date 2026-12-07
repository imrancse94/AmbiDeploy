# syntax=docker/dockerfile:1.7
# Multi-stage build of the single `ambideploy` binary. The same image runs
# the core, worker and proxy services (`ambideploy serve <role>`).

ARG RUST_VERSION=1.100.1
ARG DEBIAN_RELEASE=bookworm

FROM rust:${RUST_VERSION}-slim-${DEBIAN_RELEASE} AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake make g++ pkg-config \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin ambideploy \
 && cp target/release/ambideploy /ambideploy

FROM debian:${DEBIAN_RELEASE}-slim
ARG VERSION=dev
LABEL org.opencontainers.image.title="AmbiDeploy" \
      org.opencontainers.image.description="Self-hosted PaaS with a native Pingora reverse proxy" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="${VERSION}"
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd --system --gid 10001 ambideploy \
 && useradd --system --uid 10001 --gid 10001 --home-dir /opt/ambideploy --shell /usr/sbin/nologin ambideploy \
 && mkdir -p /opt/ambideploy/data /opt/ambideploy/secrets /opt/ambideploy/certs \
             /opt/ambideploy/backups /opt/ambideploy/proxy /opt/ambideploy/config /run/ambideploy \
 && chown -R 10001:10001 /opt/ambideploy /run/ambideploy
COPY --from=build /ambideploy /usr/local/bin/ambideploy
USER 10001:10001
ENTRYPOINT ["/usr/local/bin/ambideploy"]
CMD ["serve", "core"]
