# Progress

Status of AmbiDeploy against the phases in [CLAUDE.md](CLAUDE.md). This file
is updated at every checkpoint. **Nothing is listed as done unless it is
implemented and was exercised by tests or by a recorded manual run.**

Last updated: 2026-12-07, version 0.1.0 (unreleased).

## Phase status

| Phase | Status |
|---|---|
| 1. Foundation | **Done.** Workspace, schema, migrations, security primitives |
| 2. Docker engine | **Partial.** Privileged worker for image apps. Not done: Compose v2, BuildKit builds, events beyond ingress, stats, terminal |
| 3. Pingora proxy | **Done for HTTP.** Not done: rate and connection limits, custom error pages, IP allow and deny lists |
| 4. HTTPS and certificates | **Not started** |
| 5. Control plane | **Done for the vertical slice.** Not done: 2FA, project-level permissions, teams UI, OpenAPI |
| 6. Dashboard | **Partial.** SSR pages work with real data. Not done: WASM hydration, live WebSocket logs, terminal, monitoring charts |
| 7. Deployment engine | **Partial.** Image deploys with zero-downtime switching and rollback. Not done: Git, Dockerfile and Compose apps, GHCR credentials UI, webhooks |
| 8. Databases and backup | **Not started** |
| 9. Multi-server | **Not started** |
| 10. Installation and distribution | **Mostly done.** Native installer, Compose install, CI and release workflows. Not done: `update`, `rollback`, `backup`, `restore`, `uninstall` commands |
| 11. Security and optimization | **Ongoing.** Benchmarks below |

## Implemented and verified

**Installation**
- `ambideploy install` (Rust) was verified on a fresh Ubuntu 24.04 arm64 VM:
  - installed Docker Engine from the official repository
  - created users, secrets and systemd units
  - started all three services and passed `ambideploy doctor`
- Re-running the installer is idempotent: it keeps config and secrets and
  restarts the services.
- The README one-liner (download, `sha256sum -c`, extract, install) was
  verified against a local mirror of the release layout.
- The Linux binary runs on Ubuntu 22.04, Ubuntu 24.04 and Debian 12.
- Docker Compose install (`compose.yml`) was verified on OrbStack:
  - setup token, deployment and routing through the bridged proxy
  - the proxy is re-attached to project networks after it is recreated

**Proxy (Pingora 0.9.1)**
- Host routing: exact and single-label wildcard hosts, IDNA, longest-prefix
  paths.
- Routing table: atomic ArcSwap swaps, versioned snapshots, last known good
  table on invalid updates, and a cache file that lets the proxy serve before
  core is up.
- Load balancing and health:
  - weighted round-robin
  - passive and active health checks, with retry on connect failure
  - controlled 503 when no upstream is healthy, 404 for unknown hosts
- Request handling:
  - forwarded-header sanitization with trusted proxies
  - hop-by-hop header stripping and body size limits
  - WebSocket and streaming pass-through
  - maintenance mode
- Request smuggling regression tests.
- Prometheus metrics, and `/status` on an authenticated admin socket.

**Control plane**
- REST API under `/api/v1`:
  - auth: login, logout, me, tokens
  - projects and applications (CRUD), env vars, domains
  - deployments, with logs, cancel and rollback
  - containers and container logs
  - proxy: routes, status, reload
  - system, metrics, audit
- Sessions, CSRF tokens and an origin guard; API tokens; roles owner, admin,
  developer and viewer; login rate limiting; audit log.
- One-time setup token for the first administrator.
- Environment variables encrypted with AES-256-GCM.

**Deployment engine**
- A durable SQLite job queue with per-application locks and bounded
  concurrency.
- Stages, timeouts, cancellation, crash recovery and retry with backoff.
- Image digests are recorded.
- Zero-downtime switching: health check, then route publish, proxy
  confirmation and drain.
- Automatic restore on failure after the switch; manual rollback.

**Dashboard (Leptos SSR)**
- Pages: login, setup, overview (live system metrics), projects, applications
  (with env, domains and deployments), deployment detail with auto-refreshing
  logs, containers, proxy (routes and upstream health), domains, audit.

**CLI commands**
- Services: `install`, `serve`, `dev`, `setup-token`, `status`, `start`,
  `stop`, `restart`, `logs`, `doctor`, `version`.
- Applications: `app list`, `app deploy`, `app rollback`, `app deployments`,
  `app logs`.
- Proxy: `proxy status`, `proxy routes`, `proxy reload`, `proxy validate`.

## Pending (not implemented)

**HTTPS and certificates**
- HTTPS listener and dynamic SNI.
- ACME (instant-acme) with HTTP-01 and DNS-01 challenges, Cloudflare DNS and
  wildcard certificates.
- Renewal and custom certificate upload.
- HTTP→HTTPS redirect. The API rejects it until HTTPS exists.

**Deployment sources and settings**
- Git repositories (git2), Dockerfile builds (BuildKit) and Docker Compose
  applications.
- Private registry credentials in the UI.
- GitHub and GitLab webhooks with signature verification and replay
  protection.
- Volumes and persistent storage settings.

**Proxy**
- Rate limiting, connection limits, custom error pages, IP allow and deny
  lists.

**Other features**
- Database provisioning, backup and restore (S3), scheduled backups.
- Multi-server agent: mTLS, enrollment, remote Docker.
- Commands: `update`, `rollback`, `backup`, `restore` and `uninstall`.
  Manual steps are in [INSTALL.md](INSTALL.md).
- Two-factor authentication, project-level permissions, teams.
- OpenAPI document; WebSocket endpoints for live logs, terminal and metrics.
- Monitoring history and alerts, Docker stats and event-driven container
  reconciliation (for example, container IP changes).

**Release pipeline**
- The release workflow and the CI workflow have not run on GitHub yet: no
  remote exists. The packaging steps were reproduced locally.

## Tests

`AMBIDEPLOY_DOCKER_TESTS=1 cargo test --workspace` passes all 70 tests, and
fmt, clippy (`-D warnings`), `cargo audit` and `cargo deny check` also pass
(2026-12-07):

| Suite | Tests |
|---|---|
| core (routing, domains, config, models) | 21 |
| proxy unit / end-to-end (Pingora against real backends) | 4 / 17 |
| api unit (flash cookie) / integration (auth, CSRF, roles, validation, XSS, setup token) | 1 / 9 |
| database | 6 |
| security | 6 |
| dashboard | 3 |
| worker unit / Docker integration (real Engine, labelled resources only) | 1 / 1 |
| cli (systemd units) | 1 |

`cargo audit`: no vulnerabilities; five unmaintained transitive crates (see
[SECURITY.md](SECURITY.md)).

## Benchmarks

All numbers were measured on 2026-12-07. They are measurements on one machine,
not guarantees.

**Build and artifacts**

| Metric | Value |
|---|---|
| Release build (macOS arm64, thin LTO, cold) | 1 min 27 s |
| Binary size, macOS arm64 (stripped) | 17.7 MB |
| Binary size, Linux arm64 (stripped) | 18.6 MB |
| Release tarball, Linux arm64 | 8.4 MB |
| Container image | Debian bookworm-slim base + 18.6 MB binary layer + 10.2 MB ca-certificates layer |

**Idle memory (RSS)**

| Environment | core | worker | proxy | total |
|---|---|---|---|---|
| Native, Ubuntu 24.04 arm64 VM (systemd) | 12.4 MB | 8.6 MB | 10.1 MB | **31.1 MB** |
| macOS arm64, `ambideploy dev` | 12.5 MB | 9.3 MB | 16.0 MB | 37.8 MB |
| Docker Compose (`docker stats`, cgroup memory) | 23.1 MiB | 2.1 MiB | 3.0 MiB | — |

Idle CPU was 0.0–0.3 % per service. The Compose figures use cgroup accounting
and are not directly comparable with RSS.

**Proxy throughput**

Measured on macOS arm64 with OrbStack (Docker 29.8.2) and `oha`: 50
connections for 15 s against `traefik/whoami:v1.10.3`. The proxy ran with 2
worker threads.

| Path | req/s | p50 | p95 | p99 | errors |
|---|---|---|---|---|---|
| Through Pingora, 2 replicas | 13,645 | 3.17 ms | 7.81 ms | 11.51 ms | 0 |
| Direct to 1 replica (baseline) | 10,792 | 3.59 ms | 11.02 ms | 16.07 ms | 0 |

The two rows are not equivalent setups (2 replicas against 1). The comparison
shows only that the proxy is not the bottleneck at this load. Proxy RSS after
the run was 17.3 MB.

**Zero-downtime redeploys**

| Run | Result |
|---|---|
| macOS dev, 20 connections for 20 s, redeploy started at second 3 | 287,234 responses, all 200 (19 requests cut off by oha's deadline) |
| Ubuntu VM native, 10 req/s during a redeploy | 400 of 400 returned 200 |
| Deployment duration (image cached, 2 replicas) | 6 s to `SUCCESS` for a first deploy; 33 s for a redeploy, including the 30 s drain |

## Decisions log

- 2026-12-07: One multi-call binary. The user requested a single-command VPS
  install, so `ambideploy install` copies itself into place.
- 2026-12-07: In Compose installs the proxy sits on a bridge network and is
  attached to project networks by the worker, and core uses the host network.
  This keeps applications away from the control plane.
- 2026-12-07: `/run/ambideploy` is setgid (2770). Without it, sockets took
  each service's primary group, and core and the proxy could not connect to
  each other. Found during the VM install test.
- 2026-12-07: The API rejects `redirect_https` until HTTPS is implemented, so
  the setting can't break sites.
- 2026-12-07: Release binaries are built on Ubuntu 22.04 runners (the oldest
  supported glibc). The release image packages those binaries instead of
  compiling under QEMU.
