# Progress

Status of AmbiDeploy against the phases in [CLAUDE.md](CLAUDE.md). This file
is updated at every checkpoint. **Nothing is listed as done unless it is
implemented and was exercised by tests or by a recorded manual run.**

Last updated: 2026-12-07 (Phase 7: deployment sources), version 0.1.0 (unreleased).

## Phase status

| Phase | Status |
|---|---|
| 1. Foundation | **Done.** Workspace, schema, migrations, security primitives |
| 2. Docker engine | **Mostly done.** Privileged worker: images, BuildKit builds, Compose v2, volumes, image pruning. Not done: events beyond ingress, stats, terminal |
| 3. Pingora proxy | **Done for HTTP.** Not done: rate and connection limits, custom error pages, IP allow and deny lists |
| 4. HTTPS and certificates | **Done, except a run against a real CA.** HTTPS listener, dynamic SNI, hot replacement, ACME HTTP-01/DNS-01 (Cloudflare), renewal, uploads, redirects. The ACME order flow has not yet run against Pebble or Let's Encrypt staging (see Pending) |
| 5. Control plane | **Done for the vertical slice.** Not done: 2FA, project-level permissions, teams UI, OpenAPI |
| 6. Dashboard | **Partial.** SSR pages work with real data. Not done: WASM hydration, live WebSocket logs, terminal, monitoring charts |
| 7. Deployment engine | **Done.** Image, Git (Dockerfile), pasted Dockerfile and Compose sources; registry and Git credentials; volumes; GitHub, GitLab and CI deploy webhooks; zero-downtime switching and rollback. Not done: GitHub App integration, branch and commit browsing in the UI, buildpacks (no Dockerfile) |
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

**HTTPS and certificates (Phase 4)**
- HTTPS listener on Pingora with rustls (ring), TLS 1.2/1.3, HTTP/2 via ALPN.
- Dynamic SNI: a rustls `ResolvesServerCert` backed by an `ArcSwap` map
  (exact and one-label wildcard names). Unknown or missing SNI fails the
  handshake; no other site's certificate is ever served.
- Hot replacement: new handshakes get a replaced certificate immediately,
  without a restart (tested with real TLS clients).
- Certificates live in SQLite with private keys AES-256-GCM encrypted. Core
  pushes them to the proxy over the authenticated route-sync socket
  (`/internal/v1/tls`, long-poll with acknowledgement).
- The proxy caches certificates in `proxy/tls.json` (mode 0600) and serves
  them after a restart while core is down (verified manually).
- ACME manager in core (instant-acme 0.8):
  - one account per directory, credentials encrypted
  - HTTP-01, answered by the proxy only after it confirms the challenge
  - DNS-01 through the Cloudflare API, required for wildcard names
  - serialized issuance, renewal at one third of lifetime (30 days at most)
  - exponential backoff (5 min to 24 h, at least 3 h on CA rate limits)
  - names that cannot get public certificates (`.localhost`, `.local`,
    `.test`, IPs, single labels) are skipped with an explanation
  - certificates are not re-issued while fresh; a covering upload stops ACME
    for that name
- Custom certificate upload (chain and key validated, key must match, not
  expired). Expired certificates are never served.
- HTTP→HTTPS 308 redirect, applied only while a certificate for the host is
  being served, so a pending first issuance does not break the site. ACME
  paths are never redirected.
- API: `GET/POST /certificates`, `DELETE /certificates/{id}`,
  `GET /certificates/status`, `POST /certificates/renew`,
  `GET/PUT /certificates/settings`, `PATCH /domains/{id}`.
- Dashboard: an SSL Certificates page (status, errors, upload, renew, ACME
  settings) and HTTPS and redirect controls on domains.
- CLI: `ssl list`, `ssl status`, `ssl renew [domain]`, `ssl inspect <domain>`.
- Proxy metrics: certificates served, handshakes, unknown-SNI refusals,
  rejected certificates.
- Manual check on the dev stack: before upload HTTP served and the handshake
  was refused; after upload HTTPS was served over HTTP/2 with a verified
  chain, HTTP returned 308, and unknown names were refused.

**Deployment sources and webhooks (Phase 7)**
- Source types `image`, `git`, `dockerfile` (pasted) and `compose` (from a
  repository or pasted), validated on save and again in the worker.
- Git:
  - `git clone` in the worker, shallow, or pinned to a commit
  - token (HTTPS) and SSH deploy-key credentials
  - SSH host keys verified, with GitHub and GitLab built in
  - transport, hook and credential-helper hardening; SSRF and path checks
- BuildKit builds via `docker build`:
  - build arguments, redacted in logs
  - private base images through registry logins
  - live build log streamed into the deployment log
  - cancellation and timeout kill the build
- Compose applications:
  - allowlist validation (no privileged mode, host namespaces, ports, bind
    mounts, …)
  - rewrite onto the project network with ownership labels and the app's
    environment
  - `docker compose up --wait`; only changed services are recreated
  - the routed service is health-checked and switched in the proxy
- Registry logins and Git credentials, encrypted and admin-only (API and
  Registries page). Image applications pull with their registry login.
- Named volumes per application, labelled, kept on deletion.
- Built images are pruned after each success. The last five successful
  builds are kept, and rollbacks reuse them without rebuilding.
- Webhooks, each with a per-app secret and replay protection:
  - GitHub (HMAC)
  - GitLab (token)
  - signed CI deploy hook for prebuilt images (timestamped HMAC, same image
    repository only)
- Public webhook route: with `--domain`, the proxy serves only
  `/api/v1/webhooks` of the control plane (optionally the whole dashboard),
  with an automatic certificate.
- Worker Docker tests:
  - BuildKit build from a pasted Dockerfile, including a failing build, path
    traversal refusal and image pruning
  - Compose stack: routing, app environment, unchanged service not
    recreated, docker.sock mount refused
- Network test: a real Git clone from GitHub, plain and pinned to a commit.
- Engine tests against Docker:
  - Dockerfile app with two replicas, a volume and environment; redeploy;
    rollback without rebuild; delete keeps the volume
  - Compose app routed through the proxy configuration, unchanged service
    kept on redeploy
- Not run here: deploying a third-party GitHub repository end to end on the
  dev stack. That manual run was blocked by this environment's permission
  policy. The clone and build halves are covered separately by the tests
  above.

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
- Certificates: `ssl list`, `ssl status`, `ssl renew`, `ssl inspect`.
- Services: `install`, `serve`, `dev`, `setup-token`, `status`, `start`,
  `stop`, `restart`, `logs`, `doctor`, `version`.
- Applications: `app list`, `app deploy`, `app rollback`, `app deployments`,
  `app logs`.
- Proxy: `proxy status`, `proxy routes`, `proxy reload`, `proxy validate`.

## Pending (not implemented)

**HTTPS and certificates**
- **An ACME run against a real CA.** The order flow (instant-acme) is
  written but has not yet issued a certificate from Pebble or Let's Encrypt
  staging. Running the Pebble containers was blocked in the development
  environment, and staging needs a public domain pointed at a test server.
  Until that run passes, treat automatic issuance as unverified.
- TLS-ALPN-01, DNS providers other than Cloudflare, OCSP stapling, ACME
  renewal information (ARI), HSTS settings.
- Post-quantum key exchange: rustls is used with ring, matching Pingora 0.9.
- gRPC: upstream connections are HTTP/1.1, so gRPC (HTTP/2 upstream) is not
  proxied.

**Deployment sources**
- GitHub App integration (installation tokens, repository picker); branch
  and commit browsing in the dashboard.
- Builds without a Dockerfile (buildpacks or Nixpacks-style detection).
- A public route to the control plane in Docker Compose installs.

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

`AMBIDEPLOY_DOCKER_TESTS=1 AMBIDEPLOY_NETWORK_TESTS=1 cargo test --workspace`
passes all 116 tests, and fmt, clippy (`-D warnings`), `cargo audit` and
`cargo deny check` also pass (2026-12-07):

| Suite | Tests |
|---|---|
| core (routing, domains, config, TLS types, models, Git/Compose validation) | 30 |
| proxy unit / end-to-end (Pingora against real backends, real TLS handshakes, HTTP/2) | 5 / 24 |
| api unit / integration auth / TLS / sources and webhooks | 6 / 9 / 4 / 6 |
| api engine against real Docker (Dockerfile app, Compose app) | 2 |
| acme (directories; Cloudflare client against a local mock API) | 3 |
| database | 7 |
| security (incl. certificate parsing) | 10 |
| dashboard | 3 |
| worker unit / Docker integration (real Engine, labelled resources only) | 2 / 4 |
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
| Binary size, macOS arm64 (stripped) | 20.5 MB after Phase 4 (17.7 MB before: ACME client, Cloudflare client and certificate parsing add 2.8 MB) |
| Binary size, Linux arm64 (stripped) | 18.6 MB (before Phase 4; not re-measured) |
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
- 2026-12-07 (superseded in Phase 4): The API rejects `redirect_https` until HTTPS is implemented, so
  the setting can't break sites.
- 2026-12-07: Release binaries are built on Ubuntu 22.04 runners (the oldest
  supported glibc). The release image packages those binaries instead of
  compiling under QEMU.
- 2026-12-07 (Phase 4): ACME runs in core, not in the proxy. Core already
  holds the database and master key. The proxy receives certificates and
  challenge answers over the existing authenticated socket, so it never needs
  outbound Internet access or database access.
- 2026-12-07: HTTP-01 challenges are declared ready only after the proxy
  acknowledges the TLS generation that contains them. This avoids failed
  validations, which count against Let's Encrypt rate limits.
- 2026-12-07: One certificate per domain name. Simpler locking and failure
  isolation; one broken DNS record never blocks other names.
- 2026-12-07: HTTPS is on by default for new domains (`ssl_enabled` defaults
  to true). The redirect stays opt-in and only takes effect once a
  certificate is served.
- 2026-12-07: rustls uses ring, the provider Pingora 0.9 is built with.
  rustls 0.23.48 deprecates ring's provider for lacking post-quantum key
  exchange; switching to aws-lc-rs needs Pingora support. The deprecation is
  acknowledged with `#[allow(deprecated)]` in two places.
- 2026-12-07: `ambideploy dev` uses Let's Encrypt staging, so development
  never requests production certificates.
- 2026-12-07 (Phase 7): Git uses the `git` CLI in the worker instead of
  git2. git2 would link libgit2, OpenSSL and libssh2 (C code) into the single
  binary. The CLI gives OpenSSH's strict host-key checking, and its
  transports can be locked down with configuration. Git is a permitted
  external dependency.
- 2026-12-07 (Phase 7): Builds and Compose use the Docker CLI (BuildKit via
  `docker build`, `docker compose`) rather than Bollard's builder. Compose
  has no API, and Bollard's BuildKit support needs a gRPC session stack. The
  CLI is installed with Docker Engine natively, and copied, pinned by digest,
  into the container image.
- 2026-12-07 (Phase 7): Compose deployments do not add a deployment label to
  services, so `docker compose up` recreates only changed services. As a
  result, Compose apps are not zero-downtime and cannot restore old
  containers. This is documented.
- 2026-12-07 (Phase 7): YAML is parsed with `serde-saphyr` (pure Rust,
  panic-free). `serde_yaml` is deprecated, and the rewritten Compose file is
  written as JSON, which Compose accepts.
- 2026-12-07 (Phase 7): The Compose-install worker moved from
  `network_mode: none` to an outbound-only bridge, because Git clones need
  the network. It still publishes nothing.
- 2026-12-07 (Phase 7): `--domain` exposes only `/api/v1/webhooks` of the
  control plane through the proxy. The full dashboard requires
  `core.public_dashboard = true`.
- 2026-12-07: `cargo deny` now allows CDLA-Permissive-2.0 (Mozilla root CA
  data in `webpki-root-certs`, pulled in by the ACME client's verifier).
