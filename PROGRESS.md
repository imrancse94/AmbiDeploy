# Progress

Status of AmbiDeploy against the phases in [CLAUDE.md](CLAUDE.md). This file
is updated at every checkpoint. **Nothing is listed as done unless it is
implemented and was exercised by tests or by a recorded manual run.**

Last updated: 2026-12-09 (dashboard updates, Compose networks), version 0.2.2.

## Phase status

| Phase | Status |
|---|---|
| 1. Foundation | **Done.** Workspace, schema, migrations, security primitives |
| 2. Docker engine | **Mostly done.** Privileged worker: images, BuildKit builds, Compose v2, volumes, image pruning. Container log following and shells. Not done: events beyond ingress, stats |
| 3. Pingora proxy | **Done.** Including rate and connection limits, in-flight limits, custom error pages, IP allow and deny lists, header rules. Not done: gRPC (HTTP/2 upstreams) |
| 4. HTTPS and certificates | **Done, except a run against a real CA.** HTTPS listener, dynamic SNI, hot replacement, ACME HTTP-01/DNS-01 (Cloudflare), renewal, uploads, redirects. The ACME order flow has not yet run against Pebble or Let's Encrypt staging (see Pending) |
| 5. Control plane | **Done for the vertical slice.** Two-factor authentication (TOTP, recovery codes, CLI reset). User management, API tokens, project-level permissions, OpenAPI (requests only), WebSocket deployment, container log and monitoring streams, administrator terminal, notifications (webhook, Slack, Discord, Telegram). Not done: teams, email |
| 6. Dashboard | **Partial.** SSR pages work with real data. Not done: WASM hydration, live WebSocket logs, terminal, monitoring charts |
| 7. Deployment engine | **Done.** Image, Git (Dockerfile), pasted Dockerfile and Compose sources; registry and Git credentials; volumes; GitHub, GitLab and CI deploy webhooks; zero-downtime switching and rollback. Not done: GitHub App integration, branch and commit browsing in the UI, buildpacks (no Dockerfile) |
| 8. Databases and backup | **Done.** PostgreSQL, MySQL, MariaDB, Redis, Valkey, MongoDB; encrypted dumps, schedules, retention, S3-compatible offsite copies, verify, restore with safety backup; control-plane backup and `ambideploy backup`/`restore`. Not done: application volume backups |
| 9. Multi-server | **Steps 1-3.** Per-server Pingora proxy with its own routes and certificates. Agent enrollment, mutual TLS, heartbeat, renewal, revocation, Servers page, image deployment to a server (docs/agents.md). Tested over loopback with a stand-in worker: not between two machines and not against a remote Docker Engine. Not done: remote proxy metrics, SSH provisioning, server groups, agent updates |
| 10. Installation and distribution | **Done.** Native installer, Compose install, CI and release workflows, signed `update`, `rollback`, `uninstall`. Not done: a published release (workflows have not run) |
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
- Hardening ([docs/proxy.md](docs/proxy.md)):
  - connection deny list and per-address connection rate, enforced on
    accept, before TLS
  - in-flight request limit per client
  - per-route and default request rates: token buckets, 429 with
    `Retry-After`, IPv6 counted per /64, bounded memory
  - per-route IP allow and deny rules
  - request and response header rules (proxy-owned headers refused)
  - client read and write timeouts
  - custom error pages
  - client address from trusted proxies (right-most untrusted
    `X-Forwarded-For` entry)
  - settings from the dashboard (domain settings page) and
    `PATCH /api/v1/domains/{id}`
  - Compose environment overrides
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

**Databases and backups (Phase 8)**
- Managed databases:
  - PostgreSQL, MySQL, MariaDB, Redis, Valkey and MongoDB from fixed
    per-engine specifications
  - generated, encrypted credentials; health checks
  - private project network; external port only by an administrator
  - limits, version changes (container re-created, volume kept)
  - start, stop, delete with optional purge
  - re-creation of missing containers at startup
- Backups:
  - each engine's own dump tool, streamed from the worker in framed form
  - gzip for SQL dumps, encrypted with AES-256-GCM STREAM (per-file key
    from the master key)
  - written atomically, SHA-256 recorded
  - manual and scheduled; retention per database
- Offsite copies to S3-compatible storage:
  - presigned SigV4, single PUT or multipart
  - credentials checked with a probe object
  - missing local files fetched back for verify and restore
- Verify decrypts the whole file. Restore (administrators) verifies first
  and takes a `pre_restore` safety backup. Download of the encrypted file.
- Control-plane backups:
  - `VACUUM INTO` snapshot plus configuration
  - from the dashboard, on a schedule, or with `ambideploy backup`
  - portable passphrase backups (Argon2id) that include the master key
  - `ambideploy restore` with `--dry-run`, refused while core runs; keeps
    the replaced database and key
- Dashboard: Databases (list, create, detail with connection details,
  settings, backups, danger zone) and Backups (control plane, all database
  backups, offsite storage, schedule).
- Worker Docker test, for every engine (`AMBIDEPLOY_DB_TEST_ENGINES=all`):
  - create and wait healthy
  - write, dump, change, restore, check
  - re-create with the volume kept
  - truncated dumps refused (PostgreSQL, MongoDB)
  - stopped databases cannot be dumped
  - purge
- API Docker test (PostgreSQL), through the REST API:
  - connection details and RBAC
  - backup with an offsite copy
  - encrypted at rest
  - verify, restore with a safety backup
  - retention locally and offsite
  - tamper detection
  - recovery from the offsite copy
  - control-plane archive
  - purge
- CLI test: backup and restore with the master key and with a passphrase
  onto a "new server" (different master key); refused while core listens.
- Not run here:
  - against real S3 providers (AWS, R2, B2, MinIO): an in-process
    S3-compatible server is used instead
  - the Docker Compose variant of `ambideploy restore`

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
  logs, containers, proxy (routes and upstream health), domains, databases,
  backups, registries, audit.

**CLI commands**
- Lifecycle: `update`, `rollback`, `uninstall` ([docs/updating.md](docs/updating.md)).
  Tested in a disposable Ubuntu 24.04 arm64 VM with locally signed releases
  (24 checks): signature, checksum and version refusals; update; automatic
  rollback of a broken release; manual rollback; uninstall keeping data;
  reinstall; purge leaving unrelated containers alone.
- Backups: `backup` (`--passphrase-file` for portable backups), `restore`
  (`--dry-run`).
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
- A proxy-wide cap on open connections (Pingora 0.9 has no connection-close
  hook) and a total timeout for reading request headers. See
  [docs/proxy.md](docs/proxy.md#limitations).

**Backups**
- Application volume backups (only managed databases and the control plane
  are backed up).
- Automated major-version upgrades of databases.

**Other features**
- Multi-server: remote proxy metrics, non-image sources, remote logs, SSH provisioning.
- `update` on AMD64 and with applications running; socket-handover proxy upgrade;
  Docker Compose update automation.
- Teams (permissions are per project and per user).
- Response schemas in the OpenAPI document; a terminal screen in the
  dashboard or CLI; live updates in the dashboard
  beyond the deployment page's auto-refresh (needs WASM).
- Monitoring history and alerts, Docker stats and event-driven container
  reconciliation (for example, container IP changes).

**Release pipeline**
- The release workflow and the CI workflow have not run on GitHub yet (the
  repository is private and no run was triggered). The packaging steps were
  reproduced locally.

## Tests

`AMBIDEPLOY_DOCKER_TESTS=1 AMBIDEPLOY_NETWORK_TESTS=1 cargo test --workspace`
passes all 182 tests, and fmt, clippy (`-D warnings`), `cargo audit` and
`cargo deny check` also pass (2026-12-08). With `AMBIDEPLOY_DB_TEST_ENGINES=all`,
the database test covers all six engines (last run for Phase 8).

| Suite | Tests |
|---|---|
| core (routing, route policy, networks, domains, config, TLS types, models, Git/Compose validation, database engines, frames) | 41 |
| proxy unit (limiters, client resolution, error pages) | 10 |
| proxy end-to-end (Pingora against real backends, real TLS handshakes, HTTP/2, IP rules, rate limits, header rules) | 27 |
| proxy end-to-end limits / deny list (in-flight, connection rate, custom pages; refusal before TLS) | 1 / 1 |
| api unit / integration auth / TLS / sources and webhooks / domain settings | 12 / 9 / 4 / 6 / 1 |
| api engine against real Docker (Dockerfile app, Compose app, log following and terminal) | 3 |
| api databases and backups against real Docker / S3 client / dashboard pages | 1 / 1 / 1 |
| acme (directories; Cloudflare client against a local mock API) | 3 |
| api two-factor (enrollment, sign-in, replay, recovery codes, rate limit) | 2 |
| api tokens (scope, revocation, no token-minted tokens, dashboard) | 2 |
| api users (who manages whom, disable, password reset and change) | 2 |
| api project permissions (every project resource and page, domain and credential misuse) | 2 |
| api WebSocket streams (authorization, origin, revocation, limits) / OpenAPI matches router | 2 / 1 |
| api notifications (permissions, URL rules, once-only delivery, signature, retry, page) | 3 |
| api agents (join once, heartbeat, renewal, revocation, foreign certificates, deploy through an agent, allow list; real proxy fed by the agent relay, certificate isolation) | 4 |
| api HTTPS dashboard (self-signed listener, secure cookie) | 1 |
| database | 8 |
| security (certificate parsing, backup file format, TOTP) | 15 |
| dashboard | 3 |
| worker unit / Docker integration / database engines (real Engine, labelled resources only) | 2 / 4 / 1 |
| cli (systemd units, control-plane backup and restore, release signing and verification, uninstall plan, 2FA reset) | 8 |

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
- 2026-12-07 (proxy hardening): Connection limits run as a Pingora
  connection filter (`connection_filter` feature), before TLS, so refused
  clients cost no handshake. Pingora 0.9 has no close hook, so connections
  are rate-limited when they open, and the per-client concurrency limit
  counts in-flight requests instead of open connections.
- 2026-12-07 (proxy hardening): Per-domain policy is one JSON column
  (`domains.policy`) holding the same `RoutePolicy` type that the proxy
  validates, rather than a column per setting. Empty policy fields are left
  out of route snapshots, so existing snapshots and versions did not change.
- 2026-12-07 (proxy hardening): Limiter memory is bounded per shard, with
  eviction when full, rather than unbounded maps or a background sweeper.
  Under address spraying, forgetting a client is better than exhausting
  memory.
- 2026-12-07 (Phase 8): Backup files use the STREAM construction from the
  `aead` crate (AES-256-GCM, 64 KiB records, last-record flag in the nonce)
  rather than one AEAD call per file. This lets dumps stream without being
  buffered in memory while still detecting truncation and reordering. Keys
  are derived per file (HKDF-SHA256 from the master key, random salt), so
  nonces never repeat across files.
- 2026-12-07 (Phase 8): Dumps run inside the database container with
  `docker exec` and stream to core through the worker in length-prefixed
  frames, ending with an explicit success frame. Plain HTTP streaming
  cannot report a tool's exit status after the body has started.
- 2026-12-07 (Phase 8): Core, not the worker, encrypts and stores backups.
  The privileged worker never holds backup keys, and core already holds
  the master key and the backups directory.
- 2026-12-07 (Phase 8): Redis and Valkey restores install the RDB file as
  the base of a fresh multi-part AOF (manifest written by the container
  entrypoint on start). With `appendonly yes`, Redis 7 ignores `dump.rdb`
  when no AOF exists, so copying the RDB file alone silently restores
  nothing. This was found by the Docker test. Hence the minimum of Redis
  and Valkey 7.
- 2026-12-07 (Phase 8): S3 via `rusty-s3` (sans-IO SigV4 presigning) and the
  existing hyper-rustls client, instead of the AWS SDK (a large dependency
  tree) or a second HTTP/TLS stack.
- 2026-12-07 (Phase 8): Control-plane restore is a CLI operation on a
  stopped control plane. Replacing the SQLite file under a running core is
  unsafe, so the dashboard only creates these backups.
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

## One-command install (2026-12-08)

The installer now serves the dashboard on HTTPS :8443, creates the `admin`
owner with a random password and prints both. Verified on a fresh Ubuntu
24.04 arm64 VM with a locally built binary: install, HTTPS login from the
host with the printed password, and a second run keeping the account.
Release `v0.1.0` is published; the README's download command was then run on
a fresh arm64 VM (checksum verified, install, HTTPS login). **Not verified:**
AMD64 install, `--domain`, and `ambideploy update` from this release.

Release `v0.2.0` (2026-12-08): on a fresh arm64 Ubuntu 24.04 VM, `v0.1.0` was
installed from GitHub, then `update --version v0.2.0`, `rollback` and `update`
again all succeeded with the three services active. This is the first update
test against published releases. AMD64 and updating an installation with
applications running were not tested.


`install.sh` bootstrap (2026-12-09): `curl -fsSL .../main/install.sh | sudo sh`
downloads the latest release tarball, checks it against `checksums.sha256` and
runs `ambideploy install --install-docker` (stdin from `/dev/null`, since the
script itself arrives on stdin). It holds no installation logic. Verified on a
fresh arm64 Ubuntu 24.04 VM against the published `v0.2.0` (as a sudo user,
then again piped with `AMBIDEPLOY_VERSION`), and the dashboard answered at
`https://<vm>.orb.local:8443`. Plain Docker containers have no systemd; the
installer's error now points to a VM or the Compose installation. A Bengali
setup guide is in [docs/setup-bn.md](docs/setup-bn.md).

Small servers (2026-12-09): the installer now accepts 512 MB of RAM (440 MiB
reported) and 3 GiB free disk, or 2 GiB with `--lite`, which installs only
docker-ce, docker-ce-cli and containerd.io without recommended packages (no
Buildx, Compose, Git or rootless extras). Measured on two idle Ubuntu 24.04
arm64 VMs (release build, no applications): core 16–20 MB, worker 12.5 MB,
proxy 11–13 MB; dockerd about 90 MB and containerd 26–44 MB in both modes.
Docker packages take about 230 MB on disk with `--lite` and 355 MB without.
`--lite` saves disk, not memory. Not tried on a real 512 MB server. Needs a
release after v0.2.0: the published binary does not know `--lite`.

Release `v0.2.1` (2026-12-09): all release jobs passed and the nine assets are
published. The arm64 tarball matches `checksums.sha256` and its binary
contains `--lite` and the new memory check. A fresh-VM install of this release
was not completed: OrbStack stopped creating machines during the test. The
`--lite` install itself was tested earlier the same day with a local release
build. The CI audit job had started failing because serde 1.0.229 was yanked;
it was updated to 1.0.230.

`install.sh` on servers with `/tmp` mounted `noexec` (2026-12-09, reported
from a real VPS): the script stopped with "the release archive has no
ambideploy binary", because `test -x` fails on a noexec mount. It now runs
the binary from the first of `$TMP`, `/var/tmp`, `/root`, `/opt` where it
executes, and removes that copy afterwards. Reproduced and fixed on an Ubuntu
24.04 arm64 VM with a noexec tmpfs on `/tmp` (published v0.2.1 binary; then
piped again with `--lite`, dashboard answering).

Compose `networks` (2026-12-09, reported from a real deployment): files with
top-level `networks` were refused. Plain local bridge networks and service
network lists are now accepted and collapse into the project network;
`aliases` are kept on it. `external`, `name`, other drivers, `ipam`, fixed
addresses and `links` are still refused. Unit tests plus the worker's Docker
Compose test (now with two networks and an alias, checked with
`docker inspect`). Needs a release after v0.2.1.

Updates from the dashboard (2026-12-09): core checks GitHub twice a day
(`crates/api/src/updates.rs`), administrators see a notice on every page and
an **Updates** page (install now, automatic updates, check now, last result),
with API routes under `/api/v1/system/update`. Core writes a version to
`data/update/request`; root units `ambideploy-update.{path,service}` run
`ambideploy update --from-request` (`crates/core/src/selfupdate.rs`,
`crates/cli/src/update.rs`), which writes `update/status.json`. Units are
installed by `install`, refreshed by the new binary after each `update`
(`--refresh-units`), removed by `uninstall`. Verified on a fresh arm64 VM:
a build reporting 0.2.0 found the real v0.2.1 on GitHub, the request ran the
signed update, status `succeeded`, all services active. The first run of
that test rolled back correctly because the test build had written a new
`[update] check` key that v0.2.1 rejects; the key is now written only when
false. Automatic updates and the Compose notice were tested only through the
API test, not on a VM.

Git clone errors (2026-12-09, reported from a real VPS: "could not read
Username for 'https://github.com'"): the deployment log now says which Git
credential is used (or none), and a failed clone ends with what to check
(missing credential for a private repository, wrong URL or branch, token
scope, deploy key). Tested against GitHub with a missing repository.

Compose variables (2026-12-09, reported from a real deployment: "invalid
image reference '${IMAGE_NAME}:${IMAGE_TAG}'"): `${NAME}` and its default,
error and alternate forms are substituted from the application's variables
over the repository's `.env` before validation, and the rewritten file
escapes `$` so Compose does not substitute again. Unset variables are named
in the error. Unit tests plus the worker's Docker Compose test (image and
environment from variables, `$$`). The `.env` lookup in a cloned repository
is not covered by an automated test.
