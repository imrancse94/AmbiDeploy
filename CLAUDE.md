# AmbiDeploy — Pure Rust Self-Hosted PaaS with Native Pingora Reverse Proxy

## 1. Role and objective

Act as a principal Rust software architect, senior DevOps engineer, systems programmer, UI/UX designer, and security engineer.

Build a complete, production-oriented, open-source, self-hosted PaaS named **AmbiDeploy**, inspired by Coolify, Dokploy, and Railway.

The platform must prioritize:

- Minimal CPU and RAM consumption.
- High performance and concurrency.
- Native Docker management.
- Native Rust reverse proxy powered by Cloudflare Pingora.
- Automatic domain routing and HTTPS.
- Simple installation and maintenance.
- Secure application deployment.
- Single-server and multi-server management.
- Production reliability.

Do not simply generate architecture documents or example code. Implement the actual application, compile it, execute tests, fix errors, and produce installable release artifacts.

## 2. Strict implementation requirements

- Use stable Rust with the Rust 2024 edition.
- All first-party application logic must be written in Rust.
- Backend, frontend, reverse proxy, installer, CLI, deployment engine, monitoring engine, and remote agent must use Rust.
- Do not use Node.js, React, Vue, Angular, PHP, Python, Go, or C++ for first-party application logic.
- Use Leptos SSR and WebAssembly for the frontend.
- Framework-generated JavaScript and WASM glue are permitted.
- CSS, HTML, SQL, TOML, YAML, Dockerfiles, and infrastructure configuration are permitted.
- Docker Engine, Docker Compose, BuildKit, and Git are permitted external dependencies.
- Do not require Traefik, Nginx, Caddy, or HAProxy.
- Pingora must be the default reverse proxy engine.
- Do not require Redis, PostgreSQL, Kubernetes, or external paid services for the control plane.
- Do not implement Docker Engine, cryptography, HTTP parsers, or TLS protocols from scratch.

## 3. Technology stack

| Component | Technology |
|---|---|
| Language | Rust 2024 |
| Backend | Axum |
| Frontend | Leptos SSR + WASM |
| Async runtime | Tokio |
| Reverse proxy | Cloudflare Pingora |
| TLS | Rustls where compatible |
| Automatic SSL | instant-acme |
| Dynamic routing | ArcSwap |
| Docker SDK | Bollard |
| Internal database | SQLite |
| Database library | SQLx |
| Git integration | git2 |
| SSH | russh |
| HTTP client | Reqwest |
| Password hashing | Argon2id |
| Secret encryption | AES-256-GCM |
| CLI and installer | Clap |
| Monitoring | sysinfo |
| Metrics | Prometheus-compatible exporter |
| Logging | tracing |
| Serialization | Serde |
| Build system | Cargo |
| CI/CD | GitHub Actions |
| Container registry | GHCR |

Verify dependency compatibility before implementation. Select compatible stable releases, pin dependencies, and commit Cargo.lock.

## 4. System architecture

Use a modular architecture with separate security boundaries for privileged operations.

Architecture:

```text
Internet
    |
    v
AmbiDeploy Pingora Proxy
    |-- HTTP / HTTPS
    |-- Dynamic SNI
    |-- ACME Certificates
    |-- Load Balancing
    |-- WebSocket Forwarding
    |
    v
Docker Application Networks
    |-- Laravel
    |-- Node.js
    |-- Next.js
    |-- Python
    |-- Rust
    |-- Other Applications

AmbiDeploy Control Plane
    |-- Axum REST API
    |-- Leptos Dashboard
    |-- SQLite + SQLx
    |-- Deployment Scheduler
    |-- Git / GHCR Manager
    |-- Domain Manager
    |-- Certificate Manager
    |-- Monitoring Manager
    |
    v
Privileged Docker Worker
    |-- Bollard
    |-- Docker Compose
    |-- BuildKit
    |
    v
Docker Engine
```

Separate the public proxy, control plane, and privileged Docker worker.

The public reverse proxy must never receive unrestricted Docker socket access.

Use authenticated, narrowly scoped IPC between privileged and unprivileged services.

Avoid unnecessary microservices.

## 5. Cargo workspace structure

```text
ambideploy/
├── Cargo.toml
├── Cargo.lock
├── crates/
│   ├── core/
│   ├── api/
│   ├── dashboard/
│   ├── auth/
│   ├── database/
│   ├── docker/
│   ├── worker/
│   ├── deployment/
│   ├── git/
│   ├── registry/
│   ├── proxy/
│   ├── acme/
│   ├── monitoring/
│   ├── scheduler/
│   ├── backup/
│   ├── security/
│   ├── notifications/
│   ├── agent/
│   ├── installer/
│   └── cli/
├── migrations/
├── assets/
├── templates/
├── infrastructure/
├── packaging/
├── tests/
├── benchmarks/
├── docs/
├── .github/workflows/
├── Dockerfile
├── compose.yml
├── compose.dev.yml
├── README.md
├── INSTALL.md
├── ARCHITECTURE.md
├── SECURITY.md
├── CLAUDE.md
├── PROGRESS.md
└── LICENSE
```

Avoid excessive crate fragmentation. Combine modules where appropriate without compromising security boundaries.

## 6. Native Pingora reverse proxy

Implement a complete reverse proxy engine using Cloudflare Pingora.

Do not use Traefik, Nginx, Caddy, or HAProxy internally.

Required features:

- HTTP reverse proxy.
- HTTPS reverse proxy.
- HTTP-to-HTTPS redirects.
- Dynamic hostname-based routing.
- Path-based routing.
- Multiple domains per application.
- Wildcard domain routing.
- WebSocket forwarding.
- Server-Sent Events.
- HTTP streaming.
- HTTP/2 support where compatible.
- gRPC proxying where supported.
- Upstream connection pooling.
- Configurable connection timeouts.
- Request and response header management.
- Request body size limits.
- Rate limiting.
- Connection limits.
- Graceful shutdown.
- Graceful configuration reload.
- Access logs.
- Error logs.
- Custom error pages.
- Maintenance mode.
- IP allowlists and denylists.
- Trusted proxy configuration.

Use Pingora's existing protocol implementations and proxy lifecycle hooks.

Verify protocol support against the selected Pingora release. Do not claim unsupported features are available.

## 7. Dynamic routing engine

Use SQLite as the persistent source of truth for routes.

Maintain an immutable in-memory routing table using ArcSwap.

The routing hot path must not query SQLite.

Implement:

- Atomic routing table updates.
- Versioned route snapshots.
- Last-known-good configuration.
- Exact hostname matching.
- Explicit wildcard matching.
- Longest-prefix path matching.
- Domain normalization.
- IDNA hostname handling.
- Duplicate domain detection.
- Route conflict detection.
- Route priority.
- Route enable and disable.
- Dynamic upstream replacement.
- Configuration validation before activation.
- Route reconciliation after restart.

Example route configuration:

```json
{
  "domain": "api.example.com",
  "application_id": "app-123",
  "upstreams": [
    {
      "host": "172.20.0.5",
      "port": 3000,
      "weight": 100
    }
  ],
  "ssl_enabled": true,
  "redirect_https": true,
  "websocket_enabled": true,
  "health_check_path": "/health"
}
```

Never accept arbitrary client-provided upstream destinations.

Unknown domains must return a safe default error response.

Existing traffic must continue using the last valid configuration if a routing update fails.

## 8. Automatic SSL certificate management

Implement an ACME certificate manager using instant-acme.

Support:

- Let's Encrypt production environment.
- Let's Encrypt staging environment.
- HTTP-01 challenge.
- DNS-01 challenge.
- Cloudflare DNS API integration.
- Wildcard certificates through DNS-01.
- Custom SSL certificate upload.
- Multiple certificates.
- Dynamic SNI certificate selection.
- Automatic certificate issuance.
- Automatic certificate renewal.
- Certificate expiration monitoring.
- Certificate renewal scheduling.
- ACME rate-limit handling.
- Retry with exponential backoff.
- Certificate issuance locking.
- Secure private-key storage.
- Atomic certificate replacement.
- Certificate recovery after restart.

Use Rustls where supported by the selected Pingora version.

Implement and test dynamic certificate selection and hot replacement. If the selected TLS backend cannot safely support these requirements, document the limitation and select a compatible implementation.

Do not assume Pingora automatically handles ACME.

Do not issue certificates repeatedly on every deployment.

Use staging certificates during automated development and integration tests.

Never disable TLS verification to bypass certificate errors.

## 9. Docker Engine integration

Use Bollard to communicate with Docker Engine through Unix sockets.

Implement:

- Container creation, inspection, start, stop, restart, pause, and removal.
- Docker image pull, build, inspection, and removal.
- Private registry authentication.
- Docker network management.
- Docker volume management.
- Container health checks.
- Container resource limits.
- Container environment variables.
- Real-time container logs.
- Interactive container terminal.
- Docker event subscriptions.
- Docker resource statistics.
- Docker API version negotiation.
- Image pull progress streaming.
- Build progress streaming.
- Docker resource reconciliation.

Use Docker Compose v2 and BuildKit for advanced build and orchestration operations.

Execute subprocesses using validated argument arrays. Never interpolate untrusted values into shell commands.

Only manage AmbiDeploy-owned Docker resources by default.

Apply ownership labels to all managed resources.

Never remove unrelated Docker containers, images, networks, or volumes.

## 10. Docker networking and proxy discovery

Implement automatic discovery of explicitly authorized AmbiDeploy-managed applications.

Support:

- Private Docker networks.
- Per-project network isolation.
- Container lifecycle events.
- Container IP change detection.
- Container health status updates.
- Automatic upstream registration.
- Automatic upstream removal.
- Docker Compose service discovery.
- Multiple application replicas.
- Container replacement reconciliation.

The privileged Docker worker must publish validated container metadata to the control plane and proxy.

The proxy must not access Docker Engine directly.

For containerized installations, connect the proxy to authorized ingress networks.

For native installations, use validated host-reachable upstream endpoints.

Ensure applications remain private unless explicitly exposed.

Do not publish every application port publicly.

## 11. Load balancing

Implement:

- Round-robin.
- Weighted round-robin.
- Least-connections where supported.
- Healthy upstream selection.
- Active health checks.
- Passive health checks.
- Failure detection.
- Connection draining.
- Graceful upstream removal.
- Configurable health-check intervals.
- Configurable failure thresholds.
- Upstream timeout configuration.

Support multiple replicas of the same application.

Do not send traffic to unhealthy upstreams.

If all upstreams are unavailable, return a controlled HTTP 503 response.

## 12. Application deployment

Support:

- Public Git repositories.
- Private Git repositories.
- GitHub repositories.
- GitLab repositories.
- Docker images.
- Dockerfiles.
- Docker Compose.
- Docker Hub.
- Private GHCR images.
- GitLab Container Registry.
- Custom Docker registries.
- Static websites.
- Prebuilt application images.

Support deployment of applications written in Node.js, Next.js, React, PHP, Laravel, Python, Go, Rust, Java, C++, Ruby, and .NET.

These are deployed application workloads, not AmbiDeploy implementation languages.

Provide configurable:

- Build context.
- Dockerfile path.
- Build commands.
- Start commands.
- Build arguments.
- Environment variables.
- Internal application ports.
- Persistent volumes.
- CPU limits.
- Memory limits.
- Health checks.
- Restart policies.
- Replica counts.
- Custom domains.
- Deployment strategies.

## 13. Deployment engine

Implement a durable deployment state machine:

```text
QUEUED
  → PREPARING
  → CLONING
  → BUILDING
  → PULLING
  → STARTING
  → HEALTH_CHECK
  → REGISTERING_UPSTREAM
  → SWITCHING_TRAFFIC
  → DRAINING_OLD_UPSTREAM
  → SUCCESS
```

Support FAILED, CANCELLED, and ROLLED_BACK states.

Skip irrelevant stages based on deployment type.

Implement:

- Persistent SQLite job queue.
- Asynchronous background workers.
- Configurable deployment concurrency.
- Per-application deployment locks.
- Idempotent operations.
- Retry with exponential backoff.
- Crash recovery.
- Deployment cancellation.
- Deployment timeouts.
- Deployment history.
- Real-time deployment logs.
- Immutable image digest tracking.
- Automatic rollback.
- Graceful container replacement.
- Resource cleanup.

Never block HTTP request handlers with long-running deployments.

## 14. Zero-downtime deployment

Integrate Pingora directly with the deployment engine.

Deployment workflow:

1. Pull or build the new application image.
2. Start a new container without removing the previous container.
3. Wait for successful health checks.
4. Register the new upstream.
5. Atomically switch the Pingora routing table.
6. Stop accepting new connections on the previous upstream.
7. Drain existing connections.
8. Stop the old container after the configured drain timeout.
9. Persist the successful deployment state.

If the new deployment fails, keep or restore the previous healthy upstream.

Support:

- Rolling deployment.
- Blue-green deployment.
- Optional canary deployment.
- Weighted traffic switching.
- Manual rollback.
- Automatic rollback.

Document limitations involving stateful applications, shared volumes, database migrations, and long-lived WebSocket connections.

Do not guarantee zero downtime for workloads that cannot run multiple versions concurrently.

## 15. GitHub, GitLab, and GHCR

Implement:

- GitHub App integration.
- GitHub personal access tokens.
- GitLab access tokens.
- SSH deploy keys.
- Repository selection.
- Branch selection.
- Commit history.
- Git push webhooks.
- Webhook signature verification.
- Replay protection.
- Automatic deployment.
- Manual redeployment.
- Private registry credentials.
- GitHub Actions integration.

Provide two deployment modes.

### Build on server

Clone the source repository and build the Docker image using BuildKit.

### Prebuilt image deployment

Build the application using GitHub Actions and publish it to GHCR.

AmbiDeploy receives a verified deployment webhook, pulls the image by digest, starts the container, validates health checks, and switches Pingora traffic.

Do not clone source code or rebuild the application on the VPS in prebuilt image mode.

Make prebuilt image deployment a first-class feature for low-resource servers.

## 16. Internal SQLite database

Use SQLite with SQLx.

Enable:

- WAL mode.
- Foreign keys.
- Busy timeout.
- Prepared statements.
- Database migrations.
- Transactions.
- Appropriate indexes.
- Bounded connection pools.

Serialize or coordinate write-heavy operations to reduce SQLite contention.

Create database tables for:

- Users.
- Teams.
- Roles.
- Sessions.
- API tokens.
- Projects.
- Applications.
- Deployments.
- Deployment jobs.
- Servers.
- Agents.
- Domains.
- Proxy routes.
- Upstreams.
- Route versions.
- Certificates.
- ACME accounts.
- Registries.
- Environment variables.
- Databases.
- Backups.
- Notifications.
- Audit logs.
- Metrics.
- Settings.

Store encrypted secrets using authenticated encryption.

Keep the encryption master key separate from the database.

Use consistent SQLite snapshots for backups.

Default database location:

`/opt/ambideploy/data/ambideploy.db`

Do not require an external database server for AmbiDeploy itself.

## 17. Database provisioning

Allow users to provision databases through Docker.

Support:

- MySQL.
- MariaDB.
- PostgreSQL.
- Redis.
- Valkey.
- MongoDB.

Provide:

- Database version selection.
- Automatic credential generation.
- Persistent volumes.
- Private Docker networks.
- Internal connection strings.
- Optional external access.
- Resource limits.
- Health checks.
- Manual backups.
- Scheduled backups.
- Backup retention.
- Restore operations.

Use database-specific backup tools for consistent database backups.

Never expose database ports publicly by default.

## 18. Leptos web dashboard

Build a modern, premium, responsive dashboard entirely using Rust, Leptos SSR, and WASM.

Support light and dark modes.

Sidebar navigation:

- Overview.
- Projects.
- Applications.
- Deployments.
- Servers.
- Containers.
- Images.
- Networks.
- Volumes.
- Databases.
- Reverse Proxy.
- Domains.
- SSL Certificates.
- Registries.
- Backups.
- Monitoring.
- Notifications.
- Team.
- Settings.

Dashboard overview:

- CPU usage.
- RAM usage.
- Disk usage.
- Network throughput.
- Running applications.
- Running containers.
- Server health.
- Recent deployments.
- Proxy request rate.
- Active connections.
- HTTP error rates.
- Certificate expiration warnings.

Application details:

- Overview.
- Configuration.
- Environment variables.
- Domains.
- Deployment history.
- Live logs.
- Terminal.
- Storage.
- Health checks.
- Resource limits.
- Scaling.
- Danger zone.

Reverse Proxy dashboard:

- Proxy service status.
- Active routes.
- Domain assignments.
- Upstream health.
- SSL certificate status.
- Certificate expiration.
- Requests per second.
- Active connections.
- Response latency.
- HTTP status distribution.
- Load-balancing policies.
- Access logs.
- Error logs.
- Traffic statistics.

Allow administrators to configure routes, redirects, custom headers, health checks, load balancing, certificates, and rate limits.

Use actual backend APIs.

Never use fake statistics or nonfunctional buttons.

## 19. Monitoring engine

Implement native system monitoring using Rust.

Collect:

- CPU utilization.
- RAM usage.
- Swap usage.
- Disk usage.
- Network throughput.
- Server uptime.
- Load average.
- Container CPU usage.
- Container memory usage.
- Container network usage.
- Container health.
- Deployment duration.
- Application availability.
- Proxy request throughput.
- Proxy latency.
- Active proxy connections.
- TLS handshake statistics.
- Upstream errors.
- Certificate expiration.

Use sysinfo, Linux procfs, cgroups, and Docker Stats API.

Implement:

- Real-time WebSocket monitoring.
- Historical metrics.
- Metrics aggregation.
- Configurable sampling intervals.
- Retention policies.
- Resource threshold alerts.
- Prometheus-compatible metrics endpoint.

Keep metrics endpoints private or authenticated.

Avoid aggressive polling and unbounded metrics storage.

## 20. Multi-server management

Implement a lightweight Rust remote agent.

Support:

- Local server management.
- Remote Linux server registration.
- SSH provisioning.
- Secure agent enrollment.
- Mutual TLS.
- Server heartbeat.
- Remote Docker management.
- Remote monitoring.
- Deployment target selection.
- Dedicated build servers.
- Server groups.
- Remote agent updates.
- Per-server Pingora proxy management.
- Secure route synchronization.

Prefer outbound agent connections.

Do not expose unauthenticated Docker TCP endpoints.

Verify SSH host keys.

Use explicit trust establishment during enrollment.

A single control plane may manage multiple servers using SQLite. Do not treat SQLite as a distributed multi-writer database.

## 21. Security architecture

Implement:

- First-time administrator setup.
- Short-lived setup tokens.
- Argon2id password hashing.
- Secure session cookies.
- CSRF protection.
- Two-factor authentication.
- Role-based access control.
- Project-level permissions.
- API token management.
- Login rate limiting.
- Session expiration.
- Audit logs.
- AES-256-GCM secret encryption.
- Secure master-key storage.
- Input validation.
- SQL injection prevention.
- Command injection prevention.
- SSRF protection.
- Path traversal prevention.
- Secret redaction.
- Webhook signature verification.
- Replay protection.
- WebSocket authorization.

Proxy-specific security:

- Host header validation.
- HTTP request smuggling defenses.
- Hop-by-hop header handling.
- Forwarded header sanitization.
- Open proxy prevention.
- Safe upstream validation.
- TLS configuration validation.
- Maximum header sizes.
- Request timeout enforcement.
- Slow-client protection.
- Connection limits.
- Rate limiting.
- Restricted administration endpoints.

Never trust client-provided X-Forwarded-For headers unless received from explicitly configured trusted proxies.

Treat Docker socket access as equivalent to host root access.

Separate privileged Docker operations from the public proxy and web dashboard.

Restrict privileged containers, host filesystem mounts, host networking, and device access to explicitly authorized administrator operations.

Do not claim Docker provides sufficient isolation for hostile multi-tenant workloads.

## 22. Native Rust CLI

Create a native executable named `ambideploy`.

Support:

```bash
ambideploy install
ambideploy start
ambideploy stop
ambideploy restart
ambideploy status
ambideploy logs
ambideploy update
ambideploy rollback
ambideploy backup
ambideploy restore
ambideploy doctor
ambideploy uninstall
ambideploy version
```

Application management:

```bash
ambideploy app list
ambideploy app deploy
ambideploy app restart
ambideploy app stop
ambideploy app logs
ambideploy app rollback
```

Proxy management:

```bash
ambideploy proxy status
ambideploy proxy reload
ambideploy proxy routes
ambideploy proxy validate
ambideploy proxy logs
ambideploy proxy restart
```

Certificate management:

```bash
ambideploy ssl list
ambideploy ssl status
ambideploy ssl renew
ambideploy ssl inspect
```

Implement CLI logic using Clap and Rust.

Require appropriate authentication and authorization for management operations.

## 23. Native Rust installer

Implement all installation logic in Rust.

Do not use Bash, Python, or Node.js as the installer implementation language.

The installer must:

1. Detect Linux distribution and CPU architecture.
2. Validate required privileges.
3. Check available RAM and disk space.
4. Detect existing Docker Engine.
5. Detect Docker Compose and BuildKit.
6. Install missing dependencies from official repositories when authorized.
7. Detect port conflicts on 80, 443, and 8000.
8. Create `/opt/ambideploy`.
9. Create persistent data directories.
10. Generate secure encryption keys.
11. Verify release signatures and checksums.
12. Configure dedicated system users.
13. Configure systemd services.
14. Configure Docker networks.
15. Initialize SQLite.
16. Start the privileged Docker worker.
17. Start the AmbiDeploy control plane.
18. Start the native Pingora reverse proxy.
19. Verify service health.
20. Generate a short-lived administrator setup token.
21. Display the dashboard URL and installation result.

Support:

```bash
ambideploy install --install-docker
ambideploy install --port 8000
ambideploy install --http-port 80 --https-port 443
ambideploy install --domain deploy.example.com
ambideploy install --external-proxy
ambideploy install --dry-run
ambideploy install --non-interactive
ambideploy install --version v0.1.0
```

Pingora must be enabled by default.

External proxy mode is optional for compatibility with existing infrastructure.

Never stop, remove, or overwrite existing reverse proxies without explicit authorization.

Make installation idempotent.

Bind the initial dashboard to localhost by default.

Use minimal privileges for binding ports 80 and 443.

## 24. Docker-based installation

Support running AmbiDeploy itself inside Docker.

Provide:

- Multi-stage Dockerfile.
- Production compose.yml.
- Development compose.dev.yml.
- AMD64 and ARM64 images.
- Persistent SQLite storage.
- Persistent certificate storage.
- Persistent encryption keys.
- Health checks.
- Restart policies.
- Resource limits.
- Separate Pingora proxy service.
- Separate privileged Docker worker.
- Non-root public API service.

Expected service structure:

```text
ambideploy-core
ambideploy-worker
ambideploy-proxy
```

Only the privileged worker may access the Docker socket.

The public proxy and control plane must not mount the Docker socket.

Expose ports 80 and 443 through Pingora.

Bind dashboard port 8000 to localhost initially.

Expected installation:

```bash
docker compose up -d
```

Publish versioned multi-architecture images to GHCR.

## 25. Backup and restore

Implement:

- Control plane backups.
- Consistent SQLite backups.
- Proxy route backups.
- Certificate backups.
- ACME account backups.
- Configuration backups.
- Secure encryption-key backups.
- Application volume backups.
- Database-specific backups.
- Scheduled backups.
- Local backup storage.
- S3-compatible storage.
- Backup encryption.
- Backup retention.
- Integrity verification.
- Restore previews.
- Restore validation.

Document full disaster recovery on a new VPS.

Test restoration before claiming backups are reliable.

## 26. Update and rollback

Implement:

- Versioned releases.
- Signed release manifests.
- Binary checksum verification.
- Docker image digest verification.
- Pre-update backups.
- Database migrations.
- Proxy configuration compatibility.
- Graceful proxy upgrades.
- Health checks.
- Automatic rollback where compatible.
- Previous-version recovery.
- Agent version compatibility.

Support native and Docker-based updates.

Never use mutable latest tags for production releases.

Preserve application containers and data during control plane updates.

Uninstallation must preserve application data and backups unless explicitly requested otherwise.

## 27. Performance optimization

Optimize for VPS environments with limited resources.

Requirements:

- Asynchronous networking.
- Lock-free routing table reads.
- Upstream connection reuse.
- Bounded worker pools.
- Bounded queues.
- Bounded buffers.
- Efficient SQLite queries.
- Event-driven Docker monitoring.
- Streaming request and response bodies.
- Streaming deployment logs.
- Configurable log retention.
- Minimal background polling.
- Configurable deployment concurrency.
- Static asset compression.
- Optimized release binaries.
- Link-time optimization where beneficial.
- No Node.js runtime.
- No mandatory Redis.
- No mandatory PostgreSQL.

Engineering targets:

- Core service idle RSS below 50 MB.
- Pingora proxy idle RSS below 30 MB where practical.
- Complete control plane idle RSS below 150 MB where practical.
- Minimal idle CPU consumption.
- Support light workloads on 1–2 GB RAM VPS environments.
- Optimize for a 4 vCPU and 8 GB RAM VPS running multiple applications.

These are optimization targets, not guaranteed performance claims.

Measure:

- Actual RSS and PSS where available.
- CPU consumption.
- Startup time.
- Binary size.
- Docker image size.
- Requests per second.
- Concurrent connections.
- WebSocket concurrency.
- TLS handshake throughput.
- p50, p95, and p99 latency.
- Route update latency.
- Deployment switching latency.

Report operating system, Docker daemon, application containers, and build process consumption separately.

## 28. REST API

Use `/api/v1` as the API prefix.

Implement endpoints for:

- Authentication.
- Projects.
- Applications.
- Deployments.
- Servers.
- Containers.
- Images.
- Networks.
- Volumes.
- Databases.
- Domains.
- Proxy routes.
- Upstreams.
- Proxy configuration.
- SSL certificates.
- Registries.
- Backups.
- Monitoring.
- Notifications.
- Settings.
- Health checks.

Generate OpenAPI documentation.

Provide authenticated WebSocket endpoints for:

- Deployment logs.
- Container logs.
- Terminal sessions.
- Live monitoring.
- Deployment status.
- Proxy metrics.

Use consistent response formats, pagination, validation, and structured error codes.

## 29. Testing and quality assurance

Implement:

- Rust unit tests.
- Integration tests.
- API tests.
- Authentication and authorization tests.
- Docker integration tests.
- SQLite migration tests.
- Deployment state machine tests.
- Webhook tests.
- Proxy routing tests.
- HTTPS tests.
- ACME staging tests.
- Certificate renewal tests.
- Dynamic SNI tests.
- WebSocket forwarding tests.
- HTTP streaming tests.
- Load-balancing tests.
- Health-check tests.
- Concurrent routing update tests.
- Failed deployment tests.
- Traffic switching tests.
- Rollback tests.
- Host header attack tests.
- SSRF tests.
- Request smuggling regression tests.
- Installer tests.
- Backup and restore tests.
- Update tests.
- Browser integration tests.
- Performance benchmarks.

Run:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo audit
cargo deny check
```

Run separate WASM and Leptos build checks.

Use disposable Docker environments for destructive integration tests.

Do not perform destructive tests against existing production Docker resources.

Never report tests as passed unless actually executed successfully.

## 30. GitHub Actions and release automation

Create workflows for:

- Formatting.
- Linting.
- Unit tests.
- Integration tests.
- Security scanning.
- Dependency auditing.
- AMD64 builds.
- ARM64 builds.
- Leptos WASM builds.
- Pingora proxy builds.
- Docker image builds.
- GHCR publishing.
- Native binary releases.
- Debian package generation.
- SBOM generation.
- Release signing.
- Checksum generation.

Produce release artifacts:

```text
ambideploy-linux-amd64.tar.gz
ambideploy-linux-arm64.tar.gz
ambideploy-linux-amd64.deb
ambideploy-linux-arm64.deb
checksums.sha256
release-manifest.json
release-manifest.sig
```

Package all required binaries, frontend assets, and runtime dependencies.

Users must not need Rust, Cargo, or a compiler on production servers.

## 31. Supported environments

Development:

- macOS Apple Silicon.
- MacBook Air M4 with 16 GB RAM.
- Docker Desktop or Colima.
- Linux development environments.

Production:

- Ubuntu 22.04.
- Ubuntu 24.04.
- Debian 12.
- Linux AMD64.
- Linux ARM64.
- Native systemd installation.
- Docker Compose installation.

Document platform-specific limitations.

## 32. Documentation

Create complete documentation for:

- Local development.
- Native installation.
- Docker installation.
- Pingora reverse proxy architecture.
- Dynamic routing.
- Automatic SSL.
- Cloudflare DNS integration.
- GitHub integration.
- Private GHCR deployment.
- Docker Compose deployment.
- Custom domains.
- Zero-downtime deployment.
- Database provisioning.
- Multi-server management.
- Monitoring.
- Backup and restore.
- Updates.
- Troubleshooting.
- Security.
- Performance benchmarks.
- Uninstallation.

Provide working commands that match the implemented application.

Do not document unimplemented features as available.

## 33. Implementation phases

### Phase 1: Foundation

Create Cargo workspace, architecture documentation, dependency management, SQLite migrations, and build system.

### Phase 2: Docker engine

Implement the privileged Docker worker, Bollard integration, Docker Compose support, and Docker event monitoring.

### Phase 3: Pingora proxy

Implement HTTP reverse proxy, in-memory routing table, dynamic route updates, upstream health checks, and Docker networking integration.

### Phase 4: HTTPS and certificates

Implement TLS, dynamic SNI, ACME certificate issuance, certificate renewal, and HTTP-to-HTTPS redirects.

### Phase 5: Control plane

Implement Axum REST API, authentication, authorization, project management, and application management.

### Phase 6: Dashboard

Implement Leptos SSR dashboard, Docker management, deployment interface, reverse proxy dashboard, and monitoring.

### Phase 7: Deployment engine

Implement Git integration, GHCR, Dockerfile builds, Docker Compose deployments, health checks, traffic switching, and rollback.

### Phase 8: Database and backup

Implement database provisioning, persistent storage, scheduled backups, and restore.

### Phase 9: Multi-server

Implement remote Rust agents, SSH provisioning, mutual TLS, remote Docker management, and per-server Pingora configuration.

### Phase 10: Installation and distribution

Implement native Rust installer, CLI, systemd services, Docker distribution, updates, and GitHub release automation.

### Phase 11: Security and optimization

Perform security review, integration testing, load testing, resource benchmarks, and documentation.

After every phase:

- Compile the project.
- Execute relevant tests.
- Fix errors.
- Update PROGRESS.md.
- Update CLAUDE.md.
- Document architecture decisions.
- Record completed and pending features.
- Record actual benchmark results.
- Commit a coherent working checkpoint.

Do not stop after generating an implementation plan.

If the execution context ends, preserve sufficient progress documentation to resume safely.

## 34. Final acceptance criteria

A user must be able to:

1. Install AmbiDeploy using a native Rust binary.
2. Install AmbiDeploy using Docker Compose.
3. Create an administrator account.
4. Access the Rust-based dashboard.
5. Connect a GitHub repository.
6. Deploy a Dockerfile-based application.
7. Deploy a Docker Compose application.
8. Deploy a private GHCR image.
9. View real-time deployment logs.
10. Configure environment variables.
11. Configure custom domains.
12. Automatically route domains using Pingora.
13. Automatically obtain valid HTTPS certificates.
14. Automatically renew SSL certificates.
15. Forward WebSocket traffic.
16. Configure application replicas and load balancing.
17. Deploy stateless applications with graceful traffic switching.
18. Roll back failed deployments.
19. Monitor server, container, and proxy resources.
20. Provision databases.
21. Create and restore backups.
22. Register remote servers.
23. Update AmbiDeploy without deleting applications.
24. Uninstall AmbiDeploy safely.

No external reverse proxy must be required for the default installation.

## 35. Execution instruction

Inspect the current repository first.

Create ARCHITECTURE.md, CLAUDE.md, and PROGRESS.md.

Initialize the Cargo workspace.

Begin implementing Phase 1 immediately.

Prioritize a working vertical slice: Docker image deployment, Pingora HTTP routing, persistent configuration, authentication, and dashboard access.

Then implement HTTPS and the remaining production features.

Do not generate fake implementations, placeholder APIs, or mock production statistics.

Do not expose incomplete or insecure functionality.

The final deliverable must be a functional, secure, tested, installable, Rust-based PaaS with its own native Pingora reverse proxy engine.
## 36. Implementation status and working notes

Detailed status, pending work and measured benchmarks: [PROGRESS.md](PROGRESS.md). Design: [ARCHITECTURE.md](ARCHITECTURE.md).

Done (verified): foundation, privileged worker for image apps, Pingora HTTP proxy, control plane API and auth, SSR dashboard, image deployment engine with zero-downtime switch and rollback, native installer, Compose install, CI and release workflows, Phase 4 HTTPS (listener, SNI resolver, hot replacement, uploads, redirects, ACME manager code), Phase 7 deployment sources (Git + BuildKit, pasted Dockerfile, Compose, registry/Git credentials, volumes, GitHub/GitLab/CI deploy webhooks, public webhook route), Phase 8 databases and backups (six engines, encrypted streamed dumps, schedules, retention, S3 offsite, verify, restore, control-plane `backup`/`restore`), proxy hardening (connection filter, in-flight and per-route rate limits, IP rules, header rules, custom error pages; docs/proxy.md), signed `update`/`rollback`/`uninstall` (docs/updating.md; VM-tested with local releases, never against a published one), two-factor authentication (`crates/security/src/totp.rs`, `crates/api/src/two_factor.rs`), API token management, user management (`crates/api/src/users.rs`), project permissions (`crates/api/src/access.rs`: every handler that touches a project resource must go through it).
OpenAPI (`crates/api/src/openapi.rs`: add every new route there, a test enforces it) and WebSocket streams and the administrator terminal (`crates/api/src/ws.rs`, `crates/worker/src/session.rs`, docs/api.md), notifications (`crates/api/src/notifications.rs`, outbox fed from database state; docs/notifications.md).
Phase 9 step 1: agent enrollment, mTLS and heartbeat (`crates/api/src/{agents,agent_client}.rs`, `crates/security/src/pki.rs`, docs/agents.md).
Phase 9 step 2: image deployment to a server (`crates/api/src/{tunnel,agent_exec}.rs`; engine code uses `state.worker_for(app)`, never `state.worker`, for application containers).
Phase 9 step 3: per-server proxy (`crates/api/src/{edge,agent_proxy}.rs`, `ambideploy agent proxy`; `desired_routes(server)` splits routes by server).
Next: test multi-server between two real machines; then monitoring history and volume backups. ACME end to end against a real CA is still unverified (Pebble containers were blocked here).

Working notes:

- Toolchain is pinned in `rust-toolchain.toml` (1.100.1). On this Mac, cargo lives in `~/.cargo/bin` (not on PATH by default); `cmake` is required.
- Key pins: pingora =0.9.1 (`rustls`, `proxy`, `lb`), leptos =0.8.23 (`ssr`), axum 0.8, sqlx 0.9 (sqlite), bollard 0.22 (`query_parameters` builders), sysinfo 0.40 (APIs return `Result`).
- Single binary `ambideploy` (crate `crates/cli`, package name `ambideploy`): `cargo build --release --bin ambideploy`.
- Local stack: `cargo run --bin ambideploy -- dev` (dashboard :8000, proxy :8080, data in `./dev-data`).
- Docker tests: `AMBIDEPLOY_DOCKER_TESTS=1 cargo test --workspace`. They create only `io.ambideploy.managed=true` resources and clean up.
- Disposable Linux install test: `orb create ubuntu:noble <name>`, copy the Linux binary out of the Docker image, run `sudo ./ambideploy install --install-docker` in the VM, then `orb delete <name>`.
- Release URLs use `github.com/imrancse94/AmbiDeploy` (the `repository` field in `Cargo.toml`) and images `ghcr.io/imrancse94/ambideploy` (lowercase). Change them together if the repository moves. Owner decision (2026-12-08): the repository will be made public, and the installer serves the dashboard on HTTPS :8443 by default (`--local-only` turns that off; this replaces "bind to localhost" in section 23).
- TLS: ACME runs in core (`crates/api/src/tls.rs`, protocol in `crates/acme`); the proxy gets certificates and HTTP-01 answers via `/internal/v1/tls` on the routes socket and selects by SNI (`crates/proxy/src/tls.rs`). rustls uses ring (Pingora's provider); `ring::default_provider` is deprecated in rustls 0.23.48 and allowed explicitly.
- `ambideploy dev` uses Let's Encrypt staging; set `AMBIDEPLOY_ACME_ENABLED=false` for local tests with domains you don't control.
- Builds and Compose run the `git` and `docker` CLIs from the worker (`crates/worker/src/build.rs`, `compose.rs`) with argument arrays, cleared env and a per-build HOME/DOCKER_CONFIG under `<base>/worker`. Git clone tests need `AMBIDEPLOY_NETWORK_TESTS=1`.
- Releases need repository variable `RELEASE_PUBLIC_KEY` and secret `RELEASE_SIGNING_KEY` (`ambideploy release keygen`).
- Self-update from the dashboard: core only writes a version to `data/update/request` (`crates/core/src/selfupdate.rs`); root `ambideploy-update.service` runs `update --from-request`. New config keys must not break older binaries on rollback: older releases reject unknown keys, so new keys with defaults use `skip_serializing_if` (see `[update] check`).
- Proxy limits: `crates/proxy/src/limits.rs` (limiters, connection filter), route policy types in `crates/core/src/routing.rs` (`RoutePolicy`, `HeaderRules`), networks in `crates/core/src/ipnet.rs`. Proxy test fixtures set `connection_rate: None` because tests open many connections from 127.0.0.1.
- Databases: engine specs in `crates/core/src/dbengine.rs`, worker side `crates/worker/src/database.rs`, core `crates/api/src/{databases,backup,remote}.rs`, backup file format `crates/security/src/backup.rs`. `AMBIDEPLOY_DB_TEST_ENGINES=all` runs every engine in the worker Docker test (pulls MySQL, MariaDB, MongoDB images; ~2 min when cached).
- Never claim automatic certificate issuance works against a real CA, offsite backups against real S3 providers, application volume backups or multi-server support until they are implemented and tested.
