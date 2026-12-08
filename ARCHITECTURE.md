# AmbiDeploy architecture

This document describes the system as implemented in v0.2.0. Planned features
are listed in [PROGRESS.md](PROGRESS.md) and are not described here as if they existed.

## Processes and security boundaries

One binary, `ambideploy`, runs as three long-lived processes. Each runs under
its own system user (native install) or in its own container (Compose install):

```text
                 Internet
                    │ :80 HTTP, :443 HTTPS (rustls, SNI, HTTP/2)
                    ▼
        ┌──────────────────────────┐   no Docker socket, no master key,
        │ proxy  (Pingora)         │   no database. Holds only proxy.token
        │ user ambideploy-proxy    │
        └────┬───────────────▲─────┘
             │ HTTP to       │ long-poll GET /internal/v1/routes   (routes.sock)
             │ upstreams     │ GET /metrics, /status  ◀── core     (proxy.sock)
             ▼               │
   app containers    ┌───────┴──────────────────┐  SQLite, master key,
   (private project  │ core  (Axum + Leptos SSR)│  sessions, deployment engine
    networks)        │ user ambideploy          │  dashboard on 127.0.0.1:8000
                     └───────┬──────────────────┘
                             │ narrow typed API (worker.sock, bearer token)
                             ▼
                     ┌──────────────────────────┐  the ONLY process with the
                     │ worker (Bollard)         │  Docker socket
                     │ user ambideploy-worker   │
                     └───────┬──────────────────┘
                             ▼
                       Docker Engine
```

- **Docker socket access is root-equivalent.** Only the worker has it. The
  worker exposes a handful of operations: pull an image, run a labelled
  container from a validated `RunRequest`, inspect, stop, remove and read logs
  of *labelled* containers, plus system info. It accepts no free-form Docker
  parameters. Containers are created with `no-new-privileges`, a PID limit,
  `init`, bounded json-file logs, optional CPU and memory limits, and no
  privileged mode, host mounts, host network or devices.
- **Ownership labels.** Every container and network the worker creates carries
  `io.ambideploy.managed=true`. Anything without the label is reported as "not
  found" and is never stopped or removed.
- **IPC** uses Unix sockets in `/run/ambideploy` (mode 0660). The directory is
  setgid so every socket carries the `ambideploy-ipc` group. Each channel also
  requires a bearer token read from a secret file and compared in constant time:
  - `worker.token`: core → worker
  - `proxy.token`: proxy → core route sync, and core → proxy admin
- **The proxy never queries SQLite or Docker.** It receives validated route
  snapshots from core.

## Crates

| Crate | Purpose |
|---|---|
| `core` | Config, hostname/IDNA handling, routing table (ArcSwap), shared models, worker API types, IPC client |
| `security` | Argon2id, AES-256-GCM `SecretBox`, tokens, HMAC, constant-time compare, redaction, certificate bundle parsing |
| `acme` | ACME protocol (instant-acme): accounts, orders, HTTP-01/DNS-01 orchestration, Cloudflare DNS client |
| `database` | SQLx/SQLite pool (WAL, foreign keys, busy timeout), migrations, repository functions |
| `worker` | Privileged Docker worker (Bollard) and its authenticated Unix-socket API |
| `proxy` | Pingora `ProxyHttp` implementation, SNI certificate store, health checks, route and TLS sync, metrics, admin socket |
| `dashboard` | Leptos SSR views (server-rendered HTML, no WASM hydration yet) |
| `api` | Axum control plane: REST API, dashboard handlers, auth, deployment engine, certificate manager |
| `cli` | The `ambideploy` binary: `serve`, `install`, `dev`, management commands |

## Routing

- **SQLite is the source of truth.** `domains` rows, together with the running
  containers of each application's current deployment, make up the desired
  routes (`desired_routes`).
- **Publishing a change.** Every change (domain added, deployment switched,
  rollback) calls `publish_routes`. It builds the snapshot, validates it with
  the same `RoutingTable::build` the proxy uses, and stores it in
  `route_versions`. The version number increases only when the content changes;
  the last 50 versions are kept. Then it wakes the proxy's long-poll.
- **Applying a snapshot.** The proxy builds a new immutable `RoutingTable` and
  swaps it in with ArcSwap. The build is all-or-nothing: an invalid snapshot is
  rejected and the **last known good** table keeps serving. Applied snapshots are
  cached in `/opt/ambideploy/proxy/routes.json` so the proxy can serve
  immediately after a restart, even before core is up.
- **The hot path is lock-free.** A request does one `ArcSwap::load`, an exact
  hash lookup on the normalized host, then a single-label wildcard lookup, then
  longest-prefix path matching on segment boundaries.
- **Upstream safety.** Upstreams must be IP literals reported by the worker.
  Link-local, unspecified, multicast and IPv4-mapped addresses are rejected.
  Loopback is allowed only with `allow_loopback_upstreams`. Clients can never
  choose an upstream.
- **Load balancing** is weighted round-robin over healthy upstreams (weight 0
  means draining).
  - Health is tracked two ways: passively, from connection failures, and
    actively, with periodic HTTP probes (configurable interval and failure
    threshold).
  - If a connection fails before any bytes are sent, the request is retried on
    another upstream, up to 3 attempts.
  - When no upstream is healthy, the proxy returns a controlled 503 page;
    unknown hosts get a 404 page.
- **Request hygiene.**
  - Client `X-Forwarded-*` and `Forwarded` headers are removed unless the
    client is in `trusted_proxies`, then rewritten.
  - Hop-by-hop headers are stripped.
  - Request bodies are limited (per route or global).
  - When a request carries both Content-Length and Transfer-Encoding, Pingora
    drops Content-Length and closes the connection (RFC 9112 §6.3). Smuggling
    regression tests cover this.
- **Limits and route policy** ([docs/proxy.md](docs/proxy.md)).
  - Each domain row has a JSON `policy`: rate limit, IP allow and deny
    rules, request and response header rules. It is copied into its
    `RouteConfig`. Core validates it with `RoutePolicy::normalize`, and
    the proxy validates it again in `RoutingTable::build`. IP rules are
    compiled into the route, so checking them costs no allocation.
  - In request order:
    1. Pingora's connection filter applies `deny_ips` and the per-address
       connection rate before TLS.
    2. ACME challenges are answered.
    3. The client address is resolved through `trusted_proxies`.
    4. The in-flight limit is taken.
    5. The route is looked up.
    6. IP rules, then the route's rate limit.
    7. HTTPS redirect, maintenance, body limits.
    8. Header rules, applied while proxying.
  - Limit state is sharded behind short mutexes and bounded (32 shards ×
    4096 clients). Full shards drop idle entries at most once a second,
    then arbitrary ones.

## Deployment engine

- **Queue.** Jobs are persisted in the SQLite `deployment_jobs` table and
  claimed by a background loop with bounded concurrency (`deploy_concurrency`,
  default 2).
- **One deployment per application.** The claim query skips applications that
  already have a running job. HTTP handlers only enqueue and return 202.
- **Pipeline stages, with real behaviour per stage:**
  1. `PREPARING`: decrypt environment variables. Secret values are redacted from logs.
  2. `PULLING`: the worker pulls the image, and its immutable digest is recorded.
  3. `STARTING`: start N replicas next to the old ones, on the project's
     private network, with deterministic names so retries are idempotent.
  4. `HEALTH_CHECK`: probe each new container until it is healthy, for up to
     120 s. With a health-check path, an HTTP GET must return 2xx or 3xx;
     without one, a TCP connect must succeed.
  5. `REGISTERING_UPSTREAM`: mark the new containers as running upstreams.
  6. `SWITCHING_TRAFFIC`: point the application at the new deployment, publish
     routes, and wait up to 15 s for the proxy to confirm the new version.
  7. `DRAINING_OLD_UPSTREAM`: wait `drain_timeout_secs` (default 30), then
     stop and remove the previous containers.
  8. `SUCCESS`
- **Failure handling.** A failure before the switch leaves the old deployment
  serving and removes the new containers. A failure after the switch restores
  the previous deployment's routes and marks the deployment `ROLLED_BACK`.
  Cancellation is checked between stages.
- **Crash recovery.** At startup, core looks at each deployment that was
  running when it stopped:
  - If traffic had already switched to it, core removes the superseded
    containers and marks the deployment `SUCCESS`.
  - Otherwise core removes its containers and marks it `FAILED`, leaving the
    previous version serving.

  Core then republishes routes.
- **Retries.** If the worker can't be reached, the job is retried with
  exponential backoff. Container names are deterministic, so a retried start
  replaces a half-started container.
- **Rollback.** Rollback creates a new deployment from a previous successful
  deployment's image digest.

Zero-downtime switching assumes the application can run two versions at the
same time:

- Shared volumes and database migrations that break the old version are the
  operator's responsibility.
- WebSocket connections to old containers are closed when those containers stop
  after the drain timeout.

## Deployment sources

| Source | Where it is built | Stages | Zero-downtime switch |
|---|---|---|---|
| `image` (Docker Hub, GHCR, any registry) | not built; pulled by the worker | PULLING | yes |
| `git` (repository + Dockerfile) | worker: `git clone`, then `docker build` (BuildKit) | CLONING, BUILDING | yes |
| `dockerfile` (pasted) | worker: `docker build` with an empty context | BUILDING | yes |
| `compose` (repository or pasted) | worker: `docker compose up --build --wait` | CLONING, BUILDING | no: Compose recreates changed services in place |

- **Builds run in the worker**, the only process with Docker access. `git`
  and `docker` are subprocesses started with argument arrays (no shell), a
  cleared environment, a private `HOME` and `DOCKER_CONFIG` per build in
  `<base>/worker/`, and `kill_on_drop`. Core streams the build log over the
  worker socket (newline-delimited JSON). Cancelling or timing out the
  deployment closes the stream, and the worker kills git and docker.
- **Git hardening.** URLs must be `https://`, `ssh://` or `git@host:path`.
  Loopback, link-local and `file://` sources are refused. Only the https and
  ssh transports are allowed, also for redirects and submodules. Hooks and
  credential helpers are off. Tokens go in an `http.extraHeader` passed
  through `GIT_CONFIG_*` variables, never on the command line. SSH uses
  `StrictHostKeyChecking=yes` with GitHub's and GitLab's published host keys
  built in. Other hosts need their keys added to the credential.
- **Paths.** Build context, Dockerfile, Compose file, Compose build contexts
  and `env_file`s are resolved after symlinks and must stay inside the
  checkout.
- **Images.** Built images are tagged `ambideploy/<app>:<deployment>` and
  labelled with the app. After each success the worker removes the app's
  older builds, keeping the images of the last five successful deployments
  for rollbacks. A rollback redeploys the recorded image id and never
  rebuilds.
- **Webhook deployments** pin the commit that was pushed. The build checks
  out exactly that commit.
- **Compose files are untrusted input.** Core validates them and the worker
  validates them again. Only a known subset of keys is accepted.
  - Refused: `privileged`, `cap_add`, `devices`, host namespaces, `ports`
    (publishing on the host), bind mounts, `volumes_from`, fixed
    `container_name`, custom `networks`, external or named volumes, and
    file-based `secrets` and `configs`.
  - The rewrite puts every service on the project's private network, adds
    ownership labels (a file cannot set `io.ambideploy.*` labels itself),
    `no-new-privileges`, bounded logs and a PID limit, and merges the
    application's environment variables into every service.
  - The rewrite does not add a deployment label, so Compose recreates only
    the services whose configuration changed.
- **Volumes.** Application volumes are named Docker volumes
  (`ambi-v-<app>-<name>`), created with the owner label. The worker only
  mounts volumes with that prefix. Deleting an application keeps its
  volumes.
- **Registry credentials and Git credentials** are encrypted in SQLite (AAD
  `registry:<id>`, `git-credential:<id>`). Core decrypts them only to hand
  them to the worker for one pull or build. Every secret is redacted from
  deployment logs.

## Webhooks

| Endpoint | Verification | Replay protection |
|---|---|---|
| `POST /api/v1/webhooks/github/{app}` | `X-Hub-Signature-256` HMAC-SHA256 of the body | `X-GitHub-Delivery` accepted once |
| `POST /api/v1/webhooks/gitlab/{app}` | `X-Gitlab-Token` (constant-time compare) | `X-Gitlab-Event-UUID` accepted once |
| `POST /api/v1/webhooks/deploy/{app}` | `X-AmbiDeploy-Signature: sha256=HMAC(secret, "<ts>.<body>")` | timestamp within 5 minutes, and each signature accepted once |

- Each application has its own secret, encrypted with AAD `webhook:<app>`.
- Unknown applications and bad signatures get the same 401.
- A push deploys only the configured branch (or the default branch) and only
  when automatic deployment is on.
- The deploy hook is for CI pipelines that build images themselves (for
  example GitHub Actions pushing to GHCR). It may change an image
  application's tag or digest, but never its repository.
- Delivery ids are kept for 7 days.
- GitHub and GitLab must be able to reach the dashboard's public URL for
  webhooks to work.

## Databases and backups

Managed databases are containers the worker builds from fixed per-engine
specifications (`ambideploy_core::dbengine`). A request names only:

- the engine and a version tag
- generated credentials
- limits
- an optional external port

Image, entrypoint, health check, mount point and dump commands are never
taken from users. Each database runs on its project network under its name
as alias, with a labelled data volume (`ambi-v-<id>-data`). The volume
survives container re-creation and is removed only on an explicit purge.
On startup, core re-creates the containers of databases whose container has
gone (`databases::reconcile`).

Backups:

- **Dump.** The worker runs the engine's dump tool with `docker exec`.
  Credentials come from the container environment, never the command line.
  It streams stdout to core in length-prefixed frames
  (`worker_api::frame`). A stream counts as complete only when it ends
  with an `END_OK` frame, which the worker sends only if the tool exited 0.
- **Encrypt.** Core gzips SQL dumps and encrypts the stream
  (`ambideploy_security::backup`: AES-256-GCM STREAM, 64 KiB records,
  per-file key derived from the master key with HKDF and a random salt).
  It writes `*.part`, fsyncs and renames. The SHA-256 is stored in the
  `backups` table.
- **Restore.** Core verifies the whole file first, then takes a
  `pre_restore` safety backup. It streams the decrypted dump as the request
  body into the worker, which pipes it into the restore tool's stdin.
  Redis and Valkey restore by writing the RDB file and restarting; the
  container entrypoint installs it as the base of a fresh multi-part AOF.
- **Offsite.** `remote.rs` signs S3 requests with presigned SigV4 URLs
  (rusty-s3) and sends them with hyper-rustls. Uploads are single PUTs up
  to 64 MiB and multipart (16 MiB parts) above that. Missing local files
  are fetched back for verify and restore.
- **Control plane.** A `VACUUM INTO` snapshot of SQLite plus the
  configuration, in a gzip tar, encrypted the same way. `ambideploy backup
  --passphrase-file` adds the master key and encrypts with an Argon2id key
  from the passphrase instead (portable, for disaster recovery).
  `ambideploy restore` runs only while core is stopped, and it keeps the
  replaced database and key.
- **Scheduling.** A loop in core runs once a minute and starts due backups
  one at a time. A per-source lock prevents a backup and a restore running
  together. Backups left running by a crash are marked failed, and stray
  `*.part` files are removed at startup.

## HTTPS and certificates

```text
            Let's Encrypt (ACME)        Cloudflare API (DNS-01)
                   ^                           ^
                   | orders, HTTP-01/DNS-01    | TXT records
            +------+---------------------------+------+
            | core: certificate manager (api::tls)    |
            |  - certificates + encrypted keys in DB  |
            |  - TLS generation counter               |
            +-------------------+---------------------+
                                | /internal/v1/tls (Unix socket, bearer token)
                                | long-poll; next poll acknowledges
                                v
            +-------------------+---------------------+
            | proxy: CertStore (ArcSwap)              |
            |  - SNI -> CertifiedKey (exact, *.x)     |
            |  - HTTP-01 token -> key authorization   |
            |  - cache proxy/tls.json (0600)          |
            +-----------------------------------------+
```

- **Selection.** rustls calls `SniResolver::resolve` during each handshake.
  It does one lock-free load and looks up the exact name, then the one-label
  wildcard. No SNI or an unknown name returns no certificate, and the
  handshake fails.
- **Replacement.** Every snapshot builds a complete new map, validating each
  certificate, and swaps it in. Open connections keep their certificate; new
  handshakes use the new one. An invalid certificate is skipped and counted
  without affecting the others.
- **Routing over TLS.** SNI only selects the certificate. The route is still
  chosen from the `Host` header (or `:authority` for HTTP/2), with the same
  validation as plain HTTP, so an unknown Host gets the safe 404.
- **Issuance.** The manager runs at startup, every `acme.check_interval_secs`
  (default 1 h), and when a domain or setting changes. It takes one name at a
  time. A name is skipped when an unexpired certificate covers it and is not
  yet due (one third of its lifetime left, at most 30 days), or while its
  backoff runs. Wildcard names use DNS-01; others use HTTP-01 unless DNS-01
  is selected.
- **HTTP-01.** Core adds the token, bumps the generation, and waits until
  the proxy's next poll acknowledges that generation before telling the CA
  the challenge is ready. The proxy answers
  `/.well-known/acme-challenge/<token>` on HTTP for any host, before routing.
- **Redirects.** HTTP→HTTPS redirects apply only while the proxy holds a
  certificate for the host.

Configuration (`[acme]` in `ambideploy.toml`): `enabled`, `directory`
(`production`, `staging` or an https URL), `root_ca` (test CAs only),
`check_interval_secs` and `dns_propagation_secs`. Environment overrides:
`AMBIDEPLOY_ACME_ENABLED`, `AMBIDEPLOY_ACME_DIRECTORY` and
`AMBIDEPLOY_ACME_ROOT_CA`. The account e-mail, challenge choice and
Cloudflare token are set in the dashboard. The token is stored encrypted.

## Data and secrets

| Path (native) | Contents | Owner |
|---|---|---|
| `/opt/ambideploy/data/ambideploy.db` | SQLite (WAL), in a 0700 directory | `ambideploy` |
| `/opt/ambideploy/backups/` | backups, 0700 (`pre-update/` written by root during `ambideploy update`) | `ambideploy` |
| `/opt/ambideploy/bin/ambideploy{,.previous}` | installed binary and the one before the last update | root |
| `/opt/ambideploy/update/state.json` | rollback point: previous version and its pre-update backup | root |
| `/opt/ambideploy/secrets/master.key` | 32-byte AES-256-GCM key, 0600 | `ambideploy` |
| `/opt/ambideploy/secrets/worker.token` | worker IPC token, 0640 | `ambideploy-worker:ambideploy` |
| `/opt/ambideploy/secrets/proxy.token` | proxy IPC token, 0640 | `ambideploy-proxy:ambideploy` |
| `/opt/ambideploy/proxy/routes.json` | last known good routes | `ambideploy-proxy` |
| `/opt/ambideploy/proxy/tls.json` | last known good certificates and keys, 0600 | `ambideploy-proxy` |
| `/opt/ambideploy/config/ambideploy.toml` | configuration | root, 0644 |

Encryption and hashing:

- Environment variable values are encrypted with AES-256-GCM. The additional
  authenticated data is `env:<app_id>:<key>`, so a ciphertext cannot be moved
  to another key.
- Certificate private keys (AAD `certificate:<id>`), ACME account
  credentials (`acme-account:<directory>`) and the Cloudflare token
  (`setting:acme.cloudflare_token`) are encrypted the same way.
- Passwords are hashed with Argon2id (19 MiB memory, t=2).
- Session IDs and API tokens are stored only as SHA-256 hashes.
- Database passwords (AAD `database:<id>:password` / `:root`) and S3
  secret keys (`backup-destination:<id>`) are encrypted like environment
  variables.
- Backup files: see "Databases and backups". Their key is derived from the
  master key, so restoring on another server needs that key, or a
  passphrase backup that carries it.

Backups live in `/opt/ambideploy/backups/{databases/<id>,control-plane}/`
(owner `ambideploy`, directories 0700, files 0600).

## Updates

`ambideploy update` is run by the installed (old) binary. It verifies a
signed manifest (Ed25519, keys built in at release time or listed in
`[update] public_keys`), then the tarball checksum, and runs the new binary
once. Then it:

1. stops core and worker
2. writes a master-key control-plane backup while the old schema is in
   place
3. swaps the binaries
4. starts the services and health-checks them

On failure, it puts the old binary back and restores the backup in-process.
The old version itself does the restore, so the database is not migrated
forward again.

`ambideploy rollback` runs from the new binary. It reinstalls the previous
binary and has *that* binary run `restore`, for the same reason. A failed
update keeps the rollback point of the previous successful update. See
[docs/updating.md](docs/updating.md).

## Decisions

| Decision | Reason |
|---|---|
| One multi-call binary | One artefact to download, verify, install and upgrade. Roles stay separate processes and users |
| Pingora 0.9 with the `rustls` feature | Pure-Rust TLS, no OpenSSL. Dynamic SNI through rustls `ResolvesServerCert` (`TlsSettings::set_cert_resolver`) |
| ACME in core, certificates pushed to the proxy | The proxy needs no outbound access, database or master key. Keys reach it only over the local authenticated socket |
| Routes pushed to the proxy over a long-poll Unix socket | The proxy needs no database or Docker access. Updates arrive in milliseconds without polling |
| Server-rendered Leptos without hydration (for now) | The dashboard works with plain forms, CSRF tokens and no JavaScript. Hydration and live logs come later |
| Compose install: core on the host network, proxy on a bridge network attached to project networks | Applications can't reach the control plane; the proxy reaches only explicitly managed networks |
| SQLite single writer | One control plane per installation. Not used as a distributed multi-writer store |
