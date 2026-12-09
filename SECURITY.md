# Security

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub Security Advisories
("Report a vulnerability" on the repository's Security tab). Do not open
public issues for vulnerabilities. Include the version, the configuration
involved and steps to reproduce. Expect an acknowledgement within 7 days.

## Supported versions

AmbiDeploy is pre-1.0. Only the latest release receives security fixes.

## Threat model

AmbiDeploy runs applications on a server you control. It assumes:

- The server, its root account and Docker Engine are trusted.
- **Access to the Docker socket is equivalent to root on the host.** Only the
  worker process holds it.
- Users of the dashboard are trusted to deploy code. An administrator, or
  anyone with an admin API token, can run any image, so treat those accounts
  like server root.
- Containers are **not** a strong isolation boundary. Do not run mutually
  hostile tenants' workloads on one server.

AmbiDeploy defends against:

- Internet clients attacking the proxy:
  - host header abuse and open-proxy attempts
  - forged `X-Forwarded-*` headers
  - request smuggling
  - oversized bodies
- Web attacks on the dashboard:
  - CSRF and cross-origin requests
  - session theft through XSS
  - clickjacking
  - credential stuffing
- Compromise of the public proxy. A proxy compromise must not give access to
  Docker, the database or the encryption key.
- Application containers reaching the control plane.
- Secrets leaking through logs, API responses or the database file.

## Controls (implemented)

**Process separation**
- Three processes run under three users (native) or in three containers
  (Compose). Only the worker can reach Docker.
- The worker's API is narrow and typed:
  - image references, names, environment keys and values, ports and limits
    are validated before reaching Docker
  - subprocesses take argument arrays, never shell strings
  - it acts only on resources labelled `io.ambideploy.managed=true`
- Containers run with `no-new-privileges`, a PID limit and bounded logs.
  Privileged mode, host mounts, host network and devices are never set.
- IPC uses Unix sockets with mode 0660, owned by the `ambideploy-ipc` group,
  plus per-channel bearer tokens compared in constant time.
- The systemd units are hardened:
  - `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`,
    minimal `ReadWritePaths`
  - the proxy holds only `CAP_NET_BIND_SERVICE`

**Authentication and sessions**
- First administrator: created with a one-time setup token. The token is
  random, stored hashed, expires after 60 minutes and is consumed in the same
  transaction that creates the account.
- Passwords: Argon2id (19 MiB, t=2), minimum length 12. Unknown users are
  verified against a dummy hash, so response timing doesn't reveal which
  usernames exist.
- Login rate limits: 5 failures per username and 20 per IP in 15 minutes.
  Wrong two-factor codes count as failures.
- Two-factor authentication (optional, per user; TOTP, RFC 6238):
  - secrets encrypted with the master key (AAD `totp:<user>`)
  - one step of clock drift accepted; a code cannot be used twice
  - ten single-use recovery codes, stored as SHA-256
  - enabling needs the password and ends other sessions; disabling or new
    recovery codes need the password and a code
  - API tokens are not asked for a code, including tokens created before 2FA
    was enabled
- Sessions:
  - a random 256-bit cookie, stored as SHA-256
  - cookie flags `HttpOnly`, `SameSite=Strict`, `Path=/`, plus `Secure` when
    served over HTTPS
  - absolute expiry (`session_hours`, default 12)
  - revoked on logout
- CSRF: every state-changing request with a cookie session needs the
  per-session CSRF token (header or form field). An `Origin`/`Referer` check
  also rejects cross-site requests.
- API tokens (`ambi_…`) are stored as SHA-256 and shown once. They work only
  on `/api/v1`, not for dashboard sessions. They can be listed and revoked
  (administrators: everyone's), and creating one needs a signed-in session,
  not another token.
- Accounts: the owner manages every other account, administrators manage
  developers and viewers; nobody changes their own role or disables
  themselves. Account changes need a signed-in session, not an API token.
  Disabling a user ends their sessions and stops their tokens; an
  administrator's password reset also deletes their tokens. Changing your own
  password ends your other sessions.
- Roles: `owner`, `admin`, `developer`, `viewer`. Owners and administrators
  reach everything. Developers and viewers reach only the projects they are
  members of; anything else answers "not found". Writing needs the developer
  role both on the account and on the project.
- Administrators only: projects and members, users, shared registry and Git
  credentials, certificates, proxy views, offsite storage, control-plane
  backups, the audit log, wildcard domains.
- Members cannot add a host name that another project serves (including one
  inside its wildcard), attach a shared credential to an application, or
  change the repository or registry host of one that has it.

**Container terminal**
- Owners and administrators only; the worker opens a shell only in labelled
  containers, without extra privileges. Access is rechecked while it is open.
  Sessions are audited, their content is not.

**Web hardening**
- Headers: CSP `default-src 'self'` with no inline scripts,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: same-origin`.
- Leptos escapes all rendered values (covered by an XSS regression test).
- The dashboard binds to `127.0.0.1` by default.

**Secrets**
- Environment variables are encrypted with AES-256-GCM. The additional
  authenticated data binds each ciphertext to its application and key.
- The 32-byte master key is a separate 0600 file and is never stored in the
  database. The key loader refuses files that the group or others can read.
- Secret values are redacted from deployment logs and never returned by the API.
- Secret files are written atomically, and existing secrets are never
  overwritten.

**Proxy**
- Routing only to upstreams the worker reported:
  - IP literals only
  - link-local, unspecified, multicast and IPv4-mapped addresses rejected
- Unknown hosts get 404 and are never forwarded (no open proxy).
- Hosts are normalized: lowercase, IDNA, trailing dot removed, port validated.
- `Forwarded` and `X-Forwarded-*` headers are trusted only from the configured
  `trusted_proxies` CIDRs.
- Hop-by-hop headers are removed. Body size, connect and read timeouts are
  enforced.
- When a request has both Content-Length and Transfer-Encoding, Pingora drops
  Content-Length and closes the connection. Regression tests cover this.
- Per-client limits ([docs/proxy.md](docs/proxy.md)):
  - a deny list and a connection rate, applied on accept before TLS
  - an in-flight request limit
  - per-route request rates (429 with `Retry-After`)
  - IPv6 clients are counted per /64
  - limit state is bounded in memory
- Per-route IP allow and deny rules (403).
- The client address for limits and rules comes from `X-Forwarded-For`
  only when the peer is a trusted proxy. The right-most untrusted entry is
  used; entries the client wrote are ignored.
- Route header rules cannot touch framing, hop-by-hop or forwarding headers,
  and values are printable ASCII. A route setting therefore cannot re-open
  request smuggling, header injection or client address spoofing.
- Client read and write timeouts apply to request bodies and responses.
- Custom error pages are static files loaded at startup and never include
  request data.
- Route updates are validated before activation, and the last known good
  table keeps serving if an update is invalid.

**TLS and certificates**
- rustls only, no OpenSSL. TLS 1.2 and 1.3 with rustls defaults; HTTP/2 via
  ALPN.
- SNI selects the certificate. An unknown or missing SNI name fails the
  handshake: there is no default certificate, so one site's certificate is
  never shown for another name.
- Private keys, ACME account credentials and the Cloudflare API token are
  AES-256-GCM encrypted in the database. Each is bound by its additional
  authenticated data (`certificate:<id>` and so on).
- Plaintext keys go only to the proxy, over the 0660 Unix socket with its
  bearer token. The proxy keeps a last-known-good copy in `proxy/tls.json`,
  created with mode 0600 in the proxy-owned directory. Keys never appear in
  API responses, `Debug` output or logs.
- Uploads are admin-only and bounded (256 KiB, at most 10 certificates in a
  chain). The key must match the leaf, and the certificate must not be
  expired. Expired certificates are never served.
- The ACME and Cloudflare clients verify TLS against the system trust store.
  A custom root (`acme.root_ca`) is trusted only for the ACME server and is
  meant for private test CAs. Verification is never disabled.
- HTTP-01 tokens are only served when they are well-formed base64url and
  currently pending. Other `/.well-known/acme-challenge/` paths go to the
  application.
- The Cloudflare API base URL must be HTTPS (plain HTTP only on loopback, for
  tests). Zone and record IDs from responses are validated before use in URL
  paths.

**Builds, Git and Compose**
- `git`, `docker build` and `docker compose` run only in the worker, as
  argument arrays with a cleared environment, a private `HOME` and a
  per-build `DOCKER_CONFIG`. A cancelled or timed-out deployment kills them.
- Git URLs:
  - only `https://`, `ssh://` and `git@host:path`
  - `file://`, `ext::`, option-looking values, embedded credentials, and
    loopback or link-local hosts are refused
  - git itself allows only the https and ssh transports, including for
    redirects and submodules
  - hooks and credential helpers are disabled
- Access tokens reach git through `GIT_CONFIG_*` environment variables, never
  the command line. SSH keys are written to 0600 files in the build
  directory, which is removed after every build.
- SSH clones use `StrictHostKeyChecking=yes`. GitHub's and GitLab's published
  host keys are built in. Other hosts must be added explicitly.
- Dockerfile, build context, Compose file, Compose build contexts and env
  files are resolved after following symlinks and must stay inside the
  checkout.
- Compose files are validated against an allowlist, and every refusal is
  reported to the user.
  - Refused: privileged mode, capabilities, devices, host namespaces,
    published ports, bind mounts, external or fixed-name volumes, custom
    networks, `volumes_from`, file-based secrets and configs.
  - Every service gets `no-new-privileges`, bounded logs, a PID limit and
    the ownership labels, which a file cannot override.
- Application volumes must be AmbiDeploy-named (`ambi-v-…`) and are created
  with the owner label. The worker refuses to mount any other volume.
- Registry passwords, Git tokens and deploy keys are AES-256-GCM encrypted
  (AAD `registry:<id>`, `git-credential:<id>`). Only admins can manage them,
  and the API never returns them. They are redacted from build and
  deployment logs, as are build-argument values.

**Webhooks**
- Per-application secrets, encrypted (AAD `webhook:<app>`) and visible only
  to users who can deploy.
- Verification:
  - GitHub: HMAC-SHA256 over the body (`X-Hub-Signature-256`)
  - GitLab: token compared in constant time
  - CI deploy hook: HMAC over `<timestamp>.<body>`, timestamp within 5
    minutes
- Replay protection: every delivery id (GitHub and GitLab) or signature
  (deploy hook) is accepted once and kept for 7 days.
- Unknown applications and bad signatures get the same 401.
- Pushes deploy only the configured branch, pinned to the pushed commit.
- The deploy hook can change an image application's tag or digest but never
  its repository, so a leaked secret cannot deploy a foreign image.
- With `--domain`, the proxy exposes only `/api/v1/webhooks` of the control
  plane. The full dashboard is exposed only with `core.public_dashboard =
  true`.

**Databases and backups**
- Database containers come from fixed per-engine specifications. Users
  cannot choose the image repository, command, mounts or capabilities.
  Containers get no-new-privileges, a pids limit and optional memory/CPU
  limits.
- No database port is published unless an administrator sets an external
  port. The project network is the only path otherwise.
- Passwords are generated (32 random letters and digits), stored encrypted,
  passed to containers only as environment variables, and shown only to
  users who may deploy.
- Dump and restore commands read credentials from the container
  environment, never from command lines that could appear in logs.
- Backups are encrypted before they touch disk: AES-256-GCM STREAM with a
  per-file key. Truncation, reordering and modification are detected.
  Files are 0600 in 0700 directories, and offsite copies are ciphertext
  only.
- Restores are administrator-only. They verify the whole file first and
  take a safety backup of the current data.
- Offsite endpoints must use HTTPS; plain HTTP is allowed only for a
  storage server on the same host. Credentials are checked when saved and
  stored encrypted.
- Deleting a database keeps its volume unless the administrator explicitly
  purges it. Backups are never deleted by deleting a database.

**Supply chain**
- `Cargo.lock` is committed and the toolchain is pinned.
- CI runs `cargo audit` and `cargo deny check`: advisories, licenses, banned
  crates (OpenSSL), and crates.io as the only allowed source.
- Releases publish:
  - SHA-256 checksums
  - an SPDX SBOM
  - a release manifest signed with Ed25519 (the release key) and with
    Sigstore (keyless, bound to the release workflow)
  - container images signed with cosign, with provenance attached

  No mutable `latest` tag is published.
- `ambideploy update` installs only releases whose manifest verifies against
  a trusted Ed25519 key. The manifest must name the requested version, so an
  older signed manifest cannot be replayed. The tarball must match the
  manifest's SHA-256. Downloads use HTTPS only, including redirects, with
  size limits. The tar entry must be a regular file named `ambideploy`.
  Downgrades are refused; `rollback` restores the pre-update database
  instead.
- Updates from the dashboard: core (unprivileged) can only write a version
  string to a request file in its own data directory. The root unit
  `ambideploy-update.service` opens it without following symlinks, accepts
  at most 64 bytes that parse as `major.minor.patch`, never echoes the
  contents, deletes it, and runs the same signed update. A compromised core
  can therefore trigger an update to a newer signed release, which restarts
  the control plane, but cannot choose what is installed. Requests need an
  administrator and are audited. The twice-daily GitHub check sends no
  identifying data and can be turned off (`[update] check = false`).
- On native installs, the database and backup directories are owned by the
  core user with mode 0700, so other local users cannot read them.

## Known limitations

- **Automatic issuance has not been run against a real CA yet** (Pebble or
  Let's Encrypt staging). Uploaded certificates, SNI and serving are tested.
  Check `ambideploy ssl status` after enabling HTTPS on a domain.
- **No post-quantum key exchange.** rustls uses the ring provider, matching
  Pingora 0.9; ring has no hybrid ML-KEM groups.
- **SNI and Host are not cross-checked.** Over HTTPS the route comes from
  the Host header, so a client can present one site's SNI and request
  another site's Host. This is standard reverse-proxy behaviour. It gives no
  access beyond requesting the other site directly, because all routes are
  public.
- **HSTS is not sent by default.** Set it per domain as a response header
  rule, or from the application.
- **Slow request headers.** Pingora reads headers with a fixed 60-second
  per-read timeout. The connection rate and the in-flight limit bound how
  many such connections one address can open, but they do not stop a
  slow-header flood from many addresses. There is no proxy-wide cap on open
  connections.
- **Builds run on the server.** A Dockerfile from a repository runs arbitrary
  commands in BuildKit with network access. BuildKit isolates the build
  steps, but the build can use the server's CPU, memory, disk and network.
  Deploy only repositories you trust, or build in CI and deploy prebuilt
  images. Build arguments are visible in the image history; use environment
  variables for secrets.
- **Compose applications are recreated in place.** They do not get the
  side-by-side zero-downtime switch, and a failed Compose deployment cannot
  restore the previous containers.
- **Backups use the master key.** Losing `/opt/ambideploy/secrets/master.key`
  makes dashboard backups unreadable. Keep a passphrase-protected backup
  (`ambideploy backup --passphrase-file`) or a copy of the key offline.
- **Application volumes are not backed up**, only managed databases and the
  control plane.
- **Two-factor authentication cannot be made mandatory.**
- **Project membership is not isolation against hostile tenants.** Builds
  and Compose deployments run on the shared Docker Engine and are given all
  configured registry logins, so a developer on any project can pull any
  image those logins reach.
- **Dependency advisories.** `cargo audit` reports no vulnerabilities. It
  reports five *unmaintained* crates, all pulled in by Pingora or Leptos:

  | Crate | Advisory | Pulled in by |
  |---|---|---|
  | `rustls-pemfile` | RUSTSEC-2025-0134 | pingora |
  | `unsafe-libyaml` | RUSTSEC-2024-0449 | pingora, via `serde_yaml` |
  | `derivative` | RUSTSEC-2024-0388 | pingora |
  | `paste` | RUSTSEC-2024-0436 | leptos |
  | `chrono` | RUSTSEC-2026-0543 | pingora |

  They are tracked for replacement as upstream releases allow.

## Dashboard access

The native installer serves the dashboard on `0.0.0.0:8443` over HTTPS with a
self-signed certificate, so it is reachable from the internet. Login is rate
limited; turn on two-factor authentication, and restrict the port to your own
addresses if you can. `--local-only` turns this off. The first password is
random and printed once to the terminal.

## Remote agents

- The agent listener is off unless configured. It has three endpoints; only
  enrollment accepts a connection without a client certificate, and it needs
  a one-time token that expires after 15 minutes.
- A private CA (key encrypted with the master key) signs agent certificates.
  Only the public key is taken from an agent's signing request.
- A server's identity is its certificate fingerprint; removing the server
  revokes it. Agents cannot send commands or read control plane data; they
  only answer tasks queued for their own server.
- `agent run --docker` lets the control plane start containers on that
  server. The agent enforces its own list of allowed operations.
- A remote server receives only its own routes and the private keys of
  certificates covering its domains. Its proxy runs as a separate user.
- The listener caps connections (256), handshake time, request time and body
  size. It has no per-address rate limit: restrict the port with a firewall.

