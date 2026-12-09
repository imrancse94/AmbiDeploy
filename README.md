# AmbiDeploy

A self-hosted platform for deploying Docker applications, written entirely in
Rust, with its own reverse proxy built on [Cloudflare Pingora](https://github.com/cloudflare/pingora).

- One static `ambideploy` binary: installer, CLI, control plane, Docker worker and proxy.
- No Traefik, Nginx, Caddy, Redis or PostgreSQL. State lives in SQLite.
- Zero-downtime redeploys: new containers must pass health checks before the
  proxy's routing table is switched atomically; old containers are drained.
- Small footprint: about 32 MB RSS for all three services when idle (measured; see
  [PROGRESS.md](PROGRESS.md#benchmarks)).

> **Status: early (v0.2.3).** These work and are tested:
>
> - deployments from Docker images, Git repositories (Dockerfile builds),
>   pasted Dockerfiles and Docker Compose
> - GitHub and GitLab push webhooks, and signed deploy hooks for CI
> - HTTP and HTTPS routing, authentication and the dashboard
> - proxy limits: per-client connection, in-flight and request rates, IP
>   allow and deny rules, header rules, custom error pages
> - managed PostgreSQL, MySQL, MariaDB, Redis, Valkey and MongoDB, with
>   encrypted scheduled backups, S3-compatible offsite copies and restore
> - control-plane backup and restore (`ambideploy backup` / `restore`)
> - signed `ambideploy update` with rollback, and `uninstall` (tested with
>   locally signed releases; no public release exists yet)
>
> Automatic certificate issuance has not yet been run against a real CA.
> Multi-server support is **partial**: image applications and their domains
> work on remote servers; other sources, logs and monitoring there do not.
> It has not been tested between two real machines.
> [PROGRESS.md](PROGRESS.md) lists exactly what is done and what is pending.

## Install on a VPS (one command)

On Ubuntu 22.04/24.04 or Debian 12 (amd64 or arm64), as a user with sudo:

```bash
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh
```

The script ([install.sh](install.sh)) only downloads the latest release
binary, checks it against the release checksums and runs
`ambideploy install --install-docker`. Installer options go after
`sh -s --` (`... | sudo sh -s -- --domain deploy.example.com`), and
`AMBIDEPLOY_VERSION=v0.2.3` pins a release. To skip the script:

```bash
cd "$(mktemp -d)" && A=$(dpkg --print-architecture) U=https://github.com/imrancse94/AmbiDeploy/releases/download/v0.2.3; curl -fsSLO $U/ambideploy-linux-$A.tar.gz -fsSLO $U/checksums.sha256 && sha256sum --ignore-missing -c checksums.sha256 && tar xzf ambideploy-linux-$A.tar.gz && sudo ./ambideploy install --install-docker
```

This downloads the binary, verifies its checksum and runs the Rust installer,
which installs Docker Engine from Docker's official repository if missing,
creates system users and systemd services, starts everything and prints the
dashboard address (`https://<server-ip>:8443`, self-signed certificate) with
the username `admin` and a random password. Change it under **Account**.
Details, options and the Docker Compose alternative: [INSTALL.md](INSTALL.md).

## Deploy an application

In the dashboard:

1. **Projects → New project**.
2. **Applications → New application**. The source can be a Docker image, a
   Git repository with a Dockerfile, a pasted Dockerfile, or a Docker
   Compose file.
3. Add a domain and press **Deploy**.
4. Point the domain's DNS `A`/`AAAA` record at the server.

Git applications can deploy on every push through a GitHub or GitLab
webhook. CI pipelines can build images themselves and call a signed deploy
hook, so the server never builds. See
[docs/deploying.md](docs/deploying.md), which also covers private
repositories, registry logins, volumes and a GitHub Actions example.

HTTPS is on by default for new domains. AmbiDeploy requests a Let's Encrypt
certificate (HTTP-01 on port 80) and renews it automatically. You can also
upload your own certificate. Wildcard domains need a Cloudflare API token
for DNS-01. See **SSL Certificates** in the dashboard and
[INSTALL.md](INSTALL.md#https-certificates). Requesting certificates accepts
the CA's subscriber agreement.

Or with the CLI and an API token. Create one under **Account** in the
dashboard; it is shown once and can be revoked there.

```bash
export AMBIDEPLOY_TOKEN=ambi_...
ambideploy app list
ambideploy app deploy <app-id>
ambideploy app deployments <app-id>
ambideploy app logs <deployment-id>
ambideploy app rollback <deployment-id>
ambideploy proxy status
ambideploy ssl status
ambideploy ssl renew [domain]
```

## Develop locally

Requirements: Rust (the pinned toolchain in `rust-toolchain.toml` installs
automatically), `cmake`, and Docker (Docker Desktop, OrbStack or Colima on macOS).

```bash
cargo run --bin ambideploy -- dev            # worker + core + proxy, data in ./dev-data
# dashboard http://127.0.0.1:8000  (setup link is printed), proxy http://127.0.0.1:8080
cargo run --bin ambideploy -- dev --host-loopback   # if container IPs are not reachable from the host
```

Checks run by CI:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
AMBIDEPLOY_DOCKER_TESTS=1 cargo test --workspace   # Docker tests create only labelled, disposable resources
cargo audit
cargo deny check
```

## Documentation

- [INSTALL.md](INSTALL.md): native and Docker Compose installation, upgrading, removal
- [docs/deploying.md](docs/deploying.md): images, Git, Compose, webhooks, private registries, GitHub Actions
- [docs/databases-and-backups.md](docs/databases-and-backups.md): managed databases, backups, offsite storage, restore and disaster recovery
- [docs/updating.md](docs/updating.md): update, rollback, uninstall, release signing
- [docs/proxy.md](docs/proxy.md): reverse proxy limits, IP rules, header rules, error pages
- [docs/notifications.md](docs/notifications.md): Slack, Discord, Telegram and webhook alerts
- [docs/agents.md](docs/agents.md): remote agents
- [docs/api.md](docs/api.md): REST API, OpenAPI and WebSocket streams
- [ARCHITECTURE.md](ARCHITECTURE.md): components, security boundaries, routing and deployment design
- [SECURITY.md](SECURITY.md): threat model, hardening and how to report vulnerabilities
- [PROGRESS.md](PROGRESS.md): implemented features, pending work and measured benchmarks

## License

Apache-2.0. See [LICENSE](LICENSE).
