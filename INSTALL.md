# Installing AmbiDeploy

Two supported ways to install:

1. **Native (recommended):** one binary and three systemd services.
2. **Docker Compose:** the same three services as containers.

Both run the built-in Pingora proxy on ports 80/443 and bind the dashboard to
`127.0.0.1:8000`.

## Requirements

| | |
|---|---|
| OS | Ubuntu 22.04, Ubuntu 24.04 or Debian 12 (native install needs systemd) |
| CPU | amd64 or arm64 |
| Memory | 512 MB minimum (checked by the installer); 1 GiB or more to build on the server |
| Disk | 3 GiB free on `/` minimum, 2 GiB with `--lite` (checked by the installer); 5 GiB or more recommended |
| Ports | 80 and 443 free for the proxy; 8443 free for the dashboard; 8000 free on localhost |
| Docker | Docker Engine with the Compose v2 and Buildx plugins. The installer can install them (`--install-docker`) |
| Git | `git` and `openssh-client`, for Git and Compose applications (installed with `--install-docker`) |

No Rust toolchain or compiler is needed on the server.

## Native installation

### One command

```bash
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh
```

[install.sh](install.sh) downloads the latest release binary, checks it
against the release checksums and runs `ambideploy install --install-docker`;
all installation logic is in the Rust binary. Options:

```bash
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh -s -- --domain deploy.example.com
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo AMBIDEPLOY_VERSION=v0.2.3 sh
```

Without the script:

```bash
cd "$(mktemp -d)" && A=$(dpkg --print-architecture) U=https://github.com/imrancse94/AmbiDeploy/releases/download/v0.2.3; curl -fsSLO $U/ambideploy-linux-$A.tar.gz -fsSLO $U/checksums.sha256 && sha256sum --ignore-missing -c checksums.sha256 && tar xzf ambideploy-linux-$A.tar.gz && sudo ./ambideploy install --install-docker
```

Step by step, the same thing:

```bash
cd "$(mktemp -d)"
A=$(dpkg --print-architecture)          # amd64 or arm64
U=https://github.com/imrancse94/AmbiDeploy/releases/download/v0.2.3
curl -fsSLO "$U/ambideploy-linux-$A.tar.gz"
curl -fsSLO "$U/checksums.sha256"
sha256sum --ignore-missing -c checksums.sha256
tar xzf "ambideploy-linux-$A.tar.gz"
sudo ./ambideploy install --install-docker
```

Optionally verify the signed release manifest first (requires
[cosign](https://docs.sigstore.dev/cosign/system_config/installation/)):

```bash
curl -fsSLO "$U/release-manifest.json" -fsSLO "$U/release-manifest.sigstore.json"
cosign verify-blob release-manifest.json \
  --bundle release-manifest.sigstore.json \
  --certificate-identity-regexp '^https://github.com/imrancse94/AmbiDeploy/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
grep "ambideploy-linux-$A.tar.gz" release-manifest.json    # compare with checksums.sha256
```

A `.deb` is also published (`ambideploy-linux-<arch>.deb`). It installs only
the binary to `/usr/bin/ambideploy`; run `sudo ambideploy install --install-docker`
afterwards.

### After it finishes

The installer prints the dashboard address and the first login:

```text
  Dashboard:  https://203.0.113.10:8443
  Certificate SHA-256: 3f0a…

  Username:  admin
  Password:  (random, shown only once)
```

Open the address, accept the browser warning after comparing the certificate
fingerprint, sign in, and change the password under **Account** (you can turn
on two-factor authentication there too). Allow TCP 8443 in your provider's
firewall; the installer does not change firewalls.

- `--domain deploy.example.com` also serves the dashboard on that domain
  through the proxy with a Let's Encrypt certificate. Issuance against the
  real CA has not been verified yet.
- `--remote-port 9000` changes the port. `--local-only` keeps the dashboard on
  127.0.0.1, reached through `ssh -L 8000:127.0.0.1:8000 user@server`.
- An existing installation keeps its configuration. To add the HTTPS port,
  set `remote_listen = "0.0.0.0:8443"` under `[core]` and restart.

### What the installer does

`ambideploy install` is written in Rust and is idempotent: running it again
keeps existing secrets, configuration and data, and restarts the services so
that a new binary takes effect.

1. Detects the distribution and CPU architecture, and checks root, systemd, memory and disk.
2. Detects Docker Engine, Compose v2 and BuildKit. With `--install-docker` it
   installs the missing ones from `download.docker.com`; without the flag it stops and explains.
3. Checks that ports 80, 443, 8000 and 8443 are free. **It never stops or reconfigures
   an existing web server.** If a port is taken, it stops and tells you what to do.
4. Creates `/opt/ambideploy/{data,secrets,certs,backups,logs,proxy,bin,config}`.
   `data` and `backups` are readable only by the control-plane user.
5. Creates the system users `ambideploy` (control plane), `ambideploy-worker`
   (the only one in the `docker` group) and `ambideploy-proxy`, plus the group
   `ambideploy-ipc` for the local sockets.
6. Generates the AES-256-GCM master key and the two IPC tokens (mode 0600/0640).
   Existing files are never overwritten.
7. Copies itself to `/opt/ambideploy/bin/ambideploy`, links `/usr/local/bin/ambideploy`
   and writes `/opt/ambideploy/config/ambideploy.toml` if none exists.
8. Writes hardened systemd units (`ambideploy-worker`, `ambideploy-core`,
   `ambideploy-proxy`) and a tmpfiles rule for `/run/ambideploy`.
9. Starts the services, waits for the health checks, creates the `admin`
   owner account if there is no account, and prints the address and password.

### Options

| Option | Effect |
|---|---|
| `--install-docker` | Install Docker Engine, Compose and Buildx from Docker's official apt repository, and `git` and `openssh-client` from the distribution, if missing |
| `--lite` | Small servers: install only Docker Engine (no Buildx, Compose, Git or recommended packages). Only image applications can be deployed. See [Small servers](#small-servers) |
| `--port 8000` | Local dashboard port (bound to 127.0.0.1) |
| `--remote-port 8443` | HTTPS dashboard port for other machines |
| `--local-only` | No dashboard access from other machines |
| `--http-port 80` / `--https-port 443` | Proxy ports |
| `--domain deploy.example.com` | Public hostname of this server. The proxy serves the dashboard and webhook endpoints there with an automatic certificate (with `--local-only`, webhooks only) |
| `--external-proxy` | Do not run the built-in proxy |
| `--dry-run` | Print every action without changing anything |
| `--non-interactive` | Never prompt |
| `--base-dir /opt/ambideploy` | Installation directory |

### Small servers

Measured on 2026-12-09 on idle Ubuntu 24.04 arm64 VMs, with no application
deployed (resident memory):

| Process | Memory |
|---|---|
| `ambideploy-core` | 16–20 MB |
| `ambideploy-worker` | 12.5 MB |
| `ambideploy-proxy` | 11–13 MB |
| `dockerd` + `containerd` | 115–135 MB |

AmbiDeploy itself takes about 45 MB; Docker Engine takes most of the rest.
On disk, AmbiDeploy takes 30 MB and the Docker packages about 230 MB with
`--lite`, or about 355 MB with Buildx, Compose and the rootless extras.
`--lite` saves disk, not memory: Docker uses the same memory either way.

On a 512 MB to 1 GB server:

```bash
curl -fsSL https://raw.githubusercontent.com/imrancse94/AmbiDeploy/main/install.sh | sudo sh -s -- --lite
```

- Deploy prebuilt images (built in GitHub Actions and pushed to GHCR, see
  [docs/deploying.md](docs/deploying.md)). Building on the server needs far
  more memory than running the result. With `--lite`, Git, Dockerfile and
  Compose applications fail to build.
- Set memory limits on applications so one of them cannot exhaust the
  server.
- Add swap on servers with less than 1 GiB of RAM. The installer does not
  create it:

  ```bash
  sudo fallocate -l 1G /swapfile && sudo chmod 600 /swapfile
  sudo mkswap /swapfile && sudo swapon /swapfile
  echo '/swapfile none swap sw 0 0' | sudo tee -a /etc/fstab
  ```

- Container logs are capped at 30 MB per container (3 files of 10 MB), and
  only the images of the last five successful builds are kept.

A 512 MB server has room for AmbiDeploy, Docker and one or two small
applications. The installer has not been tried on a real 512 MB server; the
figures above come from larger VMs.

### Lost password

The first password is printed only once. If you lose it, run on the server:

```bash
sudo ambideploy user reset-password admin
```

This ends that user's sessions and deletes their API tokens.

### Users

Add accounts under **Users** in the dashboard. Administrators reach
everything. Developers and viewers see only the projects they are added to
(**Projects → Members**): developers can change and deploy there, viewers can
only read. Create projects and shared credentials as an administrator. See
[SECURITY.md](SECURITY.md) for the limits of this separation.

### Two-factor authentication

Turn it on under **Account** in the dashboard: scan the QR code with an
authenticator app, enter the code, and save the recovery codes. Sign-in then
asks for a code. API clients send it as `totp` to `/api/v1/auth/login`.

If someone loses both the device and the recovery codes, run this on the
server:

```bash
sudo ambideploy user disable-2fa <username>
# Docker Compose installation:
docker compose exec core ambideploy user disable-2fa <username>
```

### Operating

```bash
sudo ambideploy status        # services + checks
sudo ambideploy doctor        # environment diagnostics
sudo ambideploy logs [core|worker|proxy]
sudo ambideploy restart       # application containers keep running
```

Configuration: `/opt/ambideploy/config/ambideploy.toml`. Unknown keys are
rejected. Restart the services after editing.

### Public webhooks and dashboard

With `--domain deploy.example.com` (`core.public_domain` in the config), the
proxy forwards `https://deploy.example.com/api/v1/webhooks/...` to the
control plane, with an automatic certificate. Nothing else on that domain
reaches the control plane. The dashboard stays on `127.0.0.1:8000`.

To serve the whole dashboard on that domain, add this to `ambideploy.toml`
and restart the services:

```toml
[core]
public_domain = "deploy.example.com"
public_dashboard = true
public_url = "https://deploy.example.com"
```

Login attempts are rate limited per user and per client IP. The proxy passes
the real client IP to the control plane. Exposing the dashboard is optional:
the SSH tunnel remains the safer default. In Docker Compose installations,
core runs on the host network and the proxy on a bridge network, so the
public route to the control plane is not available yet.

### HTTPS certificates

Turn on **HTTPS** for a domain (it is on by default), and the proxy serves it
on port 443 once a certificate exists:

- **Automatic (HTTP-01).** The domain's DNS must point at this server and
  port 80 must be reachable from the Internet. The certificate manager
  checks hourly, and right away when a domain changes.
- **Wildcards and DNS-01.** In **SSL Certificates → ACME settings**, add a
  Cloudflare API token with `Zone:Read` and `DNS:Edit` on the zone. Wildcard
  names (`*.example.com`) always use DNS-01. Choose DNS-01 to use it for
  every name, for example when port 80 is closed.
- **Your own certificate.** Upload the PEM chain and key on the same page or
  with `POST /api/v1/certificates`. While it covers a name and is not due for
  renewal, no ACME certificate is requested for that name.
- **Redirect.** Enable **Redirect to HTTPS** per domain. The redirect starts
  only once a certificate is being served.

```bash
ambideploy ssl status          # per-domain state, last error, next attempt
ambideploy ssl list            # stored certificates and expiry
ambideploy ssl renew [domain]  # renew now
ambideploy ssl inspect <domain>
```

To use Let's Encrypt staging (for example while testing a server), add this
to `ambideploy.toml` and restart:

```toml
[acme]
directory = "staging"
```

For Docker Compose, set `AMBIDEPLOY_ACME_DIRECTORY=staging` on the core
service instead. Failed attempts back off from 5 minutes up to 24 hours, and
at least 3 hours after a CA rate limit, so a misconfigured domain does not
use up the Let's Encrypt limits.

Automatic certificates have not yet been verified against a real CA (see
[PROGRESS.md](PROGRESS.md)). Uploaded certificates are fully tested.

### Upgrading

```bash
sudo ambideploy update --dry-run   # download and verify the latest release
sudo ambideploy update             # install it
sudo ambideploy rollback           # undo the last update if needed
```

`update` installs only releases whose manifest is signed with a trusted
release key and whose tarball matches the manifest checksum. Before it
changes anything, it takes a control-plane backup. If the new version does
not become healthy, it rolls back automatically. Application containers keep
running throughout. See [docs/updating.md](docs/updating.md).

Administrators also see a notice in the dashboard when a new release is
out, and can install it under **Updates** with one click, or turn on
automatic updates there.

### Backups

Managed databases and the control plane are backed up from the dashboard
(**Backups**, and each database's page) on a schedule, with optional
S3-compatible offsite copies. `ambideploy backup` and `ambideploy restore`
work on the server itself. See
[docs/databases-and-backups.md](docs/databases-and-backups.md), including
disaster recovery on a new server.

### Removing AmbiDeploy

```bash
sudo ambideploy uninstall --dry-run
sudo ambideploy uninstall
```

This removes the services and the binary. It keeps application containers,
volumes, the database, master key and backups, so a later
`ambideploy install` picks everything up again.

- `--remove-containers` and `--remove-volumes` also delete AmbiDeploy-labelled
  Docker resources.
- `--purge` also deletes the control-plane state.
- `--purge-backups` also deletes the backups.

See [docs/updating.md](docs/updating.md#uninstall).

## Remote agents

A second server can run image applications for this one, with its own proxy. See
[docs/agents.md](docs/agents.md).

## Docker Compose installation

Requires Docker Engine with Compose v2.23 or newer on a Linux host.

```bash
mkdir ambideploy && cd ambideploy
curl -fsSLO https://raw.githubusercontent.com/imrancse94/AmbiDeploy/v0.2.3/compose.yml
docker compose up -d
docker compose exec core ambideploy setup-token
```

Services:

| Service | Runs as | Network | Has |
|---|---|---|---|
| `init` | root, one-shot | none | Creates secrets and gives each service only its own |
| `worker` | uid 0, no capabilities | `ambideploy-worker-egress` bridge, outbound only (Git clones), no published ports | **The Docker socket** (the only service with it), the Docker CLI with the buildx and compose plugins, and git |
| `core` | uid 10001 | host, bound to 127.0.0.1:8000 | Database, master key |
| `proxy` | uid 10001 | `ambideploy-ingress` bridge, ports 80/443 | Only the proxy token |

The worker connects the `ambideploy-proxy` container to each application's
private project network. It does this when the network is created, at startup,
and whenever the proxy container restarts. Applications are never published on
host ports.

Pin the image with `AMBIDEPLOY_IMAGE=ghcr.io/imrancse94/ambideploy:v0.2.3` (the
default in `compose.yml`) or with a digest. No mutable `latest` tag is published.
Other variables: `AMBIDEPLOY_HTTP_PORT`, `AMBIDEPLOY_HTTPS_PORT`.

Data lives in named volumes (`ambideploy_core-data`, `ambideploy_core-secrets`, …).
`docker compose down` keeps them. **`docker compose down -v` deletes the
database and the master key.**

Developing with Compose (builds from the checkout, proxy on 127.0.0.1:8080):

```bash
docker compose -f compose.yml -f compose.dev.yml up -d --build
```

## Troubleshooting

| Symptom | Check |
|---|---|
| Installer stops at the port check | Another service uses 80/443/8000. Stop it yourself or use `--http-port`, `--https-port`, `--port` |
| `ambideploy doctor` reports socket groups | Run `sudo ambideploy install` again, then `sudo ambideploy restart` |
| Domain returns 404 | Domain not attached to an application, or the deployment did not succeed (`ambideploy proxy routes`) |
| Domain returns 503 | Every upstream failed its health check (`ambideploy proxy status`) |
| HTTPS handshake fails for a domain | No certificate yet: `ambideploy ssl status` shows the ACME state and last error. Check DNS and that port 80 is reachable |
| `ssl status` shows "the proxy did not confirm the challenge" | The proxy is not running or cannot reach core's socket (`ambideploy doctor`) |
| Deployment fails at `HEALTH_CHECK` | Wrong internal port or health-check path. See `ambideploy app logs <deployment-id>` |
