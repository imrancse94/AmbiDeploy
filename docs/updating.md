# Updating, rolling back and uninstalling

These commands are for the **native** installation (`ambideploy install`,
systemd). Docker Compose installations are covered
[at the end](#docker-compose-installations). Every command runs as root
(`sudo`), and `--dry-run` shows what would happen without changing anything.

## Update

```bash
sudo ambideploy update                    # latest release
sudo ambideploy update --version v0.2.3   # a specific release
sudo ambideploy update --dry-run          # download and verify only
```

1. **Verify the release.**
   - Download `release-manifest.json` and `release-manifest.sig`.
   - The manifest must carry a valid Ed25519 signature from a trusted key:
     the key built into the installed binary, or one listed in
     `[update] public_keys`.
   - The manifest must name the version you asked for, so an old signed
     manifest cannot be replayed as a newer one.
2. **Verify the binary.**
   - Download `ambideploy-linux-<arch>.tar.gz` and compare its SHA-256 with
     the manifest.
   - Unpack the binary and run it. It must report the expected version.
3. **Ask for confirmation.** `--yes` skips the question; it is required when
   there is no terminal.
4. **Stop core and worker.** Application containers keep running, and the
   proxy keeps routing to them from its cached routes.
5. **Back up the control plane.** The backup is encrypted with the master
   key and saved to `/opt/ambideploy/backups/pre-update/`. The old version
   writes it, so it has the old database schema.
6. **Install the new binary.** The old one is kept as
   `/opt/ambideploy/bin/ambideploy.previous`.
7. **Start worker and core.** Core applies any database migrations. Then
   the proxy restarts.
8. **Check health.** If core is not healthy within 90 seconds, or the proxy
   does not listen again, the update **rolls back automatically**: the
   previous binary and the pre-update database come back.

Updates only move forward. To return to the version you had before the last
update, use `rollback`.

### Offline or mirrored releases

`--from` takes a directory, or an `https://` base URL, that holds the
release files (`release-manifest.json`, `release-manifest.sig`,
`ambideploy-linux-<arch>.tar.gz`):

```bash
sudo ambideploy update --version v0.2.3 --from /root/ambideploy-v0.2.3/
```

The signature and checksum checks are the same.

### Configuration

```toml
[update]
repository = "imrancse94/AmbiDeploy"   # GitHub owner/name used for releases
public_keys = []                        # extra trusted Ed25519 keys (hex)
```

## Updates from the dashboard

Core checks GitHub for a newer release twice a day (one anonymous request to
`api.github.com`). When one exists, administrators see a notice on every
dashboard page, and **Updates** shows the installed and latest versions.

- **Update now** installs the latest release. It runs exactly the update
  above: signed manifest, checksum, pre-update backup, automatic rollback.
  The dashboard is unavailable for about a minute; applications keep
  running.
- **Automatic updates** (off by default) install a new release soon after a
  check finds it. A release that failed to install is not retried
  automatically.
- **Check now** asks GitHub immediately.
- The page shows the result of the last update, including the reason when
  it rolled back.

The same is available in the API: `GET /api/v1/system/update`,
`POST /api/v1/system/update` (install), `POST /api/v1/system/update/check`,
`PUT /api/v1/system/update/auto` with `{"enabled": true}`. All need an
administrator.

How it works: core runs without root, so it cannot replace binaries. It
writes the wanted version to `/opt/ambideploy/data/update/request`. The root
unit `ambideploy-update.path` sees the file and starts
`ambideploy-update.service`, which runs `ambideploy update --from-request`:
it deletes the request, accepts only a release version from it, and runs the
signed update. The result goes to `/opt/ambideploy/update/status.json`. Core
can only ask for a newer signed release; it cannot choose what gets
installed.

Installations made before v0.2.2 do not have these units. After updating
from the command line, run once:

```bash
sudo ambideploy update --refresh-units
```

To turn the checks off, add this to `ambideploy.toml` and restart (Docker
Compose: `AMBIDEPLOY_UPDATE_CHECK=false`):

```toml
[update]
check = false
```

Docker Compose installations show the notice but cannot update themselves:
change `AMBIDEPLOY_IMAGE` as described [below](#docker-compose-installations).

## Rollback

```bash
sudo ambideploy rollback --dry-run
sudo ambideploy rollback
```

Rollback undoes the **last** update:

1. Core and worker stop.
2. The previous binary is reinstalled. The rolled-back one is kept as
   `bin/ambideploy.rolled-back`.
3. The previous binary restores the pre-update backup. The previous version
   does the restore because the newer one would migrate the database forward
   again.
4. Everything starts and is health-checked.

The database that was replaced is kept in `/opt/ambideploy/data/pre-restore-<time>/`.

**Changes made in the control plane after the update are lost**, for
example new applications, domains, deployments and settings. Running
application containers are not touched. However, containers started after
the update are unknown to the restored database. List AmbiDeploy containers
with `docker ps --filter label=io.ambideploy.managed=true`.

Only one rollback step is kept. After a rollback, or after the next update,
there is nothing left to roll back.

## Uninstall

```bash
sudo ambideploy uninstall --dry-run   # shows what is removed and what is kept
sudo ambideploy uninstall
```

By default, uninstall removes only AmbiDeploy itself:

- the systemd units
- `/etc/tmpfiles.d/ambideploy.conf`
- the `/usr/local/bin/ambideploy` link
- `/opt/ambideploy/bin`

It **keeps**:

- application containers, which keep running
- application and database volumes
- the database, master key, certificates and configuration
- backups

Reinstalling with `ambideploy install` picks all of these up again.

Options:

| Option | Also removes |
|---|---|
| `--remove-containers` | containers and networks labelled `io.ambideploy.managed=true` |
| `--remove-volumes` | volumes labelled `io.ambideploy.managed=true`: application data and managed databases. Implies `--remove-containers`. |
| `--purge` | `/opt/ambideploy` state (database, master key, certificates, configuration, proxy and worker state) and the AmbiDeploy system users |
| `--purge-backups` | `/opt/ambideploy/backups` (only with `--purge`) |

Only resources with the AmbiDeploy label are removed. Other containers,
images and volumes are never touched. Deleting data asks for confirmation;
`--yes` skips the question.

## Docker Compose installations

Choose the new version and recreate the services:

```bash
docker compose exec core ambideploy backup -o /opt/ambideploy/backups/before-update.ambibak
AMBIDEPLOY_IMAGE=ghcr.io/imrancse94/ambideploy:v0.2.3 docker compose up -d
```

Keep `AMBIDEPLOY_IMAGE` in an `.env` file next to `compose.yml` so the
version stays pinned. Every release's `release-manifest.json` names the
image by digest, and the image signature can be verified with
`cosign verify`. To go back, set the previous tag again and restore the
backup as described in [docs/databases-and-backups.md](databases-and-backups.md).

## For maintainers: release signing

Releases are signed by the release workflow. One-time setup:

```bash
ambideploy release keygen release-signing.key   # prints the public key
base64 -w0 release-signing.key                  # value for the secret
```

- Repository **variable** `RELEASE_PUBLIC_KEY`: the printed public key.
  Release builds embed it, so installed binaries trust it.
- Repository **secret** `RELEASE_SIGNING_KEY`: the base64 private key.
  Keep an offline copy. Then delete the key file.

The workflow refuses to build a release when either is missing. It runs
`ambideploy release sign` and then `ambideploy release verify`, and it also
signs the manifest with Sigstore (`release-manifest.sigstore.json`).

To rotate keys:

1. Publish one release whose binary has both keys
   (`RELEASE_PUBLIC_KEY=old,new`).
2. Sign later releases with the new key.

Installations can also trust a key by adding it to `[update] public_keys`.

## Limitations

- **The proxy restart interrupts traffic.** It refuses new connections for a
  few seconds, and in-flight requests get Pingora's 30-second graceful
  shutdown. Pingora's socket-handover upgrade is not used yet.
- **Rollback is one step and is not selective.** It restores the whole
  control-plane database from before the update.
- **Releases cannot be checked until they exist.** The update path was
  tested end to end with locally built, locally signed releases (see
  PROGRESS.md). No GitHub release has been published yet, so `update`
  without `--from` has not been run against a real one.
