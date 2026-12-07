# Databases and backups

AmbiDeploy can run databases for your applications in Docker, back them up
on a schedule, keep encrypted copies off the server, and restore them. It
also backs up its own state (the control plane) so you can rebuild a server.

- [Databases](#databases)
- [Backups](#backups)
- [Offsite storage (S3-compatible)](#offsite-storage-s3-compatible)
- [Restoring a database](#restoring-a-database)
- [Control-plane backups](#control-plane-backups)
- [Disaster recovery on a new server](#disaster-recovery-on-a-new-server)
- [Limitations](#limitations)

## Databases

| Engine | Image | Suggested versions | Port |
|---|---|---|---|
| PostgreSQL | `postgres` | 17, 16, 15, 14, 18 | 5432 |
| MySQL | `mysql` | 8.4, 8.0 | 3306 |
| MariaDB | `mariadb` | 11.8, 11.4, 10.11 | 3306 |
| Redis | `redis` | 8.2, 7.4, 7.2 | 6379 |
| Valkey | `valkey/valkey` | 8.1, 8.0, 7.2 | 6379 |
| MongoDB | `mongo` | 8.0, 7.0 | 27017 |

Any tag of the official image is accepted (for example `17-alpine`) as long
as it starts with a digit and meets the minimum version: PostgreSQL 13,
MySQL 8, MariaDB 10, Redis/Valkey 7, MongoDB 6.

### Create a database

Dashboard: **Databases → New database**. Pick the project, a name, the
engine and optionally a version and memory limit. The image is pulled on
first use, so the first database of an engine can take a minute.

API:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/databases \
  -H "Authorization: Bearer $AMBIDEPLOY_TOKEN" -H 'Content-Type: application/json' \
  -d '{"project_id":"<project id>","name":"postgres","engine":"postgres","version":"17","memory_limit_mb":512}'
```

AmbiDeploy generates a database (`app`), a user (`app`) and random
passwords, stores the passwords encrypted, and starts the container with a
health check. Data lives in a named Docker volume.

### Connect from an application

The database's **name is its host name** on the project's private network.
Applications in the same project reach it directly, for example
`postgres://app:<password>@postgres:5432/app`. The database page shows
the full connection URL and passwords (to users who may deploy). Add it to
an application as a secret environment variable such as `DATABASE_URL`,
then redeploy the application.

A database and an application in the same project cannot share a name.

Databases are **not reachable from the internet** by default: no port is
published. An administrator can set an **external port** (1024–65535) on
the database page. This publishes the port on all of the server's
interfaces. Restrict it with a firewall, and prefer an SSH tunnel where
you can.

### Change settings

The database page can change the version, memory and CPU limits and the
external port. Any of these re-creates the container. Expect a short
interruption; the data volume is kept.

Minor upgrades (for example 17.1 → 17.4, or a new patch of the same tag) are
safe. **Major upgrades** depend on the engine:

- PostgreSQL major versions need `pg_upgrade` or a dump and restore.
- MySQL and MariaDB upgrade their data directory in place on start.
- MongoDB requires stepping through each major version.

Back up first. Downgrading to an older major version is refused.

### Delete a database

**Danger zone → Delete database** (administrators) removes the container.
The data volume is kept unless you tick **delete data**. Backups are always
kept and stay listed on the Backups page.

## Backups

Each database backup runs the engine's own tool inside the container, so
the copy is consistent while the database is in use:

| Engine | Tool | Format |
|---|---|---|
| PostgreSQL | `pg_dump -Fc` | custom format (compressed) |
| MySQL | `mysqldump --single-transaction` | SQL, gzip-compressed by AmbiDeploy |
| MariaDB | `mariadb-dump --single-transaction` | SQL, gzip-compressed by AmbiDeploy |
| Redis, Valkey | `redis-cli --rdb` / `valkey-cli --rdb` | RDB snapshot |
| MongoDB | `mongodump --archive --gzip` | archive |

The dump streams straight from the worker into an encrypted file. Nothing
unencrypted is written to disk, and a dump that fails or stops early is
discarded rather than saved.

- **Where:** `/opt/ambideploy/backups/databases/<database id>/`, or the
  `backups` volume in a Docker Compose installation. Files are mode 0600.
- **Encryption:** AES-256-GCM in authenticated 64 KiB chunks (the STREAM
  construction). The key is derived from the installation's master key
  with a random salt per file. A file that is truncated, reordered or
  modified fails verification.
- **Integrity:** the SHA-256 of every file is recorded. **Verify** decrypts
  the whole file and checks it without restoring anything.

On the database page:

- **Back up now** starts a manual backup.
- **Back up every N hours** schedules backups. The scheduler checks every
  minute and runs due backups one at a time.
- **Keep backups** sets how many successful backups to keep (default 7).
  Older files and their offsite copies are deleted.

The API equivalents: `POST /api/v1/databases/{id}/backups`,
`GET /api/v1/databases/{id}/backups`, `PUT /api/v1/databases/{id}` with
`backup_interval_hours` and `backup_retention`.

Administrators can **download** a backup file. It stays encrypted. To read
it elsewhere you need the master key, or a portable control-plane backup
that carries the key (see below).

## Offsite storage (S3-compatible)

**Backups → Add offsite storage** takes these fields:

- endpoint, region and bucket
- optional prefix
- access key and secret key
- path-style or virtual-host URLs

When you save, AmbiDeploy writes, reads back and deletes a small test
object, so wrong credentials are caught immediately. The secret key is
stored encrypted.

Choose the destination on a database page, or in the control-plane
schedule, to upload every successful backup after it is written. Files are
encrypted before upload, so the storage provider only sees ciphertext.
Large files use multipart upload in 16 MiB parts.

| Provider | Endpoint | Region |
|---|---|---|
| AWS S3 | `https://s3.<region>.amazonaws.com` | your bucket's region |
| Cloudflare R2 | `https://<account id>.r2.cloudflarestorage.com` | `auto` |
| Backblaze B2 | `https://s3.<region>.backblazeb2.com` | e.g. `us-west-004` |
| MinIO on the same server | `http://127.0.0.1:9000` | `us-east-1` |

Plain `http://` is accepted only for a storage server on the same host.
Give the access key only the permissions it needs: put, get and delete on
the bucket (or prefix). AmbiDeploy does not list or create buckets.

If an upload fails, the backup stays available locally and the list shows
"offsite upload failed" with the reason. If a local file is missing (for
example on a new server), verify and restore download the offsite copy
first.

## Restoring a database

Administrators: tick **replace data** next to a backup and press
**Restore**, or call `POST /api/v1/backups/{id}/restore`. The restore runs
in the background:

1. The backup is verified completely (checksum and authentication). A
   damaged file is refused before anything is changed.
2. A **safety backup** of the current data is taken (trigger
   `pre_restore`). If that fails, nothing is restored.
3. The dump is decrypted as it streams into the engine's restore tool:
   - `pg_restore --clean --if-exists --exit-on-error`
   - `mysql` / `mariadb`
   - `mongorestore --drop`
   - Redis and Valkey: the RDB file replaces the dataset, and the
     container restarts.

The result appears as **Last event** on the database page and in the audit
log. To undo a restore, restore the `pre_restore` backup.

Restores replace the objects contained in the dump. Restoring into a
running application can briefly expose partly restored data, so stop
writers first if that matters.

## Control-plane backups

A control-plane backup contains the SQLite database and the configuration.
The database holds projects, applications, domains, certificates, users and
encrypted secrets.

**From the dashboard** (Backups page, administrators): **Back up now**, or
set a schedule, retention and offsite destination. These backups are
encrypted with the server's master key and do **not** include the key.

**From the command line** on the server:

```bash
# encrypted with this server's master key
sudo ambideploy backup -o /root/ambideploy-cp.ambibak

# portable: protected by a passphrase and INCLUDES the master key
echo 'a long passphrase you keep safe' > /root/backup.pass && chmod 600 /root/backup.pass
sudo ambideploy backup -o /root/ambideploy-cp.ambibak --passphrase-file /root/backup.pass
```

Passphrases must be at least 12 characters. They are stretched with
Argon2id (64 MiB, 3 passes). Without the passphrase a portable backup
cannot be opened.

Restore on the server (AmbiDeploy must be stopped):

```bash
sudo ambideploy restore /root/ambideploy-cp.ambibak --dry-run   # verify and show contents
sudo ambideploy stop
sudo ambideploy restore /root/ambideploy-cp.ambibak [--passphrase-file /root/backup.pass]
sudo ambideploy start
```

`restore` does the following:

1. Verifies the whole file before changing anything.
2. Checks that the backed-up database opens and migrates with this version.
3. Moves the current database to `/opt/ambideploy/data/pre-restore-<time>/`.
4. Restores the master key from a portable backup, keeping the old key in
   that same directory.
5. Leaves the current configuration unchanged and saves the backed-up
   configuration next to the old database, so you can review it.

Docker Compose installation: stop the control plane, then run the restore
in the one-shot `init` service, which can write the data and secrets
volumes:

```bash
docker compose stop core
docker compose run --rm --no-deps init restore /opt/ambideploy/backups/control-plane/<file>
docker compose start core
```

A backup file made elsewhere must first be copied into the `backups`
volume (for example with `docker cp` into a running container that mounts
it). This Docker Compose restore procedure has not been run end to end yet;
the native `ambideploy restore` is tested.

## Disaster recovery on a new server

What you need:

- A portable control-plane backup (`--passphrase-file`) and its
  passphrase. Alternatively, a master-key backup plus a copy of
  `/opt/ambideploy/secrets/master.key`.
- Database backups: from your offsite storage, or copies of
  `/opt/ambideploy/backups`.

Steps:

1. Install AmbiDeploy on the new server (`sudo ./ambideploy install`). Do
   not create an administrator.
2. Copy the control-plane backup to the server, then:

   ```bash
   sudo ambideploy stop
   sudo ambideploy restore ambideploy-cp.ambibak --passphrase-file backup.pass
   sudo ambideploy start
   ```

   If you have the master key file instead, copy it to
   `/opt/ambideploy/secrets/master.key` (mode 0600, owner `ambideploy`)
   before running `restore` without a passphrase.
3. Log in with your old accounts. The applications, domains, certificates
   and secrets are back, but **containers are not**: redeploy each
   application from the dashboard.
4. When the control plane starts, it re-creates the database containers
   with empty volumes. Restore each database's latest backup from its
   page. Backups that were uploaded offsite are downloaded automatically.
   Otherwise, copy `/opt/ambideploy/backups/databases/` from the old
   server first (owner `ambideploy`, mode 0700 for directories and 0600
   for files).
5. Point DNS at the new server. Certificates are restored with the
   database.

## Limitations

- **Application volumes are not backed up yet.** Only managed databases and
  the control plane are. Back up named volumes of your applications
  yourself (`docker volume ls --filter label=io.ambideploy.managed=true`).
- **MySQL and MariaDB restores are not atomic.** A dump is a sequence of
  SQL statements. If the restore tool fails partway, some tables are
  already replaced. Use the `pre_restore` safety backup to go back.
- **Major version upgrades** are not automated (see above).
- **Offsite storage** has been tested against an in-process S3-compatible
  test server, not yet against AWS S3, R2, B2 or MinIO themselves.
- **Database dumps contain one database** (the one AmbiDeploy created).
  For MySQL and MariaDB, users and grants you add yourself are not
  included. For PostgreSQL, roles you add are not included.
- **Backups of a stopped database** are refused: the dump tools need a
  running server.
