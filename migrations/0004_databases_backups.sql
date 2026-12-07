-- Managed databases, backup destinations and backups.

-- Off-server backup storage (S3-compatible). `secret_enc` holds the secret
-- access key, AES-256-GCM encrypted with AAD `backup-destination:<id>`.
CREATE TABLE backup_destinations (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL CHECK (kind IN ('s3')),
    endpoint    TEXT NOT NULL,             -- https://s3.eu-central-1.amazonaws.com
    region      TEXT NOT NULL,
    bucket      TEXT NOT NULL,
    prefix      TEXT NOT NULL DEFAULT '',
    access_key  TEXT NOT NULL,
    secret_enc  TEXT NOT NULL,
    path_style  INTEGER NOT NULL DEFAULT 1,
    created_at  INTEGER NOT NULL
);

-- Database containers provisioned by AmbiDeploy. Passwords are encrypted
-- with AAD `database:<id>:password` / `database:<id>:root`.
CREATE TABLE databases (
    id                    TEXT PRIMARY KEY NOT NULL,
    project_id            TEXT NOT NULL REFERENCES projects(id) ON DELETE RESTRICT,
    name                  TEXT NOT NULL,
    engine                TEXT NOT NULL CHECK (engine IN ('postgres','mysql','mariadb','redis','valkey','mongodb')),
    version               TEXT NOT NULL,
    db_name               TEXT NOT NULL,
    username              TEXT NOT NULL,
    password_enc          TEXT NOT NULL,
    root_password_enc     TEXT NOT NULL,
    -- creating | running | stopped | failed
    status                TEXT NOT NULL DEFAULT 'creating',
    status_message        TEXT,
    container_id          TEXT,
    image_id              TEXT,
    public_port           INTEGER UNIQUE,
    cpu_limit_millis      INTEGER,
    memory_limit_mb       INTEGER,
    backup_interval_hours INTEGER,          -- NULL: no scheduled backups
    backup_retention      INTEGER NOT NULL DEFAULT 7,
    backup_destination_id TEXT REFERENCES backup_destinations(id) ON DELETE SET NULL,
    created_at            INTEGER NOT NULL,
    updated_at            INTEGER NOT NULL,
    UNIQUE (project_id, name)
);
CREATE INDEX idx_databases_project ON databases(project_id);

-- Backup files. `file_name` is relative to the backups directory; the file
-- is encrypted (see ambideploy_security::backup). Rows of deleted sources
-- are kept so their backups stay restorable or downloadable.
CREATE TABLE backups (
    id             TEXT PRIMARY KEY NOT NULL,
    kind           TEXT NOT NULL CHECK (kind IN ('database','control_plane')),
    source_id      TEXT,                     -- database id; NULL for control plane
    source_name    TEXT NOT NULL,
    engine         TEXT,
    trigger        TEXT NOT NULL CHECK (trigger IN ('manual','scheduled','pre_restore')),
    status         TEXT NOT NULL CHECK (status IN ('running','success','failed')),
    message        TEXT,
    file_name      TEXT,
    size_bytes     INTEGER,
    sha256         TEXT,
    destination_id TEXT REFERENCES backup_destinations(id) ON DELETE SET NULL,
    remote_key     TEXT,
    -- NULL (local only) | uploaded | failed
    remote_status  TEXT,
    created_by     TEXT REFERENCES users(id) ON DELETE SET NULL,
    created_at     INTEGER NOT NULL,
    finished_at    INTEGER
);
CREATE INDEX idx_backups_source ON backups(kind, source_id, created_at DESC);
CREATE INDEX idx_backups_status ON backups(status);
