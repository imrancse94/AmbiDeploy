-- Deployment sources: Git repositories built with a Dockerfile, inline
-- Dockerfiles, Docker Compose, registry credentials, volumes and webhooks.

-- Credentials for cloning private repositories. `secret_enc` holds an
-- access token or an SSH private key, AES-256-GCM encrypted with AAD
-- `git-credential:<id>`.
CREATE TABLE git_credentials (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL UNIQUE,
    kind        TEXT NOT NULL CHECK (kind IN ('token','ssh')),
    username    TEXT NOT NULL DEFAULT '',
    secret_enc  TEXT NOT NULL,
    known_hosts TEXT NOT NULL DEFAULT '',  -- extra trusted SSH host keys
    created_at  INTEGER NOT NULL
);

ALTER TABLE applications ADD COLUMN git_url TEXT;
ALTER TABLE applications ADD COLUMN git_branch TEXT;
ALTER TABLE applications ADD COLUMN git_credential_id TEXT REFERENCES git_credentials(id) ON DELETE SET NULL;
ALTER TABLE applications ADD COLUMN build_context TEXT NOT NULL DEFAULT '.';
ALTER TABLE applications ADD COLUMN dockerfile_path TEXT NOT NULL DEFAULT 'Dockerfile';
ALTER TABLE applications ADD COLUMN dockerfile_inline TEXT;
ALTER TABLE applications ADD COLUMN build_args TEXT NOT NULL DEFAULT '{}';      -- JSON object
ALTER TABLE applications ADD COLUMN compose_inline TEXT;
ALTER TABLE applications ADD COLUMN compose_file TEXT NOT NULL DEFAULT 'compose.yml';
ALTER TABLE applications ADD COLUMN compose_service TEXT;
ALTER TABLE applications ADD COLUMN webhook_secret_enc TEXT;                   -- AAD webhook:<app id>
ALTER TABLE applications ADD COLUMN auto_deploy INTEGER NOT NULL DEFAULT 1;

ALTER TABLE deployments ADD COLUMN commit_sha TEXT;
ALTER TABLE deployments ADD COLUMN source_ref TEXT;

-- Named Docker volumes mounted into an application's containers.
CREATE TABLE app_volumes (
    app_id     TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    name       TEXT NOT NULL,
    mount_path TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    PRIMARY KEY (app_id, name),
    UNIQUE (app_id, mount_path)
);

-- Replay protection for webhooks: each delivery id is accepted once.
CREATE TABLE webhook_deliveries (
    id          TEXT PRIMARY KEY NOT NULL,   -- provider:delivery-id
    app_id      TEXT NOT NULL,
    received_at INTEGER NOT NULL
);
CREATE INDEX idx_webhook_deliveries_at ON webhook_deliveries(received_at);
