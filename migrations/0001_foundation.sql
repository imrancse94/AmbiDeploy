-- AmbiDeploy foundation schema.
-- Timestamps are unix seconds (INTEGER). IDs are UUIDv4 text.

CREATE TABLE settings (
    key        TEXT PRIMARY KEY NOT NULL,
    value      TEXT NOT NULL,
    updated_at INTEGER NOT NULL
);

CREATE TABLE users (
    id            TEXT PRIMARY KEY NOT NULL,
    username      TEXT NOT NULL UNIQUE COLLATE NOCASE,
    password_hash TEXT NOT NULL,
    -- owner | admin | developer | viewer
    role          TEXT NOT NULL CHECK (role IN ('owner','admin','developer','viewer')),
    totp_secret_enc TEXT,
    disabled      INTEGER NOT NULL DEFAULT 0,
    created_at    INTEGER NOT NULL,
    updated_at    INTEGER NOT NULL
);

CREATE TABLE teams (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL UNIQUE,
    created_at INTEGER NOT NULL
);

CREATE TABLE team_members (
    team_id TEXT NOT NULL REFERENCES teams(id) ON DELETE CASCADE,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role    TEXT NOT NULL CHECK (role IN ('admin','developer','viewer')),
    PRIMARY KEY (team_id, user_id)
);

-- Session ids and tokens are stored as SHA-256 hashes only.
CREATE TABLE sessions (
    id_hash      TEXT PRIMARY KEY NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    csrf_token   TEXT NOT NULL,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER NOT NULL,
    last_seen_at INTEGER NOT NULL,
    ip           TEXT,
    user_agent   TEXT
);
CREATE INDEX idx_sessions_user ON sessions(user_id);
CREATE INDEX idx_sessions_expires ON sessions(expires_at);

CREATE TABLE api_tokens (
    id           TEXT PRIMARY KEY NOT NULL,
    user_id      TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name         TEXT NOT NULL,
    token_hash   TEXT NOT NULL UNIQUE,
    created_at   INTEGER NOT NULL,
    expires_at   INTEGER,
    last_used_at INTEGER
);

CREATE TABLE setup_tokens (
    token_hash TEXT PRIMARY KEY NOT NULL,
    expires_at INTEGER NOT NULL,
    used_at    INTEGER
);

CREATE TABLE login_attempts (
    key        TEXT NOT NULL,          -- "ip:<addr>" or "user:<name>"
    at         INTEGER NOT NULL
);
CREATE INDEX idx_login_attempts ON login_attempts(key, at);

CREATE TABLE servers (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('local','remote')),
    address    TEXT,
    status     TEXT NOT NULL DEFAULT 'unknown',
    last_seen_at INTEGER,
    created_at INTEGER NOT NULL
);

CREATE TABLE projects (
    id          TEXT PRIMARY KEY NOT NULL,
    name        TEXT NOT NULL UNIQUE,
    description TEXT NOT NULL DEFAULT '',
    created_at  INTEGER NOT NULL
);

CREATE TABLE project_members (
    project_id TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    user_id    TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role       TEXT NOT NULL CHECK (role IN ('admin','developer','viewer')),
    PRIMARY KEY (project_id, user_id)
);

CREATE TABLE registries (
    id            TEXT PRIMARY KEY NOT NULL,
    name          TEXT NOT NULL UNIQUE,
    server        TEXT NOT NULL,          -- e.g. ghcr.io
    username      TEXT NOT NULL,
    password_enc  TEXT NOT NULL,
    created_at    INTEGER NOT NULL
);

CREATE TABLE applications (
    id                TEXT PRIMARY KEY NOT NULL,
    project_id        TEXT NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
    server_id         TEXT REFERENCES servers(id),
    name              TEXT NOT NULL,
    source_type       TEXT NOT NULL CHECK (source_type IN ('image','dockerfile','compose','git')),
    image             TEXT,
    registry_id       TEXT REFERENCES registries(id) ON DELETE SET NULL,
    internal_port     INTEGER NOT NULL CHECK (internal_port BETWEEN 1 AND 65535),
    replicas          INTEGER NOT NULL DEFAULT 1 CHECK (replicas BETWEEN 1 AND 32),
    cpu_limit_millis  INTEGER CHECK (cpu_limit_millis IS NULL OR cpu_limit_millis > 0),
    memory_limit_mb   INTEGER CHECK (memory_limit_mb IS NULL OR memory_limit_mb >= 16),
    health_check_path TEXT,
    restart_policy    TEXT NOT NULL DEFAULT 'unless-stopped'
                      CHECK (restart_policy IN ('no','always','unless-stopped','on-failure')),
    drain_timeout_secs INTEGER NOT NULL DEFAULT 30,
    current_deployment_id TEXT,
    created_at        INTEGER NOT NULL,
    updated_at        INTEGER NOT NULL,
    UNIQUE (project_id, name)
);
CREATE INDEX idx_apps_project ON applications(project_id);

CREATE TABLE env_vars (
    app_id     TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    key        TEXT NOT NULL,
    value_enc  TEXT NOT NULL,             -- AES-256-GCM envelope
    is_secret  INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL,
    PRIMARY KEY (app_id, key)
);

CREATE TABLE deployments (
    id            TEXT PRIMARY KEY NOT NULL,
    app_id        TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    status        TEXT NOT NULL,
    image         TEXT NOT NULL,
    image_digest  TEXT,
    trigger       TEXT NOT NULL,          -- manual | webhook | rollback | api
    rollback_of   TEXT,
    error         TEXT,
    created_by    TEXT,
    created_at    INTEGER NOT NULL,
    started_at    INTEGER,
    finished_at   INTEGER
);
CREATE INDEX idx_deployments_app ON deployments(app_id, created_at DESC);
CREATE INDEX idx_deployments_status ON deployments(status);

-- Durable job queue. One row per deployment attempt series.
CREATE TABLE deployment_jobs (
    id            TEXT PRIMARY KEY NOT NULL,
    deployment_id TEXT NOT NULL UNIQUE REFERENCES deployments(id) ON DELETE CASCADE,
    app_id        TEXT NOT NULL,
    state         TEXT NOT NULL CHECK (state IN ('pending','running','done')),
    attempts      INTEGER NOT NULL DEFAULT 0,
    run_after     INTEGER NOT NULL,
    locked_at     INTEGER,
    cancel_requested INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX idx_jobs_pending ON deployment_jobs(state, run_after);

CREATE TABLE deployment_logs (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    deployment_id TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    at            INTEGER NOT NULL,
    line          TEXT NOT NULL
);
CREATE INDEX idx_deploy_logs ON deployment_logs(deployment_id, id);

-- Containers started for a deployment and the upstream they expose.
CREATE TABLE deployment_containers (
    deployment_id  TEXT NOT NULL REFERENCES deployments(id) ON DELETE CASCADE,
    container_id   TEXT NOT NULL,
    container_name TEXT NOT NULL,
    replica        INTEGER NOT NULL,
    upstream_host  TEXT,
    upstream_port  INTEGER,
    state          TEXT NOT NULL,          -- running | draining | stopped | removed
    PRIMARY KEY (deployment_id, replica)
);

CREATE TABLE domains (
    id             TEXT PRIMARY KEY NOT NULL,
    app_id         TEXT NOT NULL REFERENCES applications(id) ON DELETE CASCADE,
    domain         TEXT NOT NULL,          -- normalized; may be '*.example.com'
    path_prefix    TEXT NOT NULL DEFAULT '/',
    ssl_enabled    INTEGER NOT NULL DEFAULT 0,
    redirect_https INTEGER NOT NULL DEFAULT 0,
    websocket_enabled INTEGER NOT NULL DEFAULT 1,
    priority       INTEGER NOT NULL DEFAULT 0,
    enabled        INTEGER NOT NULL DEFAULT 1,
    maintenance    INTEGER NOT NULL DEFAULT 0,
    max_body_bytes INTEGER,
    created_at     INTEGER NOT NULL,
    UNIQUE (domain, path_prefix)
);
CREATE INDEX idx_domains_app ON domains(app_id);

-- Activated routing snapshots (last-known-good + history).
CREATE TABLE route_versions (
    version    INTEGER PRIMARY KEY NOT NULL,
    snapshot   TEXT NOT NULL,              -- JSON RouteSnapshot
    created_at INTEGER NOT NULL
);

CREATE TABLE certificates (
    id          TEXT PRIMARY KEY NOT NULL,
    domains     TEXT NOT NULL,             -- JSON array
    source      TEXT NOT NULL CHECK (source IN ('acme','custom')),
    cert_path   TEXT NOT NULL,
    key_path    TEXT NOT NULL,
    not_before  INTEGER NOT NULL,
    not_after   INTEGER NOT NULL,
    created_at  INTEGER NOT NULL
);

CREATE TABLE audit_logs (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    at         INTEGER NOT NULL,
    user_id    TEXT,
    action     TEXT NOT NULL,
    target     TEXT,
    ip         TEXT,
    detail     TEXT
);
CREATE INDEX idx_audit_at ON audit_logs(at DESC);
