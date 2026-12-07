-- Phase 4: certificates are stored in the database, with private keys
-- encrypted (AES-256-GCM, master key outside the database). The 0001 table
-- (file paths) was never written to, so it is replaced.
DROP TABLE certificates;

CREATE TABLE certificates (
    id          TEXT PRIMARY KEY NOT NULL,
    names       TEXT NOT NULL,             -- JSON array of DNS names
    source      TEXT NOT NULL CHECK (source IN ('acme','custom')),
    issuer      TEXT NOT NULL DEFAULT '',
    cert_pem    TEXT NOT NULL,
    key_enc     TEXT NOT NULL,             -- encrypted PEM private key
    not_before  INTEGER NOT NULL,
    not_after   INTEGER NOT NULL,
    created_at  INTEGER NOT NULL
);
CREATE INDEX idx_certificates_not_after ON certificates(not_after);

-- One ACME account per directory URL.
CREATE TABLE acme_accounts (
    directory       TEXT PRIMARY KEY NOT NULL,
    credentials_enc TEXT NOT NULL,          -- encrypted instant-acme credentials JSON
    email           TEXT,
    created_at      INTEGER NOT NULL
);

-- Issuance state per certificate name (a domain or *.domain), used for
-- status display, retry backoff and rate-limit protection.
CREATE TABLE acme_orders (
    name            TEXT PRIMARY KEY NOT NULL,
    status          TEXT NOT NULL CHECK (status IN ('pending','issuing','valid','failed')),
    challenge       TEXT NOT NULL DEFAULT 'http-01',
    certificate_id  TEXT REFERENCES certificates(id) ON DELETE SET NULL,
    failures        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    updated_at      INTEGER NOT NULL
);
