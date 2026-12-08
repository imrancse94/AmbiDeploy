CREATE TABLE notification_channels (
    id         TEXT PRIMARY KEY NOT NULL,
    name       TEXT NOT NULL UNIQUE,
    kind       TEXT NOT NULL CHECK (kind IN ('webhook','slack','discord','telegram')),
    config_enc TEXT NOT NULL,              -- encrypted JSON (URLs hold tokens)
    events     TEXT NOT NULL,              -- comma-separated event names
    created_at INTEGER NOT NULL
);

-- Outbox. (channel, dedupe_key) makes each event go out once per channel.
CREATE TABLE notification_deliveries (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    channel_id      TEXT NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
    dedupe_key      TEXT NOT NULL,
    event           TEXT NOT NULL,
    message         TEXT NOT NULL,
    status          TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','sent','failed')),
    attempts        INTEGER NOT NULL DEFAULT 0,
    next_attempt_at INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    created_at      INTEGER NOT NULL,
    UNIQUE (channel_id, dedupe_key)
);
CREATE INDEX idx_notification_due ON notification_deliveries(status, next_attempt_at);
