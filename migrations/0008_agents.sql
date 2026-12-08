-- Remote agents. `servers` exists since 0001.
ALTER TABLE servers ADD COLUMN join_token_hash TEXT;
ALTER TABLE servers ADD COLUMN join_expires_at INTEGER;
-- SHA-256 of the agent's client certificate. `next` holds a renewed one
-- until the agent first uses it.
ALTER TABLE servers ADD COLUMN cert_fingerprint TEXT;
ALTER TABLE servers ADD COLUMN next_fingerprint TEXT;
ALTER TABLE servers ADD COLUMN info TEXT;
CREATE INDEX idx_servers_fingerprint ON servers(cert_fingerprint);
