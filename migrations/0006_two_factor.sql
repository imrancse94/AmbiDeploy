-- Two-factor authentication. users.totp_secret_enc exists since 0001.

-- Secret being enrolled, until a first code confirms it.
ALTER TABLE users ADD COLUMN totp_pending_enc TEXT;
-- Last accepted TOTP time step, so a code cannot be used twice.
ALTER TABLE users ADD COLUMN totp_last_step INTEGER;

CREATE TABLE recovery_codes (
    user_id   TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    code_hash TEXT NOT NULL,
    PRIMARY KEY (user_id, code_hash)
);
