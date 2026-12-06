-- 003_pqc_keys.up.sql
-- Adds post-quantum recipient public keys and per-recipient HPKE/ML-KEM DEK envelopes.

ALTER TABLE files DROP CONSTRAINT IF EXISTS files_encryption_mode_check;
ALTER TABLE files ADD CONSTRAINT files_encryption_mode_check
    CHECK (encryption_mode IN ('none', 'managed', 'passphrase', 'pqc'));

CREATE TABLE IF NOT EXISTS user_pqc_keys (
    id                    UUID PRIMARY KEY,
    user_id               UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    algorithm             TEXT NOT NULL,
    public_key            BYTEA NOT NULL,
    encrypted_private_key BYTEA,
    key_fingerprint       TEXT NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    revoked_at            TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS idx_user_pqc_keys_user_active ON user_pqc_keys (user_id, created_at DESC) WHERE revoked_at IS NULL;

CREATE TABLE IF NOT EXISTS file_key_envelopes (
    id           UUID PRIMARY KEY,
    file_id      UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    key_id       UUID NOT NULL REFERENCES user_pqc_keys(id) ON DELETE CASCADE,
    algorithm    TEXT NOT NULL,
    encap        BYTEA NOT NULL,
    wrapped_dek  BYTEA NOT NULL,
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (file_id, recipient_id)
);

CREATE INDEX IF NOT EXISTS idx_file_key_envelopes_recipient ON file_key_envelopes (recipient_id);
