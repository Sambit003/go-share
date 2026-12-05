-- 001_initial_schema.up.sql
-- Initial production schema for go-share

CREATE TABLE IF NOT EXISTS users (
    id            UUID PRIMARY KEY,
    email         TEXT NOT NULL UNIQUE,
    name          TEXT NOT NULL DEFAULT '',
    password_hash TEXT NOT NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS files (
    id              UUID PRIMARY KEY,
    owner_id        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    name            TEXT NOT NULL,
    content_type    TEXT NOT NULL DEFAULT 'application/octet-stream',
    size            BIGINT NOT NULL CHECK (size >= 0),
    sha256          TEXT NOT NULL,
    sha384          TEXT NOT NULL DEFAULT '',
    description     TEXT NOT NULL DEFAULT '',
    storage_key     TEXT NOT NULL UNIQUE,
    encryption_mode TEXT NOT NULL DEFAULT 'none' CHECK (encryption_mode IN ('none', 'managed', 'passphrase')),
    wrapped_dek     BYTEA,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_files_owner_created ON files (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_files_owner_name ON files (owner_id, lower(name));

CREATE TABLE IF NOT EXISTS share_links (
    id             UUID PRIMARY KEY,
    file_id        UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    created_by     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash     TEXT NOT NULL UNIQUE,
    password_hash  TEXT NOT NULL DEFAULT '',
    expires_at     TIMESTAMPTZ,
    max_downloads  INTEGER CHECK (max_downloads IS NULL OR max_downloads > 0),
    download_count INTEGER NOT NULL DEFAULT 0 CHECK (download_count >= 0),
    revoked_at     TIMESTAMPTZ,
    created_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_share_links_file_id ON share_links (file_id, created_at DESC);

CREATE TABLE IF NOT EXISTS file_shares (
    id           UUID PRIMARY KEY,
    file_id      UUID NOT NULL REFERENCES files(id) ON DELETE CASCADE,
    owner_id     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    recipient_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    role         TEXT NOT NULL CHECK (role IN ('viewer', 'editor')),
    created_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    UNIQUE (file_id, recipient_id)
);

CREATE INDEX IF NOT EXISTS idx_file_shares_recipient ON file_shares (recipient_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_file_shares_file ON file_shares (file_id);
