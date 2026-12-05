-- 002_sha384_digest.up.sql
-- Adds CNSA 2.0 SHA-384 digest column to files table idempotently.

ALTER TABLE files ADD COLUMN IF NOT EXISTS sha384 TEXT NOT NULL DEFAULT '';
