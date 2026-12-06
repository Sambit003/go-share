CREATE TABLE IF NOT EXISTS mesh_trusted_peers (
    node_id            TEXT PRIMARY KEY,
    name               TEXT NOT NULL,
    hostname           TEXT NOT NULL DEFAULT '',
    os                 TEXT NOT NULL DEFAULT '',
    arch               TEXT NOT NULL DEFAULT '',
    base_urls_json     TEXT NOT NULL DEFAULT '[]',
    signing_algorithm  TEXT NOT NULL,
    signing_public_key BYTEA NOT NULL,
    fingerprint_sha384 TEXT NOT NULL,
    ca_cert_pem        BYTEA,
    paired_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
