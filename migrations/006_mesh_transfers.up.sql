CREATE TABLE IF NOT EXISTS mesh_transfer_jobs (
    id             TEXT PRIMARY KEY,
    owner_id       TEXT NOT NULL,
    file_id        TEXT NOT NULL,
    file_name      TEXT NOT NULL DEFAULT '',
    file_sha384    TEXT NOT NULL DEFAULT '',
    target_node_id TEXT NOT NULL,
    status         TEXT NOT NULL DEFAULT 'pending',
    attempts       INTEGER NOT NULL DEFAULT 0,
    next_retry_at  TIMESTAMPTZ NOT NULL,
    last_error     TEXT NOT NULL DEFAULT '',
    created_at     TIMESTAMPTZ NOT NULL,
    updated_at     TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mesh_transfer_jobs_owner ON mesh_transfer_jobs (owner_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_mesh_transfer_jobs_target_status ON mesh_transfer_jobs (target_node_id, status, next_retry_at);
