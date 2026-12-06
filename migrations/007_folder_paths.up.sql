ALTER TABLE files ADD COLUMN IF NOT EXISTS folder_path TEXT NOT NULL DEFAULT '';
CREATE INDEX IF NOT EXISTS idx_files_owner_folder ON files (owner_id, folder_path);
