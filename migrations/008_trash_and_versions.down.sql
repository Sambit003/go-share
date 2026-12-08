DROP INDEX IF EXISTS idx_files_deleted_at;
DROP INDEX IF EXISTS idx_files_parent_file_id;
ALTER TABLE files DROP COLUMN IF EXISTS deleted_at;
ALTER TABLE files DROP COLUMN IF EXISTS parent_file_id;
ALTER TABLE files DROP COLUMN IF EXISTS version;
