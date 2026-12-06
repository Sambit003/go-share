DROP INDEX IF EXISTS idx_files_owner_folder;
ALTER TABLE files DROP COLUMN IF EXISTS folder_path;
