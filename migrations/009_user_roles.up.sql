ALTER TABLE users ADD COLUMN IF NOT EXISTS role TEXT NOT NULL DEFAULT 'member';

-- Promote the earliest existing user to 'admin' on v0.3.x upgrades so owners are never locked out.
UPDATE users
SET role = 'admin'
WHERE id = (
    SELECT id FROM users ORDER BY created_at ASC, id ASC LIMIT 1
)
AND NOT EXISTS (
    SELECT 1 FROM users WHERE role = 'admin'
);
