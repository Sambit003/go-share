package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-share/internal/domain"
	"go-share/internal/repository"
)

// Store implements PostgreSQL-backed repositories using standard database/sql.
type Store struct {
	db *sql.DB
}

// NewStore wraps an opened *sql.DB connection pool.
func NewStore(db *sql.DB) *Store {
	return &Store{db: db}
}

// Open opens a PostgreSQL connection pool using the registered "pgx" driver,
// configures pool limits, and verifies connectivity.
func Open(ctx context.Context, dsn string, maxOpen, maxIdle int) (*Store, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, fmt.Errorf("open postgres connection: %w", err)
	}
	if maxOpen > 0 {
		db.SetMaxOpenConns(maxOpen)
	}
	if maxIdle > 0 {
		db.SetMaxIdleConns(maxIdle)
	}
	db.SetConnMaxLifetime(30 * time.Minute)
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping postgres: %w", err)
	}
	return &Store{db: db}, nil
}

// ApplySchema executes an idempotent SQL migration script against the database.
func (s *Store) ApplySchema(ctx context.Context, schemaSQL string) error {
	if _, err := s.db.ExecContext(ctx, schemaSQL); err != nil {
		return fmt.Errorf("apply database schema: %w", err)
	}
	return nil
}

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
func (s *Store) Close() error                   { return s.db.Close() }

func (s *Store) Users() repository.UserRepository               { return &UserRepo{db: s.db} }
func (s *Store) Files() repository.FileRepository               { return &FileRepo{db: s.db} }
func (s *Store) Shares() repository.ShareRepository             { return &ShareRepo{db: s.db} }
func (s *Store) PQCKeys() repository.PQCKeyRepository           { return &PQCKeyRepo{db: s.db} }
func (s *Store) TrustedPeers() repository.TrustedPeerRepository   { return &TrustedPeerRepo{db: s.db} }
func (s *Store) MeshTransfers() repository.MeshTransferRepository { return &MeshTransferRepo{db: s.db} }

func isUniqueViolation(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "23505") || strings.Contains(msg, "duplicate key") || strings.Contains(msg, "unique constraint")
}

// --- UserRepo ---

// firstAdminAdvisoryLockKey is a fixed 64-bit PostgreSQL transaction-scoped advisory lock key
// ("GOSHARE1" = 0x474f534841524531) serializing initial RoleAdmin registration across replicas.
const firstAdminAdvisoryLockKey int64 = 0x474f534841524531

// CreateFirstAdmin atomically creates the initial RoleAdmin user on an empty PostgreSQL database.
func (s *Store) CreateFirstAdmin(ctx context.Context, user *domain.User) error {
	return (&UserRepo{db: s.db}).CreateFirstAdmin(ctx, user)
}

type UserRepo struct{ db *sql.DB }

func (r *UserRepo) Create(ctx context.Context, user *domain.User) error {
	role := user.Role
	if strings.TrimSpace(role) == "" {
		role = domain.RoleMember
	}
	return r.CreateUserWithRole(ctx, user, role)
}

// CreateFirstAdmin acquires a transaction-scoped PostgreSQL advisory lock (pg_advisory_xact_lock),
// re-checks SELECT COUNT(*) FROM users under READ COMMITTED isolation, and inserts user as
// domain.RoleAdmin only when the database still has 0 users. Concurrent replicas racing on an
// empty database receive domain.ErrConflict once the winner commits.
func (r *UserRepo) CreateFirstAdmin(ctx context.Context, user *domain.User) error {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("begin first-admin tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, firstAdminAdvisoryLockKey); err != nil {
		return fmt.Errorf("acquire first-admin advisory lock: %w", err)
	}

	var count int
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return fmt.Errorf("count users under first-admin lock: %w", err)
	}
	if count > 0 {
		return domain.ErrConflict
	}

	const q = `
		INSERT INTO users (id, email, name, role, password_hash, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := tx.ExecContext(ctx, q,
		user.ID,
		domain.NormalizeEmail(user.Email),
		user.Name,
		domain.RoleAdmin,
		user.PasswordHash,
		user.CreatedAt.UTC(),
		user.UpdatedAt.UTC(),
	); err != nil {
		if isUniqueViolation(err) {
			return domain.ErrConflict
		}
		return fmt.Errorf("insert first admin user: %w", err)
	}

	if err := tx.Commit(); err != nil {
		if isUniqueViolation(err) {
			return domain.ErrConflict
		}
		return fmt.Errorf("commit first-admin tx: %w", err)
	}
	user.Role = domain.RoleAdmin
	return nil
}

func (r *UserRepo) CreateUserWithRole(ctx context.Context, user *domain.User, role string) error {
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = domain.RoleMember
	}
	if !domain.IsValidRole(role) {
		return domain.NewValidationError("role", "must be admin or member")
	}
	const q = `
		INSERT INTO users (id, email, name, role, password_hash, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	_, err := r.db.ExecContext(ctx, q,
		user.ID,
		domain.NormalizeEmail(user.Email),
		user.Name,
		role,
		user.PasswordHash,
		user.CreatedAt.UTC(),
		user.UpdatedAt.UTC(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrConflict
		}
		return fmt.Errorf("insert user: %w", err)
	}
	user.Role = role
	return nil
}

func (r *UserRepo) UpdateUserRole(ctx context.Context, userID, role string) error {
	role = strings.ToLower(strings.TrimSpace(role))
	if !domain.IsValidRole(role) {
		return domain.NewValidationError("role", "must be admin or member")
	}
	const q = `UPDATE users SET role = $1, updated_at = $2 WHERE id = $3`
	res, err := r.db.ExecContext(ctx, q, role, time.Now().UTC(), userID)
	if err != nil {
		return fmt.Errorf("update user role: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *UserRepo) UpsertSynced(ctx context.Context, user *domain.User) error {
	// Never allow synced remote records to escalate local roles or insert admins.
	const q = `
		INSERT INTO users (id, email, name, role, password_hash, created_at, updated_at)
		VALUES ($1, $2, $3, 'member', $4, $5, $6)
		ON CONFLICT (email) DO UPDATE SET
			name = CASE WHEN EXCLUDED.updated_at > users.updated_at THEN EXCLUDED.name ELSE users.name END,
			password_hash = CASE WHEN EXCLUDED.updated_at > users.updated_at THEN EXCLUDED.password_hash ELSE users.password_hash END,
			updated_at = GREATEST(users.updated_at, EXCLUDED.updated_at)`
	_, err := r.db.ExecContext(ctx, q,
		user.ID, domain.NormalizeEmail(user.Email), user.Name, user.PasswordHash,
		user.CreatedAt.UTC(), user.UpdatedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("upsert synced user: %w", err)
	}
	return nil
}

func (r *UserRepo) ListAll(ctx context.Context) ([]domain.User, error) {
	const q = `SELECT id, email, name, role, password_hash, created_at, updated_at FROM users ORDER BY created_at ASC, id ASC`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list users: %w", err)
	}
	defer rows.Close()
	out := make([]domain.User, 0)
	for rows.Next() {
		var u domain.User
		if err := rows.Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.PasswordHash, &u.CreatedAt, &u.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan user: %w", err)
		}
		u.Role = domain.NormalizeRole(u.Role)
		out = append(out, u)
	}
	return out, rows.Err()
}

func (r *UserRepo) ListUsers(ctx context.Context) ([]*domain.User, error) {
	all, err := r.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*domain.User, len(all))
	for i := range all {
		u := all[i]
		out[i] = &u
	}
	return out, nil
}

func (r *UserRepo) CountUsers(ctx context.Context) (int, error) {
	var count int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return 0, fmt.Errorf("count users: %w", err)
	}
	return count, nil
}

func (r *UserRepo) GetByID(ctx context.Context, id string) (*domain.User, error) {
	const q = `SELECT id, email, name, role, password_hash, created_at, updated_at FROM users WHERE id = $1`
	var u domain.User
	err := r.db.QueryRowContext(ctx, q, id).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.PasswordHash, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user by id: %w", err)
	}
	u.Role = domain.NormalizeRole(u.Role)
	return &u, nil
}

func (r *UserRepo) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	const q = `SELECT id, email, name, role, password_hash, created_at, updated_at FROM users WHERE email = $1`
	var u domain.User
	err := r.db.QueryRowContext(ctx, q, domain.NormalizeEmail(email)).Scan(&u.ID, &u.Email, &u.Name, &u.Role, &u.PasswordHash, &u.CreatedAt, &u.UpdatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get user by email: %w", err)
	}
	u.Role = domain.NormalizeRole(u.Role)
	return &u, nil
}

// --- FileRepo ---

type FileRepo struct{ db *sql.DB }

func (r *FileRepo) Create(ctx context.Context, file *domain.File) error {
	repsJSON, _ := json.Marshal(file.Replicas)
	sp := string(file.SyncPolicy)
	if sp == "" {
		sp = string(domain.SyncPolicyLocal)
	}
	ver := file.Version
	if ver <= 0 {
		ver = 1
	}
	const q = `
		INSERT INTO files (id, owner_id, name, folder_path, content_type, size, sha256, sha384, description, storage_key, encryption_mode, wrapped_dek, origin_node_id, replicas_json, sync_policy, version, parent_file_id, deleted_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`
	_, err := r.db.ExecContext(ctx, q,
		file.ID, file.OwnerID, file.Name, file.FolderPath, file.ContentType, file.Size,
		file.SHA256, file.SHA384, file.Description, file.StorageKey, string(file.EncryptionMode),
		file.WrappedDEK, file.OriginNodeID, string(repsJSON), sp, ver, file.ParentFileID, file.DeletedAt, file.CreatedAt.UTC(), file.UpdatedAt.UTC(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrConflict
		}
		return fmt.Errorf("insert file: %w", err)
	}
	return nil
}

func (r *FileRepo) Save(ctx context.Context, file *domain.File) error {
	repsJSON, _ := json.Marshal(file.Replicas)
	sp := string(file.SyncPolicy)
	if sp == "" {
		sp = string(domain.SyncPolicyLocal)
	}
	ver := file.Version
	if ver <= 0 {
		ver = 1
	}
	const q = `
		UPDATE files
		SET name = $2, folder_path = $3, description = $4, storage_key = $5, wrapped_dek = $6,
		    origin_node_id = $7, replicas_json = $8, sync_policy = $9,
		    version = $10, parent_file_id = $11, deleted_at = $12, updated_at = $13
		WHERE id = $1`
	res, err := r.db.ExecContext(ctx, q,
		file.ID, file.Name, file.FolderPath, file.Description, file.StorageKey, file.WrappedDEK,
		file.OriginNodeID, string(repsJSON), sp, ver, file.ParentFileID, file.DeletedAt, file.UpdatedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("save file: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

func (r *FileRepo) UpsertMeshMetadata(ctx context.Context, file *domain.File) error {
	existing, err := r.GetByID(ctx, file.ID)
	if err != nil && !errors.Is(err, domain.ErrNotFound) {
		return err
	}
	merged := *file
	if existing != nil {
		merged = *existing
		if file.StorageKey != "" {
			merged.StorageKey = file.StorageKey
		}
		if len(file.WrappedDEK) > 0 {
			merged.WrappedDEK = append([]byte(nil), file.WrappedDEK...)
		}
		if file.OriginNodeID != "" && merged.OriginNodeID == "" {
			merged.OriginNodeID = file.OriginNodeID
		}
		merged.Replicas = domain.MergeReplicas(existing.Replicas, file.Replicas)
		if file.UpdatedAt.After(existing.UpdatedAt) {
			if file.Name != "" {
				merged.Name = file.Name
			}
			merged.Description = file.Description
			if file.SyncPolicy != "" {
				merged.SyncPolicy = file.SyncPolicy
			}
			merged.UpdatedAt = file.UpdatedAt
		}
	}
	repsJSON, _ := json.Marshal(merged.Replicas)
	sp := string(merged.SyncPolicy)
	if sp == "" {
		sp = string(domain.SyncPolicyLocal)
	}
	ver := merged.Version
	if ver <= 0 {
		ver = 1
	}
	const q = `
		INSERT INTO files (id, owner_id, name, folder_path, content_type, size, sha256, sha384, description, storage_key, encryption_mode, wrapped_dek, origin_node_id, replicas_json, sync_policy, version, parent_file_id, deleted_at, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)
		ON CONFLICT (id) DO UPDATE SET
			name = EXCLUDED.name, folder_path = EXCLUDED.folder_path, description = EXCLUDED.description, storage_key = EXCLUDED.storage_key,
			wrapped_dek = EXCLUDED.wrapped_dek, origin_node_id = EXCLUDED.origin_node_id,
			replicas_json = EXCLUDED.replicas_json, sync_policy = EXCLUDED.sync_policy,
			version = EXCLUDED.version, parent_file_id = EXCLUDED.parent_file_id, deleted_at = EXCLUDED.deleted_at,
			updated_at = EXCLUDED.updated_at`
	_, err = r.db.ExecContext(ctx, q,
		merged.ID, merged.OwnerID, merged.Name, merged.FolderPath, merged.ContentType, merged.Size,
		merged.SHA256, merged.SHA384, merged.Description, merged.StorageKey, string(merged.EncryptionMode),
		merged.WrappedDEK, merged.OriginNodeID, string(repsJSON), sp, ver, merged.ParentFileID, merged.DeletedAt, merged.CreatedAt.UTC(), merged.UpdatedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("upsert mesh file metadata: %w", err)
	}
	return nil
}

func (r *FileRepo) ListAll(ctx context.Context) ([]domain.File, error) {
	const q = `
		SELECT id, owner_id, name, folder_path, content_type, size, sha256, sha384, description, storage_key, encryption_mode, wrapped_dek, origin_node_id, replicas_json, sync_policy, version, parent_file_id, deleted_at, created_at, updated_at
		FROM files ORDER BY created_at ASC`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list all files: %w", err)
	}
	defer rows.Close()
	out := make([]domain.File, 0)
	for rows.Next() {
		var f domain.File
		var encMode, repsJSON, syncPol string
		var deletedAt sql.NullTime
		if err := rows.Scan(
			&f.ID, &f.OwnerID, &f.Name, &f.FolderPath, &f.ContentType, &f.Size,
			&f.SHA256, &f.SHA384, &f.Description, &f.StorageKey, &encMode, &f.WrappedDEK,
			&f.OriginNodeID, &repsJSON, &syncPol, &f.Version, &f.ParentFileID, &deletedAt, &f.CreatedAt, &f.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan file: %w", err)
		}
		if deletedAt.Valid {
			t := deletedAt.Time
			f.DeletedAt = &t
		}
		f.EncryptionMode = domain.EncryptionMode(encMode)
		f.SyncPolicy = domain.SyncPolicy(syncPol)
		_ = json.Unmarshal([]byte(repsJSON), &f.Replicas)
		out = append(out, f)
	}
	return out, rows.Err()
}

func (r *FileRepo) GetByID(ctx context.Context, id string) (*domain.File, error) {
	const q = `
		SELECT id, owner_id, name, folder_path, content_type, size, sha256, sha384, description, storage_key, encryption_mode, wrapped_dek, origin_node_id, replicas_json, sync_policy, version, parent_file_id, deleted_at, created_at, updated_at
		FROM files WHERE id = $1`
	var f domain.File
	var encMode, repsJSON, syncPol string
	var deletedAt sql.NullTime
	err := r.db.QueryRowContext(ctx, q, id).Scan(
		&f.ID, &f.OwnerID, &f.Name, &f.FolderPath, &f.ContentType, &f.Size,
		&f.SHA256, &f.SHA384, &f.Description, &f.StorageKey, &encMode, &f.WrappedDEK,
		&f.OriginNodeID, &repsJSON, &syncPol, &f.Version, &f.ParentFileID, &deletedAt, &f.CreatedAt, &f.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get file by id: %w", err)
	}
	if deletedAt.Valid {
		t := deletedAt.Time
		f.DeletedAt = &t
	}
	f.EncryptionMode = domain.EncryptionMode(encMode)
	f.SyncPolicy = domain.SyncPolicy(syncPol)
	_ = json.Unmarshal([]byte(repsJSON), &f.Replicas)
	return &f, nil
}

func (r *FileRepo) List(ctx context.Context, filter domain.ListFilesFilter) (domain.Page[domain.File], error) {
	filter.Normalize()

	orderCol := "created_at"
	switch filter.SortBy {
	case "name":
		orderCol = "lower(name)"
	case "size":
		orderCol = "size"
	}
	orderDir := "DESC"
	if filter.Order == "asc" {
		orderDir = "ASC"
	}

	var total int
	var rows *sql.Rows
	var err error

	where := "WHERE owner_id = $1 AND deleted_at IS NULL AND parent_file_id = ''"
	args := []any{filter.OwnerID}
	if filter.LocalOnly {
		where += " AND storage_key <> ''"
	}
	if filter.FolderPrefix != "" {
		args = append(args, filter.FolderPrefix, filter.FolderPrefix+"/%")
		where += fmt.Sprintf(" AND (folder_path = $%d OR folder_path LIKE $%d)", len(args)-1, len(args))
	}
	if filter.Query != "" {
		args = append(args, "%"+filter.Query+"%")
		where += fmt.Sprintf(" AND (name ILIKE $%d OR description ILIKE $%d OR folder_path ILIKE $%d)", len(args), len(args), len(args))
	}

	if err = r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM files `+where, args...).Scan(&total); err != nil {
		return domain.Page[domain.File]{}, fmt.Errorf("count files: %w", err)
	}
	qArgs := append(append([]any(nil), args...), filter.Limit, filter.Offset)
	q := fmt.Sprintf(`
		SELECT id, owner_id, name, folder_path, content_type, size, sha256, sha384, description, storage_key, encryption_mode, wrapped_dek, origin_node_id, replicas_json, sync_policy, version, parent_file_id, deleted_at, created_at, updated_at
		FROM files
		%s
		ORDER BY %s %s, id ASC
		LIMIT $%d OFFSET $%d`, where, orderCol, orderDir, len(args)+1, len(args)+2)
	rows, err = r.db.QueryContext(ctx, q, qArgs...)
	if err != nil {
		return domain.Page[domain.File]{}, fmt.Errorf("list files: %w", err)
	}
	defer rows.Close()

	items := make([]domain.File, 0)
	for rows.Next() {
		var f domain.File
		var encMode, repsJSON, syncPol string
		var deletedAt sql.NullTime
		if err := rows.Scan(
			&f.ID, &f.OwnerID, &f.Name, &f.FolderPath, &f.ContentType, &f.Size,
			&f.SHA256, &f.SHA384, &f.Description, &f.StorageKey, &encMode, &f.WrappedDEK,
			&f.OriginNodeID, &repsJSON, &syncPol, &f.Version, &f.ParentFileID, &deletedAt, &f.CreatedAt, &f.UpdatedAt,
		); err != nil {
			return domain.Page[domain.File]{}, fmt.Errorf("scan file row: %w", err)
		}
		if deletedAt.Valid {
			t := deletedAt.Time
			f.DeletedAt = &t
		}
		f.EncryptionMode = domain.EncryptionMode(encMode)
		f.SyncPolicy = domain.SyncPolicy(syncPol)
		_ = json.Unmarshal([]byte(repsJSON), &f.Replicas)
		items = append(items, f)
	}
	if err := rows.Err(); err != nil {
		return domain.Page[domain.File]{}, fmt.Errorf("iterate file rows: %w", err)
	}

	return domain.Page[domain.File]{
		Items:  items,
		Total:  total,
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}, nil
}

func (r *FileRepo) UpdateMetadata(ctx context.Context, id, name, description string, updatedAt time.Time) (*domain.File, error) {
	const q = `
		UPDATE files
		SET name = $1, description = $2, updated_at = $3
		WHERE id = $4
		RETURNING id, owner_id, name, content_type, size, sha256, sha384, description, storage_key, encryption_mode, wrapped_dek, created_at, updated_at`
	var f domain.File
	var encMode string
	err := r.db.QueryRowContext(ctx, q, name, description, updatedAt.UTC(), id).Scan(
		&f.ID, &f.OwnerID, &f.Name, &f.ContentType, &f.Size,
		&f.SHA256, &f.SHA384, &f.Description, &f.StorageKey, &encMode, &f.WrappedDEK,
		&f.CreatedAt, &f.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("update file metadata: %w", err)
	}
	f.EncryptionMode = domain.EncryptionMode(encMode)
	return &f, nil
}

func (r *FileRepo) Delete(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM files WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete file: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// --- ShareRepo ---

type ShareRepo struct{ db *sql.DB }

func (r *ShareRepo) CreateLink(ctx context.Context, link *domain.ShareLink) error {
	const q = `
		INSERT INTO share_links (id, file_id, created_by, token_hash, encrypted_token, password_hash, expires_at, max_downloads, download_count, revoked_at, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)`
	_, err := r.db.ExecContext(ctx, q,
		link.ID, link.FileID, link.CreatedBy, link.TokenHash, link.EncryptedToken, link.PasswordHash,
		link.ExpiresAt, link.MaxDownloads, link.DownloadCount, link.RevokedAt, link.CreatedAt.UTC(),
	)
	if err != nil {
		if isUniqueViolation(err) {
			return domain.ErrConflict
		}
		return fmt.Errorf("insert share link: %w", err)
	}
	return nil
}

func scanShareLink(scanner interface{ Scan(dest ...any) error }) (*domain.ShareLink, error) {
	var l domain.ShareLink
	var expiresAt, revokedAt sql.NullTime
	var maxDownloads sql.NullInt64
	if err := scanner.Scan(
		&l.ID, &l.FileID, &l.CreatedBy, &l.TokenHash, &l.EncryptedToken, &l.PasswordHash,
		&expiresAt, &maxDownloads, &l.DownloadCount, &revokedAt, &l.CreatedAt,
	); err != nil {
		return nil, err
	}
	if expiresAt.Valid {
		t := expiresAt.Time
		l.ExpiresAt = &t
	}
	if maxDownloads.Valid {
		m := int(maxDownloads.Int64)
		l.MaxDownloads = &m
	}
	if revokedAt.Valid {
		t := revokedAt.Time
		l.RevokedAt = &t
	}
	l.HasPassword = l.PasswordHash != ""
	return &l, nil
}

func (r *ShareRepo) GetLinkByID(ctx context.Context, id string) (*domain.ShareLink, error) {
	const q = `
		SELECT id, file_id, created_by, token_hash, encrypted_token, password_hash, expires_at, max_downloads, download_count, revoked_at, created_at
		FROM share_links WHERE id = $1`
	l, err := scanShareLink(r.db.QueryRowContext(ctx, q, id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get share link by id: %w", err)
	}
	return l, nil
}

func (r *ShareRepo) GetLinkByTokenHash(ctx context.Context, tokenHash string) (*domain.ShareLink, error) {
	const q = `
		SELECT id, file_id, created_by, token_hash, encrypted_token, password_hash, expires_at, max_downloads, download_count, revoked_at, created_at
		FROM share_links WHERE token_hash = $1`
	l, err := scanShareLink(r.db.QueryRowContext(ctx, q, tokenHash))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get share link by token: %w", err)
	}
	return l, nil
}

func (r *ShareRepo) ListLinksByFile(ctx context.Context, fileID string) ([]domain.ShareLink, error) {
	const q = `
		SELECT id, file_id, created_by, token_hash, encrypted_token, password_hash, expires_at, max_downloads, download_count, revoked_at, created_at
		FROM share_links WHERE file_id = $1 ORDER BY created_at DESC`
	rows, err := r.db.QueryContext(ctx, q, fileID)
	if err != nil {
		return nil, fmt.Errorf("list share links: %w", err)
	}
	defer rows.Close()

	out := make([]domain.ShareLink, 0)
	for rows.Next() {
		l, err := scanShareLink(rows)
		if err != nil {
			return nil, fmt.Errorf("scan share link: %w", err)
		}
		out = append(out, *l)
	}
	return out, rows.Err()
}

func (r *ShareRepo) RevokeLink(ctx context.Context, id string, revokedAt time.Time) error {
	res, err := r.db.ExecContext(ctx, `UPDATE share_links SET revoked_at = $1 WHERE id = $2`, revokedAt.UTC(), id)
	if err != nil {
		return fmt.Errorf("revoke share link: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// ConsumeLinkDownload atomically checks active constraints and increments download_count.
func (r *ShareRepo) ConsumeLinkDownload(ctx context.Context, id string, now time.Time) error {
	const q = `
		UPDATE share_links
		SET download_count = download_count + 1
		WHERE id = $1
		  AND revoked_at IS NULL
		  AND (expires_at IS NULL OR expires_at > $2)
		  AND (max_downloads IS NULL OR download_count < max_downloads)`
	res, err := r.db.ExecContext(ctx, q, id, now.UTC())
	if err != nil {
		return fmt.Errorf("consume share link download: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 1 {
		return nil
	}
	// Determine exact domain error when the atomic guard failed.
	l, err := r.GetLinkByID(ctx, id)
	if err != nil {
		return err
	}
	if err := l.ValidateActive(now); err != nil {
		return err
	}
	return domain.ErrDownloadLimitReached
}

func (r *ShareRepo) UpsertFileShare(ctx context.Context, share *domain.FileShare) error {
	const q = `
		INSERT INTO file_shares (id, file_id, owner_id, recipient_id, role, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (file_id, recipient_id)
		DO UPDATE SET role = EXCLUDED.role, updated_at = EXCLUDED.updated_at
		RETURNING id, created_at`
	return r.db.QueryRowContext(ctx, q,
		share.ID, share.FileID, share.OwnerID, share.RecipientID, string(share.Role),
		share.CreatedAt.UTC(), share.UpdatedAt.UTC(),
	).Scan(&share.ID, &share.CreatedAt)
}

func (r *ShareRepo) GetFileShare(ctx context.Context, fileID, recipientID string) (*domain.FileShare, error) {
	const q = `
		SELECT fs.id, fs.file_id, fs.owner_id, fs.recipient_id, u.email, fs.role, fs.created_at, fs.updated_at
		FROM file_shares fs
		JOIN users u ON u.id = fs.recipient_id
		WHERE fs.file_id = $1 AND fs.recipient_id = $2`
	var sh domain.FileShare
	var role string
	err := r.db.QueryRowContext(ctx, q, fileID, recipientID).Scan(
		&sh.ID, &sh.FileID, &sh.OwnerID, &sh.RecipientID, &sh.RecipientEmail, &role, &sh.CreatedAt, &sh.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get file share: %w", err)
	}
	sh.Role = domain.ShareRole(role)
	return &sh, nil
}

func (r *ShareRepo) GetFileShareByID(ctx context.Context, id string) (*domain.FileShare, error) {
	const q = `
		SELECT fs.id, fs.file_id, fs.owner_id, fs.recipient_id, u.email, fs.role, fs.created_at, fs.updated_at
		FROM file_shares fs
		JOIN users u ON u.id = fs.recipient_id
		WHERE fs.id = $1`
	var sh domain.FileShare
	var role string
	err := r.db.QueryRowContext(ctx, q, id).Scan(
		&sh.ID, &sh.FileID, &sh.OwnerID, &sh.RecipientID, &sh.RecipientEmail, &role, &sh.CreatedAt, &sh.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get file share by id: %w", err)
	}
	sh.Role = domain.ShareRole(role)
	return &sh, nil
}

func (r *ShareRepo) ListFileShares(ctx context.Context, fileID string) ([]domain.FileShare, error) {
	const q = `
		SELECT fs.id, fs.file_id, fs.owner_id, fs.recipient_id, u.email, fs.role, fs.created_at, fs.updated_at
		FROM file_shares fs
		JOIN users u ON u.id = fs.recipient_id
		WHERE fs.file_id = $1
		ORDER BY fs.created_at DESC`
	rows, err := r.db.QueryContext(ctx, q, fileID)
	if err != nil {
		return nil, fmt.Errorf("list file shares: %w", err)
	}
	defer rows.Close()

	out := make([]domain.FileShare, 0)
	for rows.Next() {
		var sh domain.FileShare
		var role string
		if err := rows.Scan(&sh.ID, &sh.FileID, &sh.OwnerID, &sh.RecipientID, &sh.RecipientEmail, &role, &sh.CreatedAt, &sh.UpdatedAt); err != nil {
			return nil, fmt.Errorf("scan file share: %w", err)
		}
		sh.Role = domain.ShareRole(role)
		out = append(out, sh)
	}
	return out, rows.Err()
}

func (r *ShareRepo) ListSharedWithUser(ctx context.Context, recipientID string, limit, offset int) (domain.Page[domain.SharedFileView], error) {
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	var total int
	if err := r.db.QueryRowContext(ctx, `
		SELECT COUNT(*)
		FROM file_shares fs
		JOIN files f ON f.id = fs.file_id
		WHERE fs.recipient_id = $1 AND f.deleted_at IS NULL AND COALESCE(f.parent_file_id, '') = ''`, recipientID).Scan(&total); err != nil {
		return domain.Page[domain.SharedFileView]{}, fmt.Errorf("count shared files: %w", err)
	}

	const q = `
		SELECT f.id, f.owner_id, f.name, f.content_type, f.size, f.sha256, f.sha384, f.description, f.storage_key, f.encryption_mode, f.wrapped_dek, f.created_at, f.updated_at,
		       fs.id, fs.role, fs.created_at
		FROM file_shares fs
		JOIN files f ON f.id = fs.file_id
		WHERE fs.recipient_id = $1 AND f.deleted_at IS NULL AND COALESCE(f.parent_file_id, '') = ''
		ORDER BY fs.created_at DESC
		LIMIT $2 OFFSET $3`
	rows, err := r.db.QueryContext(ctx, q, recipientID, limit, offset)
	if err != nil {
		return domain.Page[domain.SharedFileView]{}, fmt.Errorf("list shared files: %w", err)
	}
	defer rows.Close()

	items := make([]domain.SharedFileView, 0)
	for rows.Next() {
		var v domain.SharedFileView
		var encMode, role string
		if err := rows.Scan(
			&v.File.ID, &v.File.OwnerID, &v.File.Name, &v.File.ContentType, &v.File.Size,
			&v.File.SHA256, &v.File.SHA384, &v.File.Description, &v.File.StorageKey, &encMode, &v.File.WrappedDEK,
			&v.File.CreatedAt, &v.File.UpdatedAt,
			&v.ShareID, &role, &v.SharedAt,
		); err != nil {
			return domain.Page[domain.SharedFileView]{}, fmt.Errorf("scan shared file view: %w", err)
		}
		v.File.EncryptionMode = domain.EncryptionMode(encMode)
		v.Role = domain.ShareRole(role)
		items = append(items, v)
	}
	return domain.Page[domain.SharedFileView]{
		Items:  items,
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, rows.Err()
}

func (r *ShareRepo) DeleteFileShare(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM file_shares WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete file share: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// --- PQCKeyRepo ---

type PQCKeyRepo struct{ db *sql.DB }

func (r *PQCKeyRepo) UpsertUserKey(ctx context.Context, key *domain.UserPQCKey) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("begin pqc key tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	if _, err := tx.ExecContext(ctx,
		`UPDATE user_pqc_keys SET revoked_at = $1 WHERE user_id = $2 AND revoked_at IS NULL`,
		key.CreatedAt.UTC(), key.UserID,
	); err != nil {
		return fmt.Errorf("revoke prior pqc keys: %w", err)
	}

	const q = `
		INSERT INTO user_pqc_keys (id, user_id, algorithm, public_key, encrypted_private_key, key_fingerprint, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`
	if _, err := tx.ExecContext(ctx, q,
		key.ID, key.UserID, key.Algorithm, key.PublicKey, key.EncryptedPrivateKey, key.KeyFingerprint, key.CreatedAt.UTC(),
	); err != nil {
		return fmt.Errorf("insert pqc key: %w", err)
	}
	return tx.Commit()
}

func (r *PQCKeyRepo) GetActiveUserKey(ctx context.Context, userID string) (*domain.UserPQCKey, error) {
	const q = `
		SELECT id, user_id, algorithm, public_key, encrypted_private_key, key_fingerprint, created_at, revoked_at
		FROM user_pqc_keys
		WHERE user_id = $1 AND revoked_at IS NULL
		ORDER BY created_at DESC LIMIT 1`
	var k domain.UserPQCKey
	var revoked sql.NullTime
	err := r.db.QueryRowContext(ctx, q, userID).Scan(
		&k.ID, &k.UserID, &k.Algorithm, &k.PublicKey, &k.EncryptedPrivateKey, &k.KeyFingerprint, &k.CreatedAt, &revoked,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get active pqc key: %w", err)
	}
	if revoked.Valid {
		t := revoked.Time
		k.RevokedAt = &t
	}
	return &k, nil
}

func (r *PQCKeyRepo) UpsertFileEnvelope(ctx context.Context, env *domain.FileKeyEnvelope) error {
	const q = `
		INSERT INTO file_key_envelopes (id, file_id, recipient_id, key_id, algorithm, encap, wrapped_dek, created_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
		ON CONFLICT (file_id, recipient_id)
		DO UPDATE SET key_id = EXCLUDED.key_id, algorithm = EXCLUDED.algorithm, encap = EXCLUDED.encap, wrapped_dek = EXCLUDED.wrapped_dek, created_at = EXCLUDED.created_at`
	_, err := r.db.ExecContext(ctx, q,
		env.ID, env.FileID, env.RecipientID, env.KeyID, env.Algorithm, env.Encap, env.WrappedDEK, env.CreatedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("upsert file key envelope: %w", err)
	}
	return nil
}

func (r *PQCKeyRepo) GetFileEnvelope(ctx context.Context, fileID, recipientID string) (*domain.FileKeyEnvelope, error) {
	const q = `
		SELECT id, file_id, recipient_id, key_id, algorithm, encap, wrapped_dek, created_at
		FROM file_key_envelopes WHERE file_id = $1 AND recipient_id = $2`
	var e domain.FileKeyEnvelope
	err := r.db.QueryRowContext(ctx, q, fileID, recipientID).Scan(
		&e.ID, &e.FileID, &e.RecipientID, &e.KeyID, &e.Algorithm, &e.Encap, &e.WrappedDEK, &e.CreatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get file key envelope: %w", err)
	}
	return &e, nil
}

func (r *PQCKeyRepo) DeleteFileEnvelope(ctx context.Context, fileID, recipientID string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM file_key_envelopes WHERE file_id = $1 AND recipient_id = $2`, fileID, recipientID)
	if err != nil {
		return fmt.Errorf("delete file key envelope: %w", err)
	}
	return nil
}

func (r *PQCKeyRepo) ListFileEnvelopes(ctx context.Context, fileID string) ([]domain.FileKeyEnvelope, error) {
	const q = `
		SELECT id, file_id, recipient_id, key_id, algorithm, encap, wrapped_dek, created_at
		FROM file_key_envelopes WHERE file_id = $1 ORDER BY created_at DESC`
	rows, err := r.db.QueryContext(ctx, q, fileID)
	if err != nil {
		return nil, fmt.Errorf("list file key envelopes: %w", err)
	}
	defer rows.Close()

	out := make([]domain.FileKeyEnvelope, 0)
	for rows.Next() {
		var e domain.FileKeyEnvelope
		if err := rows.Scan(&e.ID, &e.FileID, &e.RecipientID, &e.KeyID, &e.Algorithm, &e.Encap, &e.WrappedDEK, &e.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan file key envelope: %w", err)
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// --- TrustedPeerRepo ---

type TrustedPeerRepo struct{ db *sql.DB }

func (r *TrustedPeerRepo) Upsert(ctx context.Context, peer *domain.TrustedPeer) error {
	urlsJSON, err := json.Marshal(peer.BaseURLs)
	if err != nil {
		return fmt.Errorf("marshal peer urls: %w", err)
	}
	const q = `
		INSERT INTO mesh_trusted_peers (node_id, name, hostname, os, arch, base_urls_json, signing_algorithm, signing_public_key, fingerprint_sha384, ca_cert_pem, paired_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
		ON CONFLICT (node_id)
		DO UPDATE SET name = EXCLUDED.name, hostname = EXCLUDED.hostname, os = EXCLUDED.os, arch = EXCLUDED.arch,
		              base_urls_json = EXCLUDED.base_urls_json, signing_algorithm = EXCLUDED.signing_algorithm,
		              signing_public_key = EXCLUDED.signing_public_key, fingerprint_sha384 = EXCLUDED.fingerprint_sha384,
		              ca_cert_pem = EXCLUDED.ca_cert_pem, paired_at = EXCLUDED.paired_at`
	_, err = r.db.ExecContext(ctx, q,
		peer.NodeID, peer.Name, peer.Hostname, peer.OS, peer.Arch, string(urlsJSON),
		peer.SigningAlgorithm, peer.SigningPublicKey, peer.FingerprintSHA384, peer.CACertPEM, peer.PairedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("upsert trusted peer: %w", err)
	}
	return nil
}

func (r *TrustedPeerRepo) GetByNodeID(ctx context.Context, nodeID string) (*domain.TrustedPeer, error) {
	const q = `
		SELECT node_id, name, hostname, os, arch, base_urls_json, signing_algorithm, signing_public_key, fingerprint_sha384, ca_cert_pem, paired_at
		FROM mesh_trusted_peers WHERE node_id = $1`
	var p domain.TrustedPeer
	var urlsJSON string
	err := r.db.QueryRowContext(ctx, q, nodeID).Scan(
		&p.NodeID, &p.Name, &p.Hostname, &p.OS, &p.Arch, &urlsJSON,
		&p.SigningAlgorithm, &p.SigningPublicKey, &p.FingerprintSHA384, &p.CACertPEM, &p.PairedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get trusted peer: %w", err)
	}
	_ = json.Unmarshal([]byte(urlsJSON), &p.BaseURLs)
	return &p, nil
}

func (r *TrustedPeerRepo) List(ctx context.Context) ([]domain.TrustedPeer, error) {
	const q = `
		SELECT node_id, name, hostname, os, arch, base_urls_json, signing_algorithm, signing_public_key, fingerprint_sha384, ca_cert_pem, paired_at
		FROM mesh_trusted_peers ORDER BY paired_at ASC`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list trusted peers: %w", err)
	}
	defer rows.Close()

	out := make([]domain.TrustedPeer, 0)
	for rows.Next() {
		var p domain.TrustedPeer
		var urlsJSON string
		if err := rows.Scan(
			&p.NodeID, &p.Name, &p.Hostname, &p.OS, &p.Arch, &urlsJSON,
			&p.SigningAlgorithm, &p.SigningPublicKey, &p.FingerprintSHA384, &p.CACertPEM, &p.PairedAt,
		); err != nil {
			return nil, fmt.Errorf("scan trusted peer: %w", err)
		}
		_ = json.Unmarshal([]byte(urlsJSON), &p.BaseURLs)
		out = append(out, p)
	}
	return out, rows.Err()
}

func (r *TrustedPeerRepo) Delete(ctx context.Context, nodeID string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM mesh_trusted_peers WHERE node_id = $1`, nodeID)
	if err != nil {
		return fmt.Errorf("delete trusted peer: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

// --- MeshTransferRepo ---

type MeshTransferRepo struct{ db *sql.DB }

func (r *MeshTransferRepo) Upsert(ctx context.Context, job *domain.MeshTransferJob) error {
	const q = `
		INSERT INTO mesh_transfer_jobs (id, owner_id, file_id, file_name, file_sha384, target_node_id, status, attempts, next_retry_at, last_error, created_at, updated_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
		ON CONFLICT (id) DO UPDATE SET
			status = EXCLUDED.status, attempts = EXCLUDED.attempts,
			next_retry_at = EXCLUDED.next_retry_at, last_error = EXCLUDED.last_error,
			updated_at = EXCLUDED.updated_at`
	_, err := r.db.ExecContext(ctx, q,
		job.ID, job.OwnerID, job.FileID, job.FileName, job.FileSHA384, job.TargetNodeID,
		string(job.Status), job.Attempts, job.NextRetryAt.UTC(), job.LastError,
		job.CreatedAt.UTC(), job.UpdatedAt.UTC(),
	)
	if err != nil {
		return fmt.Errorf("upsert mesh transfer job: %w", err)
	}
	return nil
}

func (r *MeshTransferRepo) GetByID(ctx context.Context, id string) (*domain.MeshTransferJob, error) {
	const q = `
		SELECT id, owner_id, file_id, file_name, file_sha384, target_node_id, status, attempts, next_retry_at, last_error, created_at, updated_at
		FROM mesh_transfer_jobs WHERE id = $1`
	var j domain.MeshTransferJob
	var status string
	err := r.db.QueryRowContext(ctx, q, id).Scan(
		&j.ID, &j.OwnerID, &j.FileID, &j.FileName, &j.FileSHA384, &j.TargetNodeID,
		&status, &j.Attempts, &j.NextRetryAt, &j.LastError, &j.CreatedAt, &j.UpdatedAt,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, domain.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get mesh transfer job: %w", err)
	}
	j.Status = domain.MeshTransferStatus(status)
	return &j, nil
}

func (r *MeshTransferRepo) List(ctx context.Context) ([]domain.MeshTransferJob, error) {
	const q = `
		SELECT id, owner_id, file_id, file_name, file_sha384, target_node_id, status, attempts, next_retry_at, last_error, created_at, updated_at
		FROM mesh_transfer_jobs ORDER BY created_at DESC`
	rows, err := r.db.QueryContext(ctx, q)
	if err != nil {
		return nil, fmt.Errorf("list mesh transfer jobs: %w", err)
	}
	defer rows.Close()

	out := make([]domain.MeshTransferJob, 0)
	for rows.Next() {
		var j domain.MeshTransferJob
		var status string
		if err := rows.Scan(
			&j.ID, &j.OwnerID, &j.FileID, &j.FileName, &j.FileSHA384, &j.TargetNodeID,
			&status, &j.Attempts, &j.NextRetryAt, &j.LastError, &j.CreatedAt, &j.UpdatedAt,
		); err != nil {
			return nil, fmt.Errorf("scan mesh transfer job: %w", err)
		}
		j.Status = domain.MeshTransferStatus(status)
		out = append(out, j)
	}
	return out, rows.Err()
}

func (r *MeshTransferRepo) Delete(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `DELETE FROM mesh_transfer_jobs WHERE id = $1`, id)
	if err != nil {
		return fmt.Errorf("delete mesh transfer job: %w", err)
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return domain.ErrNotFound
	}
	return nil
}

var (
	_ repository.UserRepository         = (*UserRepo)(nil)
	_ repository.FileRepository         = (*FileRepo)(nil)
	_ repository.ShareRepository        = (*ShareRepo)(nil)
	_ repository.PQCKeyRepository       = (*PQCKeyRepo)(nil)
	_ repository.TrustedPeerRepository  = (*TrustedPeerRepo)(nil)
	_ repository.MeshTransferRepository = (*MeshTransferRepo)(nil)
	_ repository.HealthChecker          = (*Store)(nil)
)
