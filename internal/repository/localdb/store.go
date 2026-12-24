package localdb

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
	"go-share/internal/repository"
)

const defaultCompactAfterOps = 1000

// Options configures the durable embedded store.
type Options struct {
	Dir             string // Directory storing snapshot + WAL files (0700 perms)
	SyncMode        string // "full" (fsync every commit, default) or "normal"
	CompactAfterOps int    // Automatic snapshot compaction threshold (default 1000)
	Logger          *slog.Logger
}

// Store implements UserRepository, FileRepository, ShareRepository, and HealthChecker
// backed by an atomic snapshot + CRC32C write-ahead log on local disk.
type Store struct {
	mu              sync.RWMutex
	dir             string
	syncFull        bool
	compactAfterOps int
	logger          *slog.Logger
	lock            *dirLock
	wal             *os.File
	walOps          int
	closed          bool

	users        map[string]domain.User
	usersByEmail map[string]string
	files        map[string]domain.File
	links        map[string]domain.ShareLink
	linksByHash  map[string]string
	shares       map[string]domain.FileShare
	pqcKeys       map[string]domain.UserPQCKey
	envelopes     map[string]domain.FileKeyEnvelope
	trustedPeers  map[string]domain.TrustedPeer
	meshTransfers map[string]domain.MeshTransferJob
}

// Open replays the latest snapshot + WAL, verifies record checksums, acquires an
// exclusive advisory lockfile (state.lock), and returns a ready Store.
func Open(ctx context.Context, opts Options) (*Store, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if strings.TrimSpace(opts.Dir) == "" {
		return nil, errors.New("localdb directory must not be empty")
	}
	absDir, err := filepath.Abs(opts.Dir)
	if err != nil {
		return nil, fmt.Errorf("resolve localdb directory: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("create localdb directory: %w", err)
	}

	syncMode := strings.ToLower(strings.TrimSpace(opts.SyncMode))
	if syncMode == "" {
		syncMode = "full"
	}
	if syncMode != "full" && syncMode != "normal" {
		return nil, fmt.Errorf("unsupported localdb sync mode %q (expected full or normal)", opts.SyncMode)
	}
	compactAfter := opts.CompactAfterOps
	if compactAfter <= 0 {
		compactAfter = defaultCompactAfterOps
	}

	lock, err := acquireDirLock(absDir)
	if err != nil {
		return nil, err
	}

	s := &Store{
		dir:             absDir,
		syncFull:        syncMode == "full",
		compactAfterOps: compactAfter,
		logger:          opts.Logger,
		lock:            lock,
		users:           make(map[string]domain.User),
		usersByEmail:    make(map[string]string),
		files:           make(map[string]domain.File),
		links:           make(map[string]domain.ShareLink),
		linksByHash:     make(map[string]string),
		shares:          make(map[string]domain.FileShare),
		pqcKeys:         make(map[string]domain.UserPQCKey),
		envelopes:       make(map[string]domain.FileKeyEnvelope),
		trustedPeers:    make(map[string]domain.TrustedPeer),
		meshTransfers:   make(map[string]domain.MeshTransferJob),
	}

	snap, err := readSnapshot(absDir)
	if err != nil {
		_ = lock.Release()
		return nil, err
	}
	if snap != nil {
		s.loadSnapshot(snap)
	}

	walPath := filepath.Join(absDir, "wal.log")
	walFile, err := os.OpenFile(walPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		_ = lock.Release()
		return nil, fmt.Errorf("open wal file: %w", err)
	}
	s.wal = walFile

	ops, truncated, err := replayWAL(walFile, s.applyRecordLocked)
	if err != nil {
		_ = walFile.Close()
		_ = lock.Release()
		return nil, err
	}
	s.walOps = ops
	if truncated && s.logger != nil {
		s.logger.Warn("recovered localdb from torn trailing WAL frame", "dir", absDir, "replayed_ops", ops)
	}
	if err := s.ensureAdminRoleOnLoadLocked(); err != nil {
		_ = walFile.Close()
		_ = lock.Release()
		return nil, err
	}

	return s, nil
}

// ensureAdminRoleOnLoadLocked provides v0.3.x snapshot/WAL backward compatibility:
// any user missing a role defaults to "member", and if existing users are present
// without any "admin", the earliest existing user is promoted to "admin".
func (s *Store) ensureAdminRoleOnLoadLocked() error {
	if len(s.users) == 0 {
		return nil
	}
	hasAdmin := false
	var earliestID string
	var earliest domain.User
	for id, u := range s.users {
		if u.Role == "" {
			u.Role = domain.RoleMember
			s.users[id] = u
		}
		if u.Role == domain.RoleAdmin {
			hasAdmin = true
		}
		if earliestID == "" || u.CreatedAt.Before(earliest.CreatedAt) || (u.CreatedAt.Equal(earliest.CreatedAt) && u.ID < earliest.ID) {
			earliestID = id
			earliest = u
		}
	}
	if hasAdmin || earliestID == "" {
		return nil
	}
	now := time.Now().UTC()
	upd := userRoleUpdateOp{
		ID:        earliestID,
		Role:      domain.RoleAdmin,
		UpdatedAt: now,
	}
	if err := s.commitWALAndMaybeCompactLocked(walRecord{Op: opUserRoleUpdate, UserRoleUpdate: &upd}); err != nil {
		return fmt.Errorf("auto-promote earliest user to admin: %w", err)
	}
	earliest.Role = domain.RoleAdmin
	earliest.UpdatedAt = now
	s.users[earliestID] = earliest
	if s.logger != nil {
		s.logger.Info("promoted earliest existing user to admin on upgrade", "user_id", earliest.ID, "email", earliest.Email)
	}
	return s.maybeCompactLocked()
}

func (s *Store) loadSnapshot(snap *snapshotPayload) {
	for id, su := range snap.Users {
		u := su.toDomain()
		s.users[id] = u
		s.usersByEmail[u.Email] = id
	}
	for id, sf := range snap.Files {
		s.files[id] = sf.toDomain()
	}
	for id, sl := range snap.Links {
		cp := sl.toDomain()
		s.links[id] = cp
		s.linksByHash[cp.TokenHash] = id
	}
	for id, sh := range snap.Shares {
		s.shares[id] = sh
	}
	for id, k := range snap.PQCKeys {
		s.pqcKeys[id] = clonePQCKey(k)
	}
	for id, env := range snap.Envelopes {
		s.envelopes[id] = cloneEnvelope(env)
	}
	for id, p := range snap.TrustedPeers {
		s.trustedPeers[id] = p.Clone()
	}
	for id, j := range snap.MeshTransfers {
		s.meshTransfers[id] = j
	}
}

func (s *Store) applyRecordLocked(rec walRecord) error {
	switch rec.Op {
	case opUserCreate:
		if rec.User == nil {
			return errors.New("missing user in wal record")
		}
		u := rec.User.toDomain()
		s.users[u.ID] = u
		s.usersByEmail[u.Email] = u.ID
	case opUserUpsert:
		if rec.User == nil {
			return errors.New("missing user in wal record")
		}
		s.applyUserUpsertLocked(rec.User.toDomain())
	case opUserRoleUpdate:
		if rec.UserRoleUpdate == nil {
			return errors.New("missing user_role_update in wal record")
		}
		if u, ok := s.users[rec.UserRoleUpdate.ID]; ok {
			u.Role = domain.NormalizeRole(rec.UserRoleUpdate.Role)
			if !rec.UserRoleUpdate.UpdatedAt.IsZero() {
				u.UpdatedAt = rec.UserRoleUpdate.UpdatedAt
			}
			s.users[u.ID] = u
		}
	case opFileCreate:
		if rec.File == nil {
			return errors.New("missing file in wal record")
		}
		f := rec.File.toDomain()
		s.files[f.ID] = f
	case opFileUpsertMesh:
		if rec.File == nil {
			return errors.New("missing file in wal record")
		}
		s.applyFileMeshUpsertLocked(rec.File.toDomain())
	case opFileUpdate:
		if rec.FileUpdate == nil {
			return errors.New("missing file_update in wal record")
		}
		if f, ok := s.files[rec.FileUpdate.ID]; ok {
			f.Name = rec.FileUpdate.Name
			f.Description = rec.FileUpdate.Description
			f.UpdatedAt = rec.FileUpdate.UpdatedAt
			s.files[f.ID] = f
		}
	case opFileDelete:
		s.deleteFileLocked(rec.ID)
	case opLinkCreate:
		if rec.Link == nil {
			return errors.New("missing link in wal record")
		}
		cp := rec.Link.toDomain()
		s.links[cp.ID] = cp
		s.linksByHash[cp.TokenHash] = cp.ID
	case opLinkRevoke:
		if l, ok := s.links[rec.ID]; ok && rec.Timestamp != nil {
			t := rec.Timestamp.UTC()
			l.RevokedAt = &t
			s.links[rec.ID] = l
		}
	case opLinkConsume:
		if l, ok := s.links[rec.ID]; ok {
			l.DownloadCount++
			s.links[rec.ID] = l
		}
	case opShareUpsert:
		if rec.Share == nil {
			return errors.New("missing share in wal record")
		}
		s.shares[rec.Share.ID] = *rec.Share
	case opShareDelete:
		delete(s.shares, rec.ID)
	case opPQCKeyUpsert:
		if rec.PQCKey == nil {
			return errors.New("missing pqc_key in wal record")
		}
		s.applyPQCKeyUpsertLocked(*rec.PQCKey)
	case opEnvelopeUpsert:
		if rec.Envelope == nil {
			return errors.New("missing envelope in wal record")
		}
		s.envelopes[rec.Envelope.FileID+"|"+rec.Envelope.RecipientID] = cloneEnvelope(*rec.Envelope)
	case opEnvelopeDelete:
		if rec.EnvelopePair != nil {
			delete(s.envelopes, rec.EnvelopePair.FileID+"|"+rec.EnvelopePair.RecipientID)
		}
	case opPeerUpsert:
		if rec.TrustedPeer == nil {
			return errors.New("missing trusted_peer in wal record")
		}
		s.trustedPeers[rec.TrustedPeer.NodeID] = rec.TrustedPeer.Clone()
	case opPeerDelete:
		delete(s.trustedPeers, rec.ID)
	case opTransferUpsert:
		if rec.TransferJob == nil {
			return errors.New("missing transfer_job in wal record")
		}
		s.meshTransfers[rec.TransferJob.ID] = *rec.TransferJob
	case opTransferDelete:
		delete(s.meshTransfers, rec.ID)
	default:
		return fmt.Errorf("unknown wal op %q", rec.Op)
	}
	return nil
}

func (s *Store) deleteFileLocked(fileID string) {
	delete(s.files, fileID)
	for lid, l := range s.links {
		if l.FileID == fileID {
			delete(s.linksByHash, l.TokenHash)
			delete(s.links, lid)
		}
	}
	for sid, sh := range s.shares {
		if sh.FileID == fileID {
			delete(s.shares, sid)
		}
	}
	for ek, env := range s.envelopes {
		if env.FileID == fileID {
			delete(s.envelopes, ek)
		}
	}
}

func (s *Store) applyPQCKeyUpsertLocked(k domain.UserPQCKey) {
	now := k.CreatedAt.UTC()
	for id, existing := range s.pqcKeys {
		if existing.UserID == k.UserID && existing.RevokedAt == nil && id != k.ID {
			t := now
			existing.RevokedAt = &t
			s.pqcKeys[id] = existing
		}
	}
	s.pqcKeys[k.ID] = clonePQCKey(k)
}

func (s *Store) commitWALAndMaybeCompactLocked(rec walRecord) error {
	if s.closed {
		return errors.New("localdb store is closed")
	}
	if err := appendWALRecord(s.wal, rec, s.syncFull); err != nil {
		return err
	}
	s.walOps++
	return nil
}

func (s *Store) maybeCompactLocked() error {
	if s.walOps < s.compactAfterOps {
		return nil
	}
	return s.compactLocked()
}

// Compact writes an atomic snapshot of current state and rotates/truncates the WAL.
func (s *Store) Compact(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return errors.New("localdb store is closed")
	}
	return s.compactLocked()
}

func (s *Store) compactLocked() error {
	snap := snapshotPayload{
		Version:   snapshotVersion,
		SavedAt:   time.Now().UTC(),
		Users:     make(map[string]storedUser, len(s.users)),
		Files:     make(map[string]storedFile, len(s.files)),
		Links:     make(map[string]storedLink, len(s.links)),
		Shares:    make(map[string]domain.FileShare, len(s.shares)),
		PQCKeys:       make(map[string]domain.UserPQCKey, len(s.pqcKeys)),
		Envelopes:     make(map[string]domain.FileKeyEnvelope, len(s.envelopes)),
		TrustedPeers:  make(map[string]domain.TrustedPeer, len(s.trustedPeers)),
		MeshTransfers: make(map[string]domain.MeshTransferJob, len(s.meshTransfers)),
	}
	for k, v := range s.users {
		snap.Users[k] = toStoredUser(v)
	}
	for k, v := range s.files {
		snap.Files[k] = toStoredFile(v)
	}
	for k, v := range s.links {
		snap.Links[k] = toStoredLink(v)
	}
	for k, v := range s.shares {
		snap.Shares[k] = v
	}
	for k, v := range s.pqcKeys {
		snap.PQCKeys[k] = clonePQCKey(v)
	}
	for k, v := range s.envelopes {
		snap.Envelopes[k] = cloneEnvelope(v)
	}
	for k, v := range s.trustedPeers {
		snap.TrustedPeers[k] = v.Clone()
	}
	for k, v := range s.meshTransfers {
		snap.MeshTransfers[k] = v
	}

	if err := writeSnapshotAtomic(s.dir, snap); err != nil {
		return err
	}
	if err := truncateWAL(s.wal, 0); err != nil {
		return err
	}
	s.walOps = 0
	return nil
}

// Ping verifies the store is open and its WAL handle is healthy.
func (s *Store) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.wal == nil {
		return errors.New("localdb store is closed")
	}
	_, err := s.wal.Stat()
	return err
}

// Close flushes the WAL, closes handles, and releases the exclusive directory lock.
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return nil
	}
	s.closed = true

	var firstErr error
	if s.wal != nil {
		if err := s.wal.Sync(); err != nil && firstErr == nil {
			firstErr = err
		}
		if err := s.wal.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.wal = nil
	}
	if s.lock != nil {
		if err := s.lock.Release(); err != nil && firstErr == nil {
			firstErr = err
		}
		s.lock = nil
	}
	return firstErr
}

func (s *Store) Users() repository.UserRepository               { return &userRepo{s: s} }
func (s *Store) Files() repository.FileRepository               { return &fileRepo{s: s} }
func (s *Store) Shares() repository.ShareRepository             { return &shareRepo{s: s} }
func (s *Store) PQCKeys() repository.PQCKeyRepository           { return &pqcKeyRepo{s: s} }
func (s *Store) TrustedPeers() repository.TrustedPeerRepository   { return &trustedPeerRepo{s: s} }
func (s *Store) MeshTransfers() repository.MeshTransferRepository { return &meshTransferRepo{s: s} }

// --- UserRepository ---

type userRepo struct{ s *Store }

func (r *userRepo) Create(ctx context.Context, user *domain.User) error {
	role := user.Role
	if strings.TrimSpace(role) == "" {
		role = domain.RoleMember
	}
	return r.CreateUserWithRole(ctx, user, role)
}

func (r *userRepo) CreateUserWithRole(ctx context.Context, user *domain.User, role string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = domain.RoleMember
	}
	if !domain.IsValidRole(role) {
		return domain.NewValidationError("role", "must be admin or member")
	}

	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	email := domain.NormalizeEmail(user.Email)
	if _, exists := r.s.usersByEmail[email]; exists {
		return domain.ErrConflict
	}
	if _, exists := r.s.users[user.ID]; exists {
		return domain.ErrConflict
	}

	cp := *user
	cp.Email = email
	cp.Role = role
	user.Role = role
	su := toStoredUser(cp)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opUserCreate, User: &su}); err != nil {
		return err
	}
	r.s.users[cp.ID] = cp
	r.s.usersByEmail[email] = cp.ID
	return r.s.maybeCompactLocked()
}

func (r *userRepo) UpdateUserRole(ctx context.Context, userID, role string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if !domain.IsValidRole(role) {
		return domain.NewValidationError("role", "must be admin or member")
	}

	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	u, ok := r.s.users[userID]
	if !ok {
		return domain.ErrNotFound
	}
	now := time.Now().UTC()
	upd := userRoleUpdateOp{
		ID:        userID,
		Role:      role,
		UpdatedAt: now,
	}
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opUserRoleUpdate, UserRoleUpdate: &upd}); err != nil {
		return err
	}
	u.Role = role
	u.UpdatedAt = now
	r.s.users[userID] = u
	return r.s.maybeCompactLocked()
}

func (s *Store) applyUserUpsertLocked(incoming domain.User) {
	incoming.Email = domain.NormalizeEmail(incoming.Email)
	if existingID, exists := s.usersByEmail[incoming.Email]; exists {
		cur := s.users[existingID]
		canonical := cur
		if canonical.Role == "" {
			canonical.Role = domain.RoleMember
		}
		if incoming.CreatedAt.Before(cur.CreatedAt) || (incoming.CreatedAt.Equal(cur.CreatedAt) && incoming.ID < cur.ID) {
			delete(s.users, cur.ID)
			canonical.ID = incoming.ID
			canonical.CreatedAt = incoming.CreatedAt
		}
		if incoming.UpdatedAt.After(cur.UpdatedAt) {
			canonical.Name = incoming.Name
			canonical.PasswordHash = incoming.PasswordHash
			canonical.UpdatedAt = incoming.UpdatedAt
		}
		// Never allow synced remote records to escalate or overwrite local user roles.
		s.users[canonical.ID] = canonical
		s.usersByEmail[incoming.Email] = canonical.ID
		return
	}
	// Newly synced remote users are never granted admin privileges automatically.
	incoming.Role = domain.RoleMember
	s.users[incoming.ID] = incoming
	s.usersByEmail[incoming.Email] = incoming.ID
}

func (r *userRepo) UpsertSynced(ctx context.Context, user *domain.User) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	cp := *user
	cp.Email = domain.NormalizeEmail(cp.Email)
	cp.Role = domain.RoleMember
	su := toStoredUser(cp)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opUserUpsert, User: &su}); err != nil {
		return err
	}
	r.s.applyUserUpsertLocked(cp)
	return r.s.maybeCompactLocked()
}

func (r *userRepo) ListAll(ctx context.Context) ([]domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	out := make([]domain.User, 0, len(r.s.users))
	for _, u := range r.s.users {
		if u.Role == "" {
			u.Role = domain.RoleMember
		}
		out = append(out, u)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].ID < out[j].ID
		}
		return out[i].CreatedAt.Before(out[j].CreatedAt)
	})
	return out, nil
}

func (r *userRepo) ListUsers(ctx context.Context) ([]*domain.User, error) {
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

func (r *userRepo) CountUsers(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()
	return len(r.s.users), nil
}

func (r *userRepo) GetByID(ctx context.Context, id string) (*domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	u, ok := r.s.users[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	return &u, nil
}

func (r *userRepo) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	id, ok := r.s.usersByEmail[domain.NormalizeEmail(email)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	u := r.s.users[id]
	return &u, nil
}

// --- FileRepository ---

type fileRepo struct{ s *Store }

func (r *fileRepo) Create(ctx context.Context, file *domain.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, exists := r.s.files[file.ID]; exists {
		return domain.ErrConflict
	}
	cp := cloneFile(*file)
	sf := toStoredFile(cp)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opFileCreate, File: &sf}); err != nil {
		return err
	}
	r.s.files[cp.ID] = cp
	return r.s.maybeCompactLocked()
}

func (r *fileRepo) Save(ctx context.Context, file *domain.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, exists := r.s.files[file.ID]; !exists {
		return domain.ErrNotFound
	}
	cp := cloneFile(*file)
	sf := toStoredFile(cp)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opFileCreate, File: &sf}); err != nil {
		return err
	}
	r.s.files[cp.ID] = cp
	return r.s.maybeCompactLocked()
}

func (s *Store) applyFileMeshUpsertLocked(inc domain.File) {
	if cur, ok := s.files[inc.ID]; ok {
		merged := cur
		if inc.StorageKey != "" {
			merged.StorageKey = inc.StorageKey
		}
		if len(inc.WrappedDEK) > 0 {
			merged.WrappedDEK = append([]byte(nil), inc.WrappedDEK...)
		}
		if inc.OriginNodeID != "" && merged.OriginNodeID == "" {
			merged.OriginNodeID = inc.OriginNodeID
		}
		merged.Replicas = domain.MergeReplicas(cur.Replicas, inc.Replicas)
		if inc.UpdatedAt.After(cur.UpdatedAt) {
			if inc.Name != "" {
				merged.Name = inc.Name
			}
			merged.Description = inc.Description
			if inc.SyncPolicy != "" {
				merged.SyncPolicy = inc.SyncPolicy
			}
			merged.UpdatedAt = inc.UpdatedAt
		} else if merged.SyncPolicy == "" && inc.SyncPolicy != "" {
			merged.SyncPolicy = inc.SyncPolicy
		}
		s.files[merged.ID] = merged
		return
	}
	s.files[inc.ID] = cloneFile(inc)
}

func (r *fileRepo) UpsertMeshMetadata(ctx context.Context, file *domain.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	cp := cloneFile(*file)
	sf := toStoredFile(cp)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opFileUpsertMesh, File: &sf}); err != nil {
		return err
	}
	r.s.applyFileMeshUpsertLocked(cp)
	return r.s.maybeCompactLocked()
}

func (r *fileRepo) ListAll(ctx context.Context) ([]domain.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	out := make([]domain.File, 0, len(r.s.files))
	for _, f := range r.s.files {
		out = append(out, cloneFile(f))
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	return out, nil
}

func (r *fileRepo) GetByID(ctx context.Context, id string) (*domain.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	f, ok := r.s.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := cloneFile(f)
	return &cp, nil
}

func (r *fileRepo) List(ctx context.Context, filter domain.ListFilesFilter) (domain.Page[domain.File], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domain.File]{}, err
	}
	filter.Normalize()

	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	q := strings.ToLower(filter.Query)
	matched := make([]domain.File, 0)
	for _, f := range r.s.files {
		if f.OwnerID != filter.OwnerID || !f.IsActive() {
			continue
		}
		if filter.LocalOnly && f.StorageKey == "" {
			continue
		}
		if filter.FolderPrefix != "" && !domain.MatchesFolderPrefix(f.FolderPath, filter.FolderPrefix) {
			continue
		}
		if q != "" && !strings.Contains(strings.ToLower(f.Name), q) && !strings.Contains(strings.ToLower(f.Description), q) && !strings.Contains(strings.ToLower(f.FolderPath), q) {
			continue
		}
		matched = append(matched, cloneFile(f))
	}

	sort.Slice(matched, func(i, j int) bool {
		var less bool
		switch filter.SortBy {
		case "name":
			less = strings.ToLower(matched[i].Name) < strings.ToLower(matched[j].Name)
		case "size":
			less = matched[i].Size < matched[j].Size
		default:
			if matched[i].CreatedAt.Equal(matched[j].CreatedAt) {
				less = matched[i].ID < matched[j].ID
			} else {
				less = matched[i].CreatedAt.Before(matched[j].CreatedAt)
			}
		}
		if filter.Order == "desc" {
			return !less
		}
		return less
	})

	total := len(matched)
	start := filter.Offset
	if start > total {
		start = total
	}
	end := start + filter.Limit
	if end > total {
		end = total
	}
	return domain.Page[domain.File]{
		Items:  matched[start:end],
		Total:  total,
		Limit:  filter.Limit,
		Offset: filter.Offset,
	}, nil
}

func (r *fileRepo) UpdateMetadata(ctx context.Context, id, name, description string, updatedAt time.Time) (*domain.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	f, ok := r.s.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	upd := fileUpdateOp{
		ID:          id,
		Name:        name,
		Description: description,
		UpdatedAt:   updatedAt.UTC(),
	}
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opFileUpdate, FileUpdate: &upd}); err != nil {
		return nil, err
	}
	f.Name = upd.Name
	f.Description = upd.Description
	f.UpdatedAt = upd.UpdatedAt
	r.s.files[id] = f
	if err := r.s.maybeCompactLocked(); err != nil {
		return nil, err
	}
	cp := cloneFile(f)
	return &cp, nil
}

func (r *fileRepo) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, ok := r.s.files[id]; !ok {
		return domain.ErrNotFound
	}
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opFileDelete, ID: id}); err != nil {
		return err
	}
	r.s.deleteFileLocked(id)
	return r.s.maybeCompactLocked()
}

// --- ShareRepository ---

type shareRepo struct{ s *Store }

func (r *shareRepo) CreateLink(ctx context.Context, link *domain.ShareLink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, exists := r.s.linksByHash[link.TokenHash]; exists {
		return domain.ErrConflict
	}
	cp := cloneLink(*link)
	cp.Token = "" // Plaintext share token is never persisted.
	sl := toStoredLink(cp)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opLinkCreate, Link: &sl}); err != nil {
		return err
	}
	r.s.links[cp.ID] = cp
	r.s.linksByHash[cp.TokenHash] = cp.ID
	return r.s.maybeCompactLocked()
}

func (r *shareRepo) GetLinkByID(ctx context.Context, id string) (*domain.ShareLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	l, ok := r.s.links[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := cloneLink(l)
	return &cp, nil
}

func (r *shareRepo) GetLinkByTokenHash(ctx context.Context, tokenHash string) (*domain.ShareLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	id, ok := r.s.linksByHash[tokenHash]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := cloneLink(r.s.links[id])
	return &cp, nil
}

func (r *shareRepo) ListLinksByFile(ctx context.Context, fileID string) ([]domain.ShareLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	out := make([]domain.ShareLink, 0)
	for _, l := range r.s.links {
		if l.FileID == fileID {
			out = append(out, cloneLink(l))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (r *shareRepo) RevokeLink(ctx context.Context, id string, revokedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	l, ok := r.s.links[id]
	if !ok {
		return domain.ErrNotFound
	}
	t := revokedAt.UTC()
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opLinkRevoke, ID: id, Timestamp: &t}); err != nil {
		return err
	}
	l.RevokedAt = &t
	r.s.links[id] = l
	return r.s.maybeCompactLocked()
}

func (r *shareRepo) ConsumeLinkDownload(ctx context.Context, id string, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	l, ok := r.s.links[id]
	if !ok {
		return domain.ErrNotFound
	}
	if err := l.ValidateActive(now); err != nil {
		return err
	}
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opLinkConsume, ID: id}); err != nil {
		return err
	}
	l.DownloadCount++
	r.s.links[id] = l
	return r.s.maybeCompactLocked()
}

func (r *shareRepo) UpsertFileShare(ctx context.Context, share *domain.FileShare) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	target := *share
	for id, existing := range r.s.shares {
		if existing.FileID == share.FileID && existing.RecipientID == share.RecipientID {
			target = existing
			target.Role = share.Role
			target.UpdatedAt = share.UpdatedAt.UTC()
			if share.RecipientEmail != "" {
				target.RecipientEmail = share.RecipientEmail
			}
			share.ID = id
			share.CreatedAt = existing.CreatedAt
			break
		}
	}

	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opShareUpsert, Share: &target}); err != nil {
		return err
	}
	r.s.shares[target.ID] = target
	return r.s.maybeCompactLocked()
}

func (r *shareRepo) GetFileShare(ctx context.Context, fileID, recipientID string) (*domain.FileShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	for _, sh := range r.s.shares {
		if sh.FileID == fileID && sh.RecipientID == recipientID {
			if u, ok := r.s.users[sh.RecipientID]; ok {
				sh.RecipientEmail = u.Email
			}
			return &sh, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (r *shareRepo) GetFileShareByID(ctx context.Context, id string) (*domain.FileShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	sh, ok := r.s.shares[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if u, ok := r.s.users[sh.RecipientID]; ok {
		sh.RecipientEmail = u.Email
	}
	return &sh, nil
}

func (r *shareRepo) ListFileShares(ctx context.Context, fileID string) ([]domain.FileShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	out := make([]domain.FileShare, 0)
	for _, sh := range r.s.shares {
		if sh.FileID == fileID {
			if u, ok := r.s.users[sh.RecipientID]; ok {
				sh.RecipientEmail = u.Email
			}
			out = append(out, sh)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (r *shareRepo) ListSharedWithUser(ctx context.Context, recipientID string, limit, offset int) (domain.Page[domain.SharedFileView], error) {
	if err := ctx.Err(); err != nil {
		return domain.Page[domain.SharedFileView]{}, err
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	if offset < 0 {
		offset = 0
	}

	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	views := make([]domain.SharedFileView, 0)
	for _, sh := range r.s.shares {
		if sh.RecipientID != recipientID {
			continue
		}
		f, ok := r.s.files[sh.FileID]
		if !ok || !f.IsActive() {
			continue
		}
		views = append(views, domain.SharedFileView{
			File:     cloneFile(f),
			ShareID:  sh.ID,
			Role:     sh.Role,
			SharedAt: sh.CreatedAt,
		})
	}
	sort.Slice(views, func(i, j int) bool {
		return views[i].SharedAt.After(views[j].SharedAt)
	})

	total := len(views)
	start := offset
	if start > total {
		start = total
	}
	end := start + limit
	if end > total {
		end = total
	}
	return domain.Page[domain.SharedFileView]{
		Items:  views[start:end],
		Total:  total,
		Limit:  limit,
		Offset: offset,
	}, nil
}

func (r *shareRepo) DeleteFileShare(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, ok := r.s.shares[id]; !ok {
		return domain.ErrNotFound
	}
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opShareDelete, ID: id}); err != nil {
		return err
	}
	delete(r.s.shares, id)
	return r.s.maybeCompactLocked()
}

func cloneFile(f domain.File) domain.File {
	if f.WrappedDEK != nil {
		f.WrappedDEK = append([]byte(nil), f.WrappedDEK...)
	}
	if f.Replicas != nil {
		f.Replicas = append([]string(nil), f.Replicas...)
	}
	if f.DeletedAt != nil {
		t := *f.DeletedAt
		f.DeletedAt = &t
	}
	return f
}

func cloneLink(l domain.ShareLink) domain.ShareLink {
	if l.ExpiresAt != nil {
		t := *l.ExpiresAt
		l.ExpiresAt = &t
	}
	if l.MaxDownloads != nil {
		m := *l.MaxDownloads
		l.MaxDownloads = &m
	}
	if l.RevokedAt != nil {
		t := *l.RevokedAt
		l.RevokedAt = &t
	}
	l.HasPassword = l.PasswordHash != ""
	return l
}

// --- PQCKeyRepository ---

type pqcKeyRepo struct{ s *Store }

func (r *pqcKeyRepo) UpsertUserKey(ctx context.Context, key *domain.UserPQCKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	cp := clonePQCKey(*key)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opPQCKeyUpsert, PQCKey: &cp}); err != nil {
		return err
	}
	r.s.applyPQCKeyUpsertLocked(cp)
	return r.s.maybeCompactLocked()
}

func (r *pqcKeyRepo) GetActiveUserKey(ctx context.Context, userID string) (*domain.UserPQCKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	var latest *domain.UserPQCKey
	for _, k := range r.s.pqcKeys {
		if k.UserID != userID || k.RevokedAt != nil {
			continue
		}
		if latest == nil || k.CreatedAt.After(latest.CreatedAt) {
			cp := clonePQCKey(k)
			latest = &cp
		}
	}
	if latest == nil {
		return nil, domain.ErrNotFound
	}
	return latest, nil
}

func (r *pqcKeyRepo) UpsertFileEnvelope(ctx context.Context, env *domain.FileKeyEnvelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	cp := cloneEnvelope(*env)
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opEnvelopeUpsert, Envelope: &cp}); err != nil {
		return err
	}
	r.s.envelopes[cp.FileID+"|"+cp.RecipientID] = cp
	return r.s.maybeCompactLocked()
}

func (r *pqcKeyRepo) GetFileEnvelope(ctx context.Context, fileID, recipientID string) (*domain.FileKeyEnvelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	env, ok := r.s.envelopes[fileID+"|"+recipientID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := cloneEnvelope(env)
	return &cp, nil
}

func (r *pqcKeyRepo) DeleteFileEnvelope(ctx context.Context, fileID, recipientID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{
		Op:           opEnvelopeDelete,
		EnvelopePair: &envelopePairOp{FileID: fileID, RecipientID: recipientID},
	}); err != nil {
		return err
	}
	delete(r.s.envelopes, fileID+"|"+recipientID)
	return r.s.maybeCompactLocked()
}

func (r *pqcKeyRepo) ListFileEnvelopes(ctx context.Context, fileID string) ([]domain.FileKeyEnvelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	out := make([]domain.FileKeyEnvelope, 0)
	for _, env := range r.s.envelopes {
		if env.FileID == fileID {
			out = append(out, cloneEnvelope(env))
		}
	}
	return out, nil
}

func clonePQCKey(k domain.UserPQCKey) domain.UserPQCKey {
	if k.PublicKey != nil {
		k.PublicKey = append([]byte(nil), k.PublicKey...)
	}
	if k.EncryptedPrivateKey != nil {
		k.EncryptedPrivateKey = append([]byte(nil), k.EncryptedPrivateKey...)
	}
	if k.RevokedAt != nil {
		t := *k.RevokedAt
		k.RevokedAt = &t
	}
	return k
}

func cloneEnvelope(e domain.FileKeyEnvelope) domain.FileKeyEnvelope {
	if e.Encap != nil {
		e.Encap = append([]byte(nil), e.Encap...)
	}
	if e.WrappedDEK != nil {
		e.WrappedDEK = append([]byte(nil), e.WrappedDEK...)
	}
	return e
}

// --- TrustedPeerRepository ---

type trustedPeerRepo struct{ s *Store }

func (r *trustedPeerRepo) Upsert(ctx context.Context, peer *domain.TrustedPeer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	cp := peer.Clone()
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opPeerUpsert, TrustedPeer: &cp}); err != nil {
		return err
	}
	r.s.trustedPeers[cp.NodeID] = cp
	return r.s.maybeCompactLocked()
}

func (r *trustedPeerRepo) GetByNodeID(ctx context.Context, nodeID string) (*domain.TrustedPeer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	p, ok := r.s.trustedPeers[nodeID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := p.Clone()
	return &cp, nil
}

func (r *trustedPeerRepo) List(ctx context.Context) ([]domain.TrustedPeer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	out := make([]domain.TrustedPeer, 0, len(r.s.trustedPeers))
	for _, p := range r.s.trustedPeers {
		out = append(out, p.Clone())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].PairedAt.Before(out[j].PairedAt) })
	return out, nil
}

func (r *trustedPeerRepo) Delete(ctx context.Context, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, ok := r.s.trustedPeers[nodeID]; !ok {
		return domain.ErrNotFound
	}
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opPeerDelete, ID: nodeID}); err != nil {
		return err
	}
	delete(r.s.trustedPeers, nodeID)
	return r.s.maybeCompactLocked()
}

// --- MeshTransferRepository ---

type meshTransferRepo struct{ s *Store }

func (r *meshTransferRepo) Upsert(ctx context.Context, job *domain.MeshTransferJob) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	cp := *job
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opTransferUpsert, TransferJob: &cp}); err != nil {
		return err
	}
	r.s.meshTransfers[cp.ID] = cp
	return r.s.maybeCompactLocked()
}

func (r *meshTransferRepo) GetByID(ctx context.Context, id string) (*domain.MeshTransferJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	j, ok := r.s.meshTransfers[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := j
	return &cp, nil
}

func (r *meshTransferRepo) List(ctx context.Context) ([]domain.MeshTransferJob, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.RLock()
	defer r.s.mu.RUnlock()

	out := make([]domain.MeshTransferJob, 0, len(r.s.meshTransfers))
	for _, j := range r.s.meshTransfers {
		out = append(out, j)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CreatedAt.After(out[j].CreatedAt) })
	return out, nil
}

func (r *meshTransferRepo) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, ok := r.s.meshTransfers[id]; !ok {
		return domain.ErrNotFound
	}
	if err := r.s.commitWALAndMaybeCompactLocked(walRecord{Op: opTransferDelete, ID: id}); err != nil {
		return err
	}
	delete(r.s.meshTransfers, id)
	return r.s.maybeCompactLocked()
}

var (
	_ repository.UserRepository         = (*userRepo)(nil)
	_ repository.FileRepository         = (*fileRepo)(nil)
	_ repository.ShareRepository        = (*shareRepo)(nil)
	_ repository.PQCKeyRepository       = (*pqcKeyRepo)(nil)
	_ repository.TrustedPeerRepository  = (*trustedPeerRepo)(nil)
	_ repository.MeshTransferRepository = (*meshTransferRepo)(nil)
	_ repository.HealthChecker          = (*Store)(nil)
)
