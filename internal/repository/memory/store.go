package memory

import (
	"context"
	"sort"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
	"go-share/internal/repository"
)

var (
	_ repository.UserRepository   = (*Store)(nil)
	_ repository.ShareRepository  = (*Store)(nil)
	_ repository.PQCKeyRepository = (*Store)(nil)
	_ repository.HealthChecker    = (*Store)(nil)
)

// Store is a thread-safe in-memory implementation of all repository interfaces
// for fast unit/integration testing and zero-setup local development.
type Store struct {
	mu           sync.RWMutex
	users        map[string]domain.User
	usersByEmail map[string]string
	files        map[string]domain.File
	links        map[string]domain.ShareLink
	linksByHash  map[string]string
	shares       map[string]domain.FileShare
	pqcKeys      map[string]domain.UserPQCKey      // keyID -> key
	envelopes     map[string]domain.FileKeyEnvelope // fileID|recipientID -> envelope
	trustedPeers  map[string]domain.TrustedPeer     // nodeID -> trusted peer
	meshTransfers map[string]domain.MeshTransferJob // jobID -> transfer job
}

// NewStore creates a new empty in-memory Store.
func NewStore() *Store {
	return &Store{
		users:         make(map[string]domain.User),
		usersByEmail:  make(map[string]string),
		files:         make(map[string]domain.File),
		links:         make(map[string]domain.ShareLink),
		linksByHash:   make(map[string]string),
		shares:        make(map[string]domain.FileShare),
		pqcKeys:       make(map[string]domain.UserPQCKey),
		envelopes:     make(map[string]domain.FileKeyEnvelope),
		trustedPeers:  make(map[string]domain.TrustedPeer),
		meshTransfers: make(map[string]domain.MeshTransferJob),
	}
}

func (s *Store) Ping(ctx context.Context) error { return ctx.Err() }
func (s *Store) Close() error                   { return nil }

// --- UserRepository ---

func (s *Store) Create(ctx context.Context, user *domain.User) error {
	role := user.Role
	if strings.TrimSpace(role) == "" {
		role = domain.RoleMember
	}
	return s.CreateUserWithRole(ctx, user, role)
}

func (s *Store) CreateUserWithRole(ctx context.Context, user *domain.User, role string) error {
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

	s.mu.Lock()
	defer s.mu.Unlock()

	email := domain.NormalizeEmail(user.Email)
	if _, exists := s.usersByEmail[email]; exists {
		return domain.ErrConflict
	}
	if _, exists := s.users[user.ID]; exists {
		return domain.ErrConflict
	}
	cp := *user
	cp.Email = email
	cp.Role = role
	user.Role = role
	s.users[cp.ID] = cp
	s.usersByEmail[email] = cp.ID
	return nil
}

func (s *Store) UpdateUserRole(ctx context.Context, userID, role string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if !domain.IsValidRole(role) {
		return domain.NewValidationError("role", "must be admin or member")
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	u, ok := s.users[userID]
	if !ok {
		return domain.ErrNotFound
	}
	u.Role = role
	u.UpdatedAt = time.Now().UTC()
	s.users[userID] = u
	return nil
}

func (s *Store) GetByID(ctx context.Context, id string) (*domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	u, ok := s.users[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if u.Role == "" {
		u.Role = domain.RoleMember
	}
	cp := u
	return &cp, nil
}

func (s *Store) GetByEmail(ctx context.Context, email string) (*domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	id, ok := s.usersByEmail[domain.NormalizeEmail(email)]
	if !ok {
		return nil, domain.ErrNotFound
	}
	u := s.users[id]
	if u.Role == "" {
		u.Role = domain.RoleMember
	}
	return &u, nil
}

// UpsertSynced merges a federated user record deterministically by email:
// keeps earliest CreatedAt (tie-broken by smaller ID) as canonical ID, and adopts newer UpdatedAt fields.
// Synced remote records can never escalate an existing or new local user's role to admin.
func (s *Store) UpsertSynced(ctx context.Context, user *domain.User) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	email := domain.NormalizeEmail(user.Email)
	incoming := *user
	incoming.Email = email

	if existingID, exists := s.usersByEmail[email]; exists {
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
		s.users[canonical.ID] = canonical
		s.usersByEmail[email] = canonical.ID
		return nil
	}
	incoming.Role = domain.RoleMember
	s.users[incoming.ID] = incoming
	s.usersByEmail[email] = incoming.ID
	return nil
}

func (s *Store) ListAll(ctx context.Context) ([]domain.User, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]domain.User, 0, len(s.users))
	for _, u := range s.users {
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

func (s *Store) ListUsers(ctx context.Context) ([]*domain.User, error) {
	all, err := s.ListAll(ctx)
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

func (s *Store) CountUsers(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.users), nil
}

// --- FileRepository ---

// FileRepo wraps Store to satisfy repository.FileRepository without method name collisions on Create/GetByID.
type FileRepo struct{ s *Store }

func (s *Store) Files() repository.FileRepository               { return &FileRepo{s: s} }
func (s *Store) Users() repository.UserRepository               { return s }
func (s *Store) Shares() repository.ShareRepository             { return s }
func (s *Store) PQCKeys() repository.PQCKeyRepository           { return s }
func (s *Store) TrustedPeers() repository.TrustedPeerRepository   { return &TrustedPeerRepo{s: s} }
func (s *Store) MeshTransfers() repository.MeshTransferRepository { return &MeshTransferRepo{s: s} }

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

func (r *FileRepo) Create(ctx context.Context, file *domain.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, exists := r.s.files[file.ID]; exists {
		return domain.ErrConflict
	}
	r.s.files[file.ID] = cloneFile(*file)
	return nil
}

func (r *FileRepo) Save(ctx context.Context, file *domain.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, exists := r.s.files[file.ID]; !exists {
		return domain.ErrNotFound
	}
	r.s.files[file.ID] = cloneFile(*file)
	return nil
}

func (r *FileRepo) UpsertMeshMetadata(ctx context.Context, file *domain.File) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	inc := cloneFile(*file)
	if cur, ok := r.s.files[inc.ID]; ok {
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
		r.s.files[merged.ID] = merged
		return nil
	}
	r.s.files[inc.ID] = inc
	return nil
}

func (r *FileRepo) ListAll(ctx context.Context) ([]domain.File, error) {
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

func (r *FileRepo) GetByID(ctx context.Context, id string) (*domain.File, error) {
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

func (r *FileRepo) List(ctx context.Context, filter domain.ListFilesFilter) (domain.Page[domain.File], error) {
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

func (r *FileRepo) UpdateMetadata(ctx context.Context, id, name, description string, updatedAt time.Time) (*domain.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	f, ok := r.s.files[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	f.Name = name
	f.Description = description
	f.UpdatedAt = updatedAt
	r.s.files[id] = f
	cp := cloneFile(f)
	return &cp, nil
}

func (r *FileRepo) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()

	if _, ok := r.s.files[id]; !ok {
		return domain.ErrNotFound
	}
	delete(r.s.files, id)
	// Cascade delete share links and file shares (matching Postgres ON DELETE CASCADE).
	for lid, l := range r.s.links {
		if l.FileID == id {
			delete(r.s.linksByHash, l.TokenHash)
			delete(r.s.links, lid)
		}
	}
	for sid, sh := range r.s.shares {
		if sh.FileID == id {
			delete(r.s.shares, sid)
		}
	}
	for ek, env := range r.s.envelopes {
		if env.FileID == id {
			delete(r.s.envelopes, ek)
		}
	}
	return nil
}

// --- ShareRepository ---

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

func (s *Store) CreateLink(ctx context.Context, link *domain.ShareLink) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, exists := s.linksByHash[link.TokenHash]; exists {
		return domain.ErrConflict
	}
	cp := cloneLink(*link)
	cp.Token = "" // Plaintext share token is never persisted.
	s.links[cp.ID] = cp
	s.linksByHash[cp.TokenHash] = cp.ID
	return nil
}

func (s *Store) GetLinkByID(ctx context.Context, id string) (*domain.ShareLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	l, ok := s.links[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := cloneLink(l)
	return &cp, nil
}

func (s *Store) GetLinkByTokenHash(ctx context.Context, tokenHash string) (*domain.ShareLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	id, ok := s.linksByHash[tokenHash]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := cloneLink(s.links[id])
	return &cp, nil
}

func (s *Store) ListLinksByFile(ctx context.Context, fileID string) ([]domain.ShareLink, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]domain.ShareLink, 0)
	for _, l := range s.links {
		if l.FileID == fileID {
			out = append(out, cloneLink(l))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out, nil
}

func (s *Store) RevokeLink(ctx context.Context, id string, revokedAt time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	l, ok := s.links[id]
	if !ok {
		return domain.ErrNotFound
	}
	t := revokedAt.UTC()
	l.RevokedAt = &t
	s.links[id] = l
	return nil
}

func (s *Store) ConsumeLinkDownload(ctx context.Context, id string, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	l, ok := s.links[id]
	if !ok {
		return domain.ErrNotFound
	}
	if err := l.ValidateActive(now); err != nil {
		return err
	}
	l.DownloadCount++
	s.links[id] = l
	return nil
}

func (s *Store) UpsertFileShare(ctx context.Context, share *domain.FileShare) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	for id, existing := range s.shares {
		if existing.FileID == share.FileID && existing.RecipientID == share.RecipientID {
			existing.Role = share.Role
			existing.UpdatedAt = share.UpdatedAt
			s.shares[id] = existing
			share.ID = existing.ID
			share.CreatedAt = existing.CreatedAt
			return nil
		}
	}
	s.shares[share.ID] = *share
	return nil
}

func (s *Store) GetFileShare(ctx context.Context, fileID, recipientID string) (*domain.FileShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	for _, sh := range s.shares {
		if sh.FileID == fileID && sh.RecipientID == recipientID {
			cp := sh
			if u, ok := s.users[cp.RecipientID]; ok {
				cp.RecipientEmail = u.Email
			}
			return &cp, nil
		}
	}
	return nil, domain.ErrNotFound
}

func (s *Store) GetFileShareByID(ctx context.Context, id string) (*domain.FileShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	sh, ok := s.shares[id]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if u, ok := s.users[sh.RecipientID]; ok {
		sh.RecipientEmail = u.Email
	}
	return &sh, nil
}

func (s *Store) ListFileShares(ctx context.Context, fileID string) ([]domain.FileShare, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]domain.FileShare, 0)
	for _, sh := range s.shares {
		if sh.FileID == fileID {
			if u, ok := s.users[sh.RecipientID]; ok {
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

func (s *Store) ListSharedWithUser(ctx context.Context, recipientID string, limit, offset int) (domain.Page[domain.SharedFileView], error) {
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

	s.mu.RLock()
	defer s.mu.RUnlock()

	views := make([]domain.SharedFileView, 0)
	for _, sh := range s.shares {
		if sh.RecipientID != recipientID {
			continue
		}
		f, ok := s.files[sh.FileID]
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

func (s *Store) DeleteFileShare(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if _, ok := s.shares[id]; !ok {
		return domain.ErrNotFound
	}
	delete(s.shares, id)
	return nil
}

// --- PQCKeyRepository ---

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

func (s *Store) UpsertUserKey(ctx context.Context, key *domain.UserPQCKey) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := key.CreatedAt.UTC()
	for id, existing := range s.pqcKeys {
		if existing.UserID == key.UserID && existing.RevokedAt == nil && id != key.ID {
			t := now
			existing.RevokedAt = &t
			s.pqcKeys[id] = existing
		}
	}
	s.pqcKeys[key.ID] = clonePQCKey(*key)
	return nil
}

func (s *Store) GetActiveUserKey(ctx context.Context, userID string) (*domain.UserPQCKey, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	var latest *domain.UserPQCKey
	for _, k := range s.pqcKeys {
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

func (s *Store) UpsertFileEnvelope(ctx context.Context, env *domain.FileKeyEnvelope) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	k := env.FileID + "|" + env.RecipientID
	s.envelopes[k] = cloneEnvelope(*env)
	return nil
}

func (s *Store) GetFileEnvelope(ctx context.Context, fileID, recipientID string) (*domain.FileKeyEnvelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	env, ok := s.envelopes[fileID+"|"+recipientID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	cp := cloneEnvelope(env)
	return &cp, nil
}

func (s *Store) DeleteFileEnvelope(ctx context.Context, fileID, recipientID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.envelopes, fileID+"|"+recipientID)
	return nil
}

func (s *Store) ListFileEnvelopes(ctx context.Context, fileID string) ([]domain.FileKeyEnvelope, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	out := make([]domain.FileKeyEnvelope, 0)
	for _, env := range s.envelopes {
		if env.FileID == fileID {
			out = append(out, cloneEnvelope(env))
		}
	}
	return out, nil
}

// --- TrustedPeerRepository ---

type TrustedPeerRepo struct{ s *Store }

func (r *TrustedPeerRepo) Upsert(ctx context.Context, peer *domain.TrustedPeer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	r.s.trustedPeers[peer.NodeID] = peer.Clone()
	return nil
}

func (r *TrustedPeerRepo) GetByNodeID(ctx context.Context, nodeID string) (*domain.TrustedPeer, error) {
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

func (r *TrustedPeerRepo) List(ctx context.Context) ([]domain.TrustedPeer, error) {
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

func (r *TrustedPeerRepo) Delete(ctx context.Context, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if _, ok := r.s.trustedPeers[nodeID]; !ok {
		return domain.ErrNotFound
	}
	delete(r.s.trustedPeers, nodeID)
	return nil
}

// --- MeshTransferRepository ---

type MeshTransferRepo struct{ s *Store }

func (r *MeshTransferRepo) Upsert(ctx context.Context, job *domain.MeshTransferJob) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	r.s.meshTransfers[job.ID] = *job
	return nil
}

func (r *MeshTransferRepo) GetByID(ctx context.Context, id string) (*domain.MeshTransferJob, error) {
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

func (r *MeshTransferRepo) List(ctx context.Context) ([]domain.MeshTransferJob, error) {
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

func (r *MeshTransferRepo) Delete(ctx context.Context, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	r.s.mu.Lock()
	defer r.s.mu.Unlock()
	if _, ok := r.s.meshTransfers[id]; !ok {
		return domain.ErrNotFound
	}
	delete(r.s.meshTransfers, id)
	return nil
}

// Compile-time checks.
var (
	_ repository.FileRepository         = (*FileRepo)(nil)
	_ repository.TrustedPeerRepository  = (*TrustedPeerRepo)(nil)
	_ repository.MeshTransferRepository = (*MeshTransferRepo)(nil)
)
