package clipboard

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	ShortcutTokenPrefix = "gsc_"
	MaxShortcutTokens   = 10
	DefaultShortcutTTL  = 30 * 24 * time.Hour
	MaxShortcutTTL      = 365 * 24 * time.Hour
)

// ShortcutToken represents metadata for a revocable clipboard-only mobile shortcut token.
// The raw token is returned ONLY once at creation and is never stored on disk.
type ShortcutToken struct {
	ID         string     `json:"id"`
	OwnerID    string     `json:"owner_id,omitempty"`
	Label      string     `json:"label"`
	Prefix     string     `json:"prefix"`
	CreatedAt  time.Time  `json:"created_at"`
	ExpiresAt  time.Time  `json:"expires_at"`
	LastUsedAt *time.Time `json:"last_used_at,omitempty"`
}

type storedShortcutToken struct {
	ShortcutToken
	TokenHash string `json:"token_hash"`
}

// ShortcutTokenStore manages scoped, revocable clipboard-only tokens for iOS Shortcuts & Android quick actions.
type ShortcutTokenStore struct {
	mu       sync.RWMutex
	filePath string
	tokens   map[string]*storedShortcutToken // id -> stored record
	now      func() time.Time
}

// NewShortcutTokenStore initializes a ShortcutTokenStore, hydrating persisted records if filePath exists.
func NewShortcutTokenStore(filePath string) *ShortcutTokenStore {
	st := &ShortcutTokenStore{
		filePath: strings.TrimSpace(filePath),
		tokens:   make(map[string]*storedShortcutToken),
		now:      time.Now,
	}
	if st.filePath != "" {
		st.loadFromDisk()
	}
	return st
}

// SetClock overrides the time source for deterministic tests.
func (s *ShortcutTokenStore) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.now = fn
		s.mu.Unlock()
	}
}

func hashShortcutToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

// Create mints a new scoped clipboard-only token (prefixed with "gsc_") and persists its SHA-256 hash.
func (s *ShortcutTokenStore) Create(ownerID, label string, ttl time.Duration) (ShortcutToken, string, error) {
	if strings.TrimSpace(ownerID) == "" {
		return ShortcutToken{}, "", domain.NewValidationError("owner_id", "owner_id is required")
	}
	label = strings.TrimSpace(label)
	if label == "" {
		label = "Mobile Shortcut"
	}
	if len(label) > 64 {
		return ShortcutToken{}, "", domain.NewValidationError("label", "label must be at most 64 characters")
	}
	if ttl <= 0 {
		ttl = DefaultShortcutTTL
	}
	if ttl > MaxShortcutTTL {
		ttl = MaxShortcutTTL
	}

	rawBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, rawBytes); err != nil {
		return ShortcutToken{}, "", fmt.Errorf("generate shortcut token: %w", err)
	}
	rawToken := ShortcutTokenPrefix + base64.RawURLEncoding.EncodeToString(rawBytes)
	id, err := domain.NewUUID()
	if err != nil {
		return ShortcutToken{}, "", err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	// Prune expired tokens for this owner before checking limit.
	count := 0
	for k, rec := range s.tokens {
		if !now.Before(rec.ExpiresAt) {
			delete(s.tokens, k)
			continue
		}
		if rec.OwnerID == ownerID {
			count++
		}
	}
	if count >= MaxShortcutTokens {
		return ShortcutToken{}, "", domain.NewValidationError("shortcut_tokens", fmt.Sprintf("maximum %d active shortcut tokens per account", MaxShortcutTokens))
	}

	rec := &storedShortcutToken{
		ShortcutToken: ShortcutToken{
			ID:        id,
			OwnerID:   ownerID,
			Label:     label,
			Prefix:    rawToken[:12] + "…",
			CreatedAt: now,
			ExpiresAt: now.Add(ttl),
		},
		TokenHash: hashShortcutToken(rawToken),
	}
	s.tokens[id] = rec
	s.persistLocked()

	out := rec.ShortcutToken
	out.OwnerID = ""
	return out, rawToken, nil
}

// Verify validates a raw "gsc_..." token in constant time and returns (ownerID, tokenID, true) on success.
func (s *ShortcutTokenStore) Verify(rawToken string) (string, string, bool) {
	rawToken = strings.TrimSpace(rawToken)
	if !strings.HasPrefix(rawToken, ShortcutTokenPrefix) || len(rawToken) < 20 {
		return "", "", false
	}
	candidateHash := hashShortcutToken(rawToken)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	for _, rec := range s.tokens {
		if !now.Before(rec.ExpiresAt) {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(rec.TokenHash), []byte(candidateHash)) == 1 {
			ts := now
			rec.LastUsedAt = &ts
			return rec.OwnerID, rec.ID, true
		}
	}
	return "", "", false
}

// List returns active shortcut tokens belonging to ownerID (metadata only, never hashes).
func (s *ShortcutTokenStore) List(ownerID string) []ShortcutToken {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now().UTC()
	out := make([]ShortcutToken, 0)
	for _, rec := range s.tokens {
		if rec.OwnerID != ownerID || !now.Before(rec.ExpiresAt) {
			continue
		}
		cp := rec.ShortcutToken
		cp.OwnerID = ""
		out = append(out, cp)
	}
	return out
}

// Revoke deletes a shortcut token owned by ownerID immediately.
func (s *ShortcutTokenStore) Revoke(ownerID, tokenID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.tokens[tokenID]
	if !ok || rec.OwnerID != ownerID {
		return false
	}
	delete(s.tokens, tokenID)
	s.persistLocked()
	return true
}

func (s *ShortcutTokenStore) loadFromDisk() {
	raw, err := os.ReadFile(s.filePath)
	if err != nil {
		return
	}
	var list []*storedShortcutToken
	if err := json.Unmarshal(raw, &list); err != nil {
		return
	}
	now := s.now().UTC()
	for _, rec := range list {
		if rec != nil && rec.ID != "" && rec.TokenHash != "" && now.Before(rec.ExpiresAt) {
			s.tokens[rec.ID] = rec
		}
	}
}

func (s *ShortcutTokenStore) persistLocked() {
	if s.filePath == "" {
		return
	}
	list := make([]*storedShortcutToken, 0, len(s.tokens))
	for _, rec := range s.tokens {
		list = append(list, rec)
	}
	raw, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return
	}
	dir := filepath.Dir(s.filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return
	}
	tmpPath := f.Name()
	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			return
		}
	}
	if _, err := f.Write(raw); err != nil {
		return
	}
	if err := f.Sync(); err != nil {
		return
	}
	closed = true
	if err := f.Close(); err != nil {
		return
	}
	if err := os.Rename(tmpPath, s.filePath); err != nil {
		return
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(s.filePath, 0o600)
	}
	cleanup = false
}
