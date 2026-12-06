package clipboard

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	MaxSnippetBytes = 64 << 10 // 64 KiB
	DefaultTTL      = 5 * time.Minute
	MaxTTL          = 30 * time.Minute
)

// Snippet represents a decrypted ephemeral LAN clipboard entry returned to the owner.
type Snippet struct {
	ID           string    `json:"id"`
	Text         string    `json:"text"`
	Size         int       `json:"size"`
	OriginNodeID string    `json:"origin_node_id,omitempty"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

type encryptedEntry struct {
	id           string
	originNodeID string
	size         int
	nonce        []byte
	ciphertext   []byte
	createdAt    time.Time
	expiresAt    time.Time
}

func (e *encryptedEntry) zero() {
	for i := range e.nonce {
		e.nonce[i] = 0
	}
	for i := range e.ciphertext {
		e.ciphertext[i] = 0
	}
}

// Store holds per-user clipboard snippets exclusively in RAM encrypted with an ephemeral
// per-boot AES-256-GCM key. Nothing is ever persisted to disk or WAL.
type Store struct {
	mu      sync.RWMutex
	aead    cipher.AEAD
	entries map[string]*encryptedEntry // ownerID -> encrypted snippet
	now     func() time.Time
}

// NewStore creates a RAM-only encrypted clipboard Store with a fresh random 256-bit key.
func NewStore() (*Store, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate ephemeral clipboard key: %w", err)
	}
	block, err := aes.NewCipher(key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return nil, fmt.Errorf("init clipboard cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init clipboard gcm: %w", err)
	}
	return &Store{
		aead:    aead,
		entries: make(map[string]*encryptedEntry),
		now:     time.Now,
	}, nil
}

// SetClock overrides the time source for deterministic expiry tests.
func (s *Store) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.now = fn
		s.mu.Unlock()
	}
}

// Set encrypts and stores a snippet in RAM for ownerID, replacing any previous entry.
func (s *Store) Set(ownerID, text string, ttl time.Duration, originNodeID string) (*Snippet, error) {
	if ownerID == "" {
		return nil, domain.NewValidationError("owner_id", "owner_id is required")
	}
	if len(text) == 0 {
		return nil, domain.NewValidationError("text", "clipboard text must not be empty")
	}
	if len(text) > MaxSnippetBytes {
		return nil, domain.NewValidationError("text", fmt.Sprintf("clipboard text exceeds maximum size of %d bytes", MaxSnippetBytes))
	}
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}

	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("generate clipboard nonce: %w", err)
	}
	aad := []byte("go-share-clipboard-v1|" + ownerID + "|" + id)
	ct := s.aead.Seal(nil, nonce, []byte(text), aad)

	s.mu.Lock()
	now := s.now().UTC()
	if old, ok := s.entries[ownerID]; ok {
		old.zero()
	}
	exp := now.Add(ttl)
	s.entries[ownerID] = &encryptedEntry{
		id:           id,
		originNodeID: originNodeID,
		size:         len(text),
		nonce:        nonce,
		ciphertext:   ct,
		createdAt:    now,
		expiresAt:    exp,
	}
	s.mu.Unlock()

	return &Snippet{
		ID:           id,
		Text:         text,
		Size:         len(text),
		OriginNodeID: originNodeID,
		CreatedAt:    now,
		ExpiresAt:    exp,
	}, nil
}

// Get decrypts and returns the active clipboard snippet for ownerID, or domain.ErrNotFound if absent/expired.
func (s *Store) Get(ownerID string) (*Snippet, error) {
	s.mu.Lock()
	entry, ok := s.entries[ownerID]
	if !ok {
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	now := s.now().UTC()
	if !now.Before(entry.expiresAt) {
		entry.zero()
		delete(s.entries, ownerID)
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	// Copy fields before decrypting
	id := entry.id
	origin := entry.originNodeID
	size := entry.size
	created := entry.createdAt
	expires := entry.expiresAt
	nonce := append([]byte(nil), entry.nonce...)
	ct := append([]byte(nil), entry.ciphertext...)
	s.mu.Unlock()

	aad := []byte("go-share-clipboard-v1|" + ownerID + "|" + id)
	plain, err := s.aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, errors.New("clipboard decryption authentication failed")
	}
	text := string(plain)
	for i := range plain {
		plain[i] = 0
	}
	return &Snippet{
		ID:           id,
		Text:         text,
		Size:         size,
		OriginNodeID: origin,
		CreatedAt:    created,
		ExpiresAt:    expires,
	}, nil
}

// Delete immediately wipes and removes the owner's clipboard snippet from RAM.
func (s *Store) Delete(ownerID string) {
	s.mu.Lock()
	if entry, ok := s.entries[ownerID]; ok {
		entry.zero()
		delete(s.entries, ownerID)
	}
	s.mu.Unlock()
}

// SweepExpired wipes and removes all expired entries from RAM.
func (s *Store) SweepExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	swept := 0
	for k, e := range s.entries {
		if !now.Before(e.expiresAt) {
			e.zero()
			delete(s.entries, k)
			swept++
		}
	}
	return swept
}
