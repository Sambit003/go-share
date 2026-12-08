package rooms

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	DefaultRoomTTL   = 1 * time.Hour
	MaxRoomTTL       = 24 * time.Hour
	MaxRoomItems     = 200
	MaxRoomFileBytes      = 256 << 20 // 256 MiB per ephemeral room drop
	MaxRoomsPerOwner      = 10
	MaxSubscribersPerRoom = 128
	MaxUnlockTokens       = 256
	MaxPassphraseFails    = 10

	codeAlphabet = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
	codeLength   = 6
)

var (
	ErrRoomNotFound      = errors.New("broadcast room not found or expired")
	ErrRoomClosed        = errors.New("broadcast room is closed")
	ErrGuestPostDisabled = errors.New("only the room host can post in this broadcast room")
	ErrRoomLimitReached       = errors.New("maximum number of active broadcast rooms reached")
	ErrSubscriberLimitReached = errors.New("maximum number of room SSE subscribers reached")
	ErrItemNotFound           = errors.New("room item not found")
	ErrPassphraseRequired     = errors.New("room passphrase is required")
	ErrInvalidPassphrase      = errors.New("invalid room passphrase")
	ErrRoomLockedOut          = errors.New("too many invalid room passphrase attempts; try again in a minute")
)

type ItemKind string

const (
	ItemKindMessage ItemKind = "message"
	ItemKindFile    ItemKind = "file"
)

type RoomItem struct {
	ID          string    `json:"id"`
	Kind        ItemKind  `json:"kind"`
	Author      string    `json:"author"`
	IsHost      bool      `json:"is_host,omitempty"`
	Text        string    `json:"text,omitempty"`
	Language    string    `json:"language,omitempty"`
	URL         string    `json:"url,omitempty"`
	FileName    string    `json:"file_name,omitempty"`
	ContentType string    `json:"content_type,omitempty"`
	Size        int64     `json:"size,omitempty"`
	SHA384      string    `json:"sha384,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
	filePath    string
}

type RoomSnapshot struct {
	Code           string     `json:"code"`
	Name           string     `json:"name"`
	OwnerID        string     `json:"-"`
	AllowGuestPost bool       `json:"allow_guest_post"`
	HasPassphrase  bool       `json:"has_passphrase,omitempty"`
	Participants   int        `json:"participants"`
	ItemCount      int        `json:"item_count"`
	CreatedAt      time.Time  `json:"created_at"`
	ExpiresAt      time.Time  `json:"expires_at"`
	Items          []RoomItem `json:"items,omitempty"`
}

type RoomEvent struct {
	Type string `json:"type"`
	Data any    `json:"data,omitempty"`
}

type roomState struct {
	code           string
	name           string
	ownerID        string
	allowGuestPost bool
	hasPassphrase  bool
	passSalt       [16]byte
	passHash       [32]byte
	failedAttempts int
	lockedUntil    time.Time
	unlockTokens   map[string]time.Time
	createdAt      time.Time
	expiresAt      time.Time
	dir            string
	items          []RoomItem
	subs           map[uint64]chan RoomEvent
	closed         bool
}

// Manager coordinates ephemeral in-memory LAN broadcast rooms and their real-time SSE subscribers.
type Manager struct {
	mu       sync.RWMutex
	baseDir  string
	rooms    map[string]*roomState
	seq      uint64
	now      func() time.Time
	maxBytes int64
	closed   bool
}

// NewManager creates an ephemeral LAN Broadcast Room manager backed by a temporary directory for room file drops.
func NewManager(baseDir string) (*Manager, error) {
	if strings.TrimSpace(baseDir) == "" {
		dir, err := os.MkdirTemp("", "go-share-rooms-*")
		if err != nil {
			return nil, fmt.Errorf("create room temp dir: %w", err)
		}
		baseDir = dir
	} else {
		if err := os.MkdirAll(baseDir, 0o700); err != nil {
			return nil, fmt.Errorf("create room storage dir: %w", err)
		}
	}
	return &Manager{
		baseDir:  baseDir,
		rooms:    make(map[string]*roomState),
		now:      time.Now,
		maxBytes: MaxRoomFileBytes,
	}, nil
}

// SetClock overrides the time source (for deterministic tests).
func (m *Manager) SetClock(fn func() time.Time) {
	if fn != nil {
		m.mu.Lock()
		m.now = fn
		m.mu.Unlock()
	}
}

// Close closes all active rooms, notifies SSE listeners, and wipes all ephemeral room files from disk.
func (m *Manager) Close() {
	if m == nil {
		return
	}
	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return
	}
	m.closed = true
	toClean := make([]string, 0, len(m.rooms))
	for code, rm := range m.rooms {
		rm.closed = true
		for id, ch := range rm.subs {
			delete(rm.subs, id)
			close(ch)
		}
		if rm.dir != "" {
			toClean = append(toClean, rm.dir)
		}
		delete(m.rooms, code)
	}
	m.mu.Unlock()

	for _, dir := range toClean {
		_ = os.RemoveAll(dir)
	}
}

// NormalizeCode canonicalizes a user-entered room code (uppercase, dashes/spaces stripped).
func NormalizeCode(raw string) string {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

func generateCode() (string, error) {
	max := big.NewInt(int64(len(codeAlphabet)))
	buf := make([]byte, codeLength)
	for i := range buf {
		n, err := rand.Int(rand.Reader, max)
		if err != nil {
			return "", err
		}
		buf[i] = codeAlphabet[n.Int64()]
	}
	return string(buf), nil
}

// CreateRoom opens a new ephemeral LAN broadcast room owned by ownerID.
func (m *Manager) CreateRoom(ownerID, name string, ttl time.Duration, allowGuestPost bool) (RoomSnapshot, error) {
	return m.CreateRoomWithPassphrase(ownerID, name, ttl, allowGuestPost, "")
}

// CreateRoomWithPassphrase opens a new ephemeral LAN broadcast room with an optional passphrase.
func (m *Manager) CreateRoomWithPassphrase(ownerID, name string, ttl time.Duration, allowGuestPost bool, passphrase string) (RoomSnapshot, error) {
	if ttl <= 0 {
		ttl = DefaultRoomTTL
	}
	if ttl > MaxRoomTTL {
		ttl = MaxRoomTTL
	}
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = "LAN Broadcast Room"
	}
	if len(cleanName) > 80 {
		cleanName = cleanName[:80]
	}
	cleanPass := strings.TrimSpace(passphrase)
	if cleanPass != "" && (len(cleanPass) < 4 || len(cleanPass) > 128) {
		return RoomSnapshot{}, domain.NewValidationError("passphrase", "must be between 4 and 128 characters")
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return RoomSnapshot{}, ErrRoomClosed
	}
	m.pruneExpiredLocked()

	owned := 0
	for _, rm := range m.rooms {
		if rm.ownerID == ownerID {
			owned++
		}
	}
	if owned >= MaxRoomsPerOwner {
		return RoomSnapshot{}, ErrRoomLimitReached
	}

	var code string
	for range 8 {
		c, err := generateCode()
		if err != nil {
			return RoomSnapshot{}, err
		}
		if _, exists := m.rooms[c]; !exists {
			code = c
			break
		}
	}
	if code == "" {
		return RoomSnapshot{}, errors.New("could not allocate unique room code")
	}

	dir := filepath.Join(m.baseDir, code)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return RoomSnapshot{}, fmt.Errorf("create room dir: %w", err)
	}

	now := m.now().UTC()
	rm := &roomState{
		code:           code,
		name:           cleanName,
		ownerID:        ownerID,
		allowGuestPost: allowGuestPost,
		unlockTokens:   make(map[string]time.Time),
		createdAt:      now,
		expiresAt:      now.Add(ttl),
		dir:            dir,
		items:          make([]RoomItem, 0, 16),
		subs:           make(map[uint64]chan RoomEvent),
	}
	if cleanPass != "" {
		if _, err := io.ReadFull(rand.Reader, rm.passSalt[:]); err != nil {
			_ = os.RemoveAll(dir)
			return RoomSnapshot{}, fmt.Errorf("generate room passphrase salt: %w", err)
		}
		rm.passHash = hashRoomPassphrase(cleanPass, rm.passSalt[:])
		rm.hasPassphrase = true
	}
	m.rooms[code] = rm
	return snapshotLocked(rm, true), nil
}

// UnlockRoom verifies a room passphrase in constant time, issues an opaque session token
// safe for SSE/download URLs (never exposing raw passphrases in query strings), and returns the full snapshot.
func (m *Manager) UnlockRoom(code, passphrase string) (RoomSnapshot, string, error) {
	norm := NormalizeCode(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked()
	rm, ok := m.rooms[norm]
	if !ok || rm.closed {
		return RoomSnapshot{}, "", ErrRoomNotFound
	}
	if !rm.hasPassphrase {
		return snapshotLocked(rm, true), "", nil
	}
	now := m.now().UTC()
	if now.Before(rm.lockedUntil) {
		return RoomSnapshot{}, "", ErrRoomLockedOut
	}
	candidate := hashRoomPassphrase(strings.TrimSpace(passphrase), rm.passSalt[:])
	if subtle.ConstantTimeCompare(candidate[:], rm.passHash[:]) != 1 {
		rm.failedAttempts++
		if rm.failedAttempts >= MaxPassphraseFails {
			rm.lockedUntil = now.Add(time.Minute)
			rm.failedAttempts = 0
			return RoomSnapshot{}, "", ErrRoomLockedOut
		}
		return RoomSnapshot{}, "", ErrInvalidPassphrase
	}
	rm.failedAttempts = 0

	var tokBuf [24]byte
	if _, err := io.ReadFull(rand.Reader, tokBuf[:]); err != nil {
		return RoomSnapshot{}, "", err
	}
	tok := hex.EncodeToString(tokBuf[:])
	if len(rm.unlockTokens) >= MaxUnlockTokens {
		for k, exp := range rm.unlockTokens {
			if now.After(exp) {
				delete(rm.unlockTokens, k)
			}
		}
		if len(rm.unlockTokens) >= MaxUnlockTokens {
			rm.unlockTokens = make(map[string]time.Time)
		}
	}
	rm.unlockTokens[tok] = rm.expiresAt
	return snapshotLocked(rm, true), tok, nil
}

// AuthorizeAccess checks whether a caller (host JWT, opaque room token, or passphrase) may view/interact with code.
func (m *Manager) AuthorizeAccess(code, callerUserID, passphrase, roomToken string) (bool, error) {
	norm := NormalizeCode(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked()
	rm, ok := m.rooms[norm]
	if !ok || rm.closed {
		return false, ErrRoomNotFound
	}
	if !rm.hasPassphrase {
		return true, nil
	}
	if callerUserID != "" && callerUserID == rm.ownerID {
		return true, nil
	}
	now := m.now().UTC()
	if tok := strings.TrimSpace(roomToken); tok != "" {
		if exp, exists := rm.unlockTokens[tok]; exists && now.Before(exp) {
			return true, nil
		}
	}
	if pass := strings.TrimSpace(passphrase); pass != "" {
		if now.Before(rm.lockedUntil) {
			return false, ErrRoomLockedOut
		}
		h := hashRoomPassphrase(pass, rm.passSalt[:])
		if subtle.ConstantTimeCompare(h[:], rm.passHash[:]) == 1 {
			return true, nil
		}
	}
	return false, nil
}

func hashRoomPassphrase(pass string, salt []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte("go-share-room-pass-v1:"))
	h.Write(salt)
	h.Write([]byte{0})
	h.Write([]byte(pass))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// ListByOwner returns all active rooms owned by ownerID.
func (m *Manager) ListByOwner(ownerID string) []RoomSnapshot {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked()
	out := make([]RoomSnapshot, 0)
	for _, rm := range m.rooms {
		if rm.ownerID == ownerID {
			out = append(out, snapshotLocked(rm, false))
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].CreatedAt.After(out[j].CreatedAt)
	})
	return out
}

// GetRoom returns the room metadata and current items for the given code.
func (m *Manager) GetRoom(code string) (RoomSnapshot, error) {
	norm := NormalizeCode(code)
	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked()
	rm, ok := m.rooms[norm]
	if !ok || rm.closed {
		return RoomSnapshot{}, ErrRoomNotFound
	}
	return snapshotLocked(rm, true), nil
}

// CloseRoom closes a room owned by ownerID, notifies all SSE participants, and removes ephemeral files.
func (m *Manager) CloseRoom(ownerID, code string) error {
	norm := NormalizeCode(code)
	m.mu.Lock()
	rm, ok := m.rooms[norm]
	if !ok {
		m.mu.Unlock()
		return ErrRoomNotFound
	}
	if rm.ownerID != ownerID {
		m.mu.Unlock()
		return domain.ErrForbidden
	}
	dir := m.evictRoomLocked(norm, rm)
	m.mu.Unlock()
	if dir != "" {
		_ = os.RemoveAll(dir)
	}
	return nil
}

// Subscribe attaches an SSE listener to the room and broadcasts updated participant counts.
func (m *Manager) Subscribe(code string) (<-chan RoomEvent, func(), error) {
	norm := NormalizeCode(code)
	m.mu.Lock()
	m.pruneExpiredLocked()
	rm, ok := m.rooms[norm]
	if !ok || rm.closed || m.closed {
		m.mu.Unlock()
		return nil, nil, ErrRoomNotFound
	}
	if len(rm.subs) >= MaxSubscribersPerRoom {
		m.mu.Unlock()
		return nil, nil, ErrSubscriberLimitReached
	}
	m.seq++
	id := m.seq
	ch := make(chan RoomEvent, 32)
	rm.subs[id] = ch
	m.broadcastLocked(rm, RoomEvent{
		Type: "room.participants",
		Data: map[string]any{"participants": len(rm.subs)},
	})
	m.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			m.mu.Lock()
			if cur, exists := m.rooms[norm]; exists && cur == rm {
				if sub, ok := cur.subs[id]; ok {
					delete(cur.subs, id)
					close(sub)
					m.broadcastLocked(cur, RoomEvent{
						Type: "room.participants",
						Data: map[string]any{"participants": len(cur.subs)},
					})
				}
			}
			m.mu.Unlock()
		})
	}
	return ch, cancel, nil
}

// PostMessage broadcasts a text or URL message to everyone in the room.
func (m *Manager) PostMessage(code, callerUserID, author, text, linkURL string) (RoomItem, error) {
	return m.PostMessageWithLanguage(code, callerUserID, author, text, linkURL, "")
}

// PostMessageWithLanguage broadcasts a text, code snippet, or URL message to everyone in the room.
func (m *Manager) PostMessageWithLanguage(code, callerUserID, author, text, linkURL, language string) (RoomItem, error) {
	norm := NormalizeCode(code)
	cleanText := strings.TrimSpace(text)
	cleanURL := strings.TrimSpace(linkURL)
	cleanLang := sanitizeLanguageTag(language)
	if cleanText == "" && cleanURL == "" {
		return RoomItem{}, domain.NewValidationError("text", "message text or url is required")
	}
	if len(cleanText) > 8192 {
		return RoomItem{}, domain.NewValidationError("text", "message must be at most 8192 characters")
	}
	cleanAuthor := sanitizeAuthor(author)

	itemID, err := domain.NewUUID()
	if err != nil {
		return RoomItem{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.pruneExpiredLocked()
	rm, ok := m.rooms[norm]
	if !ok || rm.closed {
		return RoomItem{}, ErrRoomNotFound
	}
	isHost := callerUserID != "" && callerUserID == rm.ownerID
	if !isHost && !rm.allowGuestPost {
		return RoomItem{}, ErrGuestPostDisabled
	}
	if cleanAuthor == "" {
		if isHost {
			cleanAuthor = "Host"
		} else {
			cleanAuthor = "Guest"
		}
	}

	item := RoomItem{
		ID:        itemID,
		Kind:      ItemKindMessage,
		Author:    cleanAuthor,
		IsHost:    isHost,
		Text:      cleanText,
		Language:  cleanLang,
		URL:       cleanURL,
		CreatedAt: m.now().UTC(),
	}
	m.appendItemLocked(rm, item)
	m.broadcastLocked(rm, RoomEvent{Type: "room.item", Data: item})
	return item, nil
}

// PostFile streams an uploaded file into the room's ephemeral storage and broadcasts it to all participants.
func (m *Manager) PostFile(code, callerUserID, author, fileName, contentType string, r io.Reader) (RoomItem, error) {
	norm := NormalizeCode(code)
	safeName := filepath.Base(strings.TrimSpace(fileName))
	if safeName == "" || safeName == "." || safeName == string(filepath.Separator) {
		safeName = "file.bin"
	}
	if strings.TrimSpace(contentType) == "" {
		contentType = "application/octet-stream"
	}
	cleanAuthor := sanitizeAuthor(author)

	m.mu.Lock()
	m.pruneExpiredLocked()
	rm, ok := m.rooms[norm]
	if !ok || rm.closed {
		m.mu.Unlock()
		return RoomItem{}, ErrRoomNotFound
	}
	isHost := callerUserID != "" && callerUserID == rm.ownerID
	if !isHost && !rm.allowGuestPost {
		m.mu.Unlock()
		return RoomItem{}, ErrGuestPostDisabled
	}
	dir := rm.dir
	maxBytes := m.maxBytes
	m.mu.Unlock()

	itemID, err := domain.NewUUID()
	if err != nil {
		return RoomItem{}, err
	}
	dstPath := filepath.Join(dir, itemID+".bin")
	f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0o600)
	if err != nil {
		return RoomItem{}, fmt.Errorf("create room blob: %w", err)
	}
	h384 := sha512.New384()
	limited := io.LimitReader(r, maxBytes+1)
	written, copyErr := io.Copy(io.MultiWriter(f, h384), limited)
	closeErr := f.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(dstPath)
		if copyErr != nil {
			return RoomItem{}, copyErr
		}
		return RoomItem{}, closeErr
	}
	if written > maxBytes {
		_ = os.Remove(dstPath)
		return RoomItem{}, domain.NewValidationError("file", fmt.Sprintf("room file exceeds %d MiB limit", maxBytes>>20))
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	rm, ok = m.rooms[norm]
	if !ok || rm.closed {
		_ = os.Remove(dstPath)
		return RoomItem{}, ErrRoomNotFound
	}
	if cleanAuthor == "" {
		if isHost {
			cleanAuthor = "Host"
		} else {
			cleanAuthor = "Guest"
		}
	}
	item := RoomItem{
		ID:          itemID,
		Kind:        ItemKindFile,
		Author:      cleanAuthor,
		IsHost:      isHost,
		FileName:    safeName,
		ContentType: contentType,
		Size:        written,
		SHA384:      hex.EncodeToString(h384.Sum(nil)),
		CreatedAt:   m.now().UTC(),
		filePath:    dstPath,
	}
	m.appendItemLocked(rm, item)
	m.broadcastLocked(rm, RoomEvent{Type: "room.item", Data: item})
	return item, nil
}

// OpenItemFile opens a file item for streaming download.
func (m *Manager) OpenItemFile(code, itemID string) (RoomItem, *os.File, error) {
	norm := NormalizeCode(code)
	m.mu.Lock()
	m.pruneExpiredLocked()
	rm, ok := m.rooms[norm]
	if !ok || rm.closed {
		m.mu.Unlock()
		return RoomItem{}, nil, ErrRoomNotFound
	}
	var found *RoomItem
	for i := range rm.items {
		if rm.items[i].ID == itemID && rm.items[i].Kind == ItemKindFile {
			cp := rm.items[i]
			found = &cp
			break
		}
	}
	m.mu.Unlock()

	if found == nil || found.filePath == "" {
		return RoomItem{}, nil, ErrItemNotFound
	}
	f, err := os.Open(found.filePath)
	if err != nil {
		return RoomItem{}, nil, ErrItemNotFound
	}
	return *found, f, nil
}

func (m *Manager) appendItemLocked(rm *roomState, item RoomItem) {
	rm.items = append(rm.items, item)
	if len(rm.items) > MaxRoomItems {
		evicted := rm.items[0]
		rm.items = rm.items[1:]
		if evicted.filePath != "" {
			_ = os.Remove(evicted.filePath)
		}
	}
}

func (m *Manager) broadcastLocked(rm *roomState, ev RoomEvent) {
	for _, ch := range rm.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

func (m *Manager) evictRoomLocked(code string, rm *roomState) string {
	rm.closed = true
	m.broadcastLocked(rm, RoomEvent{
		Type: "room.closed",
		Data: map[string]any{"code": rm.code},
	})
	for id, ch := range rm.subs {
		delete(rm.subs, id)
		close(ch)
	}
	delete(m.rooms, code)
	return rm.dir
}

func (m *Manager) pruneExpiredLocked() {
	now := m.now().UTC()
	var dirs []string
	for code, rm := range m.rooms {
		if now.After(rm.expiresAt) {
			if dir := m.evictRoomLocked(code, rm); dir != "" {
				dirs = append(dirs, dir)
			}
		}
	}
	if len(dirs) > 0 {
		go func(paths []string) {
			for _, d := range paths {
				_ = os.RemoveAll(d)
			}
		}(dirs)
	}
}

func snapshotLocked(rm *roomState, includeItems bool) RoomSnapshot {
	snap := RoomSnapshot{
		Code:           rm.code,
		Name:           rm.name,
		OwnerID:        rm.ownerID,
		AllowGuestPost: rm.allowGuestPost,
		HasPassphrase:  rm.hasPassphrase,
		Participants:   len(rm.subs),
		ItemCount:      len(rm.items),
		CreatedAt:      rm.createdAt,
		ExpiresAt:      rm.expiresAt,
	}
	if includeItems {
		snap.Items = make([]RoomItem, len(rm.items))
		copy(snap.Items, rm.items)
	}
	return snap
}

func sanitizeLanguageTag(raw string) string {
	var sb strings.Builder
	for _, r := range strings.ToLower(strings.TrimSpace(raw)) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '+' || r == '#' || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
		if sb.Len() >= 24 {
			break
		}
	}
	return sb.String()
}

func sanitizeAuthor(raw string) string {
	s := strings.TrimSpace(raw)
	if len(s) > 40 {
		s = s[:40]
	}
	return s
}
