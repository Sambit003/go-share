package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	DefaultDropTTL          = 10 * time.Minute
	MaxDropTTL              = 60 * time.Minute
	DefaultDropMaxFiles     = 10
	MaxDropMaxFiles         = 100
	MaxDropSessionsPerUser  = 10
	DropLockoutFailedLimit  = 10
	DropLockoutDuration     = 15 * time.Minute
	maxDropIPFailureEntries = 4096
)

// ErrDropLockedOut indicates too many consecutive failed PIN guesses triggered lockout.
var ErrDropLockedOut = errors.New("quick-drop PIN temporarily locked due to too many failed attempts")

// DropSession represents a temporary 6-digit PIN guest upload inbox owned by a user.
type DropSession struct {
	ID          string    `json:"id"`
	OwnerID     string    `json:"owner_id"`
	PIN         string    `json:"pin,omitempty"` // 6-digit crypto/rand code; returned only on creation
	Description string    `json:"description,omitempty"`
	MaxFiles    int       `json:"max_files"`
	Uploaded    int       `json:"uploaded"`
	MaxBytes    int64     `json:"max_bytes"`
	UsedBytes   int64     `json:"used_bytes"`
	ExpiresAt   time.Time `json:"expires_at"`
	CreatedAt   time.Time `json:"created_at"`
}

// CreateDropSessionInput configures a temporary PIN quick-drop window.
type CreateDropSessionInput struct {
	TTLSeconds  int64  `json:"ttl_seconds,omitempty"`
	MaxFiles    int    `json:"max_files,omitempty"`
	MaxBytes    int64  `json:"max_bytes,omitempty"`
	Description string `json:"description,omitempty"`
}

type storedDropSession struct {
	meta           DropSession
	salt           [16]byte
	pinHash        [32]byte
	failedAttempts int
	locked         bool
}

// DropService manages time-boxed 6-digit PIN guest upload sessions with brute-force defense.
type DropService struct {
	mu             sync.Mutex
	fileSvc        *FileService
	defaultMaxByte int64
	now            func() time.Time
	sessions       map[string]*storedDropSession
	ipFailures     map[string]*ipFailState
}

type ipFailState struct {
	consecutive int
	lockedUntil time.Time
}

// NewDropService constructs a DropService wired to FileService.
// maxUploadBytes == 0 allows unlimited drop size; negative values fall back to 10 GiB.
func NewDropService(fileSvc *FileService, maxUploadBytes int64) *DropService {
	if maxUploadBytes < 0 {
		maxUploadBytes = 10 << 30
	}
	return &DropService{
		fileSvc:        fileSvc,
		defaultMaxByte: maxUploadBytes,
		now:            time.Now,
		sessions:       make(map[string]*storedDropSession),
		ipFailures:     make(map[string]*ipFailState),
	}
}

// SetClock overrides the time source (intended for deterministic tests).
func (s *DropService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.now = fn
		s.mu.Unlock()
	}
}

// Create opens a new time-boxed 6-digit PIN drop session and returns the plaintext PIN once.
func (s *DropService) Create(ctx context.Context, ownerID string, in CreateDropSessionInput) (*DropSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	ttl := DefaultDropTTL
	if in.TTLSeconds > 0 {
		ttl = time.Duration(in.TTLSeconds) * time.Second
		if ttl > MaxDropTTL {
			return nil, domain.NewValidationError("ttl_seconds", "must be at most 3600 seconds (60 minutes)")
		}
	} else if in.TTLSeconds < 0 {
		return nil, domain.NewValidationError("ttl_seconds", "must be positive")
	}

	maxFiles := DefaultDropMaxFiles
	if in.MaxFiles > 0 {
		if in.MaxFiles > MaxDropMaxFiles {
			return nil, domain.NewValidationError("max_files", "must be at most 100")
		}
		maxFiles = in.MaxFiles
	} else if in.MaxFiles < 0 {
		return nil, domain.NewValidationError("max_files", "must be positive")
	}

	maxBytes := s.defaultMaxByte
	if in.MaxBytes > 0 {
		if s.defaultMaxByte > 0 && in.MaxBytes > s.defaultMaxByte {
			maxBytes = s.defaultMaxByte
		} else {
			maxBytes = in.MaxBytes
		}
	} else if in.MaxBytes < 0 {
		return nil, domain.NewValidationError("max_bytes", "must be positive")
	}

	desc := strings.TrimSpace(in.Description)
	if len(desc) > 200 {
		return nil, domain.NewValidationError("description", "must be at most 200 characters")
	}

	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	pin, err := generateSixDigitPIN()
	if err != nil {
		return nil, err
	}
	var salt [16]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, fmt.Errorf("generate drop salt: %w", err)
	}
	pinHash := hashDropPIN(pin, salt[:])

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.pruneExpiredLocked(now)

	activeCount := 0
	for _, st := range s.sessions {
		if st.meta.OwnerID == ownerID {
			activeCount++
		}
	}
	if activeCount >= MaxDropSessionsPerUser {
		return nil, domain.ErrQuotaExceeded
	}

	meta := DropSession{
		ID:          id,
		OwnerID:     ownerID,
		Description: desc,
		MaxFiles:    maxFiles,
		Uploaded:    0,
		MaxBytes:    maxBytes,
		UsedBytes:   0,
		ExpiresAt:   now.Add(ttl),
		CreatedAt:   now,
	}
	s.sessions[id] = &storedDropSession{
		meta:    meta,
		salt:    salt,
		pinHash: pinHash,
	}

	out := meta
	out.PIN = pin // Returned once on creation; never stored in plaintext.
	return &out, nil
}

// ListByOwner returns all active drop sessions owned by ownerID (without PINs).
func (s *DropService) ListByOwner(ctx context.Context, ownerID string) ([]DropSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.pruneExpiredLocked(now)

	res := make([]DropSession, 0)
	for _, st := range s.sessions {
		if st.meta.OwnerID == ownerID && !st.locked {
			res = append(res, st.meta)
		}
	}
	return res, nil
}

// Close immediately terminates an active drop session (owner-only).
func (s *DropService) Close(ctx context.Context, ownerID, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st, ok := s.sessions[sessionID]
	if !ok {
		return domain.ErrNotFound
	}
	if st.meta.OwnerID != ownerID {
		return domain.ErrForbidden
	}
	delete(s.sessions, sessionID)
	return nil
}

// AuthorizePIN performs a pre-flight validation of a 6-digit quick-drop PIN,
// brute-force lockout state, session expiry, file-count limit, and remaining byte budget
// before reading an incoming upload request body.
// When the session has an explicit byte limit, remainingBytes > 0 is returned;
// when the session is unlimited (MaxBytes == 0), remainingBytes == 0 is returned.
func (s *DropService) AuthorizePIN(clientIP, pin string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	_, remainingBytes, _, err := s.authorizePINLocked(s.now().UTC(), clientIP, strings.TrimSpace(pin))
	if err != nil {
		return 0, err
	}
	return remainingBytes, nil
}

func (s *DropService) authorizePINLocked(now time.Time, clientIP, pin string) (matched *storedDropSession, remainingBytes int64, enforceLimit bool, err error) {
	s.pruneExpiredLocked(now)

	if stIP, ok := s.ipFailures[clientIP]; ok && now.Before(stIP.lockedUntil) {
		return nil, 0, false, ErrDropLockedOut
	}

	if isSixDigits(pin) {
		for _, cand := range s.sessions {
			if cand.locked {
				continue
			}
			h := hashDropPIN(pin, cand.salt[:])
			if subtle.ConstantTimeCompare(h[:], cand.pinHash[:]) == 1 {
				matched = cand
				break
			}
		}
	}

	if matched == nil {
		// Record failed attempt against client IP AND active sessions for brute-force lockout.
		ipState := s.ipFailures[clientIP]
		if ipState == nil {
			ipState = &ipFailState{}
			s.ipFailures[clientIP] = ipState
		}
		ipState.consecutive++
		lockedNow := false
		if ipState.consecutive >= DropLockoutFailedLimit {
			ipState.lockedUntil = now.Add(DropLockoutDuration)
			lockedNow = true
		}
		for _, cand := range s.sessions {
			cand.failedAttempts++
			if cand.failedAttempts >= DropLockoutFailedLimit {
				cand.locked = true
				lockedNow = true
			}
		}
		if lockedNow {
			return nil, 0, false, ErrDropLockedOut
		}
		return nil, 0, false, domain.ErrInvalidPassphrase
	}

	// Reset IP failure counter on valid PIN
	delete(s.ipFailures, clientIP)

	if matched.meta.Uploaded >= matched.meta.MaxFiles {
		return nil, 0, false, domain.ErrDownloadLimitReached
	}
	enforceLimit = matched.meta.MaxBytes > 0
	if enforceLimit {
		remainingBytes = matched.meta.MaxBytes - matched.meta.UsedBytes
		if remainingBytes <= 0 {
			return nil, 0, false, domain.ErrTooLarge
		}
	}
	return matched, remainingBytes, enforceLimit, nil
}

// UploadByPIN validates a 6-digit PIN with constant-time salted hash comparison, enforces
// brute-force lockout, expiry, file-count, and byte limits, and uploads straight into the
// session owner's encrypted storage.
func (s *DropService) UploadByPIN(
	ctx context.Context,
	clientIP string,
	pin string,
	fileName string,
	contentType string,
	content io.Reader,
) (*domain.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	pin = strings.TrimSpace(pin)

	s.mu.Lock()
	matched, remainingBytes, enforceLimit, err := s.authorizePINLocked(s.now().UTC(), clientIP, pin)
	if err != nil {
		s.mu.Unlock()
		return nil, err
	}

	ownerID := matched.meta.OwnerID
	sessionID := matched.meta.ID
	desc := matched.meta.Description
	if desc == "" {
		desc = "Uploaded via LAN Quick-Drop"
	}
	s.mu.Unlock()

	mode := domain.EncryptionNone
	if s.fileSvc != nil && s.fileSvc.envelope != nil && s.fileSvc.envelope.HasMasterKey() {
		mode = domain.EncryptionManaged
	}

	// Enforce remaining byte budget on the incoming stream when capped (MaxBytes == 0 is unlimited).
	uploadReader := content
	var capReader *limitCheckingReader
	if enforceLimit {
		capReader = &limitCheckingReader{r: content, limit: remainingBytes}
		uploadReader = capReader
	}
	file, err := s.fileSvc.Upload(ctx, UploadInput{
		OwnerID:        ownerID,
		FileName:       fileName,
		ContentType:    contentType,
		Description:    desc,
		EncryptionMode: mode,
		Content:        uploadReader,
	})
	if err != nil {
		if capReader != nil && capReader.exceeded {
			return nil, domain.ErrTooLarge
		}
		return nil, err
	}

	s.mu.Lock()
	if cur, ok := s.sessions[sessionID]; ok {
		cur.meta.Uploaded++
		cur.meta.UsedBytes += file.Size
	}
	s.mu.Unlock()

	return file, nil
}

func (s *DropService) pruneExpiredLocked(now time.Time) {
	for id, st := range s.sessions {
		if !now.Before(st.meta.ExpiresAt) {
			delete(s.sessions, id)
		}
	}
	for ip, st := range s.ipFailures {
		if !st.lockedUntil.IsZero() && !now.Before(st.lockedUntil) {
			delete(s.ipFailures, ip)
		}
	}
	if len(s.ipFailures) > maxDropIPFailureEntries {
		for ip, st := range s.ipFailures {
			if st.lockedUntil.IsZero() {
				delete(s.ipFailures, ip)
				if len(s.ipFailures) <= maxDropIPFailureEntries {
					break
				}
			}
		}
	}
	if len(s.ipFailures) > maxDropIPFailureEntries {
		for ip := range s.ipFailures {
			delete(s.ipFailures, ip)
			if len(s.ipFailures) <= maxDropIPFailureEntries {
				break
			}
		}
	}
}

func generateSixDigitPIN() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", fmt.Errorf("generate drop PIN: %w", err)
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func hashDropPIN(pin string, salt []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(pin))
	h.Write(salt)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}

func isSixDigits(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

type limitCheckingReader struct {
	r        io.Reader
	limit    int64
	read     int64
	exceeded bool
}

func (l *limitCheckingReader) Read(p []byte) (int, error) {
	n, err := l.r.Read(p)
	l.read += int64(n)
	if l.read > l.limit {
		l.exceeded = true
		return 0, domain.ErrTooLarge
	}
	return n, err
}
