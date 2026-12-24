package service

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strings"
	"sync"
	"time"
	"unicode"

	"go-share/internal/domain"
)

const (
	DefaultDropTTL          = 30 * time.Minute
	MaxDropTTL              = 24 * time.Hour
	DefaultDropMaxFiles     = 50
	MaxDropMaxFiles         = 500
	MaxDropSessionsPerUser  = 10
	DropLockoutFailedLimit  = 10
	DropLockoutDuration     = 15 * time.Minute
	MaxDropTextBytes        = 256 << 10 // 256 KiB cap for text/link drops
	maxDropIPFailureEntries = 4096
	maxDropTokensPerSession = 64
	maxDropSenderNameLen    = 80
	maxDropNoteLen          = 500
)

// ErrDropLockedOut indicates too many consecutive failed PIN guesses from this client IP triggered lockout.
var ErrDropLockedOut = errors.New("quick-drop PIN temporarily locked due to too many failed attempts")

// DropReceivedFile records a file or text note received into a drop session for the host's live feed.
type DropReceivedFile struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Size       int64     `json:"size"`
	SenderName string    `json:"sender_name,omitempty"`
	Note       string    `json:"note,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

// DropSession represents a temporary 6-digit PIN guest upload inbox owned by a user.
type DropSession struct {
	ID            string             `json:"id"`
	OwnerID       string             `json:"owner_id"`
	PIN           string             `json:"pin,omitempty"` // 6-digit crypto/rand code; returned only on creation
	Description   string             `json:"description,omitempty"`
	FolderPath    string             `json:"folder_path,omitempty"`
	MaxFiles      int                `json:"max_files"`
	Uploaded      int                `json:"uploaded"`
	MaxBytes      int64              `json:"max_bytes"`
	UsedBytes     int64              `json:"used_bytes"`
	ReceivedFiles []DropReceivedFile `json:"received_files,omitempty"`
	ExpiresAt     time.Time          `json:"expires_at"`
	CreatedAt     time.Time          `json:"created_at"`
}

// CreateDropSessionInput configures a temporary PIN quick-drop window.
type CreateDropSessionInput struct {
	TTLSeconds  int64  `json:"ttl_seconds,omitempty"`
	MaxFiles    int    `json:"max_files,omitempty"`
	MaxBytes    int64  `json:"max_bytes,omitempty"`
	Description string `json:"description,omitempty"`
	FolderPath  string `json:"folder_path,omitempty"`
}

// DropVerifyResult is returned by VerifyPIN when a guest previews/verifies a 6-digit PIN.
type DropVerifyResult struct {
	SessionID      string    `json:"session_id"`
	HostName       string    `json:"host_name,omitempty"`
	Description    string    `json:"description,omitempty"`
	FolderPath     string    `json:"folder_path"`
	RemainingFiles int       `json:"remaining_files"`
	RemainingBytes int64     `json:"remaining_bytes"`
	MaxFileBytes   int64     `json:"max_file_bytes"`
	ExpiresAt      time.Time `json:"expires_at"`
	DropToken      string    `json:"drop_token"`
}

// DropUploadMeta carries optional guest-supplied metadata for Quick Drop uploads.
type DropUploadMeta struct {
	SenderName string
	Note       string
	SubFolder  string
}

type storedDropSession struct {
	meta        DropSession
	salt        [16]byte
	pinHash     [32]byte
	tokenHashes [][32]byte
}

// DropService manages time-boxed 6-digit PIN guest upload sessions with per-IP brute-force defense.
type DropService struct {
	mu             sync.Mutex
	fileSvc        *FileService
	defaultMaxByte int64
	hostName       string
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

// SetHostName sets the node display name surfaced in VerifyPIN responses.
func (s *DropService) SetHostName(name string) {
	s.mu.Lock()
	s.hostName = strings.TrimSpace(name)
	s.mu.Unlock()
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
			return nil, domain.NewValidationError("ttl_seconds", "must be at most 86400 seconds (24 hours)")
		}
	} else if in.TTLSeconds < 0 {
		return nil, domain.NewValidationError("ttl_seconds", "must be positive")
	}

	maxFiles := DefaultDropMaxFiles
	if in.MaxFiles > 0 {
		if in.MaxFiles > MaxDropMaxFiles {
			return nil, domain.NewValidationError("max_files", fmt.Sprintf("must be at most %d", MaxDropMaxFiles))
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

	var customFolder string
	if strings.TrimSpace(in.FolderPath) != "" {
		cleanFolder, err := domain.SanitizeFolderPath(in.FolderPath)
		if err != nil {
			return nil, err
		}
		customFolder = cleanFolder
	}

	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}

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

	// Generate a unique 6-digit PIN across active sessions.
	var pin string
	for attempt := 0; attempt < 8; attempt++ {
		candPIN, gErr := generateSixDigitPIN()
		if gErr != nil {
			return nil, gErr
		}
		if !s.pinCollidesLocked(candPIN) {
			pin = candPIN
			break
		}
	}
	if pin == "" {
		return nil, errors.New("failed to generate unique drop PIN")
	}

	var salt [16]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, fmt.Errorf("generate drop salt: %w", err)
	}
	pinHash := hashDropPIN(pin, salt[:])

	folderPath := customFolder
	if folderPath == "" {
		folderPath = defaultDropFolderPath(desc, now)
	}

	meta := DropSession{
		ID:          id,
		OwnerID:     ownerID,
		Description: desc,
		FolderPath:  folderPath,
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

	out := cloneDropSession(meta)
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
		if st.meta.OwnerID == ownerID {
			res = append(res, cloneDropSession(st.meta))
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

// VerifyPIN performs a constant-time PIN check with strict per-IP brute-force tracking
// and returns session metadata plus a scoped random bearer DropToken bound to the session.
func (s *DropService) VerifyPIN(clientIP, pin string) (DropVerifyResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	matched, remainingBytes, _, err := s.authorizePINLocked(now, clientIP, strings.TrimSpace(pin))
	if err != nil {
		return DropVerifyResult{}, err
	}

	dropToken, tokenHash, err := generateDropToken()
	if err != nil {
		return DropVerifyResult{}, err
	}
	if len(matched.tokenHashes) >= maxDropTokensPerSession {
		matched.tokenHashes = append(matched.tokenHashes[1:], tokenHash)
	} else {
		matched.tokenHashes = append(matched.tokenHashes, tokenHash)
	}

	remFiles := matched.meta.MaxFiles - matched.meta.Uploaded
	if remFiles < 0 {
		remFiles = 0
	}
	maxFileBytes := remainingBytes
	if matched.meta.MaxBytes == 0 {
		maxFileBytes = s.defaultMaxByte // 0 when unlimited
	}

	return DropVerifyResult{
		SessionID:      matched.meta.ID,
		HostName:       s.hostName,
		Description:    matched.meta.Description,
		FolderPath:     matched.meta.FolderPath,
		RemainingFiles: remFiles,
		RemainingBytes: remainingBytes,
		MaxFileBytes:   maxFileBytes,
		ExpiresAt:      matched.meta.ExpiresAt,
		DropToken:      dropToken,
	}, nil
}

// ValidateDropToken verifies a scoped DropToken (and optional PIN binding) against active sessions,
// checking expiry, file-count quota, and remaining byte budget. Returns a copy of the matched session (without PIN).
func (s *DropService) ValidateDropToken(pin, dropToken string) (*DropSession, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	matched, _, _, err := s.authorizeDropTokenLocked(s.now().UTC(), strings.TrimSpace(pin), strings.TrimSpace(dropToken))
	if err != nil {
		return nil, err
	}
	cp := cloneDropSession(matched.meta)
	return &cp, nil
}

// RecordReceivedFile updates an active drop session's file count, used bytes, and live received-files feed
// (intended for chunked/resumable drop uploads orchestrated outside UploadByPIN).
func (s *DropService) RecordReceivedFile(sessionID string, file *domain.File, senderName, note string) (*DropSession, error) {
	if file == nil {
		return nil, domain.ErrValidation
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.pruneExpiredLocked(now)

	cur, ok := s.sessions[sessionID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	s.appendReceivedFileLocked(cur, file, senderName, note)
	cp := cloneDropSession(cur.meta)
	return &cp, nil
}

// AuthorizePIN performs a pre-flight validation of a 6-digit quick-drop PIN,
// per-IP brute-force lockout state, session expiry, file-count limit, and remaining byte budget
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

func (s *DropService) pinCollidesLocked(pin string) bool {
	for _, cand := range s.sessions {
		h := hashDropPIN(pin, cand.salt[:])
		if subtle.ConstantTimeCompare(h[:], cand.pinHash[:]) == 1 {
			return true
		}
	}
	return false
}

func (s *DropService) authorizePINLocked(now time.Time, clientIP, pin string) (matched *storedDropSession, remainingBytes int64, enforceLimit bool, err error) {
	s.pruneExpiredLocked(now)

	if stIP, ok := s.ipFailures[clientIP]; ok && now.Before(stIP.lockedUntil) {
		return nil, 0, false, ErrDropLockedOut
	}

	if isSixDigits(pin) {
		// Scan every session in constant time to avoid early-exit timing leaks.
		for _, cand := range s.sessions {
			h := hashDropPIN(pin, cand.salt[:])
			if subtle.ConstantTimeCompare(h[:], cand.pinHash[:]) == 1 {
				matched = cand
			}
		}
	}

	if matched == nil {
		// Track failed guesses strictly per clientIP so one bad client NEVER locks out unrelated sessions.
		ipState := s.ipFailures[clientIP]
		if ipState == nil {
			ipState = &ipFailState{}
			s.ipFailures[clientIP] = ipState
		}
		ipState.consecutive++
		if ipState.consecutive >= DropLockoutFailedLimit {
			ipState.lockedUntil = now.Add(DropLockoutDuration)
			return nil, 0, false, ErrDropLockedOut
		}
		return nil, 0, false, domain.ErrInvalidPassphrase
	}

	// Reset IP failure counter on valid PIN.
	delete(s.ipFailures, clientIP)

	return s.checkSessionBudgetLocked(matched)
}

func (s *DropService) authorizeDropTokenLocked(now time.Time, pin, dropToken string) (matched *storedDropSession, remainingBytes int64, enforceLimit bool, err error) {
	s.pruneExpiredLocked(now)

	if dropToken == "" {
		return nil, 0, false, domain.ErrInvalidToken
	}
	tokenHash := sha256.Sum256([]byte(dropToken))

	for _, cand := range s.sessions {
		for i := range cand.tokenHashes {
			if subtle.ConstantTimeCompare(tokenHash[:], cand.tokenHashes[i][:]) == 1 {
				matched = cand
			}
		}
	}
	if matched == nil {
		return nil, 0, false, domain.ErrInvalidToken
	}
	if pin != "" {
		if !isSixDigits(pin) {
			return nil, 0, false, domain.ErrInvalidPassphrase
		}
		h := hashDropPIN(pin, matched.salt[:])
		if subtle.ConstantTimeCompare(h[:], matched.pinHash[:]) != 1 {
			return nil, 0, false, domain.ErrInvalidPassphrase
		}
	}
	return s.checkSessionBudgetLocked(matched)
}

func (s *DropService) checkSessionBudgetLocked(matched *storedDropSession) (*storedDropSession, int64, bool, error) {
	if matched.meta.Uploaded >= matched.meta.MaxFiles {
		return nil, 0, false, domain.ErrDownloadLimitReached
	}
	enforceLimit := matched.meta.MaxBytes > 0
	var remainingBytes int64
	if enforceLimit {
		remainingBytes = matched.meta.MaxBytes - matched.meta.UsedBytes
		if remainingBytes <= 0 {
			return nil, 0, false, domain.ErrTooLarge
		}
	}
	return matched, remainingBytes, enforceLimit, nil
}

// UploadByPIN validates a 6-digit PIN with constant-time salted hash comparison, enforces
// per-IP brute-force lockout, expiry, file-count, and byte limits, and uploads straight into the
// session owner's encrypted storage under the session's folder.
func (s *DropService) UploadByPIN(
	ctx context.Context,
	clientIP string,
	pin string,
	fileName string,
	contentType string,
	content io.Reader,
) (*domain.File, error) {
	file, _, err := s.UploadByPINWithMeta(ctx, clientIP, pin, "", fileName, contentType, content, DropUploadMeta{})
	return file, err
}

// UploadByPINWithMeta authorizes via either a scoped DropToken or 6-digit PIN, uploads the file
// into the session's auto-folder with optional sender/note metadata, and updates the live received feed.
func (s *DropService) UploadByPINWithMeta(
	ctx context.Context,
	clientIP string,
	pin string,
	dropToken string,
	fileName string,
	contentType string,
	content io.Reader,
	meta DropUploadMeta,
) (*domain.File, *DropSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	pin = strings.TrimSpace(pin)
	dropToken = strings.TrimSpace(dropToken)
	senderName := sanitizeSenderName(meta.SenderName)
	note := sanitizeDropNote(meta.Note)

	s.mu.Lock()
	now := s.now().UTC()
	var (
		matched        *storedDropSession
		remainingBytes int64
		enforceLimit   bool
		err            error
	)
	if dropToken != "" {
		matched, remainingBytes, enforceLimit, err = s.authorizeDropTokenLocked(now, pin, dropToken)
	} else {
		matched, remainingBytes, enforceLimit, err = s.authorizePINLocked(now, clientIP, pin)
	}
	if err != nil {
		s.mu.Unlock()
		return nil, nil, err
	}

	ownerID := matched.meta.OwnerID
	sessionID := matched.meta.ID
	folderPath := matched.meta.FolderPath
	desc := buildDropDescription(matched.meta.Description, senderName, note)
	s.mu.Unlock()

	if sub := strings.TrimSpace(meta.SubFolder); sub != "" {
		cleanSub, sErr := domain.SanitizeFolderPath(sub)
		if sErr != nil {
			return nil, nil, sErr
		}
		if cleanSub != "" {
			if folderPath != "" {
				combined, cErr := domain.SanitizeFolderPath(folderPath + "/" + cleanSub)
				if cErr != nil {
					return nil, nil, cErr
				}
				folderPath = combined
			} else {
				folderPath = cleanSub
			}
		}
	}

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
		FolderPath:     folderPath,
		ContentType:    contentType,
		Description:    desc,
		EncryptionMode: mode,
		Content:        uploadReader,
	})
	if err != nil {
		if capReader != nil && capReader.exceeded {
			return nil, nil, domain.ErrTooLarge
		}
		return nil, nil, err
	}

	s.mu.Lock()
	var snap *DropSession
	if cur, ok := s.sessions[sessionID]; ok {
		s.appendReceivedFileLocked(cur, file, senderName, note)
		cp := cloneDropSession(cur.meta)
		snap = &cp
	}
	s.mu.Unlock()

	return file, snap, nil
}

// DropText stores a guest text or link drop as an encrypted UTF-8 .txt file in the session's folder
// while enforcing PIN/DropToken authorization, file/byte quotas, and updating the live received feed.
func (s *DropService) DropText(
	ctx context.Context,
	clientIP string,
	pin string,
	dropToken string,
	senderName string,
	text string,
) (*domain.File, *DropSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, nil, domain.NewValidationError("text", "must not be empty")
	}
	if len(trimmed) > MaxDropTextBytes {
		return nil, nil, domain.ErrTooLarge
	}

	s.mu.Lock()
	now := s.now().UTC()
	s.mu.Unlock()

	cleanSender := sanitizeSenderName(senderName)
	fileName := buildDropTextFileName(cleanSender, now)

	return s.UploadByPINWithMeta(
		ctx,
		clientIP,
		pin,
		dropToken,
		fileName,
		"text/plain; charset=utf-8",
		strings.NewReader(trimmed),
		DropUploadMeta{SenderName: cleanSender},
	)
}

func (s *DropService) appendReceivedFileLocked(cur *storedDropSession, file *domain.File, senderName, note string) {
	cur.meta.Uploaded++
	cur.meta.UsedBytes += file.Size
	cur.meta.ReceivedFiles = append(cur.meta.ReceivedFiles, DropReceivedFile{
		ID:         file.ID,
		Name:       file.Name,
		Size:       file.Size,
		SenderName: sanitizeSenderName(senderName),
		Note:       sanitizeDropNote(note),
		CreatedAt:  file.CreatedAt,
	})
}

func cloneDropSession(m DropSession) DropSession {
	if len(m.ReceivedFiles) > 0 {
		cp := make([]DropReceivedFile, len(m.ReceivedFiles))
		copy(cp, m.ReceivedFiles)
		m.ReceivedFiles = cp
	}
	return m
}

func defaultDropFolderPath(desc string, now time.Time) string {
	label := sanitizeFolderSegment(desc)
	if label == "" {
		label = now.UTC().Format("2006-01-02")
	}
	return "Quick Drop/" + label
}

func sanitizeFolderSegment(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	runeCount := 0
	for _, r := range raw {
		if r < 0x20 || r == 0x7f || r == '/' || r == '\\' || r == ':' {
			b.WriteRune('-')
		} else {
			b.WriteRune(r)
		}
		runeCount++
		if runeCount >= 64 {
			break
		}
	}
	clean := strings.TrimSpace(b.String())
	for strings.Contains(clean, "..") {
		clean = strings.ReplaceAll(clean, "..", ".")
	}
	clean = strings.Trim(clean, ". ")
	if clean == "" || clean == "." || clean == ".." {
		return ""
	}
	return clean
}

func sanitizeSenderName(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		n++
		if n >= maxDropSenderNameLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func sanitizeDropNote(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	var b strings.Builder
	n := 0
	for _, r := range raw {
		if r < 0x20 && r != '\n' && r != '\t' || r == 0x7f {
			continue
		}
		b.WriteRune(r)
		n++
		if n >= maxDropNoteLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func buildDropDescription(sessionDesc, senderName, note string) string {
	parts := make([]string, 0, 3)
	if sessionDesc != "" {
		parts = append(parts, sessionDesc)
	} else {
		parts = append(parts, "Uploaded via LAN Quick-Drop")
	}
	if senderName != "" {
		parts = append(parts, "From: "+senderName)
	}
	if note != "" {
		parts = append(parts, "Note: "+note)
	}
	joined := strings.Join(parts, " | ")
	if len(joined) > 1000 {
		joined = joined[:1000]
	}
	return joined
}

func buildDropTextFileName(senderName string, now time.Time) string {
	ts := now.UTC().Format("20060102-150405")
	if senderName == "" {
		return "drop-note-" + ts + ".txt"
	}
	var b strings.Builder
	for _, r := range strings.ToLower(senderName) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else if unicode.IsSpace(r) || r == '-' || r == '_' {
			if b.Len() > 0 && b.String()[b.Len()-1] != '-' {
				b.WriteByte('-')
			}
		}
		if b.Len() >= 24 {
			break
		}
	}
	slug := strings.Trim(b.String(), "-")
	if slug == "" {
		return "drop-note-" + ts + ".txt"
	}
	return "drop-note-" + slug + "-" + ts + ".txt"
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

func generateDropToken() (raw string, hash [32]byte, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", [32]byte{}, fmt.Errorf("generate drop token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	hash = sha256.Sum256([]byte(raw))
	return raw, hash, nil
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
