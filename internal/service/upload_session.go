package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	// DefaultUploadSessionTTL is the default lifetime of an incomplete resumable upload session.
	DefaultUploadSessionTTL = 24 * time.Hour
	// MaxUploadSessionsPerUser caps active incomplete resumable upload sessions per user.
	MaxUploadSessionsPerUser = 64
	// MaxUploadSessionsGlobal caps active incomplete resumable upload sessions across all users.
	MaxUploadSessionsGlobal = 512
)

// UploadSession tracks the state of a resumable chunked upload.
type UploadSession struct {
	ID             string                `json:"id"`
	OwnerID        string                `json:"owner_id"`
	FileName       string                `json:"file_name"`
	FolderPath     string                `json:"folder_path,omitempty"`
	ContentType    string                `json:"content_type"`
	Description    string                `json:"description"`
	EncryptionMode domain.EncryptionMode `json:"encryption_mode"`
	TotalSize      int64                 `json:"total_size"`
	Offset         int64                 `json:"offset"`
	ExpiresAt      time.Time             `json:"expires_at"`
	CreatedAt      time.Time             `json:"created_at"`
}

// CreateUploadRequest initializes a new resumable upload session.
type CreateUploadRequest struct {
	FileName       string                `json:"file_name"`
	FolderPath     string                `json:"folder_path,omitempty"`
	ContentType    string                `json:"content_type"`
	Description    string                `json:"description"`
	EncryptionMode domain.EncryptionMode `json:"encryption_mode"`
	TotalSize      int64                 `json:"total_size"`
}

// OffsetMismatchError is returned when PATCH Upload-Offset does not match the server's staged offset.
type OffsetMismatchError struct {
	Expected int64
	Got      int64
}

func (e *OffsetMismatchError) Error() string {
	return fmt.Sprintf("upload offset mismatch: server offset is %d, client sent %d", e.Expected, e.Got)
}

func (e *OffsetMismatchError) Unwrap() error {
	return domain.ErrConflict
}

// UploadSessionService manages TUS-inspired resumable chunked upload sessions.
type UploadSessionService interface {
	Create(ctx context.Context, ownerID string, req CreateUploadRequest) (*UploadSession, error)
	Status(ctx context.Context, ownerID, sessionID string) (*UploadSession, error)
	AppendChunk(ctx context.Context, ownerID, sessionID string, expectedOffset int64, r io.Reader) (*UploadSession, error)
	Complete(ctx context.Context, ownerID, sessionID, passphrase string) (*domain.File, error)
	Abort(ctx context.Context, ownerID, sessionID string) error
	SweepExpired(ctx context.Context) (int, error)
}

// UploadSessionManager implements UploadSessionService backed by durable disk staging files.
type UploadSessionManager struct {
	mu             sync.Mutex
	stagingDir     string
	fileSvc        *FileService
	maxUploadBytes int64
	ttl            time.Duration
	now            func() time.Time
	sessions       map[string]*UploadSession
	inFlight       map[string]bool
}

// NewUploadSessionManager creates a disk-backed resumable upload manager under stagingDir
// and recovers any unexpired incomplete sessions from disk.
func NewUploadSessionManager(stagingDir string, fileSvc *FileService, maxUploadBytes int64, ttl time.Duration) (*UploadSessionManager, error) {
	if strings.TrimSpace(stagingDir) == "" {
		return nil, errors.New("upload staging directory must not be empty")
	}
	absDir, err := filepath.Abs(stagingDir)
	if err != nil {
		return nil, fmt.Errorf("resolve staging directory: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o750); err != nil {
		return nil, fmt.Errorf("create staging directory: %w", err)
	}
	if ttl <= 0 {
		ttl = DefaultUploadSessionTTL
	}
	m := &UploadSessionManager{
		stagingDir:     absDir,
		fileSvc:        fileSvc,
		maxUploadBytes: maxUploadBytes,
		ttl:            ttl,
		now:            time.Now,
		sessions:       make(map[string]*UploadSession),
		inFlight:       make(map[string]bool),
	}
	m.recoverFromDisk()
	return m, nil
}

// SetClock overrides the time source (intended for deterministic tests).
func (m *UploadSessionManager) SetClock(fn func() time.Time) {
	if fn != nil {
		m.mu.Lock()
		m.now = fn
		m.mu.Unlock()
	}
}

func (m *UploadSessionManager) recoverFromDisk() {
	entries, err := os.ReadDir(m.stagingDir)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".meta.json") {
			continue
		}
		metaPath := filepath.Join(m.stagingDir, entry.Name())
		raw, err := os.ReadFile(metaPath)
		if err != nil {
			continue
		}
		var sess UploadSession
		if err := json.Unmarshal(raw, &sess); err != nil || !domain.IsValidUUID(sess.ID) {
			continue
		}
		// Sync exact offset from the physical .part file on disk to recover cleanly from mid-write crashes.
		if fi, err := os.Stat(m.partPath(sess.ID)); err == nil {
			sess.Offset = fi.Size()
		} else {
			sess.Offset = 0
		}
		m.sessions[sess.ID] = &sess
	}
}

func (m *UploadSessionManager) partPath(sessionID string) string {
	return filepath.Join(m.stagingDir, sessionID+".part")
}

func (m *UploadSessionManager) metaPath(sessionID string) string {
	return filepath.Join(m.stagingDir, sessionID+".meta.json")
}

func (m *UploadSessionManager) saveMetaLocked(sess *UploadSession) error {
	raw, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	tmp := m.metaPath(sess.ID) + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	_ = os.Remove(m.metaPath(sess.ID))
	if err := os.Rename(tmp, m.metaPath(sess.ID)); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func (m *UploadSessionManager) removeFiles(sessionID string) {
	_ = os.Remove(m.partPath(sessionID))
	_ = os.Remove(m.metaPath(sessionID))
}

func cloneSession(s *UploadSession) *UploadSession {
	cp := *s
	return &cp
}

// Create initializes a new resumable upload session and creates an empty staging file.
func (m *UploadSessionManager) Create(ctx context.Context, ownerID string, req CreateUploadRequest) (*UploadSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	name := domain.SanitizeFilename(req.FileName)
	if name == "" {
		return nil, domain.NewValidationError("file_name", "must be a valid non-empty filename")
	}
	if req.TotalSize < 0 {
		return nil, domain.NewValidationError("total_size", "must be non-negative")
	}
	if m.maxUploadBytes > 0 && req.TotalSize > m.maxUploadBytes {
		return nil, domain.ErrTooLarge
	}
	desc := strings.TrimSpace(req.Description)
	if len(desc) > 2000 {
		return nil, domain.NewValidationError("description", "must be at most 2000 characters")
	}

	mode := req.EncryptionMode
	if mode == "" {
		if m.fileSvc != nil && m.fileSvc.envelope != nil && m.fileSvc.envelope.HasMasterKey() {
			mode = domain.EncryptionManaged
		} else {
			mode = domain.EncryptionNone
		}
	}
	if !mode.IsValid() {
		return nil, domain.NewValidationError("encryption_mode", "must be one of: none, managed, passphrase, pqc")
	}
	if mode == domain.EncryptionManaged && (m.fileSvc == nil || m.fileSvc.envelope == nil || !m.fileSvc.envelope.HasMasterKey()) {
		return nil, domain.ErrEncryptionDisabled
	}
	if mode == domain.EncryptionPQC && (m.fileSvc == nil || m.fileSvc.pqcKeys == nil) {
		return nil, domain.ErrEncryptionDisabled
	}

	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}

	folderPath, err := domain.SanitizeFolderPath(req.FolderPath)
	if err != nil {
		return nil, err
	}
	if m.fileSvc != nil && req.TotalSize > 0 {
		if err := m.fileSvc.CheckQuota(ctx, ownerID, req.TotalSize); err != nil {
			return nil, err
		}
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	m.sweepExpiredLocked(now)

	userActive := 0
	for _, existing := range m.sessions {
		if existing.OwnerID == ownerID {
			userActive++
		}
	}
	if userActive >= MaxUploadSessionsPerUser || len(m.sessions) >= MaxUploadSessionsGlobal {
		return nil, domain.ErrQuotaExceeded
	}

	sess := &UploadSession{
		ID:             id,
		OwnerID:        ownerID,
		FileName:       name,
		FolderPath:     folderPath,
		ContentType:    strings.TrimSpace(req.ContentType),
		Description:    desc,
		EncryptionMode: mode,
		TotalSize:      req.TotalSize,
		Offset:         0,
		ExpiresAt:      now.Add(m.ttl),
		CreatedAt:      now,
	}

	f, err := os.OpenFile(m.partPath(id), os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("create upload staging file: %w", err)
	}
	_ = f.Close()

	if err := m.saveMetaLocked(sess); err != nil {
		m.removeFiles(id)
		return nil, fmt.Errorf("persist upload session metadata: %w", err)
	}
	m.sessions[id] = sess
	return cloneSession(sess), nil
}

// Status returns the current offset and metadata for an owner's active upload session.
func (m *UploadSessionManager) Status(ctx context.Context, ownerID, sessionID string) (*UploadSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	sess, err := m.getAuthorizedLocked(ownerID, sessionID)
	if err != nil {
		return nil, err
	}
	return cloneSession(sess), nil
}

// AppendChunk appends bytes at expectedOffset to the staging file, returning OffsetMismatchError (409)
// if expectedOffset disagrees with the server's current staged offset.
// Only one chunk write may be in flight per session at a time; m.mu is released during disk/network I/O
// so slow or stalled clients never block other sessions or users.
func (m *UploadSessionManager) AppendChunk(ctx context.Context, ownerID, sessionID string, expectedOffset int64, r io.Reader) (*UploadSession, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if expectedOffset < 0 {
		return nil, domain.NewValidationError("Upload-Offset", "must be non-negative")
	}

	m.mu.Lock()
	sess, err := m.getAuthorizedLocked(ownerID, sessionID)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if m.inFlight[sessionID] {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: upload session already has a write in progress", domain.ErrConflict)
	}
	if expectedOffset != sess.Offset {
		expected := sess.Offset
		m.mu.Unlock()
		return nil, &OffsetMismatchError{Expected: expected, Got: expectedOffset}
	}
	startOffset := sess.Offset
	remaining := sess.TotalSize - startOffset
	partFile := m.partPath(sessionID)
	m.inFlight[sessionID] = true
	m.mu.Unlock()

	var (
		written     int64
		copyErr     error
		overflowed  bool
		flushedSize int64 = -1
		ioErr       error
	)
	func() {
		defer func() {
			if rec := recover(); rec != nil {
				m.mu.Lock()
				delete(m.inFlight, sessionID)
				m.mu.Unlock()
				panic(rec)
			}
		}()
		f, openErr := os.OpenFile(partFile, os.O_WRONLY, 0o600)
		if openErr != nil {
			ioErr = fmt.Errorf("open staging file: %w", openErr)
			return
		}
		defer f.Close()

		if _, seekErr := f.Seek(startOffset, io.SeekStart); seekErr != nil {
			ioErr = fmt.Errorf("seek staging file: %w", seekErr)
			return
		}

		// Read at most remaining+1 bytes to detect overflow cleanly without exceeding TotalSize.
		limited := io.LimitReader(r, remaining+1)
		written, copyErr = io.Copy(f, limited)
		if written > remaining {
			// Truncate back to previous offset so session stays clean and resumable.
			_ = f.Truncate(startOffset)
			overflowed = true
			return
		}
		if copyErr != nil {
			// Keep whatever contiguous bytes were actually flushed to disk so client can resume via HEAD.
			if fi, statErr := f.Stat(); statErr == nil {
				flushedSize = fi.Size()
			}
		}
	}()

	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.inFlight, sessionID)

	if ioErr != nil {
		return nil, ioErr
	}
	if overflowed {
		return nil, domain.ErrTooLarge
	}

	cur, ok := m.sessions[sessionID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if copyErr != nil {
		if flushedSize >= startOffset && flushedSize <= cur.TotalSize {
			cur.Offset = flushedSize
			_ = m.saveMetaLocked(cur)
		}
		return nil, fmt.Errorf("write upload chunk: %w", copyErr)
	}

	cur.Offset = startOffset + written
	if err := m.saveMetaLocked(cur); err != nil {
		return nil, fmt.Errorf("update upload session metadata: %w", err)
	}
	return cloneSession(cur), nil
}

// Complete verifies all expected bytes have arrived, encrypts and commits the staged file
// through FileService.Upload, and cleans up staging artifacts.
func (m *UploadSessionManager) Complete(ctx context.Context, ownerID, sessionID, passphrase string) (*domain.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	m.mu.Lock()
	sess, err := m.getAuthorizedLocked(ownerID, sessionID)
	if err != nil {
		m.mu.Unlock()
		return nil, err
	}
	if m.inFlight[sessionID] {
		m.mu.Unlock()
		return nil, fmt.Errorf("%w: upload session has an operation in progress", domain.ErrConflict)
	}
	if sess.Offset != sess.TotalSize {
		got := sess.Offset
		want := sess.TotalSize
		m.mu.Unlock()
		return nil, domain.NewValidationError("upload", fmt.Sprintf("upload incomplete: received %d of %d bytes", got, want))
	}
	snap := cloneSession(sess)
	partFile := m.partPath(sessionID)
	m.inFlight[sessionID] = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.inFlight, sessionID)
		m.mu.Unlock()
	}()

	f, err := os.Open(partFile)
	if err != nil {
		return nil, fmt.Errorf("open staged upload for finalization: %w", err)
	}
	uploaded, upErr := m.fileSvc.Upload(ctx, UploadInput{
		OwnerID:        snap.OwnerID,
		FileName:       snap.FileName,
		FolderPath:     snap.FolderPath,
		ContentType:    snap.ContentType,
		Description:    snap.Description,
		EncryptionMode: snap.EncryptionMode,
		Passphrase:     passphrase,
		Content:        f,
	})
	_ = f.Close()
	if upErr != nil {
		return nil, upErr
	}

	m.mu.Lock()
	delete(m.sessions, sessionID)
	m.removeFiles(sessionID)
	m.mu.Unlock()

	return uploaded, nil
}

// Abort cancels an upload session and removes its staging file immediately.
func (m *UploadSessionManager) Abort(ctx context.Context, ownerID, sessionID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, err := m.getAuthorizedLocked(ownerID, sessionID); err != nil {
		return err
	}
	if m.inFlight[sessionID] {
		return fmt.Errorf("%w: upload session has an operation in progress", domain.ErrConflict)
	}
	delete(m.sessions, sessionID)
	m.removeFiles(sessionID)
	return nil
}

// SweepExpired removes all expired incomplete upload sessions and their staged files.
func (m *UploadSessionManager) SweepExpired(ctx context.Context) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.sweepExpiredLocked(m.now().UTC()), nil
}

func (m *UploadSessionManager) sweepExpiredLocked(now time.Time) int {
	swept := 0
	for id, sess := range m.sessions {
		if m.inFlight[id] {
			continue
		}
		if !now.Before(sess.ExpiresAt) {
			delete(m.sessions, id)
			m.removeFiles(id)
			swept++
		}
	}
	return swept
}

func (m *UploadSessionManager) getAuthorizedLocked(ownerID, sessionID string) (*UploadSession, error) {
	sess, ok := m.sessions[sessionID]
	if !ok {
		return nil, domain.ErrNotFound
	}
	if sess.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	if !m.now().UTC().Before(sess.ExpiresAt) {
		delete(m.sessions, sessionID)
		m.removeFiles(sessionID)
		return nil, domain.ErrNotFound
	}
	return sess, nil
}
