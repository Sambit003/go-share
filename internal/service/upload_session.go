package service

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/storage"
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

type liveUploadStream struct {
	fileID     string
	storageKey string
	mode       domain.EncryptionMode
	wrappedDEK []byte
	tw         *storage.TempObjectWriter
	encW       *crypto.EncryptWriter
	h256       hash.Hash
	h384       hash.Hash
	written    int64
}

func (ls *liveUploadStream) abort() {
	if ls == nil {
		return
	}
	if ls.encW != nil {
		_ = ls.encW.Close()
		ls.encW = nil
	}
	if ls.tw != nil {
		_ = ls.tw.Abort()
		ls.tw = nil
	}
}

// appendStreamChunk streams up to maxBytes from r into the live upload stream,
// overlapping SHA-256, SHA-384, and AEAD encryption + disk writes across a 3-slot
// 1 MiB pooled ring buffer. Returns bytes written, whether r had excess bytes beyond
// maxBytes, any read error from r, and any fatal write error to storage/cipher.
func (ls *liveUploadStream) appendStreamChunk(ctx context.Context, r io.Reader, maxBytes int64) (written int64, overflowed bool, readErr error, writeErr error) {
	if err := ctx.Err(); err != nil {
		return 0, false, err, nil
	}

	var dst io.Writer = ls.tw
	if ls.encW != nil {
		dst = ls.encW
	}

	lim := io.LimitReader(r, maxBytes)

	slot0Ptr := getFileCopyBuf()
	slot0Buf := *slot0Ptr
	n0, done0, rerr0 := readFullUntilEOF(lim, slot0Buf)
	if rerr0 != nil {
		defer putFileCopyBuf(slot0Ptr)
		if n0 > 0 && int64(n0) < maxBytes {
			data := slot0Buf[:n0]
			_, _ = ls.h256.Write(data)
			_, _ = ls.h384.Write(data)
			wn, werr := dst.Write(data)
			if werr != nil {
				return int64(wn), false, nil, werr
			}
			if wn != n0 {
				return int64(wn), false, nil, io.ErrShortWrite
			}
			ls.written += int64(n0)
			return int64(n0), false, rerr0, nil
		}
		return 0, false, rerr0, nil
	}

	if done0 {
		defer putFileCopyBuf(slot0Ptr)
		if n0 > 0 {
			data := slot0Buf[:n0]
			if n0 > 64<<10 {
				var wg sync.WaitGroup
				wg.Add(2)
				go func() {
					defer wg.Done()
					_, _ = ls.h256.Write(data)
				}()
				go func() {
					defer wg.Done()
					_, _ = ls.h384.Write(data)
				}()
				wn, werr := dst.Write(data)
				wg.Wait()
				if werr != nil {
					return int64(wn), false, nil, werr
				}
				if wn != n0 {
					return int64(wn), false, nil, io.ErrShortWrite
				}
			} else {
				_, _ = ls.h256.Write(data)
				_, _ = ls.h384.Write(data)
				wn, werr := dst.Write(data)
				if werr != nil {
					return int64(wn), false, nil, werr
				}
				if wn != n0 {
					return int64(wn), false, nil, io.ErrShortWrite
				}
			}
			written = int64(n0)
			ls.written += written
		}
		if written == maxBytes {
			var probe [1]byte
			pn, perr := r.Read(probe[:])
			if pn > 0 {
				return written, true, nil, nil
			}
			if perr != nil && !errors.Is(perr, io.EOF) {
				return written, false, perr, nil
			}
		}
		return written, false, nil, nil
	}

	// Multi-chunk PATCH: 3-slot 1 MiB ring buffer with chunk-scoped hash worker goroutines
	// (zero idle goroutines retained between PATCH requests).
	const numSlots = 3
	type slot struct {
		ptr     *[]byte
		buf     []byte
		done256 chan struct{}
		done384 chan struct{}
	}
	var slots [numSlots]slot
	slots[0] = slot{
		ptr:     slot0Ptr,
		buf:     slot0Buf,
		done256: make(chan struct{}, 1),
		done384: make(chan struct{}, 1),
	}
	for i := 1; i < numSlots; i++ {
		p := getFileCopyBuf()
		slots[i] = slot{
			ptr:     p,
			buf:     *p,
			done256: make(chan struct{}, 1),
			done384: make(chan struct{}, 1),
		}
		slots[i].done256 <- struct{}{}
		slots[i].done384 <- struct{}{}
	}

	h256Ch := make(chan plainHashTask, numSlots)
	h384Ch := make(chan plainHashTask, numSlots)
	var workersWG sync.WaitGroup
	workersWG.Add(2)
	go func() {
		defer workersWG.Done()
		for task := range h256Ch {
			_, _ = ls.h256.Write(task.data)
			task.done <- struct{}{}
		}
	}()
	go func() {
		defer workersWG.Done()
		for task := range h384Ch {
			_, _ = ls.h384.Write(task.data)
			task.done <- struct{}{}
		}
	}()

	stopAndRelease := func() {
		close(h256Ch)
		close(h384Ch)
		workersWG.Wait()
		for i := range slots {
			if slots[i].ptr != nil {
				putFileCopyBuf(slots[i].ptr)
				slots[i].ptr = nil
				slots[i].buf = nil
			}
		}
	}

	// Process slot 0 concurrently.
	h256Ch <- plainHashTask{data: slots[0].buf[:n0], done: slots[0].done256}
	h384Ch <- plainHashTask{data: slots[0].buf[:n0], done: slots[0].done384}
	if wn, werr := dst.Write(slots[0].buf[:n0]); werr != nil {
		stopAndRelease()
		return int64(wn), false, nil, werr
	} else if wn != n0 {
		stopAndRelease()
		return int64(wn), false, nil, io.ErrShortWrite
	}
	written = int64(n0)
	ls.written += int64(n0)

	for idx := 1; ; idx++ {
		if err := ctx.Err(); err != nil {
			stopAndRelease()
			return written, false, err, nil
		}
		s := &slots[idx%numSlots]
		<-s.done256
		<-s.done384

		n, isFinal, rerr := readFullUntilEOF(lim, s.buf)
		if rerr != nil {
			if n > 0 && written+int64(n) < maxBytes {
				h256Ch <- plainHashTask{data: s.buf[:n], done: s.done256}
				h384Ch <- plainHashTask{data: s.buf[:n], done: s.done384}
				wn, werr := dst.Write(s.buf[:n])
				if werr != nil {
					stopAndRelease()
					return written, false, nil, werr
				}
				if wn != n {
					stopAndRelease()
					return written, false, nil, io.ErrShortWrite
				}
				written += int64(n)
				ls.written += int64(n)
			} else {
				s.done256 <- struct{}{}
				s.done384 <- struct{}{}
			}
			stopAndRelease()
			return written, false, rerr, nil
		}

		if n > 0 {
			h256Ch <- plainHashTask{data: s.buf[:n], done: s.done256}
			h384Ch <- plainHashTask{data: s.buf[:n], done: s.done384}
			wn, werr := dst.Write(s.buf[:n])
			if werr != nil {
				stopAndRelease()
				return written, false, nil, werr
			}
			if wn != n {
				stopAndRelease()
				return written, false, nil, io.ErrShortWrite
			}
			written += int64(n)
			ls.written += int64(n)
		} else {
			s.done256 <- struct{}{}
			s.done384 <- struct{}{}
		}

		if isFinal {
			stopAndRelease()
			if written == maxBytes {
				var probe [1]byte
				pn, perr := r.Read(probe[:])
				if pn > 0 {
					return written, true, nil, nil
				}
				if perr != nil && !errors.Is(perr, io.EOF) {
					return written, false, perr, nil
				}
			}
			return written, false, nil, nil
		}
	}
}

// UploadSessionManager implements UploadSessionService backed by durable disk staging files
// and single-pass direct streaming for high-throughput managed/unencrypted local uploads.
type UploadSessionManager struct {
	mu             sync.Mutex
	stagingDir     string
	root           *os.Root
	fileSvc        *FileService
	maxUploadBytes int64
	ttl            time.Duration
	now            func() time.Time
	sessions       map[string]*UploadSession
	liveStreams    map[string]*liveUploadStream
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
	if isPredictableSharedTempStagingDir(absDir) {
		absDir, err = os.MkdirTemp("", "go-share-staging-*")
		if err != nil {
			return nil, fmt.Errorf("create private temp staging directory: %w", err)
		}
	} else {
		if err := ensurePrivateStagingDir(absDir); err != nil {
			return nil, err
		}
	}
	if err := validatePrivateStagingDir(absDir); err != nil {
		return nil, err
	}
	root, err := os.OpenRoot(absDir)
	if err != nil {
		return nil, fmt.Errorf("open staging directory root: %w", err)
	}
	if ttl <= 0 {
		ttl = DefaultUploadSessionTTL
	}
	m := &UploadSessionManager{
		stagingDir:     absDir,
		root:           root,
		fileSvc:        fileSvc,
		maxUploadBytes: maxUploadBytes,
		ttl:            ttl,
		now:            time.Now,
		sessions:       make(map[string]*UploadSession),
		liveStreams:    make(map[string]*liveUploadStream),
		inFlight:       make(map[string]bool),
	}
	m.recoverFromDisk()
	return m, nil
}

func isPredictableSharedTempStagingDir(absDir string) bool {
	clean := filepath.Clean(absDir)
	candidates := []string{
		filepath.Clean(filepath.Join(os.TempDir(), "go-share-staging")),
		"/tmp/go-share-staging",
		"/private/tmp/go-share-staging",
		"/var/tmp/go-share-staging",
	}
	for _, c := range candidates {
		if clean == c {
			return true
		}
	}
	return false
}

func ensurePrivateStagingDir(absDir string) error {
	if lfi, err := os.Lstat(absDir); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("upload staging path %q must not be a symbolic link", absDir)
		}
		if !lfi.IsDir() {
			return fmt.Errorf("upload staging path %q is not a directory", absDir)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("lstat staging directory: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return fmt.Errorf("create staging directory: %w", err)
	}
	return nil
}

func validatePrivateStagingDir(absDir string) error {
	lfi, err := os.Lstat(absDir)
	if err != nil {
		return fmt.Errorf("inspect staging directory: %w", err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("upload staging path %q must not be a symbolic link", absDir)
	}
	if !lfi.IsDir() {
		return fmt.Errorf("upload staging path %q is not a directory", absDir)
	}
	if !isOwnedByCurrentProcessUser(lfi) {
		return fmt.Errorf("upload staging directory %q is not owned by the current user", absDir)
	}
	if runtime.GOOS != "windows" && lfi.Mode().Perm()&0o077 != 0 {
		if err := os.Chmod(absDir, 0o700); err != nil {
			return fmt.Errorf("tighten staging directory permissions: %w", err)
		}
		lfi2, err := os.Lstat(absDir)
		if err != nil {
			return fmt.Errorf("re-verify staging directory: %w", err)
		}
		if !os.SameFile(lfi, lfi2) || lfi2.Mode()&os.ModeSymlink != 0 || !lfi2.IsDir() {
			return fmt.Errorf("staging directory %q changed unexpectedly during permission hardening", absDir)
		}
		if lfi2.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("staging directory %q has insecure permissions %04o", absDir, lfi2.Mode().Perm())
		}
	}
	return nil
}

func isOwnedByCurrentProcessUser(fi os.FileInfo) bool {
	if runtime.GOOS == "windows" || fi == nil || fi.Sys() == nil {
		return true
	}
	euid := os.Geteuid()
	if euid < 0 {
		return true
	}
	v := reflect.ValueOf(fi.Sys())
	if v.Kind() == reflect.Ptr && !v.IsNil() {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return true
	}
	uidField := v.FieldByName("Uid")
	if !uidField.IsValid() {
		return true
	}
	switch uidField.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return uidField.Uint() == uint64(euid)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return uidField.Int() == int64(euid)
	default:
		return true
	}
}

func hasMultipleHardlinks(fi os.FileInfo) bool {
	if runtime.GOOS == "windows" || fi == nil || fi.Sys() == nil {
		return false
	}
	v := reflect.ValueOf(fi.Sys())
	if v.Kind() == reflect.Ptr && !v.IsNil() {
		v = v.Elem()
	}
	if v.Kind() != reflect.Struct {
		return false
	}
	nlinkField := v.FieldByName("Nlink")
	if !nlinkField.IsValid() {
		return false
	}
	switch nlinkField.Kind() {
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		return nlinkField.Uint() > 1
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return nlinkField.Int() > 1
	default:
		return false
	}
}

func validateRegularStagingFileInfo(fi os.FileInfo) error {
	if fi == nil {
		return errors.New("missing staging file info")
	}
	if fi.Mode()&os.ModeSymlink != 0 {
		return errors.New("staging file must not be a symbolic link")
	}
	if !fi.Mode().IsRegular() {
		return errors.New("staging file must be a regular file")
	}
	if !isOwnedByCurrentProcessUser(fi) {
		return errors.New("staging file is not owned by the current user")
	}
	if hasMultipleHardlinks(fi) {
		return errors.New("staging file must not have multiple hard links")
	}
	return nil
}

func (m *UploadSessionManager) openExistingStagingFile(relName string, flag int) (*os.File, os.FileInfo, error) {
	lfi, err := m.root.Lstat(relName)
	if err != nil {
		return nil, nil, err
	}
	if err := validateRegularStagingFileInfo(lfi); err != nil {
		return nil, nil, err
	}
	f, err := m.root.OpenFile(relName, flag, 0o600)
	if err != nil {
		return nil, nil, err
	}
	ffi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if err := validateRegularStagingFileInfo(ffi); err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !os.SameFile(lfi, ffi) {
		_ = f.Close()
		return nil, nil, errors.New("staging file changed unexpectedly during open")
	}
	return f, ffi, nil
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
		if !entry.Type().IsRegular() || !strings.HasSuffix(entry.Name(), ".meta.json") {
			continue
		}
		mf, _, err := m.openExistingStagingFile(entry.Name(), os.O_RDONLY)
		if err != nil {
			continue
		}
		raw, rErr := io.ReadAll(io.LimitReader(mf, 1<<20))
		_ = mf.Close()
		if rErr != nil {
			continue
		}
		var sess UploadSession
		if err := json.Unmarshal(raw, &sess); err != nil || !domain.IsValidUUID(sess.ID) {
			continue
		}
		if entry.Name() != m.metaName(sess.ID) {
			continue
		}
		// Sync exact offset from the verified regular .part file on disk (rejecting symlinks/hardlinks/FIFOs).
		partInfo, pErr := m.root.Lstat(m.partName(sess.ID))
		if pErr == nil {
			if err := validateRegularStagingFileInfo(partInfo); err != nil {
				continue
			}
			sess.Offset = partInfo.Size()
		} else if errors.Is(pErr, os.ErrNotExist) {
			sess.Offset = 0
		} else {
			continue
		}
		m.sessions[sess.ID] = &sess
	}
}

func (m *UploadSessionManager) partName(sessionID string) string {
	return sessionID + ".part"
}

func (m *UploadSessionManager) metaName(sessionID string) string {
	return sessionID + ".meta.json"
}

func (m *UploadSessionManager) partPath(sessionID string) string {
	return filepath.Join(m.stagingDir, m.partName(sessionID))
}

func (m *UploadSessionManager) metaPath(sessionID string) string {
	return filepath.Join(m.stagingDir, m.metaName(sessionID))
}

func (m *UploadSessionManager) saveMetaLocked(sess *UploadSession) error {
	raw, err := json.Marshal(sess)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(m.stagingDir, ".meta-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	tmpBase := filepath.Base(tmpPath)
	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if cleanup {
			_ = m.root.Remove(tmpBase)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			return err
		}
	}
	if _, err := f.Write(raw); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}
	if err := m.root.Rename(tmpBase, m.metaName(sess.ID)); err != nil {
		return err
	}
	cleanup = false
	return nil
}

func (m *UploadSessionManager) canLiveStream(sess *UploadSession) bool {
	if sess == nil || sess.TotalSize < crypto.HighThroughputChunkSize {
		return false
	}
	if sess.EncryptionMode != domain.EncryptionManaged && sess.EncryptionMode != domain.EncryptionNone {
		return false
	}
	if m.fileSvc == nil {
		return false
	}
	if sess.EncryptionMode == domain.EncryptionManaged && (m.fileSvc.envelope == nil || !m.fileSvc.envelope.HasMasterKey()) {
		return false
	}
	_, ok := m.fileSvc.storage.(*storage.LocalStorage)
	return ok
}

func (m *UploadSessionManager) initLiveStream(ctx context.Context, sess *UploadSession) (*liveUploadStream, error) {
	localStore, ok := m.fileSvc.storage.(*storage.LocalStorage)
	if !ok {
		return nil, errors.New("local storage unavailable for live upload stream")
	}
	fileID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	storageKey := sess.OwnerID + "/" + fileID

	var wrappedDEK []byte
	var dek []byte
	if sess.EncryptionMode == domain.EncryptionManaged {
		dek, err = crypto.GenerateDEK()
		if err != nil {
			return nil, fmt.Errorf("generate file key: %w", err)
		}
		defer zeroBytes(dek)
		wrappedDEK, err = m.fileSvc.envelope.WrapManaged(dek, []byte(fileID))
		if err != nil {
			return nil, fmt.Errorf("wrap file key: %w", err)
		}
	}

	tw, err := localStore.OpenTempWriter(ctx, storageKey)
	if err != nil {
		return nil, fmt.Errorf("open live upload temp writer: %w", err)
	}

	var encW *crypto.EncryptWriter
	if sess.EncryptionMode == domain.EncryptionManaged {
		encW, err = crypto.NewEncryptWriter(tw, dek, crypto.StreamOptions{
			Suite:     m.fileSvc.streamSuite,
			ChunkSize: crypto.HighThroughputChunkSize,
		})
		if err != nil {
			_ = tw.Abort()
			return nil, fmt.Errorf("initialize live encrypt writer: %w", err)
		}
	}

	return &liveUploadStream{
		fileID:     fileID,
		storageKey: storageKey,
		mode:       sess.EncryptionMode,
		wrappedDEK: wrappedDEK,
		tw:         tw,
		encW:       encW,
		h256:       sha256.New(),
		h384:       sha512.New384(),
	}, nil
}

func (m *UploadSessionManager) cleanupSessionLocked(sessionID string) {
	if ls, ok := m.liveStreams[sessionID]; ok {
		ls.abort()
		delete(m.liveStreams, sessionID)
	}
	delete(m.sessions, sessionID)
	m.removeFiles(sessionID)
}

func (m *UploadSessionManager) removeFiles(sessionID string) {
	if m.root != nil {
		_ = m.root.Remove(m.partName(sessionID))
		_ = m.root.Remove(m.metaName(sessionID))
		return
	}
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

	if !m.canLiveStream(sess) {
		f, err := m.root.OpenFile(m.partName(id), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, fmt.Errorf("create upload staging file: %w", err)
		}
		_ = f.Close()
	}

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
	partName := m.partName(sessionID)
	ls := m.liveStreams[sessionID]
	startLive := ls == nil && startOffset == 0 && m.canLiveStream(sess)
	sessSnap := cloneSession(sess)
	m.inFlight[sessionID] = true
	m.mu.Unlock()

	if startLive {
		var initErr error
		ls, initErr = m.initLiveStream(ctx, sessSnap)
		if initErr != nil {
			m.mu.Lock()
			delete(m.inFlight, sessionID)
			m.mu.Unlock()
			return nil, initErr
		}
		m.mu.Lock()
		if _, ok := m.sessions[sessionID]; !ok {
			delete(m.inFlight, sessionID)
			m.mu.Unlock()
			ls.abort()
			return nil, domain.ErrNotFound
		}
		m.liveStreams[sessionID] = ls
		m.mu.Unlock()
	}

	if ls != nil {
		var (
			written    int64
			overflowed bool
			readErr    error
			writeErr   error
		)
		func() {
			defer func() {
				if rec := recover(); rec != nil {
					m.mu.Lock()
					if curLS, ok := m.liveStreams[sessionID]; ok {
						curLS.abort()
						delete(m.liveStreams, sessionID)
					}
					delete(m.inFlight, sessionID)
					m.mu.Unlock()
					panic(rec)
				}
			}()
			written, overflowed, readErr, writeErr = ls.appendStreamChunk(ctx, r, remaining)
		}()

		m.mu.Lock()
		defer m.mu.Unlock()
		delete(m.inFlight, sessionID)

		cur, ok := m.sessions[sessionID]
		if !ok {
			ls.abort()
			delete(m.liveStreams, sessionID)
			return nil, domain.ErrNotFound
		}
		if overflowed {
			ls.abort()
			delete(m.liveStreams, sessionID)
			cur.Offset = 0
			return nil, domain.ErrTooLarge
		}
		if writeErr != nil {
			ls.abort()
			delete(m.liveStreams, sessionID)
			cur.Offset = 0
			return nil, fmt.Errorf("write upload chunk: %w", writeErr)
		}
		if readErr != nil {
			if startOffset+written >= cur.TotalSize {
				ls.abort()
				delete(m.liveStreams, sessionID)
				cur.Offset = 0
				return nil, fmt.Errorf("write upload chunk: %w", readErr)
			}
			// Keep all contiguous bytes already fed into the live stream so client can resume via HEAD.
			cur.Offset = startOffset + written
			return nil, fmt.Errorf("write upload chunk: %w", readErr)
		}
		cur.Offset = startOffset + written
		return cloneSession(cur), nil
	}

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
		f, _, openErr := m.openExistingStagingFile(partName, os.O_WRONLY)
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
		bp := getFileCopyBuf()
		defer putFileCopyBuf(bp)
		written, copyErr = io.CopyBuffer(f, limited, *bp)
		if written > remaining {
			// Truncate back to previous offset so session stays clean and resumable.
			_ = f.Truncate(startOffset)
			overflowed = true
			return
		}
		if copyErr != nil {
			if written >= remaining {
				_ = f.Truncate(startOffset)
				flushedSize = startOffset
				return
			}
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
	return cloneSession(cur), nil
}

// Complete verifies all expected bytes have arrived, encrypts and commits the staged file
// through FileService.Upload (or commits the pre-streamed single-pass blob in O(1) time),
// and cleans up staging artifacts.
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
	partName := m.partName(sessionID)
	ls := m.liveStreams[sessionID]
	if ls != nil {
		delete(m.liveStreams, sessionID)
	}
	m.inFlight[sessionID] = true
	m.mu.Unlock()

	defer func() {
		m.mu.Lock()
		delete(m.inFlight, sessionID)
		m.mu.Unlock()
	}()

	if ls != nil {
		defer ls.abort()
		if ls.written != snap.TotalSize {
			m.mu.Lock()
			m.cleanupSessionLocked(sessionID)
			m.mu.Unlock()
			return nil, domain.NewValidationError("upload", fmt.Sprintf("staged upload size mismatch: expected %d bytes, found %d", snap.TotalSize, ls.written))
		}
		if ls.encW != nil {
			if err := ls.encW.Close(); err != nil {
				m.mu.Lock()
				m.cleanupSessionLocked(sessionID)
				m.mu.Unlock()
				return nil, fmt.Errorf("finalize encrypted upload stream: %w", err)
			}
			ls.encW = nil
		}
		if err := ls.tw.Commit(); err != nil {
			m.mu.Lock()
			m.cleanupSessionLocked(sessionID)
			m.mu.Unlock()
			return nil, fmt.Errorf("commit live upload blob: %w", err)
		}

		contentType := strings.TrimSpace(snap.ContentType)
		if contentType == "" {
			contentType = "application/octet-stream"
		}
		var replicas []string
		if m.fileSvc.localNodeID != "" {
			replicas = []string{m.fileSvc.localNodeID}
		}
		now := m.fileSvc.now().UTC()
		file := &domain.File{
			ID:             ls.fileID,
			OwnerID:        snap.OwnerID,
			Name:           snap.FileName,
			FolderPath:     snap.FolderPath,
			ContentType:    contentType,
			Size:           ls.written,
			SHA256:         hex.EncodeToString(ls.h256.Sum(nil)),
			SHA384:         hex.EncodeToString(ls.h384.Sum(nil)),
			Description:    snap.Description,
			StorageKey:     ls.storageKey,
			EncryptionMode: ls.mode,
			WrappedDEK:     ls.wrappedDEK,
			OriginNodeID:   m.fileSvc.localNodeID,
			Replicas:       replicas,
			SyncPolicy:     domain.SyncPolicyLocal,
			Version:        1,
			CreatedAt:      now,
			UpdatedAt:      now,
		}
		uploaded, finErr := m.fileSvc.finalizeNewFile(ctx, file, nil)
		if finErr != nil {
			m.mu.Lock()
			m.cleanupSessionLocked(sessionID)
			m.mu.Unlock()
			return nil, finErr
		}
		m.mu.Lock()
		m.cleanupSessionLocked(sessionID)
		m.mu.Unlock()
		return uploaded, nil
	}

	f, fi, err := m.openExistingStagingFile(partName, os.O_RDONLY)
	if err != nil {
		return nil, fmt.Errorf("open staged upload for finalization: %w", err)
	}
	if fi.Size() != snap.TotalSize {
		_ = f.Close()
		return nil, domain.NewValidationError("upload", fmt.Sprintf("staged upload size mismatch: expected %d bytes, found %d", snap.TotalSize, fi.Size()))
	}
	uploaded, upErr := m.fileSvc.Upload(ctx, UploadInput{
		OwnerID:        snap.OwnerID,
		FileName:       snap.FileName,
		FolderPath:     snap.FolderPath,
		ContentType:    snap.ContentType,
		Description:    snap.Description,
		EncryptionMode: snap.EncryptionMode,
		Passphrase:     passphrase,
		ExpectedSize:   snap.TotalSize,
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
	m.cleanupSessionLocked(sessionID)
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
			m.cleanupSessionLocked(id)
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
		m.cleanupSessionLocked(sessionID)
		return nil, domain.ErrNotFound
	}
	return sess, nil
}
