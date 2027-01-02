package service

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/storage"
)

const (
	DefaultQuickTTL           = 30 * time.Minute
	MaxQuickTTL               = 24 * time.Hour
	QuickPINMaxAttemptsPerMin = 5
	QuickTokenPrefix          = "gsq_"
	maxQuickActiveTokens      = 256
	QuickInboxStoragePrefix   = "quick-inbox"
	QuickInboxManifestKey     = "quick-inbox/_manifest.json"
	QuickDropDefaultFolder    = "Quick Drop"
	MaxQuickInboxFiles        = 100
	MaxQuickInboxTotalBytes   = 10 << 30 // 10 GiB cumulative storage cap for 0-user ephemeral quick-inbox
)

var (
	// ErrQuickSessionExpired indicates the ephemeral --quick TOFU PIN window has elapsed.
	ErrQuickSessionExpired = errors.New("quick session has expired")
	// ErrQuickSessionInvalid indicates the submitted nonce or 6-digit TOFU PIN did not match.
	ErrQuickSessionInvalid = errors.New("invalid quick session PIN or nonce")
)

// StagedQuickFile represents a local host file pre-staged via --quick-file for quick fetch.
type StagedQuickFile struct {
	ID       string `json:"id"`
	Name     string `json:"name"`
	Path     string `json:"-"`
	Size     int64  `json:"size"`
	MimeType string `json:"mime_type,omitempty"`
}

// QuickInboxFile tracks a file uploaded via --quick when CountUsers() == 0, stored encrypted
// at rest with GSHR v2 using STORAGE_MASTER_KEY until adopted into the first admin's vault.
type QuickInboxFile struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	ContentType string    `json:"content_type"`
	Size        int64     `json:"size"`
	SHA256      string    `json:"sha256"`
	SHA384      string    `json:"sha384"`
	StorageKey  string    `json:"storage_key"`
	WrappedDEK  []byte    `json:"wrapped_dek,omitempty"`
	Encrypted   bool      `json:"encrypted"`
	CreatedAt   time.Time `json:"created_at"`
}

// QuickSessionInfo summarizes the active quick session for QR/banner display and guest status.
type QuickSessionInfo struct {
	Nonce            string            `json:"nonce"`
	VerificationCode string            `json:"verification_code"`
	ExpiresAt        time.Time         `json:"expires_at"`
	CreatedAt        time.Time         `json:"created_at"`
	StagedFiles      []StagedQuickFile `json:"staged_files,omitempty"`
}

// QuickSessionConfig configures a Zero-CA Quick Drop TOFU PIN session.
type QuickSessionConfig struct {
	TTL                time.Duration
	StagedFiles        []string
	Storage            storage.Backend
	Envelope           *crypto.EnvelopeCipher
	FileService        *FileService
	MaxUploadBytes     int64
	MaxInboxFiles      int   // optional override; defaults to MaxQuickInboxFiles (100)
	MaxInboxTotalBytes int64 // optional override; defaults to MaxQuickInboxTotalBytes (10 GiB)
	StreamSuite        crypto.SuiteID
}

// QuickSessionService manages an ephemeral Zero-CA Quick Drop TOFU PIN session,
// scoped quick tokens, pre-staged fetch files, and a 0-user encrypted quick-inbox.
type QuickSessionService struct {
	mu                 sync.Mutex
	adoptMu            sync.Mutex
	nonce              string
	pin                string
	pinSalt            [16]byte
	pinHash            [32]byte
	verifyCode         string
	tokenKey           [32]byte
	createdAt          time.Time
	expiresAt          time.Time
	stagedFiles        []StagedQuickFile
	tokens             map[[32]byte]time.Time // sha256(token) -> expiresAt
	ipFailTimes        map[string][]time.Time
	inbox              []QuickInboxFile
	inboxUsedBytes     int64
	inboxInFlightFiles int
	inboxInFlightBytes int64
	maxInboxFiles      int
	maxInboxTotalBytes int64
	storage            storage.Backend
	envelope           *crypto.EnvelopeCipher
	fileSvc            *FileService
	maxUpload          int64
	streamSuite        crypto.SuiteID
	now                func() time.Time
}

// NewQuickSessionService initializes a QuickSessionService with a fresh 6-digit CSPRNG PIN,
// 256-bit URL-safe nonce, visual verification code, and optional pre-staged fetch files.
func NewQuickSessionService(cfg QuickSessionConfig) (*QuickSessionService, error) {
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = DefaultQuickTTL
	}
	if ttl > MaxQuickTTL {
		ttl = MaxQuickTTL
	}

	suite := cfg.StreamSuite
	if suite == 0 {
		suite = crypto.SuiteAES256GCM_HKDFSHA384
	}

	staged, err := loadStagedQuickFiles(cfg.StagedFiles)
	if err != nil {
		return nil, err
	}

	maxInboxFiles := cfg.MaxInboxFiles
	if maxInboxFiles <= 0 {
		maxInboxFiles = MaxQuickInboxFiles
	}
	maxInboxBytes := cfg.MaxInboxTotalBytes
	if maxInboxBytes <= 0 {
		maxInboxBytes = MaxQuickInboxTotalBytes
	}

	svc := &QuickSessionService{
		stagedFiles:        staged,
		tokens:             make(map[[32]byte]time.Time),
		ipFailTimes:        make(map[string][]time.Time),
		maxInboxFiles:      maxInboxFiles,
		maxInboxTotalBytes: maxInboxBytes,
		storage:            cfg.Storage,
		envelope:           cfg.Envelope,
		fileSvc:            cfg.FileService,
		maxUpload:          cfg.MaxUploadBytes,
		streamSuite:        suite,
		now:                time.Now,
	}
	if err := svc.initCredentialsLocked(ttl); err != nil {
		return nil, err
	}
	// Restore any unadopted 0-user quick-inbox manifest persisted before a restart.
	svc.loadManifestBestEffort(context.Background())
	return svc, nil
}

func (s *QuickSessionService) initCredentialsLocked(ttl time.Duration) error {
	pin, err := generateSixDigitPIN()
	if err != nil {
		return err
	}
	var nonceBytes [32]byte
	if _, err := io.ReadFull(rand.Reader, nonceBytes[:]); err != nil {
		return fmt.Errorf("generate quick session nonce: %w", err)
	}
	nonce := base64.RawURLEncoding.EncodeToString(nonceBytes[:])

	var salt [16]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return fmt.Errorf("generate quick PIN salt: %w", err)
	}
	var tokenKey [32]byte
	if _, err := io.ReadFull(rand.Reader, tokenKey[:]); err != nil {
		return fmt.Errorf("generate quick token key: %w", err)
	}

	now := s.now().UTC()
	s.nonce = nonce
	s.pin = pin
	s.pinSalt = salt
	s.pinHash = hashDropPIN(pin, salt[:])
	s.verifyCode = deriveVerificationCode(nonce)
	s.tokenKey = tokenKey
	s.createdAt = now
	s.expiresAt = now.Add(ttl)
	s.tokens = make(map[[32]byte]time.Time)
	return nil
}

func deriveVerificationCode(nonce string) string {
	sum := sha256.Sum256([]byte("go-share-quick-verify-v1|" + nonce))
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:4]))
	return hexStr[:4] + "-" + hexStr[4:8]
}

func loadStagedQuickFiles(paths []string) ([]StagedQuickFile, error) {
	if len(paths) == 0 {
		return nil, nil
	}
	out := make([]StagedQuickFile, 0, len(paths))
	for _, raw := range paths {
		clean := strings.TrimSpace(raw)
		if clean == "" {
			continue
		}
		abs, err := filepath.Abs(clean)
		if err != nil {
			return nil, fmt.Errorf("resolve quick file %q: %w", raw, err)
		}
		fi, err := os.Lstat(abs)
		if err != nil {
			return nil, fmt.Errorf("stat quick file %q: %w", raw, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return nil, domain.NewValidationError("quick_file", fmt.Sprintf("%q is a symbolic link; only regular files can be staged", raw))
		}
		if fi.IsDir() {
			return nil, domain.NewValidationError("quick_file", fmt.Sprintf("%q is a directory; only regular files can be staged", raw))
		}
		if !fi.Mode().IsRegular() {
			return nil, domain.NewValidationError("quick_file", fmt.Sprintf("%q is not a regular file; only regular files can be staged", raw))
		}
		id, err := domain.NewUUID()
		if err != nil {
			return nil, err
		}
		mt := mime.TypeByExtension(filepath.Ext(abs))
		if mt == "" {
			mt = "application/octet-stream"
		}
		out = append(out, StagedQuickFile{
			ID:       id,
			Name:     filepath.Base(abs),
			Path:     abs,
			Size:     fi.Size(),
			MimeType: mt,
		})
	}
	return out, nil
}

// SetClock overrides the time source (intended for deterministic tests).
func (s *QuickSessionService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.now = fn
		s.mu.Unlock()
	}
}

// PIN returns the 6-digit TOFU PIN for host terminal/banner display.
func (s *QuickSessionService) PIN() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.pin
}

// Nonce returns the 256-bit session nonce embedded in the host QR URL.
func (s *QuickSessionService) Nonce() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.nonce
}

// VerificationCode returns the short visual verification code (XXXX-XXXX).
func (s *QuickSessionService) VerificationCode() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.verifyCode
}

// ExpiresAt returns when the current quick session expires.
func (s *QuickSessionService) ExpiresAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.expiresAt
}

// IsExpired reports whether the quick session TTL has elapsed.
func (s *QuickSessionService) IsExpired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.now().UTC().Before(s.expiresAt)
}

// Info returns public quick session metadata (never includes the plaintext PIN).
func (s *QuickSessionService) Info() QuickSessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	staged := append([]StagedQuickFile(nil), s.stagedFiles...)
	return QuickSessionInfo{
		Nonce:            s.nonce,
		VerificationCode: s.verifyCode,
		ExpiresAt:        s.expiresAt,
		CreatedAt:        s.createdAt,
		StagedFiles:      staged,
	}
}

// StagedFiles returns a copy of pre-staged fetch files (--quick-file).
func (s *QuickSessionService) StagedFiles() []StagedQuickFile {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]StagedQuickFile(nil), s.stagedFiles...)
}

// GetStagedFile looks up a single pre-staged file by ID.
func (s *QuickSessionService) GetStagedFile(id string) (StagedQuickFile, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, f := range s.stagedFiles {
		if f.ID == id {
			return f, true
		}
	}
	return StagedQuickFile{}, false
}

// VerifyPIN verifies the quick session nonce and 6-digit PIN in constant time while
// enforcing a strict 5 attempts/min/IP rate limit (returning ErrRateLimited on breach).
// On success, it issues a scoped quick_session_token valid ONLY for quick-drop routes.
func (s *QuickSessionService) VerifyPIN(clientIP, nonce, pin string) (sessionToken string, err error) {
	ipKey := strings.TrimSpace(clientIP)
	nonce = strings.TrimSpace(nonce)
	pin = strings.TrimSpace(pin)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.pruneLocked(now)

	if !now.Before(s.expiresAt) {
		return "", ErrQuickSessionExpired
	}
	if isRateLimitedLocked(s.ipFailTimes, ipKey, now, QuickPINMaxAttemptsPerMin) {
		return "", ErrRateLimited
	}

	// Evaluate both nonce and PIN hash comparisons without short-circuiting.
	nonceOK := subtle.ConstantTimeCompare([]byte(nonce), []byte(s.nonce)) == 1
	candHash := hashDropPIN(pin, s.pinSalt[:])
	pinOK := subtle.ConstantTimeCompare(candHash[:], s.pinHash[:]) == 1
	if !(nonceOK && pinOK) {
		recordRateLimitHitLocked(s.ipFailTimes, ipKey, now)
		return "", ErrQuickSessionInvalid
	}

	token, err := s.mintScopedTokenLocked()
	if err != nil {
		return "", err
	}
	tokenDigest := sha256.Sum256([]byte(token))
	if len(s.tokens) >= maxQuickActiveTokens {
		// Evict an arbitrary/oldest entry to keep RAM bounded.
		for k := range s.tokens {
			delete(s.tokens, k)
			break
		}
	}
	s.tokens[tokenDigest] = s.expiresAt
	return token, nil
}

func (s *QuickSessionService) mintScopedTokenLocked() (string, error) {
	var raw [24]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return "", fmt.Errorf("generate quick session token: %w", err)
	}
	mac := hmac.New(sha256.New, s.tokenKey[:])
	mac.Write([]byte("go-share-quick-session-v1|"))
	mac.Write([]byte(s.nonce))
	mac.Write(raw[:])
	sig := mac.Sum(nil)[:16]

	combined := make([]byte, 0, len(raw)+len(sig))
	combined = append(combined, raw[:]...)
	combined = append(combined, sig...)
	return QuickTokenPrefix + base64.RawURLEncoding.EncodeToString(combined), nil
}

// ValidateToken verifies that token is a well-formed, HMAC-authenticated, unexpired
// quick_session_token issued by this QuickSessionService.
func (s *QuickSessionService) ValidateToken(token string) bool {
	token = strings.TrimSpace(token)
	if !strings.HasPrefix(token, QuickTokenPrefix) {
		return false
	}
	rawBytes, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(token, QuickTokenPrefix))
	if err != nil || len(rawBytes) != 40 {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	if !now.Before(s.expiresAt) {
		return false
	}

	mac := hmac.New(sha256.New, s.tokenKey[:])
	mac.Write([]byte("go-share-quick-session-v1|"))
	mac.Write([]byte(s.nonce))
	mac.Write(rawBytes[:24])
	expectedSig := mac.Sum(nil)[:16]
	if subtle.ConstantTimeCompare(rawBytes[24:40], expectedSig) != 1 {
		return false
	}

	digest := sha256.Sum256([]byte(token))
	exp, ok := s.tokens[digest]
	if !ok || !now.Before(exp) {
		delete(s.tokens, digest)
		return false
	}
	return true
}

// RevokeToken invalidates a previously issued quick_session_token.
func (s *QuickSessionService) RevokeToken(token string) {
	token = strings.TrimSpace(token)
	if token == "" {
		return
	}
	digest := sha256.Sum256([]byte(token))
	s.mu.Lock()
	delete(s.tokens, digest)
	s.mu.Unlock()
}

func (s *QuickSessionService) pruneLocked(now time.Time) {
	for digest, exp := range s.tokens {
		if !now.Before(exp) {
			delete(s.tokens, digest)
		}
	}
	pruneRateLimitMapLocked(s.ipFailTimes, now)
}

// StoreQuickInboxFile streams a dropped file into the 0-user ephemeral quick-inbox
// (<storage>/quick-inbox/), encrypted at rest with GSHR v2 using the node's STORAGE_MASTER_KEY
// whenever configured, until adopted by the first admin upon Setup Wizard completion.
func (s *QuickSessionService) StoreQuickInboxFile(
	ctx context.Context,
	fileName string,
	contentType string,
	content io.Reader,
) (*QuickInboxFile, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.storage == nil {
		return nil, errors.New("quick inbox storage backend is not configured")
	}
	if content == nil {
		return nil, domain.NewValidationError("file", "content is required")
	}
	cleanName := domain.SanitizeFilename(fileName)
	if cleanName == "" {
		return nil, domain.NewValidationError("file", "valid filename is required")
	}
	ct := strings.TrimSpace(contentType)
	if ct == "" {
		ct = "application/octet-stream"
	}

	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	storageKey := QuickInboxStoragePrefix + "/" + id

	// Reserve an in-flight quick-inbox file slot and verify cumulative byte budget under s.mu
	// before performing any disk/crypto work.
	s.mu.Lock()
	if len(s.inbox)+s.inboxInFlightFiles >= s.maxInboxFiles {
		s.mu.Unlock()
		return nil, domain.ErrQuotaExceeded
	}
	if s.inboxUsedBytes+s.inboxInFlightBytes >= s.maxInboxTotalBytes {
		s.mu.Unlock()
		return nil, domain.ErrQuotaExceeded
	}
	s.inboxInFlightFiles++
	s.mu.Unlock()

	quotaReader := &quickInboxQuotaReader{r: content, svc: s}
	committed := false
	defer func() {
		if !committed {
			s.mu.Lock()
			s.inboxInFlightFiles--
			if s.inboxInFlightFiles < 0 {
				s.inboxInFlightFiles = 0
			}
			s.inboxInFlightBytes -= quotaReader.accounted
			if s.inboxInFlightBytes < 0 {
				s.inboxInFlightBytes = 0
			}
			s.mu.Unlock()
		}
	}()

	var (
		dek        []byte
		wrappedDEK []byte
		encrypted  bool
	)
	if s.envelope != nil && s.envelope.HasMasterKey() {
		dek, err = crypto.GenerateDEK()
		if err != nil {
			return nil, fmt.Errorf("generate quick inbox DEK: %w", err)
		}
		defer zeroBytes(dek)

		wrappedDEK, err = s.envelope.WrapManaged(dek, []byte("quick-inbox|"+id))
		if err != nil {
			return nil, fmt.Errorf("wrap quick inbox DEK: %w", err)
		}
		encrypted = true
	}

	hash256 := sha256.New()
	hash384 := sha512.New384()
	uploadReader := io.Reader(quotaReader)
	var capReader *limitCheckingReader
	if s.maxUpload > 0 {
		capReader = &limitCheckingReader{r: uploadReader, limit: s.maxUpload}
		uploadReader = capReader
	}
	counter := &countingReader{r: io.TeeReader(uploadReader, io.MultiWriter(hash256, hash384))}

	if encrypted {
		if err := s.putEncryptedStream(ctx, storageKey, counter, dek); err != nil {
			_ = s.storage.Delete(context.Background(), storageKey)
			if quotaReader.exceeded {
				return nil, domain.ErrQuotaExceeded
			}
			if capReader != nil && capReader.exceeded {
				return nil, domain.ErrTooLarge
			}
			return nil, fmt.Errorf("store encrypted quick inbox file: %w", err)
		}
	} else {
		if _, err := s.storage.Put(ctx, storageKey, counter); err != nil {
			_ = s.storage.Delete(context.Background(), storageKey)
			if quotaReader.exceeded {
				return nil, domain.ErrQuotaExceeded
			}
			if capReader != nil && capReader.exceeded {
				return nil, domain.ErrTooLarge
			}
			return nil, fmt.Errorf("store quick inbox file: %w", err)
		}
	}

	s.mu.Lock()
	item := QuickInboxFile{
		ID:          id,
		Name:        cleanName,
		ContentType: ct,
		Size:        counter.n,
		SHA256:      hex.EncodeToString(hash256.Sum(nil)),
		SHA384:      hex.EncodeToString(hash384.Sum(nil)),
		StorageKey:  storageKey,
		WrappedDEK:  wrappedDEK,
		Encrypted:   encrypted,
		CreatedAt:   s.now().UTC(),
	}
	s.inboxInFlightFiles--
	if s.inboxInFlightFiles < 0 {
		s.inboxInFlightFiles = 0
	}
	s.inboxInFlightBytes -= quotaReader.accounted
	if s.inboxInFlightBytes < 0 {
		s.inboxInFlightBytes = 0
	}
	s.inbox = append(s.inbox, item)
	s.inboxUsedBytes += item.Size
	committed = true
	snapshot := cloneQuickInboxSlice(s.inbox)
	s.mu.Unlock()

	s.saveManifestBestEffort(ctx, snapshot)
	cp := item
	cp.WrappedDEK = append([]byte(nil), item.WrappedDEK...)
	return &cp, nil
}

func (s *QuickSessionService) tryAddInboxInFlightBytes(delta int64) bool {
	if delta <= 0 {
		return true
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.inboxUsedBytes+s.inboxInFlightBytes+delta > s.maxInboxTotalBytes {
		return false
	}
	s.inboxInFlightBytes += delta
	return true
}

type quickInboxQuotaReader struct {
	r         io.Reader
	svc       *QuickSessionService
	accounted int64
	exceeded  bool
}

func (q *quickInboxQuotaReader) Read(p []byte) (int, error) {
	n, err := q.r.Read(p)
	if n > 0 {
		if !q.svc.tryAddInboxInFlightBytes(int64(n)) {
			q.exceeded = true
			return 0, domain.ErrQuotaExceeded
		}
		q.accounted += int64(n)
	}
	return n, err
}

func (s *QuickSessionService) putEncryptedStream(ctx context.Context, key string, src io.Reader, dek []byte) error {
	pr, pw := io.Pipe()
	errCh := make(chan error, 1)
	go func() {
		_, err := crypto.EncryptStreamWithOptions(pw, src, dek, crypto.StreamOptions{
			Suite:     s.streamSuite,
			ChunkSize: crypto.DefaultChunkSize,
		})
		_ = pw.CloseWithError(err)
		errCh <- err
	}()

	_, putErr := s.storage.Put(ctx, key, pr)
	_ = pr.CloseWithError(putErr)
	encErr := <-errCh
	if putErr != nil {
		return putErr
	}
	return encErr
}

// ListQuickInboxFiles returns all pending 0-user quick-inbox files sorted oldest first.
func (s *QuickSessionService) ListQuickInboxFiles() []QuickInboxFile {
	s.mu.Lock()
	out := cloneQuickInboxSlice(s.inbox)
	s.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].CreatedAt.Equal(out[j].CreatedAt) {
			return out[i].CreatedAt.Before(out[j].CreatedAt)
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// OpenQuickInboxFile decrypts and streams a pending quick-inbox file by ID.
func (s *QuickSessionService) OpenQuickInboxFile(ctx context.Context, fileID string) (QuickInboxFile, io.ReadCloser, error) {
	if s.storage == nil {
		return QuickInboxFile{}, nil, errors.New("quick inbox storage backend is not configured")
	}
	s.mu.Lock()
	var (
		item  QuickInboxFile
		found bool
	)
	for _, f := range s.inbox {
		if f.ID == fileID {
			item = f
			item.WrappedDEK = append([]byte(nil), f.WrappedDEK...)
			found = true
			break
		}
	}
	s.mu.Unlock()
	if !found {
		return QuickInboxFile{}, nil, domain.ErrNotFound
	}
	rc, err := s.openInboxReader(ctx, item)
	if err != nil {
		return QuickInboxFile{}, nil, err
	}
	return item, rc, nil
}

func (s *QuickSessionService) openInboxReader(ctx context.Context, item QuickInboxFile) (io.ReadCloser, error) {
	raw, err := s.storage.Get(ctx, item.StorageKey)
	if err != nil {
		return nil, err
	}
	if !item.Encrypted {
		return raw, nil
	}
	if s.envelope == nil || !s.envelope.HasMasterKey() {
		_ = raw.Close()
		return nil, domain.ErrEncryptionDisabled
	}
	dek, err := s.envelope.UnwrapManaged(item.WrappedDEK, []byte("quick-inbox|"+item.ID))
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("unwrap quick inbox DEK: %w", err)
	}
	defer zeroBytes(dek)

	dec, err := crypto.NewDecryptReader(raw, dek)
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("init quick inbox decrypt reader: %w", err)
	}
	return &readCloserWrap{Reader: dec, closer: raw}, nil
}

// AdoptQuickInboxFiles moves all pending 0-user quick-inbox files into ownerID's
// "/Quick Drop" vault folder (re-encrypting into normal vault storage via FileService)
// and deletes the temporary quick-inbox blobs.
func (s *QuickSessionService) AdoptQuickInboxFiles(ctx context.Context, ownerID string) ([]*domain.File, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	ownerID = strings.TrimSpace(ownerID)
	if ownerID == "" {
		return nil, domain.NewValidationError("owner_id", "owner_id is required")
	}
	if s.fileSvc == nil {
		return nil, errors.New("file service is not configured for quick inbox adoption")
	}

	s.adoptMu.Lock()
	defer s.adoptMu.Unlock()

	pending := s.ListQuickInboxFiles()
	if len(pending) == 0 {
		return nil, nil
	}

	mode := domain.EncryptionNone
	if s.fileSvc.Envelope() != nil && s.fileSvc.Envelope().HasMasterKey() {
		mode = domain.EncryptionManaged
	}

	adopted := make([]*domain.File, 0, len(pending))
	var firstErr error
	for _, item := range pending {
		rc, err := s.openInboxReader(ctx, item)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		uploaded, upErr := s.fileSvc.Upload(ctx, UploadInput{
			OwnerID:        ownerID,
			FileName:       item.Name,
			FolderPath:     QuickDropDefaultFolder,
			ContentType:    item.ContentType,
			Description:    "Adopted from Quick Drop",
			EncryptionMode: mode,
			ExpectedSize:   item.Size,
			Content:        rc,
		})
		_ = rc.Close()
		if upErr != nil {
			if firstErr == nil {
				firstErr = upErr
			}
			continue
		}

		// Delete temporary inbox blob and drop entry from manifest.
		_ = s.storage.Delete(context.Background(), item.StorageKey)
		s.mu.Lock()
		kept := s.inbox[:0]
		var totalUsed int64
		for _, cur := range s.inbox {
			if cur.ID != item.ID {
				kept = append(kept, cur)
				totalUsed += cur.Size
			}
		}
		s.inbox = kept
		s.inboxUsedBytes = totalUsed
		remaining := cloneQuickInboxSlice(s.inbox)
		s.mu.Unlock()

		s.saveManifestBestEffort(ctx, remaining)
		adopted = append(adopted, uploaded)
	}
	return adopted, firstErr
}

func cloneQuickInboxSlice(in []QuickInboxFile) []QuickInboxFile {
	out := make([]QuickInboxFile, len(in))
	for i, item := range in {
		cp := item
		if item.WrappedDEK != nil {
			cp.WrappedDEK = append([]byte(nil), item.WrappedDEK...)
		}
		out[i] = cp
	}
	return out
}

func (s *QuickSessionService) saveManifestBestEffort(ctx context.Context, items []QuickInboxFile) {
	if s.storage == nil {
		return
	}
	if len(items) == 0 {
		_ = s.storage.Delete(context.Background(), QuickInboxManifestKey)
		return
	}
	raw, err := json.Marshal(items)
	if err != nil {
		return
	}
	_, _ = s.storage.Put(ctx, QuickInboxManifestKey, bytes.NewReader(raw))
}

func (s *QuickSessionService) loadManifestBestEffort(ctx context.Context) {
	if s.storage == nil {
		return
	}
	rc, err := s.storage.Get(ctx, QuickInboxManifestKey)
	if err != nil {
		return
	}
	defer rc.Close()
	var items []QuickInboxFile
	if err := json.NewDecoder(io.LimitReader(rc, 4<<20)).Decode(&items); err != nil {
		return
	}
	s.mu.Lock()
	s.inbox = items
	var totalUsed int64
	for _, it := range items {
		totalUsed += it.Size
	}
	s.inboxUsedBytes = totalUsed
	s.mu.Unlock()
}
