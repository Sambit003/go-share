package service

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository"
	"go-share/internal/storage"
)

// UploadInput describes a file upload request.
type UploadInput struct {
	OwnerID        string
	FileName       string
	FolderPath     string
	ContentType    string
	Description    string
	EncryptionMode domain.EncryptionMode
	Passphrase     string
	SyncPolicy     domain.SyncPolicy
	ExpectedSize   int64
	Content        io.Reader
}

// UpdateFileInput carries the only client-mutable metadata fields for a file.
type UpdateFileInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

// DownloadResult pairs file metadata with a decrypted streaming reader.
// When Reader also implements io.ReadSeeker and AllowRange is true, HTTP Range requests
// (206 Partial Content / 416) are served in O(1) seek time.
type DownloadResult struct {
	File       domain.File
	Reader     io.ReadCloser
	AllowRange bool
}

// FileService orchestrates file storage, streaming encryption, and authorization.
type FileService struct {
	files          repository.FileRepository
	shares         repository.ShareRepository
	pqcKeys        repository.PQCKeyRepository
	storage        storage.Backend
	envelope       *crypto.EnvelopeCipher
	streamSuite    crypto.SuiteID
	localNodeID    string
	onFileChange   func(domain.File)
	onFileDelete   func(ownerID, fileID string)
	quotaMu        sync.Mutex
	userQuotaBytes int64
	maxTotalBytes  int64
	now            func() time.Time
}

// NewFileService creates a FileService defaulting to CNSA 2.0-aligned GSHR v2 (HKDF-SHA384).
func NewFileService(
	files repository.FileRepository,
	shares repository.ShareRepository,
	store storage.Backend,
	envelope *crypto.EnvelopeCipher,
) *FileService {
	return &FileService{
		files:       files,
		shares:      shares,
		storage:     store,
		envelope:    envelope,
		streamSuite: crypto.SuiteAES256GCM_HKDFSHA384,
		now:         time.Now,
	}
}

// SetClock overrides the time source (intended for deterministic tests).
func (s *FileService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// SetStreamSuite configures the GSHR encryption suite used for new uploads.
func (s *FileService) SetStreamSuite(suite crypto.SuiteID) {
	if suite != 0 {
		s.streamSuite = suite
	}
}

// SetPQCKeyRepository wires per-user PQC key and DEK envelope storage for encryption_mode=pqc.
func (s *FileService) SetPQCKeyRepository(repo repository.PQCKeyRepository) {
	s.pqcKeys = repo
}

// SetLocalNodeID stamps new uploads with this LAN mesh node's persistent identifier.
func (s *FileService) SetLocalNodeID(nodeID string) {
	s.localNodeID = strings.TrimSpace(nodeID)
}

// SetMeshHooks registers callbacks invoked when files are created/updated or deleted.
func (s *FileService) SetMeshHooks(onChange func(domain.File), onDelete func(ownerID, fileID string)) {
	s.onFileChange = onChange
	s.onFileDelete = onDelete
}

// Storage exposes the underlying blob storage backend for mesh peer transfers.
func (s *FileService) Storage() storage.Backend {
	return s.storage
}

// Envelope exposes the server-managed envelope cipher for ML-KEM peer DEK re-wrapping.
func (s *FileService) Envelope() *crypto.EnvelopeCipher {
	return s.envelope
}

// SetQuotas configures optional per-user and total-node storage limits in bytes (0 = unlimited).
func (s *FileService) SetQuotas(userQuotaBytes, maxTotalBytes int64) {
	s.quotaMu.Lock()
	s.userQuotaBytes = userQuotaBytes
	s.maxTotalBytes = maxTotalBytes
	s.quotaMu.Unlock()
}

// StorageUsage returns current locally stored byte usage for ownerID and across the entire node.
func (s *FileService) StorageUsage(ctx context.Context, ownerID string) (userUsed, totalUsed int64, err error) {
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return 0, 0, err
	}
	for _, f := range all {
		if f.StorageKey == "" {
			continue
		}
		totalUsed += f.Size
		if f.OwnerID == ownerID {
			userUsed += f.Size
		}
	}
	return userUsed, totalUsed, nil
}

// CheckQuota verifies that adding additionalBytes for ownerID respects configured per-user and node-total quotas.
func (s *FileService) CheckQuota(ctx context.Context, ownerID string, additionalBytes int64) error {
	s.quotaMu.Lock()
	userLimit := s.userQuotaBytes
	totalLimit := s.maxTotalBytes
	s.quotaMu.Unlock()
	if (userLimit <= 0 && totalLimit <= 0) || additionalBytes < 0 {
		return nil
	}
	userUsed, totalUsed, err := s.StorageUsage(ctx, ownerID)
	if err != nil {
		return err
	}
	if userLimit > 0 && userUsed+additionalBytes > userLimit {
		return domain.ErrQuotaExceeded
	}
	if totalLimit > 0 && totalUsed+additionalBytes > totalLimit {
		return domain.ErrQuotaExceeded
	}
	return nil
}

// Upload streams the file to storage (computing SHA-256 and optionally encrypting on the fly)
// and persists metadata. On DB failure, the stored blob is cleaned up.
func (s *FileService) Upload(ctx context.Context, in UploadInput) (*domain.File, error) {
	if in.Content == nil {
		return nil, domain.NewValidationError("file", "content is required")
	}
	name := domain.SanitizeFilename(in.FileName)
	if name == "" {
		return nil, domain.NewValidationError("file", "valid filename is required")
	}
	folderPath, err := domain.SanitizeFolderPath(in.FolderPath)
	if err != nil {
		return nil, err
	}
	if in.ExpectedSize > 0 {
		if err := s.CheckQuota(ctx, in.OwnerID, in.ExpectedSize); err != nil {
			return nil, err
		}
	}
	desc := strings.TrimSpace(in.Description)
	if len(desc) > 2000 {
		return nil, domain.NewValidationError("description", "must be at most 2000 characters")
	}
	contentType := strings.TrimSpace(in.ContentType)
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	mode := in.EncryptionMode
	if mode == "" {
		if s.envelope != nil && s.envelope.HasMasterKey() {
			mode = domain.EncryptionManaged
		} else {
			mode = domain.EncryptionNone
		}
	}
	if !mode.IsValid() {
		return nil, domain.NewValidationError("encryption_mode", "must be none, managed, passphrase, or pqc")
	}
	if mode == domain.EncryptionManaged && (s.envelope == nil || !s.envelope.HasMasterKey()) {
		return nil, fmt.Errorf("%w: run `go-share init` or set STORAGE_MASTER_KEY (64-char hex) to enable server-managed encryption", domain.ErrEncryptionDisabled)
	}
	if mode == domain.EncryptionPassphrase && len(in.Passphrase) < 8 {
		return nil, domain.NewValidationError("passphrase", "must be at least 8 characters when encryption_mode is passphrase")
	}

	var ownerPQCKey *domain.UserPQCKey
	if mode == domain.EncryptionPQC {
		if s.pqcKeys == nil {
			return nil, domain.ErrEncryptionDisabled
		}
		var err error
		ownerPQCKey, err = s.pqcKeys.GetActiveUserKey(ctx, in.OwnerID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, domain.NewValidationError("encryption_mode", "register a PQC public key via POST /api/v1/auth/keys before using encryption_mode=pqc")
			}
			return nil, err
		}
	}

	fileID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	storageKey := in.OwnerID + "/" + fileID

	var dek []byte
	var wrappedDEK []byte
	var ownerEnvelope *domain.FileKeyEnvelope
	if mode != domain.EncryptionNone {
		dek, err = crypto.GenerateDEK()
		if err != nil {
			return nil, fmt.Errorf("generate file key: %w", err)
		}
		defer zeroBytes(dek)

		switch mode {
		case domain.EncryptionManaged:
			wrappedDEK, err = s.envelope.WrapManaged(dek, []byte(fileID))
		case domain.EncryptionPassphrase:
			wrappedDEK, err = s.envelope.WrapWithPassphrase(dek, in.Passphrase, []byte(fileID))
		case domain.EncryptionPQC:
			alg := crypto.KEMAlgorithm(ownerPQCKey.Algorithm)
			aad := crypto.BuildRecipientEnvelopeAAD(fileID, in.OwnerID, alg)
			wrapped, encErr := crypto.EncapsulateDEK(alg, ownerPQCKey.PublicKey, dek, aad)
			if encErr != nil {
				return nil, fmt.Errorf("pqc encapsulate DEK: %w", encErr)
			}
			envID, idErr := domain.NewUUID()
			if idErr != nil {
				return nil, idErr
			}
			ownerEnvelope = &domain.FileKeyEnvelope{
				ID:          envID,
				FileID:      fileID,
				RecipientID: in.OwnerID,
				KeyID:       ownerPQCKey.ID,
				Algorithm:   string(alg),
				Encap:       wrapped.Encap,
				WrappedDEK:  wrapped.Ciphertext,
				CreatedAt:   s.now().UTC(),
			}
		}
		if err != nil {
			return nil, fmt.Errorf("wrap file key: %w", err)
		}
	}

	hasher256 := sha256.New()
	hasher384 := sha512.New384()
	counter := &countingReader{r: io.TeeReader(in.Content, io.MultiWriter(hasher256, hasher384))}

	if mode == domain.EncryptionNone {
		if _, err := s.storage.Put(ctx, storageKey, counter); err != nil {
			return nil, fmt.Errorf("store file: %w", err)
		}
	} else {
		if err := s.putEncrypted(ctx, storageKey, counter, dek); err != nil {
			_ = s.storage.Delete(context.Background(), storageKey)
			return nil, fmt.Errorf("store encrypted file: %w", err)
		}
	}

	syncPolicy := in.SyncPolicy
	if syncPolicy == "" {
		syncPolicy = domain.SyncPolicyLocal
	}
	if !syncPolicy.IsValid() {
		return nil, domain.NewValidationError("sync_policy", "must be local or replicate")
	}

	var replicas []string
	if s.localNodeID != "" {
		replicas = []string{s.localNodeID}
	}

	now := s.now().UTC()
	file := &domain.File{
		ID:             fileID,
		OwnerID:        in.OwnerID,
		Name:           name,
		FolderPath:     folderPath,
		ContentType:    contentType,
		Size:           counter.n,
		SHA256:         hex.EncodeToString(hasher256.Sum(nil)),
		SHA384:         hex.EncodeToString(hasher384.Sum(nil)),
		Description:    desc,
		StorageKey:     storageKey,
		EncryptionMode: mode,
		WrappedDEK:     wrappedDEK,
		OriginNodeID:   s.localNodeID,
		Replicas:       replicas,
		SyncPolicy:     syncPolicy,
		Version:        1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	s.quotaMu.Lock()
	if s.userQuotaBytes > 0 || s.maxTotalBytes > 0 {
		userUsed, totalUsed, qErr := s.StorageUsage(ctx, in.OwnerID)
		if qErr != nil {
			s.quotaMu.Unlock()
			_ = s.storage.Delete(context.Background(), storageKey)
			return nil, qErr
		}
		if (s.userQuotaBytes > 0 && userUsed+counter.n > s.userQuotaBytes) ||
			(s.maxTotalBytes > 0 && totalUsed+counter.n > s.maxTotalBytes) {
			s.quotaMu.Unlock()
			_ = s.storage.Delete(context.Background(), storageKey)
			return nil, domain.ErrQuotaExceeded
		}
	}
	err = s.files.Create(ctx, file)
	s.quotaMu.Unlock()
	if err != nil {
		_ = s.storage.Delete(context.Background(), storageKey)
		return nil, err
	}
	if ownerEnvelope != nil {
		if err := s.pqcKeys.UpsertFileEnvelope(ctx, ownerEnvelope); err != nil {
			_ = s.files.Delete(context.Background(), file.ID)
			_ = s.storage.Delete(context.Background(), storageKey)
			return nil, err
		}
	}
	s.archivePreviousVersions(ctx, file)
	if s.onFileChange != nil {
		s.onFileChange(*file)
	}
	return file, nil
}

func (s *FileService) putEncrypted(ctx context.Context, key string, src io.Reader, dek []byte) error {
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

// List returns a paginated list of files owned by filter.OwnerID.
func (s *FileService) List(ctx context.Context, filter domain.ListFilesFilter) (domain.Page[domain.File], error) {
	return s.files.List(ctx, filter)
}

// ListFolderFiles returns all locally stored files owned by ownerID under the sanitized folder prefix.
func (s *FileService) ListFolderFiles(ctx context.Context, ownerID, prefix string) ([]domain.File, error) {
	cleanPrefix, err := domain.SanitizeFolderPath(prefix)
	if err != nil {
		return nil, err
	}
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.File, 0)
	for _, f := range all {
		if f.OwnerID != ownerID || f.StorageKey == "" || !f.IsActive() {
			continue
		}
		if domain.MatchesFolderPrefix(f.FolderPath, cleanPrefix) {
			out = append(out, f)
		}
	}
	return out, nil
}

// GetMetadata retrieves file metadata if userID is the owner or an authorized collaborator.
func (s *FileService) GetMetadata(ctx context.Context, userID, fileID string) (*domain.File, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.DeletedAt != nil {
		return nil, domain.ErrNotFound
	}
	if err := s.authorizeRead(ctx, userID, file); err != nil {
		return nil, err
	}
	return file, nil
}

// UpdateMetadata updates only safe metadata fields (name, description).
// Allowed for file owner and collaborators with editor role.
func (s *FileService) UpdateMetadata(ctx context.Context, userID, fileID string, in UpdateFileInput) (*domain.File, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	if err := s.authorizeEdit(ctx, userID, file); err != nil {
		return nil, err
	}

	newName := file.Name
	if in.Name != nil {
		sanitized := domain.SanitizeFilename(*in.Name)
		if sanitized == "" {
			return nil, domain.NewValidationError("name", "must be a valid non-empty filename")
		}
		newName = sanitized
	}

	newDesc := file.Description
	if in.Description != nil {
		d := strings.TrimSpace(*in.Description)
		if len(d) > 2000 {
			return nil, domain.NewValidationError("description", "must be at most 2000 characters")
		}
		newDesc = d
	}

	updated, err := s.files.UpdateMetadata(ctx, file.ID, newName, newDesc, s.now().UTC())
	if err != nil {
		return nil, err
	}
	if s.onFileChange != nil && updated != nil {
		s.onFileChange(*updated)
	}
	return updated, nil
}

// Download streams a file's plaintext contents for the owner or an authorized collaborator.
// For passphrase-encrypted files, secret is the passphrase; for pqc-encrypted files,
// secret is the base64-encoded recipient PQC private decapsulation key.
func (s *FileService) Download(ctx context.Context, userID, fileID, secret string) (*DownloadResult, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.DeletedAt != nil {
		return nil, domain.ErrNotFound
	}
	if err := s.authorizeRead(ctx, userID, file); err != nil {
		return nil, err
	}
	return s.openFileStream(ctx, file, userID, secret)
}

// Delete removes the file metadata (cascading shares/links), archived versions, and deletes blobs from storage.
// Only the file owner may delete a file.
func (s *FileService) Delete(ctx context.Context, userID, fileID string) error {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return err
	}
	if file.OwnerID != userID {
		return domain.ErrForbidden
	}
	s.deleteArchivedVersions(ctx, userID, file.ID)
	if err := s.files.Delete(ctx, file.ID); err != nil {
		return err
	}
	if file.StorageKey != "" {
		if err := s.storage.Delete(ctx, file.StorageKey); err != nil {
			return fmt.Errorf("delete stored blob: %w", err)
		}
	}
	if s.onFileDelete != nil {
		s.onFileDelete(file.OwnerID, file.ID)
	}
	return nil
}

func (s *FileService) authorizeRead(ctx context.Context, userID string, file *domain.File) error {
	if file.OwnerID == userID {
		return nil
	}
	if s.shares != nil {
		if _, err := s.shares.GetFileShare(ctx, file.ID, userID); err == nil {
			return nil
		}
	}
	return domain.ErrForbidden
}

func (s *FileService) authorizeEdit(ctx context.Context, userID string, file *domain.File) error {
	if file.OwnerID == userID {
		return nil
	}
	if s.shares != nil {
		if sh, err := s.shares.GetFileShare(ctx, file.ID, userID); err == nil && sh.Role == domain.ShareRoleEditor {
			return nil
		}
	}
	return domain.ErrForbidden
}

// resolveFileDEK unwraps a file's DEK (or returns nil for unencrypted files).
func (s *FileService) resolveFileDEK(ctx context.Context, file *domain.File, recipientID, secret string) ([]byte, error) {
	switch file.EncryptionMode {
	case "", domain.EncryptionNone:
		return nil, nil
	case domain.EncryptionManaged:
		if s.envelope == nil || !s.envelope.HasMasterKey() {
			return nil, domain.ErrEncryptionDisabled
		}
		dek, err := s.envelope.UnwrapManaged(file.WrappedDEK, []byte(file.ID))
		if err != nil {
			return nil, fmt.Errorf("unwrap managed file key: %w", err)
		}
		return dek, nil
	case domain.EncryptionPassphrase:
		if secret == "" {
			return nil, domain.ErrPassphraseRequired
		}
		dek, err := s.envelope.UnwrapWithPassphrase(file.WrappedDEK, secret, []byte(file.ID))
		if err != nil {
			if errors.Is(err, crypto.ErrAuthentication) {
				return nil, domain.ErrInvalidPassphrase
			}
			return nil, fmt.Errorf("unwrap passphrase file key: %w", err)
		}
		return dek, nil
	case domain.EncryptionPQC:
		if s.pqcKeys == nil {
			return nil, domain.ErrEncryptionDisabled
		}
		if strings.TrimSpace(secret) == "" {
			return nil, domain.ErrPassphraseRequired
		}
		privBytes, err := decodeBase64Flexible(secret)
		if err != nil {
			return nil, domain.ErrInvalidPassphrase
		}
		defer zeroBytes(privBytes)

		env, err := s.pqcKeys.GetFileEnvelope(ctx, file.ID, recipientID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, domain.ErrForbidden
			}
			return nil, err
		}
		alg := crypto.KEMAlgorithm(env.Algorithm)
		aad := crypto.BuildRecipientEnvelopeAAD(file.ID, recipientID, alg)
		dek, err := crypto.DecapsulateDEK(privBytes, &crypto.WrappedRecipientDEK{
			Algorithm:  alg,
			Encap:      env.Encap,
			Ciphertext: env.WrappedDEK,
		}, aad)
		if err != nil {
			if errors.Is(err, crypto.ErrAuthentication) {
				return nil, domain.ErrInvalidPassphrase
			}
			return nil, fmt.Errorf("pqc decapsulate file key: %w", err)
		}
		return dek, nil
	default:
		return nil, fmt.Errorf("unsupported encryption mode %q", file.EncryptionMode)
	}
}

func decodeBase64Flexible(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) > 0 {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 key")
}

// openFileStream opens the underlying blob and wraps it in a streaming decryptor if encrypted.
func (s *FileService) openFileStream(ctx context.Context, file *domain.File, recipientID, secret string) (*DownloadResult, error) {
	dek, err := s.resolveFileDEK(ctx, file, recipientID, secret)
	if err != nil {
		return nil, err
	}
	return s.openFileStreamWithDEK(ctx, file, dek)
}

func (s *FileService) openFileStreamWithDEK(ctx context.Context, file *domain.File, dek []byte) (*DownloadResult, error) {
	defer zeroBytes(dek)

	rawStream, err := s.storage.Get(ctx, file.StorageKey)
	if err != nil {
		return nil, err
	}
	rawSeeker, seekable := rawStream.(io.ReadSeeker)
	if len(dek) == 0 {
		return &DownloadResult{File: *file, Reader: rawStream, AllowRange: seekable}, nil
	}

	if seekable {
		decSeeker, err := crypto.NewDecryptReadSeeker(rawSeeker, dek, file.Size)
		if err != nil {
			_ = rawStream.Close()
			return nil, fmt.Errorf("initialize seekable decrypt reader: %w", err)
		}
		return &DownloadResult{
			File:       *file,
			Reader:     &readSeekCloserWrap{ReadSeeker: decSeeker, closer: rawStream},
			AllowRange: true,
		}, nil
	}

	decReader, err := crypto.NewDecryptReader(rawStream, dek)
	if err != nil {
		_ = rawStream.Close()
		return nil, fmt.Errorf("initialize decrypt reader: %w", err)
	}
	return &DownloadResult{
		File:       *file,
		Reader:     &readCloserWrap{Reader: decReader, closer: rawStream},
		AllowRange: false,
	}, nil
}

type countingReader struct {
	r io.Reader
	n int64
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	return n, err
}

type readCloserWrap struct {
	io.Reader
	closer io.Closer
}

func (w *readCloserWrap) Close() error {
	return w.closer.Close()
}

type readSeekCloserWrap struct {
	io.ReadSeeker
	closer io.Closer
}

func (w *readSeekCloserWrap) Close() error {
	return w.closer.Close()
}

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
