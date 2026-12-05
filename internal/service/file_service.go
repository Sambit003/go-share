package service

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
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
	ContentType    string
	Description    string
	EncryptionMode domain.EncryptionMode
	Passphrase     string
	Content        io.Reader
}

// UpdateFileInput carries the only client-mutable metadata fields for a file.
type UpdateFileInput struct {
	Name        *string `json:"name"`
	Description *string `json:"description"`
}

// DownloadResult pairs file metadata with a decrypted streaming reader.
type DownloadResult struct {
	File   domain.File
	Reader io.ReadCloser
}

// FileService orchestrates file storage, streaming encryption, and authorization.
type FileService struct {
	files       repository.FileRepository
	shares      repository.ShareRepository
	storage     storage.Backend
	envelope    *crypto.EnvelopeCipher
	streamSuite crypto.SuiteID
	now         func() time.Time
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

// SetStreamSuite configures the GSHR encryption suite used for new uploads.
func (s *FileService) SetStreamSuite(suite crypto.SuiteID) {
	if suite != 0 {
		s.streamSuite = suite
	}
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
		return nil, domain.NewValidationError("encryption_mode", "must be none, managed, or passphrase")
	}
	if mode == domain.EncryptionManaged && (s.envelope == nil || !s.envelope.HasMasterKey()) {
		return nil, domain.ErrEncryptionDisabled
	}
	if mode == domain.EncryptionPassphrase && len(in.Passphrase) < 8 {
		return nil, domain.NewValidationError("passphrase", "must be at least 8 characters when encryption_mode is passphrase")
	}

	fileID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	storageKey := in.OwnerID + "/" + fileID

	var dek []byte
	var wrappedDEK []byte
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

	now := s.now().UTC()
	file := &domain.File{
		ID:             fileID,
		OwnerID:        in.OwnerID,
		Name:           name,
		ContentType:    contentType,
		Size:           counter.n,
		SHA256:         hex.EncodeToString(hasher256.Sum(nil)),
		SHA384:         hex.EncodeToString(hasher384.Sum(nil)),
		Description:    desc,
		StorageKey:     storageKey,
		EncryptionMode: mode,
		WrappedDEK:     wrappedDEK,
		CreatedAt:      now,
		UpdatedAt:      now,
	}

	if err := s.files.Create(ctx, file); err != nil {
		_ = s.storage.Delete(context.Background(), storageKey)
		return nil, err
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

// GetMetadata retrieves file metadata if userID is the owner or an authorized collaborator.
func (s *FileService) GetMetadata(ctx context.Context, userID, fileID string) (*domain.File, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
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

	return s.files.UpdateMetadata(ctx, file.ID, newName, newDesc, s.now().UTC())
}

// Download streams a file's plaintext contents for the owner or an authorized collaborator.
func (s *FileService) Download(ctx context.Context, userID, fileID, passphrase string) (*DownloadResult, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if err := s.authorizeRead(ctx, userID, file); err != nil {
		return nil, err
	}
	return s.openFileStream(ctx, file, passphrase)
}

// Delete removes the file metadata (cascading shares/links) and deletes the blob from storage.
// Only the file owner may delete a file.
func (s *FileService) Delete(ctx context.Context, userID, fileID string) error {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return err
	}
	if file.OwnerID != userID {
		return domain.ErrForbidden
	}
	if err := s.files.Delete(ctx, file.ID); err != nil {
		return err
	}
	if err := s.storage.Delete(ctx, file.StorageKey); err != nil {
		return fmt.Errorf("delete stored blob: %w", err)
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
func (s *FileService) resolveFileDEK(file *domain.File, passphrase string) ([]byte, error) {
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
		if passphrase == "" {
			return nil, domain.ErrPassphraseRequired
		}
		dek, err := s.envelope.UnwrapWithPassphrase(file.WrappedDEK, passphrase, []byte(file.ID))
		if err != nil {
			if errors.Is(err, crypto.ErrAuthentication) {
				return nil, domain.ErrInvalidPassphrase
			}
			return nil, fmt.Errorf("unwrap passphrase file key: %w", err)
		}
		return dek, nil
	default:
		return nil, fmt.Errorf("unsupported encryption mode %q", file.EncryptionMode)
	}
}

// openFileStream opens the underlying blob and wraps it in a streaming decryptor if encrypted.
func (s *FileService) openFileStream(ctx context.Context, file *domain.File, passphrase string) (*DownloadResult, error) {
	dek, err := s.resolveFileDEK(file, passphrase)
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
	if len(dek) == 0 {
		return &DownloadResult{File: *file, Reader: rawStream}, nil
	}

	decReader, err := crypto.NewDecryptReader(rawStream, dek)
	if err != nil {
		_ = rawStream.Close()
		return nil, fmt.Errorf("initialize decrypt reader: %w", err)
	}
	return &DownloadResult{
		File:   *file,
		Reader: &readCloserWrap{Reader: decReader, closer: rawStream},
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

func zeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
