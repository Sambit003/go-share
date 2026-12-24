package service

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository"
)

const (
	maxShareLinkTTL           = 365 * 24 * time.Hour
	shareLinkTokenDomainLabel = "share-link-token-v1"
	shareLinkTokenEncVersion  = byte(1)
	shareLinkTokenNonceLen    = 12
)

// CreateShareLinkInput configures a new public share link.
type CreateShareLinkInput struct {
	ExpiresInSeconds *int64 `json:"expires_in_seconds,omitempty"`
	MaxDownloads     *int   `json:"max_downloads,omitempty"`
	Password         string `json:"password,omitempty"`
}

// CreatedShareLink returns the persisted share link along with the raw token (shown once).
type CreatedShareLink struct {
	Link  domain.ShareLink `json:"link"`
	Token string           `json:"token"`
}

// PublicLinkPreview exposes safe metadata for a public share link without leaking owner internals.
type PublicLinkPreview struct {
	FileName               string                `json:"file_name"`
	ContentType            string                `json:"content_type"`
	Size                   int64                 `json:"size"`
	SHA256                 string                `json:"sha256"`
	SHA384                 string                `json:"sha384,omitempty"`
	Description            string                `json:"description"`
	EncryptionMode         domain.EncryptionMode `json:"encryption_mode"`
	RequiresLinkPassword   bool                  `json:"requires_link_password"`
	RequiresFilePassphrase bool                  `json:"requires_file_passphrase"`
	ExpiresAt              *time.Time            `json:"expires_at,omitempty"`
	RemainingDownloads     *int                  `json:"remaining_downloads,omitempty"`
}

// ShareWithUserInput grants another registered user direct access to a file.
type ShareWithUserInput struct {
	Email           string                  `json:"email"`
	Role            domain.ShareRole        `json:"role"`
	WrappedEnvelope *RecipientEnvelopeInput `json:"wrapped_envelope,omitempty"`
}

// ShareService manages public share links and direct user-to-user sharing.
type ShareService struct {
	files   repository.FileRepository
	users   repository.UserRepository
	shares  repository.ShareRepository
	pqcSvc  *PQCService
	fileSvc *FileService
	hasher  *crypto.PasswordHasher
	now     func() time.Time
}

// NewShareService constructs a ShareService.
func NewShareService(
	files repository.FileRepository,
	users repository.UserRepository,
	shares repository.ShareRepository,
	fileSvc *FileService,
	hasher *crypto.PasswordHasher,
) *ShareService {
	return &ShareService{
		files:   files,
		users:   users,
		shares:  shares,
		fileSvc: fileSvc,
		hasher:  hasher,
		now:     time.Now,
	}
}

// SetClock overrides the time source (for deterministic expiry tests).
func (s *ShareService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.now = fn
	}
}

// SetPQCService attaches PQCService for atomic recipient DEK envelope management on share/revoke.
func (s *ShareService) SetPQCService(pqcSvc *PQCService) {
	s.pqcSvc = pqcSvc
}

func (s *ShareService) envelopeCipher() *crypto.EnvelopeCipher {
	if s.fileSvc == nil {
		return nil
	}
	return s.fileSvc.Envelope()
}

func (s *ShareService) hasMasterKey() bool {
	env := s.envelopeCipher()
	return env != nil && env.HasMasterKey()
}

// encryptLinkToken encrypts rawToken using AES-256-GCM under a per-link HKDF subkey with domain
// separation label "share-link-token-v1", wrapping the per-link key under the node's managed master key.
// When HasMasterKey() is false, returns ("", nil) gracefully so legacy/unencrypted nodes keep working.
func (s *ShareService) encryptLinkToken(linkID, fileID, rawToken string) (string, error) {
	env := s.envelopeCipher()
	if env == nil || !env.HasMasterKey() {
		return "", nil
	}
	linkKey, err := crypto.GenerateDEK()
	if err != nil {
		return "", fmt.Errorf("generate share link key: %w", err)
	}
	defer zeroBytes(linkKey)

	wrapAAD := []byte(shareLinkTokenDomainLabel + ":" + linkID)
	wrappedKey, err := env.WrapManaged(linkKey, wrapAAD)
	if err != nil {
		return "", fmt.Errorf("wrap share link key: %w", err)
	}
	if len(wrappedKey) > 0xffff {
		return "", errors.New("wrapped share link key exceeds wire format limit")
	}

	prk := crypto.HKDFExtract(linkKey, []byte(linkID))
	defer zeroBytes(prk)
	subkey, err := crypto.HKDFExpand(prk, []byte(shareLinkTokenDomainLabel), 32)
	if err != nil {
		return "", fmt.Errorf("derive share link token subkey: %w", err)
	}
	defer zeroBytes(subkey)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return "", fmt.Errorf("init share link cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("init share link GCM: %w", err)
	}
	nonce := make([]byte, shareLinkTokenNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("generate share link nonce: %w", err)
	}
	tokenAAD := []byte(shareLinkTokenDomainLabel + "|" + linkID + "|" + fileID)
	ciphertext := gcm.Seal(nil, nonce, []byte(rawToken), tokenAAD)

	wire := make([]byte, 1+2+len(wrappedKey)+shareLinkTokenNonceLen+len(ciphertext))
	wire[0] = shareLinkTokenEncVersion
	binary.BigEndian.PutUint16(wire[1:3], uint16(len(wrappedKey)))
	offset := 3
	copy(wire[offset:offset+len(wrappedKey)], wrappedKey)
	offset += len(wrappedKey)
	copy(wire[offset:offset+shareLinkTokenNonceLen], nonce)
	offset += shareLinkTokenNonceLen
	copy(wire[offset:], ciphertext)

	return base64.RawURLEncoding.EncodeToString(wire), nil
}

// decryptLinkToken recovers the plaintext share token for owner-only display.
// Returns "" gracefully when no master key is configured, the link is legacy (empty EncryptedToken),
// or decryption/integrity checks fail.
func (s *ShareService) decryptLinkToken(link domain.ShareLink) string {
	env := s.envelopeCipher()
	if env == nil || !env.HasMasterKey() || strings.TrimSpace(link.EncryptedToken) == "" {
		return ""
	}
	wire, err := base64.RawURLEncoding.DecodeString(link.EncryptedToken)
	if err != nil || len(wire) < 1+2+shareLinkTokenNonceLen+16 || wire[0] != shareLinkTokenEncVersion {
		return ""
	}
	wrappedLen := int(binary.BigEndian.Uint16(wire[1:3]))
	if wrappedLen <= 0 || len(wire) < 3+wrappedLen+shareLinkTokenNonceLen+16 {
		return ""
	}
	wrappedKey := wire[3 : 3+wrappedLen]
	nonceStart := 3 + wrappedLen
	nonce := wire[nonceStart : nonceStart+shareLinkTokenNonceLen]
	ciphertext := wire[nonceStart+shareLinkTokenNonceLen:]

	wrapAAD := []byte(shareLinkTokenDomainLabel + ":" + link.ID)
	linkKey, err := env.UnwrapManaged(wrappedKey, wrapAAD)
	if err != nil {
		return ""
	}
	defer zeroBytes(linkKey)

	prk := crypto.HKDFExtract(linkKey, []byte(link.ID))
	defer zeroBytes(prk)
	subkey, err := crypto.HKDFExpand(prk, []byte(shareLinkTokenDomainLabel), 32)
	if err != nil {
		return ""
	}
	defer zeroBytes(subkey)

	block, err := aes.NewCipher(subkey)
	if err != nil {
		return ""
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return ""
	}
	tokenAAD := []byte(shareLinkTokenDomainLabel + "|" + link.ID + "|" + link.FileID)
	plain, err := gcm.Open(nil, nonce, ciphertext, tokenAAD)
	if err != nil {
		return ""
	}
	tok := string(plain)
	if hashToken(tok) != link.TokenHash {
		return ""
	}
	return tok
}

// CreateLink creates a cryptographically random public share link for an owned file.
func (s *ShareService) CreateLink(ctx context.Context, userID, fileID string, in CreateShareLinkInput) (*CreatedShareLink, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	if file.OwnerID != userID {
		return nil, domain.ErrForbidden
	}

	now := s.now().UTC()
	var expiresAt *time.Time
	if in.ExpiresInSeconds != nil {
		d := time.Duration(*in.ExpiresInSeconds) * time.Second
		if d <= 0 || d > maxShareLinkTTL {
			return nil, domain.NewValidationError("expires_in_seconds", "must be between 1 second and 365 days")
		}
		t := now.Add(d)
		expiresAt = &t
	}
	if in.MaxDownloads != nil && *in.MaxDownloads <= 0 {
		return nil, domain.NewValidationError("max_downloads", "must be greater than 0")
	}

	var passwordHash string
	if in.Password != "" {
		if len(in.Password) < 4 || len(in.Password) > 128 {
			return nil, domain.NewValidationError("password", "must be between 4 and 128 characters")
		}
		passwordHash, err = s.hasher.Hash(in.Password)
		if err != nil {
			return nil, fmt.Errorf("hash link password: %w", err)
		}
	}

	rawToken, tokenHash, err := generateShareToken()
	if err != nil {
		return nil, err
	}
	linkID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}

	encToken, err := s.encryptLinkToken(linkID, file.ID, rawToken)
	if err != nil {
		return nil, err
	}

	link := &domain.ShareLink{
		ID:             linkID,
		FileID:         file.ID,
		CreatedBy:      userID,
		TokenHash:      tokenHash,
		EncryptedToken: encToken,
		PasswordHash:   passwordHash,
		HasPassword:    passwordHash != "",
		ExpiresAt:      expiresAt,
		MaxDownloads:   in.MaxDownloads,
		CreatedAt:      now,
	}
	if err := s.shares.CreateLink(ctx, link); err != nil {
		return nil, err
	}
	return &CreatedShareLink{Link: *link, Token: rawToken}, nil
}

// ListLinks returns all share links created for a file (owner-only), decrypting
// re-copyable tokens into Link.Token when the server master key is configured.
func (s *ShareService) ListLinks(ctx context.Context, userID, fileID string) ([]domain.ShareLink, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	if file.OwnerID != userID {
		return nil, domain.ErrForbidden
	}
	links, err := s.shares.ListLinksByFile(ctx, file.ID)
	if err != nil {
		return nil, err
	}
	if s.hasMasterKey() {
		for i := range links {
			links[i].Token = s.decryptLinkToken(links[i])
		}
	}
	return links, nil
}

// RevokeLink revokes an active share link (owner-only).
func (s *ShareService) RevokeLink(ctx context.Context, userID, linkID string) error {
	link, err := s.shares.GetLinkByID(ctx, linkID)
	if err != nil {
		return err
	}
	file, err := s.files.GetByID(ctx, link.FileID)
	if err != nil {
		return err
	}
	if file.OwnerID != userID && link.CreatedBy != userID {
		return domain.ErrForbidden
	}
	return s.shares.RevokeLink(ctx, link.ID, s.now().UTC())
}

// InspectPublicLink returns safe metadata for an active public share token.
func (s *ShareService) InspectPublicLink(ctx context.Context, rawToken string) (*PublicLinkPreview, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, domain.ErrNotFound
	}
	link, err := s.shares.GetLinkByTokenHash(ctx, hashToken(rawToken))
	if err != nil {
		return nil, err
	}
	if err := link.ValidateActive(s.now().UTC()); err != nil {
		return nil, err
	}
	file, err := s.files.GetByID(ctx, link.FileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}

	var remaining *int
	if link.MaxDownloads != nil {
		rem := *link.MaxDownloads - link.DownloadCount
		if rem < 0 {
			rem = 0
		}
		remaining = &rem
	}
	return &PublicLinkPreview{
		FileName:               file.Name,
		ContentType:            file.ContentType,
		Size:                   file.Size,
		SHA256:                 file.SHA256,
		SHA384:                 file.SHA384,
		Description:            file.Description,
		EncryptionMode:         file.EncryptionMode,
		RequiresLinkPassword:   link.PasswordHash != "",
		RequiresFilePassphrase: file.EncryptionMode == domain.EncryptionPassphrase,
		ExpiresAt:              link.ExpiresAt,
		RemainingDownloads:     remaining,
	}, nil
}

// GetPublicLinkFile resolves the file metadata for an active public share link without consuming a download.
func (s *ShareService) GetPublicLinkFile(ctx context.Context, rawToken string) (*domain.File, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, domain.ErrNotFound
	}
	link, err := s.shares.GetLinkByTokenHash(ctx, hashToken(rawToken))
	if err != nil {
		return nil, err
	}
	if err := link.ValidateActive(s.now().UTC()); err != nil {
		return nil, err
	}
	file, err := s.files.GetByID(ctx, link.FileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	return file, nil
}

// DownloadPublicLink validates link constraints, password, and file decryption before atomically
// incrementing the download counter and returning the decrypted stream.
func (s *ShareService) DownloadPublicLink(ctx context.Context, rawToken, linkPassword, filePassphrase string) (*DownloadResult, error) {
	if strings.TrimSpace(rawToken) == "" {
		return nil, domain.ErrNotFound
	}
	now := s.now().UTC()
	link, err := s.shares.GetLinkByTokenHash(ctx, hashToken(rawToken))
	if err != nil {
		return nil, err
	}
	if err := link.ValidateActive(now); err != nil {
		return nil, err
	}
	if link.PasswordHash != "" {
		if linkPassword == "" {
			return nil, domain.ErrPassphraseRequired
		}
		if !s.hasher.Verify(link.PasswordHash, linkPassword) {
			return nil, domain.ErrInvalidPassphrase
		}
	}

	file, err := s.files.GetByID(ctx, link.FileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}

	// Verify file decryption key before consuming a download slot.
	dek, err := s.fileSvc.resolveFileDEK(ctx, file, file.OwnerID, filePassphrase)
	if err != nil {
		return nil, err
	}

	if err := s.shares.ConsumeLinkDownload(ctx, link.ID, now); err != nil {
		zeroBytes(dek)
		return nil, err
	}

	res, err := s.fileSvc.openFileStreamWithDEK(ctx, file, dek)
	if err != nil {
		return nil, err
	}
	if link.MaxDownloads != nil {
		// Prevent browser Range probes from burning capped/burn-after-reading links.
		res.AllowRange = false
	}
	return res, nil
}

// ShareWithUser shares an owned file with another registered user (or updates their role).
func (s *ShareService) ShareWithUser(ctx context.Context, ownerID, fileID string, in ShareWithUserInput) (*domain.FileShare, error) {
	if err := domain.ValidateEmail(in.Email); err != nil {
		return nil, err
	}
	role := in.Role
	if role == "" {
		role = domain.ShareRoleViewer
	}
	if !role.IsValid() {
		return nil, domain.NewValidationError("role", "must be viewer or editor")
	}

	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	if file.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}

	recipient, err := s.users.GetByEmail(ctx, in.Email)
	if err != nil {
		return nil, err
	}
	if recipient.ID == ownerID {
		return nil, domain.NewValidationError("email", "cannot share a file with yourself")
	}

	shareID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	now := s.now().UTC()
	share := &domain.FileShare{
		ID:             shareID,
		FileID:         file.ID,
		OwnerID:        ownerID,
		RecipientID:    recipient.ID,
		RecipientEmail: recipient.Email,
		Role:           role,
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.shares.UpsertFileShare(ctx, share); err != nil {
		return nil, err
	}
	if in.WrappedEnvelope != nil && s.pqcSvc != nil && file.EncryptionMode == domain.EncryptionPQC {
		if _, err := s.pqcSvc.saveEnvelope(ctx, file.ID, recipient.ID, *in.WrappedEnvelope); err != nil {
			return nil, err
		}
	}
	return share, nil
}

// ListFileShares lists all collaborators granted access to a file (owner-only).
func (s *ShareService) ListFileShares(ctx context.Context, ownerID, fileID string) ([]domain.FileShare, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	if file.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	return s.shares.ListFileShares(ctx, file.ID)
}

// ListSharedWithMe returns paginated files shared directly with userID.
func (s *ShareService) ListSharedWithMe(ctx context.Context, userID string, limit, offset int) (domain.Page[domain.SharedFileView], error) {
	return s.shares.ListSharedWithUser(ctx, userID, limit, offset)
}

// RevokeFileShare removes a collaborator's access (allowed by file owner or recipient).
func (s *ShareService) RevokeFileShare(ctx context.Context, actorID, fileID, shareID string) error {
	sh, err := s.shares.GetFileShareByID(ctx, shareID)
	if err != nil {
		return err
	}
	if sh.FileID != fileID {
		return domain.ErrNotFound
	}
	if sh.OwnerID != actorID && sh.RecipientID != actorID {
		return domain.ErrForbidden
	}
	if err := s.shares.DeleteFileShare(ctx, sh.ID); err != nil {
		return err
	}
	if s.pqcSvc != nil {
		_ = s.pqcSvc.keys.DeleteFileEnvelope(ctx, sh.FileID, sh.RecipientID)
	}
	return nil
}

func generateShareToken() (raw string, hash string, err error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", "", fmt.Errorf("generate share token: %w", err)
	}
	raw = base64.RawURLEncoding.EncodeToString(buf)
	return raw, hashToken(raw), nil
}

func hashToken(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}
