package service

import (
	"context"
	"errors"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository"
)

const (
	maxEncryptedPrivateKeyBytes = 16 << 10
	maxEnvelopeEncapBytes       = 4096
	maxEnvelopeWrappedDEKBytes  = 512
)

// RegisterPQCKeyInput registers or rotates a user's post-quantum encapsulation key.
type RegisterPQCKeyInput struct {
	Algorithm           string `json:"algorithm"`
	PublicKey           []byte `json:"public_key"`
	EncryptedPrivateKey []byte `json:"encrypted_private_key,omitempty"`
}

// RecipientEnvelopeInput carries a pre-encapsulated DEK envelope for a collaborator.
type RecipientEnvelopeInput struct {
	KeyID      string `json:"key_id"`
	Algorithm  string `json:"algorithm"`
	Encap      []byte `json:"encap"`
	WrappedDEK []byte `json:"wrapped_dek"`
}

// PQCService manages user post-quantum identity keys and per-recipient file key envelopes.
type PQCService struct {
	keys            repository.PQCKeyRepository
	files           repository.FileRepository
	shares          repository.ShareRepository
	now             func() time.Time
	onKeyRegistered func(domain.UserPQCKey)
}

// SetOnKeyRegistered attaches an optional callback fired after a user's PQC key is registered/rotated.
func (s *PQCService) SetOnKeyRegistered(fn func(domain.UserPQCKey)) {
	s.onKeyRegistered = fn
}

// NewPQCService constructs a PQCService.
func NewPQCService(
	keys repository.PQCKeyRepository,
	files repository.FileRepository,
	shares repository.ShareRepository,
) *PQCService {
	return &PQCService{
		keys:   keys,
		files:  files,
		shares: shares,
		now:    time.Now,
	}
}

// RegisterKey validates and registers (or rotates) the authenticated user's PQC key.
func (s *PQCService) RegisterKey(ctx context.Context, userID string, in RegisterPQCKeyInput) (*domain.UserPQCKey, error) {
	alg, err := crypto.ParseKEMAlgorithm(in.Algorithm)
	if err != nil {
		return nil, domain.NewValidationError("algorithm", err.Error())
	}
	if err := crypto.ValidateRecipientPublicKey(alg, in.PublicKey); err != nil {
		return nil, domain.NewValidationError("public_key", err.Error())
	}
	if len(in.EncryptedPrivateKey) > maxEncryptedPrivateKeyBytes {
		return nil, domain.NewValidationError("encrypted_private_key", "exceeds maximum size of 16384 bytes")
	}

	keyID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	key := &domain.UserPQCKey{
		ID:                  keyID,
		UserID:              userID,
		Algorithm:           string(alg),
		PublicKey:           append([]byte(nil), in.PublicKey...),
		EncryptedPrivateKey: append([]byte(nil), in.EncryptedPrivateKey...),
		KeyFingerprint:      crypto.PublicKeyFingerprintSHA384(in.PublicKey),
		CreatedAt:           s.now().UTC(),
	}
	if err := s.keys.UpsertUserKey(ctx, key); err != nil {
		return nil, err
	}
	if s.onKeyRegistered != nil {
		s.onKeyRegistered(key.PublicView())
	}
	return key, nil
}

// GetOwnKey returns the authenticated user's active PQC key (including optional encrypted backup).
func (s *PQCService) GetOwnKey(ctx context.Context, userID string) (*domain.UserPQCKey, error) {
	return s.keys.GetActiveUserKey(ctx, userID)
}

// GetUserPublicKey returns another user's public PQC key without any encrypted private backup.
func (s *PQCService) GetUserPublicKey(ctx context.Context, targetUserID string) (*domain.UserPQCKey, error) {
	k, err := s.keys.GetActiveUserKey(ctx, targetUserID)
	if err != nil {
		return nil, err
	}
	pub := k.PublicView()
	return &pub, nil
}

// GetFileEnvelope returns the requesting user's HPKE/ML-KEM DEK envelope for a pqc-encrypted file.
func (s *PQCService) GetFileEnvelope(ctx context.Context, userID, fileID string) (*domain.FileKeyEnvelope, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	if file.OwnerID != userID {
		if s.shares == nil {
			return nil, domain.ErrForbidden
		}
		if _, err := s.shares.GetFileShare(ctx, file.ID, userID); err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				return nil, domain.ErrForbidden
			}
			return nil, err
		}
	}
	return s.keys.GetFileEnvelope(ctx, file.ID, userID)
}

// PutRecipientEnvelope stores or updates a collaborator's wrapped DEK envelope (owner-only).
func (s *PQCService) PutRecipientEnvelope(ctx context.Context, ownerID, fileID, recipientID string, in RecipientEnvelopeInput) (*domain.FileKeyEnvelope, error) {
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
	if file.EncryptionMode != domain.EncryptionPQC {
		return nil, domain.NewValidationError("file", "envelopes are only valid for pqc-encrypted files")
	}
	return s.saveEnvelope(ctx, file.ID, recipientID, in)
}

func (s *PQCService) saveEnvelope(ctx context.Context, fileID, recipientID string, in RecipientEnvelopeInput) (*domain.FileKeyEnvelope, error) {
	alg, err := crypto.ParseKEMAlgorithm(in.Algorithm)
	if err != nil {
		return nil, domain.NewValidationError("algorithm", err.Error())
	}
	if len(in.Encap) == 0 {
		return nil, domain.NewValidationError("encap", "is required")
	}
	if len(in.Encap) > maxEnvelopeEncapBytes {
		return nil, domain.NewValidationError("encap", "exceeds maximum size")
	}
	if len(in.WrappedDEK) == 0 {
		return nil, domain.NewValidationError("wrapped_dek", "is required")
	}
	if len(in.WrappedDEK) > maxEnvelopeWrappedDEKBytes {
		return nil, domain.NewValidationError("wrapped_dek", "exceeds maximum size")
	}
	keyID := in.KeyID
	if keyID == "" {
		active, err := s.keys.GetActiveUserKey(ctx, recipientID)
		if err != nil {
			return nil, err
		}
		keyID = active.ID
	}

	envID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	env := &domain.FileKeyEnvelope{
		ID:          envID,
		FileID:      fileID,
		RecipientID: recipientID,
		KeyID:       keyID,
		Algorithm:   string(alg),
		Encap:       append([]byte(nil), in.Encap...),
		WrappedDEK:  append([]byte(nil), in.WrappedDEK...),
		CreatedAt:   s.now().UTC(),
	}
	if err := s.keys.UpsertFileEnvelope(ctx, env); err != nil {
		return nil, err
	}
	return env, nil
}
