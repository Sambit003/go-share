package domain

import "time"

// UserPQCKey represents a registered user's post-quantum public encapsulation key
// (and optional client-encrypted private key backup for multi-device recovery).
type UserPQCKey struct {
	ID                  string     `json:"id"`
	UserID              string     `json:"user_id"`
	Algorithm           string     `json:"algorithm"`
	PublicKey           []byte     `json:"public_key"`
	EncryptedPrivateKey []byte     `json:"encrypted_private_key,omitempty"`
	KeyFingerprint      string     `json:"key_fingerprint"`
	CreatedAt           time.Time  `json:"created_at"`
	RevokedAt           *time.Time `json:"revoked_at,omitempty"`
}

// PublicView returns a copy with EncryptedPrivateKey stripped for sharing with other users.
func (k UserPQCKey) PublicView() UserPQCKey {
	k.EncryptedPrivateKey = nil
	if k.PublicKey != nil {
		k.PublicKey = append([]byte(nil), k.PublicKey...)
	}
	return k
}

// FileKeyEnvelope holds one recipient's HPKE/ML-KEM wrapped DEK for a pqc-encrypted file.
type FileKeyEnvelope struct {
	ID          string    `json:"id"`
	FileID      string    `json:"file_id"`
	RecipientID string    `json:"recipient_id"`
	KeyID       string    `json:"key_id"`
	Algorithm   string    `json:"algorithm"`
	Encap       []byte    `json:"encap"`
	WrappedDEK  []byte    `json:"wrapped_dek"`
	CreatedAt   time.Time `json:"created_at"`
}
