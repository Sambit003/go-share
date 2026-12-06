package crypto

import (
	"crypto/hpke"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// KEMAlgorithm identifies a post-quantum or hybrid RFC 9180 HPKE key encapsulation scheme.
type KEMAlgorithm string

const (
	// KEM_MLKEM1024 is NIST FIPS 203 Level 5 (NSA CNSA 2.0 compliant).
	KEM_MLKEM1024 KEMAlgorithm = "ml-kem-1024"
	// KEM_X25519MLKEM768 is the hybrid X25519 + ML-KEM-768 KEM (X-Wing / RFC 9180).
	KEM_X25519MLKEM768 KEMAlgorithm = "x25519-ml-kem-768"
	// KEM_P384MLKEM1024 is the hybrid P-384 + ML-KEM-1024 KEM (CNSA 2.0 Level 5 hybrid).
	KEM_P384MLKEM1024 KEMAlgorithm = "p384-ml-kem-1024"
)

// IsValid reports whether alg is a supported PQC KEM algorithm.
func (alg KEMAlgorithm) IsValid() bool {
	switch alg {
	case KEM_MLKEM1024, KEM_X25519MLKEM768, KEM_P384MLKEM1024:
		return true
	default:
		return false
	}
}

// ParseKEMAlgorithm normalizes and validates a KEM algorithm string.
func ParseKEMAlgorithm(raw string) (KEMAlgorithm, error) {
	alg := KEMAlgorithm(strings.ToLower(strings.TrimSpace(raw)))
	if !alg.IsValid() {
		return "", fmt.Errorf("unsupported KEM algorithm %q (expected ml-kem-1024, x25519-ml-kem-768, or p384-ml-kem-1024)", raw)
	}
	return alg, nil
}

func resolveHPKEKEM(alg KEMAlgorithm) (hpke.KEM, error) {
	switch alg {
	case KEM_MLKEM1024:
		return hpke.MLKEM1024(), nil
	case KEM_X25519MLKEM768:
		return hpke.MLKEM768X25519(), nil
	case KEM_P384MLKEM1024:
		return hpke.MLKEM1024P384(), nil
	default:
		return nil, fmt.Errorf("unsupported KEM algorithm %q", alg)
	}
}

// RecipientKeyPair holds a user's post-quantum or hybrid HPKE key pair.
type RecipientKeyPair struct {
	Algorithm        KEMAlgorithm
	EncapsulationKey []byte // Serialized RFC 9180 public key
	DecapsulationKey []byte // Serialized RFC 9180 private key/seed (caller should zeroize after use)
}

// WrappedRecipientDEK stores a single recipient's HPKE-encapsulated DEK.
type WrappedRecipientDEK struct {
	Algorithm  KEMAlgorithm `json:"algorithm"`
	Encap      []byte       `json:"encap"`      // HPKE encapsulated key ciphertext
	Ciphertext []byte       `json:"ciphertext"` // AES-256-GCM sealed 32-byte DEK + 16-byte tag
}

// GenerateRecipientKeyPair generates a fresh FIPS 203 / RFC 9180 PQC key pair.
func GenerateRecipientKeyPair(alg KEMAlgorithm) (*RecipientKeyPair, error) {
	kem, err := resolveHPKEKEM(alg)
	if err != nil {
		return nil, err
	}
	priv, err := kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate %s keypair: %w", alg, err)
	}
	privBytes, err := priv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("serialize %s private key: %w", alg, err)
	}
	return &RecipientKeyPair{
		Algorithm:        alg,
		EncapsulationKey: priv.PublicKey().Bytes(),
		DecapsulationKey: privBytes,
	}, nil
}

// ValidateRecipientPublicKey verifies that pubKey is a syntactically valid public key for alg.
func ValidateRecipientPublicKey(alg KEMAlgorithm, pubKey []byte) error {
	kem, err := resolveHPKEKEM(alg)
	if err != nil {
		return err
	}
	if len(pubKey) == 0 {
		return errors.New("public key must not be empty")
	}
	if _, err := kem.NewPublicKey(pubKey); err != nil {
		return fmt.Errorf("invalid %s public key: %w", alg, err)
	}
	return nil
}

// PublicKeyFingerprintSHA384 returns the hex-encoded SHA-384 digest of a public key
// for out-of-band LAN fingerprint verification.
func PublicKeyFingerprintSHA384(pubKey []byte) string {
	sum := sha512.Sum384(pubKey)
	return hex.EncodeToString(sum[:])
}

// BuildRecipientEnvelopeAAD constructs domain-separated associated data binding
// a wrapped DEK strictly to its file, recipient, and algorithm.
func BuildRecipientEnvelopeAAD(fileID, recipientID string, alg KEMAlgorithm) []byte {
	return []byte("go-share-pqc-dek-v1|" + fileID + "|" + recipientID + "|" + string(alg))
}

// EncapsulateDEK wraps a 32-byte file DEK to a recipient's PQC public key using
// RFC 9180 HPKE (HKDF-SHA384 + AES-256-GCM), binding aad.
func EncapsulateDEK(alg KEMAlgorithm, pubKey, dek, aad []byte) (*WrappedRecipientDEK, error) {
	if len(dek) != dekLen {
		return nil, ErrInvalidKey
	}
	kem, err := resolveHPKEKEM(alg)
	if err != nil {
		return nil, err
	}
	pk, err := kem.NewPublicKey(pubKey)
	if err != nil {
		return nil, fmt.Errorf("parse %s public key: %w", alg, err)
	}

	info := []byte("go-share-hpke-v1|" + string(alg))
	enc, sender, err := hpke.NewSender(pk, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, fmt.Errorf("init hpke sender: %w", err)
	}
	ct, err := sender.Seal(aad, dek)
	if err != nil {
		return nil, fmt.Errorf("hpke seal DEK: %w", err)
	}
	return &WrappedRecipientDEK{
		Algorithm:  alg,
		Encap:      enc,
		Ciphertext: ct,
	}, nil
}

// DecapsulateDEK recovers a 32-byte file DEK using the recipient's PQC private key/seed.
func DecapsulateDEK(privKey []byte, env *WrappedRecipientDEK, aad []byte) ([]byte, error) {
	if env == nil || len(env.Encap) == 0 || len(env.Ciphertext) == 0 {
		return nil, ErrCorruptStream
	}
	kem, err := resolveHPKEKEM(env.Algorithm)
	if err != nil {
		return nil, err
	}
	sk, err := kem.NewPrivateKey(privKey)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid private key", ErrAuthentication)
	}

	info := []byte("go-share-hpke-v1|" + string(env.Algorithm))
	recipient, err := hpke.NewRecipient(env.Encap, sk, hpke.HKDFSHA384(), hpke.AES256GCM(), info)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	dek, err := recipient.Open(aad, env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	if len(dek) != dekLen {
		return nil, ErrCorruptStream
	}
	return dek, nil
}
