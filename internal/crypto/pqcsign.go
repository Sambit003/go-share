package crypto

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// SignAlgorithm identifies a NIST FIPS 204 ML-DSA parameter set.
type SignAlgorithm string

const (
	// SignMLDSA65 is NIST FIPS 204 Level 3 (192-bit quantum security).
	SignMLDSA65 SignAlgorithm = "ML-DSA-65"
	// SignMLDSA87 is NIST FIPS 204 Level 5 (256-bit quantum security; NSA CNSA 2.0 compliant).
	SignMLDSA87 SignAlgorithm = "ML-DSA-87"
)

// FIPS 204 context strings enforce cryptographic domain separation across artifact types,
// making cross-protocol signature replay impossible even under a shared signing key.
const (
	ContextJWT      = "go-share-jwt-v1"
	ContextManifest = "go-share-manifest-v1"
	ContextRelease  = "go-share-release-v1"
)

// IsValid reports whether alg is a supported PQC signing algorithm.
func (alg SignAlgorithm) IsValid() bool {
	return alg == SignMLDSA65 || alg == SignMLDSA87
}

// ParseSignAlgorithm normalizes and validates a signing algorithm name.
func ParseSignAlgorithm(raw string) (SignAlgorithm, error) {
	norm := strings.ToUpper(strings.TrimSpace(raw))
	switch norm {
	case "", "ML-DSA-87", "MLDSA87":
		return SignMLDSA87, nil
	case "ML-DSA-65", "MLDSA65":
		return SignMLDSA65, nil
	default:
		return "", fmt.Errorf("unsupported PQC signing algorithm %q (expected ML-DSA-87 or ML-DSA-65)", raw)
	}
}

func resolveMLDSAParams(alg SignAlgorithm) (mldsa.Parameters, error) {
	switch alg {
	case SignMLDSA65:
		return mldsa.MLDSA65(), nil
	case SignMLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("unsupported PQC signing algorithm %q", alg)
	}
}

// Signer signs and verifies domain-separated messages with FIPS 204 context strings.
type Signer interface {
	KeyID() string
	Algorithm() SignAlgorithm
	PublicKeyBytes() []byte
	Sign(contextStr string, msg []byte) ([]byte, error)
	Verify(contextStr string, msg, sig []byte) bool
}

// PublicKeyRecord represents a published post-quantum verification key (e.g. /.well-known/pqc-keys.json).
type PublicKeyRecord struct {
	KeyID             string `json:"kid"`
	Algorithm         string `json:"alg"`
	Use               string `json:"use"`
	PublicKeyB64      string `json:"public_key_b64"`
	FingerprintSHA384 string `json:"fingerprint_sha384"`
}

// PublicKeyRecordFromSigner builds a public discovery record for a Signer.
func PublicKeyRecordFromSigner(s Signer) PublicKeyRecord {
	pub := s.PublicKeyBytes()
	sum := sha512.Sum384(pub)
	return PublicKeyRecord{
		KeyID:             s.KeyID(),
		Algorithm:         string(s.Algorithm()),
		Use:               "sig",
		PublicKeyB64:      base64.StdEncoding.EncodeToString(pub),
		FingerprintSHA384: hex.EncodeToString(sum[:]),
	}
}

type mldsaSigner struct {
	alg   SignAlgorithm
	priv  *mldsa.PrivateKey
	pub   *mldsa.PublicKey
	pubB  []byte
	keyID string
}

func newMLDSASigner(alg SignAlgorithm, priv *mldsa.PrivateKey) *mldsaSigner {
	pub := priv.PublicKey()
	pubB := pub.Bytes()
	sum := sha512.Sum384(pubB)
	return &mldsaSigner{
		alg:   alg,
		priv:  priv,
		pub:   pub,
		pubB:  pubB,
		keyID: hex.EncodeToString(sum[:8]), // 64-bit collision-resistant kid prefix
	}
}

func (s *mldsaSigner) KeyID() string            { return s.keyID }
func (s *mldsaSigner) Algorithm() SignAlgorithm { return s.alg }
func (s *mldsaSigner) PublicKeyBytes() []byte   { return append([]byte(nil), s.pubB...) }

func (s *mldsaSigner) Sign(contextStr string, msg []byte) ([]byte, error) {
	if len(contextStr) > 255 {
		return nil, errors.New("FIPS 204 context string must be at most 255 bytes")
	}
	return s.priv.Sign(rand.Reader, msg, &mldsa.Options{Context: contextStr})
}

func (s *mldsaSigner) Verify(contextStr string, msg, sig []byte) bool {
	if len(contextStr) > 255 {
		return false
	}
	return mldsa.Verify(s.pub, msg, sig, &mldsa.Options{Context: contextStr}) == nil
}

// GenerateMLDSASigner generates a fresh FIPS 204 ML-DSA key pair.
func GenerateMLDSASigner(alg SignAlgorithm) (Signer, error) {
	params, err := resolveMLDSAParams(alg)
	if err != nil {
		return nil, err
	}
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", alg, err)
	}
	return newMLDSASigner(alg, priv), nil
}

// VerifyMLDSA verifies a detached FIPS 204 ML-DSA signature using raw public key bytes.
func VerifyMLDSA(alg SignAlgorithm, pubKeyBytes []byte, contextStr string, msg, sig []byte) error {
	if len(contextStr) > 255 {
		return errors.New("FIPS 204 context string must be at most 255 bytes")
	}
	params, err := resolveMLDSAParams(alg)
	if err != nil {
		return err
	}
	pk, err := mldsa.NewPublicKey(params, pubKeyBytes)
	if err != nil {
		return fmt.Errorf("invalid %s public key: %w", alg, err)
	}
	if err := mldsa.Verify(pk, msg, sig, &mldsa.Options{Context: contextStr}); err != nil {
		return fmt.Errorf("invalid %s signature: %w", alg, err)
	}
	return nil
}

// storedSigningKey persists the compact 32-byte FIPS 204 seed xi with algorithm metadata.
type storedSigningKey struct {
	Version   int    `json:"version"`
	Algorithm string `json:"algorithm"`
	KeyID     string `json:"key_id"`
	SeedB64   string `json:"seed_b64"`
}

// LoadMLDSASigner loads an existing ML-DSA signing key file from disk.
func LoadMLDSASigner(path string) (Signer, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var env storedSigningKey
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("parse signing key file: %w", err)
	}
	alg, err := ParseSignAlgorithm(env.Algorithm)
	if err != nil {
		return nil, err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(env.SeedB64))
	if err != nil {
		return nil, fmt.Errorf("decode signing key seed: %w", err)
	}
	if len(seed) != mldsa.PrivateKeySize {
		return nil, fmt.Errorf("invalid ML-DSA seed length %d (want %d)", len(seed), mldsa.PrivateKeySize)
	}
	params, err := resolveMLDSAParams(alg)
	if err != nil {
		return nil, err
	}
	priv, err := mldsa.NewPrivateKey(params, seed)
	if err != nil {
		return nil, fmt.Errorf("reconstruct %s private key from seed: %w", alg, err)
	}
	return newMLDSASigner(alg, priv), nil
}

// LoadOrCreateMLDSASigner loads an existing ML-DSA signing key at path or atomically
// generates and persists a new 32-byte FIPS 204 seed file with 0600 permissions.
func LoadOrCreateMLDSASigner(path string, alg SignAlgorithm) (Signer, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("signing key path must not be empty")
	}
	if !alg.IsValid() {
		var err error
		alg, err = ParseSignAlgorithm(string(alg))
		if err != nil {
			return nil, err
		}
	}

	if existing, err := LoadMLDSASigner(path); err == nil {
		return existing, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("load signing key %s: %w", path, err)
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, fmt.Errorf("create signing key directory: %w", err)
	}

	params, err := resolveMLDSAParams(alg)
	if err != nil {
		return nil, err
	}
	priv, err := mldsa.GenerateKey(params)
	if err != nil {
		return nil, fmt.Errorf("generate %s signing key: %w", alg, err)
	}
	signer := newMLDSASigner(alg, priv)

	payload, err := json.MarshalIndent(storedSigningKey{
		Version:   1,
		Algorithm: string(alg),
		KeyID:     signer.KeyID(),
		SeedB64:   base64.StdEncoding.EncodeToString(priv.Bytes()),
	}, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal signing key: %w", err)
	}
	payload = append(payload, '\n')

	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, payload, 0o600); err != nil {
		return nil, fmt.Errorf("write temporary signing key: %w", err)
	}
	_ = os.Chmod(tmp, 0o600)
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return nil, fmt.Errorf("persist signing key: %w", err)
	}
	return signer, nil
}

// FileManifest is a canonical, offline-verifiable provenance record for a stored file.
type FileManifest struct {
	Version        int    `json:"version"`
	FileID         string `json:"file_id"`
	Name           string `json:"name"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	SHA384         string `json:"sha384"`
	EncryptionMode string `json:"encryption_mode"`
	SignedAt       string `json:"signed_at"`
	KeyID          string `json:"key_id"`
	Algorithm      string `json:"algorithm"`
	Signature      string `json:"signature"` // base64url ML-DSA signature
}

type canonicalManifest struct {
	Version        int    `json:"version"`
	FileID         string `json:"file_id"`
	Name           string `json:"name"`
	Size           int64  `json:"size"`
	SHA256         string `json:"sha256"`
	SHA384         string `json:"sha384"`
	EncryptionMode string `json:"encryption_mode"`
	SignedAt       string `json:"signed_at"`
	KeyID          string `json:"key_id"`
	Algorithm      string `json:"algorithm"`
}

func canonicalManifestBytes(m FileManifest) ([]byte, error) {
	return json.Marshal(canonicalManifest{
		Version:        m.Version,
		FileID:         m.FileID,
		Name:           m.Name,
		Size:           m.Size,
		SHA256:         m.SHA256,
		SHA384:         m.SHA384,
		EncryptionMode: m.EncryptionMode,
		SignedAt:       m.SignedAt,
		KeyID:          m.KeyID,
		Algorithm:      m.Algorithm,
	})
}

// SignFileManifest populates Version/KeyID/Algorithm and signs m with FIPS 204 domain separation.
func SignFileManifest(signer Signer, m *FileManifest) error {
	if signer == nil {
		return errors.New("signer is required")
	}
	if m == nil {
		return errors.New("manifest is required")
	}
	if m.Version == 0 {
		m.Version = 1
	}
	m.KeyID = signer.KeyID()
	m.Algorithm = string(signer.Algorithm())
	payload, err := canonicalManifestBytes(*m)
	if err != nil {
		return fmt.Errorf("encode canonical manifest: %w", err)
	}
	sig, err := signer.Sign(ContextManifest, payload)
	if err != nil {
		return fmt.Errorf("sign file manifest: %w", err)
	}
	m.Signature = base64.RawURLEncoding.EncodeToString(sig)
	return nil
}

// VerifyFileManifest verifies the ML-DSA signature over a FileManifest using raw public key bytes.
func VerifyFileManifest(m FileManifest, pubKeyBytes []byte) error {
	if m.Version != 1 {
		return fmt.Errorf("unsupported manifest version %d", m.Version)
	}
	if strings.TrimSpace(m.Signature) == "" {
		return errors.New("manifest signature is empty")
	}
	alg, err := ParseSignAlgorithm(m.Algorithm)
	if err != nil {
		return err
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(m.Signature))
	if err != nil {
		return fmt.Errorf("decode manifest signature: %w", err)
	}
	payload, err := canonicalManifestBytes(m)
	if err != nil {
		return fmt.Errorf("encode canonical manifest: %w", err)
	}
	return VerifyMLDSA(alg, pubKeyBytes, ContextManifest, payload, sig)
}
