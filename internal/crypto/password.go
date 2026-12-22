package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"strconv"
	"strings"
)

const (
	// DefaultPBKDF2Iterations follows OWASP 2023+ guidance for PBKDF2-HMAC-SHA512 (210k).
	// DefaultPBKDF2SHA256Iterations is the equivalent guidance for PBKDF2-HMAC-SHA256 (600k), used to
	// wrap passphrase-protected file keys. Stored iteration counts in [1_000, 5_000_000] are honored.
	DefaultPBKDF2Iterations       = 210_000
	DefaultPBKDF2SHA256Iterations = 600_000
	minPBKDF2Iterations           = 1_000
	maxPBKDF2Iterations           = 5_000_000
	passwordSaltLen               = 16
	passwordHashLen               = 32
)

// PasswordHasher hashes secrets using salted PBKDF2-HMAC-SHA512 (CNSA 2.0 aligned)
// and verifies both PBKDF2-HMAC-SHA512 and legacy PBKDF2-HMAC-SHA256 PHC hashes.
type PasswordHasher struct {
	iterations int
}

// NewPasswordHasher creates a PasswordHasher. If iterations <= 0, DefaultPBKDF2Iterations is used.
func NewPasswordHasher(iterations int) *PasswordHasher {
	if iterations <= 0 {
		iterations = DefaultPBKDF2Iterations
	}
	if iterations < minPBKDF2Iterations {
		iterations = minPBKDF2Iterations
	}
	return &PasswordHasher{iterations: iterations}
}

// Hash produces a versioned PHC-style PBKDF2-HMAC-SHA512 string:
// $pbkdf2-sha512$i=<iterations>$<base64-salt>$<base64-dk>
func (h *PasswordHasher) Hash(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	dk := PBKDF2SHA512([]byte(password), salt, h.iterations, passwordHashLen)
	return fmt.Sprintf(
		"$pbkdf2-sha512$i=%d$%s$%s",
		h.iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// HashSHA256 produces a legacy PBKDF2-HMAC-SHA256 PHC string (for compatibility testing).
func (h *PasswordHasher) HashSHA256(password string) (string, error) {
	if password == "" {
		return "", errors.New("password must not be empty")
	}
	salt := make([]byte, passwordSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("generate password salt: %w", err)
	}
	dk := PBKDF2SHA256([]byte(password), salt, h.iterations, passwordHashLen)
	return fmt.Sprintf(
		"$pbkdf2-sha256$i=%d$%s$%s",
		h.iterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(dk),
	), nil
}

// NeedsRehash reports whether encodedHash uses a legacy scheme (e.g. pbkdf2-sha256)
// or fewer iterations than the hasher's current policy.
func (h *PasswordHasher) NeedsRehash(encodedHash string) bool {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 || parts[1] != "pbkdf2-sha512" || !strings.HasPrefix(parts[2], "i=") {
		return true
	}
	iters, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	return err != nil || iters < h.iterations
}

// Verify checks whether plaintext matches the stored PHC-formatted hash in constant time.
// Supports both $pbkdf2-sha512$ and legacy $pbkdf2-sha256$ hashes.
func (h *PasswordHasher) Verify(encodedHash, password string) bool {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 || parts[0] != "" {
		return false
	}

	var derive func(password, salt []byte, iterations, keyLen int) []byte
	switch parts[1] {
	case "pbkdf2-sha512":
		derive = PBKDF2SHA512
	case "pbkdf2-sha256":
		derive = PBKDF2SHA256
	default:
		return false
	}

	if !strings.HasPrefix(parts[2], "i=") {
		return false
	}
	iters, err := strconv.Atoi(strings.TrimPrefix(parts[2], "i="))
	if err != nil || iters < minPBKDF2Iterations || iters > maxPBKDF2Iterations {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) < 8 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expected) == 0 {
		return false
	}

	derived := derive([]byte(password), salt, iters, len(expected))
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

// PBKDF2SHA256 implements RFC 2898 PBKDF2 using HMAC-SHA256.
func PBKDF2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	return pbkdf2WithHash(sha256.New, password, salt, iterations, keyLen)
}

// PBKDF2SHA512 implements RFC 2898 PBKDF2 using HMAC-SHA512.
func PBKDF2SHA512(password, salt []byte, iterations, keyLen int) []byte {
	return pbkdf2WithHash(sha512.New, password, salt, iterations, keyLen)
}

func pbkdf2WithHash(newHash func() hash.Hash, password, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(newHash, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)

	var blockBuf [4]byte
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(blockBuf[:], uint32(block))
		prf.Write(blockBuf[:])
		u = prf.Sum(u[:0])
		copy(t, u)

		for i := 2; i <= iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := 0; j < hashLen; j++ {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}
