package crypto

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

const (
	// DefaultPBKDF2Iterations follows OWASP 2023+ guidance for PBKDF2-HMAC-SHA256.
	DefaultPBKDF2Iterations = 600_000
	minPBKDF2Iterations     = 1_000
	maxPBKDF2Iterations     = 5_000_000
	passwordSaltLen         = 16
	passwordHashLen         = 32
)

// PasswordHasher hashes and verifies secrets using salted PBKDF2-HMAC-SHA256.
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

// Hash produces a versioned PHC-style string:
// $pbkdf2-sha256$i=<iterations>$<base64-salt>$<base64-dk>
func (h *PasswordHasher) Hash(password string) (string, error) {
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

// Verify checks whether plaintext matches the stored PHC-formatted hash in constant time.
func (h *PasswordHasher) Verify(encodedHash, password string) bool {
	parts := strings.Split(encodedHash, "$")
	if len(parts) != 5 || parts[0] != "" || parts[1] != "pbkdf2-sha256" {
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

	derived := PBKDF2SHA256([]byte(password), salt, iters, len(expected))
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

// PBKDF2SHA256 implements RFC 2898 PBKDF2 using HMAC-SHA256.
func PBKDF2SHA256(password, salt []byte, iterations, keyLen int) []byte {
	const hashLen = sha256.Size
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)

	var blockBuf [4]byte
	prf := hmac.New(sha256.New, password)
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
