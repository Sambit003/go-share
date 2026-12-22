package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

const (
	managedWrapVersion    = byte(1)
	passphraseWrapVersion = byte(2)
	wrapSaltLen           = 32
	wrapNonceLen          = 12
	dekLen                = 32
)

// GenerateDEK generates a random 256-bit Data Encryption Key.
func GenerateDEK() ([]byte, error) {
	dek := make([]byte, dekLen)
	if _, err := io.ReadFull(rand.Reader, dek); err != nil {
		return nil, fmt.Errorf("generate DEK: %w", err)
	}
	return dek, nil
}

// EnvelopeCipher wraps and unwraps per-file DEKs using either a server-managed master key
// or a client-supplied passphrase (zero-knowledge).
type EnvelopeCipher struct {
	masterKey          []byte
	passphraseIter     int
}

// NewEnvelopeCipher creates an EnvelopeCipher. passphraseIterations is the PBKDF2-HMAC-SHA256
// count for newly wrapped DEKs (<= 0 selects DefaultPBKDF2SHA256Iterations); existing wraps carry
// their own count and keep opening. masterKey may be nil if server-managed
// encryption is disabled; otherwise it must be 32 bytes.
func NewEnvelopeCipher(masterKey []byte, passphraseIterations int) (*EnvelopeCipher, error) {
	if len(masterKey) > 0 && len(masterKey) != 32 {
		return nil, ErrInvalidKey
	}
	if passphraseIterations <= 0 {
		passphraseIterations = DefaultPBKDF2SHA256Iterations
	}
	if passphraseIterations < minPBKDF2Iterations {
		passphraseIterations = minPBKDF2Iterations
	}
	var keyCopy []byte
	if len(masterKey) == 32 {
		keyCopy = append([]byte(nil), masterKey...)
	}
	return &EnvelopeCipher{
		masterKey:      keyCopy,
		passphraseIter: passphraseIterations,
	}, nil
}

// HasMasterKey reports whether server-managed envelope encryption is enabled.
func (e *EnvelopeCipher) HasMasterKey() bool {
	return len(e.masterKey) == 32
}

// WrapManaged encrypts a 32-byte DEK using the server master key, binding aad (e.g. fileID).
// Wire format: [version=1 (1B)] [nonce (12B)] [ciphertext+tag (48B)]
func (e *EnvelopeCipher) WrapManaged(dek, aad []byte) ([]byte, error) {
	if !e.HasMasterKey() {
		return nil, errors.New("master key not configured")
	}
	if len(dek) != dekLen {
		return nil, ErrInvalidKey
	}
	gcm, err := newGCM256(e.masterKey)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, wrapNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+wrapNonceLen+len(dek)+gcm.Overhead())
	out = append(out, managedWrapVersion)
	out = append(out, nonce...)
	out = gcm.Seal(out, nonce, dek, aad)
	return out, nil
}

// UnwrapManaged decrypts a server-managed wrapped DEK.
func (e *EnvelopeCipher) UnwrapManaged(wrapped, aad []byte) ([]byte, error) {
	if !e.HasMasterKey() {
		return nil, errors.New("master key not configured")
	}
	if len(wrapped) < 1+wrapNonceLen+16 || wrapped[0] != managedWrapVersion {
		return nil, ErrCorruptStream
	}
	gcm, err := newGCM256(e.masterKey)
	if err != nil {
		return nil, err
	}
	nonce := wrapped[1 : 1+wrapNonceLen]
	ct := wrapped[1+wrapNonceLen:]
	dek, err := gcm.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	return dek, nil
}

// WrapWithPassphrase derives a 32-byte KEK from passphrase via PBKDF2-HMAC-SHA256 and wraps dek.
// Wire format: [version=2 (1B)] [iterations (4B BE)] [salt (32B)] [nonce (12B)] [ciphertext+tag (48B)]
func (e *EnvelopeCipher) WrapWithPassphrase(dek []byte, passphrase string, aad []byte) ([]byte, error) {
	if len(dek) != dekLen {
		return nil, ErrInvalidKey
	}
	if passphrase == "" {
		return nil, errors.New("passphrase must not be empty")
	}
	salt := make([]byte, wrapSaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return nil, err
	}
	kek := PBKDF2SHA256([]byte(passphrase), salt, e.passphraseIter, 32)
	gcm, err := newGCM256(kek)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, wrapNonceLen)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}

	headerLen := 1 + 4 + wrapSaltLen + wrapNonceLen
	out := make([]byte, headerLen, headerLen+len(dek)+gcm.Overhead())
	out[0] = passphraseWrapVersion
	binary.BigEndian.PutUint32(out[1:5], uint32(e.passphraseIter))
	copy(out[5:5+wrapSaltLen], salt)
	copy(out[5+wrapSaltLen:headerLen], nonce)

	fullAAD := make([]byte, 0, 5+wrapSaltLen+len(aad))
	fullAAD = append(fullAAD, out[:5+wrapSaltLen]...)
	fullAAD = append(fullAAD, aad...)

	out = gcm.Seal(out, nonce, dek, fullAAD)
	return out, nil
}

// UnwrapWithPassphrase recovers a DEK previously wrapped by WrapWithPassphrase.
func (e *EnvelopeCipher) UnwrapWithPassphrase(wrapped []byte, passphrase string, aad []byte) ([]byte, error) {
	headerLen := 1 + 4 + wrapSaltLen + wrapNonceLen
	if len(wrapped) < headerLen+16 || wrapped[0] != passphraseWrapVersion {
		return nil, ErrCorruptStream
	}
	iters := int(binary.BigEndian.Uint32(wrapped[1:5]))
	if iters < minPBKDF2Iterations || iters > maxPBKDF2Iterations {
		return nil, ErrCorruptStream
	}
	salt := wrapped[5 : 5+wrapSaltLen]
	nonce := wrapped[5+wrapSaltLen : headerLen]
	ct := wrapped[headerLen:]

	kek := PBKDF2SHA256([]byte(passphrase), salt, iters, 32)
	gcm, err := newGCM256(kek)
	if err != nil {
		return nil, err
	}

	fullAAD := make([]byte, 0, 5+wrapSaltLen+len(aad))
	fullAAD = append(fullAAD, wrapped[:5+wrapSaltLen]...)
	fullAAD = append(fullAAD, aad...)

	dek, err := gcm.Open(nil, nonce, ct, fullAAD)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	return dek, nil
}

func newGCM256(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
