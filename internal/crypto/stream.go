package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
)

const (
	streamMagic        = "GSHR"
	streamVersionV1    = byte(1)
	streamVersionV2    = byte(2)
	streamHeaderV1Size = 4 + 1 + 1 + 4 + 32 + 8     // 50 bytes
	streamHeaderV2Size = 4 + 1 + 1 + 1 + 1 + 4 + 32 + 8 // 52 bytes
	frameHeaderSize    = 4 + 1                      // 5 bytes (uint32 ciphertext len + 1-byte final flag)
	DefaultChunkSize   = 64 * 1024                  // 64 KiB
	MinChunkSize       = 1024                       // 1 KiB
	MaxChunkSize       = 16 * 1024 * 1024           // 16 MiB
	hkdfStreamInfoV1   = "go-share-aead-stream-v1"
	hkdfStreamInfoV2   = "go-share-aead-stream-v2"
	streamSaltSize     = 32
	streamNoncePrefix  = 8
	streamNonceSize    = 12
)

// SuiteID identifies the AEAD + HKDF hash suite encoded in a GSHR stream header.
type SuiteID uint8

const (
	SuiteAES256GCM_HKDFSHA256 SuiteID = 1 // GSHR v1 legacy
	SuiteAES256GCM_HKDFSHA384 SuiteID = 2 // GSHR v2 default (CNSA 2.0 aligned)
	SuiteAES256GCM_HKDFSHA512 SuiteID = 3 // GSHR v2 high-margin
)

func (s SuiteID) String() string {
	switch s {
	case SuiteAES256GCM_HKDFSHA256:
		return "AES-256-GCM+HKDF-SHA256"
	case SuiteAES256GCM_HKDFSHA384:
		return "AES-256-GCM+HKDF-SHA384"
	case SuiteAES256GCM_HKDFSHA512:
		return "AES-256-GCM+HKDF-SHA512"
	default:
		return fmt.Sprintf("unknown-suite(%d)", s)
	}
}

func (s SuiteID) isValid() bool {
	return s == SuiteAES256GCM_HKDFSHA256 || s == SuiteAES256GCM_HKDFSHA384 || s == SuiteAES256GCM_HKDFSHA512
}

// StreamOptions configures chunked authenticated stream encryption.
type StreamOptions struct {
	Suite     SuiteID
	ChunkSize int
}

var (
	ErrInvalidKey     = errors.New("encryption key must be 32 bytes")
	ErrCorruptStream  = errors.New("corrupt or invalid encrypted stream")
	ErrAuthentication = errors.New("decryption authentication failed")
	ErrStreamTooLarge = errors.New("stream exceeds maximum chunk count")
)

// HKDFExtract performs RFC 5869 HKDF-Extract with SHA-256.
func HKDFExtract(secret, salt []byte) []byte {
	return HKDFExtractHash(sha256.New, secret, salt)
}

// HKDFExpand performs RFC 5869 HKDF-Expand with SHA-256.
func HKDFExpand(prk, info []byte, length int) ([]byte, error) {
	return HKDFExpandHash(sha256.New, prk, info, length)
}

// HKDFExtractHash performs RFC 5869 HKDF-Extract with an arbitrary hash constructor.
func HKDFExtractHash(newHash func() hash.Hash, secret, salt []byte) []byte {
	hashSize := newHash().Size()
	if len(salt) == 0 {
		salt = make([]byte, hashSize)
	}
	mac := hmac.New(newHash, salt)
	mac.Write(secret)
	return mac.Sum(nil)
}

// HKDFExpandHash performs RFC 5869 HKDF-Expand with an arbitrary hash constructor.
func HKDFExpandHash(newHash func() hash.Hash, prk, info []byte, length int) ([]byte, error) {
	hashSize := newHash().Size()
	if length <= 0 || length > 255*hashSize {
		return nil, errors.New("invalid HKDF output length")
	}
	out := make([]byte, 0, length)
	var prev []byte
	var counter byte = 1
	mac := hmac.New(newHash, prk)
	for len(out) < length {
		mac.Reset()
		mac.Write(prev)
		mac.Write(info)
		mac.Write([]byte{counter})
		prev = mac.Sum(nil)
		out = append(out, prev...)
		counter++
	}
	return out[:length], nil
}

// EncryptStream encrypts src to dst using the default CNSA 2.0-aligned GSHR v2 suite
// (AES-256-GCM + HKDF-SHA384) with unique per-chunk nonces and header/index/finality AAD.
func EncryptStream(dst io.Writer, src io.Reader, key []byte, chunkSize int) (int64, error) {
	return EncryptStreamWithOptions(dst, src, key, StreamOptions{
		Suite:     SuiteAES256GCM_HKDFSHA384,
		ChunkSize: chunkSize,
	})
}

// EncryptStreamWithOptions writes a versioned GSHR v2 (or v1 when Suite==SuiteAES256GCM_HKDFSHA256)
// chunked AEAD stream in O(chunkSize) memory and returns plaintext bytes read.
func EncryptStreamWithOptions(dst io.Writer, src io.Reader, key []byte, opts StreamOptions) (int64, error) {
	if len(key) != 32 {
		return 0, ErrInvalidKey
	}
	suite := opts.Suite
	if suite == 0 {
		suite = SuiteAES256GCM_HKDFSHA384
	}
	if !suite.isValid() {
		return 0, fmt.Errorf("unsupported stream suite %d", suite)
	}

	chunkSize := opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return 0, fmt.Errorf("chunk size %d out of bounds [%d, %d]", chunkSize, MinChunkSize, MaxChunkSize)
	}

	var salt [streamSaltSize]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return 0, fmt.Errorf("generate stream salt: %w", err)
	}
	var noncePrefix [streamNoncePrefix]byte
	if _, err := io.ReadFull(rand.Reader, noncePrefix[:]); err != nil {
		return 0, fmt.Errorf("generate stream nonce prefix: %w", err)
	}

	var header []byte
	if suite == SuiteAES256GCM_HKDFSHA256 {
		var h [streamHeaderV1Size]byte
		copy(h[0:4], streamMagic)
		h[4] = streamVersionV1
		h[5] = 0
		binary.BigEndian.PutUint32(h[6:10], uint32(chunkSize))
		copy(h[10:42], salt[:])
		copy(h[42:50], noncePrefix[:])
		header = h[:]
	} else {
		var h [streamHeaderV2Size]byte
		copy(h[0:4], streamMagic)
		h[4] = streamVersionV2
		h[5] = byte(suite)
		h[6] = 0 // flags
		h[7] = 0 // reserved
		binary.BigEndian.PutUint32(h[8:12], uint32(chunkSize))
		copy(h[12:44], salt[:])
		copy(h[44:52], noncePrefix[:])
		header = h[:]
	}

	gcm, err := newStreamGCMForSuite(suite, key, salt[:])
	if err != nil {
		return 0, err
	}

	if _, err := dst.Write(header); err != nil {
		return 0, fmt.Errorf("write stream header: %w", err)
	}

	plainBuf := make([]byte, chunkSize)
	var frameHdr [frameHeaderSize]byte
	var nonce [streamNonceSize]byte
	copy(nonce[0:streamNoncePrefix], noncePrefix[:])

	aad := make([]byte, len(header)+8+1)
	copy(aad[0:len(header)], header)

	var chunkIdx uint64
	var totalPlain int64

	for {
		if chunkIdx > math.MaxUint32 {
			return totalPlain, ErrStreamTooLarge
		}

		n, readErr := io.ReadFull(src, plainBuf)
		var finalByte byte
		switch {
		case readErr == nil:
			finalByte = 0
		case errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF):
			finalByte = 1
		default:
			return totalPlain, fmt.Errorf("read plaintext chunk: %w", readErr)
		}

		totalPlain += int64(n)
		binary.BigEndian.PutUint32(nonce[streamNoncePrefix:streamNonceSize], uint32(chunkIdx))
		binary.BigEndian.PutUint64(aad[len(header):len(header)+8], chunkIdx)
		aad[len(header)+8] = finalByte

		ciphertext := gcm.Seal(nil, nonce[:], plainBuf[:n], aad)
		binary.BigEndian.PutUint32(frameHdr[0:4], uint32(len(ciphertext)))
		frameHdr[4] = finalByte

		if _, err := dst.Write(frameHdr[:]); err != nil {
			return totalPlain, fmt.Errorf("write chunk frame header: %w", err)
		}
		if _, err := dst.Write(ciphertext); err != nil {
			return totalPlain, fmt.Errorf("write encrypted chunk: %w", err)
		}

		chunkIdx++
		if finalByte == 1 {
			return totalPlain, nil
		}
	}
}

type decryptStreamReader struct {
	src         io.Reader
	gcm         cipher.AEAD
	header      []byte
	noncePrefix [streamNoncePrefix]byte
	chunkSize   int
	chunkIdx    uint64
	buf         []byte
	seenFinal   bool
	err         error
}

// NewDecryptReader auto-detects GSHR v1 or v2 headers and returns an io.Reader
// that decrypts and authenticates chunks incrementally in O(chunkSize) memory.
func NewDecryptReader(src io.Reader, key []byte) (io.Reader, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}

	var prefix [5]byte
	if _, err := io.ReadFull(src, prefix[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated header", ErrCorruptStream)
	}
	if string(prefix[0:4]) != streamMagic {
		return nil, fmt.Errorf("%w: bad magic", ErrCorruptStream)
	}

	version := prefix[4]
	var (
		header      []byte
		suite       SuiteID
		chunkSize   int
		salt        []byte
		noncePrefix [streamNoncePrefix]byte
	)

	switch version {
	case streamVersionV1:
		h := make([]byte, streamHeaderV1Size)
		copy(h[:5], prefix[:])
		if _, err := io.ReadFull(src, h[5:]); err != nil {
			return nil, fmt.Errorf("%w: truncated v1 header", ErrCorruptStream)
		}
		if h[5] != 0 {
			return nil, fmt.Errorf("%w: unsupported flags %d", ErrCorruptStream, h[5])
		}
		suite = SuiteAES256GCM_HKDFSHA256
		chunkSize = int(binary.BigEndian.Uint32(h[6:10]))
		salt = h[10:42]
		copy(noncePrefix[:], h[42:50])
		header = h

	case streamVersionV2:
		h := make([]byte, streamHeaderV2Size)
		copy(h[:5], prefix[:])
		if _, err := io.ReadFull(src, h[5:]); err != nil {
			return nil, fmt.Errorf("%w: truncated v2 header", ErrCorruptStream)
		}
		suite = SuiteID(h[5])
		if suite != SuiteAES256GCM_HKDFSHA384 && suite != SuiteAES256GCM_HKDFSHA512 {
			return nil, fmt.Errorf("%w: unsupported v2 suite %d", ErrCorruptStream, suite)
		}
		if h[6] != 0 || h[7] != 0 {
			return nil, fmt.Errorf("%w: unsupported v2 flags", ErrCorruptStream)
		}
		chunkSize = int(binary.BigEndian.Uint32(h[8:12]))
		salt = h[12:44]
		copy(noncePrefix[:], h[44:52])
		header = h

	default:
		return nil, fmt.Errorf("%w: unsupported version %d", ErrCorruptStream, version)
	}

	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return nil, fmt.Errorf("%w: invalid chunk size %d", ErrCorruptStream, chunkSize)
	}

	gcm, err := newStreamGCMForSuite(suite, key, salt)
	if err != nil {
		return nil, err
	}

	return &decryptStreamReader{
		src:         src,
		gcm:         gcm,
		header:      header,
		noncePrefix: noncePrefix,
		chunkSize:   chunkSize,
	}, nil
}

func (r *decryptStreamReader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(r.buf) == 0 {
		if r.err != nil {
			return 0, r.err
		}
		if r.seenFinal {
			r.err = io.EOF
			return 0, io.EOF
		}
		if err := r.readNextChunk(); err != nil {
			r.err = err
			return 0, err
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

func (r *decryptStreamReader) readNextChunk() error {
	if r.chunkIdx > math.MaxUint32 {
		return ErrStreamTooLarge
	}

	var frameHdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r.src, frameHdr[:]); err != nil {
		return fmt.Errorf("%w: truncated chunk header", ErrCorruptStream)
	}
	ctLen := int(binary.BigEndian.Uint32(frameHdr[0:4]))
	finalByte := frameHdr[4]
	if finalByte != 0 && finalByte != 1 {
		return fmt.Errorf("%w: invalid final flag", ErrCorruptStream)
	}
	maxCT := r.chunkSize + r.gcm.Overhead()
	if ctLen < r.gcm.Overhead() || ctLen > maxCT {
		return fmt.Errorf("%w: invalid chunk length %d", ErrCorruptStream, ctLen)
	}

	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(r.src, ct); err != nil {
		return fmt.Errorf("%w: truncated chunk payload", ErrCorruptStream)
	}

	var nonce [streamNonceSize]byte
	copy(nonce[0:streamNoncePrefix], r.noncePrefix[:])
	binary.BigEndian.PutUint32(nonce[streamNoncePrefix:streamNonceSize], uint32(r.chunkIdx))

	aad := make([]byte, len(r.header)+8+1)
	copy(aad[0:len(r.header)], r.header)
	binary.BigEndian.PutUint64(aad[len(r.header):len(r.header)+8], r.chunkIdx)
	aad[len(r.header)+8] = finalByte

	plain, err := r.gcm.Open(nil, nonce[:], ct, aad)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	}

	r.chunkIdx++
	if finalByte == 1 {
		var trailing [1]byte
		n, err := r.src.Read(trailing[:])
		if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return fmt.Errorf("%w: trailing unauthenticated data", ErrCorruptStream)
		}
		r.seenFinal = true
	}
	r.buf = plain
	return nil
}

func newStreamGCMForSuite(suite SuiteID, masterKey, salt []byte) (cipher.AEAD, error) {
	var (
		newHash func() hash.Hash
		info    string
	)
	switch suite {
	case SuiteAES256GCM_HKDFSHA256:
		newHash = sha256.New
		info = hkdfStreamInfoV1
	case SuiteAES256GCM_HKDFSHA384:
		newHash = sha512.New384
		info = hkdfStreamInfoV2 + "-sha384"
	case SuiteAES256GCM_HKDFSHA512:
		newHash = sha512.New
		info = hkdfStreamInfoV2 + "-sha512"
	default:
		return nil, fmt.Errorf("unsupported suite %d", suite)
	}

	prk := HKDFExtractHash(newHash, masterKey, salt)
	derived, err := HKDFExpandHash(newHash, prk, []byte(info), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
