package crypto

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

const (
	streamMagic       = "GSHR"
	streamVersion     = byte(1)
	streamHeaderSize  = 4 + 1 + 1 + 4 + 32 + 8 // 50 bytes
	frameHeaderSize   = 4 + 1                  // 5 bytes (uint32 ciphertext len + 1-byte final flag)
	DefaultChunkSize  = 64 * 1024              // 64 KiB
	MinChunkSize      = 1024                   // 1 KiB
	MaxChunkSize      = 16 * 1024 * 1024       // 16 MiB
	hkdfStreamInfo    = "go-share-aead-stream-v1"
	streamSaltSize    = 32
	streamNoncePrefix = 8
	streamNonceSize   = 12
)

var (
	ErrInvalidKey       = errors.New("encryption key must be 32 bytes")
	ErrCorruptStream    = errors.New("corrupt or invalid encrypted stream")
	ErrAuthentication   = errors.New("decryption authentication failed")
	ErrStreamTooLarge   = errors.New("stream exceeds maximum chunk count")
)

// HKDFExtract performs RFC 5869 HKDF-Extract with SHA-256.
func HKDFExtract(secret, salt []byte) []byte {
	if len(salt) == 0 {
		salt = make([]byte, sha256.Size)
	}
	mac := hmac.New(sha256.New, salt)
	mac.Write(secret)
	return mac.Sum(nil)
}

// HKDFExpand performs RFC 5869 HKDF-Expand with SHA-256.
func HKDFExpand(prk, info []byte, length int) ([]byte, error) {
	if length <= 0 || length > 255*sha256.Size {
		return nil, errors.New("invalid HKDF output length")
	}
	out := make([]byte, 0, length)
	var prev []byte
	var counter byte = 1
	mac := hmac.New(sha256.New, prk)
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

// EncryptStream encrypts src to dst using versioned chunked AES-256-GCM with HKDF-derived
// per-stream keys, unique per-chunk nonces, and AAD binding header, chunk index, and finality.
// It operates in O(chunkSize) memory and returns the number of plaintext bytes read.
func EncryptStream(dst io.Writer, src io.Reader, key []byte, chunkSize int) (int64, error) {
	if len(key) != 32 {
		return 0, ErrInvalidKey
	}
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return 0, fmt.Errorf("chunk size %d out of bounds [%d, %d]", chunkSize, MinChunkSize, MaxChunkSize)
	}

	var header [streamHeaderSize]byte
	copy(header[0:4], streamMagic)
	header[4] = streamVersion
	header[5] = 0 // reserved flags
	binary.BigEndian.PutUint32(header[6:10], uint32(chunkSize))
	if _, err := io.ReadFull(rand.Reader, header[10:42]); err != nil {
		return 0, fmt.Errorf("generate stream salt: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, header[42:50]); err != nil {
		return 0, fmt.Errorf("generate stream nonce prefix: %w", err)
	}

	gcm, err := newStreamGCM(key, header[10:42])
	if err != nil {
		return 0, err
	}

	if _, err := dst.Write(header[:]); err != nil {
		return 0, fmt.Errorf("write stream header: %w", err)
	}

	plainBuf := make([]byte, chunkSize)
	var frameHdr [frameHeaderSize]byte
	var nonce [streamNonceSize]byte
	copy(nonce[0:streamNoncePrefix], header[42:50])

	var aad [streamHeaderSize + 8 + 1]byte
	copy(aad[0:streamHeaderSize], header[:])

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
		binary.BigEndian.PutUint64(aad[streamHeaderSize:streamHeaderSize+8], chunkIdx)
		aad[streamHeaderSize+8] = finalByte

		ciphertext := gcm.Seal(nil, nonce[:], plainBuf[:n], aad[:])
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
	src       io.Reader
	gcm       cipher.AEAD
	header    [streamHeaderSize]byte
	chunkSize int
	chunkIdx  uint64
	buf       []byte
	seenFinal bool
	err       error
}

// NewDecryptReader validates the stream header and returns an io.Reader that decrypts
// and authenticates chunks incrementally in O(chunkSize) memory.
func NewDecryptReader(src io.Reader, key []byte) (io.Reader, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}

	var header [streamHeaderSize]byte
	if _, err := io.ReadFull(src, header[:]); err != nil {
		return nil, fmt.Errorf("%w: truncated header", ErrCorruptStream)
	}
	if string(header[0:4]) != streamMagic {
		return nil, fmt.Errorf("%w: bad magic", ErrCorruptStream)
	}
	if header[4] != streamVersion {
		return nil, fmt.Errorf("%w: unsupported version %d", ErrCorruptStream, header[4])
	}
	if header[5] != 0 {
		return nil, fmt.Errorf("%w: unsupported flags %d", ErrCorruptStream, header[5])
	}
	chunkSize := int(binary.BigEndian.Uint32(header[6:10]))
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return nil, fmt.Errorf("%w: invalid chunk size %d", ErrCorruptStream, chunkSize)
	}

	gcm, err := newStreamGCM(key, header[10:42])
	if err != nil {
		return nil, err
	}

	return &decryptStreamReader{
		src:       src,
		gcm:       gcm,
		header:    header,
		chunkSize: chunkSize,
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
	copy(nonce[0:streamNoncePrefix], r.header[42:50])
	binary.BigEndian.PutUint32(nonce[streamNoncePrefix:streamNonceSize], uint32(r.chunkIdx))

	var aad [streamHeaderSize + 8 + 1]byte
	copy(aad[0:streamHeaderSize], r.header[:])
	binary.BigEndian.PutUint64(aad[streamHeaderSize:streamHeaderSize+8], r.chunkIdx)
	aad[streamHeaderSize+8] = finalByte

	plain, err := r.gcm.Open(nil, nonce[:], ct, aad[:])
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

func newStreamGCM(masterKey, salt []byte) (cipher.AEAD, error) {
	prk := HKDFExtract(masterKey, salt)
	derived, err := HKDFExpand(prk, []byte(hkdfStreamInfo), 32)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
