package crypto

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
)

type decryptReadSeeker struct {
	src           io.ReadSeeker
	gcm           cipher.AEAD
	header        []byte
	headerSize    int64
	noncePrefix   [streamNoncePrefix]byte
	chunkSize     int64
	frameStride   int64
	plaintextSize int64

	pos            int64
	cachedChunkIdx int64
	cachedPlain    []byte
}

// NewDecryptReadSeeker returns an io.ReadSeeker over a GSHR v1 or v2 encrypted stream
// with known plaintextSize. Seeking to plaintext offset P jumps directly to chunk
// index floor(P / chunkSize) in O(1) time and verifies each accessed chunk's GCM tag
// and AAD (header || chunkIndex || finalFlag).
func NewDecryptReadSeeker(src io.ReadSeeker, key []byte, plaintextSize int64) (io.ReadSeeker, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}
	if plaintextSize < 0 {
		return nil, fmt.Errorf("%w: negative plaintext size", ErrCorruptStream)
	}
	if _, err := src.Seek(0, io.SeekStart); err != nil {
		return nil, fmt.Errorf("seek to stream header: %w", err)
	}

	header, suite, chunkSize, salt, noncePrefix, err := parseStreamHeader(src)
	if err != nil {
		return nil, err
	}

	gcm, err := newStreamGCMForSuite(suite, key, salt)
	if err != nil {
		return nil, err
	}

	cs := int64(chunkSize)
	return &decryptReadSeeker{
		src:            src,
		gcm:            gcm,
		header:         header,
		headerSize:     int64(len(header)),
		noncePrefix:    noncePrefix,
		chunkSize:      cs,
		frameStride:    int64(frameHeaderSize) + cs + int64(gcm.Overhead()),
		plaintextSize:  plaintextSize,
		cachedChunkIdx: -1,
	}, nil
}

func (r *decryptReadSeeker) Seek(offset int64, whence int) (int64, error) {
	var target int64
	switch whence {
	case io.SeekStart:
		target = offset
	case io.SeekCurrent:
		target = r.pos + offset
	case io.SeekEnd:
		target = r.plaintextSize + offset
	default:
		return 0, errors.New("invalid seek whence")
	}
	if target < 0 {
		return 0, errors.New("seek before start of stream")
	}
	r.pos = target
	return r.pos, nil
}

func (r *decryptReadSeeker) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if r.pos >= r.plaintextSize {
		return 0, io.EOF
	}

	chunkIdx := r.pos / r.chunkSize
	if chunkIdx != r.cachedChunkIdx {
		if err := r.loadChunk(chunkIdx); err != nil {
			return 0, err
		}
	}

	inChunkOff := r.pos % r.chunkSize
	if inChunkOff >= int64(len(r.cachedPlain)) {
		return 0, io.EOF
	}
	n := copy(p, r.cachedPlain[inChunkOff:])
	r.pos += int64(n)
	return n, nil
}

func (r *decryptReadSeeker) loadChunk(chunkIdx int64) error {
	if chunkIdx < 0 || uint64(chunkIdx) > math.MaxUint32 {
		return ErrStreamTooLarge
	}

	cipherOff := r.headerSize + chunkIdx*r.frameStride
	if _, err := r.src.Seek(cipherOff, io.SeekStart); err != nil {
		return fmt.Errorf("%w: seek chunk %d: %v", ErrCorruptStream, chunkIdx, err)
	}

	var frameHdr [frameHeaderSize]byte
	if _, err := io.ReadFull(r.src, frameHdr[:]); err != nil {
		return fmt.Errorf("%w: truncated chunk %d header", ErrCorruptStream, chunkIdx)
	}
	ctLen := int(binary.BigEndian.Uint32(frameHdr[0:4]))
	finalByte := frameHdr[4]
	if finalByte != 0 && finalByte != 1 {
		return fmt.Errorf("%w: invalid final flag on chunk %d", ErrCorruptStream, chunkIdx)
	}

	// Verify finality and chunk length strictly against expected plaintextSize.
	remaining := r.plaintextSize - chunkIdx*r.chunkSize
	var expectedPlainLen int64
	var expectedFinal byte
	if remaining >= r.chunkSize {
		expectedPlainLen = r.chunkSize
		expectedFinal = 0
	} else {
		expectedPlainLen = remaining
		expectedFinal = 1
	}
	if finalByte != expectedFinal {
		return fmt.Errorf("%w: unexpected final flag %d on chunk %d (want %d)", ErrCorruptStream, finalByte, chunkIdx, expectedFinal)
	}
	expectedCTLen := int(expectedPlainLen) + r.gcm.Overhead()
	if ctLen != expectedCTLen {
		return fmt.Errorf("%w: unexpected chunk %d ciphertext length %d (want %d)", ErrCorruptStream, chunkIdx, ctLen, expectedCTLen)
	}

	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(r.src, ct); err != nil {
		return fmt.Errorf("%w: truncated chunk %d payload", ErrCorruptStream, chunkIdx)
	}

	var nonce [streamNonceSize]byte
	copy(nonce[0:streamNoncePrefix], r.noncePrefix[:])
	binary.BigEndian.PutUint32(nonce[streamNoncePrefix:streamNonceSize], uint32(chunkIdx))

	aad := make([]byte, len(r.header)+8+1)
	copy(aad[0:len(r.header)], r.header)
	binary.BigEndian.PutUint64(aad[len(r.header):len(r.header)+8], uint64(chunkIdx))
	aad[len(r.header)+8] = finalByte

	plain, err := r.gcm.Open(nil, nonce[:], ct, aad)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	r.cachedChunkIdx = chunkIdx
	r.cachedPlain = plain
	return nil
}

// parseStreamHeader reads and validates a GSHR v1 or v2 header from src.
func parseStreamHeader(src io.Reader) (header []byte, suite SuiteID, chunkSize int, salt []byte, noncePrefix [streamNoncePrefix]byte, err error) {
	var prefix [5]byte
	if _, err = io.ReadFull(src, prefix[:]); err != nil {
		return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: truncated header", ErrCorruptStream)
	}
	if string(prefix[0:4]) != streamMagic {
		return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: bad magic", ErrCorruptStream)
	}

	switch prefix[4] {
	case streamVersionV1:
		h := make([]byte, streamHeaderV1Size)
		copy(h[:5], prefix[:])
		if _, err = io.ReadFull(src, h[5:]); err != nil {
			return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: truncated v1 header", ErrCorruptStream)
		}
		if h[5] != 0 {
			return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: unsupported flags %d", ErrCorruptStream, h[5])
		}
		suite = SuiteAES256GCM_HKDFSHA256
		chunkSize = int(binary.BigEndian.Uint32(h[6:10]))
		salt = h[10:42]
		copy(noncePrefix[:], h[42:50])
		header = h

	case streamVersionV2:
		h := make([]byte, streamHeaderV2Size)
		copy(h[:5], prefix[:])
		if _, err = io.ReadFull(src, h[5:]); err != nil {
			return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: truncated v2 header", ErrCorruptStream)
		}
		suite = SuiteID(h[5])
		if suite != SuiteAES256GCM_HKDFSHA384 && suite != SuiteAES256GCM_HKDFSHA512 {
			return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: unsupported v2 suite %d", ErrCorruptStream, suite)
		}
		if h[6] != 0 || h[7] != 0 {
			return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: unsupported v2 flags", ErrCorruptStream)
		}
		chunkSize = int(binary.BigEndian.Uint32(h[8:12]))
		salt = h[12:44]
		copy(noncePrefix[:], h[44:52])
		header = h

	default:
		return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: unsupported version %d", ErrCorruptStream, prefix[4])
	}

	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return nil, 0, 0, nil, noncePrefix, fmt.Errorf("%w: invalid chunk size %d", ErrCorruptStream, chunkSize)
	}
	return header, suite, chunkSize, salt, noncePrefix, nil
}
