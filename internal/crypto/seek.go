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
	headerLen     int
	headerSize    int64
	chunkSize     int64
	frameStride   int64
	plaintextSize int64

	// Persistent scratch buffers and pre-populated AAD/nonce headers eliminate
	// per-frame heap allocations during sequential and random-access reads.
	nonce     [streamNonceSize]byte
	aad       [streamHeaderV2Size + 8 + 1]byte
	aadLen    int
	cipherBuf []byte
	plainBuf  []byte

	pos            int64
	rawPos         int64 // tracked byte offset in src (-1 when unknown)
	cachedChunkIdx int64
	cachedPlain    []byte
	closed         bool
}

// NewDecryptReadSeeker returns an io.ReadSeeker over a GSHR v1 or v2 encrypted stream
// with known plaintextSize. Seeking to plaintext offset P jumps directly to chunk
// index floor(P / chunkSize) in O(1) time and verifies each accessed chunk's GCM tag
// and AAD (header || chunkIndex || finalFlag). Sequential reads reuse persistent
// ciphertext/plaintext buffers and skip redundant Seek syscalls.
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
	hdrLen := len(header)
	stride := int64(frameHeaderSize) + cs + int64(gcm.Overhead())
	r := &decryptReadSeeker{
		src:            src,
		gcm:            gcm,
		headerLen:      hdrLen,
		headerSize:     int64(hdrLen),
		chunkSize:      cs,
		frameStride:    stride,
		plaintextSize:  plaintextSize,
		aadLen:         hdrLen + 8 + 1,
		cipherBuf:      make([]byte, int(stride)),
		plainBuf:       make([]byte, 0, chunkSize),
		rawPos:         int64(hdrLen), // parseStreamHeader consumed exact header bytes from offset 0
		cachedChunkIdx: -1,
	}
	copy(r.nonce[0:streamNoncePrefix], noncePrefix[:])
	copy(r.aad[0:hdrLen], header)
	return r, nil
}

func (r *decryptReadSeeker) Seek(offset int64, whence int) (int64, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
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
	if r.closed {
		return 0, io.ErrClosedPipe
	}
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

// WriteTo implements io.WriterTo so io.Copy streams full decrypted chunks directly
// from the current seek position to w with zero intermediate copy buffers.
func (r *decryptReadSeeker) WriteTo(w io.Writer) (int64, error) {
	if r.closed {
		return 0, io.ErrClosedPipe
	}
	var total int64
	for r.pos < r.plaintextSize {
		chunkIdx := r.pos / r.chunkSize
		if chunkIdx != r.cachedChunkIdx {
			if err := r.loadChunk(chunkIdx); err != nil {
				return total, err
			}
		}
		inChunkOff := r.pos % r.chunkSize
		if inChunkOff >= int64(len(r.cachedPlain)) {
			break
		}
		slice := r.cachedPlain[inChunkOff:]
		n, err := w.Write(slice)
		total += int64(n)
		r.pos += int64(n)
		if err != nil {
			return total, err
		}
		if n != len(slice) {
			return total, io.ErrShortWrite
		}
	}
	return total, nil
}

func (r *decryptReadSeeker) loadChunk(chunkIdx int64) error {
	if chunkIdx < 0 || uint64(chunkIdx) > math.MaxUint32 {
		return ErrStreamTooLarge
	}

	// Verify finality and chunk length strictly against expected plaintextSize
	// before reading so frame header + ciphertext are fetched in a single ReadFull.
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
	expectedCTLen := int(expectedPlainLen) + r.gcm.Overhead()
	frameLen := frameHeaderSize + expectedCTLen

	cipherOff := r.headerSize + chunkIdx*r.frameStride
	if r.rawPos != cipherOff {
		if _, err := r.src.Seek(cipherOff, io.SeekStart); err != nil {
			r.rawPos = -1
			return fmt.Errorf("%w: seek chunk %d: %v", ErrCorruptStream, chunkIdx, err)
		}
		r.rawPos = cipherOff
	}

	frame := r.cipherBuf[:frameLen]
	n, err := io.ReadFull(r.src, frame)
	if err != nil {
		r.rawPos = -1
		return fmt.Errorf("%w: truncated chunk %d (read %d/%d bytes)", ErrCorruptStream, chunkIdx, n, frameLen)
	}
	r.rawPos += int64(n)

	ctLen := int(binary.BigEndian.Uint32(frame[0:4]))
	finalByte := frame[4]
	if finalByte != 0 && finalByte != 1 {
		return fmt.Errorf("%w: invalid final flag on chunk %d", ErrCorruptStream, chunkIdx)
	}
	if finalByte != expectedFinal {
		return fmt.Errorf("%w: unexpected final flag %d on chunk %d (want %d)", ErrCorruptStream, finalByte, chunkIdx, expectedFinal)
	}
	if ctLen != expectedCTLen {
		return fmt.Errorf("%w: unexpected chunk %d ciphertext length %d (want %d)", ErrCorruptStream, chunkIdx, ctLen, expectedCTLen)
	}

	binary.BigEndian.PutUint32(r.nonce[streamNoncePrefix:streamNonceSize], uint32(chunkIdx))
	binary.BigEndian.PutUint64(r.aad[r.headerLen:r.headerLen+8], uint64(chunkIdx))
	r.aad[r.headerLen+8] = finalByte

	plain, err := r.gcm.Open(r.plainBuf[:0], r.nonce[:], frame[frameHeaderSize:frameLen], r.aad[:r.aadLen])
	if err != nil {
		// gcm.Open may have clobbered plainBuf's backing array; scrub and invalidate cache.
		clear(r.plainBuf[:cap(r.plainBuf)])
		r.cachedChunkIdx = -1
		r.cachedPlain = nil
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	}
	r.cachedChunkIdx = chunkIdx
	r.cachedPlain = plain
	return nil
}

// Close zeroes cached plaintext, ciphertext, nonce, and AAD scratch buffers.
func (r *decryptReadSeeker) Close() error {
	if r.plainBuf != nil {
		clear(r.plainBuf[:cap(r.plainBuf)])
	}
	if r.cipherBuf != nil {
		clear(r.cipherBuf)
	}
	clear(r.nonce[:])
	clear(r.aad[:])
	r.cachedPlain = nil
	r.cachedChunkIdx = -1
	r.closed = true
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
