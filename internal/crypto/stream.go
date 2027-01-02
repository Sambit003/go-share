package crypto

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"
	"sync"
)

const (
	streamMagic             = "GSHR"
	streamVersionV1         = byte(1)
	streamVersionV2         = byte(2)
	streamHeaderV1Size      = 4 + 1 + 1 + 4 + 32 + 8         // 50 bytes
	streamHeaderV2Size      = 4 + 1 + 1 + 1 + 1 + 4 + 32 + 8 // 52 bytes
	frameHeaderSize         = 4 + 1                          // 5 bytes (uint32 ciphertext len + 1-byte final flag)
	DefaultChunkSize        = 64 * 1024                      // 64 KiB
	HighThroughputChunkSize = 1024 * 1024                    // 1 MiB
	MinChunkSize            = 1024                           // 1 KiB
	MaxChunkSize            = 16 * 1024 * 1024               // 16 MiB
	hkdfStreamInfoV1        = "go-share-aead-stream-v1"
	hkdfStreamInfoV2        = "go-share-aead-stream-v2"
	streamSaltSize          = 32
	streamNoncePrefix       = 8
	streamNonceSize         = 12

	// Buffer pool capacities include 128 bytes of headroom so both plaintext chunks
	// and framed ciphertext (stream header + frame header + chunk + 16B GCM tag) fit cleanly.
	poolCap64K  = (64 << 10) + 128
	poolCap256K = (256 << 10) + 128
	poolCap1M   = (1 << 20) + 128

	streamBufMinSize = 256 << 10 // 256 KiB
	streamBufMaxSize = 1 << 20   // 1 MiB
)

var (
	bufPool64K = sync.Pool{
		New: func() any {
			b := make([]byte, poolCap64K)
			return &b
		},
	}
	bufPool256K = sync.Pool{
		New: func() any {
			b := make([]byte, poolCap256K)
			return &b
		},
	}
	bufPool1M = sync.Pool{
		New: func() any {
			b := make([]byte, poolCap1M)
			return &b
		},
	}

	bwPool256K = sync.Pool{
		New: func() any {
			return bufio.NewWriterSize(io.Discard, streamBufMinSize)
		},
	}
	bwPool1M = sync.Pool{
		New: func() any {
			return bufio.NewWriterSize(io.Discard, streamBufMaxSize)
		},
	}

	brPool256K = sync.Pool{
		New: func() any {
			return bufio.NewReaderSize(nil, streamBufMinSize)
		},
	}
)

func getPooledBuf(size int) *[]byte {
	switch {
	case size <= poolCap64K:
		return bufPool64K.Get().(*[]byte)
	case size <= poolCap256K:
		return bufPool256K.Get().(*[]byte)
	case size <= poolCap1M:
		return bufPool1M.Get().(*[]byte)
	default:
		b := make([]byte, size)
		return &b
	}
}

func putPooledBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	switch cap(*bp) {
	case poolCap64K:
		*bp = (*bp)[:poolCap64K]
		clear(*bp)
		bufPool64K.Put(bp)
	case poolCap256K:
		*bp = (*bp)[:poolCap256K]
		clear(*bp)
		bufPool256K.Put(bp)
	case poolCap1M:
		*bp = (*bp)[:poolCap1M]
		clear(*bp)
		bufPool1M.Put(bp)
	default:
		*bp = (*bp)[:cap(*bp)]
		clear(*bp)
	}
}

// readFullUntilEOF fills buf from src until len(buf) bytes have been read or src
// reaches a genuine io.EOF. Unlike io.ReadFull, it sets eof=true ONLY on io.EOF
// and propagates io.ErrUnexpectedEOF (and any other non-EOF error) as err != nil
// so truncated streams are never sealed as complete.
func readFullUntilEOF(src io.Reader, buf []byte) (n int, eof bool, err error) {
	const maxEmptyReads = 100
	emptyReads := 0
	for n < len(buf) {
		nn, rerr := src.Read(buf[n:])
		n += nn
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				if n == len(buf) {
					return n, false, nil
				}
				return n, true, nil
			}
			return n, false, rerr
		}
		if nn == 0 {
			emptyReads++
			if emptyReads > maxEmptyReads {
				return n, false, io.ErrNoProgress
			}
		} else {
			emptyReads = 0
		}
	}
	return n, false, nil
}

type bwPoolKind uint8

const (
	bwPoolNone bwPoolKind = iota
	bwPoolKind256K
	bwPoolKind1M
)

func targetBufWriterSize(chunkSize int) int {
	sz := chunkSize
	if sz < streamBufMinSize {
		sz = streamBufMinSize
	}
	if sz > streamBufMaxSize {
		sz = streamBufMaxSize
	}
	return sz
}

func getPooledBufWriter(dst io.Writer, chunkSize int) (*bufio.Writer, bwPoolKind) {
	sz := targetBufWriterSize(chunkSize)
	if sz <= streamBufMinSize {
		bw := bwPool256K.Get().(*bufio.Writer)
		bw.Reset(dst)
		return bw, bwPoolKind256K
	}
	if sz == streamBufMaxSize {
		bw := bwPool1M.Get().(*bufio.Writer)
		bw.Reset(dst)
		return bw, bwPoolKind1M
	}
	return bufio.NewWriterSize(dst, sz), bwPoolNone
}

func putPooledBufWriter(bw *bufio.Writer, kind bwPoolKind) {
	if bw == nil {
		return
	}
	bw.Reset(io.Discard)
	switch kind {
	case bwPoolKind256K:
		bwPool256K.Put(bw)
	case bwPoolKind1M:
		bwPool1M.Put(bw)
	}
}

func getPooledBufReader(src io.Reader) *bufio.Reader {
	br := brPool256K.Get().(*bufio.Reader)
	br.Reset(src)
	return br
}

func putPooledBufReader(br *bufio.Reader) {
	if br == nil {
		return
	}
	br.Reset(nil)
	brPool256K.Put(br)
}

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

func validateStreamParams(key []byte, opts StreamOptions) (SuiteID, int, error) {
	if len(key) != 32 {
		return 0, 0, ErrInvalidKey
	}
	suite := opts.Suite
	if suite == 0 {
		suite = SuiteAES256GCM_HKDFSHA384
	}
	if !suite.isValid() {
		return 0, 0, fmt.Errorf("unsupported stream suite %d", suite)
	}
	chunkSize := opts.ChunkSize
	if chunkSize <= 0 {
		chunkSize = DefaultChunkSize
	}
	if chunkSize < MinChunkSize || chunkSize > MaxChunkSize {
		return 0, 0, fmt.Errorf("chunk size %d out of bounds [%d, %d]", chunkSize, MinChunkSize, MaxChunkSize)
	}
	return suite, chunkSize, nil
}

func initStreamCipher(suite SuiteID, chunkSize int, key []byte) (header []byte, noncePrefix [streamNoncePrefix]byte, gcm cipher.AEAD, err error) {
	var salt [streamSaltSize]byte
	if _, err = io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, noncePrefix, nil, fmt.Errorf("generate stream salt: %w", err)
	}
	if _, err = io.ReadFull(rand.Reader, noncePrefix[:]); err != nil {
		return nil, noncePrefix, nil, fmt.Errorf("generate stream nonce prefix: %w", err)
	}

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

	gcm, err = newStreamGCMForSuite(suite, key, salt[:])
	if err != nil {
		return nil, noncePrefix, nil, err
	}
	return header, noncePrefix, gcm, nil
}

// sealFrameInto encodes an optional stream header (when includeHeader is true),
// the 5-byte frame header, and AES-GCM ciphertext+tag into frameBuf without
// allocating. frameBuf must have capacity >= len(header)+frameHeaderSize+len(plain)+gcm.Overhead().
func sealFrameInto(
	frameBuf []byte,
	gcm cipher.AEAD,
	header []byte,
	includeHeader bool,
	nonce *[streamNonceSize]byte,
	aad []byte,
	chunkIdx uint64,
	finalByte byte,
	plain []byte,
) []byte {
	hdrLen := len(header)
	binary.BigEndian.PutUint32(nonce[streamNoncePrefix:streamNonceSize], uint32(chunkIdx))
	binary.BigEndian.PutUint64(aad[hdrLen:hdrLen+8], chunkIdx)
	aad[hdrLen+8] = finalByte

	off := 0
	if includeHeader {
		copy(frameBuf[0:hdrLen], header)
		off = hdrLen
	}
	ctLen := len(plain) + gcm.Overhead()
	binary.BigEndian.PutUint32(frameBuf[off:off+4], uint32(ctLen))
	frameBuf[off+4] = finalByte

	payloadStart := off + frameHeaderSize
	return gcm.Seal(frameBuf[:payloadStart], nonce[:], plain, aad)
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
// chunked AEAD stream in O(chunkSize) memory using pooled buffers and buffered writes,
// and returns plaintext bytes read.
func EncryptStreamWithOptions(dst io.Writer, src io.Reader, key []byte, opts StreamOptions) (int64, error) {
	if dst == nil {
		return 0, errors.New("destination writer must not be nil")
	}
	if src == nil {
		return 0, errors.New("source reader must not be nil")
	}
	suite, chunkSize, err := validateStreamParams(key, opts)
	if err != nil {
		return 0, err
	}

	header, noncePrefix, gcm, err := initStreamCipher(suite, chunkSize, key)
	if err != nil {
		return 0, err
	}

	plainPtr := getPooledBuf(chunkSize)
	defer putPooledBuf(plainPtr)
	plainBuf := (*plainPtr)[:chunkSize]

	frameCap := len(header) + frameHeaderSize + chunkSize + gcm.Overhead()
	framePtr := getPooledBuf(frameCap)
	defer putPooledBuf(framePtr)
	frameBuf := (*framePtr)[:frameCap]

	bw, bwKind := getPooledBufWriter(dst, chunkSize)
	defer putPooledBufWriter(bw, bwKind)

	var nonce [streamNonceSize]byte
	copy(nonce[0:streamNoncePrefix], noncePrefix[:])

	var aadBuf [streamHeaderV2Size + 8 + 1]byte
	aad := aadBuf[:len(header)+8+1]
	copy(aad[0:len(header)], header)

	var chunkIdx uint64
	var totalPlain int64

	for {
		if chunkIdx > math.MaxUint32 {
			return totalPlain, ErrStreamTooLarge
		}

		n, eof, readErr := readFullUntilEOF(src, plainBuf)
		if readErr != nil {
			return totalPlain + int64(n), fmt.Errorf("read plaintext chunk: %w", readErr)
		}
		var finalByte byte
		if eof {
			finalByte = 1
		}

		totalPlain += int64(n)
		frame := sealFrameInto(frameBuf, gcm, header, chunkIdx == 0, &nonce, aad, chunkIdx, finalByte, plainBuf[:n])
		if _, err := bw.Write(frame); err != nil {
			return totalPlain, fmt.Errorf("write encrypted chunk: %w", err)
		}

		chunkIdx++
		if finalByte == 1 {
			if err := bw.Flush(); err != nil {
				return totalPlain, fmt.Errorf("flush encrypted stream: %w", err)
			}
			return totalPlain, nil
		}
	}
}

// EncryptWriter streams plaintext directly into a versioned GSHR v1/v2 encrypted
// output writer with zero io.Pipe goroutine overhead. It implements io.WriteCloser.
// Wire format is 100% identical to EncryptStreamWithOptions.
type EncryptWriter struct {
	dst           io.Writer
	bw            *bufio.Writer
	bwKind        bwPoolKind
	gcm           cipher.AEAD
	header        [streamHeaderV2Size]byte
	headerLen     int
	headerWritten bool
	chunkSize     int
	chunkIdx      uint64

	nonce [streamNonceSize]byte
	aad   [streamHeaderV2Size + 8 + 1]byte

	plainPtr *[]byte
	plainBuf []byte
	bufLen   int

	framePtr *[]byte
	frameBuf []byte

	plainWritten  int64
	cipherWritten int64
	closed        bool
	err           error
}

// NewEncryptWriter creates a streaming AEAD writer producing the exact same GSHR v1/v2
// wire format as EncryptStreamWithOptions without requiring an io.Pipe goroutine.
// Callers MUST call Close() to flush the final authenticated frame and release pooled buffers.
func NewEncryptWriter(dst io.Writer, key []byte, opts StreamOptions) (*EncryptWriter, error) {
	if dst == nil {
		return nil, errors.New("destination writer must not be nil")
	}
	suite, chunkSize, err := validateStreamParams(key, opts)
	if err != nil {
		return nil, err
	}

	header, noncePrefix, gcm, err := initStreamCipher(suite, chunkSize, key)
	if err != nil {
		return nil, err
	}

	plainPtr := getPooledBuf(chunkSize)
	frameCap := len(header) + frameHeaderSize + chunkSize + gcm.Overhead()
	framePtr := getPooledBuf(frameCap)
	bw, bwKind := getPooledBufWriter(dst, chunkSize)

	w := &EncryptWriter{
		dst:       dst,
		bw:        bw,
		bwKind:    bwKind,
		gcm:       gcm,
		headerLen: len(header),
		chunkSize: chunkSize,
		plainPtr:  plainPtr,
		plainBuf:  (*plainPtr)[:chunkSize],
		framePtr:  framePtr,
		frameBuf:  (*framePtr)[:frameCap],
	}
	copy(w.header[:w.headerLen], header)
	copy(w.nonce[0:streamNoncePrefix], noncePrefix[:])
	copy(w.aad[0:w.headerLen], header)
	return w, nil
}

// Write buffers plaintext up to chunkSize and emits authenticated GSHR frames directly into dst.
func (w *EncryptWriter) Write(p []byte) (int, error) {
	if w.closed {
		return 0, errors.New("encrypt writer is closed")
	}
	if w.err != nil {
		return 0, w.err
	}
	if len(p) == 0 {
		return 0, nil
	}

	written := 0
	for len(p) > 0 {
		// Fast path: seal full chunk directly from caller's slice without copying into plainBuf.
		if w.bufLen == 0 && len(p) >= w.chunkSize {
			if err := w.emitFrame(p[:w.chunkSize], 0); err != nil {
				w.err = err
				return written, err
			}
			p = p[w.chunkSize:]
			written += w.chunkSize
			w.plainWritten += int64(w.chunkSize)
			continue
		}

		n := copy(w.plainBuf[w.bufLen:w.chunkSize], p)
		w.bufLen += n
		p = p[n:]
		written += n
		w.plainWritten += int64(n)

		if w.bufLen == w.chunkSize {
			if err := w.emitFrame(w.plainBuf[:w.chunkSize], 0); err != nil {
				w.err = err
				return written, err
			}
			w.bufLen = 0
		}
	}
	return written, nil
}

// Close emits the final authenticated GSHR frame (including an empty final frame for
// 0-byte or exact-chunk-boundary streams), flushes buffered output to dst, and releases
// pooled buffers. Close does not close the underlying dst writer.
func (w *EncryptWriter) Close() error {
	if w.closed {
		return w.err
	}
	w.closed = true
	defer w.releaseBuffers()

	if w.err != nil {
		return w.err
	}
	if err := w.emitFrame(w.plainBuf[:w.bufLen], 1); err != nil {
		w.err = err
		return err
	}
	w.bufLen = 0

	if err := w.bw.Flush(); err != nil {
		w.err = fmt.Errorf("flush encrypted stream: %w", err)
		return w.err
	}
	return nil
}

// BytesWritten returns the total number of plaintext bytes written to EncryptWriter.
func (w *EncryptWriter) BytesWritten() int64 {
	return w.plainWritten
}

// CiphertextWritten returns the total number of encoded GSHR bytes (header + frames)
// emitted to the underlying buffered writer so far.
func (w *EncryptWriter) CiphertextWritten() int64 {
	return w.cipherWritten
}

func (w *EncryptWriter) emitFrame(plain []byte, finalByte byte) error {
	if w.chunkIdx > math.MaxUint32 {
		return ErrStreamTooLarge
	}
	includeHeader := !w.headerWritten
	aad := w.aad[:w.headerLen+8+1]
	frame := sealFrameInto(
		w.frameBuf,
		w.gcm,
		w.header[:w.headerLen],
		includeHeader,
		&w.nonce,
		aad,
		w.chunkIdx,
		finalByte,
		plain,
	)
	if _, err := w.bw.Write(frame); err != nil {
		return fmt.Errorf("write encrypted chunk: %w", err)
	}
	w.headerWritten = true
	w.cipherWritten += int64(len(frame))
	w.chunkIdx++
	return nil
}

func (w *EncryptWriter) releaseBuffers() {
	putPooledBuf(w.plainPtr)
	w.plainPtr = nil
	w.plainBuf = nil

	putPooledBuf(w.framePtr)
	w.framePtr = nil
	w.frameBuf = nil

	putPooledBufWriter(w.bw, w.bwKind)
	w.bw = nil
	w.bwKind = bwPoolNone
}

type hashChunkTask struct {
	data []byte
	done chan struct{}
}

// EncryptStreamWithHashes reads plaintext chunks from src into pooled buffers and runs
// SHA-256, SHA-384, and AES-256-GCM concurrently across goroutines while streaming the
// GSHR ciphertext directly into dst. Output wire format is 100% identical to
// EncryptStreamWithOptions and decrypts identically with NewDecryptReader and NewDecryptReadSeeker.
func EncryptStreamWithHashes(dst io.Writer, src io.Reader, key []byte, opts StreamOptions) (written int64, sha256Hex, sha384Hex string, err error) {
	if dst == nil {
		return 0, "", "", errors.New("destination writer must not be nil")
	}
	if src == nil {
		return 0, "", "", errors.New("source reader must not be nil")
	}
	suite, chunkSize, err := validateStreamParams(key, opts)
	if err != nil {
		return 0, "", "", err
	}

	header, noncePrefix, gcm, err := initStreamCipher(suite, chunkSize, key)
	if err != nil {
		return 0, "", "", err
	}

	frameCap := len(header) + frameHeaderSize + chunkSize + gcm.Overhead()
	framePtr := getPooledBuf(frameCap)
	defer putPooledBuf(framePtr)
	frameBuf := (*framePtr)[:frameCap]

	bw, bwKind := getPooledBufWriter(dst, chunkSize)
	defer putPooledBufWriter(bw, bwKind)

	var nonce [streamNonceSize]byte
	copy(nonce[0:streamNoncePrefix], noncePrefix[:])

	var aadBuf [streamHeaderV2Size + 8 + 1]byte
	aad := aadBuf[:len(header)+8+1]
	copy(aad[0:len(header)], header)

	h256 := sha256.New()
	h384 := sha512.New384()

	// Read the first chunk before spawning pipeline goroutines so small single-chunk
	// streams avoid goroutine setup overhead completely.
	slot0Ptr := getPooledBuf(chunkSize)
	slot0Buf := (*slot0Ptr)[:chunkSize]

	n0, eof0, readErr0 := readFullUntilEOF(src, slot0Buf)
	if readErr0 != nil {
		putPooledBuf(slot0Ptr)
		return int64(n0), "", "", fmt.Errorf("read plaintext chunk: %w", readErr0)
	}
	var final0 byte
	if eof0 {
		final0 = 1
	}

	if final0 == 1 {
		defer putPooledBuf(slot0Ptr)
		plain0 := slot0Buf[:n0]
		if n0 > 64<<10 {
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				_, _ = h256.Write(plain0)
			}()
			go func() {
				defer wg.Done()
				_, _ = h384.Write(plain0)
			}()
			frame := sealFrameInto(frameBuf, gcm, header, true, &nonce, aad, 0, 1, plain0)
			_, werr := bw.Write(frame)
			wg.Wait()
			if werr != nil {
				return int64(n0), "", "", fmt.Errorf("write encrypted chunk: %w", werr)
			}
		} else {
			if n0 > 0 {
				_, _ = h256.Write(plain0)
				_, _ = h384.Write(plain0)
			}
			frame := sealFrameInto(frameBuf, gcm, header, true, &nonce, aad, 0, 1, plain0)
			if _, werr := bw.Write(frame); werr != nil {
				return int64(n0), "", "", fmt.Errorf("write encrypted chunk: %w", werr)
			}
		}
		if err := bw.Flush(); err != nil {
			return int64(n0), "", "", fmt.Errorf("flush encrypted stream: %w", err)
		}
		return int64(n0), hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(h384.Sum(nil)), nil
	}

	// Multi-chunk stream: 3-slot pipelined ring buffer with persistent SHA-256 and
	// SHA-384 worker goroutines so reading src, hashing, and AEAD+writing overlap.
	const numSlots = 3
	type slot struct {
		ptr     *[]byte
		buf     []byte
		done256 chan struct{}
		done384 chan struct{}
	}
	var slots [numSlots]slot
	slots[0] = slot{
		ptr:     slot0Ptr,
		buf:     slot0Buf,
		done256: make(chan struct{}, 1),
		done384: make(chan struct{}, 1),
	}
	for i := 1; i < numSlots; i++ {
		p := getPooledBuf(chunkSize)
		slots[i] = slot{
			ptr:     p,
			buf:     (*p)[:chunkSize],
			done256: make(chan struct{}, 1),
			done384: make(chan struct{}, 1),
		}
		slots[i].done256 <- struct{}{}
		slots[i].done384 <- struct{}{}
	}

	h256Ch := make(chan hashChunkTask, numSlots)
	h384Ch := make(chan hashChunkTask, numSlots)
	var workersWG sync.WaitGroup
	workersWG.Add(2)
	go func() {
		defer workersWG.Done()
		for task := range h256Ch {
			_, _ = h256.Write(task.data)
			task.done <- struct{}{}
		}
	}()
	go func() {
		defer workersWG.Done()
		for task := range h384Ch {
			_, _ = h384.Write(task.data)
			task.done <- struct{}{}
		}
	}()

	stopWorkersAndRelease := func() {
		close(h256Ch)
		close(h384Ch)
		workersWG.Wait()
		for i := range slots {
			putPooledBuf(slots[i].ptr)
			slots[i].ptr = nil
			slots[i].buf = nil
		}
	}

	// Dispatch chunk 0 to both hashers while sealing and writing chunk 0 concurrently.
	var totalPlain int64 = int64(n0)
	h256Ch <- hashChunkTask{data: slots[0].buf[:n0], done: slots[0].done256}
	h384Ch <- hashChunkTask{data: slots[0].buf[:n0], done: slots[0].done384}

	frame0 := sealFrameInto(frameBuf, gcm, header, true, &nonce, aad, 0, 0, slots[0].buf[:n0])
	if _, err := bw.Write(frame0); err != nil {
		stopWorkersAndRelease()
		return totalPlain, "", "", fmt.Errorf("write encrypted chunk: %w", err)
	}

	var chunkIdx uint64 = 1
	for {
		if chunkIdx > math.MaxUint32 {
			stopWorkersAndRelease()
			return totalPlain, "", "", ErrStreamTooLarge
		}

		s := &slots[chunkIdx%numSlots]
		// Wait until both hash workers have finished reading this slot's previous contents.
		<-s.done256
		<-s.done384

		n, eof, readErr := readFullUntilEOF(src, s.buf)
		if readErr != nil {
			stopWorkersAndRelease()
			return totalPlain + int64(n), "", "", fmt.Errorf("read plaintext chunk: %w", readErr)
		}
		var finalByte byte
		if eof {
			finalByte = 1
		}

		totalPlain += int64(n)
		if n > 0 {
			h256Ch <- hashChunkTask{data: s.buf[:n], done: s.done256}
			h384Ch <- hashChunkTask{data: s.buf[:n], done: s.done384}
		} else {
			s.done256 <- struct{}{}
			s.done384 <- struct{}{}
		}

		frame := sealFrameInto(frameBuf, gcm, header, false, &nonce, aad, chunkIdx, finalByte, s.buf[:n])
		if _, err := bw.Write(frame); err != nil {
			stopWorkersAndRelease()
			return totalPlain, "", "", fmt.Errorf("write encrypted chunk: %w", err)
		}

		chunkIdx++
		if finalByte == 1 {
			if err := bw.Flush(); err != nil {
				stopWorkersAndRelease()
				return totalPlain, "", "", fmt.Errorf("flush encrypted stream: %w", err)
			}
			stopWorkersAndRelease()
			return totalPlain, hex.EncodeToString(h256.Sum(nil)), hex.EncodeToString(h384.Sum(nil)), nil
		}
	}
}

type decryptStreamReader struct {
	br        *bufio.Reader
	gcm       cipher.AEAD
	headerLen int
	chunkSize int
	chunkIdx  uint64

	nonce    [streamNonceSize]byte
	aad      [streamHeaderV2Size + 8 + 1]byte
	aadLen   int
	frameHdr [frameHeaderSize]byte

	chunkBufPtr *[]byte
	chunkBuf    []byte

	buf       []byte
	seenFinal bool
	err       error
}

// NewDecryptReader auto-detects GSHR v1 or v2 headers and returns an io.Reader
// that decrypts and authenticates chunks incrementally in O(chunkSize) memory
// using pooled reusable buffers.
func NewDecryptReader(src io.Reader, key []byte) (io.Reader, error) {
	if len(key) != 32 {
		return nil, ErrInvalidKey
	}

	header, suite, chunkSize, salt, noncePrefix, err := parseStreamHeader(src)
	if err != nil {
		return nil, err
	}

	gcm, err := newStreamGCMForSuite(suite, key, salt)
	if err != nil {
		return nil, err
	}

	maxCT := chunkSize + gcm.Overhead()
	chunkPtr := getPooledBuf(maxCT)

	r := &decryptStreamReader{
		br:          getPooledBufReader(src),
		gcm:         gcm,
		headerLen:   len(header),
		chunkSize:   chunkSize,
		aadLen:      len(header) + 8 + 1,
		chunkBufPtr: chunkPtr,
		chunkBuf:    (*chunkPtr)[:maxCT],
	}
	copy(r.nonce[0:streamNoncePrefix], noncePrefix[:])
	copy(r.aad[0:len(header)], header)
	return r, nil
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
			r.releaseBuffers()
			r.err = io.EOF
			return 0, io.EOF
		}
		if err := r.readNextChunk(); err != nil {
			r.releaseBuffers()
			r.err = err
			return 0, err
		}
	}
	n := copy(p, r.buf)
	r.buf = r.buf[n:]
	return n, nil
}

// WriteTo implements io.WriterTo so io.Copy streams decrypted chunks directly into w
// without an extra 32 KiB intermediate copy buffer.
func (r *decryptStreamReader) WriteTo(w io.Writer) (int64, error) {
	var total int64
	for {
		if len(r.buf) > 0 {
			n, err := w.Write(r.buf)
			total += int64(n)
			r.buf = r.buf[n:]
			if err != nil {
				r.releaseBuffers()
				r.err = err
				return total, err
			}
			if len(r.buf) > 0 {
				r.releaseBuffers()
				r.err = io.ErrShortWrite
				return total, io.ErrShortWrite
			}
		}
		if r.err != nil {
			if errors.Is(r.err, io.EOF) {
				return total, nil
			}
			return total, r.err
		}
		if r.seenFinal {
			r.releaseBuffers()
			r.err = io.EOF
			return total, nil
		}
		if err := r.readNextChunk(); err != nil {
			r.releaseBuffers()
			r.err = err
			return total, err
		}
	}
}

// Close scrubs and releases pooled plaintext buffers held by the decrypt reader.
func (r *decryptStreamReader) Close() error {
	r.releaseBuffers()
	if r.err == nil {
		r.err = io.ErrClosedPipe
	}
	return nil
}

func (r *decryptStreamReader) readNextChunk() error {
	if r.chunkIdx > math.MaxUint32 {
		return ErrStreamTooLarge
	}

	if _, err := io.ReadFull(r.br, r.frameHdr[:]); err != nil {
		return fmt.Errorf("%w: truncated chunk header", ErrCorruptStream)
	}
	ctLen := int(binary.BigEndian.Uint32(r.frameHdr[0:4]))
	finalByte := r.frameHdr[4]
	if finalByte != 0 && finalByte != 1 {
		return fmt.Errorf("%w: invalid final flag", ErrCorruptStream)
	}
	maxCT := r.chunkSize + r.gcm.Overhead()
	if ctLen < r.gcm.Overhead() || ctLen > maxCT {
		return fmt.Errorf("%w: invalid chunk length %d", ErrCorruptStream, ctLen)
	}

	ct := r.chunkBuf[:ctLen]
	if _, err := io.ReadFull(r.br, ct); err != nil {
		return fmt.Errorf("%w: truncated chunk payload", ErrCorruptStream)
	}

	binary.BigEndian.PutUint32(r.nonce[streamNoncePrefix:streamNonceSize], uint32(r.chunkIdx))
	binary.BigEndian.PutUint64(r.aad[r.headerLen:r.headerLen+8], r.chunkIdx)
	r.aad[r.headerLen+8] = finalByte

	// Decrypt in-place into ct[:0] — zero heap allocation per chunk.
	plain, err := r.gcm.Open(ct[:0], r.nonce[:], ct, r.aad[:r.aadLen])
	if err != nil {
		return fmt.Errorf("%w: %v", ErrAuthentication, err)
	}

	r.chunkIdx++
	if finalByte == 1 {
		var trailing [1]byte
		n, err := r.br.Read(trailing[:])
		if n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return fmt.Errorf("%w: trailing unauthenticated data", ErrCorruptStream)
		}
		r.seenFinal = true
		putPooledBufReader(r.br)
		r.br = nil
	}
	r.buf = plain
	return nil
}

func (r *decryptStreamReader) releaseBuffers() {
	r.buf = nil
	if r.br != nil {
		putPooledBufReader(r.br)
		r.br = nil
	}
	if r.chunkBufPtr != nil {
		putPooledBuf(r.chunkBufPtr)
		r.chunkBufPtr = nil
		r.chunkBuf = nil
	}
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
	defer func() {
		for i := range derived {
			derived[i] = 0
		}
	}()
	block, err := aes.NewCipher(derived)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
