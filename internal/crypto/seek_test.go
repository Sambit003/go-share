package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"io"
	"testing"
)

func TestDecryptReadSeekerRandomAccessAndTamperDetection(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	suites := []struct {
		name  string
		suite SuiteID
	}{
		{"GSHR-v1-SHA256", SuiteAES256GCM_HKDFSHA256},
		{"GSHR-v2-SHA384", SuiteAES256GCM_HKDFSHA384},
		{"GSHR-v2-SHA512", SuiteAES256GCM_HKDFSHA512},
	}

	// Test both non-multiple and exact-multiple chunk sizes, plus empty file
	sizes := []int{0, 4096, 8192, 200*1024 + 137}
	const chunkSize = 4096

	for _, sc := range suites {
		for _, sz := range sizes {
			plain := make([]byte, sz)
			_, _ = rand.Read(plain)

			var ctBuf bytes.Buffer
			if _, err := EncryptStreamWithOptions(&ctBuf, bytes.NewReader(plain), key, StreamOptions{
				Suite:     sc.suite,
				ChunkSize: chunkSize,
			}); err != nil {
				t.Fatalf("%s size=%d EncryptStream: %v", sc.name, sz, err)
			}

			rs, err := NewDecryptReadSeeker(bytes.NewReader(ctBuf.Bytes()), key, int64(sz))
			if err != nil {
				t.Fatalf("%s size=%d NewDecryptReadSeeker: %v", sc.name, sz, err)
			}

			// SeekEnd returns exact plaintext size
			endPos, err := rs.Seek(0, io.SeekEnd)
			if err != nil || endPos != int64(sz) {
				t.Fatalf("%s size=%d SeekEnd: pos=%d err=%v", sc.name, sz, endPos, err)
			}
			// Negative seek must fail
			if _, err := rs.Seek(-1, io.SeekStart); err == nil {
				t.Fatalf("%s size=%d expected error on negative seek", sc.name, sz)
			}

			// Full sequential read from start matches plaintext
			if _, err := rs.Seek(0, io.SeekStart); err != nil {
				t.Fatalf("SeekStart: %v", err)
			}
			gotAll, err := io.ReadAll(rs)
			if err != nil || !bytes.Equal(gotAll, plain) {
				t.Fatalf("%s size=%d full read mismatch: err=%v len=%d", sc.name, sz, err, len(gotAll))
			}

			if sz > 10000 {
				// Jump directly into middle across chunk boundaries (SeekStart)
				start := int64(70000)
				length := int64(17500)
				if _, err := rs.Seek(start, io.SeekStart); err != nil {
					t.Fatalf("Seek(%d): %v", start, err)
				}
				slice := make([]byte, length)
				if _, err := io.ReadFull(rs, slice); err != nil {
					t.Fatalf("ReadFull middle: %v", err)
				}
				if !bytes.Equal(slice, plain[start:start+length]) {
					t.Fatalf("%s middle slice mismatch", sc.name)
				}

				// SeekCurrent backward by 5000 bytes
				pos, err := rs.Seek(-5000, io.SeekCurrent)
				if err != nil || pos != start+length-5000 {
					t.Fatalf("SeekCurrent: pos=%d err=%v", pos, err)
				}
				tail := make([]byte, 2000)
				if _, err := io.ReadFull(rs, tail); err != nil {
					t.Fatalf("ReadFull after SeekCurrent: %v", err)
				}
				if !bytes.Equal(tail, plain[pos:pos+2000]) {
					t.Fatalf("%s SeekCurrent slice mismatch", sc.name)
				}

				// SeekEnd - 1234 reads exact suffix
				sufPos, err := rs.Seek(-1234, io.SeekEnd)
				if err != nil || sufPos != int64(sz)-1234 {
					t.Fatalf("SeekEnd(-1234): pos=%d err=%v", sufPos, err)
				}
				suffix, err := io.ReadAll(rs)
				if err != nil || !bytes.Equal(suffix, plain[sz-1234:]) {
					t.Fatalf("%s suffix mismatch: err=%v len=%d", sc.name, err, len(suffix))
				}

				// Tamper a byte inside chunk 5 and verify seeking directly to chunk 5 fails authentication
				tampered := append([]byte(nil), ctBuf.Bytes()...)
				hdrLen := streamHeaderV2Size
				if sc.suite == SuiteAES256GCM_HKDFSHA256 {
					hdrLen = streamHeaderV1Size
				}
				stride := frameHeaderSize + chunkSize + 16
				tampered[hdrLen+5*stride+frameHeaderSize+100] ^= 0xFF

				badRS, err := NewDecryptReadSeeker(bytes.NewReader(tampered), key, int64(sz))
				if err != nil {
					t.Fatalf("NewDecryptReadSeeker(tampered): %v", err)
				}
				_, _ = badRS.Seek(5*chunkSize+50, io.SeekStart)
				buf := make([]byte, 32)
				if _, err := badRS.Read(buf); !errors.Is(err, ErrAuthentication) {
					t.Fatalf("%s expected ErrAuthentication on tampered chunk 5, got %v", sc.name, err)
				}
			}
		}
	}
}
