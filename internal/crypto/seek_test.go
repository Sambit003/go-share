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

type countingReadSeeker struct {
	io.ReadSeeker
	seeks int
}

func (c *countingReadSeeker) Seek(offset int64, whence int) (int64, error) {
	c.seeks++
	return c.ReadSeeker.Seek(offset, whence)
}

func TestDecryptReadSeekerSequentialZeroRedundantSeeksAndWriteTo(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	const chunkSize = 4096
	plain := make([]byte, 16*chunkSize+513)
	_, _ = rand.Read(plain)

	var ctBuf bytes.Buffer
	if _, err := EncryptStreamWithOptions(&ctBuf, bytes.NewReader(plain), key, StreamOptions{
		Suite:     SuiteAES256GCM_HKDFSHA384,
		ChunkSize: chunkSize,
	}); err != nil {
		t.Fatalf("EncryptStreamWithOptions: %v", err)
	}

	crs := &countingReadSeeker{ReadSeeker: bytes.NewReader(ctBuf.Bytes())}
	rs, err := NewDecryptReadSeeker(crs, key, int64(len(plain)))
	if err != nil {
		t.Fatalf("NewDecryptReadSeeker: %v", err)
	}
	if crs.seeks != 1 {
		t.Fatalf("expected 1 initial header Seek, got %d", crs.seeks)
	}

	// Full sequential Read across 17 chunks must issue ZERO additional Seek syscalls.
	buf := make([]byte, 1500)
	var out bytes.Buffer
	for {
		n, err := rs.Read(buf)
		if n > 0 {
			out.Write(buf[:n])
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatalf("sequential Read: %v", err)
		}
	}
	if !bytes.Equal(out.Bytes(), plain) {
		t.Fatal("sequential Read payload mismatch")
	}
	if crs.seeks != 1 {
		t.Fatalf("expected 0 seeks during sequential Read (total=1), got %d", crs.seeks)
	}

	// Random jump to chunk 3, then sequential WriteTo (io.Copy) to end must issue only 1 Seek.
	startOff := int64(3*chunkSize + 77)
	if _, err := rs.Seek(startOff, io.SeekStart); err != nil {
		t.Fatalf("Seek: %v", err)
	}
	var tail bytes.Buffer
	n, err := io.Copy(&tail, rs)
	if err != nil {
		t.Fatalf("io.Copy (WriteTo): %v", err)
	}
	if n != int64(len(plain))-startOff || !bytes.Equal(tail.Bytes(), plain[startOff:]) {
		t.Fatalf("WriteTo mismatch: n=%d want %d", n, int64(len(plain))-startOff)
	}
	if crs.seeks != 2 {
		t.Fatalf("expected exactly 1 seek on random jump (total=2), got %d", crs.seeks)
	}

	// Verify cache invalidation after a tampered-chunk authentication failure.
	tampered := append([]byte(nil), ctBuf.Bytes()...)
	stride := frameHeaderSize + chunkSize + 16
	tampered[streamHeaderV2Size+2*stride+frameHeaderSize+10] ^= 0xAA

	badRS, err := NewDecryptReadSeeker(bytes.NewReader(tampered), key, int64(len(plain)))
	if err != nil {
		t.Fatalf("NewDecryptReadSeeker(tampered): %v", err)
	}
	// Cache chunk 0 first
	got0 := make([]byte, chunkSize)
	if _, err := io.ReadFull(badRS, got0); err != nil {
		t.Fatalf("read chunk 0: %v", err)
	}
	if !bytes.Equal(got0, plain[:chunkSize]) {
		t.Fatal("chunk 0 mismatch")
	}
	// Attempt to read tampered chunk 2 -> must fail authentication
	_, _ = badRS.Seek(2*chunkSize, io.SeekStart)
	if _, err := badRS.Read(make([]byte, 16)); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on chunk 2, got %v", err)
	}
	// Seek back to chunk 0 -> must reload cleanly and match original plaintext
	_, _ = badRS.Seek(0, io.SeekStart)
	got0Again := make([]byte, chunkSize)
	if _, err := io.ReadFull(badRS, got0Again); err != nil {
		t.Fatalf("re-read chunk 0 after auth error: %v", err)
	}
	if !bytes.Equal(got0Again, plain[:chunkSize]) {
		t.Fatal("chunk 0 corrupted after failed auth on chunk 2")
	}
}

func BenchmarkDecryptReadSeeker64K(b *testing.B) {
	key, plain := makeBenchPayload(b)
	var ct bytes.Buffer
	if _, err := EncryptStreamWithOptions(&ct, bytes.NewReader(plain), key, StreamOptions{
		Suite:     SuiteAES256GCM_HKDFSHA384,
		ChunkSize: DefaultChunkSize,
	}); err != nil {
		b.Fatal(err)
	}
	encoded := ct.Bytes()
	readBuf := make([]byte, 32*1024) // simulates http.ServeContent 32 KiB Read calls
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs, err := NewDecryptReadSeeker(bytes.NewReader(encoded), key, benchPayloadSize)
		if err != nil {
			b.Fatal(err)
		}
		for {
			_, err := rs.Read(readBuf)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkDecryptReadSeeker1M(b *testing.B) {
	key, plain := makeBenchPayload(b)
	var ct bytes.Buffer
	if _, err := EncryptStreamWithOptions(&ct, bytes.NewReader(plain), key, StreamOptions{
		Suite:     SuiteAES256GCM_HKDFSHA384,
		ChunkSize: HighThroughputChunkSize,
	}); err != nil {
		b.Fatal(err)
	}
	encoded := ct.Bytes()
	readBuf := make([]byte, 32*1024)
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs, err := NewDecryptReadSeeker(bytes.NewReader(encoded), key, benchPayloadSize)
		if err != nil {
			b.Fatal(err)
		}
		for {
			_, err := rs.Read(readBuf)
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				b.Fatal(err)
			}
		}
	}
}

func BenchmarkDecryptReadSeeker64KWriteTo(b *testing.B) {
	key, plain := makeBenchPayload(b)
	var ct bytes.Buffer
	if _, err := EncryptStreamWithOptions(&ct, bytes.NewReader(plain), key, StreamOptions{
		Suite:     SuiteAES256GCM_HKDFSHA384,
		ChunkSize: DefaultChunkSize,
	}); err != nil {
		b.Fatal(err)
	}
	encoded := ct.Bytes()
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rs, err := NewDecryptReadSeeker(bytes.NewReader(encoded), key, benchPayloadSize)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, rs); err != nil {
			b.Fatal(err)
		}
	}
}
