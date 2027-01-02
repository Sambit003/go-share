package crypto

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"strings"
	"testing"
)

func TestStreamEncryptDecryptRoundTrip(t *testing.T) {
	key, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}

	cases := []struct {
		name      string
		size      int
		chunkSize int
	}{
		{"empty", 0, MinChunkSize},
		{"one_byte", 1, MinChunkSize},
		{"exact_one_chunk", MinChunkSize, MinChunkSize},
		{"exact_two_chunks", 2 * MinChunkSize, MinChunkSize},
		{"multi_chunk_unaligned", 3*MinChunkSize + 137, MinChunkSize},
		{"large_default_chunk", 200*1024 + 511, DefaultChunkSize},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plain := make([]byte, tc.size)
			if tc.size > 0 {
				if _, err := rand.Read(plain); err != nil {
					t.Fatalf("rand.Read: %v", err)
				}
			}

			var encrypted bytes.Buffer
			n, err := EncryptStream(&encrypted, bytes.NewReader(plain), key, tc.chunkSize)
			if err != nil {
				t.Fatalf("EncryptStream: %v", err)
			}
			if n != int64(tc.size) {
				t.Fatalf("expected %d plaintext bytes, got %d", tc.size, n)
			}

			// Verify ciphertext differs from plaintext for non-empty inputs
			if tc.size > 32 && bytes.Contains(encrypted.Bytes(), plain[:32]) {
				t.Fatal("ciphertext unexpectedly contains plaintext prefix")
			}

			dr, err := NewDecryptReader(bytes.NewReader(encrypted.Bytes()), key)
			if err != nil {
				t.Fatalf("NewDecryptReader: %v", err)
			}
			decrypted, err := io.ReadAll(dr)
			if err != nil {
				t.Fatalf("ReadAll decrypted: %v", err)
			}
			if !bytes.Equal(plain, decrypted) {
				t.Fatalf("decrypted content mismatch: got %d bytes, want %d bytes", len(decrypted), len(plain))
			}
		})
	}
}

func TestStreamTamperAndAttackResistance(t *testing.T) {
	key, _ := GenerateDEK()
	wrongKey, _ := GenerateDEK()

	plain := bytes.Repeat([]byte("go-share-security-test-payload-"), 200) // > 6 KiB (multiple 1 KiB chunks)
	var buf bytes.Buffer
	if _, err := EncryptStream(&buf, bytes.NewReader(plain), key, MinChunkSize); err != nil {
		t.Fatalf("EncryptStream: %v", err)
	}
	valid := buf.Bytes()

	t.Run("wrong_key", func(t *testing.T) {
		dr, err := NewDecryptReader(bytes.NewReader(valid), wrongKey)
		if err != nil {
			t.Fatalf("NewDecryptReader: %v", err)
		}
		_, err = io.ReadAll(dr)
		if !errors.Is(err, ErrAuthentication) {
			t.Fatalf("expected ErrAuthentication, got %v", err)
		}
	})

	t.Run("header_bit_flip", func(t *testing.T) {
		tampered := append([]byte(nil), valid...)
		tampered[20] ^= 0x01 // flip bit in salt
		dr, err := NewDecryptReader(bytes.NewReader(tampered), key)
		if err != nil {
			t.Fatalf("NewDecryptReader: %v", err)
		}
		if _, err := io.ReadAll(dr); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("expected ErrAuthentication on salt flip, got %v", err)
		}
	})

	t.Run("ciphertext_bit_flip", func(t *testing.T) {
		tampered := append([]byte(nil), valid...)
		tampered[len(tampered)-10] ^= 0x80
		dr, err := NewDecryptReader(bytes.NewReader(tampered), key)
		if err != nil {
			t.Fatalf("NewDecryptReader: %v", err)
		}
		if _, err := io.ReadAll(dr); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("expected ErrAuthentication on ciphertext flip, got %v", err)
		}
	})

	t.Run("chunk_reordering_rejected", func(t *testing.T) {
		// Swap chunk 0 and chunk 1 frames (both are full MinChunkSize + 16B tag)
		frameLen := frameHeaderSize + MinChunkSize + 16
		if len(valid) < streamHeaderV2Size+2*frameLen {
			t.Fatal("test ciphertext unexpectedly short")
		}
		tampered := append([]byte(nil), valid...)
		c0Start := streamHeaderV2Size
		c1Start := streamHeaderV2Size + frameLen
		c0 := append([]byte(nil), tampered[c0Start:c1Start]...)
		c1 := append([]byte(nil), tampered[c1Start:c1Start+frameLen]...)
		copy(tampered[c0Start:c1Start], c1)
		copy(tampered[c1Start:c1Start+frameLen], c0)

		dr, err := NewDecryptReader(bytes.NewReader(tampered), key)
		if err != nil {
			t.Fatalf("NewDecryptReader: %v", err)
		}
		if _, err := io.ReadAll(dr); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("expected ErrAuthentication on chunk swap, got %v", err)
		}
	})

	t.Run("truncated_before_final_chunk", func(t *testing.T) {
		frameLen := frameHeaderSize + MinChunkSize + 16
		truncated := append([]byte(nil), valid[:streamHeaderV2Size+frameLen]...)
		dr, err := NewDecryptReader(bytes.NewReader(truncated), key)
		if err != nil {
			t.Fatalf("NewDecryptReader: %v", err)
		}
		if _, err := io.ReadAll(dr); !errors.Is(err, ErrCorruptStream) {
			t.Fatalf("expected ErrCorruptStream on truncated stream, got %v", err)
		}
	})

	t.Run("trailing_bytes_after_final_chunk", func(t *testing.T) {
		appended := append(append([]byte(nil), valid...), 0x42)
		dr, err := NewDecryptReader(bytes.NewReader(appended), key)
		if err != nil {
			t.Fatalf("NewDecryptReader: %v", err)
		}
		if _, err := io.ReadAll(dr); !errors.Is(err, ErrCorruptStream) {
			t.Fatalf("expected ErrCorruptStream on trailing bytes, got %v", err)
		}
	})

	t.Run("invalid_chunk_size_header", func(t *testing.T) {
		tampered := append([]byte(nil), valid...)
		binary.BigEndian.PutUint32(tampered[8:12], 10) // below MinChunkSize in v2 header
		if _, err := NewDecryptReader(bytes.NewReader(tampered), key); !errors.Is(err, ErrCorruptStream) {
			t.Fatalf("expected ErrCorruptStream, got %v", err)
		}
	})

	t.Run("suite_downgrade_tamper_rejected", func(t *testing.T) {
		tampered := append([]byte(nil), valid...)
		tampered[5] = byte(SuiteAES256GCM_HKDFSHA512) // mutate suite byte from SHA384 -> SHA512
		dr, err := NewDecryptReader(bytes.NewReader(tampered), key)
		if err != nil {
			t.Fatalf("NewDecryptReader: %v", err)
		}
		if _, err := io.ReadAll(dr); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("expected ErrAuthentication on suite tamper, got %v", err)
		}
	})
}

func TestStreamV1AndV2InteroperabilityAndRFC5869(t *testing.T) {
	// RFC 5869 Test Case 1 (HKDF-SHA256)
	ikm, _ := hex.DecodeString("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
	salt, _ := hex.DecodeString("000102030405060708090a0b0c")
	info, _ := hex.DecodeString("f0f1f2f3f4f5f6f7f8f9")
	prk := HKDFExtract(ikm, salt)
	if hex.EncodeToString(prk) != "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5" {
		t.Fatalf("RFC 5869 PRK mismatch: %x", prk)
	}
	okm, err := HKDFExpand(prk, info, 42)
	if err != nil {
		t.Fatalf("HKDFExpand: %v", err)
	}
	if hex.EncodeToString(okm) != "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865" {
		t.Fatalf("RFC 5869 OKM mismatch: %x", okm)
	}

	// HKDF-SHA384 & HKDF-SHA512 determinism and distinct outputs
	prk384 := HKDFExtractHash(sha512.New384, ikm, salt)
	okm384, err := HKDFExpandHash(sha512.New384, prk384, info, 32)
	if err != nil || len(okm384) != 32 {
		t.Fatalf("HKDF-SHA384 failed: len=%d err=%v", len(okm384), err)
	}
	prk512 := HKDFExtractHash(sha512.New, ikm, salt)
	okm512, err := HKDFExpandHash(sha512.New, prk512, info, 32)
	if err != nil || len(okm512) != 32 || bytes.Equal(okm384, okm512) {
		t.Fatalf("HKDF-SHA512 failed: len=%d err=%v", len(okm512), err)
	}

	// Verify GSHR v1 (SHA256) and v2 (SHA384 / SHA512) all decrypt seamlessly via NewDecryptReader
	key, _ := GenerateDEK()
	plain := bytes.Repeat([]byte("cnsa2-quantum-safe-stream-"), 150)
	suites := []struct {
		suite   SuiteID
		wantVer byte
	}{
		{SuiteAES256GCM_HKDFSHA256, streamVersionV1},
		{SuiteAES256GCM_HKDFSHA384, streamVersionV2},
		{SuiteAES256GCM_HKDFSHA512, streamVersionV2},
	}
	for _, tc := range suites {
		var enc bytes.Buffer
		if _, err := EncryptStreamWithOptions(&enc, bytes.NewReader(plain), key, StreamOptions{
			Suite:     tc.suite,
			ChunkSize: MinChunkSize,
		}); err != nil {
			t.Fatalf("EncryptStreamWithOptions(%s): %v", tc.suite, err)
		}
		if enc.Bytes()[4] != tc.wantVer {
			t.Fatalf("suite %s: got header version %d, want %d", tc.suite, enc.Bytes()[4], tc.wantVer)
		}
		dr, err := NewDecryptReader(bytes.NewReader(enc.Bytes()), key)
		if err != nil {
			t.Fatalf("NewDecryptReader(%s): %v", tc.suite, err)
		}
		got, err := io.ReadAll(dr)
		if err != nil || !bytes.Equal(got, plain) {
			t.Fatalf("round-trip mismatch for %s: err=%v", tc.suite, err)
		}
	}
}

func TestSecurityProfileAndPosture(t *testing.T) {
	p, err := ParseSecurityProfile("cnsa2")
	if err != nil || p != ProfileCNSA2 {
		t.Fatalf("ParseSecurityProfile(cnsa2): got=%q err=%v", p, err)
	}
	if _, err := ParseSecurityProfile("invalid"); err == nil {
		t.Fatal("expected error for invalid PQC_PROFILE")
	}
	posture := BuildPosture(ProfileCNSA2, "sha512", true)
	if posture.StreamFormat != "GSHR-v2" || posture.HashAlgorithm != "SHA512" || len(posture.PreferredTLSGroups) != 1 || posture.PreferredTLSGroups[0] != "SecP384r1MLKEM1024" {
		t.Fatalf("unexpected CNSA2 posture: %+v", posture)
	}
}

func TestEnvelopeManagedAndPassphrase(t *testing.T) {
	masterKey, _ := GenerateDEK()
	otherMasterKey, _ := GenerateDEK()
	dek, _ := GenerateDEK()
	aad := []byte("file-id-123")

	env, err := NewEnvelopeCipher(masterKey, 2000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}

	wrapped, err := env.WrapManaged(dek, aad)
	if err != nil {
		t.Fatalf("WrapManaged: %v", err)
	}
	unwrapped, err := env.UnwrapManaged(wrapped, aad)
	if err != nil {
		t.Fatalf("UnwrapManaged: %v", err)
	}
	if !bytes.Equal(dek, unwrapped) {
		t.Fatal("unwrapped managed DEK mismatch")
	}
	if _, err := env.UnwrapManaged(wrapped, []byte("wrong-file-id")); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on wrong AAD, got %v", err)
	}
	otherEnv, _ := NewEnvelopeCipher(otherMasterKey, 2000)
	if _, err := otherEnv.UnwrapManaged(wrapped, aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on wrong master key, got %v", err)
	}

	// Passphrase envelope
	pWrapped, err := env.WrapWithPassphrase(dek, "correct-horse-battery-staple", aad)
	if err != nil {
		t.Fatalf("WrapWithPassphrase: %v", err)
	}
	pUnwrapped, err := env.UnwrapWithPassphrase(pWrapped, "correct-horse-battery-staple", aad)
	if err != nil {
		t.Fatalf("UnwrapWithPassphrase: %v", err)
	}
	if !bytes.Equal(dek, pUnwrapped) {
		t.Fatal("unwrapped passphrase DEK mismatch")
	}
	if _, err := env.UnwrapWithPassphrase(pWrapped, "wrong-passphrase", aad); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on wrong passphrase, got %v", err)
	}
	if _, err := env.UnwrapWithPassphrase(pWrapped, "correct-horse-battery-staple", []byte("wrong-aad")); !errors.Is(err, ErrAuthentication) {
		t.Fatalf("expected ErrAuthentication on wrong passphrase AAD, got %v", err)
	}
}

func TestPasswordHasher(t *testing.T) {
	hasher := NewPasswordHasher(2000)
	h1, err := hasher.Hash("SuperSecret!123")
	if err != nil {
		t.Fatalf("Hash: %v", err)
	}
	h2, err := hasher.Hash("SuperSecret!123")
	if err != nil {
		t.Fatalf("Hash 2: %v", err)
	}
	if h1 == h2 {
		t.Fatal("expected unique salts per hash")
	}
	if !strings.HasPrefix(h1, "$pbkdf2-sha512$") {
		t.Fatalf("expected default pbkdf2-sha512 hash, got %s", h1)
	}
	if hasher.NeedsRehash(h1) {
		t.Fatal("fresh pbkdf2-sha512 hash should not need rehash")
	}
	if !hasher.Verify(h1, "SuperSecret!123") {
		t.Fatal("expected valid password to verify")
	}
	if hasher.Verify(h1, "WrongPassword") {
		t.Fatal("expected wrong password to fail verification")
	}

	// Legacy PBKDF2-SHA256 hashes must still verify cleanly and flag NeedsRehash
	legacy, err := hasher.HashSHA256("LegacyPass!99")
	if err != nil || !strings.HasPrefix(legacy, "$pbkdf2-sha256$") {
		t.Fatalf("HashSHA256: %q err=%v", legacy, err)
	}
	if !hasher.Verify(legacy, "LegacyPass!99") {
		t.Fatal("expected legacy pbkdf2-sha256 hash to verify")
	}
	if !hasher.NeedsRehash(legacy) {
		t.Fatal("expected legacy pbkdf2-sha256 hash to report NeedsRehash=true")
	}
	if hasher.Verify("malformed-hash", "SuperSecret!123") {
		t.Fatal("expected malformed hash to fail verification")
	}
}

func TestPassphraseWrapIterations(t *testing.T) {
	dek, err := GenerateDEK()
	if err != nil {
		t.Fatal(err)
	}
	aad := []byte("file-id")

	current, err := NewEnvelopeCipher(nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	wrapped, err := current.WrapWithPassphrase(dek, "correct horse battery", aad)
	if err != nil {
		t.Fatal(err)
	}
	if got := binary.BigEndian.Uint32(wrapped[1:5]); got != DefaultPBKDF2SHA256Iterations {
		t.Fatalf("new wraps use %d PBKDF2-HMAC-SHA256 iterations, want %d", got, DefaultPBKDF2SHA256Iterations)
	}

	// Files locked by v0.3.1 and earlier carry 210,000 iterations and must keep opening.
	older, err := NewEnvelopeCipher(nil, 210_000)
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := older.WrapWithPassphrase(dek, "correct horse battery", aad)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := current.UnwrapWithPassphrase(legacy, "correct horse battery", aad)
	if err != nil || !bytes.Equal(opened, dek) {
		t.Fatalf("legacy wrap no longer opens: %v", err)
	}
}

type failAfterReader struct {
	data  []byte
	limit int
	read  int
	err   error
}

func (r *failAfterReader) Read(p []byte) (int, error) {
	if r.read >= r.limit {
		return 0, r.err
	}
	rem := r.limit - r.read
	if len(p) > rem {
		p = p[:rem]
	}
	n := copy(p, r.data[r.read:])
	r.read += n
	return n, nil
}

type failAfterWriter struct {
	limit   int
	written int
	err     error
}

func (w *failAfterWriter) Write(p []byte) (int, error) {
	if w.written >= w.limit {
		return 0, w.err
	}
	rem := w.limit - w.written
	if len(p) > rem {
		w.written += rem
		return rem, w.err
	}
	w.written += len(p)
	return len(p), nil
}

// assertSameWireStructure verifies two GSHR blobs have identical header version/suite/chunkSize
// and identical per-frame lengths and finality flags.
func assertSameWireStructure(t *testing.T, a, b []byte) {
	t.Helper()
	if len(a) != len(b) {
		t.Fatalf("ciphertext length mismatch: got %d, want %d", len(a), len(b))
	}
	if len(a) < streamHeaderV1Size {
		t.Fatalf("ciphertext too short: %d", len(a))
	}
	if !bytes.Equal(a[0:5], b[0:5]) {
		t.Fatalf("magic/version mismatch: %x vs %x", a[0:5], b[0:5])
	}
	hdrLen := streamHeaderV1Size
	if a[4] == streamVersionV2 {
		hdrLen = streamHeaderV2Size
		if !bytes.Equal(a[5:12], b[5:12]) {
			t.Fatalf("v2 header metadata mismatch: %x vs %x", a[5:12], b[5:12])
		}
	} else if !bytes.Equal(a[5:10], b[5:10]) {
		t.Fatalf("v1 header metadata mismatch: %x vs %x", a[5:10], b[5:10])
	}

	off := hdrLen
	frameIdx := 0
	for off < len(a) {
		if off+frameHeaderSize > len(a) {
			t.Fatalf("truncated frame %d header", frameIdx)
		}
		if !bytes.Equal(a[off:off+frameHeaderSize], b[off:off+frameHeaderSize]) {
			t.Fatalf("frame %d header mismatch: %x vs %x", frameIdx, a[off:off+frameHeaderSize], b[off:off+frameHeaderSize])
		}
		ctLen := int(binary.BigEndian.Uint32(a[off : off+4]))
		off += frameHeaderSize + ctLen
		frameIdx++
	}
	if off != len(a) {
		t.Fatalf("frame walk ended at %d != len %d", off, len(a))
	}
}

func TestEncryptWriterWireCompatibilityAndEdgeCases(t *testing.T) {
	key, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}

	suites := []SuiteID{
		SuiteAES256GCM_HKDFSHA256,
		SuiteAES256GCM_HKDFSHA384,
		SuiteAES256GCM_HKDFSHA512,
	}
	chunkSizes := []int{MinChunkSize, DefaultChunkSize, HighThroughputChunkSize}

	for _, suite := range suites {
		for _, cs := range chunkSizes {
			sizes := []int{0, 1, cs - 1, cs, cs + 1, 2 * cs}
			if cs <= DefaultChunkSize {
				sizes = append(sizes, 3*cs+137)
			}
			for _, sz := range sizes {
				plain := make([]byte, sz)
				if sz > 0 {
					_, _ = rand.Read(plain)
				}

				opts := StreamOptions{Suite: suite, ChunkSize: cs}
				var refBuf bytes.Buffer
				refN, err := EncryptStreamWithOptions(&refBuf, bytes.NewReader(plain), key, opts)
				if err != nil || refN != int64(sz) {
					t.Fatalf("EncryptStreamWithOptions(suite=%s cs=%d sz=%d): n=%d err=%v", suite, cs, sz, refN, err)
				}

				// Write via EncryptWriter using mixed small, unaligned, and multi-chunk writes.
				var ewBuf bytes.Buffer
				ew, err := NewEncryptWriter(&ewBuf, key, opts)
				if err != nil {
					t.Fatalf("NewEncryptWriter: %v", err)
				}
				stepPattern := []int{7, 13, cs + 29, 0, cs*2 + 5, 1, cs}
				pos := 0
				for i := 0; pos < len(plain); i++ {
					step := stepPattern[i%len(stepPattern)]
					if pos+step > len(plain) {
						step = len(plain) - pos
					}
					n, err := ew.Write(plain[pos : pos+step])
					if err != nil || n != step {
						t.Fatalf("Write(step=%d): n=%d err=%v", step, n, err)
					}
					pos += n
				}
				if err := ew.Close(); err != nil {
					t.Fatalf("Close: %v", err)
				}
				// Idempotent Close
				if err := ew.Close(); err != nil {
					t.Fatalf("second Close: %v", err)
				}
				if _, err := ew.Write([]byte("after-close")); err == nil {
					t.Fatal("expected Write after Close to fail")
				}
				if ew.BytesWritten() != int64(sz) {
					t.Fatalf("BytesWritten=%d want %d", ew.BytesWritten(), sz)
				}
				if ew.CiphertextWritten() != int64(ewBuf.Len()) {
					t.Fatalf("CiphertextWritten=%d want %d", ew.CiphertextWritten(), ewBuf.Len())
				}

				assertSameWireStructure(t, ewBuf.Bytes(), refBuf.Bytes())

				// Decrypt with NewDecryptReader
				dr, err := NewDecryptReader(bytes.NewReader(ewBuf.Bytes()), key)
				if err != nil {
					t.Fatalf("NewDecryptReader: %v", err)
				}
				got, err := io.ReadAll(dr)
				if err != nil || !bytes.Equal(got, plain) {
					t.Fatalf("DecryptReader mismatch(suite=%s cs=%d sz=%d): err=%v len=%d", suite, cs, sz, err, len(got))
				}

				// Decrypt with NewDecryptReadSeeker
				rs, err := NewDecryptReadSeeker(bytes.NewReader(ewBuf.Bytes()), key, int64(sz))
				if err != nil {
					t.Fatalf("NewDecryptReadSeeker: %v", err)
				}
				gotSeek, err := io.ReadAll(rs)
				if err != nil || !bytes.Equal(gotSeek, plain) {
					t.Fatalf("DecryptReadSeeker mismatch(suite=%s cs=%d sz=%d): err=%v len=%d", suite, cs, sz, err, len(gotSeek))
				}
			}
		}
	}

	// Validation & write error propagation
	if _, err := NewEncryptWriter(nil, key, StreamOptions{}); err == nil {
		t.Fatal("expected error for nil dst")
	}
	if _, err := NewEncryptWriter(io.Discard, []byte("short"), StreamOptions{}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey, got %v", err)
	}

	sentinel := errors.New("disk full")
	fw := &failAfterWriter{limit: 100, err: sentinel}
	ew, err := NewEncryptWriter(fw, key, StreamOptions{ChunkSize: MinChunkSize})
	if err != nil {
		t.Fatalf("NewEncryptWriter(fw): %v", err)
	}
	_, _ = ew.Write(make([]byte, 400*1024)) // exceed 256 KiB bufio buffer to trigger underlying write error
	if closeErr := ew.Close(); !errors.Is(closeErr, sentinel) {
		t.Fatalf("expected sentinel write error, got %v", closeErr)
	}
}

func TestEncryptStreamWithHashesRoundTripAndErrors(t *testing.T) {
	key, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}

	cases := []struct {
		name      string
		suite     SuiteID
		chunkSize int
		size      int
	}{
		{"empty_v2_64k", SuiteAES256GCM_HKDFSHA384, DefaultChunkSize, 0},
		{"small_v1_1k", SuiteAES256GCM_HKDFSHA256, MinChunkSize, 37},
		{"exact_1_chunk_1k", SuiteAES256GCM_HKDFSHA384, MinChunkSize, MinChunkSize},
		{"exact_2_chunks_1k", SuiteAES256GCM_HKDFSHA512, MinChunkSize, 2 * MinChunkSize},
		{"multi_chunk_1k", SuiteAES256GCM_HKDFSHA384, MinChunkSize, 7*MinChunkSize + 333},
		{"single_large_chunk_1m", SuiteAES256GCM_HKDFSHA384, HighThroughputChunkSize, 200*1024 + 19},
		{"multi_chunk_64k", SuiteAES256GCM_HKDFSHA384, DefaultChunkSize, 5*DefaultChunkSize + 1234},
		{"exact_2_chunks_1m", SuiteAES256GCM_HKDFSHA384, HighThroughputChunkSize, 2 * HighThroughputChunkSize},
		{"multi_chunk_1m", SuiteAES256GCM_HKDFSHA384, HighThroughputChunkSize, 2*HighThroughputChunkSize + 511},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			plain := make([]byte, tc.size)
			if tc.size > 0 {
				_, _ = rand.Read(plain)
			}
			want256Sum := sha256.Sum256(plain)
			want384Sum := sha512.Sum384(plain)
			want256 := hex.EncodeToString(want256Sum[:])
			want384 := hex.EncodeToString(want384Sum[:])

			opts := StreamOptions{Suite: tc.suite, ChunkSize: tc.chunkSize}
			var enc bytes.Buffer
			n, got256, got384, err := EncryptStreamWithHashes(&enc, bytes.NewReader(plain), key, opts)
			if err != nil {
				t.Fatalf("EncryptStreamWithHashes: %v", err)
			}
			if n != int64(tc.size) {
				t.Fatalf("written=%d want %d", n, tc.size)
			}
			if got256 != want256 {
				t.Fatalf("sha256 mismatch: got %s want %s", got256, want256)
			}
			if got384 != want384 {
				t.Fatalf("sha384 mismatch: got %s want %s", got384, want384)
			}

			// Verify wire structure matches EncryptStreamWithOptions
			var ref bytes.Buffer
			if _, err := EncryptStreamWithOptions(&ref, bytes.NewReader(plain), key, opts); err != nil {
				t.Fatalf("EncryptStreamWithOptions: %v", err)
			}
			assertSameWireStructure(t, enc.Bytes(), ref.Bytes())

			// Verify DecryptReader (including WriteTo path via io.Copy)
			dr, err := NewDecryptReader(bytes.NewReader(enc.Bytes()), key)
			if err != nil {
				t.Fatalf("NewDecryptReader: %v", err)
			}
			var decBuf bytes.Buffer
			if _, err := io.Copy(&decBuf, dr); err != nil {
				t.Fatalf("io.Copy(DecryptReader): %v", err)
			}
			if !bytes.Equal(decBuf.Bytes(), plain) {
				t.Fatalf("DecryptReader payload mismatch")
			}

			// Verify DecryptReadSeeker
			rs, err := NewDecryptReadSeeker(bytes.NewReader(enc.Bytes()), key, int64(tc.size))
			if err != nil {
				t.Fatalf("NewDecryptReadSeeker: %v", err)
			}
			decSeek, err := io.ReadAll(rs)
			if err != nil || !bytes.Equal(decSeek, plain) {
				t.Fatalf("DecryptReadSeeker payload mismatch: err=%v", err)
			}
		})
	}

	t.Run("mid_stream_read_error", func(t *testing.T) {
		sentinel := errors.New("read exploded")
		src := &failAfterReader{data: make([]byte, 10*MinChunkSize), limit: 3*MinChunkSize + 17, err: sentinel}
		_, _, _, err := EncryptStreamWithHashes(io.Discard, src, key, StreamOptions{ChunkSize: MinChunkSize})
		if !errors.Is(err, sentinel) {
			t.Fatalf("expected sentinel read error, got %v", err)
		}
	})

	t.Run("mid_stream_write_error", func(t *testing.T) {
		sentinel := errors.New("write exploded")
		fw := &failAfterWriter{limit: 128, err: sentinel}
		_, _, _, err := EncryptStreamWithHashes(fw, bytes.NewReader(make([]byte, 512*1024)), key, StreamOptions{ChunkSize: DefaultChunkSize})
		if !errors.Is(err, sentinel) {
			t.Fatalf("expected sentinel write error, got %v", err)
		}
	})
}

type simultaneousEOFReader struct {
	data []byte
	pos  int
}

func (r *simultaneousEOFReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	if r.pos >= len(r.data) {
		return n, io.EOF
	}
	return n, nil
}

func TestH1_UnexpectedEOFRejectedInEncryptStreams(t *testing.T) {
	key, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}

	const truncatedSize = (1 << 20) + (512 << 10) // 1.5 MiB
	plain := make([]byte, 2<<20)
	if _, err := rand.Read(plain); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	// Test both 1 MiB (multi-chunk: 1 MiB + 0.5 MiB + ErrUnexpectedEOF)
	// and 2 MiB (single-chunk slot0: 1.5 MiB + ErrUnexpectedEOF).
	for _, chunkSize := range []int{HighThroughputChunkSize, 2 << 20, DefaultChunkSize} {
		opts := StreamOptions{Suite: SuiteAES256GCM_HKDFSHA384, ChunkSize: chunkSize}

		var outOpts bytes.Buffer
		src1 := &failAfterReader{data: plain, limit: truncatedSize, err: io.ErrUnexpectedEOF}
		_, err := EncryptStreamWithOptions(&outOpts, src1, key, opts)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("EncryptStreamWithOptions(cs=%d) expected io.ErrUnexpectedEOF, got %v", chunkSize, err)
		}
		if outOpts.Len() > 0 {
			dr, derr := NewDecryptReader(bytes.NewReader(outOpts.Bytes()), key)
			if derr == nil {
				if _, rerr := io.ReadAll(dr); rerr == nil {
					t.Fatalf("SECURITY FAILURE: partial stream from EncryptStreamWithOptions(cs=%d) authenticated as complete", chunkSize)
				}
			}
		}

		var outHash bytes.Buffer
		src2 := &failAfterReader{data: plain, limit: truncatedSize, err: io.ErrUnexpectedEOF}
		_, h256, h384, err := EncryptStreamWithHashes(&outHash, src2, key, opts)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("EncryptStreamWithHashes(cs=%d) expected io.ErrUnexpectedEOF, got %v", chunkSize, err)
		}
		if h256 != "" || h384 != "" {
			t.Fatalf("expected empty hashes on ErrUnexpectedEOF, got sha256=%q sha384=%q", h256, h384)
		}
		if outHash.Len() > 0 {
			dr, derr := NewDecryptReader(bytes.NewReader(outHash.Bytes()), key)
			if derr == nil {
				if _, rerr := io.ReadAll(dr); rerr == nil {
					t.Fatalf("SECURITY FAILURE: partial stream from EncryptStreamWithHashes(cs=%d) authenticated as complete", chunkSize)
				}
			}
		}
	}

	// Verify exact-chunk-boundary simultaneous (chunkSize, io.EOF) readers still produce
	// canonical GSHR wire framing readable by both NewDecryptReader and NewDecryptReadSeeker.
	exactPlain := plain[:HighThroughputChunkSize]
	opts := StreamOptions{Suite: SuiteAES256GCM_HKDFSHA384, ChunkSize: HighThroughputChunkSize}
	var enc1, enc2 bytes.Buffer
	if _, err := EncryptStreamWithOptions(&enc1, &simultaneousEOFReader{data: exactPlain}, key, opts); err != nil {
		t.Fatalf("EncryptStreamWithOptions(simultaneousEOF): %v", err)
	}
	if _, _, _, err := EncryptStreamWithHashes(&enc2, &simultaneousEOFReader{data: exactPlain}, key, opts); err != nil {
		t.Fatalf("EncryptStreamWithHashes(simultaneousEOF): %v", err)
	}
	assertSameWireStructure(t, enc1.Bytes(), enc2.Bytes())
	rs, err := NewDecryptReadSeeker(bytes.NewReader(enc2.Bytes()), key, int64(len(exactPlain)))
	if err != nil {
		t.Fatalf("NewDecryptReadSeeker(simultaneousEOF): %v", err)
	}
	got, err := io.ReadAll(rs)
	if err != nil || !bytes.Equal(got, exactPlain) {
		t.Fatalf("DecryptReadSeeker(simultaneousEOF) mismatch: err=%v len=%d", err, len(got))
	}
}

func assertAllZeroBytes(t *testing.T, label string, b []byte) {
	t.Helper()
	for i, v := range b {
		if v != 0 {
			t.Fatalf("%s not zeroed at byte %d: got 0x%02x", label, i, v)
		}
	}
}

func TestH2_PooledBuffersAndDecryptReadersScrubPlaintext(t *testing.T) {
	// 1. putPooledBuf zeroes full backing capacity across all pool tiers + oversized buffers.
	for _, sz := range []int{DefaultChunkSize, 200 << 10, HighThroughputChunkSize, 2 << 20} {
		bp := getPooledBuf(sz)
		full := (*bp)[:cap(*bp)]
		for i := range full {
			full[i] = 0xA5
		}
		// Slice shorter before returning to confirm putPooledBuf scrubs up to cap(*bp).
		*bp = (*bp)[:17]
		putPooledBuf(bp)
		assertAllZeroBytes(t, "putPooledBuf", full)
	}

	key, err := GenerateDEK()
	if err != nil {
		t.Fatalf("GenerateDEK: %v", err)
	}
	plain := bytes.Repeat([]byte("SECRET-ZERO-KNOWLEDGE-PLAINTEXT!"), 4096) // 128 KiB (2 x 64 KiB chunks)
	var ct bytes.Buffer
	if _, err := EncryptStreamWithOptions(&ct, bytes.NewReader(plain), key, StreamOptions{
		Suite:     SuiteAES256GCM_HKDFSHA384,
		ChunkSize: DefaultChunkSize,
	}); err != nil {
		t.Fatalf("EncryptStreamWithOptions: %v", err)
	}

	// 2. decryptStreamReader.Close() after partial Read scrubs pooled chunk buffer and rejects further reads.
	dr, err := NewDecryptReader(bytes.NewReader(ct.Bytes()), key)
	if err != nil {
		t.Fatalf("NewDecryptReader: %v", err)
	}
	dsr := dr.(*decryptStreamReader)
	backingRead := (*dsr.chunkBufPtr)[:cap(*dsr.chunkBufPtr)]

	prefix := make([]byte, 32)
	if _, err := io.ReadFull(dr, prefix); err != nil {
		t.Fatalf("partial Read: %v", err)
	}
	if !bytes.Equal(prefix, plain[:32]) {
		t.Fatal("partial Read plaintext mismatch")
	}
	if !bytes.Contains(backingRead, []byte("SECRET-ZERO-KNOWLEDGE-PLAINTEXT!")) {
		t.Fatal("expected decrypted plaintext in chunkBuf before Close")
	}
	if err := dsr.Close(); err != nil {
		t.Fatalf("decryptStreamReader.Close: %v", err)
	}
	if dsr.chunkBufPtr != nil || dsr.chunkBuf != nil || dsr.br != nil || dsr.buf != nil {
		t.Fatal("expected decryptStreamReader buffers released on Close")
	}
	assertAllZeroBytes(t, "decryptStreamReader.Close chunkBuf", backingRead)
	if _, err := dr.Read(prefix); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe after Close, got %v", err)
	}

	// 3. decryptStreamReader.WriteTo() scrubs and releases buffers immediately on downstream Write error.
	dr2, err := NewDecryptReader(bytes.NewReader(ct.Bytes()), key)
	if err != nil {
		t.Fatalf("NewDecryptReader 2: %v", err)
	}
	dsr2 := dr2.(*decryptStreamReader)
	backingWriteTo := (*dsr2.chunkBufPtr)[:cap(*dsr2.chunkBufPtr)]
	disconnectErr := errors.New("client disconnected mid-download")
	_, wErr := dsr2.WriteTo(&failAfterWriter{limit: 64, err: disconnectErr})
	if !errors.Is(wErr, disconnectErr) {
		t.Fatalf("expected disconnect error, got %v", wErr)
	}
	if dsr2.chunkBufPtr != nil || dsr2.chunkBuf != nil || dsr2.br != nil || dsr2.buf != nil {
		t.Fatal("expected decryptStreamReader buffers released on WriteTo error")
	}
	assertAllZeroBytes(t, "decryptStreamReader.WriteTo error chunkBuf", backingWriteTo)

	// 4. decryptReadSeeker.Close() zeroes plainBuf[:cap(plainBuf)], cipherBuf, nonce, and aad.
	rs, err := NewDecryptReadSeeker(bytes.NewReader(ct.Bytes()), key, int64(len(plain)))
	if err != nil {
		t.Fatalf("NewDecryptReadSeeker: %v", err)
	}
	drs := rs.(*decryptReadSeeker)
	plainBacking := drs.plainBuf[:cap(drs.plainBuf)]
	cipherBacking := drs.cipherBuf

	if _, err := io.ReadFull(rs, prefix); err != nil {
		t.Fatalf("decryptReadSeeker partial Read: %v", err)
	}
	if !bytes.Contains(plainBacking, []byte("SECRET-ZERO-KNOWLEDGE-PLAINTEXT!")) {
		t.Fatal("expected decrypted plaintext in plainBuf before Close")
	}
	if err := drs.Close(); err != nil {
		t.Fatalf("decryptReadSeeker.Close: %v", err)
	}
	assertAllZeroBytes(t, "decryptReadSeeker.Close plainBuf", plainBacking)
	assertAllZeroBytes(t, "decryptReadSeeker.Close cipherBuf", cipherBacking)
	assertAllZeroBytes(t, "decryptReadSeeker.Close nonce", drs.nonce[:])
	assertAllZeroBytes(t, "decryptReadSeeker.Close aad", drs.aad[:])
	if drs.cachedPlain != nil || drs.cachedChunkIdx != -1 {
		t.Fatal("expected decryptReadSeeker cache cleared on Close")
	}
	if _, err := rs.Read(prefix); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on Read after Close, got %v", err)
	}
	if _, err := rs.Seek(0, io.SeekStart); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe on Seek after Close, got %v", err)
	}
}

const benchPayloadSize = 16 << 20 // 16 MiB (matches baseline #277)

func makeBenchPayload(b *testing.B) ([]byte, []byte) {
	b.Helper()
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	plain := make([]byte, benchPayloadSize)
	_, _ = rand.Read(plain)
	return key, plain
}

func BenchmarkEncryptStream64K(b *testing.B) {
	key, plain := makeBenchPayload(b)
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := EncryptStreamWithOptions(io.Discard, bytes.NewReader(plain), key, StreamOptions{
			Suite:     SuiteAES256GCM_HKDFSHA384,
			ChunkSize: DefaultChunkSize,
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptStream1M(b *testing.B) {
	key, plain := makeBenchPayload(b)
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := EncryptStreamWithOptions(io.Discard, bytes.NewReader(plain), key, StreamOptions{
			Suite:     SuiteAES256GCM_HKDFSHA384,
			ChunkSize: HighThroughputChunkSize,
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptStream64KParallel(b *testing.B) {
	key, plain := makeBenchPayload(b)
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := EncryptStreamWithOptions(io.Discard, bytes.NewReader(plain), key, StreamOptions{
				Suite:     SuiteAES256GCM_HKDFSHA384,
				ChunkSize: DefaultChunkSize,
			}); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkEncryptWriter1M(b *testing.B) {
	key, plain := makeBenchPayload(b)
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		ew, err := NewEncryptWriter(io.Discard, key, StreamOptions{
			Suite:     SuiteAES256GCM_HKDFSHA384,
			ChunkSize: HighThroughputChunkSize,
		})
		if err != nil {
			b.Fatal(err)
		}
		if _, err := ew.Write(plain); err != nil {
			b.Fatal(err)
		}
		if err := ew.Close(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptStreamWithHashes64K(b *testing.B) {
	key, plain := makeBenchPayload(b)
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := EncryptStreamWithHashes(io.Discard, bytes.NewReader(plain), key, StreamOptions{
			Suite:     SuiteAES256GCM_HKDFSHA384,
			ChunkSize: DefaultChunkSize,
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncryptStreamWithHashes1M(b *testing.B) {
	key, plain := makeBenchPayload(b)
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, err := EncryptStreamWithHashes(io.Discard, bytes.NewReader(plain), key, StreamOptions{
			Suite:     SuiteAES256GCM_HKDFSHA384,
			ChunkSize: HighThroughputChunkSize,
		}); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecryptReader64K(b *testing.B) {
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
		dr, err := NewDecryptReader(bytes.NewReader(encoded), key)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, dr); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkDecryptReader1M(b *testing.B) {
	key, plain := makeBenchPayload(b)
	var ct bytes.Buffer
	if _, err := EncryptStreamWithOptions(&ct, bytes.NewReader(plain), key, StreamOptions{
		Suite:     SuiteAES256GCM_HKDFSHA384,
		ChunkSize: HighThroughputChunkSize,
	}); err != nil {
		b.Fatal(err)
	}
	encoded := ct.Bytes()
	b.SetBytes(benchPayloadSize)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		dr, err := NewDecryptReader(bytes.NewReader(encoded), key)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := io.Copy(io.Discard, dr); err != nil {
			b.Fatal(err)
		}
	}
}
