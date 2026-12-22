package crypto

import (
	"bytes"
	"crypto/rand"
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
