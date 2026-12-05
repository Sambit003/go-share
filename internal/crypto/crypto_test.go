package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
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
		if len(valid) < streamHeaderSize+2*frameLen {
			t.Fatal("test ciphertext unexpectedly short")
		}
		tampered := append([]byte(nil), valid...)
		c0Start := streamHeaderSize
		c1Start := streamHeaderSize + frameLen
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
		truncated := append([]byte(nil), valid[:streamHeaderSize+frameLen]...)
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
		binary.BigEndian.PutUint32(tampered[6:10], 10) // below MinChunkSize
		if _, err := NewDecryptReader(bytes.NewReader(tampered), key); !errors.Is(err, ErrCorruptStream) {
			t.Fatalf("expected ErrCorruptStream, got %v", err)
		}
	})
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
	if !hasher.Verify(h1, "SuperSecret!123") {
		t.Fatal("expected valid password to verify")
	}
	if hasher.Verify(h1, "WrongPassword") {
		t.Fatal("expected wrong password to fail verification")
	}
	if hasher.Verify("malformed-hash", "SuperSecret!123") {
		t.Fatal("expected malformed hash to fail verification")
	}
}
