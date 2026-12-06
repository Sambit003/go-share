package crypto

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func TestPQCRecipientEnvelopeRoundTrips(t *testing.T) {
	algs := []KEMAlgorithm{
		KEM_MLKEM1024,
		KEM_X25519MLKEM768,
		KEM_P384MLKEM1024,
	}

	for _, alg := range algs {
		t.Run(string(alg), func(t *testing.T) {
			kp, err := GenerateRecipientKeyPair(alg)
			if err != nil {
				t.Fatalf("GenerateRecipientKeyPair(%s): %v", alg, err)
			}
			if err := ValidateRecipientPublicKey(alg, kp.EncapsulationKey); err != nil {
				t.Fatalf("ValidateRecipientPublicKey(%s): %v", alg, err)
			}
			fp := PublicKeyFingerprintSHA384(kp.EncapsulationKey)
			if len(fp) != 96 {
				t.Fatalf("expected 96-hex-char SHA-384 fingerprint, got len=%d", len(fp))
			}

			dek := make([]byte, 32)
			if _, err := rand.Read(dek); err != nil {
				t.Fatalf("rand.Read: %v", err)
			}
			aad := BuildRecipientEnvelopeAAD("file-123", "user-456", alg)

			wrapped, err := EncapsulateDEK(alg, kp.EncapsulationKey, dek, aad)
			if err != nil {
				t.Fatalf("EncapsulateDEK(%s): %v", alg, err)
			}

			got, err := DecapsulateDEK(kp.DecapsulationKey, wrapped, aad)
			if err != nil {
				t.Fatalf("DecapsulateDEK(%s): %v", alg, err)
			}
			if !bytes.Equal(got, dek) {
				t.Fatalf("DEK mismatch for %s", alg)
			}

			// Wrong recipient private key MUST fail authentication
			otherKP, err := GenerateRecipientKeyPair(alg)
			if err != nil {
				t.Fatalf("GenerateRecipientKeyPair(other): %v", err)
			}
			if _, err := DecapsulateDEK(otherKP.DecapsulationKey, wrapped, aad); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("expected ErrAuthentication with wrong private key, got %v", err)
			}

			// Swapped AAD (different file ID or recipient ID) MUST fail authentication
			wrongAAD := BuildRecipientEnvelopeAAD("file-999", "user-456", alg)
			if _, err := DecapsulateDEK(kp.DecapsulationKey, wrapped, wrongAAD); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("expected ErrAuthentication with swapped file AAD, got %v", err)
			}
			wrongRecipientAAD := BuildRecipientEnvelopeAAD("file-123", "user-789", alg)
			if _, err := DecapsulateDEK(kp.DecapsulationKey, wrapped, wrongRecipientAAD); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("expected ErrAuthentication with swapped recipient AAD, got %v", err)
			}

			// Tampered encapsulated ciphertext MUST fail authentication
			tamperedEncap := *wrapped
			tamperedEncap.Encap = append([]byte(nil), wrapped.Encap...)
			tamperedEncap.Encap[len(tamperedEncap.Encap)/2] ^= 0xFF
			if _, err := DecapsulateDEK(kp.DecapsulationKey, &tamperedEncap, aad); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("expected ErrAuthentication on tampered encap, got %v", err)
			}

			// Tampered AEAD ciphertext MUST fail authentication
			tamperedCT := *wrapped
			tamperedCT.Ciphertext = append([]byte(nil), wrapped.Ciphertext...)
			tamperedCT.Ciphertext[0] ^= 0x01
			if _, err := DecapsulateDEK(kp.DecapsulationKey, &tamperedCT, aad); !errors.Is(err, ErrAuthentication) {
				t.Fatalf("expected ErrAuthentication on tampered ciphertext, got %v", err)
			}
		})
	}
}

func TestPQCRecipientKeyValidationErrors(t *testing.T) {
	if _, err := ParseKEMAlgorithm("rsa-2048"); err == nil {
		t.Fatal("expected error for unsupported KEM algorithm")
	}
	if err := ValidateRecipientPublicKey(KEM_MLKEM1024, nil); err == nil {
		t.Fatal("expected error for empty public key")
	}
	if err := ValidateRecipientPublicKey(KEM_MLKEM1024, []byte("not-a-valid-mlkem1024-key")); err == nil {
		t.Fatal("expected error for malformed ML-KEM-1024 public key")
	}
	kp, err := GenerateRecipientKeyPair(KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair: %v", err)
	}
	if _, err := EncapsulateDEK(KEM_MLKEM1024, kp.EncapsulationKey, []byte("short-dek"), nil); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("expected ErrInvalidKey for short DEK, got %v", err)
	}
}
