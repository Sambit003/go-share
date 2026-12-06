package crypto

import (
	"bytes"
	"path/filepath"
	"testing"
)

func TestMLDSASignVerifyAndContextSeparation(t *testing.T) {
	for _, alg := range []SignAlgorithm{SignMLDSA87, SignMLDSA65} {
		t.Run(string(alg), func(t *testing.T) {
			signer, err := GenerateMLDSASigner(alg)
			if err != nil {
				t.Fatalf("GenerateMLDSASigner(%s): %v", alg, err)
			}
			if signer.Algorithm() != alg || len(signer.KeyID()) != 16 || len(signer.PublicKeyBytes()) == 0 {
				t.Fatalf("unexpected signer metadata: alg=%s kid=%q pubLen=%d", signer.Algorithm(), signer.KeyID(), len(signer.PublicKeyBytes()))
			}

			msg := []byte("post-quantum authenticated payload for go-share")
			sig, err := signer.Sign(ContextJWT, msg)
			if err != nil {
				t.Fatalf("Sign: %v", err)
			}
			if !signer.Verify(ContextJWT, msg, sig) {
				t.Fatal("Verify failed on valid signature")
			}
			if err := VerifyMLDSA(alg, signer.PublicKeyBytes(), ContextJWT, msg, sig); err != nil {
				t.Fatalf("VerifyMLDSA failed: %v", err)
			}

			// Context-string mismatch MUST fail (FIPS 204 domain separation)
			if signer.Verify(ContextManifest, msg, sig) {
				t.Fatal("expected Verify to reject mismatched FIPS 204 context string")
			}
			if err := VerifyMLDSA(alg, signer.PublicKeyBytes(), ContextRelease, msg, sig); err == nil {
				t.Fatal("expected VerifyMLDSA to reject mismatched context string")
			}

			// Single bit-flip in signature MUST fail
			flipped := append([]byte(nil), sig...)
			flipped[len(flipped)/2] ^= 0x01
			if signer.Verify(ContextJWT, msg, flipped) {
				t.Fatal("expected Verify to reject bit-flipped signature")
			}

			// Modified message MUST fail
			tamperedMsg := append([]byte(nil), msg...)
			tamperedMsg[0] ^= 0xFF
			if signer.Verify(ContextJWT, tamperedMsg, sig) {
				t.Fatal("expected Verify to reject tampered message")
			}
		})
	}
}

func TestMLDSASeedPersistenceAcrossReload(t *testing.T) {
	keyPath := filepath.Join(t.TempDir(), "certs", "signing-mldsa87.key")

	s1, err := LoadOrCreateMLDSASigner(keyPath, SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner (create): %v", err)
	}
	msg := []byte("manifest-payload-v1")
	sig, err := s1.Sign(ContextManifest, msg)
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	s2, err := LoadOrCreateMLDSASigner(keyPath, SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner (reload): %v", err)
	}
	if s1.KeyID() != s2.KeyID() || !bytes.Equal(s1.PublicKeyBytes(), s2.PublicKeyBytes()) {
		t.Fatalf("reloaded key mismatch: kid1=%s kid2=%s", s1.KeyID(), s2.KeyID())
	}
	if !s2.Verify(ContextManifest, msg, sig) {
		t.Fatal("reloaded signer failed to verify signature created before reload")
	}
}

func TestFileManifestSignAndVerify(t *testing.T) {
	signer, err := GenerateMLDSASigner(SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	m := FileManifest{
		Version:        1,
		FileID:         "11111111-2222-3333-4444-555555555555",
		Name:           "design-spec.pdf",
		Size:           1048576,
		SHA256:         "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		SHA384:         "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
		EncryptionMode: "managed",
		SignedAt:       "2026-12-06T12:00:00Z",
	}
	if err := SignFileManifest(signer, &m); err != nil {
		t.Fatalf("SignFileManifest: %v", err)
	}
	if m.KeyID != signer.KeyID() || m.Algorithm != string(SignMLDSA87) || m.Signature == "" {
		t.Fatalf("unexpected signed manifest fields: %+v", m)
	}

	if err := VerifyFileManifest(m, signer.PublicKeyBytes()); err != nil {
		t.Fatalf("VerifyFileManifest failed on valid manifest: %v", err)
	}

	// Tampering any field MUST fail verification
	tampered := m
	tampered.Size++
	if err := VerifyFileManifest(tampered, signer.PublicKeyBytes()); err == nil {
		t.Fatal("expected VerifyFileManifest to reject tampered size")
	}

	tamperedHash := m
	tamperedHash.SHA384 = "cccc" + m.SHA384[4:]
	if err := VerifyFileManifest(tamperedHash, signer.PublicKeyBytes()); err == nil {
		t.Fatal("expected VerifyFileManifest to reject tampered SHA-384")
	}
}
