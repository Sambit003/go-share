package auth

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
)

func TestTokenManagerLifecycle(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	if _, err := NewTokenManager([]byte("too-short"), "go-share", time.Minute, time.Hour); err == nil {
		t.Fatal("expected error for short secret")
	}

	tm, err := NewTokenManager(secret, "go-share", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	now := time.Date(2026, 12, 5, 12, 0, 0, 0, time.UTC)
	tm.SetClock(func() time.Time { return now })

	pair, err := tm.IssuePair("user-123", "alice@example.com")
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}

	claims, err := tm.Verify(pair.AccessToken, TokenTypeAccess)
	if err != nil {
		t.Fatalf("Verify access: %v", err)
	}
	if claims.Subject != "user-123" || claims.Email != "alice@example.com" {
		t.Fatalf("unexpected claims: %+v", claims)
	}

	// Token type isolation: refresh token must NOT validate as access token
	if _, err := tm.Verify(pair.RefreshToken, TokenTypeAccess); err == nil {
		t.Fatal("refresh token should be rejected as access token")
	}
	if _, err := tm.Verify(pair.AccessToken, TokenTypeRefresh); err == nil {
		t.Fatal("access token should be rejected as refresh token")
	}

	// Tampered payload rejected
	parts := strings.Split(pair.AccessToken, ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"admin","iss":"go-share","typ":"access","exp":9999999999}`))
	if _, err := tm.Verify(strings.Join(parts, "."), TokenTypeAccess); err == nil {
		t.Fatal("tampered JWT must be rejected")
	}

	// alg=none attack rejected
	noneHdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","typ":"JWT"}`))
	if _, err := tm.Verify(noneHdr+"."+parts[1]+".", TokenTypeAccess); err == nil {
		t.Fatal("alg=none JWT must be rejected")
	}

	// Expiry enforced
	tm.SetClock(func() time.Time { return now.Add(16 * time.Minute) })
	if _, err := tm.Verify(pair.AccessToken, TokenTypeAccess); err == nil {
		t.Fatal("expired access token must be rejected")
	}
	if _, err := tm.Verify(pair.RefreshToken, TokenTypeRefresh); err != nil {
		t.Fatalf("refresh token should still be valid: %v", err)
	}
}

func TestTokenManagerHS384AndMLDSA87WithRotation(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Date(2026, 12, 6, 14, 0, 0, 0, time.UTC)

	// 1. HS384 token issuance & verification
	hs384TM, err := NewTokenManagerWithOptions(TokenManagerOptions{
		Algorithm:  AlgHS384,
		Secret:     secret,
		Issuer:     "go-share",
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTokenManagerWithOptions(HS384): %v", err)
	}
	hs384TM.SetClock(func() time.Time { return now })
	hs384Pair, err := hs384TM.IssuePair("u-1", "alice@lan.local")
	if err != nil {
		t.Fatalf("HS384 IssuePair: %v", err)
	}
	if _, err := hs384TM.Verify(hs384Pair.AccessToken, TokenTypeAccess); err != nil {
		t.Fatalf("HS384 Verify failed: %v", err)
	}

	// 2. MLDSA87 token issuance, verification, and algorithm-confusion rejection
	signer1, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner 1: %v", err)
	}
	mldsaTM1, err := NewTokenManagerWithOptions(TokenManagerOptions{
		Algorithm:  AlgMLDSA87,
		Signer:     signer1,
		Issuer:     "go-share",
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTokenManagerWithOptions(MLDSA87): %v", err)
	}
	mldsaTM1.SetClock(func() time.Time { return now })

	pqPair, err := mldsaTM1.IssuePair("u-pqc", "pqc@lan.local")
	if err != nil {
		t.Fatalf("MLDSA87 IssuePair: %v", err)
	}
	claims, err := mldsaTM1.Verify(pqPair.AccessToken, TokenTypeAccess)
	if err != nil || claims.Subject != "u-pqc" {
		t.Fatalf("MLDSA87 Verify failed: claims=%+v err=%v", claims, err)
	}

	// Cross-algorithm confusion MUST be rejected both ways
	if _, err := mldsaTM1.Verify(hs384Pair.AccessToken, TokenTypeAccess); err == nil {
		t.Fatal("MLDSA87 verifier must reject HS384 token")
	}
	if _, err := hs384TM.Verify(pqPair.AccessToken, TokenTypeAccess); err == nil {
		t.Fatal("HS384 verifier must reject MLDSA87 token")
	}

	// 3. Zero-downtime key rotation: signer2 active, signer1 retained in VerifyKeys
	signer2, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner 2: %v", err)
	}
	mldsaTM2, err := NewTokenManagerWithOptions(TokenManagerOptions{
		Algorithm:  AlgMLDSA87,
		Signer:     signer2,
		VerifyKeys: []crypto.Signer{signer1},
		Issuer:     "go-share",
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTokenManagerWithOptions(rotated): %v", err)
	}
	mldsaTM2.SetClock(func() time.Time { return now })

	if _, err := mldsaTM2.Verify(pqPair.AccessToken, TokenTypeAccess); err != nil {
		t.Fatalf("rotated verifier should accept token signed by previous key via VerifyKeys: %v", err)
	}
	pqPair2, err := mldsaTM2.IssuePair("u-pqc2", "pqc2@lan.local")
	if err != nil {
		t.Fatalf("rotated IssuePair: %v", err)
	}
	if _, err := mldsaTM2.Verify(pqPair2.AccessToken, TokenTypeAccess); err != nil {
		t.Fatalf("rotated verifier failed on new key token: %v", err)
	}
	if _, err := mldsaTM1.Verify(pqPair2.AccessToken, TokenTypeAccess); err == nil {
		t.Fatal("old verifier without signer2 must reject token signed by signer2")
	}
}
