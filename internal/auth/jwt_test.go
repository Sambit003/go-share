package auth

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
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

func TestTokenManagerRoleDeviceClaimsAndRevocation(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	tm, err := NewTokenManager(secret, "go-share", 15*time.Minute, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	tm.SetClock(func() time.Time { return now })

	// Role + DeviceID stamped into both access & refresh tokens
	pair, err := tm.IssuePairForDevice("u-admin", "admin@lan.local", domain.RoleAdmin, "dev-iphone-1")
	if err != nil {
		t.Fatalf("IssuePairForDevice: %v", err)
	}
	accClaims, err := tm.Parse(pair.AccessToken, TokenTypeAccess)
	if err != nil {
		t.Fatalf("Parse access: %v", err)
	}
	if accClaims.Role != domain.RoleAdmin || accClaims.DeviceID != "dev-iphone-1" {
		t.Fatalf("unexpected access claims: %+v", accClaims)
	}
	refClaims, err := tm.Verify(pair.RefreshToken, TokenTypeRefresh)
	if err != nil {
		t.Fatalf("Verify refresh: %v", err)
	}
	if refClaims.Role != domain.RoleAdmin || refClaims.DeviceID != "dev-iphone-1" {
		t.Fatalf("unexpected refresh claims: %+v", refClaims)
	}

	// Second device & non-device tokens stay independent
	otherPair, err := tm.IssuePairForDevice("u-admin", "admin@lan.local", domain.RoleAdmin, "dev-laptop-2")
	if err != nil {
		t.Fatalf("IssuePairForDevice other: %v", err)
	}
	plainPair, err := tm.IssuePair("u-admin", "admin@lan.local", domain.RoleAdmin)
	if err != nil {
		t.Fatalf("IssuePair plain: %v", err)
	}

	// Revoking dev-iphone-1 immediately invalidates BOTH its 15m access JWT and 7d refresh JWT
	tm.RevokeDevice("dev-iphone-1")
	if !tm.IsDeviceRevoked("dev-iphone-1") {
		t.Fatal("expected IsDeviceRevoked(dev-iphone-1) == true")
	}
	if _, err := tm.Verify(pair.AccessToken, TokenTypeAccess); !errors.Is(err, domain.ErrInvalidToken) || !errors.Is(err, domain.ErrRevoked) {
		t.Fatalf("expected revoked access token to fail with ErrInvalidToken+ErrRevoked, got %v", err)
	}
	if _, err := tm.Verify(pair.RefreshToken, TokenTypeRefresh); !errors.Is(err, domain.ErrInvalidToken) || !errors.Is(err, domain.ErrRevoked) {
		t.Fatalf("expected revoked refresh token to fail with ErrInvalidToken+ErrRevoked, got %v", err)
	}

	// Unrevoked device and device-less tokens remain valid
	if _, err := tm.Verify(otherPair.AccessToken, TokenTypeAccess); err != nil {
		t.Fatalf("unrelated device token should remain valid: %v", err)
	}
	if _, err := tm.Verify(plainPair.AccessToken, TokenTypeAccess); err != nil {
		t.Fatalf("device-less token should remain valid: %v", err)
	}

	// Revocation must outlive the full 7-day refresh TTL
	tm.SetClock(func() time.Time { return now.Add(7*24*time.Hour - time.Second) })
	if !tm.IsDeviceRevoked("dev-iphone-1") {
		t.Fatal("device revocation expired before refresh TTL elapsed")
	}
	if _, err := tm.Verify(pair.RefreshToken, TokenTypeRefresh); err == nil {
		t.Fatal("revoked refresh token must remain invalid throughout its entire refresh TTL")
	}

	// After revocation TTL elapses, revocation entry expires and can be pruned
	tm.SetClock(func() time.Time { return now.Add(7*24*time.Hour + 10*time.Minute) })
	if tm.IsDeviceRevoked("dev-iphone-1") {
		t.Fatal("expected revocation entry to expire after TTL")
	}
	tm.DeviceRevocationList().Prune()
	if got := tm.DeviceRevocationList().Count(); got != 0 {
		t.Fatalf("expected 0 active revocations after prune, got %d", got)
	}
}

func TestDeviceRevocationListConcurrency(t *testing.T) {
	list := NewDeviceRevocationList(time.Hour)
	var wg sync.WaitGroup
	for i := 0; i < 16; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			did := fmt.Sprintf("dev-%d", id)
			for j := 0; j < 50; j++ {
				list.Revoke(did, time.Hour)
				_ = list.IsRevoked(did)
				_ = list.Count()
				list.Prune()
			}
		}(i)
	}
	wg.Wait()
	if list.Count() != 16 {
		t.Fatalf("expected 16 revoked devices, got %d", list.Count())
	}
}

func TestScopedUserDeviceRevocationAndAtomicTokenIDConsumption(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Date(2026, 12, 24, 15, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(secret, "go-share", 15*time.Minute, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	tm.SetClock(func() time.Time { return now })

	// 1. F-03: Revoking (member, shared-dev) must NEVER revoke (admin, shared-dev).
	adminPair, err := tm.IssuePairForDevice("u-admin", "admin@lan.local", domain.RoleAdmin, "shared-dev")
	if err != nil {
		t.Fatalf("IssuePairForDevice admin: %v", err)
	}
	memberPair, err := tm.IssuePairForDevice("u-member", "member@lan.local", domain.RoleMember, "shared-dev")
	if err != nil {
		t.Fatalf("IssuePairForDevice member: %v", err)
	}

	tm.RevokeUserDevice("u-member", "shared-dev")
	if _, err := tm.Verify(memberPair.AccessToken, TokenTypeAccess); !errors.Is(err, domain.ErrRevoked) {
		t.Fatalf("expected member token revoked, got %v", err)
	}
	if _, err := tm.Verify(adminPair.AccessToken, TokenTypeAccess); err != nil {
		t.Fatalf("SECURITY FAILURE (F-03): member user-device revocation impacted admin token: %v", err)
	}

	// 2. F-08: Explicit jti revocation & atomic single-use ConsumeTokenID under concurrent race.
	claims, err := tm.Verify(adminPair.RefreshToken, TokenTypeRefresh)
	if err != nil {
		t.Fatalf("Verify admin refresh: %v", err)
	}
	var wins int
	var mu sync.Mutex
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if tm.ConsumeTokenID(claims.TokenID, time.Unix(claims.ExpiresAt, 0)) {
				mu.Lock()
				wins++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if wins != 1 {
		t.Fatalf("expected exactly 1 atomic ConsumeTokenID winner, got %d", wins)
	}
	if _, err := tm.Verify(adminPair.RefreshToken, TokenTypeRefresh); !errors.Is(err, domain.ErrRevoked) {
		t.Fatalf("expected consumed refresh jti to fail Verify with ErrRevoked, got %v", err)
	}
}

func TestM2_PairedSessionRevocationAndVerifyForRevocation(t *testing.T) {
	secret := []byte("0123456789abcdef0123456789abcdef")
	now := time.Date(2026, 12, 24, 18, 0, 0, 0, time.UTC)
	tm, err := NewTokenManager(secret, "go-share", 15*time.Minute, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	tm.SetClock(func() time.Time { return now })

	pair, err := tm.IssuePair("u-web", "web@lan.local", domain.RoleAdmin)
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}
	accClaims, err := tm.Verify(pair.AccessToken, TokenTypeAccess)
	if err != nil {
		t.Fatalf("Verify access: %v", err)
	}
	refClaims, err := tm.Verify(pair.RefreshToken, TokenTypeRefresh)
	if err != nil {
		t.Fatalf("Verify refresh: %v", err)
	}
	if accClaims.DeviceID != "" || refClaims.DeviceID != "" {
		t.Fatalf("expected web IssuePair DeviceID to remain empty, got acc=%q ref=%q", accClaims.DeviceID, refClaims.DeviceID)
	}
	if accClaims.SessionID == "" || accClaims.SessionID != refClaims.SessionID {
		t.Fatalf("expected paired access & refresh JWTs to share non-empty SessionID, got acc=%q ref=%q", accClaims.SessionID, refClaims.SessionID)
	}

	// IssuePairForSession preserves SessionID across refresh rotations while minting fresh JTIs.
	rotated, err := tm.IssuePairForSession("u-web", "web@lan.local", domain.RoleAdmin, "", refClaims.SessionID)
	if err != nil {
		t.Fatalf("IssuePairForSession: %v", err)
	}
	rotAcc, err := tm.Verify(rotated.AccessToken, TokenTypeAccess)
	if err != nil || rotAcc.SessionID != accClaims.SessionID || rotAcc.TokenID == accClaims.TokenID {
		t.Fatalf("unexpected rotated access claims: %+v err=%v", rotAcc, err)
	}

	// Revoking SessionID immediately invalidates BOTH access and refresh tokens across the session.
	tm.RevokeSession(accClaims.SessionID)
	if !tm.IsSessionRevoked(accClaims.SessionID) {
		t.Fatal("expected IsSessionRevoked == true")
	}
	for _, tok := range []struct {
		raw string
		typ string
	}{
		{pair.AccessToken, TokenTypeAccess},
		{pair.RefreshToken, TokenTypeRefresh},
		{rotated.AccessToken, TokenTypeAccess},
		{rotated.RefreshToken, TokenTypeRefresh},
	} {
		if _, err := tm.Verify(tok.raw, tok.typ); !errors.Is(err, domain.ErrInvalidToken) || !errors.Is(err, domain.ErrRevoked) {
			t.Fatalf("expected Verify(%s) to fail with ErrInvalidToken+ErrRevoked, got %v", tok.typ, err)
		}
	}

	// VerifyForRevocation must still authenticate cryptographically valid unexpired tokens so logout
	// can extract and revoke every individual JTI even after SessionID or DeviceID is revoked.
	revCheck, err := tm.VerifyForRevocation(pair.RefreshToken)
	if err != nil || revCheck.TokenID != refClaims.TokenID {
		t.Fatalf("VerifyForRevocation failed on revoked-session token: claims=%+v err=%v", revCheck, err)
	}
}
