package auth

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"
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
