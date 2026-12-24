package service

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/domain"
)

func TestMobileQRServiceCreateClaimReplayExpiryAndCancel(t *testing.T) {
	svc := NewMobileQRService()
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	// 1. Default TTL is 90s; max TTL capped at 5m.
	h1, err := svc.Create("user-1", 0)
	if err != nil {
		t.Fatalf("Create default: %v", err)
	}
	if h1.HandoffID == "" || len(h1.Token) < 40 {
		t.Fatalf("unexpected handoff token: %+v", h1)
	}
	if gotTTL := h1.ExpiresAt.Sub(now); gotTTL != DefaultMobileQRTTL {
		t.Fatalf("default TTL = %v, want %v", gotTTL, DefaultMobileQRTTL)
	}

	hCap, err := svc.Create("user-1", 30*time.Minute)
	if err != nil {
		t.Fatalf("Create capped: %v", err)
	}
	if gotTTL := hCap.ExpiresAt.Sub(now); gotTTL != MaxMobileQRTTL {
		t.Fatalf("capped TTL = %v, want %v", gotTTL, MaxMobileQRTTL)
	}

	// 2. Onboarding 3m TTL preserved.
	hTrust, err := svc.Create("user-1", TrustOnboardingMobileQRTTL)
	if err != nil {
		t.Fatalf("Create trust TTL: %v", err)
	}
	if gotTTL := hTrust.ExpiresAt.Sub(now); gotTTL != TrustOnboardingMobileQRTTL {
		t.Fatalf("trust TTL = %v, want %v", gotTTL, TrustOnboardingMobileQRTTL)
	}

	// 3. First claim succeeds; second claim (replay) fails immediately!
	uid, hid, err := svc.Claim("192.168.1.25", h1.Token)
	if err != nil || uid != "user-1" || hid != h1.HandoffID {
		t.Fatalf("first Claim failed: uid=%q hid=%q err=%v", uid, hid, err)
	}
	if _, _, err := svc.Claim("192.168.1.25", h1.Token); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected replay Claim to fail with ErrInvalidToken, got %v", err)
	}

	// 4. Cancel enforces ownership and revokes unused handoff.
	if svc.Cancel("user-other", hCap.HandoffID) {
		t.Fatal("other user must not cancel user-1's handoff")
	}
	if !svc.Cancel("user-1", hCap.HandoffID) {
		t.Fatal("owner Cancel should succeed")
	}
	if svc.Cancel("user-1", hCap.HandoffID) {
		t.Fatal("second Cancel should return false")
	}
	if _, _, err := svc.Claim("192.168.1.26", hCap.Token); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected cancelled token to fail, got %v", err)
	}

	// 5. Expiry rejects token cleanly.
	now = now.Add(TrustOnboardingMobileQRTTL + time.Second)
	if _, _, err := svc.Claim("192.168.1.27", hTrust.Token); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected expired token to fail with ErrInvalidToken, got %v", err)
	}
}

func TestMobileQRServicePerIPRateLimiting(t *testing.T) {
	svc := NewMobileQRService()
	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	h, err := svc.Create("user-1", 3*time.Minute)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// 5 bad attempts from IP A -> ErrInvalidToken; 6th -> ErrRateLimited.
	for i := 1; i <= MobileQRMaxClaimAttemptsPerMin; i++ {
		if _, _, err := svc.Claim("192.168.1.99", "bad-token"); !errors.Is(err, domain.ErrInvalidToken) {
			t.Fatalf("attempt %d: expected ErrInvalidToken, got %v", i, err)
		}
	}
	if _, _, err := svc.Claim("192.168.1.99", h.Token); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected 6th attempt from locked IP to return ErrRateLimited, got %v", err)
	}

	// Different IP B is unaffected and can claim the valid token!
	uid, _, err := svc.Claim("192.168.1.100", h.Token)
	if err != nil || uid != "user-1" {
		t.Fatalf("independent IP claim failed: uid=%q err=%v", uid, err)
	}

	// After 1 minute window expires, IP A is unblocked.
	h2, err := svc.Create("user-1", 3*time.Minute)
	if err != nil {
		t.Fatalf("Create 2: %v", err)
	}
	now = now.Add(61 * time.Second)
	uid, _, err = svc.Claim("192.168.1.99", h2.Token)
	if err != nil || uid != "user-1" {
		t.Fatalf("expected IP A unblocked after 1m, got uid=%q err=%v", uid, err)
	}
}

func TestMobileQRServiceConcurrentSingleUseRace(t *testing.T) {
	svc := NewMobileQRService()
	h, err := svc.Create("user-race", DefaultMobileQRTTL)
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	const goroutines = 32
	start := make(chan struct{})
	var wins atomic.Int32
	var wg sync.WaitGroup

	for i := 0; i < goroutines; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			ip := "10.0.0." + string(rune('1'+(idx%9)))
			if uid, hid, err := svc.Claim(ip, h.Token); err == nil && uid == "user-race" && hid == h.HandoffID {
				wins.Add(1)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if got := wins.Load(); got != 1 {
		t.Fatalf("expected EXACTLY 1 concurrent Claim winner, got %d", got)
	}
}
