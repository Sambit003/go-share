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

func TestMobileQRServiceCreateLocalClaimTTLLoopbackAndSingleUse(t *testing.T) {
	svc := NewMobileQRService()
	now := time.Date(2027, 1, 2, 12, 0, 0, 0, time.UTC)
	svc.SetClock(func() time.Time { return now })

	// 1. Default TTL is 30s and LoopbackOnly is true.
	h1, err := svc.CreateLocalClaim("admin-1", 0)
	if err != nil {
		t.Fatalf("CreateLocalClaim default: %v", err)
	}
	if !h1.LoopbackOnly {
		t.Fatal("expected LoopbackOnly=true on CreateLocalClaim handoff")
	}
	if DefaultLocalClaimTTL != 30*time.Second {
		t.Fatalf("DefaultLocalClaimTTL = %v, want 30s", DefaultLocalClaimTTL)
	}
	if gotTTL := h1.ExpiresAt.Sub(now); gotTTL != DefaultLocalClaimTTL {
		t.Fatalf("CreateLocalClaim default TTL = %v, want %v", gotTTL, DefaultLocalClaimTTL)
	}

	// 2. Non-loopback peer (and default Claim) MUST fail closed without burning the handoff.
	if _, _, err := svc.Claim("127.0.0.1", h1.Token); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("Claim (no directLoopback) on LoopbackOnly token = %v, want ErrInvalidToken", err)
	}
	if _, _, _, err := svc.ClaimFromPeer("127.0.0.1", h1.Token, false); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("ClaimFromPeer(directLoopback=false) = %v, want ErrInvalidToken", err)
	}

	// 3. Direct loopback peer succeeds and burns atomically on first use.
	uid, hid, loopbackOnly, err := svc.ClaimFromPeer("127.0.0.1", h1.Token, true)
	if err != nil || uid != "admin-1" || hid != h1.HandoffID || !loopbackOnly {
		t.Fatalf("ClaimFromPeer(directLoopback=true) failed: uid=%q hid=%q loopback=%v err=%v", uid, hid, loopbackOnly, err)
	}
	if _, _, _, err := svc.ClaimFromPeer("127.0.0.1", h1.Token, true); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("replay ClaimFromPeer expected ErrInvalidToken, got %v", err)
	}

	// 4. Expiry after 30s rejects token cleanly even from direct loopback.
	hExp, err := svc.CreateLocalClaim("admin-1", 0)
	if err != nil {
		t.Fatalf("CreateLocalClaim expiry: %v", err)
	}
	now = now.Add(DefaultLocalClaimTTL)
	if _, _, _, err := svc.ClaimFromPeer("127.0.0.1", hExp.Token, true); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expired CreateLocalClaim expected ErrInvalidToken, got %v", err)
	}

	// 5. Regular Create handoffs remain redeemable from non-loopback LAN peers.
	hQR, err := svc.Create("admin-1", 0)
	if err != nil {
		t.Fatalf("Create regular QR: %v", err)
	}
	if hQR.LoopbackOnly {
		t.Fatal("regular Create handoff must have LoopbackOnly=false")
	}
	uid, _, loopbackOnly, err = svc.ClaimFromPeer("192.168.1.44", hQR.Token, false)
	if err != nil || uid != "admin-1" || loopbackOnly {
		t.Fatalf("regular QR ClaimFromPeer(false) failed: uid=%q loopback=%v err=%v", uid, loopbackOnly, err)
	}
}
