package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func TestMobileClaimLoopbackOnlyEnforcementCookiesBurnAndNoSudo(t *testing.T) {
	mem := memory.NewStore()
	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	envelope, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x33}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("s"), 32), "go-share-local-claim-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	pqcSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "sign.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}
	auditLogPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := audit.Open(auditLogPath, pqcSigner, "node-local-claim")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	mobileQR := service.NewMobileQRService()

	reg, err := authSvc.Register(context.Background(), service.RegisterInput{
		Email:    "owner@local.test",
		Password: "VeryStrongPassword!123",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Intentionally configure 192.168.1.0/24 as TrustedProxies to prove that even a
	// trusted proxy setting X-Forwarded-For: 127.0.0.1 CANNOT bypass direct RemoteAddr
	// loopback enforcement on LoopbackOnly handoffs.
	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		MobileQR:       mobileQR,
		AuditLog:       auditLog,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.168.1.0/24")},
		LANOnly:        true,
	})

	doClaim := func(remoteAddr, token string, spoofXFF bool) *httptest.ResponseRecorder {
		t.Helper()
		body, _ := json.Marshal(map[string]string{
			"token":       token,
			"device_id":   "local-browser-1",
			"device_name": "Local Browser",
			"platform":    "linux",
		})
		req := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/mobile-claim", bytes.NewReader(body))
		req.RemoteAddr = remoteAddr
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GoShare-Client", "web")
		if spoofXFF {
			req.Header.Set("X-Forwarded-For", "127.0.0.1")
			req.Header.Set("X-Real-IP", "127.0.0.1")
		}
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		return rec
	}

	// 1. Mint LoopbackOnly local claim (30s default TTL).
	claim1, err := mobileQR.CreateLocalClaim(reg.User.ID, 0)
	if err != nil {
		t.Fatalf("CreateLocalClaim: %v", err)
	}
	if !claim1.LoopbackOnly {
		t.Fatal("expected LoopbackOnly=true")
	}

	// 2. Non-loopback RemoteAddr MUST be rejected with 401 unauthorized, even with spoofed X-Forwarded-For: 127.0.0.1!
	recRemote := doClaim("192.168.1.50:54321", claim1.Token, true)
	if recRemote.Code != http.StatusUnauthorized {
		t.Fatalf("non-loopback RemoteAddr with spoofed XFF status = %d, want 401 (body=%s)", recRemote.Code, recRemote.Body.String())
	}
	if strings.Contains(recRemote.Body.String(), "access_token") {
		t.Fatalf("SECURITY FAILURE: rejected non-loopback claim minted tokens: %s", recRemote.Body.String())
	}
	if len(recRemote.Result().Cookies()) != 0 {
		t.Fatalf("SECURITY FAILURE: rejected non-loopback claim set cookies: %+v", recRemote.Result().Cookies())
	}

	// 2b. M1: Same-host reverse proxy / tunnel forwarding (RemoteAddr=127.0.0.1 + X-Forwarded-For/X-Real-IP/Forwarded)
	//     MUST also be rejected with 401 unauthorized (both with TrustedProxies=127.0.0.1/32 and without).
	for _, hdr := range [][2]string{
		{"X-Forwarded-For", "203.0.113.9"},
		{"X-Real-IP", "203.0.113.9"},
		{"Forwarded", "for=203.0.113.9"},
	} {
		proxyBody, _ := json.Marshal(map[string]any{
			"token":       claim1.Token,
			"device_id":   "proxy-dev-1",
			"device_name": "Proxied",
			"platform":    "linux",
		})
		proxyReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/mobile-claim", bytes.NewReader(proxyBody))
		proxyReq.RemoteAddr = "127.0.0.1:54321"
		proxyReq.Header.Set("Content-Type", "application/json")
		proxyReq.Header.Set("X-GoShare-Client", "web")
		proxyReq.Header.Set(hdr[0], hdr[1])
		proxyRec := httptest.NewRecorder()
		handler.ServeHTTP(proxyRec, proxyReq)
		if proxyRec.Code != http.StatusUnauthorized {
			t.Fatalf("M1 proxy %s=%s status = %d, want 401 (body=%s)", hdr[0], hdr[1], proxyRec.Code, proxyRec.Body.String())
		}
		if strings.Contains(proxyRec.Body.String(), "access_token") || len(proxyRec.Result().Cookies()) != 0 {
			t.Fatalf("SECURITY FAILURE: proxied loopback claim (%s) minted tokens or cookies", hdr[0])
		}
	}

	// Also verify with TrustedProxies=127.0.0.1/32 explicitly enabled (AllowedCIDRs: nil so request reaches mobileClaim directly).
	trustedProxyHandler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		MobileQR:       mobileQR,
		AuditLog:       auditLog,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		TrustedProxies: []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")},
		LANOnly:        false,
	})
	{
		proxyBody, _ := json.Marshal(map[string]any{
			"token":       claim1.Token,
			"device_id":   "proxy-dev-2",
			"device_name": "Proxied",
			"platform":    "linux",
		})
		proxyReq := httptest.NewRequest(http.MethodPost, "http://127.0.0.1:8080/api/v1/auth/mobile-claim", bytes.NewReader(proxyBody))
		proxyReq.RemoteAddr = "127.0.0.1:54321"
		proxyReq.Header.Set("Content-Type", "application/json")
		proxyReq.Header.Set("X-GoShare-Client", "web")
		proxyReq.Header.Set("X-Forwarded-For", "203.0.113.9")
		proxyRec := httptest.NewRecorder()
		trustedProxyHandler.ServeHTTP(proxyRec, proxyReq)
		if proxyRec.Code != http.StatusUnauthorized {
			t.Fatalf("M1 trusted-proxy XFF status = %d, want 401 (body=%s)", proxyRec.Code, proxyRec.Body.String())
		}
		if strings.Contains(proxyRec.Body.String(), "access_token") || len(proxyRec.Result().Cookies()) != 0 {
			t.Fatal("SECURITY FAILURE: trusted-proxy XFF loopback claim minted tokens or cookies")
		}
	}

	// 3. Direct IPv4 loopback RemoteAddr (127.0.0.1) succeeds, sets HttpOnly; SameSite=Strict refresh cookie,
	//    and returns an access token without sudo privileges.
	recLoopback := doClaim("127.0.0.1:54321", claim1.Token, false)
	if recLoopback.Code != http.StatusOK {
		t.Fatalf("127.0.0.1 claim status = %d, want 200 (body=%s)", recLoopback.Code, recLoopback.Body.String())
	}
	var out1 map[string]any
	if err := json.Unmarshal(recLoopback.Body.Bytes(), &out1); err != nil {
		t.Fatalf("decode claim1 response: %v", err)
	}
	accessTok, _ := out1["access_token"].(string)
	if accessTok == "" {
		t.Fatalf("expected non-empty access_token in response: %+v", out1)
	}
	if _, hasSudo := out1["sudo_token"]; hasSudo {
		t.Fatalf("SECURITY FAILURE: local web claim must NEVER return sudo_token: %+v", out1)
	}

	foundRefreshCookie := false
	for _, c := range recLoopback.Result().Cookies() {
		if strings.HasPrefix(c.Name, "goshare_refresh") {
			foundRefreshCookie = true
			if !c.HttpOnly {
				t.Fatalf("SECURITY FAILURE: refresh cookie %q must be HttpOnly", c.Name)
			}
			if c.SameSite != http.SameSiteStrictMode {
				t.Fatalf("SECURITY FAILURE: refresh cookie %q SameSite = %v, want SameSiteStrictMode", c.Name, c.SameSite)
			}
		}
	}
	if !foundRefreshCookie {
		t.Fatalf("expected HttpOnly; SameSite=Strict refresh cookie, got %+v", recLoopback.Result().Cookies())
	}

	// 4. Token is burned atomically on first use -> immediate replay from 127.0.0.1 fails with 401.
	recReplay := doClaim("127.0.0.1:54321", claim1.Token, false)
	if recReplay.Code != http.StatusUnauthorized {
		t.Fatalf("replay of burned local claim status = %d, want 401 (body=%s)", recReplay.Code, recReplay.Body.String())
	}

	// 5. Direct IPv6 loopback RemoteAddr ([::1]) also succeeds on a fresh local claim.
	claim2, err := mobileQR.CreateLocalClaim(reg.User.ID, 0)
	if err != nil {
		t.Fatalf("CreateLocalClaim #2: %v", err)
	}
	recIPv6 := doClaim("[::1]:54321", claim2.Token, false)
	if recIPv6.Code != http.StatusOK {
		t.Fatalf("[::1] claim status = %d, want 200 (body=%s)", recIPv6.Code, recIPv6.Body.String())
	}

	// 6. Minted access token works for normal authenticated requests (/api/v1/auth/me),
	//    but is REJECTED by requireSudo (DELETE /api/v1/files/trash) with or without X-GoShare-Sudo.
	meReq := httptest.NewRequest(http.MethodGet, "http://127.0.0.1:8080/api/v1/auth/me", nil)
	meReq.RemoteAddr = "127.0.0.1:54321"
	meReq.Header.Set("Authorization", "Bearer "+accessTok)
	meRec := httptest.NewRecorder()
	handler.ServeHTTP(meRec, meReq)
	if meRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/auth/me with claimed access token status = %d, want 200", meRec.Code)
	}

	sudoReq1 := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/api/v1/files/trash", nil)
	sudoReq1.RemoteAddr = "127.0.0.1:54321"
	sudoReq1.Header.Set("Authorization", "Bearer "+accessTok)
	sudoRec1 := httptest.NewRecorder()
	handler.ServeHTTP(sudoRec1, sudoReq1)
	if sudoRec1.Code != http.StatusForbidden {
		t.Fatalf("DELETE /api/v1/files/trash without sudo status = %d, want 403", sudoRec1.Code)
	}

	sudoReq2 := httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8080/api/v1/files/trash", nil)
	sudoReq2.RemoteAddr = "127.0.0.1:54321"
	sudoReq2.Header.Set("Authorization", "Bearer "+accessTok)
	sudoReq2.Header.Set("X-GoShare-Sudo", accessTok) // Attempting to reuse access token as sudo token MUST fail.
	sudoRec2 := httptest.NewRecorder()
	handler.ServeHTTP(sudoRec2, sudoReq2)
	if sudoRec2.Code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: DELETE /api/v1/files/trash with access token in X-GoShare-Sudo status = %d, want 403", sudoRec2.Code)
	}

	// 7. Regular mobile QR handoff (LoopbackOnly=false) still works from non-loopback LAN IPs.
	qrHandoff, err := mobileQR.Create(reg.User.ID, service.DefaultMobileQRTTL)
	if err != nil {
		t.Fatalf("Create regular QR: %v", err)
	}
	recLAN := doClaim("192.168.1.77:51000", qrHandoff.Token, false)
	if recLAN.Code != http.StatusOK {
		t.Fatalf("regular mobile QR from LAN status = %d, want 200 (body=%s)", recLAN.Code, recLAN.Body.String())
	}
}
