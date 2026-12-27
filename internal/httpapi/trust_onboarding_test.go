package httpapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/qr"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/tlsutil"
)

func TestHTTPSRouterServesTrustAndMobileConfig(t *testing.T) {
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:  t.TempDir(),
		Hostnames: []string{"localhost", "goshare-test.local"},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	info := mgr.Info()

	h := NewHandler(Dependencies{
		TLSMode:     tlsutil.ModeAuto,
		CACertPEM:   mgr.CACertPEM(),
		TLSCertInfo: &info,
		NodeName:    "MOBILE-TEST",
	})

	// 1. GET /trust works on HTTPS router with strict CSP and safe relative portal link
	reqTrust := httptest.NewRequest(http.MethodGet, "https://192.168.0.129:8443/trust", nil)
	reqTrust.Host = "evil.example.com"
	reqTrust.TLS = &tls.ConnectionState{}
	recTrust := httptest.NewRecorder()
	h.ServeHTTP(recTrust, reqTrust)
	if recTrust.Code != http.StatusOK {
		t.Fatalf("expected 200 on HTTPS /trust, got %d", recTrust.Code)
	}
	if recTrust.Header().Get("Content-Security-Policy") != tlsutil.TrustPageCSP {
		t.Fatalf("unexpected CSP on /trust: %q", recTrust.Header().Get("Content-Security-Policy"))
	}
	body := recTrust.Body.String()
	if strings.Contains(body, "evil.example.com") {
		t.Fatal("Host header leaked into HTTPS /trust HTML")
	}
	if !strings.Contains(body, `href="/ca.crt"`) || !strings.Contains(body, `href="/ca.mobileconfig"`) || !strings.Contains(body, `href="/"`) {
		t.Fatal("expected /ca.crt, /ca.mobileconfig, and / links on HTTPS /trust page")
	}

	// 2. GET /ca.mobileconfig works on HTTPS router
	reqMC := httptest.NewRequest(http.MethodGet, "https://192.168.0.129:8443/ca.mobileconfig", nil)
	recMC := httptest.NewRecorder()
	h.ServeHTTP(recMC, reqMC)
	if recMC.Code != http.StatusOK || recMC.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("unexpected /ca.mobileconfig response: status=%d ct=%q", recMC.Code, recMC.Header().Get("Content-Type"))
	}
	if !strings.Contains(recMC.Body.String(), "com.apple.security.root") {
		t.Fatal("expected Apple root CA payload in /ca.mobileconfig")
	}

	// 2b. GET /ca.der serves DER-encoded Root CA on HTTPS router (Android/Windows)
	reqDER := httptest.NewRequest(http.MethodGet, "https://192.168.0.129:8443/ca.der", nil)
	recDER := httptest.NewRecorder()
	h.ServeHTTP(recDER, reqDER)
	if recDER.Code != http.StatusOK || recDER.Header().Get("Content-Type") != "application/pkix-cert" {
		t.Fatalf("unexpected /ca.der response: status=%d ct=%q", recDER.Code, recDER.Header().Get("Content-Type"))
	}
	if cd := recDER.Header().Get("Content-Disposition"); cd != `attachment; filename="go-share-ca.cer"` {
		t.Fatalf("unexpected Content-Disposition on /ca.der: %q", cd)
	}
	if cert, err := x509.ParseCertificate(recDER.Body.Bytes()); err != nil || !cert.IsCA {
		t.Fatalf("expected valid DER CA cert on HTTPS /ca.der, err=%v", err)
	}

	// 3. When TLS CA is not configured, /trust, /ca.der, and /ca.mobileconfig return 404
	hNoTLS := NewHandler(Dependencies{TLSMode: tlsutil.ModeOff})
	for _, p := range []string{"/trust", "/ca.der", "/ca.mobileconfig"} {
		rec404 := httptest.NewRecorder()
		hNoTLS.ServeHTTP(rec404, httptest.NewRequest(http.MethodGet, "http://localhost"+p, nil))
		if rec404.Code != http.StatusNotFound {
			t.Fatalf("expected 404 on %s when CA disabled, got %d", p, rec404.Code)
		}
	}
}

func TestShouldEmitHSTS(t *testing.T) {
	cases := []struct {
		host string
		want bool
	}{
		{"192.168.0.129:8443", false},
		{"127.0.0.1:8443", false},
		{"[::1]:8443", false},
		{"localhost:8443", false},
		{"goshare-sambit.local:8443", false},
		{"sub.localhost:8443", false},
		{"files.example.com:8443", true},
		{"share.company.org", true},
		{"", false},
	}
	for _, tc := range cases {
		if got := shouldEmitHSTS(tc.host); got != tc.want {
			t.Fatalf("shouldEmitHSTS(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}

	// Verify SecurityHeadersMiddleware omits HSTS for LAN IP / .local and sets it for public FQDN
	mw := SecurityHeadersMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	reqLAN := httptest.NewRequest(http.MethodGet, "https://goshare-box.local:8443/", nil)
	reqLAN.TLS = &tls.ConnectionState{}
	recLAN := httptest.NewRecorder()
	mw.ServeHTTP(recLAN, reqLAN)
	if hsts := recLAN.Header().Get("Strict-Transport-Security"); hsts != "" {
		t.Fatalf("expected no HSTS on .local host, got %q", hsts)
	}

	reqPub := httptest.NewRequest(http.MethodGet, "https://files.example.com/", nil)
	reqPub.TLS = &tls.ConnectionState{}
	recPub := httptest.NewRecorder()
	mw.ServeHTTP(recPub, reqPub)
	if hsts := recPub.Header().Get("Strict-Transport-Security"); !strings.Contains(hsts, "max-age=31536000") {
		t.Fatalf("expected HSTS on public FQDN, got %q", hsts)
	}
}

func TestTrustMDNSWiringSetupStatusAndMobileQR(t *testing.T) {
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:  t.TempDir(),
		Hostnames: []string{"localhost", "goshare-studio.local"},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	info := mgr.Info()

	mem := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("k"), 32), "go-share-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	regRes, err := authSvc.Register(context.Background(), service.RegisterInput{
		Email:    "owner@lan.local",
		Name:     "Owner",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	mdnsActive := true
	h := NewHandler(Dependencies{
		Tokens:           tokens,
		AuthService:      authSvc,
		MobileQR:         service.NewMobileQRService(),
		TLSMode:          tlsutil.ModeAuto,
		HTTPRedirectAddr: ":8080",
		CACertPEM:        mgr.CACertPEM(),
		TLSCertInfo:      &info,
		NodeName:         "STUDIO-MAC",
		ReachableURLs: []string{
			"https://192.168.1.50:8443",
			"https://goshare-studio.local:8443",
			"https://127.0.0.1:8443",
		},
		DiscoveryStatusProvider: func() mdns.DiscoveryStatus {
			return mdns.DiscoveryStatus{
				MDNSActive: mdnsActive,
				Backend:    "multicast",
				Hostname:   "goshare-studio.local",
			}
		},
	})

	// 1. GET /api/v1/health responds 200 OK (unauthenticated probe endpoint used by /trust).
	recHealth := httptest.NewRecorder()
	h.ServeHTTP(recHealth, httptest.NewRequest(http.MethodGet, "https://goshare-studio.local:8443/api/v1/health", nil))
	if recHealth.Code != http.StatusOK || !strings.Contains(recHealth.Body.String(), `"status":"ok"`) {
		t.Fatalf("expected 200 ok from /api/v1/health, got %d %q", recHealth.Code, recHealth.Body.String())
	}

	// 2. GET /trust wires advertised MDNSURL into data-mdns-url, calm note, and strict connect-src CSP.
	reqTrust := httptest.NewRequest(http.MethodGet, "https://192.168.1.50:8443/trust?next=//evil.example.com", nil)
	reqTrust.Host = "evil.example.com:8443"
	reqTrust.TLS = &tls.ConnectionState{}
	recTrust := httptest.NewRecorder()
	h.ServeHTTP(recTrust, reqTrust)
	if recTrust.Code != http.StatusOK {
		t.Fatalf("expected 200 on /trust, got %d", recTrust.Code)
	}
	wantCSP := tlsutil.BuildTrustPageCSP("/", "https://goshare-studio.local:8443")
	if gotCSP := recTrust.Header().Get("Content-Security-Policy"); gotCSP != wantCSP {
		t.Fatalf("unexpected /trust CSP:\ngot:  %q\nwant: %q", gotCSP, wantCSP)
	}
	trustBody := recTrust.Body.String()
	if !strings.Contains(trustBody, `data-mdns-url="https://goshare-studio.local:8443"`) {
		t.Fatal("expected advertised data-mdns-url on /trust")
	}
	if !strings.Contains(trustBody, `Permanent address: <code>goshare-studio.local</code>`) {
		t.Fatal("expected calm permanent address note on /trust")
	}
	if !strings.Contains(trustBody, `data-next=""`) || strings.Contains(trustBody, "evil.example.com") {
		t.Fatal("SECURITY FAILURE: spoofed Host or unsafe ?next= leaked into /trust HTML")
	}

	// 3. GET /api/v1/auth/setup-status includes mdns_url alongside trust_url when mDNS is active.
	recSetup := httptest.NewRecorder()
	reqSetup := httptest.NewRequest(http.MethodGet, "https://192.168.1.50:8443/api/v1/auth/setup-status", nil)
	reqSetup.Host = "evil.attacker.org:8443"
	reqSetup.TLS = &tls.ConnectionState{}
	h.ServeHTTP(recSetup, reqSetup)
	if recSetup.Code != http.StatusOK {
		t.Fatalf("setup-status expected 200, got %d", recSetup.Code)
	}
	var setupPayload map[string]any
	if err := json.NewDecoder(recSetup.Body).Decode(&setupPayload); err != nil {
		t.Fatalf("decode setup-status: %v", err)
	}
	if setupPayload["trust_url"] != "http://192.168.1.50:8080/trust" {
		t.Fatalf("unexpected trust_url: %v", setupPayload["trust_url"])
	}
	if setupPayload["mdns_url"] != "https://goshare-studio.local:8443" {
		t.Fatalf("unexpected mdns_url: %v", setupPayload["mdns_url"])
	}

	// 4. POST /api/v1/auth/mobile-qr keeps Smart IP default on trust_claim_url/trust_qr_svg,
	// returns mdns_url/mdns_trust_url/mdns_qr_svg from advertised mDNS, and NEVER reflects spoofed Host.
	for _, reqHost := range []string{"evil.attacker.org:8443", "goshare-studio.local:8443", "192.168.1.50:8443"} {
		reqQR := httptest.NewRequest(http.MethodPost, "https://"+reqHost+"/api/v1/auth/mobile-qr", strings.NewReader(`{"for_trust_onboarding":true}`))
		reqQR.Host = reqHost
		reqQR.TLS = &tls.ConnectionState{}
		reqQR.Header.Set("Authorization", "Bearer "+regRes.Tokens.AccessToken)
		reqQR.Header.Set("Content-Type", "application/json")
		recQR := httptest.NewRecorder()
		h.ServeHTTP(recQR, reqQR)
		if recQR.Code != http.StatusCreated {
			t.Fatalf("mobile-qr (host=%s) expected 201, got %d: %s", reqHost, recQR.Code, recQR.Body.String())
		}
		if strings.Contains(recQR.Body.String(), "evil.attacker.org") {
			t.Fatalf("SECURITY FAILURE: spoofed Host leaked into mobile-qr response: %s", recQR.Body.String())
		}
		var qrPayload map[string]any
		if err := json.NewDecoder(recQR.Body).Decode(&qrPayload); err != nil {
			t.Fatalf("decode mobile-qr: %v", err)
		}
		trustClaimURL, _ := qrPayload["trust_claim_url"].(string)
		claimURL, _ := qrPayload["claim_url"].(string)
		mdnsURL, _ := qrPayload["mdns_url"].(string)
		mdnsTrustURL, _ := qrPayload["mdns_trust_url"].(string)
		mdnsSVG, _ := qrPayload["mdns_qr_svg"].(string)
		mdnsTrustSVG, _ := qrPayload["mdns_trust_qr_svg"].(string)
		if !strings.HasPrefix(trustClaimURL, "http://192.168.1.50:8080/trust?next=mobile_login#t=") {
			t.Fatalf("host=%s: expected reliable LAN IP Smart trust_claim_url, got %q", reqHost, trustClaimURL)
		}
		if !strings.HasPrefix(claimURL, "https://192.168.1.50:8443/?mobile_login=1#t=") {
			t.Fatalf("host=%s: expected LAN IP claim_url, got %q", reqHost, claimURL)
		}
		if !strings.HasPrefix(mdnsURL, "https://goshare-studio.local:8443/?mobile_login=1#t=") {
			t.Fatalf("host=%s: expected advertised mdns_url, got %q", reqHost, mdnsURL)
		}
		if !strings.HasPrefix(mdnsTrustURL, "http://goshare-studio.local:8080/trust?next=mobile_login#t=") {
			t.Fatalf("host=%s: expected advertised mdns_trust_url, got %q", reqHost, mdnsTrustURL)
		}
		if !strings.Contains(mdnsSVG, "<svg") {
			t.Fatalf("host=%s: expected rendered mdns_qr_svg", reqHost)
		}
		if !strings.Contains(mdnsTrustSVG, "<svg") || mdnsTrustSVG == mdnsSVG {
			t.Fatalf("host=%s: expected distinct rendered mdns_trust_qr_svg for HTTP /trust onboarding", reqHost)
		}
		wantTrustSym, qErr := qr.Encode(mdnsTrustURL, qr.Medium)
		if qErr != nil {
			t.Fatalf("qr.Encode(mdnsTrustURL): %v", qErr)
		}
		if mdnsTrustSVG != wantTrustSym.RenderSVG(6, 3) {
			t.Fatalf("host=%s: mdns_trust_qr_svg did not encode mdns_trust_url", reqHost)
		}
		// Token in claim_url, trust_claim_url, mdns_url, and mdns_trust_url must match identically.
		tokIP := strings.SplitN(claimURL, "#t=", 2)[1]
		tokTrust := strings.SplitN(trustClaimURL, "#t=", 2)[1]
		tokMDNS := strings.SplitN(mdnsURL, "#t=", 2)[1]
		tokMDNSTrust := strings.SplitN(mdnsTrustURL, "#t=", 2)[1]
		if tokIP == "" || tokIP != tokTrust || tokIP != tokMDNS || tokIP != tokMDNSTrust {
			t.Fatalf("token mismatch across mobile-qr URLs")
		}

		// Verify token redeems cleanly on BOTH the .local origin and the LAN IP origin.
		claimHost := "goshare-studio.local:8443"
		if reqHost == "192.168.1.50:8443" {
			claimHost = "192.168.1.50:8443"
		}
		claimBody, _ := json.Marshal(map[string]string{
			"token":       tokMDNS,
			"device_id":   "phone-" + claimHost,
			"device_name": "Test Phone",
			"platform":    "ios",
		})
		reqClaim := httptest.NewRequest(http.MethodPost, "https://"+claimHost+"/api/v1/auth/mobile-claim", bytes.NewReader(claimBody))
		reqClaim.Host = claimHost
		reqClaim.TLS = &tls.ConnectionState{}
		reqClaim.Header.Set("Content-Type", "application/json")
		recClaim := httptest.NewRecorder()
		h.ServeHTTP(recClaim, reqClaim)
		if recClaim.Code != http.StatusOK {
			t.Fatalf("mobile-claim on %s failed (%d): %s", claimHost, recClaim.Code, recClaim.Body.String())
		}
	}

	// 5. When mDNS is inactive, setup-status returns empty mdns_url, mobile-qr omits mdns_* fields,
	// and /trust omits data-mdns-url and keeps CSP connect-src strictly to 'self'.
	mdnsActive = false
	recSetupOff := httptest.NewRecorder()
	h.ServeHTTP(recSetupOff, httptest.NewRequest(http.MethodGet, "https://192.168.1.50:8443/api/v1/auth/setup-status", nil))
	var setupOff map[string]any
	_ = json.NewDecoder(recSetupOff.Body).Decode(&setupOff)
	if setupOff["mdns_url"] != "" {
		t.Fatalf("expected empty mdns_url when mDNS inactive, got %v", setupOff["mdns_url"])
	}

	reqQROff := httptest.NewRequest(http.MethodPost, "https://192.168.1.50:8443/api/v1/auth/mobile-qr", strings.NewReader(`{}`))
	reqQROff.TLS = &tls.ConnectionState{}
	reqQROff.Header.Set("Authorization", "Bearer "+regRes.Tokens.AccessToken)
	reqQROff.Header.Set("Content-Type", "application/json")
	recQROff := httptest.NewRecorder()
	h.ServeHTTP(recQROff, reqQROff)
	var qrOff map[string]any
	_ = json.NewDecoder(recQROff.Body).Decode(&qrOff)
	for _, field := range []string{"mdns_url", "mdns_qr_svg", "mdns_trust_url", "mdns_trust_qr_svg"} {
		if _, present := qrOff[field]; present {
			t.Fatalf("expected %s to be omitted when mDNS is inactive, got %v", field, qrOff[field])
		}
	}

	recTrustOff := httptest.NewRecorder()
	h.ServeHTTP(recTrustOff, httptest.NewRequest(http.MethodGet, "https://192.168.1.50:8443/trust", nil))
	if recTrustOff.Header().Get("Content-Security-Policy") != tlsutil.TrustPageCSP {
		t.Fatalf("expected baseline TrustPageCSP when mDNS inactive, got %q", recTrustOff.Header().Get("Content-Security-Policy"))
	}
	if !strings.Contains(recTrustOff.Body.String(), `data-mdns-url=""`) {
		t.Fatal("expected empty data-mdns-url when mDNS inactive")
	}
}

func TestPWAPNGIconRoutesAndTraversalOnPrimaryAndGuestRouters(t *testing.T) {
	pngMagic := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

	routers := []struct {
		name    string
		handler http.Handler
	}{
		{name: "primary", handler: NewHandler(Dependencies{})},
		{name: "guest_funnel", handler: NewGuestFunnelRouter(GuestRouterDeps{})},
	}

	validIcons := []string{
		"/apple-touch-icon.png",
		"/icons/icon-192.png",
		"/icons/icon-512.png",
		"/icons/icon-maskable-512.png",
	}
	rejectedPaths := []string{
		"/icons/..",
		"/icons/.",
		"/icons/../manifest.webmanifest",
		"/icons/..%2fmanifest.webmanifest",
		"/icons/..png",
		"/icons/.png",
		"/icons/icon.svg",
		"/icons/sub%5cicon-192.png",
		"/icons/does-not-exist.png",
	}

	for _, rt := range routers {
		for _, iconPath := range validIcons {
			req := httptest.NewRequest(http.MethodGet, "https://localhost:8443"+iconPath, nil)
			req.RemoteAddr = "192.168.1.25:50000"
			rec := httptest.NewRecorder()
			rt.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("[%s] GET %s status = %d, want 200", rt.name, iconPath, rec.Code)
			}
			if ct := rec.Header().Get("Content-Type"); ct != "image/png" {
				t.Fatalf("[%s] GET %s Content-Type = %q, want image/png", rt.name, iconPath, ct)
			}
			if cc := rec.Header().Get("Cache-Control"); cc != "public, max-age=3600" {
				t.Fatalf("[%s] GET %s Cache-Control = %q, want public, max-age=3600", rt.name, iconPath, cc)
			}
			if !bytes.HasPrefix(rec.Body.Bytes(), pngMagic) {
				t.Fatalf("[%s] GET %s body missing PNG signature (len=%d)", rt.name, iconPath, rec.Body.Len())
			}
		}

		for _, badPath := range rejectedPaths {
			req := httptest.NewRequest(http.MethodGet, "https://localhost:8443"+badPath, nil)
			req.RemoteAddr = "192.168.1.25:50001"
			rec := httptest.NewRecorder()
			rt.handler.ServeHTTP(rec, req)
			if rec.Code != http.StatusNotFound {
				t.Fatalf("[%s] GET %s status = %d, want 404", rt.name, badPath, rec.Code)
			}
		}
	}
}
