package httpapi

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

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
