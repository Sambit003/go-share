package main

import (
	"bytes"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go-share/internal/config"
	"go-share/internal/qr"
	"go-share/internal/tlsutil"
)

func TestPhase1CLILoginLogoutDispatchAndUsage(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	usage := out.String()
	for _, want := range []string{"go-share login", "go-share logout", "--wan off|overlay", "--quick", "--portal", "--overlay"} {
		if !strings.Contains(usage, want) {
			t.Fatalf("usage missing %q", want)
		}
	}

	// Dispatch `logout --all` cleanly with isolated config dir.
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"logout", "--all"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("runCLI logout --all failed: %v", err)
	}
}

func TestPhase1QuickAndWANInvariantValidation(t *testing.T) {
	// --quick with non-off --wan must fail fast (Invariant #1).
	if err := validateQuickAndWANFlags(true, "overlay", config.Config{LANOnly: true}); err == nil {
		t.Fatal("expected --quick --wan=overlay to fail")
	}
	if err := validateQuickAndWANFlags(true, "guest-funnel", config.Config{LANOnly: true}); err == nil {
		t.Fatal("expected --quick --wan=guest-funnel to fail")
	}
	if err := validateQuickAndWANFlags(true, "", config.Config{LANOnly: false}); err == nil {
		t.Fatal("expected --quick with LAN_ONLY=false to fail")
	}
	if err := validateQuickAndWANFlags(true, "", config.Config{LANOnly: true, WANMode: config.WANModeOverlay}); err == nil {
		t.Fatal("expected --quick with WAN_MODE=overlay to fail")
	}
	if err := validateQuickAndWANFlags(true, "off", config.Config{LANOnly: true, WANMode: config.WANModeOff}); err != nil {
		t.Fatalf("expected --quick --wan=off with LAN_ONLY=true to pass, got %v", err)
	}
	if err := validateQuickAndWANFlags(false, "overlay", config.Config{LANOnly: true}); err != nil {
		t.Fatalf("expected --wan=overlay without --quick to pass, got %v", err)
	}

	// Verify runServe fails fast when --quick --wan=guest-funnel is passed on CLI.
	var out, errOut bytes.Buffer
	if err := runServe([]string{"--quick", "--wan=guest-funnel"}, &out, &errOut); err == nil {
		t.Fatal("expected runServe --quick --wan=guest-funnel to fail fast")
	}
}

func TestPhase1TLSRotateRootOverlayFlag(t *testing.T) {
	clearTLSTestEnv(t)
	tmp := t.TempDir()
	certsDir := filepath.Join(tmp, "certs")
	cfgPath := filepath.Join(tmp, "go-share.env")

	// Provision a pure-LAN v2 Root CA (lacks overlay CGNAT / .ts.net constraints).
	mgrBefore, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:     certsDir,
		Hostnames:    []string{"localhost", "goshare.local"},
		AllowOverlay: false,
	})
	if err != nil {
		t.Fatalf("NewManager pure-LAN: %v", err)
	}

	// Opening with AllowOverlay=true must detect that rotation is needed.
	mgrCheck, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:     certsDir,
		Hostnames:    []string{"localhost", "goshare.local"},
		AllowOverlay: true,
	})
	if err != nil {
		t.Fatalf("NewManager overlay check: %v", err)
	}
	if !mgrCheck.NeedsOverlayRootRotation() {
		t.Fatal("expected pure-LAN Root CA to require overlay rotation")
	}
	_ = mgrBefore

	envContent := "JWT_ALG=HS256\nJWT_SECRET=0123456789abcdef0123456789abcdef\nTLS_MODE=auto\nTLS_CERTS_DIR=" + certsDir + "\n"
	if err := os.WriteFile(cfgPath, []byte(envContent), 0o600); err != nil {
		t.Fatalf("write config: %v", err)
	}

	var out, errOut bytes.Buffer
	if err := runTLSRotateRoot([]string{"--config", cfgPath, "--overlay"}, &out, &errOut); err != nil {
		t.Fatalf("runTLSRotateRoot --overlay failed: %v", err)
	}
	if !strings.Contains(out.String(), "WAN Overlay:") {
		t.Fatalf("expected overlay confirmation in output, got:\n%s", out.String())
	}

	mgrAfter, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:     certsDir,
		Hostnames:    []string{"localhost", "goshare.local"},
		AllowOverlay: true,
	})
	if err != nil {
		t.Fatalf("NewManager after rotation: %v", err)
	}
	if mgrAfter.NeedsOverlayRootRotation() {
		t.Fatal("expected rotated overlay Root CA to satisfy overlay Name Constraints")
	}
}

func TestPhase1RedirectHandlerQuickPassThroughAndTrustOptions(t *testing.T) {
	fakeCA := []byte("-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n")
	info := &tlsutil.CertInfo{
		CAFingerprintSHA256: "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789",
		CAFingerprintShort:  "ABCD EF01 2345 6789",
	}

	quickHit := make(map[string]bool)
	quickMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		quickHit[r.URL.Path] = true
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("quick-ok:" + r.URL.Path))
	})

	h := newHTTPRedirectHandlerWithOptions(httpRedirectOptions{
		HTTPSPort:     "8443",
		NodeName:      "Studio-Mac",
		GetCA:         func() ([]byte, *tlsutil.CertInfo) { return fakeCA, info },
		QuickActive:   func() bool { return true },
		QuickDropPath: func() string { return "/quick?s=testnonce" },
		QuickHandler:  quickMux,
	})

	// All quick-mode paths MUST be served directly over plain HTTP without 308 redirect.
	for _, p := range []string{
		"/quick",
		"/api/v1/quick/info",
		"/api/v1/quick/verify",
		"/_next/static/chunks/app.js",
		"/quick.txt",
		"/logo.svg",
		"/icon.svg",
		"/manifest.webmanifest",
	} {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:8080"+p, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK || !quickHit[p] {
			t.Fatalf("path %s should bypass 308 redirect in --quick mode, got status=%d hit=%v", p, rec.Code, quickHit[p])
		}
	}

	// Non-quick paths MUST still 308 redirect to HTTPS.
	recOther := httptest.NewRecorder()
	reqOther := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:8080/api/v1/files", nil)
	h.ServeHTTP(recOther, reqOther)
	if recOther.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected 308 redirect for /api/v1/files, got %d", recOther.Code)
	}

	// /trust must pass QuickDropURL, UserAgent, and Next query parameter to WriteTrustOnboardingResponseWithOptions.
	recTrust := httptest.NewRecorder()
	reqTrust := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:8080/trust?next=mobile_login", nil)
	reqTrust.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/120.0.0.0 Mobile/15E148 Safari/604.1")
	h.ServeHTTP(recTrust, reqTrust)
	if recTrust.Code != http.StatusOK {
		t.Fatalf("expected 200 on /trust, got %d", recTrust.Code)
	}
	body := recTrust.Body.String()
	if !strings.Contains(body, "/quick?s=testnonce") {
		t.Fatalf("expected QuickDropURL escape hatch on /trust when --quick active")
	}
	if !strings.Contains(body, `data-next="mobile_login"`) {
		t.Fatalf("expected data-next=mobile_login on /trust")
	}
	if !strings.Contains(body, "Open this link in Safari") {
		t.Fatalf("expected iOS non-Safari banner for CriOS User-Agent")
	}
}

func TestPhase1SmartStartupQRAndQuickDropCard(t *testing.T) {
	// 1. Standard TLS_MODE=auto + HTTP_REDIRECT_ADDR defaults to smart /trust?next=portal.
	autoDetails := nodeRuntimeDetails{
		TLSMode:      "auto",
		RedirectAddr: ":8080",
	}
	populateDerivedURLs(&autoDetails, []string{"https://192.168.1.50:8443", "https://127.0.0.1:8443"})

	title, target, err := pickQRTargetURLWithOptions(autoDetails, false, false, false)
	if err != nil || target != "http://192.168.1.50:8080/trust?next=portal" {
		t.Fatalf("expected smart /trust?next=portal default, got title=%q target=%q err=%v", title, target, err)
	}

	// 2. --portal forces raw HTTPS portal URL.
	title, target, err = pickQRTargetURLWithOptions(autoDetails, false, false, true)
	if err != nil || target != "https://192.168.1.50:8443" {
		t.Fatalf("expected --portal raw HTTPS URL, got title=%q target=%q err=%v", title, target, err)
	}

	// 3. --quick mode selects Quick Drop URL and renders 6-digit PIN + Verify code on connection card.
	quickDetails := autoDetails
	quickDetails.QuickURL = deriveQuickDropURL(autoDetails.PortalURL, autoDetails.RedirectAddr, "nonce123")
	quickDetails.QuickPIN = "482910"
	quickDetails.QuickVerifyCode = "A1B2-C3D4"
	quickDetails.QuickExpiresAt = time.Now().Add(30 * time.Minute)
	quickDetails.QuickStagedCount = 2

	title, target, err = pickQRTargetURLWithOptions(quickDetails, false, false, false)
	if err != nil || target != "http://192.168.1.50:8080/quick?s=nonce123" {
		t.Fatalf("expected quick URL target, got title=%q target=%q err=%v", title, target, err)
	}
	var card bytes.Buffer
	if err := renderConnectionCard(&card, title, target, quickDetails, qr.TerminalASCII, false); err != nil {
		t.Fatalf("renderConnectionCard quick: %v", err)
	}
	cardStr := card.String()
	for _, want := range []string{"http://192.168.1.50:8080/quick?s=nonce123", "482 910", "A1B2-C3D4", "2 file(s)"} {
		if !strings.Contains(cardStr, want) {
			t.Fatalf("quick connection card missing %q:\n%s", want, cardStr)
		}
	}

	// 4. Detached serve args propagate --wan overlay.
	args := buildDetachedServeArgsWithWAN("/etc/go-share.env", "", true, true, false, "", "overlay")
	if !slices.Contains(args, "--wan") || !slices.Contains(args, "overlay") {
		t.Fatalf("expected --wan overlay in detached serve args, got %v", args)
	}
}

func TestSelectTLSHostnamesOverlayPublicBaseURLAndLeafSANs(t *testing.T) {
	cfg := config.Config{
		MDNSHostname:      "goshare-studio",
		PublicBaseURL:     "https://goshare-box.tail1234.ts.net:8443",
		TLSOverlayDomains: []string{".internal", "ts.net", "home.arpa", "nas.home.arpa", "studio.mesh.internal"},
	}
	hosts := selectTLSHostnames(cfg, cfg.MDNSHostname)
	for _, want := range []string{"localhost", "goshare-studio.local", "goshare-box.tail1234.ts.net", "nas.home.arpa", "studio.mesh.internal"} {
		if !slices.Contains(hosts, want) {
			t.Fatalf("selectTLSHostnames missing %q in %v", want, hosts)
		}
	}
	for _, forbid := range []string{".internal", "ts.net", "home.arpa"} {
		if slices.Contains(hosts, forbid) {
			t.Fatalf("selectTLSHostnames should not include bare suffix %q in %v", forbid, hosts)
		}
	}

	// IP-literal PUBLIC_BASE_URL must NOT be added as a DNS hostname.
	ipHosts := selectTLSHostnames(config.Config{
		MDNSHostname:  "goshare-studio",
		PublicBaseURL: "https://100.64.1.25:8443",
	}, "goshare-studio")
	if slices.Contains(ipHosts, "100.64.1.25") {
		t.Fatalf("selectTLSHostnames must not include IP literal in DNS hostnames: %v", ipHosts)
	}

	// End-to-end --wan=overlay leaf cert includes PUBLIC_BASE_URL (.ts.net / .internal) DNS SAN,
	// while public ICANN domains are still strictly filtered out by CA Name Constraints.
	certsDir := t.TempDir()
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:       certsDir,
		Hostnames:      append(hosts, "evil.example.com"),
		AllowCGNAT:     true,
		AllowOverlay:   true,
		OverlayDomains: cfg.TLSOverlayDomains,
	})
	if err != nil {
		t.Fatalf("NewManager(--wan=overlay): %v", err)
	}
	info := mgr.Info()
	for _, want := range []string{"localhost", "goshare-studio.local", "goshare-box.tail1234.ts.net", "nas.home.arpa", "studio.mesh.internal"} {
		if !slices.Contains(info.SANHostnames, want) {
			t.Fatalf("overlay leaf cert SANHostnames missing %q: %v", want, info.SANHostnames)
		}
	}
	if slices.Contains(info.SANHostnames, "evil.example.com") {
		t.Fatalf("overlay leaf cert must not sign public ICANN domain: %v", info.SANHostnames)
	}

	// Verify actual X.509 leaf certificate DNSNames matches too.
	tlsCert, err := mgr.TLSConfig().GetCertificate(nil)
	if err != nil || tlsCert == nil || len(tlsCert.Certificate) == 0 {
		t.Fatalf("GetCertificate failed: cert=%v err=%v", tlsCert, err)
	}
	leaf, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	if !slices.Contains(leaf.DNSNames, "goshare-box.tail1234.ts.net") || !slices.Contains(leaf.DNSNames, "studio.mesh.internal") {
		t.Fatalf("leaf X.509 DNSNames missing overlay hostnames: %v", leaf.DNSNames)
	}
}
