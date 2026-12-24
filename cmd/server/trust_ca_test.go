package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go-share/internal/bootstrap"
	"go-share/internal/config"
	"go-share/internal/tlsutil"
)

func TestHTTPRedirectHandlerServesTrustAndCACertWithoutRedirect(t *testing.T) {
	fakeCA := []byte("-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n")
	info := &tlsutil.CertInfo{
		CAFingerprintSHA256: "abcdef0123456789",
		CAFingerprintSHA384: "0123456789abcdef0123456789abcdef",
	}
	h := newHTTPRedirectHandler("8443", "TEST-NODE", fakeCA, info)

	// 1. /ca.crt serves PEM directly over HTTP
	recCA := httptest.NewRecorder()
	reqCA := httptest.NewRequest(http.MethodGet, "http://192.168.0.129:8080/ca.crt", nil)
	h.ServeHTTP(recCA, reqCA)
	if recCA.Code != http.StatusOK || !strings.Contains(recCA.Body.String(), "FAKECA") {
		t.Fatalf("expected 200 CA PEM on /ca.crt, got status=%d body=%q", recCA.Code, recCA.Body.String())
	}

	// 2. /trust serves HTML onboarding page with fingerprint and HTTPS portal link
	recTrust := httptest.NewRecorder()
	reqTrust := httptest.NewRequest(http.MethodGet, "http://192.168.0.129:8080/trust", nil)
	h.ServeHTTP(recTrust, reqTrust)
	if recTrust.Code != http.StatusOK ||
		!strings.Contains(recTrust.Body.String(), "https://192.168.0.129:8443/") ||
		!strings.Contains(recTrust.Body.String(), "abcdef0123456789") {
		t.Fatalf("unexpected /trust response: status=%d", recTrust.Code)
	}

	// 3. All other paths permanently redirect to HTTPS preserving path & query
	recRoot := httptest.NewRecorder()
	reqRoot := httptest.NewRequest(http.MethodGet, "http://192.168.0.129:8080/nodes?tab=peers", nil)
	h.ServeHTTP(recRoot, reqRoot)
	if recRoot.Code != http.StatusPermanentRedirect {
		t.Fatalf("expected 308 redirect, got %d", recRoot.Code)
	}
	if loc := recRoot.Header().Get("Location"); loc != "https://192.168.0.129:8443/nodes?tab=peers" {
		t.Fatalf("unexpected redirect Location: %q", loc)
	}

	// 4. Malicious Host headers and protocol-relative request URIs cannot cause open redirects
	recEvil := httptest.NewRecorder()
	reqEvil := httptest.NewRequest(http.MethodGet, "http://localhost:8080//evil.example.com/phish", nil)
	reqEvil.Host = "attacker@evil.example.com/steal"
	h.ServeHTTP(recEvil, reqEvil)
	if loc := recEvil.Header().Get("Location"); loc != "https://localhost:8443/evil.example.com/phish" {
		t.Fatalf("expected sanitized localhost redirect, got %q", loc)
	}

	// 5. /ca.mobileconfig serves valid Apple Configuration Profile over plain HTTP
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:  t.TempDir(),
		Hostnames: []string{"localhost"},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	realInfo := mgr.Info()
	hReal := newHTTPRedirectHandler("8443", "TEST-NODE", mgr.CACertPEM(), &realInfo)
	recMC := httptest.NewRecorder()
	reqMC := httptest.NewRequest(http.MethodGet, "http://192.168.0.129:8080/ca.mobileconfig", nil)
	hReal.ServeHTTP(recMC, reqMC)
	if recMC.Code != http.StatusOK ||
		recMC.Header().Get("Content-Type") != "application/x-apple-aspen-config" ||
		!strings.Contains(recMC.Body.String(), "com.apple.security.root") {
		t.Fatalf("unexpected /ca.mobileconfig response: status=%d ct=%q", recMC.Code, recMC.Header().Get("Content-Type"))
	}
}

func clearTLSTestEnv(t *testing.T) {
	t.Helper()
	for _, k := range []string{
		"TLS_MODE", "TLS_CERTS_DIR", "HTTP_ADDR", "HTTP_REDIRECT_ADDR",
		"JWT_SECRET", "JWT_ALG", "STORAGE_MASTER_KEY", "DB_DRIVER",
		"DB_LOCAL_DIR", "STORAGE_DRIVER", "STORAGE_BASE_PATH", "PQC_PROFILE",
		"SIGNING_KEY_PATH",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

func TestUpgradeConfigToHTTPSPreservesSecrets(t *testing.T) {
	clearTLSTestEnv(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")

	// Start with an insecure HTTP config
	if _, err := bootstrap.InitConfig(bootstrap.InitOptions{
		ConfigPath:   cfgPath,
		DataDir:      dataDir,
		HTTPAddr:     ":8080",
		InsecureHTTP: true,
	}); err != nil {
		t.Fatalf("InitConfig: %v", err)
	}
	before, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load before: %v", err)
	}
	if before.TLSMode != tlsutil.ModeOff {
		t.Fatalf("expected ModeOff before upgrade, got %q", before.TLSMode)
	}

	if _, err := bootstrap.UpgradeConfigToHTTPS(cfgPath, ":8443", ":8080"); err != nil {
		t.Fatalf("UpgradeConfigToHTTPS: %v", err)
	}
	clearTLSTestEnv(t)
	after, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load after: %v", err)
	}
	if after.TLSMode != tlsutil.ModeAuto || after.HTTPAddr != ":8443" || after.HTTPRedirectAddr != ":8080" {
		t.Fatalf("unexpected upgraded TLS config: mode=%q addr=%q redirect=%q", after.TLSMode, after.HTTPAddr, after.HTTPRedirectAddr)
	}
	if string(after.JWTSecret) != string(before.JWTSecret) || string(after.StorageMasterKey) != string(before.StorageMasterKey) {
		t.Fatal("UpgradeConfigToHTTPS must preserve existing secrets")
	}
}

func TestMacOSTrustCAIdempotencyAndLoginKeychainDefault(t *testing.T) {
	fp := "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	// 1. Default login keychain command uses zero sudo and ~/Library/Keychains/login.keychain-db.
	name, args, desc := macOSTrustCommand("/tmp/ca.crt", "/Users/alice", false)
	if name != "security" {
		t.Fatalf("expected default macOS trust command without sudo, got %q %v", name, args)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "login.keychain-db") || strings.Contains(joined, "System.keychain") {
		t.Fatalf("expected login.keychain-db target, got args=%v desc=%q", args, desc)
	}

	// 2. --system opt-in uses sudo + System.keychain.
	sysName, sysArgs, _ := macOSTrustCommand("/tmp/ca.crt", "/Users/alice", true)
	if sysName != "sudo" || !strings.Contains(strings.Join(sysArgs, " "), "/Library/Keychains/System.keychain") {
		t.Fatalf("expected sudo + System.keychain with --system, got %q %v", sysName, sysArgs)
	}

	// 3. SHA-256 idempotency check parses `security find-certificate -a -Z` output.
	var gotArgs []string
	trusted := macOSCertAlreadyTrusted(fp, false, func(a ...string) ([]byte, error) {
		gotArgs = append([]string(nil), a...)
		return []byte("SHA-256 hash: " + strings.ToUpper(fp) + "\n"), nil
	})
	if !trusted {
		t.Fatal("expected macOSCertAlreadyTrusted=true for matching SHA-256")
	}
	if strings.Join(gotArgs, " ") != "find-certificate -a -Z" {
		t.Fatalf("unexpected find-certificate args: %v", gotArgs)
	}

	notTrusted := macOSCertAlreadyTrusted(fp, true, func(a ...string) ([]byte, error) {
		gotArgs = append([]string(nil), a...)
		return []byte("SHA-256 hash: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n"), nil
	})
	if notTrusted {
		t.Fatal("expected macOSCertAlreadyTrusted=false when hash not found")
	}
	if !strings.Contains(strings.Join(gotArgs, " "), "/Library/Keychains/System.keychain") {
		t.Fatalf("expected --system idempotency check to inspect System.keychain, got %v", gotArgs)
	}
}
