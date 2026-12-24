package main

import (
	"bytes"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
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

	// 6. /ca.der serves valid DER X.509 certificate over plain HTTP (for Android/Windows onboarding)
	recDER := httptest.NewRecorder()
	reqDER := httptest.NewRequest(http.MethodGet, "http://192.168.0.129:8080/ca.der", nil)
	hReal.ServeHTTP(recDER, reqDER)
	if recDER.Code != http.StatusOK {
		t.Fatalf("expected 200 on /ca.der, got %d", recDER.Code)
	}
	if ct := recDER.Header().Get("Content-Type"); ct != "application/pkix-cert" {
		t.Fatalf("expected Content-Type application/pkix-cert, got %q", ct)
	}
	if cd := recDER.Header().Get("Content-Disposition"); cd != `attachment; filename="go-share-ca.cer"` {
		t.Fatalf("unexpected Content-Disposition on /ca.der: %q", cd)
	}
	parsedDER, err := x509.ParseCertificate(recDER.Body.Bytes())
	if err != nil || !parsedDER.IsCA {
		t.Fatalf("expected valid DER CA cert on /ca.der, err=%v", err)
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
	const cn = "Go-Share Local LAN Root CA"

	// 1. Default login keychain command uses zero sudo, ~/Library/Keychains/login.keychain-db, and abs caPath.
	name, args, desc := macOSTrustCommand("-relative-ca.crt", "/Users/alice", false)
	if name != "security" {
		t.Fatalf("expected default macOS trust command without sudo, got %q %v", name, args)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "login.keychain-db") || strings.Contains(joined, "System.keychain") {
		t.Fatalf("expected login.keychain-db target, got args=%v desc=%q", args, desc)
	}
	lastArg := args[len(args)-1]
	if !filepath.IsAbs(lastArg) || strings.HasPrefix(lastArg, "-") {
		t.Fatalf("expected absolute caPath argument, got %q", lastArg)
	}

	// 2. --system opt-in uses sudo + System.keychain.
	sysName, sysArgs, _ := macOSTrustCommand("/tmp/ca.crt", "/Users/alice", true)
	if sysName != "sudo" || !strings.Contains(strings.Join(sysArgs, " "), "/Library/Keychains/System.keychain") {
		t.Fatalf("expected sudo + System.keychain with --system, got %q %v", sysName, sysArgs)
	}

	// 3. Untrusted cert present in keychain MUST return false when `security verify-cert` fails.
	untrusted := macOSCertAlreadyTrusted("/tmp/ca.crt", fp, cn, false, func(a ...string) ([]byte, error) {
		if len(a) > 0 && a[0] == "verify-cert" {
			return []byte("CSSMERR_TP_NOT_TRUSTED"), errors.New("exit status 1")
		}
		return []byte("SHA-256 hash: " + strings.ToUpper(fp) + "\n"), nil
	})
	if untrusted {
		t.Fatal("expected macOSCertAlreadyTrusted=false when verify-cert fails even if cert is present in keychain")
	}

	// 4. User trust check verifies via `security verify-cert -c <absPath>`.
	var gotVerifyArgs []string
	trusted := macOSCertAlreadyTrusted("relative-ca.crt", fp, cn, false, func(a ...string) ([]byte, error) {
		gotVerifyArgs = append([]string(nil), a...)
		return []byte("...certificate verification successful.\n"), nil
	})
	if !trusted {
		t.Fatal("expected macOSCertAlreadyTrusted=true when verify-cert succeeds")
	}
	if len(gotVerifyArgs) != 3 || gotVerifyArgs[0] != "verify-cert" || gotVerifyArgs[1] != "-c" || !filepath.IsAbs(gotVerifyArgs[2]) {
		t.Fatalf("expected verify-cert -c <absPath>, got %v", gotVerifyArgs)
	}

	// 5. --system requires verify-cert + System.keychain hash + admin trust domain (dump-trust-settings -d).
	var calls [][]string
	sysTrusted := macOSCertAlreadyTrusted("/tmp/ca.crt", fp, cn, true, func(a ...string) ([]byte, error) {
		calls = append(calls, append([]string(nil), a...))
		switch a[0] {
		case "verify-cert":
			return []byte("ok"), nil
		case "find-certificate":
			return []byte("SHA-256 hash: " + strings.ToUpper(fp) + "\n"), nil
		case "dump-trust-settings":
			return []byte("SecTrustSettingsCopyTrustSettings:\nCert 0: " + cn + "\n   Number of trust settings : 1\n   Trust Setting 0:\n      Result : Trust Root\n"), nil
		default:
			return nil, errors.New("unexpected")
		}
	})
	if !sysTrusted || len(calls) != 3 {
		t.Fatalf("expected --system trust check to verify cert + System.keychain + admin trust domain, trusted=%v calls=%v", sysTrusted, calls)
	}

	// 6. --system returns false if admin trust domain denies the cert.
	sysDenied := macOSCertAlreadyTrusted("/tmp/ca.crt", fp, cn, true, func(a ...string) ([]byte, error) {
		switch a[0] {
		case "verify-cert":
			return []byte("ok"), nil
		case "find-certificate":
			return []byte("SHA-256 hash: " + strings.ToUpper(fp) + "\n"), nil
		case "dump-trust-settings":
			return []byte("Cert 0: " + cn + "\n   Result : Deny\n"), nil
		default:
			return nil, errors.New("unexpected")
		}
	})
	if sysDenied {
		t.Fatal("expected macOSCertAlreadyTrusted=false when admin trust settings deny cert")
	}
}

func TestTrustCAUnreadableSystemConfigProbesLocalhostInsteadOfMintingNewCA(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("POSIX non-root chmod 0000 permission test")
	}
	clearTLSTestEnv(t)

	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg-cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "xdg-data"))
	t.Setenv("HOME", filepath.Join(tmp, "home"))

	workDir := filepath.Join(tmp, "wd")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}

	// Create an unreadable 0000 system service config file.
	unreadableSysCfg := filepath.Join(tmp, "sys-go-share.env")
	if err := os.WriteFile(unreadableSysCfg, []byte("TLS_CERTS_DIR=/var/lib/go-share/certs\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(unreadableSysCfg, 0o600) })

	origSysFn := systemServiceConfigCandidatesFn
	origProbeURL := localCAProbeURL
	t.Cleanup(func() {
		systemServiceConfigCandidatesFn = origSysFn
		localCAProbeURL = origProbeURL
	})
	systemServiceConfigCandidatesFn = func(string) []string { return []string{unreadableSysCfg} }

	// Case 1: local CA probe fails -> must return permission error and NOT mint ./data/certs/ca.crt.
	localCAProbeURL = "http://127.0.0.1:1/ca.crt"
	var out, errOut bytes.Buffer
	err := runTrustCA([]string{"--print-only"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("expected permission denied error when system config unreadable and probe unreachable, got %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(workDir, "data", "certs", "ca.crt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("trust-ca must NOT silently mint a new unrelated CA in ./data/certs when system config is unreadable")
	}

	// Case 2: local /ca.crt probe succeeds -> uses running service's CA without minting ./data/certs/ca.crt.
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{CertsDir: filepath.Join(tmp, "service-certs")})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	caSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tlsutil.WriteCACertResponse(w, mgr.CACertPEM())
	}))
	defer caSrv.Close()
	localCAProbeURL = caSrv.URL + "/ca.crt"

	out.Reset()
	errOut.Reset()
	if err := runTrustCA([]string{"--print-only"}, &out, &errOut); err != nil {
		t.Fatalf("expected trust-ca to succeed via local /ca.crt probe, got %v", err)
	}
	if !strings.Contains(out.String(), mgr.Info().CAFingerprintSHA256) {
		t.Fatalf("expected probed service CA fingerprint %s in output, got:\n%s", mgr.Info().CAFingerprintSHA256, out.String())
	}
	if _, statErr := os.Stat(filepath.Join(workDir, "data", "certs", "ca.crt")); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatal("trust-ca must NOT create ./data/certs/ca.crt when probing running local service")
	}
}
