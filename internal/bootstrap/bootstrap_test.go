package bootstrap

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go-share/internal/config"
	"go-share/internal/discovery/mdns"
)

func clearAppEnv(t *testing.T) {
	t.Helper()
	keys := []string{
		"APP_ENV", "HTTP_ADDR", "HTTP_REDIRECT_ADDR", "TLS_MODE", "TLS_CERTS_DIR",
		"PQC_PROFILE", "LOG_LEVEL", "LOG_FORMAT", "CORS_ALLOWED_ORIGINS",
		"MAX_UPLOAD_BYTES", "RATE_LIMIT_RPS", "RATE_LIMIT_BURST",
		"JWT_ALG", "JWT_SECRET", "JWT_ISSUER", "JWT_ACCESS_TTL", "JWT_REFRESH_TTL",
		"SIGNING_KEY_PATH", "STORAGE_MASTER_KEY", "DB_DRIVER", "DB_LOCAL_DIR",
		"STORAGE_DRIVER", "STORAGE_BASE_PATH", "AUDIT_LOG_PATH", "BIND_MODE", "MDNS_ENABLED",
	}
	for _, k := range keys {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
}

func TestResolvePaths(t *testing.T) {
	tmp := t.TempDir()
	xdgCfg := filepath.Join(tmp, "xdg-cfg")
	xdgData := filepath.Join(tmp, "xdg-data")
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_DATA_HOME", xdgData)

	p, err := ResolvePaths("", "")
	if err != nil {
		t.Fatalf("ResolvePaths default: %v", err)
	}
	if p.ConfigDir != filepath.Join(xdgCfg, "go-share") {
		t.Fatalf("unexpected ConfigDir: %s", p.ConfigDir)
	}
	if p.ConfigFile != filepath.Join(xdgCfg, "go-share", "go-share.env") {
		t.Fatalf("unexpected ConfigFile: %s", p.ConfigFile)
	}
	if p.DataDir != filepath.Join(xdgData, "go-share") {
		t.Fatalf("unexpected DataDir: %s", p.DataDir)
	}

	customCfg := filepath.Join(tmp, "custom", "my.env")
	customData := filepath.Join(tmp, "custom-data")
	p2, err := ResolvePaths(customCfg, customData)
	if err != nil {
		t.Fatalf("ResolvePaths overrides: %v", err)
	}
	if p2.ConfigFile != customCfg || p2.DataDir != customData {
		t.Fatalf("unexpected overrides: %+v", p2)
	}
}

func TestInitConfigAtomicNoOverwriteAndValidLoad(t *testing.T) {
	clearAppEnv(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "cfg", "go-share.env")
	dataDir := filepath.Join(tmp, "data")

	res, err := InitConfig(InitOptions{
		ConfigPath: cfgPath,
		DataDir:    dataDir,
		HTTPAddr:   ":8443",
	})
	if err != nil {
		t.Fatalf("InitConfig: %v", err)
	}
	if !res.Created || res.ConfigPath != cfgPath {
		t.Fatalf("unexpected result: %+v", res)
	}
	if len(res.JWTSecretFingerprint) != 8 || len(res.MasterKeyFingerprint) != 8 {
		t.Fatalf("expected 8-char fingerprints, got jwt=%q master=%q", res.JWTSecretFingerprint, res.MasterKeyFingerprint)
	}

	// Verify file permissions on POSIX
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cfgPath)
		if err != nil {
			t.Fatalf("stat config: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions, got %04o", fi.Mode().Perm())
		}
	}

	// Verify generated config loads and validates cleanly with config.Load
	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load on generated file failed: %v", err)
	}
	if loaded.HTTPAddr != ":8443" {
		t.Fatalf("expected :8443, got %s", loaded.HTTPAddr)
	}
	if loaded.MaxUploadBytes != config.DefaultMaxUploadBytes {
		t.Fatalf("expected generated MAX_UPLOAD_BYTES=%d, got %d", config.DefaultMaxUploadBytes, loaded.MaxUploadBytes)
	}
	wantAudit := filepath.ToSlash(filepath.Join(dataDir, "audit", "audit.jsonl"))
	if filepath.ToSlash(loaded.AuditLogPath) != wantAudit {
		t.Fatalf("expected generated AUDIT_LOG_PATH=%q, got %q", wantAudit, loaded.AuditLogPath)
	}
	if len(loaded.JWTSecret) < 32 || len(loaded.StorageMasterKey) != 32 {
		t.Fatalf("unexpected key lengths: jwt=%d master=%d", len(loaded.JWTSecret), len(loaded.StorageMasterKey))
	}
	if KeyFingerprint(loaded.JWTSecret) != res.JWTSecretFingerprint {
		t.Fatalf("JWT fingerprint mismatch")
	}
	if KeyFingerprint(loaded.StorageMasterKey) != res.MasterKeyFingerprint {
		t.Fatalf("MasterKey fingerprint mismatch")
	}

	// Existing config must NOT be overwritten without Force
	origBytes, _ := os.ReadFile(cfgPath)
	if _, err := InitConfig(InitOptions{ConfigPath: cfgPath, DataDir: dataDir}); !errors.Is(err, ErrConfigExists) {
		t.Fatalf("expected ErrConfigExists, got %v", err)
	}
	afterBytes, _ := os.ReadFile(cfgPath)
	if !bytes.Equal(origBytes, afterBytes) {
		t.Fatal("existing config file was modified when Force=false")
	}

	// EnsureConfig is idempotent and does not overwrite
	ensured, err := EnsureConfig(InitOptions{ConfigPath: cfgPath, DataDir: dataDir})
	if err != nil {
		t.Fatalf("EnsureConfig on existing file: %v", err)
	}
	if ensured.Created {
		t.Fatal("expected EnsureConfig Created=false for existing file")
	}

	// Force=true rotates keys cleanly
	forced, err := InitConfig(InitOptions{ConfigPath: cfgPath, DataDir: dataDir, Force: true})
	if err != nil {
		t.Fatalf("InitConfig Force=true: %v", err)
	}
	if forced.MasterKeyFingerprint == res.MasterKeyFingerprint {
		t.Fatal("expected Force=true to generate a fresh random master key")
	}
}

func TestRunInteractiveNoSecretLeakage(t *testing.T) {
	clearAppEnv(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "interactive.env")
	customData := filepath.Join(tmp, "lan-data")

	input := strings.NewReader(":9000\n" + customData + "\nmemory\nlocal\n")
	var output bytes.Buffer

	res, err := RunInteractive(input, &output, InitOptions{ConfigPath: cfgPath})
	if err != nil {
		t.Fatalf("RunInteractive: %v", err)
	}

	rawFile, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	// Extract raw JWT_SECRET and STORAGE_MASTER_KEY from file and assert neither appears in stdout
	printed := output.String()
	for _, line := range strings.Split(string(rawFile), "\n") {
		if strings.HasPrefix(line, "JWT_SECRET=") || strings.HasPrefix(line, "STORAGE_MASTER_KEY=") {
			secret := strings.SplitN(line, "=", 2)[1]
			if strings.Contains(printed, secret) {
				t.Fatalf("raw secret leaked into interactive output!")
			}
		}
	}
	if !strings.Contains(printed, "sha256:"+res.JWTSecretFingerprint) {
		t.Fatalf("expected JWT fingerprint in output, got:\n%s", printed)
	}
	if res.Paths.DataDir != customData {
		t.Fatalf("expected custom data dir %s, got %s", customData, res.Paths.DataDir)
	}
}

func TestCheckPermissionsAndDoctor(t *testing.T) {
	clearAppEnv(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")

	if _, err := InitConfig(InitOptions{ConfigPath: cfgPath, DataDir: dataDir}); err != nil {
		t.Fatalf("InitConfig: %v", err)
	}

	// Stub mDNS browse so unit tests remain fast and deterministic.
	origBrowse := mdnsBrowseFn
	t.Cleanup(func() { mdnsBrowseFn = origBrowse })
	mdnsBrowseFn = func(context.Context, string, time.Duration) ([]mdns.DiscoveredPeer, error) {
		return nil, nil
	}

	report, err := Doctor(cfgPath)
	if err != nil {
		t.Fatalf("Doctor: %v", err)
	}
	if !report.Healthy {
		t.Fatalf("expected healthy doctor report, got checks=%+v", report.Checks)
	}
	hasCheck := func(r *DoctorReport, name string) bool {
		for _, c := range r.Checks {
			if c.Name == name {
				return true
			}
		}
		return false
	}
	if !hasCheck(report, "ca_trust") {
		t.Fatalf("expected ca_trust check in TLS_MODE=auto doctor report: %+v", report.Checks)
	}
	if !hasCheck(report, "mdns_advertise") {
		t.Fatalf("expected mdns_advertise check in doctor report: %+v", report.Checks)
	}

	if runtime.GOOS != "windows" {
		if err := os.Chmod(cfgPath, 0o644); err != nil {
			t.Fatalf("chmod: %v", err)
		}
		if err := CheckPermissions(cfgPath); !errors.Is(err, ErrInsecurePermissions) {
			t.Fatalf("expected ErrInsecurePermissions for 0644, got %v", err)
		}
	}

	// Missing config under default MLDSA87 still validates cleanly (with WARN on missing config/master key).
	defaultReport, err := Doctor(filepath.Join(tmp, "nonexistent.env"))
	if err != nil {
		t.Fatalf("Doctor missing default MLDSA87: %v", err)
	}
	if !defaultReport.Healthy {
		t.Fatalf("expected default MLDSA87 doctor report without config file to remain healthy, got %+v", defaultReport.Checks)
	}

	// Missing config + explicit JWT_ALG=HS384 + missing JWT_SECRET fails validation check.
	t.Setenv("JWT_ALG", "HS384")
	badReport, err := Doctor(filepath.Join(tmp, "nonexistent.env"))
	if err != nil {
		t.Fatalf("Doctor missing HS384: %v", err)
	}
	if badReport.Healthy {
		t.Fatal("expected unhealthy doctor report when JWT_ALG=HS384 and no JWT_SECRET env exist")
	}
}

func TestDoctorMacOSHelperParsersAndMDNSSelfMatch(t *testing.T) {
	// 1. macOS security find-certificate -a -Z SHA-256 matching
	secOut := `
SHA-256 hash: AABBCCDD11223344556677889900AABBCCDD11223344556677889900AABBCCDD
SHA-1 hash: 0123456789ABCDEF0123456789ABCDEF01234567
keychain: "/Users/alice/Library/Keychains/login.keychain-db"
`
	if !parseMacOSSecurityHashes(secOut, "aabbccdd11223344556677889900aabbccdd11223344556677889900aabbccdd") {
		t.Fatal("expected parseMacOSSecurityHashes to match case-insensitively")
	}
	if parseMacOSSecurityHashes(secOut, "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff") {
		t.Fatal("expected parseMacOSSecurityHashes to reject non-matching hash")
	}

	// 2. macOS socketfilterfw state parser
	st, _ := evaluateSocketFilterFW("/usr/local/bin/go-share", "Firewall is disabled. (State = 0)", "", nil, nil)
	if st != StatusOK {
		t.Fatalf("expected OK when firewall disabled, got %s", st)
	}
	st, _ = evaluateSocketFilterFW("/usr/local/bin/go-share", "Firewall is enabled. (State = 1)", "Incoming connection to the application is permitted", nil, nil)
	if st != StatusOK {
		t.Fatalf("expected OK when app permitted, got %s", st)
	}
	st, msg := evaluateSocketFilterFW("/usr/local/bin/go-share", "Firewall is enabled. (State = 1)", "Incoming connection to the application is blocked", nil, nil)
	if st != StatusWarn || !strings.Contains(msg, "--unblockapp") {
		t.Fatalf("expected WARN with --unblockapp hint when blocked, got status=%s msg=%q", st, msg)
	}

	// 3. mDNS self-discovery matcher ignores loopback-only peers and matches LAN peers
	loopPeer := mdns.DiscoveredPeer{
		InstanceName: "Go-Share (Mac)",
		Hostname:     "goshare-mac.local",
		Addrs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		TXT:          map[string]string{"node_name": "Mac"},
	}
	if _, ok := findSelfMDNSPeer([]mdns.DiscoveredPeer{loopPeer}, "goshare-mac", "Mac"); ok {
		t.Fatal("expected loopback-only mDNS peer to be ignored")
	}
	lanPeer := loopPeer
	lanPeer.Addrs = []netip.Addr{netip.MustParseAddr("192.168.1.42")}
	if matched, ok := findSelfMDNSPeer([]mdns.DiscoveredPeer{lanPeer}, "goshare-mac", "Mac"); !ok || matched.InstanceName != "Go-Share (Mac)" {
		t.Fatalf("expected LAN mDNS peer match, got ok=%v matched=%+v", ok, matched)
	}

	// 4. macOS verifyMacOSCATrust requires actual `security verify-cert -c <absPath>` success.
	var gotSecArgs []string
	ok, _ := verifyMacOSCATrust("relative/ca.crt", func(args ...string) ([]byte, error) {
		gotSecArgs = append([]string(nil), args...)
		return []byte("verified"), nil
	})
	if !ok || len(gotSecArgs) != 3 || gotSecArgs[0] != "verify-cert" || gotSecArgs[1] != "-c" || !filepath.IsAbs(gotSecArgs[2]) {
		t.Fatalf("expected verifyMacOSCATrust to invoke verify-cert -c <absPath>, ok=%v args=%v", ok, gotSecArgs)
	}
	if ok, _ := verifyMacOSCATrust("/tmp/ca.crt", func(args ...string) ([]byte, error) {
		return []byte("untrusted"), errors.New("exit status 1")
	}); ok {
		t.Fatal("expected verifyMacOSCATrust=false when security verify-cert fails")
	}
}

func TestInitConfigCORSDefaultEmptyAndAdjustedRedirectPort(t *testing.T) {
	clearAppEnv(t)
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "custom-port.env")
	dataDir := filepath.Join(tmp, "data")

	if _, err := InitConfig(InitOptions{
		ConfigPath:     cfgPath,
		DataDir:        dataDir,
		HTTPAddr:       ":18443",
		NonInteractive: true,
	}); err != nil {
		t.Fatalf("InitConfig(:18443): %v", err)
	}

	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read config: %v", err)
	}
	text := string(raw)
	if strings.Contains(text, "CORS_ALLOWED_ORIGINS=*") {
		t.Fatalf("InitConfig must not emit wildcard CORS_ALLOWED_ORIGINS=*:\n%s", text)
	}
	if !strings.Contains(text, "CORS_ALLOWED_ORIGINS=\n") {
		t.Fatalf("expected empty CORS_ALLOWED_ORIGINS= by default:\n%s", text)
	}
	if !strings.Contains(text, "HTTP_REDIRECT_ADDR=:18080\n") {
		t.Fatalf("expected adjusted HTTP_REDIRECT_ADDR=:18080 for --http-addr :18443:\n%s", text)
	}
	if !strings.Contains(text, "# CLIPBOARD_SYNC=true\n") {
		t.Fatalf("expected commented default # CLIPBOARD_SYNC=true in generated env:\n%s", text)
	}

	// Verify deriveInitRedirectAddr edge cases.
	for in, want := range map[string]string{
		":8443":           ":8080",
		":443":            ":80",
		":8080":           "",
		":18443":          ":18080",
		":9443":           ":9080",
		"127.0.0.1:28443": "127.0.0.1:28080",
		":9000":           ":8999",
	} {
		if got := deriveInitRedirectAddr(in); got != want {
			t.Fatalf("deriveInitRedirectAddr(%q) = %q, want %q", in, got, want)
		}
	}
}
