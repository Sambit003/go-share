package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/config"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
)

func TestCLIInitDoctorAndHelp(t *testing.T) {
	// Isolate env so outer shell vars don't interfere.
	for _, k := range []string{"JWT_SECRET", "STORAGE_MASTER_KEY", "HTTP_ADDR", "DB_DRIVER", "STORAGE_DRIVER", "STORAGE_BASE_PATH"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")

	var out, errOut bytes.Buffer
	if err := runCLI([]string{"help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	helpOut := out.String()
	if !strings.Contains(helpOut, "go-share init") {
		t.Fatalf("unexpected help output: %s", helpOut)
	}
	if strings.Contains(helpOut, "\x1b[") {
		t.Fatalf("non-TTY help output must contain zero ANSI escapes:\n%s", helpOut)
	}
	for _, line := range strings.Split(helpOut, "\n") {
		if len([]rune(line)) > 80 {
			t.Fatalf("help line exceeds 80 columns (%d cols): %q", len([]rune(line)), line)
		}
	}

	// Non-interactive init creates config cleanly
	out.Reset()
	errOut.Reset()
	err := runCLI([]string{"init", "--non-interactive", "--config", cfgPath, "--data-dir", dataDir}, strings.NewReader(""), &out, &errOut)
	if err != nil {
		t.Fatalf("init failed: %v (stderr=%s)", err, errOut.String())
	}

	// Second init without --force must fail
	if err := runCLI([]string{"init", "--non-interactive", "--config", cfgPath, "--data-dir", dataDir}, strings.NewReader(""), &out, &errOut); err == nil {
		t.Fatal("expected second init without --force to fail")
	}

	// Doctor validates the generated config cleanly
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"doctor", "--config", cfgPath}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("doctor failed: %v\nstdout=%s\nstderr=%s", err, out.String(), errOut.String())
	}
	if !strings.Contains(out.String(), "[OK  ]") {
		t.Fatalf("expected OK checks in doctor output:\n%s", out.String())
	}

	// Auto-init prepareServeConfig works idempotently on a fresh path
	autoCfg := filepath.Join(tmp, "auto", "go-share.env")
	gotPath, created, err := prepareServeConfig(autoCfg, filepath.Join(tmp, "auto-data"), true)
	if err != nil || !created || gotPath != autoCfg {
		t.Fatalf("prepareServeConfig auto-init first run: path=%q created=%v err=%v", gotPath, created, err)
	}
	gotPath2, created2, err := prepareServeConfig(autoCfg, filepath.Join(tmp, "auto-data"), true)
	if err != nil || created2 || gotPath2 != autoCfg {
		t.Fatalf("prepareServeConfig auto-init second run: path=%q created=%v err=%v", gotPath2, created2, err)
	}
}

func TestCLISignFileAndOfflineVerify(t *testing.T) {
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "signing-mldsa87.key")
	filePath := filepath.Join(tmp, "release-SHA384SUMS.txt")
	manifestPath := filepath.Join(tmp, "release.manifest.json")
	pubKeyPath := filepath.Join(tmp, "pqc-keys.json")

	if err := os.WriteFile(filePath, []byte("abc123  go-share-linux-amd64\n"), 0o644); err != nil {
		t.Fatalf("write file: %v", err)
	}

	var out, errOut bytes.Buffer
	if err := runCLI([]string{"sign-file", "--file", filePath, "--key", keyPath, "--out", manifestPath}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("sign-file failed: %v (stderr=%s)", err, errOut.String())
	}

	signer, err := crypto.LoadMLDSASigner(keyPath)
	if err != nil {
		t.Fatalf("LoadMLDSASigner: %v", err)
	}
	keySetJSON, err := json.Marshal(map[string]any{
		"keys": []crypto.PublicKeyRecord{crypto.PublicKeyRecordFromSigner(signer)},
	})
	if err != nil {
		t.Fatalf("marshal keySet: %v", err)
	}
	if err := os.WriteFile(pubKeyPath, keySetJSON, 0o644); err != nil {
		t.Fatalf("write pubkey json: %v", err)
	}

	// 1. Offline verification via local pqc-keys.json file
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"verify", "--file", filePath, "--manifest", manifestPath, "--pubkey", pubKeyPath}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("verify (local pubkey) failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "VERIFIED OK") {
		t.Fatalf("expected VERIFIED OK, got: %s", out.String())
	}

	// 2. Verification via live HTTP /.well-known/pqc-keys.json URL
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(keySetJSON)
	}))
	defer ts.Close()

	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"verify", "--file", filePath, "--manifest", manifestPath, "--pubkey", ts.URL + "/.well-known/pqc-keys.json"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("verify (URL pubkey) failed: %v (stderr=%s)", err, errOut.String())
	}

	// 3. Tampering local file MUST fail verification
	if err := os.WriteFile(filePath, []byte("abc123  go-share-linux-amd64-TAMPERED\n"), 0o644); err != nil {
		t.Fatalf("tamper file: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"verify", "--file", filePath, "--manifest", manifestPath, "--pubkey", pubKeyPath}, strings.NewReader(""), &out, &errOut); err == nil {
		t.Fatal("expected verify to fail on tampered file")
	}
}

func TestCLIVersionAndBackupRestoreRoundTrip(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"version"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("version failed: %v", err)
	}
	if !strings.Contains(out.String(), "go-share ") {
		t.Fatalf("unexpected version output: %q", out.String())
	}

	tmp := t.TempDir()
	dataDir := filepath.Join(tmp, "data")
	cfgPath := filepath.Join(tmp, "go-share.env")
	archivePath := filepath.Join(tmp, "backup.tar.gz")
	restoreDir := filepath.Join(tmp, "restored")

	// Populate config, state, certs, and uploads (plus a .staging file that must be excluded)
	if err := os.MkdirAll(filepath.Join(dataDir, "state"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "certs"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "uploads", "u1"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dataDir, "uploads", ".staging"), 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(cfgPath, []byte("JWT_SECRET=0123456789abcdef0123456789abcdef\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dataDir, "state", "snapshot.json"), []byte(`{"version":1}`), 0o600)
	_ = os.WriteFile(filepath.Join(dataDir, "certs", "ca.crt"), []byte("TEST-CA-PEM"), 0o644)
	_ = os.WriteFile(filepath.Join(dataDir, "uploads", "u1", "blob.gshr"), []byte("ENCRYPTED-BLOB-DATA"), 0o640)
	_ = os.WriteFile(filepath.Join(dataDir, "uploads", ".staging", "temp.part"), []byte("SKIP-ME"), 0o600)

	// 1. Create backup
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"backup", "--config", cfgPath, "--data-dir", dataDir, "--output", archivePath}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("backup failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "Backup created:") {
		t.Fatalf("unexpected backup output: %s", out.String())
	}

	// 2. Restore backup and verify every restored file matches byte-for-byte
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"restore", "--input", archivePath, "--target-dir", restoreDir}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("restore failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "verified file(s)") {
		t.Fatalf("unexpected restore output: %s", out.String())
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "state", "state.lock")); !os.IsNotExist(err) {
		t.Fatal("expected state.lock to be excluded from backup")
	}

	gotBlob, err := os.ReadFile(filepath.Join(restoreDir, "uploads", "u1", "blob.gshr"))
	if err != nil || string(gotBlob) != "ENCRYPTED-BLOB-DATA" {
		t.Fatalf("restored blob mismatch: got=%q err=%v", gotBlob, err)
	}
	if _, err := os.Stat(filepath.Join(restoreDir, "uploads", ".staging", "temp.part")); !os.IsNotExist(err) {
		t.Fatal("expected .staging temp files to be excluded from backup")
	}

	// Second restore without --force MUST refuse overwriting existing files
	if err := runCLI([]string{"restore", "--input", archivePath, "--target-dir", restoreDir}, strings.NewReader(""), &out, &errOut); err == nil {
		t.Fatal("expected restore without --force to fail on existing target files")
	}
	// Restore with --force succeeds cleanly
	if err := runCLI([]string{"restore", "--input", archivePath, "--target-dir", restoreDir, "--force"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("restore --force failed: %v", err)
	}
}

func TestCLISendAndWatchEndToEnd(t *testing.T) {
	// Spin up an in-memory Go-Share server on loopback
	storeDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storeDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000)
	envCipher, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x42}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	tokens, err := auth.NewTokenManagerWithOptions(auth.TokenManagerOptions{
		Algorithm:  auth.AlgHS256,
		Secret:     []byte("cli-test-jwt-secret-key-at-least-32-bytes"),
		Issuer:     "go-share-cli-test",
		AccessTTL:  15 * time.Minute,
		RefreshTTL: time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	uploadMgr, err := service.NewUploadSessionManager(filepath.Join(storeDir, ".staging"), fileSvc, 5<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		UploadService:  uploadMgr,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Register a test account
	regRes, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "cli@lan.local",
		Name:     "CLIUser",
		Password: "Password123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Prepare a nested directory for `go-share send`
	sendDir := filepath.Join(t.TempDir(), "album")
	if err := os.MkdirAll(filepath.Join(sendDir, "raw"), 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(sendDir, "cover.txt"), []byte("cover photo bytes"), 0o640)
	_ = os.WriteFile(filepath.Join(sendDir, "raw", "shot1.bin"), bytes.Repeat([]byte("PHOTO"), 600), 0o640)

	var out, errOut bytes.Buffer
	if err := runCLI([]string{
		"send", sendDir,
		"--to", srv.URL,
		"--email", "cli@lan.local",
		"--password", "Password123!",
	}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("go-share send failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "SHA-384 verified") || !strings.Contains(out.String(), "Sent 2 file(s)") {
		t.Fatalf("unexpected send output: %s", out.String())
	}

	// Prepare a watch directory and run `go-share watch --once` with --token
	watchDir := filepath.Join(t.TempDir(), "inbox")
	if err := os.MkdirAll(watchDir, 0o750); err != nil {
		t.Fatal(err)
	}
	_ = os.WriteFile(filepath.Join(watchDir, "report.md"), []byte("# Live Watch Sync\n"), 0o640)

	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{
		"watch", watchDir,
		"--to", srv.URL,
		"--token", regRes.Tokens.AccessToken,
		"--once",
	}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("go-share watch --once failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "inbox/report.md") {
		t.Fatalf("unexpected watch output: %s", out.String())
	}

	// Verify all 3 files landed with proper folder_path hierarchy
	page, err := fileSvc.List(t.Context(), domain.ListFilesFilter{OwnerID: regRes.User.ID, Limit: 20})
	if err != nil || len(page.Items) != 3 {
		t.Fatalf("expected 3 uploaded files after send+watch, got %d (err=%v)", len(page.Items), err)
	}
	folders := map[string]bool{}
	for _, f := range page.Items {
		folders[f.FolderPath+"/"+f.Name] = true
	}
	for _, want := range []string{"album/cover.txt", "album/raw/shot1.bin", "inbox/report.md"} {
		if !folders[want] {
			t.Fatalf("missing expected remote path %q in %v", want, folders)
		}
	}
}

func TestCLIAuditVerifyAndTamperDetection(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	tmp := t.TempDir()
	logPath := filepath.Join(tmp, "audit.jsonl")
	pubPath := filepath.Join(tmp, "pqc-keys.json")

	keyDoc, _ := json.Marshal(map[string]any{"keys": []crypto.PublicKeyRecord{{
		KeyID:        signer.KeyID(),
		Algorithm:    string(signer.Algorithm()),
		PublicKeyB64: base64.StdEncoding.EncodeToString(signer.PublicKeyBytes()),
	}}})
	if err := os.WriteFile(pubPath, keyDoc, 0o644); err != nil {
		t.Fatal(err)
	}

	l, err := audit.Open(logPath, signer, "node-cli-test")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	_, _ = l.Record(audit.RecordInput{ActorID: "u-1", Action: "auth.login", RemoteIP: "127.0.0.1"})
	_, _ = l.Record(audit.RecordInput{ActorID: "u-1", Action: "file.upload", TargetID: "f-1", RemoteIP: "127.0.0.1"})
	_ = l.Close()

	// 1. Clean log verifies cleanly via `go-share audit-verify`
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"audit-verify", "--log", logPath, "--pubkey", pubPath}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("audit-verify failed on clean log: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "AUDIT LOG VERIFIED OK") || !strings.Contains(out.String(), "Entries:   2") {
		t.Fatalf("unexpected audit-verify output: %s", out.String())
	}

	// 2. Tamper with 1 character -> `go-share audit-verify` MUST fail!
	raw, _ := os.ReadFile(logPath)
	tampered := strings.Replace(string(raw), "file.upload", "file.delete", 1)
	_ = os.WriteFile(logPath, []byte(tampered), 0o600)

	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"audit-verify", "--log", logPath, "--pubkey", pubPath}, strings.NewReader(""), &out, &errOut); err == nil {
		t.Fatal("expected audit-verify to fail on tampered audit log")
	}
}

func TestInsertMDNSReachableURLPrefersDirectLANIP(t *testing.T) {
	base := []string{"https://192.168.0.129:8443", "https://127.0.0.1:8443"}
	got := insertMDNSReachableURL(base, "https://goshare-laptop.local:8443")
	want := []string{
		"https://192.168.0.129:8443",
		"https://goshare-laptop.local:8443",
		"https://127.0.0.1:8443",
	}
	if len(got) != len(want) {
		t.Fatalf("insertMDNSReachableURL len=%d (%v), want %v", len(got), got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("insertMDNSReachableURL[%d]=%q, want %q (full=%v)", i, got[i], want[i], got)
		}
	}

	// Loopback-only list places .local before 127.0.0.1
	loopOnly := insertMDNSReachableURL([]string{"https://127.0.0.1:8443"}, "https://goshare.local:8443")
	if len(loopOnly) != 2 || loopOnly[0] != "https://goshare.local:8443" || loopOnly[1] != "https://127.0.0.1:8443" {
		t.Fatalf("unexpected loopback ordering: %v", loopOnly)
	}
}

func TestResolveExistingConfigPathIgnoresUnrelatedDotEnv(t *testing.T) {
	for _, k := range []string{"JWT_SECRET", "JWT_ALG", "STORAGE_MASTER_KEY"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	tmp := t.TempDir()
	xdgCfg := filepath.Join(tmp, "xdg-config")
	xdgData := filepath.Join(tmp, "xdg-data")
	workDir := filepath.Join(tmp, "other-project")
	if err := os.MkdirAll(workDir, 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_DATA_HOME", xdgData)
	t.Setenv("HOME", filepath.Join(tmp, "fake-home"))

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(workDir); err != nil {
		t.Fatal(err)
	}

	// Unrelated project .env (no Go-Share keys) must NOT be picked up.
	unrelatedEnv := filepath.Join(workDir, ".env")
	if err := os.WriteFile(unrelatedEnv, []byte("DATABASE_URL=postgres://localhost/other\nJWT_SECRET=short\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveExistingConfigPath(""); got != "" {
		t.Fatalf("expected unrelated .env to be ignored, got %q", got)
	}

	// --auto-init in a directory with an unrelated .env must still create OS user go-share.env.
	cfgPath, created, err := prepareServeConfig("", "", true)
	if err != nil {
		t.Fatalf("prepareServeConfig(--auto-init) failed: %v", err)
	}
	wantUserCfg := filepath.Join(xdgCfg, "go-share", "go-share.env")
	if !created || cfgPath != wantUserCfg {
		t.Fatalf("prepareServeConfig = (%q, %v), want (%q, true)", cfgPath, created, wantUserCfg)
	}

	// Once user go-share.env exists, it MUST take precedence even over a Go-Share-looking local .env.
	if err := os.WriteFile(unrelatedEnv, []byte("# Go-Share local override\nSTORAGE_MASTER_KEY=0000\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resolveExistingConfigPath(""); got != wantUserCfg {
		t.Fatalf("expected OS user config %q to take precedence over local .env, got %q", wantUserCfg, got)
	}

	// Explicit --config .env must still be honored verbatim.
	if got := resolveExistingConfigPath(".env"); got != ".env" {
		t.Fatalf("expected explicit --config .env to be returned, got %q", got)
	}

	// Removing user config allows fallback to a genuine Go-Share local .env.
	if err := os.Remove(wantUserCfg); err != nil {
		t.Fatal(err)
	}
	if got := resolveExistingConfigPath(""); got != ".env" {
		t.Fatalf("expected genuine Go-Share .env fallback when no user config exists, got %q", got)
	}
}

func TestFormatConfigLoadErrorIncludesFilePath(t *testing.T) {
	baseErr := os.ErrInvalid
	withFile := formatConfigLoadError("/tmp/go-share.env", baseErr).Error()
	if !strings.Contains(withFile, "/tmp/go-share.env") || strings.Contains(withFile, "--auto-init") {
		t.Fatalf("unexpected error with file: %q", withFile)
	}
	withoutFile := formatConfigLoadError("", baseErr).Error()
	if !strings.Contains(withoutFile, "--auto-init") {
		t.Fatalf("expected --auto-init tip when no config file was loaded, got: %q", withoutFile)
	}
}

func TestAutoInitContainerEnvGuardAndInsecureHTTP(t *testing.T) {
	clearKeys := []string{"JWT_SECRET", "DB_DRIVER", "TLS_MODE", "STORAGE_MASTER_KEY", "HTTP_ADDR", "JWT_ALG"}
	resetEnv := func() {
		for _, k := range clearKeys {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
	}
	resetEnv()

	tmp := t.TempDir()
	xdgCfg := filepath.Join(tmp, "xdg-cfg")
	xdgData := filepath.Join(tmp, "xdg-data")
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_DATA_HOME", xdgData)
	t.Setenv("HOME", filepath.Join(tmp, "home"))

	origWD, _ := os.Getwd()
	workDir := filepath.Join(tmp, "empty-wd")
	_ = os.MkdirAll(workDir, 0o755)
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	_ = os.Chdir(workDir)

	// 1. Default auto-init=true with explicit server env var (Docker/K8s) MUST NOT create config file.
	t.Setenv("TLS_MODE", "off")
	t.Setenv("HTTP_ADDR", ":8080")
	gotPath, created, err := prepareServeConfigWithOptions("", "", true, false, false)
	if err != nil || created || gotPath != "" {
		t.Fatalf("expected env-var guard to skip default auto-init, got path=%q created=%v err=%v", gotPath, created, err)
	}

	// 2. Explicit --auto-init=true (autoInitExplicit=true) forces creation even when env vars are set.
	gotPath, created, err = prepareServeConfigWithOptions("", "", true, true, true)
	if err != nil || !created || gotPath == "" {
		t.Fatalf("expected explicit --auto-init=true to create config, got path=%q created=%v err=%v", gotPath, created, err)
	}
	raw, err := os.ReadFile(gotPath)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	if !strings.Contains(string(raw), "TLS_MODE=off") || !strings.Contains(string(raw), "HTTP_ADDR=:8080") {
		t.Fatalf("expected --insecure-http auto-init config to have TLS_MODE=off and HTTP_ADDR=:8080:\n%s", string(raw))
	}
	if !strings.Contains(string(raw), "AUDIT_LOG_PATH=") || !strings.Contains(string(raw), "STORAGE_MASTER_KEY=") {
		t.Fatalf("expected AUDIT_LOG_PATH and STORAGE_MASTER_KEY in auto-init config:\n%s", string(raw))
	}

	// 3. Default auto-init=true on a clean machine with NO env vars generates config automatically.
	resetEnv()
	_ = os.Remove(gotPath)
	gotPath2, created2, err := prepareServeConfigWithOptions("", "", true, false, false)
	if err != nil || !created2 || gotPath2 == "" {
		t.Fatalf("expected clean-machine default auto-init to create config, got path=%q created=%v err=%v", gotPath2, created2, err)
	}
}

func TestSystemServiceConfigCandidatesAndLoopbackMDNSGuard(t *testing.T) {
	t.Setenv("ProgramData", `C:\ProgramData`)
	winCands := systemServiceConfigCandidates("windows")
	if len(winCands) != 1 || !strings.HasSuffix(filepath.ToSlash(winCands[0]), "ProgramData/go-share/go-share.env") {
		t.Fatalf("unexpected windows service config candidates: %v", winCands)
	}
	linCands := systemServiceConfigCandidates("linux")
	if len(linCands) != 1 || linCands[0] != "/var/lib/go-share/go-share.env" {
		t.Fatalf("unexpected linux service config candidates: %v", linCands)
	}

	// Loopback listenAddr must return nil from selectMDNSIPs (never fall through to LAN interfaces).
	eps := []lan.Endpoint{
		{InterfaceName: "eth0", Addr: netip.MustParseAddr("192.168.1.50"), Class: lan.ClassLAN},
	}
	if ips := selectMDNSIPs(eps, "127.0.0.1:8443", lan.AdvertiseOptions{}); len(ips) != 0 {
		t.Fatalf("expected nil mDNS IPs for 127.0.0.1 bind, got %v", ips)
	}
	if ips := selectMDNSIPs(eps, "[::1]:8443", lan.AdvertiseOptions{}); len(ips) != 0 {
		t.Fatalf("expected nil mDNS IPs for ::1 bind, got %v", ips)
	}

	// Loopback HTTP_ADDR hosts (127.0.0.1, ::1, localhost) are treated as bindLoopback even when BIND_MODE=lan.
	for _, tc := range []struct {
		bindMode string
		addr     string
		want     bool
	}{
		{"loopback", ":8443", true},
		{"lan", "127.0.0.1:8443", true},
		{"lan", "[::1]:8443", true},
		{"lan", "localhost:8443", true},
		{"lan", ":8443", false},
		{"lan", "192.168.1.50:8443", false},
	} {
		if got := isLoopbackBind(tc.bindMode, tc.addr); got != tc.want {
			t.Fatalf("isLoopbackBind(%q, %q) = %v, want %v", tc.bindMode, tc.addr, got, tc.want)
		}
	}

	// System service config candidates are excluded from prepareServeConfigWithOptions (serve/start/tray)
	// and require actual read permission in resolveExistingConfigPath.
	t.Run("system service config isolation and read check", func(t *testing.T) {
		tmp := t.TempDir()
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "xdg-cfg"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "xdg-data"))
		t.Setenv("HOME", filepath.Join(tmp, "home"))
		for _, k := range []string{"JWT_SECRET", "DB_DRIVER", "TLS_MODE", "STORAGE_MASTER_KEY", "HTTP_ADDR"} {
			t.Setenv(k, "")
			_ = os.Unsetenv(k)
		}
		workDir := filepath.Join(tmp, "wd")
		_ = os.MkdirAll(workDir, 0o755)
		origWD, _ := os.Getwd()
		t.Cleanup(func() { _ = os.Chdir(origWD) })
		_ = os.Chdir(workDir)

		sysCfg := filepath.Join(tmp, "var-lib-go-share.env")
		if err := os.WriteFile(sysCfg, []byte("TLS_MODE=auto\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		origSysFn := systemServiceConfigCandidatesFn
		t.Cleanup(func() { systemServiceConfigCandidatesFn = origSysFn })
		systemServiceConfigCandidatesFn = func(string) []string { return []string{sysCfg} }

		// Readable system config is discovered by CLI tools (doctor/status/trust-ca).
		if got := resolveExistingConfigPath(""); got != sysCfg {
			t.Fatalf("expected readable system config %q from resolveExistingConfigPath, got %q", sysCfg, got)
		}
		// prepareServeConfigWithOptions (serve/start/tray) MUST exclude system service configs and auto-init user config.
		gotPath, created, err := prepareServeConfigWithOptions("", "", true, false, false)
		if err != nil || !created || gotPath == sysCfg {
			t.Fatalf("expected prepareServeConfigWithOptions to ignore system config and create user config, got path=%q created=%v err=%v", gotPath, created, err)
		}
		_ = os.Remove(gotPath)

		// Unreadable 0000 system config must NOT be returned by resolveExistingConfigPath.
		if runtime.GOOS != "windows" && os.Geteuid() != 0 {
			if err := os.Chmod(sysCfg, 0o000); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.Chmod(sysCfg, 0o600) })
			if got := resolveExistingConfigPath(""); got != "" {
				t.Fatalf("expected unreadable system config to be skipped, got %q", got)
			}
			if got := findUnreadableSystemServiceConfig(runtime.GOOS); got != sysCfg {
				t.Fatalf("expected findUnreadableSystemServiceConfig to report %q, got %q", sysCfg, got)
			}
		}
	})

	// Local Network permission error matcher
	if !isLocalNetworkPermissionError(fmt.Errorf("udp send: %w", syscall.EPERM)) {
		t.Fatal("expected EPERM to be recognized as local network permission error")
	}
	if !isLocalNetworkPermissionError(fmt.Errorf("udp send: %w", syscall.EHOSTUNREACH)) {
		t.Fatal("expected EHOSTUNREACH to be recognized as local network permission error")
	}
	if isLocalNetworkPermissionError(os.ErrNotExist) {
		t.Fatal("expected unrelated error not to match local network permission error")
	}
}

func TestDoctorHealthcheckHTTPAndHTTPSWithLocalCA(t *testing.T) {
	// 1. Plain HTTP 200 succeeds; 503 fails.
	status := http.StatusOK
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/healthz" {
			http.NotFound(w, r)
			return
		}
		w.WriteHeader(status)
	}))
	defer httpSrv.Close()

	httpAddr := strings.TrimPrefix(httpSrv.URL, "http://")
	if err := probeLocalHealthz(context.Background(), config.Config{
		HTTPAddr: httpAddr,
		TLSMode:  tlsutil.ModeOff,
	}, 2*time.Second); err != nil {
		t.Fatalf("expected HTTP 200 healthcheck to succeed, got %v", err)
	}

	status = http.StatusServiceUnavailable
	if err := probeLocalHealthz(context.Background(), config.Config{
		HTTPAddr: httpAddr,
		TLSMode:  tlsutil.ModeOff,
	}, 2*time.Second); err == nil {
		t.Fatal("expected HTTP 503 healthcheck to fail")
	}

	// 2. HTTPS with TLS_MODE=auto trusts the node's own local CA cert.
	certsDir := t.TempDir()
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:  certsDir,
		Hostnames: []string{"localhost"},
		IPs:       []netip.Addr{netip.MustParseAddr("127.0.0.1")},
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	tlsSrv := &http.Server{
		TLSConfig: mgr.TLSConfig(),
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/healthz" {
				w.WriteHeader(http.StatusOK)
				return
			}
			http.NotFound(w, r)
		}),
	}
	go func() { _ = tlsSrv.ServeTLS(ln, "", "") }()
	defer tlsSrv.Close()

	if err := probeLocalHealthz(context.Background(), config.Config{
		HTTPAddr:    ln.Addr().String(),
		TLSMode:     tlsutil.ModeAuto,
		TLSCertsDir: certsDir,
	}, 2*time.Second); err != nil {
		t.Fatalf("expected HTTPS TLS_MODE=auto healthcheck trusting local CA to succeed, got %v", err)
	}

	// Without the local CA directory, TLS verification must fail.
	if err := probeLocalHealthz(context.Background(), config.Config{
		HTTPAddr:    ln.Addr().String(),
		TLSMode:     tlsutil.ModeAuto,
		TLSCertsDir: t.TempDir(),
	}, 2*time.Second); err == nil {
		t.Fatal("expected HTTPS healthcheck without matching local CA to fail")
	}
}

