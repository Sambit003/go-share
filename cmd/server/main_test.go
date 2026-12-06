package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go-share/internal/crypto"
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
	if !strings.Contains(out.String(), "go-share init") {
		t.Fatalf("unexpected help output: %s", out.String())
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
