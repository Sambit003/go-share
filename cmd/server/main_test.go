package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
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
