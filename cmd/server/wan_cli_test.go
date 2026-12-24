package main

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"go-share/internal/config"
	"go-share/internal/wan"
)

func TestWANCLIFlagValidationAndQuickFailFast(t *testing.T) {
	// All four WAN modes accepted without --quick.
	for _, mode := range []string{"off", "overlay", "tsnet", "guest-funnel"} {
		if err := validateQuickAndWANFlags(false, mode, config.Config{LANOnly: true}); err != nil {
			t.Fatalf("expected --wan=%s without --quick to be valid, got %v", mode, err)
		}
	}

	// Unsupported WAN mode rejected.
	if err := validateQuickAndWANFlags(false, "public", config.Config{LANOnly: true}); err == nil {
		t.Fatal("expected unsupported --wan=public to fail")
	}

	// --quick MUST reject every non-off WAN mode (both CLI flag and config WAN_MODE).
	for _, mode := range []string{"overlay", "tsnet", "guest-funnel"} {
		if err := validateQuickAndWANFlags(true, mode, config.Config{LANOnly: true}); err == nil {
			t.Fatalf("expected --quick --wan=%s to fail fast", mode)
		}
		if err := validateQuickAndWANFlags(true, "", config.Config{LANOnly: true, WANMode: mode}); err == nil {
			t.Fatalf("expected --quick with WAN_MODE=%s to fail fast", mode)
		}
	}

	// On default zero-dep build (!tsnet), --wan=tsnet and --wan=guest-funnel fail fast with ErrTSNetNotBuilt.
	if !wan.TSNetBuildEnabled() {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("DB_DRIVER", "memory")
		t.Setenv("TLS_MODE", "off")
		t.Setenv("JWT_ALG", "MLDSA87")
		t.Setenv("HTTP_ADDR", "127.0.0.1:0")

		for _, mode := range []string{"tsnet", "guest-funnel"} {
			var out, errOut bytes.Buffer
			err := runServe([]string{"--auto-init=false", "--wan=" + mode}, &out, &errOut)
			if !errors.Is(err, wan.ErrTSNetNotBuilt) {
				t.Fatalf("runServe --wan=%s: expected ErrTSNetNotBuilt, got %v", mode, err)
			}
			for _, hint := range []string{"make build-wan", "-tags tsnet", "go-share-wan"} {
				if !strings.Contains(err.Error(), hint) {
					t.Fatalf("runServe --wan=%s error missing hint %q: %v", mode, hint, err)
				}
			}
		}
	}

	// Help text documents all WAN modes.
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	if !strings.Contains(out.String(), "--wan off|overlay|tsnet|guest-funnel") {
		t.Fatalf("expected help text to document --wan off|overlay|tsnet|guest-funnel")
	}
}

func TestRenderTSNetAuthQR(t *testing.T) {
	var buf bytes.Buffer
	renderTSNetAuthQR(&buf, "https://login.tailscale.com/a/test12345", false, false, false)
	out := buf.String()
	if !strings.Contains(out, "https://login.tailscale.com/a/test12345") {
		t.Fatalf("expected auth URL in output, got %q", out)
	}
	if strings.Contains(out, "38;2;") || strings.Contains(out, "48;2;") {
		t.Fatal("renderTSNetAuthQR must not emit 24-bit TrueColor escapes")
	}

	// Quiet or detached suppresses output.
	buf.Reset()
	renderTSNetAuthQR(&buf, "https://login.tailscale.com/a/test12345", false, true, false)
	if buf.Len() != 0 {
		t.Fatalf("expected detached mode to suppress QR output, got %q", buf.String())
	}
}
