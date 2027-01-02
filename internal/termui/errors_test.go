package termui

import (
	"bytes"
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestTranslateErrorMatrix(t *testing.T) {
	cases := []struct {
		name        string
		err         error
		wantSummary string
		wantHint    string
	}{
		{
			name:        "address already in use",
			err:         errors.New("listen tcp :8443: bind: address already in use"),
			wantSummary: "already using this port",
			wantHint:    "HTTP_ADDR=:9443 go-share",
		},
		{
			name:        "windows socket in use",
			err:         errors.New("bind: Only one usage of each socket address is normally permitted"),
			wantSummary: "already using this port",
			wantHint:    "go-share status",
		},
		{
			name:        "permission denied",
			err:         fmt.Errorf("open /etc/go-share.env: %w", os.ErrPermission),
			wantSummary: "didn't allow Go-Share",
			wantHint:    "sudo",
		},
		{
			name:        "x509 unknown authority typed",
			err:         x509.UnknownAuthorityError{},
			wantSummary: "doesn't trust Go-Share's private security certificate",
			wantHint:    "go-share trust-ca",
		},
		{
			name:        "x509 unknown authority text",
			err:         errors.New("Post \"https://192.168.0.5:8443\": x509: certificate signed by unknown authority"),
			wantSummary: "doesn't trust Go-Share's private security certificate",
			wantHint:    "go-share trust-ca",
		},
		{
			name:        "x509 expired",
			err:         x509.CertificateInvalidError{Reason: x509.Expired},
			wantSummary: "certificate has expired",
			wantHint:    "go-share tls rotate-root",
		},
		{
			name:        "connection refused",
			err:         errors.New("dial tcp 127.0.0.1:8443: connect: connection refused"),
			wantSummary: "doesn't appear to be running",
			wantHint:    "go-share start",
		},
		{
			name:        "no such host",
			err:         errors.New("dial tcp: lookup studio.local: no such host"),
			wantSummary: "Couldn't find that device",
			wantHint:    "go-share status",
		},
		{
			name:        "context deadline exceeded",
			err:         fmt.Errorf("probe failed: %w", context.DeadlineExceeded),
			wantSummary: "timed out",
			wantHint:    "go-share doctor",
		},
		{
			name:        "network unreachable",
			err:         errors.New("dial udp 224.0.0.251:5353: connect: network is unreachable"),
			wantSummary: "couldn't reach the local network",
			wantHint:    "Wi-Fi",
		},
		{
			name:        "http 401",
			err:         errors.New("request failed (HTTP 401): unauthorized"),
			wantSummary: "need to sign in",
			wantHint:    "go-share login",
		},
		{
			name:        "http 403",
			err:         errors.New("HTTP 403: forbidden"),
			wantSummary: "don't have permission",
			wantHint:    "go-share login",
		},
		{
			name:        "http 413",
			err:         errors.New("upload failed (HTTP 413): request entity too large"),
			wantSummary: "larger than the server's current upload limit",
			wantHint:    "MAX_UPLOAD_BYTES",
		},
		{
			name:        "disk full",
			err:         errors.New("write backup.tar.gz: no space left on device"),
			wantSummary: "out of free disk space",
			wantHint:    "Free up some storage space",
		},
		{
			name:        "no such file",
			err:         fmt.Errorf("stat missing.pdf: %w", os.ErrNotExist),
			wantSummary: "Couldn't find that file or folder",
			wantHint:    "Double-check the path",
		},
		{
			name:        "invalid credentials",
			err:         errors.New("login failed (HTTP 401): invalid credentials"),
			wantSummary: "email or password didn't match",
			wantHint:    "go-share login",
		},
		{
			name:        "already running",
			err:         errors.New("go-share is already running (pid=1234)"),
			wantSummary: "already running in the background",
			wantHint:    "go-share open",
		},
		{
			name:        "duplicate instance localdb lock",
			err:         errors.New("open embedded local database: localdb directory is already locked by another instance"),
			wantSummary: "Go-Share is already running on this computer.",
			wantHint:    "go-share status",
		},
		{
			name:        "duplicate instance state.lock path",
			err:         errors.New("lock /var/lib/go-share/state/state.lock: resource temporarily unavailable"),
			wantSummary: "Go-Share is already running on this computer.",
			wantHint:    "go-share stop",
		},
		{
			name:        "encryption disabled",
			err:         errors.New("create upload session failed (HTTP 503): encryption_disabled"),
			wantSummary: "Encrypted uploads aren't turned on",
			wantHint:    "go-share init",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			fe, ok := TranslateError(tc.err)
			if !ok {
				t.Fatalf("expected TranslateError to match %v", tc.err)
			}
			if !strings.Contains(fe.Summary, tc.wantSummary) {
				t.Fatalf("Summary=%q missing %q", fe.Summary, tc.wantSummary)
			}
			if !strings.Contains(fe.Hint, tc.wantHint) {
				t.Fatalf("Hint=%q missing %q", fe.Hint, tc.wantHint)
			}
			if fe.Detail == "" {
				t.Fatal("expected non-empty Detail")
			}
		})
	}

	t.Run("unmatched error passes through unchanged", func(t *testing.T) {
		if _, ok := TranslateError(errors.New("some bespoke validation problem")); ok {
			t.Fatal("expected unmatched error to return ok=false")
		}
		if _, ok := TranslateError(nil); ok {
			t.Fatal("expected nil error to return ok=false")
		}
	})

	t.Run("ErrorWithHint sanitizes ANSI and stays plain on non-TTY", func(t *testing.T) {
		var buf bytes.Buffer
		r := NewPlain(&buf)
		r.ErrorWithHint(errors.New("listen tcp :8443: bind: address already in use \x1b]0;pwn\x07\x1b[31m"))
		got := buf.String()
		if strings.Contains(got, "\x1b") || strings.Contains(got, "\x07") {
			t.Fatalf("non-TTY ErrorWithHint leaked escapes: %q", got)
		}
		for _, want := range []string{"error:", "already using this port", "What to do:", "detail:"} {
			if !strings.Contains(got, want) {
				t.Fatalf("ErrorWithHint missing %q in:\n%s", want, got)
			}
		}
	})

	t.Run("caller explicit hint takes precedence over TranslateError", func(t *testing.T) {
		var buf bytes.Buffer
		r := NewPlain(&buf)
		r.ErrorWithHint(errors.New("authentication required for https://box:8443\nhint: custom caller hint"))
		got := buf.String()
		if !strings.Contains(got, "hint: custom caller hint") {
			t.Fatalf("expected caller hint preserved, got:\n%s", got)
		}
	})
}
