package cli

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestNormalizeServerURL(t *testing.T) {
	tests := []struct {
		name    string
		raw     string
		want    string
		wantErr bool
	}{
		{name: "https with trailing slash", raw: "https://192.168.1.10:8443/", want: "https://192.168.1.10:8443"},
		{name: "uppercase scheme and host", raw: "HTTPS://MyHost.LOCAL:8443///", want: "https://myhost.local:8443"},
		{name: "strip default https port", raw: "https://files.example.com:443/", want: "https://files.example.com"},
		{name: "strip default http port", raw: "http://10.0.0.5:80", want: "http://10.0.0.5"},
		{name: "preserve non-default port", raw: "http://127.0.0.1:8080/", want: "http://127.0.0.1:8080"},
		{name: "ipv6 with port", raw: "https://[::1]:8443/", want: "https://[::1]:8443"},
		{name: "ipv6 default port", raw: "https://[2001:db8::1]:443", want: "https://[2001:db8::1]"},
		{name: "preserve subpath drop query", raw: "https://host.local:8443/sub/?foo=bar#frag", want: "https://host.local:8443/sub"},
		{name: "empty", raw: "   ", wantErr: true},
		{name: "non http scheme", raw: "ftp://192.168.1.5", wantErr: true},
		{name: "missing host", raw: "https:///path", wantErr: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got, err := NormalizeServerURL(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("NormalizeServerURL(%q) = %q, expected error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("NormalizeServerURL(%q) unexpected error: %v", tc.raw, err)
			}
			if got != tc.want {
				t.Fatalf("NormalizeServerURL(%q) = %q, want %q", tc.raw, got, tc.want)
			}
		})
	}
}

func TestCredentialStoreCRUDAndPermissions(t *testing.T) {
	credsDir := filepath.Join(t.TempDir(), "go-share")
	credsPath := filepath.Join(credsDir, "credentials.json")
	t.Setenv(EnvCredentialsFile, credsPath)

	gotPath, err := CredentialsPath()
	if err != nil {
		t.Fatalf("CredentialsPath: %v", err)
	}
	if gotPath != credsPath {
		t.Fatalf("CredentialsPath = %q, want %q", gotPath, credsPath)
	}

	// Non-existent file loads cleanly as empty store.
	store, err := LoadStore()
	if err != nil {
		t.Fatalf("LoadStore empty: %v", err)
	}
	if len(store.List()) != 0 {
		t.Fatalf("expected 0 entries, got %d", len(store.List()))
	}

	exp := time.Now().UTC().Add(15 * time.Minute).Truncate(time.Second)
	if err := Set(CredentialEntry{
		ServerURL:    "HTTPS://192.168.1.20:8443/",
		Email:        "alice@lan.local",
		AccessToken:  "access-1",
		RefreshToken: "refresh-1",
		ExpiresAt:    exp,
	}); err != nil {
		t.Fatalf("Set server 1: %v", err)
	}
	if err := Set(CredentialEntry{
		ServerURL:    "http://127.0.0.1:80/",
		Email:        "bob@lan.local",
		AccessToken:  "access-2",
		RefreshToken: "refresh-2",
		ExpiresAt:    exp,
	}); err != nil {
		t.Fatalf("Set server 2: %v", err)
	}

	// Verify strict Unix permissions (0700 dir, 0600 file).
	if runtime.GOOS != "windows" {
		dirInfo, err := os.Stat(credsDir)
		if err != nil {
			t.Fatalf("stat credsDir: %v", err)
		}
		if perm := dirInfo.Mode().Perm(); perm != 0o700 {
			t.Fatalf("credentials dir permissions = %04o, want 0700", perm)
		}
		fileInfo, err := os.Stat(credsPath)
		if err != nil {
			t.Fatalf("stat credsPath: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("credentials file permissions = %04o, want 0600", perm)
		}
	}

	// Verify normalized lookup works regardless of casing / trailing slash.
	got1, ok, err := Get("https://192.168.1.20:8443")
	if err != nil || !ok {
		t.Fatalf("Get server 1: ok=%v err=%v", ok, err)
	}
	if got1.ServerURL != "https://192.168.1.20:8443" || got1.Email != "alice@lan.local" ||
		got1.AccessToken != "access-1" || got1.RefreshToken != "refresh-1" || !got1.ExpiresAt.Equal(exp) {
		t.Fatalf("unexpected entry 1: %+v", got1)
	}

	got2, ok, err := Get("http://127.0.0.1")
	if err != nil || !ok {
		t.Fatalf("Get server 2: ok=%v err=%v", ok, err)
	}
	if got2.AccessToken != "access-2" {
		t.Fatalf("unexpected entry 2: %+v", got2)
	}

	// Atomic overwrite preserves 0600 and leaves no temp files behind.
	if err := Set(CredentialEntry{
		ServerURL:    "https://192.168.1.20:8443",
		Email:        "alice@lan.local",
		AccessToken:  "access-1-rotated",
		RefreshToken: "refresh-1-rotated",
		ExpiresAt:    exp.Add(time.Hour),
	}); err != nil {
		t.Fatalf("Set overwrite: %v", err)
	}
	entries, err := os.ReadDir(credsDir)
	if err != nil {
		t.Fatalf("readdir credsDir: %v", err)
	}
	for _, de := range entries {
		if strings.HasPrefix(de.Name(), ".credentials-") {
			t.Fatalf("found leftover temp file %q", de.Name())
		}
	}
	if runtime.GOOS != "windows" {
		fileInfo, err := os.Stat(credsPath)
		if err != nil {
			t.Fatalf("stat credsPath after overwrite: %v", err)
		}
		if perm := fileInfo.Mode().Perm(); perm != 0o600 {
			t.Fatalf("credentials file permissions after overwrite = %04o, want 0600", perm)
		}
	}

	// Delete single server.
	deleted, err := Delete("https://192.168.1.20:8443/")
	if err != nil || !deleted {
		t.Fatalf("Delete server 1: deleted=%v err=%v", deleted, err)
	}
	if _, ok, err := Get("https://192.168.1.20:8443"); err != nil || ok {
		t.Fatalf("expected server 1 to be deleted, ok=%v err=%v", ok, err)
	}
	if _, ok, err := Get("http://127.0.0.1"); err != nil || !ok {
		t.Fatalf("expected server 2 to remain, ok=%v err=%v", ok, err)
	}

	// DeleteAll clears remaining entries.
	n, err := DeleteAll()
	if err != nil || n != 1 {
		t.Fatalf("DeleteAll: n=%d err=%v", n, err)
	}
	reloaded, err := LoadStore()
	if err != nil {
		t.Fatalf("LoadStore after DeleteAll: %v", err)
	}
	if len(reloaded.List()) != 0 {
		t.Fatalf("expected 0 entries after DeleteAll, got %d", len(reloaded.List()))
	}
}

func TestCredentialEntryIsValid(t *testing.T) {
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	leeway := 30 * time.Second

	if (CredentialEntry{AccessToken: ""}).IsValid(now, leeway) {
		t.Fatal("empty access token should not be valid")
	}
	if !(CredentialEntry{AccessToken: "tok"}).IsValid(now, leeway) {
		t.Fatal("token with zero ExpiresAt should be treated as valid")
	}
	if !(CredentialEntry{AccessToken: "tok", ExpiresAt: now.Add(31 * time.Second)}).IsValid(now, leeway) {
		t.Fatal("token expiring after leeway should be valid")
	}
	if (CredentialEntry{AccessToken: "tok", ExpiresAt: now.Add(30 * time.Second)}).IsValid(now, leeway) {
		t.Fatal("token expiring at leeway boundary should be treated as expired")
	}
	if (CredentialEntry{AccessToken: "tok", ExpiresAt: now.Add(-1 * time.Second)}).IsValid(now, leeway) {
		t.Fatal("past token should be expired")
	}
}

func TestReadLineAndReadPasswordNonTTY(t *testing.T) {
	// Sequential ReadLine + ReadPassword on one reader must not lose bytes to buffering.
	r := strings.NewReader("  alice@example.com  \nmy secret pass \r\n")
	var promptBuf bytes.Buffer

	email, err := ReadLine(r, &promptBuf, "Email: ")
	if err != nil {
		t.Fatalf("ReadLine: %v", err)
	}
	if email != "alice@example.com" {
		t.Fatalf("email = %q, want %q", email, "alice@example.com")
	}

	pw, err := ReadPassword(r, &promptBuf, "Password: ")
	if err != nil {
		t.Fatalf("ReadPassword: %v", err)
	}
	if pw != "my secret pass " {
		t.Fatalf("password = %q, want %q (spaces must be preserved)", pw, "my secret pass ")
	}
	if promptBuf.String() != "Email: Password: " {
		t.Fatalf("unexpected prompt output %q", promptBuf.String())
	}

	// Password without trailing newline (e.g. `printf 'abc' | go-share login --password-stdin`).
	pw2, err := ReadPassword(strings.NewReader("no-newline-secret"), nil, "")
	if err != nil {
		t.Fatalf("ReadPassword no newline: %v", err)
	}
	if pw2 != "no-newline-secret" {
		t.Fatalf("pw2 = %q, want %q", pw2, "no-newline-secret")
	}

	// Empty reader returns io.EOF.
	if _, err := ReadPassword(strings.NewReader(""), nil, ""); !errors.Is(err, io.EOF) {
		t.Fatalf("expected io.EOF for empty reader, got %v", err)
	}

	// Non-TTY detection on strings.Reader, pipe, and /dev/null.
	if IsTerminal(strings.NewReader("x")) {
		t.Fatal("strings.Reader must not be detected as terminal")
	}
	pr, pwPipe, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer pr.Close()
	defer pwPipe.Close()
	if IsTerminal(pr) {
		t.Fatal("os.Pipe must not be detected as terminal")
	}
	if runtime.GOOS != "windows" {
		if devNull, err := os.Open(os.DevNull); err == nil {
			defer devNull.Close()
			if IsTerminal(devNull) {
				t.Fatal("/dev/null must not be detected as terminal")
			}
		}
	}
}
