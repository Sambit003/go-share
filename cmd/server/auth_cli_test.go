package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/cli"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/presence"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/termui"
)

func makeFakeJWT(exp time.Time) string {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"MLDSA87","typ":"JWT"}`))
	payload, _ := json.Marshal(map[string]any{
		"sub": "user-1",
		"exp": exp.Unix(),
	})
	body := base64.RawURLEncoding.EncodeToString(payload)
	return hdr + "." + body + ".fakesig"
}

func writeChunkedRefreshCookies(w http.ResponseWriter, token string) {
	if len(token) <= cliRefreshCookieChunkSize {
		http.SetCookie(w, &http.Cookie{
			Name:     cliRefreshCookieName,
			Value:    token,
			Path:     "/api/v1/auth",
			HttpOnly: true,
		})
		return
	}
	// Simulate server clearing legacy single cookie and writing chunks.
	http.SetCookie(w, &http.Cookie{
		Name:   cliRefreshCookieName,
		Value:  "",
		Path:   "/api/v1/auth",
		MaxAge: -1,
	})
	idx := 0
	for off := 0; off < len(token); off += cliRefreshCookieChunkSize {
		end := off + cliRefreshCookieChunkSize
		if end > len(token) {
			end = len(token)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     cliRefreshCookieChunkPref + strconv.Itoa(idx),
			Value:    token[off:end],
			Path:     "/api/v1/auth",
			HttpOnly: true,
		})
		idx++
	}
}

func TestRunLoginAndLogoutWithChunkedRefreshCookies(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "go-share", "credentials.json")
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")

	// >6.5 KB ML-DSA-87-sized refresh token spanning 3 Set-Cookie chunks.
	bigRefreshToken := "pqc-rt-" + strings.Repeat("A", 3000) + "-" + strings.Repeat("B", 3000) + "-" + strings.Repeat("C", 600)
	accessExp := time.Now().UTC().Add(15 * time.Minute).Truncate(time.Second)
	accessTok := makeFakeJWT(accessExp)

	var logoutCalled atomic.Int32
	var logoutReceivedCookie string

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/login":
			var in service.LoginInput
			if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
				http.Error(w, "bad json", http.StatusBadRequest)
				return
			}
			if in.Email != "alice@lan.local" || in.Password != "SuperSecret#1" {
				http.Error(w, `{"error":"invalid credentials"}`, http.StatusUnauthorized)
				return
			}
			// Set chunked refresh cookies and intentionally omit refresh_token from JSON body
			// to verify cookie reassembly.
			writeChunkedRefreshCookies(w, bigRefreshToken)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user": map[string]any{"id": "u1", "email": "alice@lan.local"},
				"tokens": map[string]any{
					"access_token": accessTok,
					"token_type":   "Bearer",
					"expires_in":   900,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/logout":
			logoutCalled.Add(1)
			logoutReceivedCookie = extractRefreshTokenFromCookies(r.Cookies())
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	err := runLoginIO(
		[]string{"--url", srv.URL + "/", "--email", "alice@lan.local", "--password-stdin"},
		strings.NewReader("SuperSecret#1\n"),
		&out,
		&errOut,
	)
	if err != nil {
		t.Fatalf("runLoginIO: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "alice@lan.local") {
		t.Fatalf("unexpected login output: %q", out.String())
	}

	if runtime.GOOS != "windows" {
		fi, err := os.Stat(credsPath)
		if err != nil {
			t.Fatalf("stat credentials.json: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("credentials.json mode = %04o, want 0600", perm)
		}
	}

	entry, ok, err := cli.Get(srv.URL)
	if err != nil || !ok {
		t.Fatalf("cli.Get after login: ok=%v err=%v", ok, err)
	}
	if entry.AccessToken != accessTok {
		t.Fatalf("saved access token mismatch")
	}
	if entry.RefreshToken != bigRefreshToken {
		t.Fatalf("reassembled chunked refresh token mismatch (got len=%d, want len=%d)", len(entry.RefreshToken), len(bigRefreshToken))
	}
	if !entry.ExpiresAt.Equal(accessExp) {
		t.Fatalf("saved expires_at = %v, want %v", entry.ExpiresAt, accessExp)
	}

	// Logout should hit /api/v1/auth/logout with the chunked refresh cookies and delete local entry.
	out.Reset()
	errOut.Reset()
	if err := runLogoutIO([]string{"--url", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runLogoutIO: %v", err)
	}
	if logoutCalled.Load() != 1 {
		t.Fatalf("expected 1 remote logout call, got %d", logoutCalled.Load())
	}
	if logoutReceivedCookie != bigRefreshToken {
		t.Fatalf("remote logout did not receive reassembled chunked cookie")
	}
	if _, ok, err := cli.Get(srv.URL); err != nil || ok {
		t.Fatalf("expected credentials to be deleted after logout, ok=%v err=%v", ok, err)
	}

	// Repeating logout is idempotent.
	out.Reset()
	if err := runLogoutIO([]string{"--url", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("second runLogoutIO: %v", err)
	}
	if !strings.Contains(out.String(), "No saved credentials") {
		t.Fatalf("unexpected second logout output: %q", out.String())
	}
}

func TestRunLoginInteractivePromptsAndLogoutAll(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "go-share", "credentials.json")
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			var in service.LoginInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Email != "bob@lan.local" || in.Password != "Pass With Spaces!" {
				http.Error(w, `{"error":"bad creds"}`, http.StatusUnauthorized)
				return
			}
			writeChunkedRefreshCookies(w, "short-refresh-token")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user": map[string]any{"email": in.Email},
				"tokens": map[string]any{
					"access_token": "opaque-access-tok",
					"expires_in":   600,
				},
			})
		case "/api/v1/auth/logout":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	if err := runLoginIO(
		[]string{"--url", srv.URL},
		strings.NewReader("bob@lan.local\nPass With Spaces!\n"),
		&out,
		&errOut,
	); err != nil {
		t.Fatalf("interactive runLoginIO: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(errOut.String(), "Email:") || !strings.Contains(errOut.String(), "Password:") {
		t.Fatalf("expected interactive prompts on stderr, got %q", errOut.String())
	}

	// Add a second unreachable server to verify `--all` removes all entries even if offline.
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:   "http://127.0.0.1:1",
		Email:       "offline@lan.local",
		AccessToken: "offline-tok",
	}); err != nil {
		t.Fatalf("seed offline entry: %v", err)
	}

	out.Reset()
	if err := runLogoutIO([]string{"--all"}, &out, &errOut); err != nil {
		t.Fatalf("runLogoutIO --all: %v", err)
	}
	if !strings.Contains(out.String(), "2 server(s)") {
		t.Fatalf("expected logout --all to report 2 servers, got %q", out.String())
	}
	store, err := cli.LoadStore()
	if err != nil {
		t.Fatalf("LoadStore: %v", err)
	}
	if len(store.List()) != 0 {
		t.Fatalf("expected empty store after logout --all, got %d entries", len(store.List()))
	}
}

func TestResolveCLITokenPrecedenceAndTransparentRefresh(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "go-share", "credentials.json")
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")

	initialRefresh := "rt-v1-" + strings.Repeat("X", 6500)
	rotatedRefresh := "rt-v2-" + strings.Repeat("Y", 6500)
	freshExp := time.Now().UTC().Add(20 * time.Minute).Truncate(time.Second)
	freshAccess := makeFakeJWT(freshExp)

	var refreshCalls atomic.Int32
	var loginCalls atomic.Int32

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/login":
			loginCalls.Add(1)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user": map[string]any{"email": "flag@lan.local"},
				"tokens": map[string]any{
					"access_token":  "flag-login-access",
					"refresh_token": "flag-login-refresh",
					"expires_in":    900,
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/refresh":
			refreshCalls.Add(1)
			gotCookie := extractRefreshTokenFromCookies(r.Cookies())
			if gotCookie != initialRefresh {
				http.Error(w, `{"error":"invalid refresh cookie"}`, http.StatusUnauthorized)
				return
			}
			writeChunkedRefreshCookies(w, rotatedRefresh)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tokens": map[string]any{
					"access_token": freshAccess,
					"token_type":   "Bearer",
					"expires_in":   1200,
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Seed an expired saved session (within 30s leeway -> triggers refresh).
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:    srv.URL,
		Email:        "saved@lan.local",
		AccessToken:  "stale-access",
		RefreshToken: initialRefresh,
		ExpiresAt:    time.Now().UTC().Add(10 * time.Second),
	}); err != nil {
		t.Fatalf("seed expired credential: %v", err)
	}

	// 1. Explicit --token wins over everything.
	tok, err := resolveCLIToken(srv.Client(), srv.URL, "explicit-flag-token", "flag@lan.local", "pw")
	if err != nil || tok != "explicit-flag-token" {
		t.Fatalf("explicit token precedence failed: tok=%q err=%v", tok, err)
	}
	if loginCalls.Load() != 0 || refreshCalls.Load() != 0 {
		t.Fatalf("expected 0 HTTP calls when explicit token provided")
	}

	// 2. GOSHARE_TOKEN wins over email/password and saved credentials.
	t.Setenv("GOSHARE_TOKEN", "env-token")
	tok, err = resolveCLIToken(srv.Client(), srv.URL, "", "flag@lan.local", "pw")
	if err != nil || tok != "env-token" {
		t.Fatalf("env token precedence failed: tok=%q err=%v", tok, err)
	}
	t.Setenv("GOSHARE_TOKEN", "")

	// 3. Explicit --email + --password wins over saved credentials and does NOT overwrite credentials.json.
	tok, err = resolveCLIToken(srv.Client(), srv.URL, "", "flag@lan.local", "pw")
	if err != nil || tok != "flag-login-access" {
		t.Fatalf("explicit email/password login failed: tok=%q err=%v", tok, err)
	}
	if loginCalls.Load() != 1 || refreshCalls.Load() != 0 {
		t.Fatalf("expected 1 login call and 0 refresh calls, got login=%d refresh=%d", loginCalls.Load(), refreshCalls.Load())
	}

	// 4. Omitting flags loads saved credentials, detects expiry within 30s leeway, refreshes via cookie,
	//    and persists the rotated access + refresh tokens back to credentials.json (0600).
	tok, err = resolveCLIToken(srv.Client(), srv.URL, "", "", "")
	if err != nil {
		t.Fatalf("transparent refresh failed: %v", err)
	}
	if tok != freshAccess {
		t.Fatalf("refreshed token = %q, want %q", tok, freshAccess)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected 1 refresh call, got %d", refreshCalls.Load())
	}

	persisted, ok, err := cli.Get(srv.URL)
	if err != nil || !ok {
		t.Fatalf("cli.Get after refresh: ok=%v err=%v", ok, err)
	}
	if persisted.AccessToken != freshAccess || persisted.RefreshToken != rotatedRefresh {
		t.Fatalf("rotated tokens not persisted properly: access=%q refreshLen=%d", persisted.AccessToken, len(persisted.RefreshToken))
	}
	if !persisted.ExpiresAt.Equal(freshExp) {
		t.Fatalf("persisted expires_at = %v, want %v", persisted.ExpiresAt, freshExp)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(credsPath)
		if err != nil {
			t.Fatalf("stat credentials.json after refresh: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("credentials.json mode after refresh = %04o, want 0600", perm)
		}
	}

	// 5. Subsequent call uses the cached fresh token with zero additional HTTP calls.
	tok2, err := resolveCLIToken(srv.Client(), srv.URL, "", "", "")
	if err != nil || tok2 != freshAccess {
		t.Fatalf("cached fresh token lookup failed: tok=%q err=%v", tok2, err)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected cached token to avoid extra refresh calls, got %d", refreshCalls.Load())
	}
}

func TestRunSendUsesPersistedCLICredentialsEndToEnd(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "go-share", "credentials.json")
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")
	t.Setenv("GOSHARE_EMAIL", "")
	t.Setenv("GOSHARE_PASSWORD", "")

	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("storage.NewLocalStorage: %v", err)
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	envCipher, err := crypto.NewEnvelopeCipher(masterKey, 10000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	jwtSecret := make([]byte, 32)
	_, _ = rand.Read(jwtSecret)
	tokens, err := auth.NewTokenManager(jwtSecret, "go-share-test", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	hasher := crypto.NewPasswordHasher(10000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	uploadMgr, err := service.NewUploadSessionManager(t.TempDir(), fileSvc, 5<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		UploadService:  uploadMgr,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		LANOnly:        true,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	if _, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "cli-user@lan.local",
		Name:     "CLI User",
		Password: "Password123!",
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Step 1: Login once via `go-share login`.
	var out, errOut bytes.Buffer
	if err := runLoginIO(
		[]string{"--url", srv.URL, "--email", "cli-user@lan.local", "--password-stdin"},
		strings.NewReader("Password123!\n"),
		&out,
		&errOut,
	); err != nil {
		t.Fatalf("runLoginIO: %v (stderr=%s)", err, errOut.String())
	}

	// Step 2: Run `go-share send` with ZERO --token/--email/--password flags.
	srcFile := filepath.Join(t.TempDir(), "hello.txt")
	if err := os.WriteFile(srcFile, []byte("persisted-login-upload"), 0o644); err != nil {
		t.Fatalf("write srcFile: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := runSend([]string{srcFile, "--to", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runSend with saved credentials: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "[OK] hello.txt") {
		t.Fatalf("unexpected send output: %q", out.String())
	}

	// Step 3: Expire the saved access token and verify `runSend` transparently refreshes
	//         against the real httpapi /api/v1/auth/refresh handler and uploads a second file.
	saved, ok, err := cli.Get(srv.URL)
	if err != nil || !ok {
		t.Fatalf("cli.Get: ok=%v err=%v", ok, err)
	}
	oldAccess := saved.AccessToken
	saved.ExpiresAt = time.Now().UTC().Add(-time.Minute)
	if err := cli.Set(saved); err != nil {
		t.Fatalf("cli.Set expired: %v", err)
	}

	srcFile2 := filepath.Join(t.TempDir(), "after-refresh.txt")
	if err := os.WriteFile(srcFile2, []byte("refreshed-login-upload"), 0o644); err != nil {
		t.Fatalf("write srcFile2: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := runSend([]string{srcFile2, "--to", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runSend after token expiry: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "[OK] after-refresh.txt") {
		t.Fatalf("unexpected second send output: %q", out.String())
	}

	updated, ok, err := cli.Get(srv.URL)
	if err != nil || !ok {
		t.Fatalf("cli.Get after refresh: ok=%v err=%v", ok, err)
	}
	if updated.AccessToken == "" || updated.AccessToken == oldAccess {
		t.Fatalf("expected rotated access token to be persisted")
	}
	if !updated.IsValid(time.Now().UTC(), cliTokenExpiryLeeway) {
		t.Fatalf("expected refreshed entry to have valid future ExpiresAt, got %v", updated.ExpiresAt)
	}
}

func TestRunLoginTLSCAAndInsecureFlags(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "go-share", "credentials.json")
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/login" {
			writeChunkedRefreshCookies(w, "tls-refresh")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user":   map[string]any{"email": "tls@lan.local"},
				"tokens": map[string]any{"access_token": "tls-access", "expires_in": 900},
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer tlsSrv.Close()

	// Write the test server's self-signed certificate to a PEM file for --ca testing.
	caFile := filepath.Join(t.TempDir(), "test-ca.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write caFile: %v", err)
	}

	// 1. Without --ca or --insecure, untrusted TLS cert fails.
	var out, errOut bytes.Buffer
	if err := runLoginIO(
		[]string{"--url", tlsSrv.URL, "--email", "tls@lan.local", "--password-stdin"},
		strings.NewReader("pw\n"),
		&out,
		&errOut,
	); err == nil {
		t.Fatal("expected TLS verification failure without --ca or --insecure")
	}

	// 2. With --ca, login succeeds.
	out.Reset()
	errOut.Reset()
	if err := runLoginIO(
		[]string{"--url", tlsSrv.URL, "--email", "tls@lan.local", "--password-stdin", "--ca", caFile},
		strings.NewReader("pw\n"),
		&out,
		&errOut,
	); err != nil {
		t.Fatalf("runLoginIO --ca failed: %v", err)
	}

	// 3. With --insecure, login succeeds.
	out.Reset()
	errOut.Reset()
	if err := runLoginIO(
		[]string{"--url", tlsSrv.URL, "--email", "tls@lan.local", "--password-stdin", "--insecure"},
		strings.NewReader("pw\n"),
		&out,
		&errOut,
	); err != nil {
		t.Fatalf("runLoginIO --insecure failed: %v", err)
	}
}

func TestLoginLogoutTTYHeaderCardAndHints(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "go-share", "credentials.json")
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			var in service.LoginInput
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Password != "GoodPass!1" {
				http.Error(w, `{"error":"invalid credentials"}`, http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"user":   map[string]any{"email": in.Email},
				"tokens": map[string]any{"access_token": "tty-tok", "expires_in": 900},
			})
		case "/api/v1/auth/logout":
			w.WriteHeader(http.StatusNoContent)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Auth error carries actionable hint:
	if _, err := resolveCLIToken(srv.Client(), srv.URL, "", "", ""); err == nil || !strings.Contains(err.Error(), "\nhint:") {
		t.Fatalf("expected missing credentials error with hint:, got %v", err)
	}

	// 2. Interactive TTY login renders Sign In header + Server KV + prompts on errOut and success card on out.
	var outBuf, errBuf bytes.Buffer
	caps := termui.Caps{IsTTY: true, Unicode: true, Profile: termui.ProfileTrueColor, Width: 100}
	err := runLoginWithUI(
		[]string{"--url", srv.URL},
		strings.NewReader("tty@lan.local\nGoodPass!1\n"),
		termui.NewWithCaps(&outBuf, caps),
		termui.NewWithCaps(&errBuf, caps),
	)
	if err != nil {
		t.Fatalf("runLoginWithUI: %v", err)
	}
	plainErr := termui.StripANSI(errBuf.String())
	for _, want := range []string{"Go-Share", "Sign In", "Server", srv.URL, "Email:", "Password:"} {
		if !strings.Contains(plainErr, want) {
			t.Fatalf("TTY login errOut missing %q:\n%s", want, plainErr)
		}
	}
	plainOut := termui.StripANSI(outBuf.String())
	for _, want := range []string{"✓ Logged in to", srv.URL, "tty@lan.local", "Credentials", "(0600)"} {
		if !strings.Contains(plainOut, want) {
			t.Fatalf("TTY login out missing %q:\n%s", want, plainOut)
		}
	}
	if strings.Contains(outBuf.String(), "[36m") || strings.Contains(errBuf.String(), "[36m") {
		t.Fatalf("found forbidden Cyan ANSI in login output")
	}

	// 3. TTY logout --all preserves "1 server(s)" and idempotent logout preserves "No saved credentials".
	outBuf.Reset()
	errBuf.Reset()
	if err := runLogoutWithUI([]string{"--all"}, termui.NewWithCaps(&outBuf, caps), termui.NewWithCaps(&errBuf, caps)); err != nil {
		t.Fatalf("runLogoutWithUI --all: %v", err)
	}
	if !strings.Contains(termui.StripANSI(outBuf.String()), "1 server(s)") {
		t.Fatalf("TTY logout --all output mismatch: %q", termui.StripANSI(outBuf.String()))
	}
	outBuf.Reset()
	if err := runLogoutWithUI([]string{"--url", srv.URL}, termui.NewWithCaps(&outBuf, caps), termui.NewWithCaps(&errBuf, caps)); err != nil {
		t.Fatalf("second runLogoutWithUI: %v", err)
	}
	if !strings.Contains(termui.StripANSI(outBuf.String()), "No saved credentials") {
		t.Fatalf("TTY empty logout output mismatch: %q", termui.StripANSI(outBuf.String()))
	}
}

func TestRunLoginCAPersistsForRemoteSendWithoutCA(t *testing.T) {
	tmp := t.TempDir()
	credsPath := filepath.Join(tmp, "client-home", "go-share", "credentials.json")
	t.Setenv("HOME", filepath.Join(tmp, "client-home"))
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "client-xdg-cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "client-xdg-data"))
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")
	t.Setenv("GOSHARE_EMAIL", "")
	t.Setenv("GOSHARE_PASSWORD", "")

	// Isolated working directory with no local go-share.env or ./data/certs/ca.crt.
	clientWD := filepath.Join(tmp, "wd")
	if err := os.MkdirAll(clientWD, 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(clientWD); err != nil {
		t.Fatal(err)
	}

	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(filepath.Join(tmp, "server-uploads"))
	if err != nil {
		t.Fatalf("storage.NewLocalStorage: %v", err)
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	envCipher, err := crypto.NewEnvelopeCipher(masterKey, 10000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	jwtSecret := make([]byte, 32)
	_, _ = rand.Read(jwtSecret)
	tokens, err := auth.NewTokenManager(jwtSecret, "go-share-test", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	hasher := crypto.NewPasswordHasher(10000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	uploadMgr, err := service.NewUploadSessionManager(filepath.Join(tmp, "server-staging"), fileSvc, 5<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	if _, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "remote@lan.local",
		Name:     "Remote User",
		Password: "Password123!",
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		UploadService:  uploadMgr,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		LANOnly:        true,
	})
	tlsSrv := httptest.NewTLSServer(handler)
	defer tlsSrv.Close()

	caFile := filepath.Join(tmp, "remote-ca.crt")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw})
	if err := os.WriteFile(caFile, certPEM, 0o600); err != nil {
		t.Fatalf("write caFile: %v", err)
	}

	// 1. Login once with --ca.
	var out, errOut bytes.Buffer
	if err := runLoginIO(
		[]string{"--url", tlsSrv.URL, "--email", "remote@lan.local", "--password-stdin", "--ca", caFile},
		strings.NewReader("Password123!\n"),
		&out,
		&errOut,
	); err != nil {
		t.Fatalf("runLoginIO --ca failed: %v (stderr=%s)", err, errOut.String())
	}

	// Verify CAPath persisted as clean absolute path.
	entry, ok, err := cli.Get(tlsSrv.URL)
	if err != nil || !ok {
		t.Fatalf("cli.Get after login: ok=%v err=%v", ok, err)
	}
	wantAbsCA, _ := filepath.Abs(caFile)
	if entry.CAPath != wantAbsCA {
		t.Fatalf("saved CAPath = %q, want %q", entry.CAPath, wantAbsCA)
	}

	// 2. Run `go-share send <file>` with NO --to and NO --ca -> must trust saved CAPath cleanly!
	srcFile := filepath.Join(tmp, "photo.txt")
	if err := os.WriteFile(srcFile, []byte("remote-https-upload"), 0o644); err != nil {
		t.Fatalf("write srcFile: %v", err)
	}
	out.Reset()
	errOut.Reset()
	if err := runSend([]string{srcFile}, &out, &errOut); err != nil {
		t.Fatalf("runSend without --ca failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "[OK] photo.txt") {
		t.Fatalf("unexpected send output: %q", out.String())
	}

	// 3. Saved CA is scoped per server: a different untrusted TLS server MUST still fail TLS verification.
	otherTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer otherTLS.Close()
	otherClient := newLANHTTPClientForServer(5*time.Second, otherTLS.URL)
	if resp, err := otherClient.Get(otherTLS.URL); err == nil {
		_ = resp.Body.Close()
		t.Fatal("expected unrelated TLS server to reject connection (saved CA must stay scoped per server)")
	}
}

func TestLoopbackControlCLISessionEndpointAndSudoGuard(t *testing.T) {
	tmp := t.TempDir()
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(filepath.Join(tmp, "uploads"))
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	jwtSecret := make([]byte, 32)
	_, _ = rand.Read(jwtSecret)
	tokens, err := auth.NewTokenManager(jwtSecret, "go-share-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	pqcSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(tmp, "signing.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}
	auditPath := filepath.Join(tmp, "audit.jsonl")
	auditLog, err := audit.Open(auditPath, pqcSigner, "node-test-1")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	defer auditLog.Close()

	hasher := crypto.NewPasswordHasher(1000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, nil)
	presenceReg := presence.NewRegistry(presence.DefaultDisconnectGrace)
	defer presenceReg.Close()

	apiHandler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		Presence:       presenceReg,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		LANOnly:        true,
	})
	apiSrv := httptest.NewServer(apiHandler)
	defer apiSrv.Close()

	// 1. Control server with CLI_LOCAL_AUTH enabled (wired to newCLILocalSessionIssuer).
	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLISession: newCLILocalSessionIssuer(mem.Users(), tokens, auditLog),
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	defer closeCtrl()

	ctrlClient := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	doCtrl := func(method, tok string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+ctrlAddr+"/cli-session", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if tok != "" {
			req.Header.Set(controlTokenHeader, tok)
		}
		resp, err := ctrlClient.Do(req)
		if err != nil {
			t.Fatalf("ctrlClient.Do: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	// GET -> 405 Method Not Allowed + Cache-Control: no-store
	resp, _ := doCtrl(http.MethodGet, ctrlToken)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /cli-session status = %d, want 405", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store, got %q", resp.Header.Get("Cache-Control"))
	}

	// Missing / wrong control token -> 401 Unauthorized
	resp, _ = doCtrl(http.MethodPost, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /cli-session without token status = %d, want 401", resp.StatusCode)
	}
	resp, _ = doCtrl(http.MethodPost, "wrong-token")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /cli-session with wrong token status = %d, want 401", resp.StatusCode)
	}

	// Zero users -> 409 Conflict with code=setup_required
	resp, body := doCtrl(http.MethodPost, ctrlToken)
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("POST /cli-session with 0 users status = %d, want 409 (body=%s)", resp.StatusCode, string(body))
	}
	var conflictErr cliLocalSessionError
	if err := json.Unmarshal(body, &conflictErr); err != nil || conflictErr.Code != "setup_required" {
		t.Fatalf("expected setup_required conflict error, got %q", string(body))
	}

	// Seed a non-admin member (earlier), a later admin, and two admins tied on CreatedAt to test deterministic selection.
	t0 := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	for _, u := range []domain.User{
		{ID: "member-0", Email: "member@lan.local", Name: "Member", Role: domain.RoleMember, PasswordHash: "x", CreatedAt: t0.Add(-time.Hour), UpdatedAt: t0},
		{ID: "admin-b", Email: "admin-b@lan.local", Name: "Admin B", Role: domain.RoleAdmin, PasswordHash: "x", CreatedAt: t0, UpdatedAt: t0},
		{ID: "admin-a", Email: "admin-a@lan.local", Name: "Admin A", Role: domain.RoleAdmin, PasswordHash: "x", CreatedAt: t0, UpdatedAt: t0},
		{ID: "admin-c", Email: "admin-c@lan.local", Name: "Admin C", Role: domain.RoleAdmin, PasswordHash: "x", CreatedAt: t0.Add(time.Hour), UpdatedAt: t0},
	} {
		uCopy := u
		if err := mem.Users().CreateUserWithRole(t.Context(), &uCopy, uCopy.Role); err != nil {
			t.Fatalf("seed user %s: %v", uCopy.ID, err)
		}
	}

	// Valid POST /cli-session -> 200 OK, selects earliest admin ("admin-a" via ID tie-break), NO refresh_token!
	resp, body = doCtrl(http.MethodPost, ctrlToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /cli-session status = %d, want 200 (body=%s)", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on 200, got %q", resp.Header.Get("Cache-Control"))
	}
	if strings.Contains(string(body), "refresh_token") {
		t.Fatalf("SECURITY FAILURE: /cli-session response must never include refresh_token: %s", string(body))
	}

	var sess cliLocalSessionResponse
	if err := json.Unmarshal(body, &sess); err != nil {
		t.Fatalf("decode cli-session: %v", err)
	}
	if sess.AccessToken == "" {
		t.Fatal("expected non-empty access_token")
	}
	if sess.User.ID != "admin-a" || sess.User.Email != "admin-a@lan.local" || sess.User.Role != domain.RoleAdmin {
		t.Fatalf("expected earliest admin-a selected, got %+v", sess.User)
	}

	// Verify issued token is strictly an access token (NOT sudo, NOT refresh).
	claims, err := tokens.Verify(sess.AccessToken, auth.TokenTypeAccess)
	if err != nil {
		t.Fatalf("tokens.Verify access failed: %v", err)
	}
	if claims.Subject != "admin-a" || claims.Role != domain.RoleAdmin {
		t.Fatalf("unexpected claims: %+v", claims)
	}
	if _, err := tokens.Verify(sess.AccessToken, auth.TokenTypeSudo); err == nil {
		t.Fatal("SECURITY FAILURE: /cli-session token must NOT verify as TokenTypeSudo")
	}

	// Verify token works against protected endpoint GET /api/v1/devices.
	devReq, _ := http.NewRequest(http.MethodGet, apiSrv.URL+"/api/v1/devices", nil)
	devReq.Header.Set("Authorization", "Bearer "+sess.AccessToken)
	devResp, err := apiSrv.Client().Do(devReq)
	if err != nil {
		t.Fatalf("GET /api/v1/devices: %v", err)
	}
	_ = devResp.Body.Close()
	if devResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/devices with /cli-session token status = %d, want 200", devResp.StatusCode)
	}

	// Verify token is REJECTED by requireSudo (DELETE /api/v1/files/trash), both without and with X-GoShare-Sudo=accessToken!
	for _, tc := range []struct {
		name       string
		sudoHeader string
	}{
		{"without sudo header", ""},
		{"passing access token as X-GoShare-Sudo", sess.AccessToken},
	} {
		sudoReq, _ := http.NewRequest(http.MethodDelete, apiSrv.URL+"/api/v1/files/trash", nil)
		sudoReq.Header.Set("Authorization", "Bearer "+sess.AccessToken)
		if tc.sudoHeader != "" {
			sudoReq.Header.Set("X-GoShare-Sudo", tc.sudoHeader)
		}
		sudoResp, err := apiSrv.Client().Do(sudoReq)
		if err != nil {
			t.Fatalf("DELETE /api/v1/files/trash (%s): %v", tc.name, err)
		}
		sudoBody, _ := io.ReadAll(sudoResp.Body)
		_ = sudoResp.Body.Close()
		if sudoResp.StatusCode != http.StatusForbidden {
			t.Fatalf("SECURITY FAILURE (%s): requireSudo endpoint returned HTTP %d, want 403 (body=%s)", tc.name, sudoResp.StatusCode, string(sudoBody))
		}
	}

	// Verify audit trail recorded auth.cli_local_session.
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditRaw), `"action":"auth.cli_local_session"`) {
		t.Fatalf("expected auth.cli_local_session event in audit log, got:\n%s", string(auditRaw))
	}

	// 2. Control server with CLI_LOCAL_AUTH=false (IssueCLISession: nil) -> 403 Forbidden.
	ctrlOffAddr, ctrlOffTok, closeCtrlOff, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks(off): %v", err)
	}
	defer closeCtrlOff()

	offReq, _ := http.NewRequest(http.MethodPost, "http://"+ctrlOffAddr+"/cli-session", nil)
	offReq.Header.Set(controlTokenHeader, ctrlOffTok)
	offResp, err := ctrlClient.Do(offReq)
	if err != nil {
		t.Fatalf("POST /cli-session (disabled): %v", err)
	}
	_ = offResp.Body.Close()
	if offResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /cli-session when CLI_LOCAL_AUTH=false status = %d, want 403", offResp.StatusCode)
	}
}

func TestResolveCLITokenLocalDaemonAutoAuthAndSecurityGuards(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	credsPath := filepath.Join(tmp, "credentials.json")
	t.Setenv("DB_LOCAL_DIR", stateDir)
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")
	t.Setenv("GOSHARE_EMAIL", "")
	t.Setenv("GOSHARE_PASSWORD", "")

	var cliSessionCalls atomic.Int32
	var setupRequired atomic.Bool

	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLISession: func(ctx context.Context) (*cliLocalSessionResponse, int, error) {
			cliSessionCalls.Add(1)
			if setupRequired.Load() {
				return nil, http.StatusConflict, &controlAPIError{
					Code:    "setup_required",
					Message: "no account created yet",
				}
			}
			return &cliLocalSessionResponse{
				AccessToken: "local-owner-access-jwt",
				ExpiresIn:   900,
				User: cliLocalSessionUser{
					ID:    "admin-1",
					Email: "owner@lan.local",
					Role:  domain.RoleAdmin,
				},
			}, http.StatusOK, nil
		},
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	defer closeCtrl()

	pidFile := filepath.Join(stateDir, "go-share.pid")
	writePID := func(st daemonState) {
		t.Helper()
		if err := writeDaemonState(pidFile, st); err != nil {
			t.Fatalf("writeDaemonState: %v", err)
		}
	}

	// Daemon advertises a LAN IP URL (https://192.168.0.105:8443) and listens on port 8443.
	writePID(daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		URL:          "https://192.168.0.105:8443",
		ListenPort:   8443,
		ControlAddr:  ctrlAddr,
		ControlToken: ctrlToken,
	})

	// 1. Succeeds with zero saved credentials against matching loopback URL + matching port.
	for _, localURL := range []string{"https://127.0.0.1:8443", "https://localhost:8443", "https://[::1]:8443"} {
		access, refresh, err := resolveCLITokenPair(context.Background(), nil, localURL, "", "", "")
		if err != nil {
			t.Fatalf("resolveCLITokenPair(%s) failed: %v", localURL, err)
		}
		if access != "local-owner-access-jwt" || refresh != "" {
			t.Fatalf("resolveCLITokenPair(%s) = (%q, %q), want (local-owner-access-jwt, \"\")", localURL, access, refresh)
		}
	}
	// Must NOT persist token into credentials.json.
	if _, err := os.Stat(credsPath); !os.IsNotExist(err) {
		t.Fatalf("local daemon auto-auth must NOT write credentials.json, stat err=%v", err)
	}

	// 2. Also matches when ListenPort is omitted (0) by extracting port from st.URL.
	writePID(daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		URL:          "https://192.168.0.105:8443",
		ControlAddr:  ctrlAddr,
		ControlToken: ctrlToken,
	})
	tok, err := tryLocalDaemonCLISession(context.Background(), "https://127.0.0.1:8443", "")
	if err != nil || tok != "local-owner-access-jwt" {
		t.Fatalf("fallback port extraction from st.URL failed: tok=%q err=%v", tok, err)
	}

	// 3. Skips local control auth for remote LAN URL (zero calls to /cli-session) and gives remote hint.
	before := cliSessionCalls.Load()
	if _, _, err := resolveCLITokenPair(context.Background(), nil, "https://192.168.0.50:8443", "", "", ""); err == nil {
		t.Fatal("expected remote LAN URL to require login, not local control auth")
	} else if !strings.Contains(err.Error(), "go-share login --url https://192.168.0.50:8443") {
		t.Fatalf("expected remote login hint, got: %v", err)
	}
	if cliSessionCalls.Load() != before {
		t.Fatal("SECURITY FAILURE: /cli-session must NEVER be called for remote LAN URL")
	}

	// 4. Skips local control auth for mismatched loopback port and gives local hint.
	before = cliSessionCalls.Load()
	if _, _, err := resolveCLITokenPair(context.Background(), nil, "https://127.0.0.1:19999", "", "", ""); err == nil {
		t.Fatal("expected mismatched loopback port to fail auth")
	} else if !strings.Contains(err.Error(), "go-share start") {
		t.Fatalf("expected local login/start hint, got: %v", err)
	}
	if cliSessionCalls.Load() != before {
		t.Fatal("SECURITY FAILURE: /cli-session must NEVER be called for mismatched loopback port")
	}

	// 5. Friendly error when daemon reports 409 setup_required.
	setupRequired.Store(true)
	_, _, err = resolveCLITokenPair(context.Background(), nil, "https://127.0.0.1:8443", "", "", "")
	if err == nil || !strings.Contains(err.Error(), "go-share setup") {
		t.Fatalf("expected friendly setup_required error, got: %v", err)
	}
	setupRequired.Store(false)

	// 6. Explicit --token, GOSHARE_TOKEN, and saved credentials take precedence over local daemon auth.
	before = cliSessionCalls.Load()
	tok, err = resolveCLIToken(nil, "https://127.0.0.1:8443", "explicit-cli-token", "", "")
	if err != nil || tok != "explicit-cli-token" {
		t.Fatalf("explicit --token precedence failed: tok=%q err=%v", tok, err)
	}
	t.Setenv("GOSHARE_TOKEN", "env-cli-token")
	tok, err = resolveCLIToken(nil, "https://127.0.0.1:8443", "", "", "")
	if err != nil || tok != "env-cli-token" {
		t.Fatalf("GOSHARE_TOKEN precedence failed: tok=%q err=%v", tok, err)
	}
	t.Setenv("GOSHARE_TOKEN", "")
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:   "https://127.0.0.1:8443",
		Email:       "saved@lan.local",
		AccessToken: "saved-login-token",
		ExpiresAt:   time.Now().UTC().Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("cli.Set: %v", err)
	}
	tok, err = resolveCLIToken(nil, "https://127.0.0.1:8443", "", "", "")
	if err != nil || tok != "saved-login-token" {
		t.Fatalf("saved credentials precedence failed: tok=%q err=%v", tok, err)
	}
	if cliSessionCalls.Load() != before {
		t.Fatal("explicit token / saved credentials must take precedence without calling /cli-session")
	}
	_ = os.Remove(credsPath)

	// 7. Refuses non-loopback ControlAddr in go-share.pid.
	writePID(daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		URL:          "https://127.0.0.1:8443",
		ListenPort:   8443,
		ControlAddr:  "192.168.0.50:54321",
		ControlToken: ctrlToken,
	})
	if _, err := readDaemonStateSecure(pidFile); err == nil {
		t.Fatal("SECURITY FAILURE: expected readDaemonStateSecure to refuse non-loopback ControlAddr")
	}

	// 8. Refuses oversized (>64 KiB) go-share.pid.
	oversized := bytes.Repeat([]byte("A"), maxDaemonPIDFileBytes+10)
	if err := os.WriteFile(pidFile, oversized, 0o600); err != nil {
		t.Fatalf("write oversized pid file: %v", err)
	}
	if _, err := readDaemonStateSecure(pidFile); err == nil {
		t.Fatal("SECURITY FAILURE: expected readDaemonStateSecure to refuse >64 KiB pid file")
	}

	// 9. Refuses symlink and world-readable 0644 go-share.pid on non-Windows Unix.
	if runtime.GOOS != "windows" {
		realTarget := filepath.Join(tmp, "real.pid")
		if err := writeDaemonState(realTarget, daemonState{
			PID:          os.Getpid(),
			StartedAt:    time.Now().UTC(),
			URL:          "https://127.0.0.1:8443",
			ListenPort:   8443,
			ControlAddr:  ctrlAddr,
			ControlToken: ctrlToken,
		}); err != nil {
			t.Fatalf("write realTarget: %v", err)
		}
		_ = os.Remove(pidFile)
		if err := os.Symlink(realTarget, pidFile); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		before = cliSessionCalls.Load()
		if _, err := tryLocalDaemonCLISession(context.Background(), "https://127.0.0.1:8443", ""); err == nil {
			t.Fatal("SECURITY FAILURE: expected symlink go-share.pid to be refused")
		}
		if cliSessionCalls.Load() != before {
			t.Fatal("SECURITY FAILURE: control token must not be sent after reading symlink pid file")
		}

		// Replace symlink with 0644 world-readable regular file -> must be refused.
		_ = os.Remove(pidFile)
		writePID(daemonState{
			PID:          os.Getpid(),
			StartedAt:    time.Now().UTC(),
			URL:          "https://127.0.0.1:8443",
			ListenPort:   8443,
			ControlAddr:  ctrlAddr,
			ControlToken: ctrlToken,
		})
		if err := os.Chmod(pidFile, 0o644); err != nil {
			t.Fatalf("chmod 0644: %v", err)
		}
		before = cliSessionCalls.Load()
		if _, err := tryLocalDaemonCLISession(context.Background(), "https://127.0.0.1:8443", ""); err == nil {
			t.Fatal("SECURITY FAILURE: expected 0644 world-readable go-share.pid to be refused")
		}
		if cliSessionCalls.Load() != before {
			t.Fatal("SECURITY FAILURE: control token must not be sent from world-readable pid file")
		}
	}

	// 10. CLI_LOCAL_AUTH=false (403 from control server) falls back cleanly to login error.
	ctrlOffAddr, ctrlOffTok, closeCtrlOff, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks(off): %v", err)
	}
	defer closeCtrlOff()
	writePID(daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		URL:          "https://127.0.0.1:8443",
		ListenPort:   8443,
		ControlAddr:  ctrlOffAddr,
		ControlToken: ctrlOffTok,
	})
	if _, err := tryLocalDaemonCLISession(context.Background(), "https://127.0.0.1:8443", ""); !errors.Is(err, errLocalAuthDisabled) {
		t.Fatalf("expected errLocalAuthDisabled on 403, got %v", err)
	}
	if _, _, err := resolveCLITokenPair(context.Background(), nil, "https://127.0.0.1:8443", "", "", ""); err == nil || !strings.Contains(err.Error(), "go-share login") {
		t.Fatalf("expected clean fallback login hint when CLI_LOCAL_AUTH=false, got: %v", err)
	}
}

func TestResolveCLITokenPairForCustomConfigPath(t *testing.T) {
	tmp := t.TempDir()
	customState := filepath.Join(tmp, "custom-state")
	customCfg := filepath.Join(tmp, "custom.env")
	credsPath := filepath.Join(tmp, "credentials.json")

	// Clear env keys that custom.env populates so customCfg controls pid file resolution
	// and t.Setenv cleanly restores them after the test.
	for _, k := range []string{"DB_LOCAL_DIR", "HTTP_ADDR", "JWT_ALG", "DB_DRIVER"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")

	envContent := "JWT_ALG=MLDSA87\nDB_DRIVER=local\nDB_LOCAL_DIR=" + customState + "\nHTTP_ADDR=:9443\n"
	if err := os.WriteFile(customCfg, []byte(envContent), 0o600); err != nil {
		t.Fatalf("write custom.env: %v", err)
	}

	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLISession: func(ctx context.Context) (*cliLocalSessionResponse, int, error) {
			return &cliLocalSessionResponse{
				AccessToken: "custom-cfg-access-token",
				ExpiresIn:   900,
				User:        cliLocalSessionUser{ID: "admin-custom", Email: "custom@lan.local", Role: domain.RoleAdmin},
			}, http.StatusOK, nil
		},
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	defer closeCtrl()

	if err := writeDaemonState(filepath.Join(customState, "go-share.pid"), daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		ConfigPath:   customCfg,
		URL:          "https://192.168.1.20:9443",
		ListenPort:   9443,
		ControlAddr:  ctrlAddr,
		ControlToken: ctrlToken,
	}); err != nil {
		t.Fatalf("writeDaemonState: %v", err)
	}

	access, refresh, err := resolveCLITokenPairForConfig(context.Background(), nil, "https://127.0.0.1:9443", "", "", "", customCfg)
	if err != nil {
		t.Fatalf("resolveCLITokenPairForConfig failed: %v", err)
	}
	if access != "custom-cfg-access-token" || refresh != "" {
		t.Fatalf("unexpected token pair: (%q, %q)", access, refresh)
	}

	// Verify meshCLIOptions.configPath propagates through resolveAuthToken / resolveAuthTokenPair.
	gotTok, gotRef, err := resolveAuthTokenPair(context.Background(), nil, "https://127.0.0.1:9443", meshCLIOptions{
		configPath: customCfg,
	})
	if err != nil {
		t.Fatalf("resolveAuthTokenPair with custom configPath failed: %v", err)
	}
	if gotTok != "custom-cfg-access-token" || gotRef != "" {
		t.Fatalf("unexpected resolveAuthTokenPair result: (%q, %q)", gotTok, gotRef)
	}

	// Verify readEnvValueFromFile refuses non-regular paths (e.g. a directory).
	if val, ok := readEnvValueFromFile(customState, "DB_LOCAL_DIR"); ok || val != "" {
		t.Fatalf("expected readEnvValueFromFile to reject directory path, got (%q, %v)", val, ok)
	}
}

func TestRunSendBareLocalDaemonAutoTarget(t *testing.T) {
	tmp := t.TempDir()
	homeDir := filepath.Join(tmp, "home")
	xdgCfg := filepath.Join(tmp, "xdg-cfg")
	xdgData := filepath.Join(tmp, "xdg-data")
	stateDir := filepath.Join(tmp, "state")
	credsPath := filepath.Join(tmp, "credentials.json")

	for _, k := range []string{"DB_LOCAL_DIR", "HTTP_ADDR", "TLS_MODE", "JWT_ALG", "DB_DRIVER", "GOSHARE_TOKEN", "GOSHARE_EMAIL", "GOSHARE_PASSWORD"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	t.Setenv("HOME", homeDir)
	t.Setenv("XDG_CONFIG_HOME", xdgCfg)
	t.Setenv("XDG_DATA_HOME", xdgData)
	t.Setenv(cli.EnvCredentialsFile, credsPath)

	wd := filepath.Join(tmp, "wd")
	if err := os.MkdirAll(wd, 0o755); err != nil {
		t.Fatal(err)
	}
	origWD, _ := os.Getwd()
	t.Cleanup(func() { _ = os.Chdir(origWD) })
	if err := os.Chdir(wd); err != nil {
		t.Fatal(err)
	}

	// Real httpapi upload backend on an ephemeral loopback port.
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(filepath.Join(tmp, "uploads"))
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	envCipher, err := crypto.NewEnvelopeCipher(masterKey, 10000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	jwtSecret := make([]byte, 32)
	_, _ = rand.Read(jwtSecret)
	tokens, err := auth.NewTokenManager(jwtSecret, "go-share-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	uploadMgr, err := service.NewUploadSessionManager(filepath.Join(tmp, "staging"), fileSvc, 5<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	if _, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "owner@lan.local",
		Name:     "Local Owner",
		Password: "Password123!",
	}); err != nil {
		t.Fatalf("Register: %v", err)
	}

	apiSrv := httptest.NewServer(httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		UploadService:  uploadMgr,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		LANOnly:        true,
	}))
	defer apiSrv.Close()

	_, portStr, err := net.SplitHostPort(apiSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	listenPort, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatalf("Atoi port: %v", err)
	}

	// Write user-level go-share.env pointing to the running test server and stateDir.
	cfgPath := filepath.Join(xdgCfg, "go-share", "go-share.env")
	if err := os.MkdirAll(filepath.Dir(cfgPath), 0o700); err != nil {
		t.Fatal(err)
	}
	cfgContent := "JWT_ALG=MLDSA87\nDB_DRIVER=local\nDB_LOCAL_DIR=" + stateDir + "\nTLS_MODE=off\nHTTP_ADDR=:" + portStr + "\n"
	if err := os.WriteFile(cfgPath, []byte(cfgContent), 0o600); err != nil {
		t.Fatalf("write go-share.env: %v", err)
	}

	srcFile := filepath.Join(tmp, "note.txt")
	if err := os.WriteFile(srcFile, []byte("bare-send-local-daemon-payload"), 0o644); err != nil {
		t.Fatalf("write srcFile: %v", err)
	}

	// 1. When NO local daemon is running (no go-share.pid) and credentials.json is empty,
	//    bare `runSend` MUST still fail with "no target server specified".
	var out, errOut bytes.Buffer
	if err := runSend([]string{srcFile}, &out, &errOut); err == nil {
		t.Fatal("expected bare runSend to fail when no local daemon is running and credentials.json is empty")
	} else if !strings.Contains(err.Error(), "no target server specified") {
		t.Fatalf("expected 'no target server specified' error, got: %v", err)
	}

	// 2. Start loopback control server and write go-share.pid -> bare `runSend <file>`
	//    with ZERO flags and empty credentials.json must auto-target the local daemon and succeed!
	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLISession: newCLILocalSessionIssuer(mem.Users(), tokens, nil),
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	pidFile := filepath.Join(stateDir, "go-share.pid")
	if err := writeDaemonState(pidFile, daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		ConfigPath:   cfgPath,
		URL:          apiSrv.URL,
		ListenPort:   listenPort,
		ControlAddr:  ctrlAddr,
		ControlToken: ctrlToken,
	}); err != nil {
		closeCtrl()
		t.Fatalf("writeDaemonState: %v", err)
	}

	out.Reset()
	errOut.Reset()
	if err := runSend([]string{srcFile}, &out, &errOut); err != nil {
		closeCtrl()
		t.Fatalf("bare runSend against running local daemon failed: %v (stderr=%s)", err, errOut.String())
	}
	if !strings.Contains(out.String(), "[OK] note.txt") {
		closeCtrl()
		t.Fatalf("unexpected bare runSend output: %q", out.String())
	}
	if _, statErr := os.Stat(credsPath); !os.IsNotExist(statErr) {
		closeCtrl()
		t.Fatalf("bare runSend local auto-auth must NOT create credentials.json, stat err=%v", statErr)
	}

	// 3. Stop control server -> bare `runSend` fails cleanly again (pingDaemonControl returns false).
	closeCtrl()
	out.Reset()
	errOut.Reset()
	if err := runSend([]string{srcFile}, &out, &errOut); err == nil {
		t.Fatal("expected bare runSend to fail after local daemon control server stops")
	} else if !strings.Contains(err.Error(), "no target server specified") {
		t.Fatalf("expected 'no target server specified' after daemon stop, got: %v", err)
	}
}

func TestResolveCLITokenExpiredUnrefreshableFallbackToLocalDaemon(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	credsPath := filepath.Join(tmp, "credentials.json")
	t.Setenv("DB_LOCAL_DIR", stateDir)
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")
	t.Setenv("GOSHARE_EMAIL", "")
	t.Setenv("GOSHARE_PASSWORD", "")

	// Local HTTP server whose /api/v1/auth/refresh always rejects expired refresh tokens with 401.
	var refreshCalls atomic.Int32
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/refresh" {
			refreshCalls.Add(1)
			http.Error(w, `{"error":"refresh token expired"}`, http.StatusUnauthorized)
			return
		}
		http.NotFound(w, r)
	}))
	defer apiSrv.Close()

	_, portStr, err := net.SplitHostPort(apiSrv.Listener.Addr().String())
	if err != nil {
		t.Fatalf("SplitHostPort: %v", err)
	}
	apiPort, _ := strconv.Atoi(portStr)

	var cliSessionCalls atomic.Int32
	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLISession: func(ctx context.Context) (*cliLocalSessionResponse, int, error) {
			cliSessionCalls.Add(1)
			return &cliLocalSessionResponse{
				AccessToken: "fallback-local-owner-jwt",
				ExpiresIn:   900,
				User:        cliLocalSessionUser{ID: "admin-1", Email: "owner@lan.local", Role: domain.RoleAdmin},
			}, http.StatusOK, nil
		},
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	defer closeCtrl()

	pidFile := filepath.Join(stateDir, "go-share.pid")
	if err := writeDaemonState(pidFile, daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		URL:          apiSrv.URL,
		ListenPort:   apiPort,
		ControlAddr:  ctrlAddr,
		ControlToken: ctrlToken,
	}); err != nil {
		t.Fatalf("writeDaemonState: %v", err)
	}

	// 1. Expired saved entry with NO refresh token targeting running local daemon -> falls back to /cli-session.
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:    apiSrv.URL,
		Email:        "old@lan.local",
		AccessToken:  "expired-access-no-rt",
		RefreshToken: "",
		ExpiresAt:    time.Now().UTC().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("cli.Set: %v", err)
	}
	tok, ref, err := resolveCLITokenPair(context.Background(), apiSrv.Client(), apiSrv.URL, "", "", "")
	if err != nil {
		t.Fatalf("expired no-refresh local fallback failed: %v", err)
	}
	if tok != "fallback-local-owner-jwt" || ref != "" {
		t.Fatalf("unexpected fallback token pair: (%q, %q)", tok, ref)
	}
	if cliSessionCalls.Load() != 1 {
		t.Fatalf("expected 1 /cli-session call, got %d", cliSessionCalls.Load())
	}

	// 2. Expired saved entry whose refresh token fails (HTTP 401) targeting running local daemon -> falls back to /cli-session.
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:    apiSrv.URL,
		Email:        "old@lan.local",
		AccessToken:  "expired-access-bad-rt",
		RefreshToken: "expired-refresh-token",
		ExpiresAt:    time.Now().UTC().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("cli.Set: %v", err)
	}
	tok, ref, err = resolveCLITokenPair(context.Background(), apiSrv.Client(), apiSrv.URL, "", "", "")
	if err != nil {
		t.Fatalf("expired failed-refresh local fallback failed: %v", err)
	}
	if tok != "fallback-local-owner-jwt" || ref != "" {
		t.Fatalf("unexpected fallback token pair: (%q, %q)", tok, ref)
	}
	if refreshCalls.Load() != 1 {
		t.Fatalf("expected refresh to be attempted once before local fallback, got %d", refreshCalls.Load())
	}
	if cliSessionCalls.Load() != 2 {
		t.Fatalf("expected 2 /cli-session calls total, got %d", cliSessionCalls.Load())
	}

	// 3. Valid saved entry STILL wins at priority #3 without calling /cli-session.
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:   apiSrv.URL,
		Email:       "valid@lan.local",
		AccessToken: "still-valid-saved-jwt",
		ExpiresAt:   time.Now().UTC().Add(10 * time.Minute),
	}); err != nil {
		t.Fatalf("cli.Set: %v", err)
	}
	tok, _, err = resolveCLITokenPair(context.Background(), apiSrv.Client(), apiSrv.URL, "", "", "")
	if err != nil || tok != "still-valid-saved-jwt" {
		t.Fatalf("valid saved token priority failed: tok=%q err=%v", tok, err)
	}
	if cliSessionCalls.Load() != 2 {
		t.Fatalf("valid saved session must not call /cli-session, got %d calls", cliSessionCalls.Load())
	}

	// 4. Expired + unrefreshable saved credentials for a REMOTE URL must fail cleanly with original error
	//    and NEVER invoke /cli-session.
	remoteURL := "https://192.168.0.50:" + portStr
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:    remoteURL,
		Email:        "remote@lan.local",
		AccessToken:  "expired-remote-no-rt",
		RefreshToken: "",
		ExpiresAt:    time.Now().UTC().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("cli.Set remote: %v", err)
	}
	beforeCalls := cliSessionCalls.Load()
	_, _, err = resolveCLITokenPair(context.Background(), nil, remoteURL, "", "", "")
	if err == nil || !strings.Contains(err.Error(), "has expired and has no refresh token") {
		t.Fatalf("expected original expired-no-refresh error for remote URL, got: %v", err)
	}
	if cliSessionCalls.Load() != beforeCalls {
		t.Fatal("SECURITY FAILURE: /cli-session must never be called for remote URL")
	}

	// 5. Expired saved credential on mismatched loopback port preserves original error.
	mismatchURL := "http://127.0.0.1:19876"
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:    mismatchURL,
		Email:        "mismatch@lan.local",
		AccessToken:  "expired-mismatch",
		RefreshToken: "",
		ExpiresAt:    time.Now().UTC().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("cli.Set mismatch: %v", err)
	}
	_, _, err = resolveCLITokenPair(context.Background(), nil, mismatchURL, "", "", "")
	if err == nil || !strings.Contains(err.Error(), "has expired and has no refresh token") {
		t.Fatalf("expected original expired error on mismatched loopback port, got: %v", err)
	}

	// 6. When CLI_LOCAL_AUTH=false (403), expired saved credential preserves original refresh error.
	ctrlOffAddr, ctrlOffTok, closeCtrlOff, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks(off): %v", err)
	}
	defer closeCtrlOff()
	if err := writeDaemonState(pidFile, daemonState{
		PID:          os.Getpid(),
		StartedAt:    time.Now().UTC(),
		URL:          apiSrv.URL,
		ListenPort:   apiPort,
		ControlAddr:  ctrlOffAddr,
		ControlToken: ctrlOffTok,
	}); err != nil {
		t.Fatalf("writeDaemonState(off): %v", err)
	}
	if err := cli.Set(cli.CredentialEntry{
		ServerURL:    apiSrv.URL,
		Email:        "old@lan.local",
		AccessToken:  "expired-access",
		RefreshToken: "expired-rt",
		ExpiresAt:    time.Now().UTC().Add(-time.Hour),
	}); err != nil {
		t.Fatalf("cli.Set: %v", err)
	}
	_, _, err = resolveCLITokenPair(context.Background(), apiSrv.Client(), apiSrv.URL, "", "", "")
	if err == nil || !strings.Contains(err.Error(), "refresh saved session for") {
		t.Fatalf("expected original refresh error when CLI_LOCAL_AUTH=false, got: %v", err)
	}
}

func TestTryLocalDaemonCLISessionRefusesStaleDeadPID(t *testing.T) {
	tmp := t.TempDir()
	stateDir := filepath.Join(tmp, "state")
	t.Setenv("DB_LOCAL_DIR", stateDir)

	var hits atomic.Int32
	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLISession: func(ctx context.Context) (*cliLocalSessionResponse, int, error) {
			hits.Add(1)
			return &cliLocalSessionResponse{
				AccessToken: "should-never-be-minted",
				ExpiresIn:   900,
				User:        cliLocalSessionUser{ID: "admin-1", Email: "owner@lan.local", Role: domain.RoleAdmin},
			}, http.StatusOK, nil
		},
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	defer closeCtrl()

	// Spawn a short-lived process and wait for exit to obtain a guaranteed-dead PID.
	cmd := exec.Command(os.Args[0], "-test.run=^$")
	if err := cmd.Run(); err != nil {
		t.Fatalf("run helper subprocess to obtain dead PID: %v", err)
	}
	deadPID := cmd.Process.Pid
	if processAlive(deadPID) {
		t.Skipf("exited subprocess PID %d was immediately recycled by OS", deadPID)
	}

	pidFile := filepath.Join(stateDir, "go-share.pid")
	for _, tc := range []struct {
		name string
		pid  int
	}{
		{"zero PID", 0},
		{"negative PID", -42},
		{"exited dead PID", deadPID},
	} {
		if err := writeDaemonState(pidFile, daemonState{
			PID:          tc.pid,
			StartedAt:    time.Now().UTC(),
			URL:          "https://127.0.0.1:8443",
			ListenPort:   8443,
			ControlAddr:  ctrlAddr,
			ControlToken: ctrlToken,
		}); err != nil {
			t.Fatalf("writeDaemonState(%s): %v", tc.name, err)
		}
		if _, err := tryLocalDaemonCLISession(context.Background(), "https://127.0.0.1:8443", ""); err == nil {
			t.Fatalf("SECURITY FAILURE (%s): expected stale/invalid PID to be refused", tc.name)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("SECURITY FAILURE: control server was contacted %d times for stale/dead PIDs, want 0", hits.Load())
	}
}
