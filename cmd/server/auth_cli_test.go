package main

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/cli"
	"go-share/internal/crypto"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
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
