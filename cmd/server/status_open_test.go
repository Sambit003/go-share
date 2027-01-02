package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/mesh"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
)

func TestRunStatusReportsRunningNode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mesh/self" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
			NodeID:   "9f15c03fd942b9cb",
			Name:     "TEST-NODE",
			Hostname: "goshare-test.local",
			OS:       "linux",
			Arch:     "amd64",
			Version:  "v0.2.3",
			URLs:     []string{"http://192.168.0.105:8080"},
			Online:   true,
		})
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	if err := runStatus([]string{"--url", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runStatus failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{"RUNNING", "TEST-NODE", "v0.2.3", "9f15c03fd942b9cb", "http://192.168.0.105:8080"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected status output to contain %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("non-TTY status output must contain zero ANSI escapes:\n%s", got)
	}
}

func TestRunStatusOfflinePrintsHintAndPlainStatus(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	deadURL := srv.URL
	srv.Close()

	var out, errOut bytes.Buffer
	err := runStatus([]string{"--url", deadURL, "--timeout", "200ms"}, &out, &errOut)
	if err == nil {
		t.Fatal("expected offline status to return error")
	}
	got := out.String()
	for _, want := range []string{"Go-Share Status: OFFLINE", "hint:", "go-share start"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected offline status output to contain %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("non-TTY offline status must contain zero ANSI escapes:\n%s", got)
	}
}

func TestRunStatusFullAlignedKVTable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/mesh/self":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID:   "9f15c03fd942b9cb",
				Name:     "WORKSTATION",
				Hostname: "goshare-ws.local",
				OS:       "linux",
				Arch:     "amd64",
				Version:  "v0.3.3",
				URLs: []string{
					"https://192.168.1.50:8443",
					"https://goshare-ws.local:8443",
					"https://127.0.0.1:8443",
				},
				Online: true,
			})
		case "/api/v1/auth/setup-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"needs_setup": true,
				"tls_mode":    "auto",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	if err := runStatus([]string{"--url", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runStatus failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"Go-Share Status: RUNNING",
		"Node",
		"WORKSTATION (linux/amd64)",
		"Node ID",
		"9f15c03fd942b9cb",
		"Portal",
		"https://192.168.1.50:8443",
		"mDNS",
		"https://goshare-ws.local:8443",
		"Local",
		"https://127.0.0.1:8443",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected full status KV table to contain %q, got:\n%s", want, got)
		}
	}
}

func TestLoopbackControlCLIWebClaimEndpointSecurityAndAudit(t *testing.T) {
	mem := memory.NewStore()
	mobileQR := service.NewMobileQRService()
	pqcSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "sign.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := audit.Open(auditPath, pqcSigner, "node-ctrl-web-claim")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLIWebClaim: newCLIWebClaimIssuer(mem.Users(), mobileQR, auditLog),
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	defer closeCtrl()

	client := &http.Client{Timeout: 2 * time.Second, Transport: &http.Transport{Proxy: nil}}
	doReq := func(method, tok string) (*http.Response, []byte) {
		t.Helper()
		req, err := http.NewRequest(method, "http://"+ctrlAddr+"/cli-web-claim", nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		if tok != "" {
			req.Header.Set(controlTokenHeader, tok)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("client.Do: %v", err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		return resp, body
	}

	// 1. GET -> 405 Method Not Allowed with no-store headers.
	resp, _ := doReq(http.MethodGet, ctrlToken)
	if resp.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET /cli-web-claim status = %d, want 405", resp.StatusCode)
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("expected no-store/no-cache headers, got Cache-Control=%q Pragma=%q", resp.Header.Get("Cache-Control"), resp.Header.Get("Pragma"))
	}

	// 2. Missing / wrong control token -> 401 Unauthorized.
	resp, _ = doReq(http.MethodPost, "")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /cli-web-claim without token status = %d, want 401", resp.StatusCode)
	}
	resp, _ = doReq(http.MethodPost, "wrong-token")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("POST /cli-web-claim with wrong token status = %d, want 401", resp.StatusCode)
	}

	// 3. No users -> 409 setup_required.
	resp, body := doReq(http.MethodPost, ctrlToken)
	if resp.StatusCode != http.StatusConflict || !strings.Contains(string(body), "setup_required") {
		t.Fatalf("POST /cli-web-claim with 0 users status = %d body=%s, want 409 setup_required", resp.StatusCode, string(body))
	}

	// Seed users: member + two admins with equal CreatedAt to confirm deterministic earliest-admin tie-break.
	t0 := time.Date(2027, 1, 2, 10, 0, 0, 0, time.UTC)
	_ = mem.Users().Create(context.Background(), &domain.User{
		ID: "member-1", Email: "member@local.test", Role: domain.RoleMember, CreatedAt: t0.Add(-time.Hour),
	})
	_ = mem.Users().Create(context.Background(), &domain.User{
		ID: "admin-b", Email: "b@local.test", Role: domain.RoleAdmin, CreatedAt: t0,
	})
	_ = mem.Users().Create(context.Background(), &domain.User{
		ID: "admin-a", Email: "a@local.test", Role: domain.RoleAdmin, CreatedAt: t0,
	})

	// 4. Valid POST /cli-web-claim -> 200 OK, LoopbackOnly token for admin-a, audited as auth.cli_web_claim_issued.
	resp, body = doReq(http.MethodPost, ctrlToken)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST /cli-web-claim status = %d, want 200 (body=%s)", resp.StatusCode, string(body))
	}
	if resp.Header.Get("Cache-Control") != "no-store" || resp.Header.Get("Pragma") != "no-cache" {
		t.Fatalf("expected no-store/no-cache headers on 200")
	}
	var claimResp cliWebClaimResponse
	if err := json.Unmarshal(body, &claimResp); err != nil {
		t.Fatalf("decode cli-web-claim: %v", err)
	}
	if claimResp.Token == "" || claimResp.User.ID != "admin-a" || claimResp.TTLSeconds != 30 {
		t.Fatalf("unexpected cli-web-claim payload: %+v", claimResp)
	}

	// Verify token is strictly LoopbackOnly & single-use in mobileQR.
	if _, _, _, err := mobileQR.ClaimFromPeer("192.168.1.50", claimResp.Token, false); err == nil {
		t.Fatal("SECURITY FAILURE: /cli-web-claim token accepted from non-loopback peer")
	}
	uid, _, loopbackOnly, err := mobileQR.ClaimFromPeer("127.0.0.1", claimResp.Token, true)
	if err != nil || uid != "admin-a" || !loopbackOnly {
		t.Fatalf("ClaimFromPeer loopback failed: uid=%q loopback=%v err=%v", uid, loopbackOnly, err)
	}

	// Verify audit event recorded as auth.cli_web_claim_issued.
	auditRaw, err := os.ReadFile(auditPath)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	if !strings.Contains(string(auditRaw), `"action":"auth.cli_web_claim_issued"`) {
		t.Fatalf("expected auth.cli_web_claim_issued audit entry, got:\n%s", string(auditRaw))
	}

	// 5. CLI_LOCAL_AUTH=false (IssueCLIWebClaim: nil) -> 403 Forbidden.
	ctrlOffAddr, ctrlOffTok, closeCtrlOff, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks (disabled): %v", err)
	}
	defer closeCtrlOff()
	offReq, _ := http.NewRequest(http.MethodPost, "http://"+ctrlOffAddr+"/cli-web-claim", nil)
	offReq.Header.Set(controlTokenHeader, ctrlOffTok)
	offResp, err := client.Do(offReq)
	if err != nil {
		t.Fatalf("POST /cli-web-claim disabled: %v", err)
	}
	_ = offResp.Body.Close()
	if offResp.StatusCode != http.StatusForbidden {
		t.Fatalf("POST /cli-web-claim when CLI_LOCAL_AUTH=false status = %d, want 403", offResp.StatusCode)
	}
}

func TestRunOpenLocalAutoSignInAndSecurityBoundaries(t *testing.T) {
	origOpen := openBrowserFn
	var openedURL string
	openBrowserFn = func(u string) error {
		openedURL = u
		return nil
	}
	t.Cleanup(func() { openBrowserFn = origOpen })

	const secretClaimToken = "super-secret-one-time-claim-token-xyz-987654321"
	var claimCalls atomic.Int32
	var claimMode atomic.Int32 // 0 = 200 OK, 1 = 403 disabled, 2 = 409 setup_required

	ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		IssueCLIWebClaim: func(ctx context.Context) (*cliWebClaimResponse, int, error) {
			claimCalls.Add(1)
			switch claimMode.Load() {
			case 1:
				return nil, http.StatusForbidden, &controlAPIError{
					Code:    "cli_local_auth_disabled",
					Message: "local CLI auto-auth is disabled (CLI_LOCAL_AUTH=false)",
				}
			case 2:
				return nil, http.StatusConflict, &controlAPIError{
					Code:    "setup_required",
					Message: "no account created yet",
				}
			default:
				return &cliWebClaimResponse{
					Token:      secretClaimToken,
					HandoffID:  "handoff-1",
					ExpiresAt:  time.Now().UTC().Add(30 * time.Second),
					TTLSeconds: 30,
					User:       cliLocalSessionUser{ID: "admin-1", Email: "owner@local.test", Role: "admin"},
				}, http.StatusOK, nil
			}
		},
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServerWithCallbacks: %v", err)
	}
	defer closeCtrl()

	stateDir := t.TempDir()
	pidFile := filepath.Join(stateDir, "go-share.pid")
	if err := writeDaemonState(pidFile, daemonState{
		PID:          os.Getpid(),
		URL:          "https://127.0.0.1:8443",
		ListenPort:   8443,
		ControlAddr:  ctrlAddr,
		ControlToken: ctrlToken,
	}); err != nil {
		t.Fatalf("writeDaemonState: %v", err)
	}
	cfgPath := filepath.Join(t.TempDir(), "go-share.env")
	cfgBody := "DB_LOCAL_DIR=" + stateDir + "\nHTTP_ADDR=:8443\nTLS_MODE=auto\n"
	if err := os.WriteFile(cfgPath, []byte(cfgBody), 0o600); err != nil {
		t.Fatalf("write test config: %v", err)
	}

	// 1. Default `go-share open` calls /cli-web-claim, launches openBrowser with #src=cli&t=<token>,
	//    prints clean auto-signed-in notice, and NEVER leaks token to stdout or stderr!
	openedURL = ""
	var out, errOut bytes.Buffer
	if err := runOpen([]string{"--config", cfgPath}, &out, &errOut); err != nil {
		t.Fatalf("runOpen default failed: %v", err)
	}
	if claimCalls.Load() != 1 {
		t.Fatalf("expected 1 /cli-web-claim call, got %d", claimCalls.Load())
	}
	wantLaunch := "https://127.0.0.1:8443/#src=cli&t=" + url.QueryEscape(secretClaimToken)
	if openedURL != wantLaunch {
		t.Fatalf("openBrowser URL = %q, want %q", openedURL, wantLaunch)
	}
	if !strings.Contains(out.String(), "Opening https://127.0.0.1:8443 (signed in automatically)") {
		t.Fatalf("expected auto-signed-in message, got:\n%s", out.String())
	}
	if strings.Contains(out.String(), secretClaimToken) || strings.Contains(errOut.String(), secretClaimToken) ||
		strings.Contains(out.String(), "#src=cli") || strings.Contains(errOut.String(), "#src=cli") {
		t.Fatalf("SECURITY FAILURE: secret claim token leaked to terminal output! out=%q err=%q", out.String(), errOut.String())
	}

	// 2. `go-share open --no-login` opens plain URL without calling /cli-web-claim.
	openedURL = ""
	out.Reset()
	errOut.Reset()
	if err := runOpen([]string{"--config", cfgPath, "--no-login"}, &out, &errOut); err != nil {
		t.Fatalf("runOpen --no-login failed: %v", err)
	}
	if claimCalls.Load() != 1 {
		t.Fatalf("SECURITY FAILURE: --no-login must not call /cli-web-claim, total calls = %d", claimCalls.Load())
	}
	if openedURL != "https://127.0.0.1:8443" {
		t.Fatalf("--no-login opened %q, want plain https://127.0.0.1:8443", openedURL)
	}
	if strings.Contains(out.String(), "signed in automatically") {
		t.Fatalf("--no-login must not claim auto sign-in, got:\n%s", out.String())
	}

	// 3. Remote --url NEVER calls /cli-web-claim.
	openedURL = ""
	out.Reset()
	errOut.Reset()
	if err := runOpen([]string{"--config", cfgPath, "--url", "https://192.168.1.50:8443"}, &out, &errOut); err != nil {
		t.Fatalf("runOpen remote failed: %v", err)
	}
	if claimCalls.Load() != 1 {
		t.Fatalf("SECURITY FAILURE: remote --url must NEVER call /cli-web-claim, total calls = %d", claimCalls.Load())
	}
	if openedURL != "https://192.168.1.50:8443" {
		t.Fatalf("remote --url opened %q, want https://192.168.1.50:8443", openedURL)
	}

	// 4. Mismatched loopback port NEVER calls /cli-web-claim.
	openedURL = ""
	out.Reset()
	errOut.Reset()
	if err := runOpen([]string{"--config", cfgPath, "--url", "https://127.0.0.1:9999"}, &out, &errOut); err != nil {
		t.Fatalf("runOpen mismatched port failed: %v", err)
	}
	if claimCalls.Load() != 1 {
		t.Fatalf("SECURITY FAILURE: mismatched loopback port must NEVER call /cli-web-claim, total calls = %d", claimCalls.Load())
	}
	if openedURL != "https://127.0.0.1:9999" {
		t.Fatalf("mismatched port opened %q, want https://127.0.0.1:9999", openedURL)
	}

	// 5. CLI_LOCAL_AUTH=false (403) falls back cleanly to plain URL with zero error.
	claimMode.Store(1)
	openedURL = ""
	out.Reset()
	errOut.Reset()
	if err := runOpen([]string{"--config", cfgPath}, &out, &errOut); err != nil {
		t.Fatalf("runOpen with 403 CLI_LOCAL_AUTH=false must fall back cleanly, got err: %v", err)
	}
	if openedURL != "https://127.0.0.1:8443" {
		t.Fatalf("403 fallback opened %q, want https://127.0.0.1:8443", openedURL)
	}
	if strings.Contains(out.String(), "signed in automatically") {
		t.Fatalf("403 fallback must not say auto signed in, got:\n%s", out.String())
	}

	// 6. 409 setup_required falls back cleanly to plain URL with zero error.
	claimMode.Store(2)
	openedURL = ""
	out.Reset()
	errOut.Reset()
	if err := runOpen([]string{"--config", cfgPath}, &out, &errOut); err != nil {
		t.Fatalf("runOpen with 409 setup_required must fall back cleanly, got err: %v", err)
	}
	if openedURL != "https://127.0.0.1:8443" {
		t.Fatalf("409 fallback opened %q, want https://127.0.0.1:8443", openedURL)
	}
	if strings.Contains(out.String(), "signed in automatically") {
		t.Fatalf("409 fallback must not say auto signed in, got:\n%s", out.String())
	}

	// 7. L1: --url containing query string & existing fragment preserves query and cleanly attaches #src=cli&t=...
	claimMode.Store(0)
	openedURL = ""
	out.Reset()
	errOut.Reset()
	if err := runOpen([]string{"--config", cfgPath, "--url", "https://127.0.0.1:8443?tab=files#old"}, &out, &errOut); err != nil {
		t.Fatalf("runOpen with query+fragment failed: %v", err)
	}
	wantQueryLaunch := "https://127.0.0.1:8443/?tab=files#src=cli&t=" + secretClaimToken
	if openedURL != wantQueryLaunch {
		t.Fatalf("query+fragment opened %q, want %q", openedURL, wantQueryLaunch)
	}

	// 8. L1: unexpected positional URL argument returns a clear hint instead of silently opening 127.0.0.1.
	openedURL = ""
	out.Reset()
	errOut.Reset()
	if err := runOpen([]string{"--config", cfgPath, "https://192.168.1.50:8443"}, &out, &errOut); err == nil || !strings.Contains(err.Error(), "pass --url") {
		t.Fatalf("expected unexpected positional arg error with --url hint, got %v", err)
	}
	if openedURL != "" {
		t.Fatalf("must not launch browser on invalid positional argument, got %q", openedURL)
	}
}
