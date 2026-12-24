package httpapi_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"

	"go-share/internal/auth"
)

func findCookie(cookies []*http.Cookie, name string) *http.Cookie {
	for _, c := range cookies {
		if c.Name == name {
			return c
		}
	}
	return nil
}

func TestHttpOnlyRefreshCookieAndLogout(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	client := env.server.Client()

	// 1. Web client registration receives HttpOnly SameSite=Strict cookie and NO refresh_token in JSON
	regBody, _ := json.Marshal(map[string]string{
		"email":    "alice@lan.local",
		"name":     "Alice",
		"password": "super-secret-password",
	})
	req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/register", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GoShare-Client", "web")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d, want 201", resp.StatusCode)
	}
	refreshCookie := findCookie(resp.Cookies(), "goshare_refresh")
	if refreshCookie == nil || refreshCookie.Value == "" {
		t.Fatalf("expected goshare_refresh cookie on register")
	}
	if !refreshCookie.HttpOnly || refreshCookie.SameSite != http.SameSiteStrictMode || refreshCookie.Path != "/api/v1/auth" {
		t.Fatalf("cookie attributes invalid: httponly=%v samesite=%v path=%q", refreshCookie.HttpOnly, refreshCookie.SameSite, refreshCookie.Path)
	}
	var regOut struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&regOut); err != nil {
		t.Fatalf("decode register: %v", err)
	}
	if regOut.Tokens.AccessToken == "" {
		t.Fatalf("expected access_token")
	}
	if regOut.Tokens.RefreshToken != "" {
		t.Fatalf("expected refresh_token omitted from JSON for X-GoShare-Client: web")
	}

	// 2. Refresh using ONLY the HttpOnly cookie and empty body
	refReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/refresh", nil)
	refReq.Header.Set("X-GoShare-Client", "web")
	refReq.AddCookie(refreshCookie)
	refResp, err := client.Do(refReq)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	defer refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("cookie refresh status = %d, want 200", refResp.StatusCode)
	}
	rotatedCookie := findCookie(refResp.Cookies(), "goshare_refresh")
	if rotatedCookie == nil || rotatedCookie.Value == "" {
		t.Fatalf("expected rotated goshare_refresh cookie")
	}
	var refOut struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(refResp.Body).Decode(&refOut); err != nil {
		t.Fatalf("decode refresh: %v", err)
	}
	if refOut.Tokens.AccessToken == "" || refOut.Tokens.RefreshToken != "" {
		t.Fatalf("unexpected web refresh payload: access=%v refresh=%v", refOut.Tokens.AccessToken != "", refOut.Tokens.RefreshToken != "")
	}

	// 3. CLI / non-web login still receives refresh_token in JSON for backwards compatibility
	loginBody, _ := json.Marshal(map[string]string{
		"email":    "alice@lan.local",
		"password": "super-secret-password",
	})
	cliReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/login", bytes.NewReader(loginBody))
	cliReq.Header.Set("Content-Type", "application/json")
	cliResp, err := client.Do(cliReq)
	if err != nil {
		t.Fatalf("cli login: %v", err)
	}
	defer cliResp.Body.Close()
	var cliOut struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(cliResp.Body).Decode(&cliOut); err != nil {
		t.Fatalf("decode cli login: %v", err)
	}
	if cliOut.Tokens.RefreshToken == "" {
		t.Fatalf("expected refresh_token in JSON for CLI clients without X-GoShare-Client: web")
	}

	// 4. Logout clears the HttpOnly refresh cookie
	outReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/logout", nil)
	outReq.AddCookie(rotatedCookie)
	outResp, err := client.Do(outReq)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	defer outResp.Body.Close()
	if outResp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status = %d, want 204", outResp.StatusCode)
	}
	cleared := findCookie(outResp.Cookies(), "goshare_refresh")
	if cleared == nil || cleared.MaxAge >= 0 {
		t.Fatalf("expected goshare_refresh cookie cleared with MaxAge < 0, got %+v", cleared)
	}
}

func TestMLDSA87RefreshCookieFitsUnderBrowser4KBLimit(t *testing.T) {
	const browserMaxCookieBytes = 4096

	env := newTestEnvWithJWTAlg(t, 100, 100, auth.AlgMLDSA87)
	client := env.server.Client()

	// 1. Register as web client under ML-DSA-87 (~6.5 KB JWT)
	regBody, _ := json.Marshal(map[string]string{
		"email":    "pqc@lan.local",
		"name":     "PQC User",
		"password": "super-secret-password",
	})
	req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/register", bytes.NewReader(regBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-GoShare-Client", "web")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("register status = %d, want 201", resp.StatusCode)
	}

	// Simulate real browser 4096-byte Set-Cookie enforcement (RFC 6265)
	for _, rawHeader := range resp.Header.Values("Set-Cookie") {
		if len(rawHeader) >= browserMaxCookieBytes {
			t.Fatalf("Set-Cookie header exceeds 4096-byte browser limit (%d bytes)", len(rawHeader))
		}
	}
	var keptCookies []*http.Cookie
	var accessCookies []*http.Cookie
	for _, c := range resp.Cookies() {
		if c.MaxAge >= 0 && c.Value != "" {
			wantPath := "/api/v1/auth"
			if strings.HasPrefix(c.Name, "goshare_access") {
				wantPath = "/api/v1/events"
			}
			if !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != wantPath {
				t.Fatalf("invalid chunk cookie attributes on %q: httponly=%v samesite=%v path=%q (want %q)", c.Name, c.HttpOnly, c.SameSite, c.Path, wantPath)
			}
			if strings.HasPrefix(c.Name, "goshare_access") {
				accessCookies = append(accessCookies, c)
			} else {
				keptCookies = append(keptCookies, c)
			}
		}
	}
	if len(keptCookies) < 2 {
		t.Fatalf("expected ML-DSA-87 refresh token split across >=2 cookies, got %d", len(keptCookies))
	}
	if len(accessCookies) < 2 {
		t.Fatalf("expected ML-DSA-87 SSE access token split across >=2 HttpOnly cookies, got %d", len(accessCookies))
	}

	// 2. Reload/refresh using ONLY those browser-accepted HttpOnly cookies
	refReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/refresh", strings.NewReader("{}"))
	refReq.Header.Set("Content-Type", "application/json")
	refReq.Header.Set("X-GoShare-Client", "web")
	for _, c := range keptCookies {
		refReq.AddCookie(c)
	}
	refResp, err := client.Do(refReq)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	defer refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("ML-DSA-87 cookie refresh status = %d, want 200", refResp.StatusCode)
	}
	for _, rawHeader := range refResp.Header.Values("Set-Cookie") {
		if len(rawHeader) >= browserMaxCookieBytes {
			t.Fatalf("rotated Set-Cookie header exceeds 4096-byte browser limit (%d bytes)", len(rawHeader))
		}
	}
	var refOut struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(refResp.Body).Decode(&refOut); err != nil {
		t.Fatalf("decode refresh: %v", err)
	}
	if refOut.Tokens.AccessToken == "" || refOut.Tokens.RefreshToken != "" {
		t.Fatalf("unexpected web refresh payload: access=%v refresh=%v", refOut.Tokens.AccessToken != "", refOut.Tokens.RefreshToken != "")
	}

	var rotatedCookies []*http.Cookie
	for _, c := range refResp.Cookies() {
		if c.MaxAge >= 0 && c.Value != "" {
			rotatedCookies = append(rotatedCookies, c)
		}
	}

	// 3. Logout clears all chunk cookies
	outReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/logout", nil)
	for _, c := range rotatedCookies {
		outReq.AddCookie(c)
	}
	outResp, err := client.Do(outReq)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	defer outResp.Body.Close()
	if outResp.StatusCode != http.StatusNoContent {
		t.Fatalf("logout status = %d, want 204", outResp.StatusCode)
	}
	for _, rc := range rotatedCookies {
		clearedChunk := findCookie(outResp.Cookies(), rc.Name)
		if clearedChunk == nil || clearedChunk.MaxAge >= 0 {
			t.Fatalf("expected logout to clear chunk cookie %q with MaxAge < 0, got %+v", rc.Name, clearedChunk)
		}
	}
}

func TestVerifyPasswordStepUpLockoutAndCancelPairing(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	client := env.server.Client()

	// Register Alice and Bob
	aliceTok := registerAndGetAccessToken(t, env, "alice@lan.local", "correct-password-1")
	bobTok := registerAndGetAccessToken(t, env, "bob@lan.local", "correct-password-2")

	// Valid step-up returns sudo_token
	okBody, _ := json.Marshal(map[string]string{"password": "correct-password-1"})
	req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/verify-password", bytes.NewReader(okBody))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("verify-password: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("verify-password status = %d, want 200", resp.StatusCode)
	}
	var sudoOut struct {
		Verified  bool   `json:"verified"`
		SudoToken string `json:"sudo_token"`
		ExpiresAt string `json:"expires_at"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&sudoOut); err != nil {
		t.Fatalf("decode sudo: %v", err)
	}
	if !sudoOut.Verified || sudoOut.SudoToken == "" {
		t.Fatalf("expected verified sudo_token, got %+v", sudoOut)
	}

	// Start pairing with valid sudo token succeeds
	startReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/mesh/pair/start", strings.NewReader(`{}`))
	startReq.Header.Set("Content-Type", "application/json")
	startReq.Header.Set("Authorization", "Bearer "+aliceTok)
	startReq.Header.Set("X-GoShare-Sudo", sudoOut.SudoToken)
	startResp, err := client.Do(startReq)
	if err != nil {
		t.Fatalf("pair/start: %v", err)
	}
	startResp.Body.Close()
	if startResp.StatusCode != http.StatusCreated {
		t.Fatalf("pair/start status = %d, want 201", startResp.StatusCode)
	}

	// Cancel pairing offer immediately via DELETE /api/v1/mesh/pair/start
	cancelReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/mesh/pair/start", nil)
	cancelReq.Header.Set("Authorization", "Bearer "+aliceTok)
	cancelResp, err := client.Do(cancelReq)
	if err != nil {
		t.Fatalf("cancel pairing: %v", err)
	}
	cancelResp.Body.Close()
	if cancelResp.StatusCode != http.StatusNoContent {
		t.Fatalf("cancel pairing status = %d, want 204", cancelResp.StatusCode)
	}

	// Cross-user sudo token (Alice's sudo token sent with Bob's Bearer) MUST be rejected with 403
	crossReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/mesh/pair/start", strings.NewReader(`{}`))
	crossReq.Header.Set("Content-Type", "application/json")
	crossReq.Header.Set("Authorization", "Bearer "+bobTok)
	crossReq.Header.Set("X-GoShare-Sudo", sudoOut.SudoToken)
	crossResp, err := client.Do(crossReq)
	if err != nil {
		t.Fatalf("cross sudo: %v", err)
	}
	crossResp.Body.Close()
	if crossResp.StatusCode != http.StatusForbidden {
		t.Fatalf("cross-user sudo status = %d, want 403", crossResp.StatusCode)
	}

	// 5 wrong passwords trigger step-up lockout (429 on 6th attempt even with right password)
	badBody, _ := json.Marshal(map[string]string{"password": "wrong-password"})
	for i := 0; i < 5; i++ {
		r, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/verify-password", bytes.NewReader(badBody))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Authorization", "Bearer "+aliceTok)
		res, err := client.Do(r)
		if err != nil {
			t.Fatalf("bad verify %d: %v", i, err)
		}
		res.Body.Close()
		if res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("bad verify %d status = %d, want 401", i, res.StatusCode)
		}
	}
	lockReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/verify-password", bytes.NewReader(okBody))
	lockReq.Header.Set("Content-Type", "application/json")
	lockReq.Header.Set("Authorization", "Bearer "+aliceTok)
	lockResp, err := client.Do(lockReq)
	if err != nil {
		t.Fatalf("locked verify: %v", err)
	}
	lockResp.Body.Close()
	if lockResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("locked verify status = %d, want 429", lockResp.StatusCode)
	}
}

func registerAndGetAccessToken(t *testing.T, env *testEnv, email, password string) string {
	t.Helper()
	body, _ := json.Marshal(map[string]string{
		"email":    email,
		"name":     email,
		"password": password,
	})
	resp, err := env.server.Client().Post(env.server.URL+"/api/v1/auth/register", "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("register %s: %v", email, err)
	}
	defer resp.Body.Close()
	var out struct {
		Tokens struct {
			AccessToken string `json:"access_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode %s: %v", email, err)
	}
	if out.Tokens.AccessToken == "" {
		t.Fatalf("missing access token for %s", email)
	}
	return out.Tokens.AccessToken
}

// An access token alone must never open pairing, unpair, rotate the Root CA, mint a shortcut
// token, or empty the Trash: the server, not just the portal, asks for the password again.
func TestGuardedActionsRequirePasswordConfirmation(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	_, tok, _ := env.registerUser(t, "guarded@lan.local", "Guarded", "Password123!")

	guarded := []struct{ method, path string }{
		{http.MethodPost, "/api/v1/mesh/pair/start"},
		{http.MethodDelete, "/api/v1/mesh/peers/some-node"},
		{http.MethodPost, "/api/v1/clipboard/shortcut-tokens"},
		{http.MethodDelete, "/api/v1/files/trash"},
	}
	for _, g := range guarded {
		for name, headers := range map[string]map[string]string{
			"missing":                             nil,
			"blank":                               {"X-GoShare-Sudo": "  "},
			"access token reused as confirmation": {"X-GoShare-Sudo": tok},
		} {
			resp := env.doJSON(t, g.method, g.path, tok, nil, headers)
			resp.Body.Close()
			if resp.StatusCode != http.StatusForbidden {
				t.Errorf("%s %s with %s confirmation: status = %d, want 403", g.method, g.path, name, resp.StatusCode)
			}
		}
		resp := env.doJSON(t, g.method, g.path, tok, nil, env.sudo(t, tok, "Password123!"))
		resp.Body.Close()
		if resp.StatusCode == http.StatusForbidden {
			t.Errorf("%s %s refused a confirmed password", g.method, g.path)
		}
	}
}
