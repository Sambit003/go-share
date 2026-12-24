package webdav

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func setupTestWebDAV(t *testing.T, requireTLS bool) (*Handler, string, string, string) {
	t.Helper()
	store := memory.NewStore()
	blobStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalBackend: %v", err)
	}
	masterKey := bytes.Repeat([]byte{0x42}, 32)
	env, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("k"), 32), "go-share-test", 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(store.Users(), hasher, tokens)
	fileSvc := service.NewFileService(store.Files(), store.Shares(), blobStore, env)

	email := "alice@lan.local"
	pass := "SuperSecretPass123!"
	reg, err := authSvc.Register(context.Background(), service.RegisterInput{
		Email:    email,
		Name:     "Alice",
		Password: pass,
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	h := NewHandler(Options{
		AuthService:    authSvc,
		FileService:    fileSvc,
		Tokens:         tokens,
		MaxUploadBytes: 10 << 20,
		RequireTLS:     requireTLS,
	})
	return h, email, pass, reg.Tokens.AccessToken
}

func TestWebDAVEndToEndMountLifecycle(t *testing.T) {
	h, email, pass, _ := setupTestWebDAV(t, false)

	doReq := func(method, target string, body io.Reader, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, body)
		req.SetBasicAuth(email, pass)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 1. Unauthenticated request receives 401 + Basic realm challenge
	recNoAuth := httptest.NewRecorder()
	h.ServeHTTP(recNoAuth, httptest.NewRequest("OPTIONS", "https://localhost:8443/dav/", nil))
	if recNoAuth.Code != http.StatusUnauthorized || !strings.Contains(recNoAuth.Header().Get("WWW-Authenticate"), "Basic") {
		t.Fatalf("expected 401 Basic challenge, got code=%d hdr=%q", recNoAuth.Code, recNoAuth.Header().Get("WWW-Authenticate"))
	}

	// 2. OPTIONS advertises DAV 1, 2 and MS-Author-Via: DAV
	recOpt := doReq("OPTIONS", "https://localhost:8443/dav/", nil, nil)
	if recOpt.Code != http.StatusOK || recOpt.Header().Get("MS-Author-Via") != "DAV" {
		t.Fatalf("unexpected OPTIONS: code=%d dav=%q ms=%q", recOpt.Code, recOpt.Header().Get("DAV"), recOpt.Header().Get("MS-Author-Via"))
	}

	// 3. MKCOL creates virtual folder /dav/Photos
	recMk := doReq("MKCOL", "https://localhost:8443/dav/Photos", nil, nil)
	if recMk.Code != http.StatusCreated {
		t.Fatalf("expected 201 MKCOL, got %d body=%q", recMk.Code, recMk.Body.String())
	}

	// 4. PUT streams encrypted file into /dav/Photos/hello.txt
	recPut := doReq(http.MethodPut, "https://localhost:8443/dav/Photos/hello.txt", strings.NewReader("hello webdav!"), map[string]string{
		"Content-Type": "text/plain",
	})
	if recPut.Code != http.StatusCreated || recPut.Header().Get("ETag") == "" {
		t.Fatalf("expected 201 PUT with ETag, got %d etag=%q body=%q", recPut.Code, recPut.Header().Get("ETag"), recPut.Body.String())
	}

	// 5. PROPFIND Depth: 1 lists Photos/ and hello.txt with valid XML
	recProp := doReq("PROPFIND", "https://localhost:8443/dav/Photos/", nil, map[string]string{"Depth": "1"})
	if recProp.Code != http.StatusMultiStatus {
		t.Fatalf("expected 207 PROPFIND, got %d", recProp.Code)
	}
	var ms struct {
		XMLName   xml.Name `xml:"DAV: multistatus"`
		Responses []struct {
			Href string `xml:"DAV: href"`
		} `xml:"DAV: response"`
	}
	if err := xml.Unmarshal(recProp.Body.Bytes(), &ms); err != nil {
		t.Fatalf("PROPFIND XML invalid: %v\n%s", err, recProp.Body.String())
	}
	if len(ms.Responses) != 2 || ms.Responses[1].Href != "/dav/Photos/hello.txt" {
		t.Fatalf("unexpected PROPFIND responses: %+v", ms.Responses)
	}

	// 6. GET decrypts and returns exact plaintext
	recGet := doReq(http.MethodGet, "https://localhost:8443/dav/Photos/hello.txt", nil, nil)
	if recGet.Code != http.StatusOK || recGet.Body.String() != "hello webdav!" {
		t.Fatalf("GET mismatch: code=%d body=%q", recGet.Code, recGet.Body.String())
	}

	// 7. LOCK & UNLOCK succeed for macOS Finder read-write compatibility
	recLock := doReq("LOCK", "https://localhost:8443/dav/Photos/hello.txt", nil, nil)
	if recLock.Code != http.StatusOK || !strings.Contains(recLock.Header().Get("Lock-Token"), "opaquelocktoken:") {
		t.Fatalf("LOCK failed: code=%d tok=%q", recLock.Code, recLock.Header().Get("Lock-Token"))
	}
	recUnlock := doReq("UNLOCK", "https://localhost:8443/dav/Photos/hello.txt", nil, map[string]string{
		"Lock-Token": recLock.Header().Get("Lock-Token"),
	})
	if recUnlock.Code != http.StatusNoContent {
		t.Fatalf("UNLOCK failed: code=%d", recUnlock.Code)
	}

	// 8. MOVE renames hello.txt -> renamed.txt in-place
	recMove := doReq("MOVE", "https://localhost:8443/dav/Photos/hello.txt", nil, map[string]string{
		"Destination": "https://localhost:8443/dav/Photos/renamed.txt",
	})
	if recMove.Code != http.StatusCreated {
		t.Fatalf("MOVE failed: code=%d body=%q", recMove.Code, recMove.Body.String())
	}
	recMovedGet := doReq(http.MethodGet, "https://localhost:8443/dav/Photos/renamed.txt", nil, nil)
	if recMovedGet.Code != http.StatusOK || recMovedGet.Body.String() != "hello webdav!" {
		t.Fatalf("GET after MOVE failed: code=%d body=%q", recMovedGet.Code, recMovedGet.Body.String())
	}

	// 9. DELETE moves renamed.txt to Trash cleanly
	recDel := doReq(http.MethodDelete, "https://localhost:8443/dav/Photos/renamed.txt", nil, nil)
	if recDel.Code != http.StatusNoContent {
		t.Fatalf("DELETE failed: code=%d", recDel.Code)
	}
	recGone := doReq(http.MethodGet, "https://localhost:8443/dav/Photos/renamed.txt", nil, nil)
	if recGone.Code != http.StatusNotFound {
		t.Fatalf("expected 404 after DELETE, got %d", recGone.Code)
	}
}

func TestWebDAVSecurityHardening(t *testing.T) {
	h, email, pass, _ := setupTestWebDAV(t, true)

	// 1. Refuse Basic Auth over plain HTTP when RequireTLS=true
	reqPlain := httptest.NewRequest("PROPFIND", "http://192.168.0.129/dav/", nil)
	reqPlain.SetBasicAuth(email, pass)
	recPlain := httptest.NewRecorder()
	h.ServeHTTP(recPlain, reqPlain)
	if recPlain.Code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: expected 403 for Basic Auth without TLS, got %d", recPlain.Code)
	}

	// Helper with simulated TLS 1.3 connection state
	doTLS := func(method, target string, headers map[string]string) *httptest.ResponseRecorder {
		req := httptest.NewRequest(method, target, nil)
		req.TLS = &tls.ConnectionState{Version: tls.VersionTLS13}
		req.SetBasicAuth(email, pass)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}

	// 2. Reject Depth: infinity DoS
	if rec := doTLS("PROPFIND", "https://localhost:8443/dav/", map[string]string{"Depth": "infinity"}); rec.Code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: expected 403 for Depth: infinity, got %d", rec.Code)
	}

	// 3. Reject path traversal ("..") and Windows drive colons
	for _, bad := range []string{
		"https://localhost:8443/dav/../etc/passwd",
		"https://localhost:8443/dav/C:/Windows/win.ini",
	} {
		if rec := doTLS(http.MethodGet, bad, nil); rec.Code != http.StatusBadRequest {
			t.Fatalf("SECURITY FAILURE: path %q was not rejected with 400 (got %d)", bad, rec.Code)
		}
	}

	// 4. Reject cross-origin Destination header on MOVE
	recCross := doTLS("MOVE", "https://localhost:8443/dav/foo.txt", map[string]string{
		"Destination": "https://evil.example.com/dav/stolen.txt",
	})
	if recCross.Code != http.StatusBadRequest {
		t.Fatalf("SECURITY FAILURE: cross-origin MOVE Destination was not rejected (got %d)", recCross.Code)
	}
}

func TestWebDAVStoredXSSHeadersTrustedProxiesAndBoundedFailIPs(t *testing.T) {
	h, email, pass, _ := setupTestWebDAV(t, false)
	h.trustedProxies = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	// 1. F-02: Upload active HTML & SVG files and verify GET/HEAD enforce strict sandbox CSP, nosniff, and attachment disposition.
	for _, tc := range []struct {
		path    string
		ct      string
		payload string
	}{
		{"/dav/evil.html", "text/html; charset=utf-8", "<!doctype html><script>alert(document.domain)</script>"},
		{"/dav/evil.svg", "image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`},
		{"/dav/app.js", "application/javascript", "fetch('/api/v1/auth/refresh',{method:'POST'})"},
	} {
		putReq := httptest.NewRequest(http.MethodPut, "https://localhost:8443"+tc.path, strings.NewReader(tc.payload))
		putReq.SetBasicAuth(email, pass)
		putReq.Header.Set("Content-Type", tc.ct)
		putRec := httptest.NewRecorder()
		h.ServeHTTP(putRec, putReq)
		if putRec.Code != http.StatusCreated {
			t.Fatalf("PUT %s failed: %d", tc.path, putRec.Code)
		}

		for _, method := range []string{http.MethodGet, http.MethodHead} {
			req := httptest.NewRequest(method, "https://localhost:8443"+tc.path, nil)
			req.SetBasicAuth(email, pass)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("%s %s status=%d, want 200", method, tc.path, rec.Code)
			}
			if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
				t.Fatalf("%s %s X-Content-Type-Options=%q, want nosniff", method, tc.path, got)
			}
			if got := rec.Header().Get("Content-Security-Policy"); got != "default-src 'none'; sandbox" {
				t.Fatalf("%s %s CSP=%q, want default-src 'none'; sandbox", method, tc.path, got)
			}
			if disp := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment") {
				t.Fatalf("%s %s Content-Disposition=%q, want attachment", method, tc.path, disp)
			}
		}
	}

	// 2. F-09: Behind trusted reverse proxy, failures from attacker IP do NOT lock out innocent client IP sharing the proxy.
	for i := 0; i < maxAuthFailuresPerIP; i++ {
		badReq := httptest.NewRequest("PROPFIND", "https://localhost:8443/dav/", nil)
		badReq.RemoteAddr = "10.0.0.1:44321"
		badReq.Header.Set("X-Forwarded-For", "192.168.1.200")
		badReq.SetBasicAuth(email, "wrong-password")
		badRec := httptest.NewRecorder()
		h.ServeHTTP(badRec, badReq)
		if badRec.Code != http.StatusUnauthorized {
			t.Fatalf("attempt %d expected 401, got %d", i+1, badRec.Code)
		}
	}
	lockedReq := httptest.NewRequest("PROPFIND", "https://localhost:8443/dav/", nil)
	lockedReq.RemoteAddr = "10.0.0.1:44321"
	lockedReq.Header.Set("X-Forwarded-For", "192.168.1.200")
	lockedReq.SetBasicAuth(email, pass)
	lockedRec := httptest.NewRecorder()
	h.ServeHTTP(lockedRec, lockedReq)
	if lockedRec.Code != http.StatusTooManyRequests {
		t.Fatalf("attacker XFF IP should be locked out (429), got %d", lockedRec.Code)
	}

	innocentReq := httptest.NewRequest("PROPFIND", "https://localhost:8443/dav/", nil)
	innocentReq.RemoteAddr = "10.0.0.1:44322"
	innocentReq.Header.Set("X-Forwarded-For", "192.168.1.10")
	innocentReq.SetBasicAuth(email, pass)
	innocentReq.Header.Set("Depth", "0")
	innocentRec := httptest.NewRecorder()
	h.ServeHTTP(innocentRec, innocentReq)
	if innocentRec.Code != http.StatusMultiStatus {
		t.Fatalf("innocent XFF client behind same trusted proxy must NOT be locked out: got %d", innocentRec.Code)
	}

	// 3. F-09: failIPs map stays strictly bounded <= maxFailIPEntries under IP-flood attack.
	now := time.Now().UTC()
	for i := 0; i < maxFailIPEntries+300; i++ {
		h.recordAuthFailure(fmt.Sprintf("198.51.100.%d", i), now)
	}
	h.mu.Lock()
	mapLen := len(h.failIPs)
	h.mu.Unlock()
	if mapLen > maxFailIPEntries {
		t.Fatalf("failIPs map grew unbounded to %d (want <= %d)", mapLen, maxFailIPEntries)
	}
}
