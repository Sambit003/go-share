package httpapi_test

import (
	"bytes"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

type guestRouterTestEnv struct {
	handler   http.Handler
	authSvc   *service.AuthService
	fileSvc   *service.FileService
	shareSvc  *service.ShareService
	dropSvc   *service.DropService
	uploadSvc service.UploadSessionService
	signer    crypto.Signer
	auditLog  *audit.Logger
	auditPath string
	adminID   string
}

func newGuestRouterTestEnv(t *testing.T, maxUploadBytes int64, pinRPS float64, pinBurst int) *guestRouterTestEnv {
	t.Helper()
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	masterKey := bytes.Repeat([]byte{0x44}, 32)
	envelope, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("g"), 32), "go-share-guest-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	signer, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "sign.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}
	auditPath := filepath.Join(t.TempDir(), "audit.jsonl")
	auditLog, err := audit.Open(auditPath, signer, "node-guest-test")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)
	uploadMgr, err := service.NewUploadSessionManager(filepath.Join(t.TempDir(), "staging"), fileSvc, 10<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	dropSvc := service.NewDropService(fileSvc, 10<<20)
	dropSvc.SetHostName("StudioMac")
	broker := events.NewBroker()
	t.Cleanup(broker.Close)

	adminPair, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "owner@lan.local",
		Name:     "Owner",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("register owner: %v", err)
	}

	handler := httpapi.NewGuestFunnelRouter(httpapi.GuestRouterDeps{
		ShareService:      shareSvc,
		FileService:       fileSvc,
		DropService:       dropSvc,
		UploadService:     uploadMgr,
		PQCSigner:         signer,
		EventBroker:       broker,
		AuditLog:          auditLog,
		PublicURLFunc:     func() string { return "https://studio.tail1234.ts.net" },
		MaxUploadBytes:    maxUploadBytes,
		RateLimitRPS:      100,
		RateLimitBurst:    200,
		PINRateLimitRPS:   pinRPS,
		PINRateLimitBurst: pinBurst,
	})

	return &guestRouterTestEnv{
		handler:   handler,
		authSvc:   authSvc,
		fileSvc:   fileSvc,
		shareSvc:  shareSvc,
		dropSvc:   dropSvc,
		uploadSvc: uploadMgr,
		signer:    signer,
		auditLog:  auditLog,
		auditPath: auditPath,
		adminID:   adminPair.User.ID,
	}
}

func TestGuestFunnelRouterExhaustiveNegativeSecurityBoundary(t *testing.T) {
	env := newGuestRouterTestEnv(t, 1<<20, 100, 200)

	// Invariant #4: EVERY private route MUST return 404 Not Found on the Guest Funnel router.
	privateRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/"},
		{http.MethodGet, "/app"},
		{http.MethodGet, "/nodes"},
		{http.MethodGet, "/security"},
		{http.MethodGet, "/quick"},
		{http.MethodGet, "/room"},
		{http.MethodGet, "/room/ABC123"},
		{http.MethodGet, "/dav"},
		{http.MethodGet, "/dav/"},
		{"PROPFIND", "/dav/"},
		{http.MethodGet, "/dav/secret.txt"},
		{http.MethodPut, "/dav/secret.txt"},
		{http.MethodGet, "/clipboard"},
		{http.MethodGet, "/api/v1/clipboard"},
		{http.MethodPost, "/api/v1/clipboard"},
		{http.MethodGet, "/api/v1/clipboard/history"},
		{http.MethodPost, "/api/v1/auth/login"},
		{http.MethodPost, "/api/v1/auth/register"},
		{http.MethodPost, "/api/v1/auth/refresh"},
		{http.MethodGet, "/api/v1/auth/me"},
		{http.MethodGet, "/api/v1/auth/setup-status"},
		{http.MethodPost, "/api/v1/auth/mobile-qr"},
		{http.MethodPost, "/api/v1/auth/mobile-claim"},
		{http.MethodGet, "/api/v1/files"},
		{http.MethodPost, "/api/v1/files"},
		{http.MethodGet, "/api/v1/files/00000000-0000-0000-0000-000000000001/download"},
		{http.MethodPost, "/api/v1/uploads"},
		{http.MethodGet, "/api/v1/system/audit"},
		{http.MethodGet, "/api/v1/system/logs"},
		{http.MethodGet, "/api/v1/system/logs/stream"},
		{http.MethodGet, "/api/v1/system/network"},
		{http.MethodGet, "/api/v1/system/crypto"},
		{http.MethodGet, "/api/v1/system/storage"},
		{http.MethodGet, "/api/v1/system/wan/guest-funnel"},
		{http.MethodPost, "/api/v1/system/wan/guest-funnel"},
		{http.MethodGet, "/api/v1/system/compat/localsend"},
		{http.MethodGet, "/api/v1/admin/users"},
		{http.MethodPost, "/api/v1/admin/users"},
		{http.MethodGet, "/api/v1/mesh/self"},
		{http.MethodGet, "/api/v1/mesh/peers"},
		{http.MethodGet, "/api/v1/mesh/directory"},
		{http.MethodPost, "/api/v1/mesh/pki/rotate-root"},
		{http.MethodGet, "/api/v1/mesh/pki/status"},
		{http.MethodGet, "/api/v1/devices"},
		{http.MethodGet, "/api/v1/nearby"},
		{http.MethodPost, "/api/v1/nearby/scan"},
		{http.MethodPost, "/api/v1/compat/localsend/send"},
		{http.MethodGet, "/api/v1/quick/info"},
		{http.MethodPost, "/api/v1/quick/verify"},
		{http.MethodGet, "/api/v1/rooms"},
		{http.MethodPost, "/api/v1/rooms"},
		{http.MethodGet, "/api/v1/events"},
		{http.MethodGet, "/api/v1/drop-sessions"},
		{http.MethodPost, "/api/v1/drop-sessions"},
		{http.MethodGet, "/trust"},
		{http.MethodGet, "/ca.crt"},
		{http.MethodGet, "/ca.der"},
		{http.MethodGet, "/ca.mobileconfig"},
		{http.MethodGet, "/healthz"},
		{http.MethodGet, "/openapi.yaml"},
		{http.MethodGet, "/index.txt"},
		{http.MethodGet, "/clipboard.txt"},
		{http.MethodGet, "/security.txt"},
		{http.MethodGet, "/sw.js"},
		{http.MethodGet, "/icons/.."},
		{http.MethodGet, "/icons/../s.txt"},
	}

	for _, tc := range privateRoutes {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "203.0.113.42:54321"
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("SECURITY BOUNDARY VIOLATION: %s %s returned HTTP %d, MUST be 404 Not Found (body=%s)",
				tc.method, tc.path, rec.Code, strings.TrimSpace(rec.Body.String()))
		}
	}
}

func TestGuestFunnelPositiveShareDropUploadLimitAndAudit(t *testing.T) {
	// Set a small Funnel upload cap (2048 bytes) to verify strict FUNNEL_MAX_UPLOAD_BYTES enforcement
	// even though DropService itself allows 10 MiB on LAN.
	env := newGuestRouterTestEnv(t, 2048, 100, 200)

	// 1. Seed a file + password-protected share link
	filePayload := []byte("hello from encrypted vault over guest funnel")
	uploaded, err := env.fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:     env.adminID,
		FileName:    "report.txt",
		ContentType: "text/plain",
		Content:     bytes.NewReader(filePayload),
	})
	if err != nil {
		t.Fatalf("seed upload: %v", err)
	}
	createdLink, err := env.shareSvc.CreateLink(t.Context(), env.adminID, uploaded.ID, service.CreateShareLinkInput{
		Password: "guest-secret-password",
	})
	if err != nil {
		t.Fatalf("CreateLink: %v", err)
	}

	// Positive: GET /s, /s/{token}, /api/v1/s/{token}, /manifest, /qr, /drop, and minimal static assets
	for _, path := range []string{
		"/s",
		"/s/" + createdLink.Token,
		"/api/v1/s/" + createdLink.Token,
		"/api/v1/s/" + createdLink.Token + "/manifest",
		"/api/v1/s/" + createdLink.Token + "/qr",
		"/drop",
		"/s.txt",
		"/drop.txt",
		"/icon.svg",
		"/logo.svg",
		"/apple-touch-icon.png",
		"/icons/icon-192.png",
		"/icons/icon-512.png",
		"/icons/icon-maskable-512.png",
		"/manifest.webmanifest",
	} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.7:40001"
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("GET %s: got HTTP %d, want 200 (body=%s)", path, rec.Code, rec.Body.String())
		}
	}

	// Positive: POST /api/v1/s/{token}/download with password
	dlBody := strings.NewReader(`{"password":"guest-secret-password"}`)
	dlReq := httptest.NewRequest(http.MethodPost, "/api/v1/s/"+createdLink.Token+"/download", dlBody)
	dlReq.Header.Set("Content-Type", "application/json")
	dlReq.RemoteAddr = "198.51.100.7:40002"
	dlRec := httptest.NewRecorder()
	env.handler.ServeHTTP(dlRec, dlReq)
	if dlRec.Code != http.StatusOK {
		t.Fatalf("POST share download: got HTTP %d, want 200 (%s)", dlRec.Code, dlRec.Body.String())
	}
	if !bytes.Equal(dlRec.Body.Bytes(), filePayload) {
		t.Fatalf("downloaded payload mismatch: got %q, want %q", dlRec.Body.String(), string(filePayload))
	}

	// 2. Seed a 6-digit PIN drop session
	dropSess, err := env.dropSvc.Create(t.Context(), env.adminID, service.CreateDropSessionInput{
		Description: "Client Assets",
	})
	if err != nil {
		t.Fatalf("dropSvc.Create: %v", err)
	}

	// Positive: GET /api/v1/drop/{pin}/info -> returns drop_token
	infoReq := httptest.NewRequest(http.MethodGet, "/api/v1/drop/"+dropSess.PIN+"/info", nil)
	infoReq.RemoteAddr = "198.51.100.8:40010"
	infoRec := httptest.NewRecorder()
	env.handler.ServeHTTP(infoRec, infoReq)
	if infoRec.Code != http.StatusOK {
		t.Fatalf("GET drop info: got HTTP %d (%s)", infoRec.Code, infoRec.Body.String())
	}
	var verifyOut service.DropVerifyResult
	if err := json.Unmarshal(infoRec.Body.Bytes(), &verifyOut); err != nil {
		t.Fatalf("decode verify result: %v", err)
	}
	if verifyOut.DropToken == "" {
		t.Fatal("expected non-empty drop_token from /info")
	}

	// Positive: POST /api/v1/drop/{pin} within FUNNEL_MAX_UPLOAD_BYTES (500 bytes <= 2048)
	smallReq := newMultipartDropRequest(t, "/api/v1/drop/"+dropSess.PIN, "photo.bin", bytes.Repeat([]byte("A"), 500))
	smallReq.Header.Set("X-GoShare-Drop-Token", verifyOut.DropToken)
	smallReq.RemoteAddr = "198.51.100.8:40011"
	smallRec := httptest.NewRecorder()
	env.handler.ServeHTTP(smallRec, smallReq)
	if smallRec.Code != http.StatusCreated {
		t.Fatalf("small guest drop: got HTTP %d, want 201 (%s)", smallRec.Code, smallRec.Body.String())
	}

	// Negative: POST /api/v1/drop/{pin} exceeding FUNNEL_MAX_UPLOAD_BYTES (3000 bytes > 2048) -> 413!
	bigReq := newMultipartDropRequest(t, "/api/v1/drop/"+dropSess.PIN, "too-big.bin", bytes.Repeat([]byte("B"), 3000))
	bigReq.Header.Set("X-GoShare-Drop-Token", verifyOut.DropToken)
	bigReq.RemoteAddr = "198.51.100.8:40012"
	bigRec := httptest.NewRecorder()
	env.handler.ServeHTTP(bigRec, bigReq)
	if bigRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized guest drop: got HTTP %d, want 413 (%s)", bigRec.Code, bigRec.Body.String())
	}

	// Negative: Resumable POST /api/v1/drop/{pin}/uploads exceeding FUNNEL_MAX_UPLOAD_BYTES -> 413!
	overResumable := httptest.NewRequest(http.MethodPost, "/api/v1/drop/"+dropSess.PIN+"/uploads",
		strings.NewReader(`{"file_name":"huge.bin","total_size":4096}`))
	overResumable.Header.Set("Content-Type", "application/json")
	overResumable.Header.Set("X-GoShare-Drop-Token", verifyOut.DropToken)
	overResumable.RemoteAddr = "198.51.100.8:40013"
	overRec := httptest.NewRecorder()
	env.handler.ServeHTTP(overRec, overResumable)
	if overRec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized resumable guest drop: got HTTP %d, want 413 (%s)", overRec.Code, overRec.Body.String())
	}

	// Positive: Resumable chunked drop upload (create -> PATCH -> complete)
	chunkData := bytes.Repeat([]byte("C"), 600)
	createUp := httptest.NewRequest(http.MethodPost, "/api/v1/drop/"+dropSess.PIN+"/uploads",
		strings.NewReader(`{"file_name":"chunked.bin","total_size":600}`))
	createUp.Header.Set("Content-Type", "application/json")
	createUp.Header.Set("X-GoShare-Drop-Token", verifyOut.DropToken)
	createUp.RemoteAddr = "198.51.100.8:40014"
	createRec := httptest.NewRecorder()
	env.handler.ServeHTTP(createRec, createUp)
	if createRec.Code != http.StatusCreated {
		t.Fatalf("create resumable drop upload: got HTTP %d (%s)", createRec.Code, createRec.Body.String())
	}
	var upOut struct {
		ID string `json:"id"`
	}
	_ = json.Unmarshal(createRec.Body.Bytes(), &upOut)

	patchUp := httptest.NewRequest(http.MethodPatch, "/api/v1/drop/"+dropSess.PIN+"/uploads/"+upOut.ID, bytes.NewReader(chunkData))
	patchUp.Header.Set("Upload-Offset", "0")
	patchUp.Header.Set("X-GoShare-Drop-Token", verifyOut.DropToken)
	patchUp.RemoteAddr = "198.51.100.8:40015"
	patchRec := httptest.NewRecorder()
	env.handler.ServeHTTP(patchRec, patchUp)
	if patchRec.Code != http.StatusOK {
		t.Fatalf("patch resumable drop upload: got HTTP %d (%s)", patchRec.Code, patchRec.Body.String())
	}
	if gotOff := patchRec.Header().Get("Upload-Offset"); gotOff != strconv.Itoa(len(chunkData)) {
		t.Fatalf("unexpected Upload-Offset %q", gotOff)
	}

	compUp := httptest.NewRequest(http.MethodPost, "/api/v1/drop/"+dropSess.PIN+"/uploads/"+upOut.ID+"/complete", nil)
	compUp.Header.Set("X-GoShare-Drop-Token", verifyOut.DropToken)
	compUp.RemoteAddr = "198.51.100.8:40016"
	compRec := httptest.NewRecorder()
	env.handler.ServeHTTP(compRec, compUp)
	if compRec.Code != http.StatusCreated {
		t.Fatalf("complete resumable drop upload: got HTTP %d (%s)", compRec.Code, compRec.Body.String())
	}

	// Positive: POST /api/v1/drop/{pin}/text
	textReq := httptest.NewRequest(http.MethodPost, "/api/v1/drop/"+dropSess.PIN+"/text",
		strings.NewReader(`{"text":"https://example.org/review","sender_name":"External Client"}`))
	textReq.Header.Set("Content-Type", "application/json")
	textReq.Header.Set("X-GoShare-Drop-Token", verifyOut.DropToken)
	textReq.RemoteAddr = "198.51.100.9:40020"
	textRec := httptest.NewRecorder()
	env.handler.ServeHTTP(textRec, textReq)
	if textRec.Code != http.StatusCreated {
		t.Fatalf("guest drop text: got HTTP %d (%s)", textRec.Code, textRec.Body.String())
	}

	// 3. Verify ML-DSA-87 signed audit log entries for guest_funnel_download and guest_funnel_drop
	entries, total := env.auditLog.ListRecent(20, 0)
	if total < 4 {
		t.Fatalf("expected at least 4 guest funnel audit entries, got %d", total)
	}
	var sawDownload, sawDropFile, sawDropResumable, sawDropText bool
	for _, e := range entries {
		switch e.Action {
		case "guest_funnel_download":
			if e.RemoteIP == "198.51.100.7" {
				sawDownload = true
			}
		case "guest_funnel_drop":
			if e.RemoteIP == "198.51.100.8" && strings.Contains(e.Detail, "photo.bin") {
				sawDropFile = true
			}
			if e.RemoteIP == "198.51.100.8" && strings.Contains(e.Detail, "chunked.bin") {
				sawDropResumable = true
			}
			if e.RemoteIP == "198.51.100.9" {
				sawDropText = true
			}
		}
	}
	if !sawDownload || !sawDropFile || !sawDropResumable || !sawDropText {
		t.Fatalf("missing expected guest funnel audit entries: download=%v file=%v resumable=%v text=%v (entries=%+v)",
			sawDownload, sawDropFile, sawDropResumable, sawDropText, entries)
	}

	// Verify cryptographic ML-DSA-87 signature chain offline
	report, err := audit.VerifyFile(env.auditPath, func(keyID string) ([]byte, error) {
		return env.signer.PublicKeyBytes(), nil
	})
	if err != nil {
		t.Fatalf("audit.VerifyFile failed: %v", err)
	}
	if report.VerifiedCount != total {
		t.Fatalf("verified %d entries, want %d", report.VerifiedCount, total)
	}
}

func TestGuestFunnelStrictPINAndPasswordRateLimit(t *testing.T) {
	// Default strict 5/min/IP limit on PIN/password checks
	env := newGuestRouterTestEnv(t, 1<<20, 5.0/60.0, 5)

	var got429 bool
	for i := 0; i < 7; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/drop/123456/info", nil)
		req.RemoteAddr = "203.0.113.99:12345"
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests after 5 PIN checks/min from same IP")
	}

	// Password POST on /api/v1/s/{token}/download is also capped at 5/min/IP
	got429 = false
	for i := 0; i < 7; i++ {
		req := httptest.NewRequest(http.MethodPost, "/api/v1/s/some-token/download", strings.NewReader(`{"password":"guess"}`))
		req.Header.Set("Content-Type", "application/json")
		req.RemoteAddr = "203.0.113.100:12345"
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("expected 429 Too Many Requests after 5 share password checks/min from same IP")
	}
}

func TestGuestFunnelShareInspectAndDownloadNoStoreCacheControl(t *testing.T) {
	env := newGuestRouterTestEnv(t, 1<<20, 100, 200)

	uploaded, err := env.fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:     env.adminID,
		FileName:    "secret.txt",
		ContentType: "text/plain",
		Content:     bytes.NewReader([]byte("confidential payload")),
	})
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	link, err := env.shareSvc.CreateLink(t.Context(), env.adminID, uploaded.ID, service.CreateShareLinkInput{
		Password: "pw-123",
	})
	if err != nil {
		t.Fatalf("CreateLink: %v", err)
	}

	// 1. GET /api/v1/s/{token} (200) must include Cache-Control: no-store.
	inspectReq := httptest.NewRequest(http.MethodGet, "/api/v1/s/"+link.Token, nil)
	inspectReq.RemoteAddr = "198.51.100.21:41001"
	inspectRec := httptest.NewRecorder()
	env.handler.ServeHTTP(inspectRec, inspectReq)
	if inspectRec.Code != http.StatusOK {
		t.Fatalf("GET inspect status = %d, want 200", inspectRec.Code)
	}
	if cc := inspectRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("GET /api/v1/s/{token} Cache-Control = %q, want no-store", cc)
	}

	// 2. GET /api/v1/s/{token}/download without password (401) must still include Cache-Control: no-store.
	unauthDLReq := httptest.NewRequest(http.MethodGet, "/api/v1/s/"+link.Token+"/download", nil)
	unauthDLReq.RemoteAddr = "198.51.100.21:41002"
	unauthDLRec := httptest.NewRecorder()
	env.handler.ServeHTTP(unauthDLRec, unauthDLReq)
	if unauthDLRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET download status = %d, want 401", unauthDLRec.Code)
	}
	if cc := unauthDLRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("401 GET /api/v1/s/{token}/download Cache-Control = %q, want no-store", cc)
	}

	// 3. POST /api/v1/s/{token}/download with valid password (200) must include Cache-Control: no-store.
	okDLReq := httptest.NewRequest(http.MethodPost, "/api/v1/s/"+link.Token+"/download", strings.NewReader(`{"password":"pw-123"}`))
	okDLReq.Header.Set("Content-Type", "application/json")
	okDLReq.RemoteAddr = "198.51.100.21:41003"
	okDLRec := httptest.NewRecorder()
	env.handler.ServeHTTP(okDLRec, okDLReq)
	if okDLRec.Code != http.StatusOK {
		t.Fatalf("POST download status = %d, want 200", okDLRec.Code)
	}
	if cc := okDLRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("200 POST /api/v1/s/{token}/download Cache-Control = %q, want no-store", cc)
	}

	// 4. Revoked token inspect (410) must include Cache-Control: no-store.
	if err := env.shareSvc.RevokeLink(t.Context(), env.adminID, link.Link.ID); err != nil {
		t.Fatalf("RevokeLink: %v", err)
	}
	revokedReq := httptest.NewRequest(http.MethodGet, "/api/v1/s/"+link.Token, nil)
	revokedReq.RemoteAddr = "198.51.100.21:41004"
	revokedRec := httptest.NewRecorder()
	env.handler.ServeHTTP(revokedRec, revokedReq)
	if revokedRec.Code != http.StatusGone {
		t.Fatalf("revoked inspect status = %d, want 410", revokedRec.Code)
	}
	if cc := revokedRec.Header().Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("410 GET /api/v1/s/{token} Cache-Control = %q, want no-store", cc)
	}
}

func newMultipartDropRequest(t *testing.T, target, filename string, data []byte) *http.Request {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := io.Copy(fw, bytes.NewReader(data)); err != nil {
		t.Fatalf("write multipart file: %v", err)
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart writer: %v", err)
	}
	req := httptest.NewRequest(http.MethodPost, target, &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	return req
}
