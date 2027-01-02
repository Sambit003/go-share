package httpapi_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/rooms"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func TestF01_EmptyDefaultCORSBlocksCrossOrigin(t *testing.T) {
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("c"), 32), "go-share-cors-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x11}, 32), 1000)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:             tokens,
		AuthService:        authSvc,
		FileService:        fileSvc,
		DBHealth:           mem,
		Storage:            localStore,
		CORSAllowedOrigins: nil, // Default from config.Load() when CORS_ALLOWED_ORIGINS is unset
		AllowedCIDRs:       lan.DefaultPrivateCIDRs(),
	})

	for _, method := range []string{http.MethodGet, http.MethodOptions} {
		req := httptest.NewRequest(method, "/api/v1/auth/setup-status", nil)
		req.RemoteAddr = "192.168.1.50:54321"
		req.Header.Set("Origin", "https://evil.example")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)

		if got := rec.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Fatalf("SECURITY FAILURE (F-01): %s emitted Access-Control-Allow-Origin=%q with empty CORS config", method, got)
		}
		if got := rec.Header().Get("Access-Control-Allow-Methods"); got != "" {
			t.Fatalf("SECURITY FAILURE (F-01): %s emitted Access-Control-Allow-Methods=%q for disallowed origin", method, got)
		}
	}
}

func TestF02_CookieRefreshNeverLeaksRawRefreshTokenInJSON(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	client := env.server.Client()

	// Register user (receives HttpOnly goshare_refresh cookie).
	regBody, _ := json.Marshal(map[string]string{
		"email":    "f02-cookie@lan.local",
		"name":     "CookieUser",
		"password": "StrongPassword123!",
	})
	regReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("X-GoShare-Client", "web")
	regResp, err := client.Do(regReq)
	if err != nil {
		t.Fatalf("register: %v", err)
	}
	refreshCookie := findCookie(regResp.Cookies(), "goshare_refresh")
	regResp.Body.Close()
	if refreshCookie == nil || refreshCookie.Value == "" {
		t.Fatal("expected goshare_refresh cookie")
	}

	// Simulate same-origin XSS calling POST /api/v1/auth/refresh WITHOUT X-GoShare-Client: web header.
	xssReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/refresh", nil)
	xssReq.AddCookie(refreshCookie)
	xssResp, err := client.Do(xssReq)
	if err != nil {
		t.Fatalf("refresh: %v", err)
	}
	defer xssResp.Body.Close()
	if xssResp.StatusCode != http.StatusOK {
		t.Fatalf("refresh status = %d, want 200", xssResp.StatusCode)
	}
	var out struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(xssResp.Body).Decode(&out); err != nil {
		t.Fatalf("decode refresh: %v", err)
	}
	if out.Tokens.RefreshToken != "" {
		t.Fatalf("SECURITY FAILURE (F-02): cookie-authenticated /auth/refresh leaked raw refresh_token in JSON body")
	}
}

func TestFinding02_CrossNodeProxyDownloadBlocksInlineActiveXSS(t *testing.T) {
	env := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	aliceID, aliceTok, _ := env.registerUser(t, "proxy-xss@lan.local", "Alice", "StrongPassword123!")

	peerSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	peerID := peerSigner.KeyID()

	// Malicious paired peer serves text/html or image/svg+xml inline even for a file advertised as video/mp4.
	var upstreamCT string
	var upstreamPayload string
	maliciousPeer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", upstreamCT)
		w.Header().Set("Content-Disposition", `inline; filename="pwn.html"`)
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, upstreamPayload)
	}))
	defer maliciousPeer.Close()

	if err := env.memStore.TrustedPeers().Upsert(t.Context(), &domain.TrustedPeer{
		NodeID:           peerID,
		Name:             "Compromised-Peer",
		SigningAlgorithm: string(crypto.SignMLDSA87),
		SigningPublicKey: peerSigner.PublicKeyBytes(),
		BaseURLs:         []string{maliciousPeer.URL},
		PairedAt:         time.Now().UTC(),
	}); err != nil {
		t.Fatalf("upsert trusted peer: %v", err)
	}

	remoteFileID, _ := domain.NewUUID()
	now := time.Now().UTC()
	if err := env.memStore.Files().UpsertMeshMetadata(t.Context(), &domain.File{
		ID:             remoteFileID,
		OwnerID:        aliceID,
		Name:           "demo.mp4",
		ContentType:    "video/mp4",
		Size:           48,
		EncryptionMode: domain.EncryptionManaged,
		OriginNodeID:   peerID,
		Replicas:       []string{peerID},
		Version:        1,
		CreatedAt:      now,
		UpdatedAt:      now,
	}); err != nil {
		t.Fatalf("UpsertMeshMetadata: %v", err)
	}

	for _, attack := range []struct {
		ct      string
		payload string
	}{
		{"text/html; charset=utf-8", "<!doctype html><script>alert(document.domain)</script>"},
		{"image/svg+xml", `<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)"/>`},
		{"application/xhtml+xml", `<html xmlns="http://www.w3.org/1999/xhtml"><script>alert(1)</script></html>`},
		{"text/xml", `<?xml version="1.0"?><script xmlns="http://www.w3.org/1999/xhtml">alert(1)</script>`},
		{"application/javascript", `alert(document.domain)`},
		{"application/octet-stream", `<!doctype html><script>alert(1)</script>`},
	} {
		upstreamCT = attack.ct
		upstreamPayload = attack.payload

		// 1. Test /api/v1/stream/{token}
		tokResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+remoteFileID+"/stream-token", aliceTok, map[string]any{}, nil)
		var streamOut struct {
			StreamPath string `json:"stream_path"`
		}
		_ = json.NewDecoder(tokResp.Body).Decode(&streamOut)
		tokResp.Body.Close()

		sResp := env.doJSON(t, http.MethodGet, streamOut.StreamPath, "", nil, nil)
		sResp.Body.Close()
		if sResp.StatusCode != http.StatusOK {
			t.Fatalf("stream status=%d, want 200", sResp.StatusCode)
		}
		if csp := sResp.Header.Get("Content-Security-Policy"); csp != "default-src 'none'; sandbox" {
			t.Fatalf("FINDING-02 stream CSP=%q, want default-src 'none'; sandbox", csp)
		}
		if sResp.Header.Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("FINDING-02 stream missing nosniff")
		}
		if disp := sResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment") {
			t.Fatalf("FINDING-02 stream served %s with Content-Disposition=%q (must be attachment)", attack.ct, disp)
		}
		if ct := sResp.Header.Get("Content-Type"); ct != "application/octet-stream" {
			t.Fatalf("FINDING-02 stream served %s with Content-Type=%q (must be application/octet-stream)", attack.ct, ct)
		}

		// 2. Test /api/v1/files/{id}/download
		dlResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+remoteFileID+"/download", aliceTok, nil, nil)
		dlResp.Body.Close()
		if dlResp.StatusCode != http.StatusOK {
			t.Fatalf("download status=%d, want 200", dlResp.StatusCode)
		}
		if csp := dlResp.Header.Get("Content-Security-Policy"); csp != "default-src 'none'; sandbox" {
			t.Fatalf("FINDING-02 download CSP=%q, want default-src 'none'; sandbox", csp)
		}
		if disp := dlResp.Header.Get("Content-Disposition"); !strings.HasPrefix(disp, "attachment") {
			t.Fatalf("FINDING-02 download Content-Disposition=%q, want attachment", disp)
		}
		if ct := dlResp.Header.Get("Content-Type"); ct != "application/octet-stream" {
			t.Fatalf("FINDING-02 download Content-Type=%q, want application/octet-stream", ct)
		}
	}

	// Legitimate passive video/mp4 still streams inline under strict sandbox CSP!
	upstreamCT = "video/mp4"
	upstreamPayload = "fake-mp4-bytes"
	tokResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+remoteFileID+"/stream-token", aliceTok, map[string]any{}, nil)
	var streamOut struct {
		StreamPath string `json:"stream_path"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&streamOut)
	tokResp.Body.Close()
	okStream := env.doJSON(t, http.MethodGet, streamOut.StreamPath, "", nil, nil)
	okStream.Body.Close()
	if okStream.StatusCode != http.StatusOK || okStream.Header.Get("Content-Type") != "video/mp4" ||
		!strings.HasPrefix(okStream.Header.Get("Content-Disposition"), "inline") ||
		okStream.Header.Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("expected passive video/mp4 inline with sandbox CSP, got ct=%q disp=%q csp=%q",
			okStream.Header.Get("Content-Type"), okStream.Header.Get("Content-Disposition"), okStream.Header.Get("Content-Security-Policy"))
	}
}

func TestF03_And_Sim179_SSEHttpOnlyAccessCookieAuthoritativeDeviceIDAndCrossUserIsolation(t *testing.T) {
	env := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	client := env.server.Client()

	// 1. Register Admin via web client -> receives chunked HttpOnly goshare_access cookies (Path=/api/v1/events, <4KB each).
	regBody, _ := json.Marshal(map[string]string{
		"email":    "admin-sse@lan.local",
		"name":     "Admin",
		"password": "StrongPassword123!",
	})
	regReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/register", bytes.NewReader(regBody))
	regReq.Header.Set("Content-Type", "application/json")
	regReq.Header.Set("X-GoShare-Client", "web")
	regResp, err := client.Do(regReq)
	if err != nil {
		t.Fatalf("register admin: %v", err)
	}
	var regOut struct {
		Tokens struct {
			AccessToken string `json:"access_token"`
		} `json:"tokens"`
	}
	_ = json.NewDecoder(regResp.Body).Decode(&regOut)
	adminTok := regOut.Tokens.AccessToken
	var adminAccessCookies []*http.Cookie
	for _, c := range regResp.Cookies() {
		if strings.HasPrefix(c.Name, "goshare_access") && c.MaxAge > 0 {
			adminAccessCookies = append(adminAccessCookies, c)
		}
	}
	regResp.Body.Close()
	if len(adminAccessCookies) == 0 {
		t.Fatal("expected goshare_access HttpOnly cookies on register")
	}

	// 2. Sim #179: Connect EventSource to /api/v1/events using ONLY HttpOnly goshare_access cookies (ZERO ?access_token= in URL!).
	sseCtx, sseCancel := context.WithCancel(t.Context())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, env.server.URL+"/api/v1/events?device_id=admin-desktop-tab", nil)
	for _, c := range adminAccessCookies {
		sseReq.AddCookie(c)
	}
	sseResp, err := client.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("cookie-authenticated SSE failed: resp=%v err=%v", sseResp, err)
	}
	defer sseResp.Body.Close()
	rd := bufio.NewReader(sseResp.Body)
	line1, _ := rd.ReadString('\n')
	line2, _ := rd.ReadString('\n')
	if !strings.Contains(line1, "event: connected") || !strings.Contains(line2, `"device_id":"admin-desktop-tab"`) {
		t.Fatalf("unexpected cookie SSE handshake: %q / %q", line1, line2)
	}

	// 3. F-03a: Mobile QR session JWT has signed claims.DeviceID="admin-iphone-real".
	// Connecting with ?device_id=spoofed-decoy MUST ignore the query override and bind to "admin-iphone-real"!
	qrResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/mobile-qr", adminTok, map[string]any{}, nil)
	var qrOut struct {
		ClaimURL string `json:"claim_url"`
	}
	_ = json.NewDecoder(qrResp.Body).Decode(&qrOut)
	qrResp.Body.Close()
	handoffTok := strings.SplitN(qrOut.ClaimURL, "#t=", 2)[1]

	claimResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/mobile-claim", "", map[string]string{
		"token":       handoffTok,
		"device_id":   "admin-iphone-real",
		"device_name": "Admin iPhone",
		"platform":    "ios",
	}, nil)
	var claimOut struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(claimResp.Body).Decode(&claimOut)
	var phoneCookies []*http.Cookie
	for _, c := range claimResp.Cookies() {
		if strings.HasPrefix(c.Name, "goshare_access") && c.MaxAge > 0 {
			phoneCookies = append(phoneCookies, c)
		}
	}
	claimResp.Body.Close()

	phoneCtx, phoneCancel := context.WithCancel(t.Context())
	defer phoneCancel()
	phoneSSEReq, _ := http.NewRequestWithContext(phoneCtx, http.MethodGet, env.server.URL+"/api/v1/events?device_id=spoofed-decoy", nil)
	for _, c := range phoneCookies {
		phoneSSEReq.AddCookie(c)
	}
	phoneSSEResp, err := client.Do(phoneSSEReq)
	if err != nil || phoneSSEResp.StatusCode != http.StatusOK {
		t.Fatalf("phone SSE failed: resp=%v err=%v", phoneSSEResp, err)
	}
	defer phoneSSEResp.Body.Close()
	prd := bufio.NewReader(phoneSSEResp.Body)
	_, _ = prd.ReadString('\n')
	pData, _ := prd.ReadString('\n')
	if !strings.Contains(pData, `"device_id":"admin-iphone-real"`) {
		t.Fatalf("SECURITY FAILURE (F-03): ?device_id= overrode signed JWT claims.DeviceID: %q", pData)
	}

	// 4. F-03b: Member user Bob tries to hijack "admin-iphone-real" via ?device_id=admin-iphone-real and revoke it!
	_, bobTok, _ := env.registerUser(t, "bob-member@lan.local", "Bob", "StrongPassword123!")
	bobCtx, bobCancel := context.WithCancel(t.Context())
	defer bobCancel()
	bobSSEReq, _ := http.NewRequestWithContext(bobCtx, http.MethodGet, env.server.URL+"/api/v1/events?device_id=admin-iphone-real", nil)
	bobSSEReq.Header.Set("Authorization", "Bearer "+bobTok)
	bobSSEResp, err := client.Do(bobSSEReq)
	if err != nil || bobSSEResp.StatusCode != http.StatusOK {
		t.Fatalf("bob SSE failed: resp=%v err=%v", bobSSEResp, err)
	}
	defer bobSSEResp.Body.Close()
	brd := bufio.NewReader(bobSSEResp.Body)
	_, _ = brd.ReadString('\n')
	bData, _ := brd.ReadString('\n')
	if strings.Contains(bData, `"device_id":"admin-iphone-real"`) {
		t.Fatalf("SECURITY FAILURE (F-03): member hijacked admin's device_id: %q", bData)
	}

	// Bob attempting DELETE /api/v1/devices/admin-iphone-real MUST be rejected with 403 Forbidden!
	revResp := env.doJSON(t, http.MethodDelete, "/api/v1/devices/admin-iphone-real", bobTok, nil, nil)
	revResp.Body.Close()
	if revResp.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE (F-03): member revoking admin device returned %d, want 403", revResp.StatusCode)
	}
	// Admin's phone access token MUST remain completely valid!
	mePhone := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", claimOut.AccessToken, nil, nil)
	mePhone.Body.Close()
	if mePhone.StatusCode != http.StatusOK {
		t.Fatalf("admin phone token was revoked by member attack (status=%d)", mePhone.StatusCode)
	}
}

func TestF04_And_F05_HTTPBruteForceLockoutsOnRoomsAndShareLinks(t *testing.T) {
	mem := memory.NewStore()
	localStore, _ := storage.NewLocalStorage(t.TempDir())
	tokens, _ := auth.NewTokenManager(bytes.Repeat([]byte("r"), 32), "go-share-lockout-test", 15*time.Minute, 24*time.Hour)
	hasher := crypto.NewPasswordHasher(1000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x77}, 32), 1000)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)
	roomMgr, err := rooms.NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("rooms.NewManager: %v", err)
	}
	defer roomMgr.Close()
	roomMgr.SetStorageLimits(1024, 512, 1024)

	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		ShareService:   shareSvc,
		Rooms:          roomMgr,
		DBHealth:       mem,
		Storage:        localStore,
		TrustedProxies: trusted,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
	})

	reg, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email: "host@lan.local", Name: "Host", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// 1. F-04: Create passphrase-protected room -> brute-force X-Room-Passphrase on GET /api/v1/rooms/{code} from attacker IP -> 429,
	// while innocent IP can still unlock via POST /api/v1/rooms/{code}/unlock!
	snap, err := roomMgr.CreateRoomWithPassphrase(reg.User.ID, "Protected Room", time.Hour, true, "room-pass-42")
	if err != nil {
		t.Fatalf("CreateRoomWithPassphrase: %v", err)
	}
	var lastCode int
	for i := 0; i < rooms.MaxPassphraseFails; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/rooms/"+snap.Code, nil)
		req.RemoteAddr = "127.0.0.1:40000"
		req.Header.Set("X-Forwarded-For", "192.168.1.222")
		req.Header.Set("X-Room-Passphrase", "wrong-guess")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		lastCode = rec.Code
	}
	if lastCode != http.StatusTooManyRequests {
		t.Fatalf("SECURITY FAILURE (F-04): X-Room-Passphrase brute force on GET /rooms/{code} returned %d, want 429", lastCode)
	}

	// Innocent participant on 192.168.1.33 unlocks cleanly (no global lockout DoS).
	unlockReq := httptest.NewRequest(http.MethodPost, "/api/v1/rooms/"+snap.Code+"/unlock", strings.NewReader(`{"passphrase":"room-pass-42"}`))
	unlockReq.RemoteAddr = "127.0.0.1:40001"
	unlockReq.Header.Set("X-Forwarded-For", "192.168.1.33")
	unlockReq.Header.Set("Content-Type", "application/json")
	unlockRec := httptest.NewRecorder()
	handler.ServeHTTP(unlockRec, unlockReq)
	if unlockRec.Code != http.StatusOK {
		t.Fatalf("SECURITY FAILURE (F-04 DoS): innocent IP failed to unlock room (%d): %s", unlockRec.Code, unlockRec.Body.String())
	}

	// 2. F-05: Password-protected share link on primary router enforces strict rate limit & lockout!
	uploaded, err := fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:     reg.User.ID,
		FileName:    "vault.pdf",
		ContentType: "application/pdf",
		Content:     bytes.NewReader([]byte("%PDF-1.7 secret")),
	})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	link, err := shareSvc.CreateLink(t.Context(), reg.User.ID, uploaded.ID, service.CreateShareLinkInput{
		Password: "correct-share-password",
	})
	if err != nil {
		t.Fatalf("CreateLink: %v", err)
	}

	got429 := false
	for i := 0; i < 6; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/s/"+link.Token+"/download", nil)
		req.RemoteAddr = "127.0.0.1:40002"
		req.Header.Set("X-Forwarded-For", "192.168.1.240")
		req.Header.Set("X-Link-Password", "wrong-share-password")
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code == http.StatusTooManyRequests {
			got429 = true
			break
		}
	}
	if !got429 {
		t.Fatal("SECURITY FAILURE (F-05): primary router /api/v1/s/{token}/download did not lock out brute-force password attempts")
	}

	// Even presenting the right password from locked IP 192.168.1.240 must stay 429 while locked out.
	lockedRightReq := httptest.NewRequest(http.MethodGet, "/api/v1/s/"+link.Token+"/download", nil)
	lockedRightReq.RemoteAddr = "127.0.0.1:40003"
	lockedRightReq.Header.Set("X-Forwarded-For", "192.168.1.240")
	lockedRightReq.Header.Set("X-Link-Password", "correct-share-password")
	lockedRightRec := httptest.NewRecorder()
	handler.ServeHTTP(lockedRightRec, lockedRightReq)
	if lockedRightRec.Code != http.StatusTooManyRequests {
		t.Fatalf("expected locked share IP to remain 429, got %d", lockedRightRec.Code)
	}

	// Different legitimate IP 192.168.1.55 with right password succeeds (200).
	okShareReq := httptest.NewRequest(http.MethodGet, "/api/v1/s/"+link.Token+"/download", nil)
	okShareReq.RemoteAddr = "127.0.0.1:40004"
	okShareReq.Header.Set("X-Forwarded-For", "192.168.1.55")
	okShareReq.Header.Set("X-Link-Password", "correct-share-password")
	okShareRec := httptest.NewRecorder()
	handler.ServeHTTP(okShareRec, okShareReq)
	if okShareRec.Code != http.StatusOK {
		t.Fatalf("legitimate share IP expected 200, got %d", okShareRec.Code)
	}
}

func TestF06_FolderArchiveSanitizesZipSlipMeshMetadata(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, aliceTok, _ := env.registerUser(t, "zipslip@lan.local", "Alice", "StrongPassword123!")

	upResp, _ := env.uploadFile(t, aliceTok, "clean.txt", []byte("safe-content"), map[string]string{
		"folder_path": "team",
	}, nil)
	upResp.Body.Close()

	// Upload 3 real encrypted files (so each has valid AAD-bound ciphertext on disk), then simulate
	// poisoned mesh catalog sync updating their Name & FolderPath with Zip-Slip payloads.
	for i, bad := range []struct {
		folder string
		name   string
	}{
		{"team", "../../.bashrc"},
		{"team/../../etc", "/passwd"},
		{"team\\..\\escape", "..\\..\\startup.bat"},
	} {
		r, f := env.uploadFile(t, aliceTok, "seed.txt", []byte("payload"), map[string]string{
			"folder_path": "team",
		}, nil)
		r.Body.Close()
		storedMeta, err := env.memStore.Files().GetByID(t.Context(), f.ID)
		if err != nil {
			t.Fatalf("GetByID(%d): %v", i, err)
		}
		cp := *storedMeta
		cp.FolderPath = bad.folder
		cp.Name = bad.name
		cp.UpdatedAt = cp.UpdatedAt.Add(time.Minute)
		if err := env.memStore.Files().UpsertMeshMetadata(t.Context(), &cp); err != nil {
			t.Fatalf("UpsertMeshMetadata(%d): %v", i, err)
		}
	}

	archResp := env.doJSON(t, http.MethodGet, "/api/v1/folders/archive", aliceTok, nil, nil)
	rawZip, err := io.ReadAll(archResp.Body)
	archResp.Body.Close()
	if err != nil || archResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/folders/archive failed: status=%d err=%v", archResp.StatusCode, err)
	}

	zr, err := zip.NewReader(bytes.NewReader(rawZip), int64(len(rawZip)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	if len(zr.File) != 4 {
		t.Fatalf("expected 4 files in archive, got %d", len(zr.File))
	}
	for _, zf := range zr.File {
		if strings.Contains(zf.Name, "..") || strings.HasPrefix(zf.Name, "/") || strings.Contains(zf.Name, "\\") {
			t.Fatalf("SECURITY FAILURE (F-06 Zip-Slip): unsafe archive entry name %q", zf.Name)
		}
	}
}

func TestF08_And_F09_LogoutRevocationLiveRoleDemotionLoginLockoutAndSSECap(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	client := env.server.Client()

	// 1. Register Primary Admin + Secondary Admin
	_, admin1Tok, _ := env.registerUser(t, "admin1@lan.local", "Admin1", "StrongPassword123!")
	createAdm2 := env.doJSON(t, http.MethodPost, "/api/v1/admin/users", admin1Tok, map[string]string{
		"email":    "admin2@lan.local",
		"name":     "Admin2",
		"password": "StrongPassword123!",
		"role":     "admin",
	}, nil)
	var adm2 struct {
		ID string `json:"id"`
	}
	_ = json.NewDecoder(createAdm2.Body).Decode(&adm2)
	createAdm2.Body.Close()

	// Admin2 logs in -> gets 15m JWT stamped with role="admin" + refresh & access cookies.
	loginBody, _ := json.Marshal(map[string]string{
		"email":    "admin2@lan.local",
		"password": "StrongPassword123!",
	})
	loginReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/login", bytes.NewReader(loginBody))
	loginReq.Header.Set("Content-Type", "application/json")
	loginResp, err := client.Do(loginReq)
	if err != nil {
		t.Fatalf("login admin2: %v", err)
	}
	var loginOut struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	_ = json.NewDecoder(loginResp.Body).Decode(&loginOut)
	adm2Cookies := loginResp.Cookies()
	loginResp.Body.Close()

	// Admin2 can access /api/v1/admin/users before demotion.
	preDemote := env.doJSON(t, http.MethodGet, "/api/v1/admin/users", loginOut.Tokens.AccessToken, nil, nil)
	preDemote.Body.Close()
	if preDemote.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 before demotion, got %d", preDemote.StatusCode)
	}

	// 2. F-08 Live Role Demotion: Admin1 demotes Admin2 to "member" -> Admin2's existing 15m JWT loses admin immediately!
	demoteResp := env.doJSON(t, http.MethodPatch, "/api/v1/admin/users/"+adm2.ID+"/role", admin1Tok, map[string]string{
		"role": "member",
	}, nil)
	demoteResp.Body.Close()
	if demoteResp.StatusCode != http.StatusOK {
		t.Fatalf("demote status=%d, want 200", demoteResp.StatusCode)
	}
	postDemote := env.doJSON(t, http.MethodGet, "/api/v1/admin/users", loginOut.Tokens.AccessToken, nil, nil)
	postDemote.Body.Close()
	if postDemote.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE (F-08): demoted admin still accessed /admin/users with status=%d (want 403)", postDemote.StatusCode)
	}

	// 3. F-08 Server-Side Logout Revocation: POST /api/v1/auth/logout revokes both Bearer access token and refresh cookie jti!
	logoutReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/logout", nil)
	logoutReq.Header.Set("Authorization", "Bearer "+loginOut.Tokens.AccessToken)
	for _, c := range adm2Cookies {
		logoutReq.AddCookie(c)
	}
	logoutResp, err := client.Do(logoutReq)
	if err != nil {
		t.Fatalf("logout: %v", err)
	}
	clearedAccess := findCookie(logoutResp.Cookies(), "goshare_access")
	clearedRefresh := findCookie(logoutResp.Cookies(), "goshare_refresh")
	logoutResp.Body.Close()
	if clearedAccess == nil || clearedAccess.MaxAge >= 0 || clearedRefresh == nil || clearedRefresh.MaxAge >= 0 {
		t.Fatalf("expected logout to clear both goshare_access and goshare_refresh cookies")
	}

	meAfterLogout := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", loginOut.Tokens.AccessToken, nil, nil)
	meAfterLogout.Body.Close()
	if meAfterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE (F-08): logged-out access JWT still valid on /auth/me (status=%d)", meAfterLogout.StatusCode)
	}
	refAfterLogout := env.doJSON(t, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{
		"refresh_token": loginOut.Tokens.RefreshToken,
	}, nil)
	refAfterLogout.Body.Close()
	if refAfterLogout.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE (F-08): logged-out refresh JWT still valid on /auth/refresh (status=%d)", refAfterLogout.StatusCode)
	}

	// 4. F-09 Login Max Password Length (<=1024) & Failed-Login Brute-Force Lockout:
	oversizedLogin := env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email":    "admin1@lan.local",
		"password": strings.Repeat("P", 1025),
	}, nil)
	oversizedLogin.Body.Close()
	if oversizedLogin.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for >1024-byte login password, got %d", oversizedLogin.StatusCode)
	}

	var loginStatus int
	for i := 0; i < 5; i++ {
		badLogin := env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
			"email":    "admin1@lan.local",
			"password": "wrong-password-guess",
		}, nil)
		loginStatus = badLogin.StatusCode
		badLogin.Body.Close()
	}
	if loginStatus != http.StatusTooManyRequests {
		t.Fatalf("SECURITY FAILURE (F-09): expected 429 on 5th failed login attempt, got %d", loginStatus)
	}
	// Even right password from locked IP+account returns 429 while locked out.
	lockedGoodLogin := env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email":    "admin1@lan.local",
		"password": "StrongPassword123!",
	}, nil)
	lockedGoodLogin.Body.Close()
	if lockedGoodLogin.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected locked login to reject right password during cooldown with 429, got %d", lockedGoodLogin.StatusCode)
	}

	// 5. F-09 SSE Concurrent Subscriber Cap:
	env.eventBroker.SetLimits(2, 10)
	var cancels []context.CancelFunc
	var bodies []io.Closer
	defer func() {
		for _, c := range cancels {
			c()
		}
		for _, b := range bodies {
			_ = b.Close()
		}
	}()
	for i := 0; i < 2; i++ {
		ctx, cancel := context.WithCancel(t.Context())
		cancels = append(cancels, cancel)
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, env.server.URL+"/api/v1/events", nil)
		req.Header.Set("Authorization", "Bearer "+admin1Tok)
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			t.Fatalf("SSE stream %d failed: resp=%v err=%v", i+1, resp, err)
		}
		bodies = append(bodies, resp.Body)
	}
	overCapResp := env.doJSON(t, http.MethodGet, "/api/v1/events", admin1Tok, nil, nil)
	overCapResp.Body.Close()
	if overCapResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("SECURITY FAILURE (F-09): 3rd SSE stream above per-user cap=2 returned %d, want 429", overCapResp.StatusCode)
	}
}

func TestF10_And_F11_SensitiveNoStoreHeadersAndHostSpoofingRejection(t *testing.T) {
	// 1. F-10: Cache-Control: no-store across sensitive token/PIN/key/share JSON endpoints.
	env := newTestEnv(t, 0, 0)
	_, tok, _ := env.registerUser(t, "nostore@lan.local", "NoStore", "StrongPassword123!")
	upResp, file := env.uploadFile(t, tok, "doc.txt", []byte("hello"), nil, nil)
	upResp.Body.Close()

	kp, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair: %v", err)
	}

	checks := []struct {
		method string
		path   string
		body   any
	}{
		{http.MethodPost, "/api/v1/auth/verify-password", map[string]string{"password": "StrongPassword123!"}},
		{http.MethodPost, "/api/v1/auth/mobile-qr", map[string]any{}},
		{http.MethodPost, "/api/v1/files/" + file.ID + "/links", map[string]any{}},
		{http.MethodGet, "/api/v1/files/" + file.ID + "/links", nil},
		{http.MethodPost, "/api/v1/drop-sessions", map[string]any{}},
		{http.MethodGet, "/api/v1/drop-sessions", nil},
		{http.MethodPost, "/api/v1/files/" + file.ID + "/stream-token", map[string]any{}},
		{http.MethodPost, "/api/v1/auth/keys", service.RegisterPQCKeyInput{
			Algorithm:           string(crypto.KEM_MLKEM1024),
			PublicKey:           kp.EncapsulationKey,
			EncryptedPrivateKey: []byte("enc-sk"),
		}},
		{http.MethodGet, "/api/v1/auth/keys", nil},
	}
	for _, tc := range checks {
		resp := env.doJSON(t, tc.method, tc.path, tok, tc.body, nil)
		cc := resp.Header.Get("Cache-Control")
		resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			t.Fatalf("%s %s status=%d", tc.method, tc.path, resp.StatusCode)
		}
		if !strings.Contains(cc, "no-store") {
			t.Fatalf("SECURITY FAILURE (F-10): %s %s missing Cache-Control: no-store (got %q)", tc.method, tc.path, cc)
		}
	}

	// 2. F-11a: Primary router rejects spoofed Host header when PUBLIC_BASE_URL is unset!
	mem := memory.NewStore()
	localStore, _ := storage.NewLocalStorage(t.TempDir())
	tokens, _ := auth.NewTokenManager(bytes.Repeat([]byte("h"), 32), "go-share-host-test", 15*time.Minute, 24*time.Hour)
	hasher := crypto.NewPasswordHasher(1000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x99}, 32), 1000)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)

	reg, _ := authSvc.Register(t.Context(), service.RegisterInput{
		Email: "hostcheck@lan.local", Name: "HostCheck", Password: "StrongPassword123!",
	})
	f2, _ := fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID: reg.User.ID, FileName: "share.txt", ContentType: "text/plain", Content: bytes.NewReader([]byte("ok")),
	})
	link2, _ := shareSvc.CreateLink(t.Context(), reg.User.ID, f2.ID, service.CreateShareLinkInput{})

	primary := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:        tokens,
		AuthService:   authSvc,
		FileService:   fileSvc,
		ShareService:  shareSvc,
		DBHealth:      mem,
		Storage:       localStore,
		ReachableURLs: []string{"https://192.168.1.50:8443"},
		AllowedCIDRs:  lan.DefaultPrivateCIDRs(),
	})

	qrReq := httptest.NewRequest(http.MethodPost, "https://evil.attacker.org/api/v1/auth/mobile-qr", strings.NewReader(`{}`))
	qrReq.Host = "evil.attacker.org"
	qrReq.RemoteAddr = "192.168.1.77:55555"
	qrReq.Header.Set("Authorization", "Bearer "+reg.Tokens.AccessToken)
	qrReq.Header.Set("Content-Type", "application/json")
	qrRec := httptest.NewRecorder()
	primary.ServeHTTP(qrRec, qrReq)
	if qrRec.Code != http.StatusCreated {
		t.Fatalf("mobile-qr status=%d body=%s", qrRec.Code, qrRec.Body.String())
	}
	if strings.Contains(qrRec.Body.String(), "evil.attacker.org") {
		t.Fatalf("SECURITY FAILURE (F-11): mobile-qr claim_url accepted spoofed Host header: %s", qrRec.Body.String())
	}
	if !strings.Contains(qrRec.Body.String(), "https://192.168.1.50:8443/") {
		t.Fatalf("expected fallback to own reachable LAN URL, got: %s", qrRec.Body.String())
	}

	// 3. F-11b: Guest Funnel router pins /api/v1/s/{token}/qr X-Share-URL to PublicURLFunc, rejecting spoofed Host!
	guest := httpapi.NewGuestFunnelRouter(httpapi.GuestRouterDeps{
		ShareService:  shareSvc,
		FileService:   fileSvc,
		PublicURLFunc: func() string { return "https://vault.tail9999.ts.net" },
	})
	gReq := httptest.NewRequest(http.MethodGet, "https://phish.attacker.org/api/v1/s/"+link2.Token+"/qr", nil)
	gReq.Host = "phish.attacker.org"
	gReq.RemoteAddr = "203.0.113.55:44321"
	gRec := httptest.NewRecorder()
	guest.ServeHTTP(gRec, gReq)
	if gRec.Code != http.StatusOK {
		t.Fatalf("guest share QR status=%d", gRec.Code)
	}
	if gotURL := gRec.Header().Get("X-Share-URL"); gotURL != "https://vault.tail9999.ts.net/s/"+link2.Token {
		t.Fatalf("SECURITY FAILURE (F-11): Guest Funnel X-Share-URL=%q, want https://vault.tail9999.ts.net/s/%s", gotURL, link2.Token)
	}
}

func TestM2_LogoutRevokesBearerAccessRefreshCookiePairedSessionAndDevice(t *testing.T) {
	for _, alg := range []string{auth.AlgHS256, auth.AlgMLDSA87} {
		t.Run(alg, func(t *testing.T) {
			env := newTestEnvWithJWTAlg(t, 0, 0, alg)
			client := env.server.Client()

			// 1. Register web user and log in via X-GoShare-Client: web -> receives Bearer access_token + HttpOnly goshare_refresh & goshare_access cookies.
			userID, _, _ := env.registerUser(t, "m2-logout@lan.local", "LogoutUser", "StrongPassword123!")

			loginBody, _ := json.Marshal(map[string]string{
				"email":    "m2-logout@lan.local",
				"password": "StrongPassword123!",
			})
			loginReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/login", bytes.NewReader(loginBody))
			loginReq.Header.Set("Content-Type", "application/json")
			loginReq.Header.Set("X-GoShare-Client", "web")
			loginResp, err := client.Do(loginReq)
			if err != nil {
				t.Fatalf("login: %v", err)
			}
			var loginOut struct {
				Tokens struct {
					AccessToken string `json:"access_token"`
				} `json:"tokens"`
			}
			if err := json.NewDecoder(loginResp.Body).Decode(&loginOut); err != nil {
				t.Fatalf("decode login: %v", err)
			}
			var refreshCookies, accessCookies []*http.Cookie
			var rawRefreshBuilder strings.Builder
			for _, c := range loginResp.Cookies() {
				if (c.Name == "goshare_refresh" || strings.HasPrefix(c.Name, "goshare_refresh.")) && c.MaxAge > 0 {
					refreshCookies = append(refreshCookies, c)
					rawRefreshBuilder.WriteString(c.Value)
				}
				if (c.Name == "goshare_access" || strings.HasPrefix(c.Name, "goshare_access.")) && c.MaxAge > 0 {
					accessCookies = append(accessCookies, c)
				}
			}
			loginResp.Body.Close()

			accessTok := loginOut.Tokens.AccessToken
			refreshTok := rawRefreshBuilder.String()
			if accessTok == "" || len(refreshCookies) == 0 || refreshTok == "" {
				t.Fatalf("expected non-empty access_token and goshare_refresh cookie(s), got access=%d refreshCookies=%d", len(accessTok), len(refreshCookies))
			}

			// Call POST /api/v1/auth/logout with Authorization: Bearer <access> + Cookie: goshare_refresh=<refresh>
			// (note: browsers do NOT send goshare_access here because its Path is /api/v1/events).
			logoutReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/logout", nil)
			logoutReq.Header.Set("Authorization", "Bearer "+accessTok)
			for _, c := range refreshCookies {
				logoutReq.AddCookie(c)
			}
			logoutResp, err := client.Do(logoutReq)
			if err != nil {
				t.Fatalf("POST /auth/logout: %v", err)
			}
			logoutResp.Body.Close()
			if logoutResp.StatusCode != http.StatusNoContent {
				t.Fatalf("logout status = %d, want 204", logoutResp.StatusCode)
			}

			// Subsequent request using the Bearer access_token MUST fail immediately with 401!
			meResp := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", accessTok, nil, nil)
			meResp.Body.Close()
			if meResp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("SECURITY FAILURE (M2): logged-out Bearer access_token accepted on /auth/me (status=%d)", meResp.StatusCode)
			}

			// Subsequent SSE request using old goshare_access cookies MUST fail immediately with 401!
			sseReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/events", nil)
			for _, c := range accessCookies {
				sseReq.AddCookie(c)
			}
			sseResp, err := client.Do(sseReq)
			if err != nil {
				t.Fatalf("GET /events: %v", err)
			}
			sseResp.Body.Close()
			if sseResp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("SECURITY FAILURE (M2): logged-out goshare_access cookie accepted on /events (status=%d)", sseResp.StatusCode)
			}

			// Subsequent refresh using EITHER Cookie: goshare_refresh OR JSON body MUST fail immediately with 401!
			cookieRefReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/refresh", nil)
			for _, c := range refreshCookies {
				cookieRefReq.AddCookie(c)
			}
			cookieRefResp, err := client.Do(cookieRefReq)
			if err != nil {
				t.Fatalf("POST /auth/refresh (cookie): %v", err)
			}
			cookieRefResp.Body.Close()
			if cookieRefResp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("SECURITY FAILURE (M2): logged-out goshare_refresh cookie accepted on /auth/refresh (status=%d)", cookieRefResp.StatusCode)
			}

			bodyRefResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{
				"refresh_token": refreshTok,
			}, nil)
			bodyRefResp.Body.Close()
			if bodyRefResp.StatusCode != http.StatusUnauthorized {
				t.Fatalf("SECURITY FAILURE (M2): logged-out refresh_token JSON accepted on /auth/refresh (status=%d)", bodyRefResp.StatusCode)
			}

			// 2. Defense-in-depth: reload-then-logout WITHOUT Authorization: Bearer header (Cookie: goshare_refresh ONLY)
			// must ALSO immediately revoke the active 15m access_token minted in that session (even across refresh rotations)!
			loginReq2, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/login", bytes.NewReader(loginBody))
			loginReq2.Header.Set("Content-Type", "application/json")
			loginReq2.Header.Set("X-GoShare-Client", "web")
			loginResp2, err := client.Do(loginReq2)
			if err != nil {
				t.Fatalf("login2: %v", err)
			}
			var refCookies2 []*http.Cookie
			for _, c := range loginResp2.Cookies() {
				if (c.Name == "goshare_refresh" || strings.HasPrefix(c.Name, "goshare_refresh.")) && c.MaxAge > 0 {
					refCookies2 = append(refCookies2, c)
				}
			}
			loginResp2.Body.Close()

			// Rotate once via /auth/refresh to verify SessionID continuity.
			rotReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/refresh", nil)
			rotReq.Header.Set("X-GoShare-Client", "web")
			for _, c := range refCookies2 {
				rotReq.AddCookie(c)
			}
			rotResp, err := client.Do(rotReq)
			if err != nil {
				t.Fatalf("refresh2: %v", err)
			}
			var rotOut struct {
				Tokens struct {
					AccessToken string `json:"access_token"`
				} `json:"tokens"`
			}
			_ = json.NewDecoder(rotResp.Body).Decode(&rotOut)
			var rotRefCookies []*http.Cookie
			for _, c := range rotResp.Cookies() {
				if (c.Name == "goshare_refresh" || strings.HasPrefix(c.Name, "goshare_refresh.")) && c.MaxAge > 0 {
					rotRefCookies = append(rotRefCookies, c)
				}
			}
			rotResp.Body.Close()

			// Logout with ONLY Cookie: goshare_refresh (zero Authorization header).
			cookieOnlyLogout, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/logout", nil)
			for _, c := range rotRefCookies {
				cookieOnlyLogout.AddCookie(c)
			}
			cookieOnlyResp, err := client.Do(cookieOnlyLogout)
			if err != nil {
				t.Fatalf("cookie-only logout: %v", err)
			}
			cookieOnlyResp.Body.Close()

			meAfterCookieOnly := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", rotOut.Tokens.AccessToken, nil, nil)
			meAfterCookieOnly.Body.Close()
			if meAfterCookieOnly.StatusCode != http.StatusUnauthorized {
				t.Fatalf("SECURITY FAILURE (M2 defense-in-depth): access_token survived cookie-only logout (status=%d)", meAfterCookieOnly.StatusCode)
			}

			// 3. Device-bound mobile QR session logout revokes access token, refresh cookie, AND device session!
			_ = userID
			freshLogin := env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
				"email":    "m2-logout@lan.local",
				"password": "StrongPassword123!",
			}, nil)
			var freshOut struct {
				Tokens struct {
					AccessToken string `json:"access_token"`
				} `json:"tokens"`
			}
			_ = json.NewDecoder(freshLogin.Body).Decode(&freshOut)
			freshLogin.Body.Close()

			qrResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/mobile-qr", freshOut.Tokens.AccessToken, map[string]any{}, nil)
			var qrOut struct {
				ClaimURL string `json:"claim_url"`
			}
			_ = json.NewDecoder(qrResp.Body).Decode(&qrOut)
			qrResp.Body.Close()
			handoffTok := strings.SplitN(qrOut.ClaimURL, "#t=", 2)[1]

			claimResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/mobile-claim", "", map[string]string{
				"token":       handoffTok,
				"device_id":   "m2-ipad-device",
				"device_name": "iPad Pro",
				"platform":    "ios",
			}, nil)
			var claimOut struct {
				AccessToken string `json:"access_token"`
			}
			_ = json.NewDecoder(claimResp.Body).Decode(&claimOut)
			var devRefreshCookies []*http.Cookie
			var devRefreshRaw strings.Builder
			for _, c := range claimResp.Cookies() {
				if (c.Name == "goshare_refresh" || strings.HasPrefix(c.Name, "goshare_refresh.")) && c.MaxAge > 0 {
					devRefreshCookies = append(devRefreshCookies, c)
					devRefreshRaw.WriteString(c.Value)
				}
			}
			claimResp.Body.Close()

			devLogoutReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/logout", nil)
			devLogoutReq.Header.Set("Authorization", "Bearer "+claimOut.AccessToken)
			for _, c := range devRefreshCookies {
				devLogoutReq.AddCookie(c)
			}
			devLogoutResp, err := client.Do(devLogoutReq)
			if err != nil {
				t.Fatalf("device logout: %v", err)
			}
			devLogoutResp.Body.Close()

			devMe := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", claimOut.AccessToken, nil, nil)
			devMe.Body.Close()
			if devMe.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expected 401 for revoked device access token, got %d", devMe.StatusCode)
			}
			devRef := env.doJSON(t, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{
				"refresh_token": devRefreshRaw.String(),
			}, nil)
			devRef.Body.Close()
			if devRef.StatusCode != http.StatusUnauthorized {
				t.Fatalf("expected 401 for revoked device refresh token, got %d", devRef.StatusCode)
			}
		})
	}

	// 4. Direct white-box TokenManager assertion verifying BOTH access & refresh JTIs + SessionID + UserDevice are explicitly recorded!
	mem := memory.NewStore()
	localStore, _ := storage.NewLocalStorage(t.TempDir())
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("m"), 32), "go-share-m2-jti", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x22}, 32), 1000)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:       tokens,
		AuthService:  authSvc,
		FileService:  fileSvc,
		DBHealth:     mem,
		Storage:      localStore,
		AllowedCIDRs: lan.DefaultPrivateCIDRs(),
	})

	reg, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email: "whitebox@lan.local", Name: "Whitebox", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	devRes, err := authSvc.IssueTokensForUser(t.Context(), reg.User.ID, "phone-dev-99")
	if err != nil {
		t.Fatalf("IssueTokensForUser: %v", err)
	}
	accC, _ := tokens.Verify(devRes.Tokens.AccessToken, auth.TokenTypeAccess)
	refC, _ := tokens.Verify(devRes.Tokens.RefreshToken, auth.TokenTypeRefresh)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/logout", nil)
	req.RemoteAddr = "192.168.1.40:50000"
	req.Header.Set("Authorization", "Bearer "+devRes.Tokens.AccessToken)
	req.AddCookie(&http.Cookie{Name: "goshare_refresh", Value: devRes.Tokens.RefreshToken})
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout code = %d, want 204", rec.Code)
	}
	if !tokens.IsTokenRevoked(accC.TokenID) {
		t.Fatal("SECURITY FAILURE (M2): access_token jti was not explicitly revoked in TokenManager")
	}
	if !tokens.IsTokenRevoked(refC.TokenID) {
		t.Fatal("SECURITY FAILURE (M2): goshare_refresh cookie jti was not explicitly revoked in TokenManager")
	}
	if !tokens.IsSessionRevoked(accC.SessionID) {
		t.Fatal("SECURITY FAILURE (M2): session sid was not revoked in TokenManager")
	}
	if !tokens.IsUserDeviceRevoked(reg.User.ID, "phone-dev-99") {
		t.Fatal("SECURITY FAILURE (M2): (userID, deviceID) was not revoked in TokenManager")
	}
}

func TestDeviceModelClientHintsAndOwnerScopedRename(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	client := env.server.Client()

	// 1. Primary portal emits Accept-CH for Chromium mobile hardware model hints.
	setupResp, err := client.Get(env.server.URL + "/api/v1/auth/setup-status")
	if err != nil {
		t.Fatalf("GET /api/v1/auth/setup-status: %v", err)
	}
	gotAcceptCH := setupResp.Header.Get("Accept-CH")
	setupResp.Body.Close()
	wantAcceptCH := "Sec-CH-UA-Model, Sec-CH-UA-Platform, Sec-CH-UA-Mobile"
	if gotAcceptCH != wantAcceptCH {
		t.Fatalf("Accept-CH = %q, want %q", gotAcceptCH, wantAcceptCH)
	}

	// Guest Funnel MUST NOT emit Accept-CH and MUST NOT expose PATCH /api/v1/devices/{id}.
	guestHandler := httpapi.NewGuestFunnelRouter(httpapi.GuestRouterDeps{})
	guestRec := httptest.NewRecorder()
	guestReq := httptest.NewRequest(http.MethodGet, "/api/v1/health", nil)
	guestHandler.ServeHTTP(guestRec, guestReq)
	if guestCH := guestRec.Header().Get("Accept-CH"); guestCH != "" {
		t.Fatalf("Guest Funnel must not emit Accept-CH, got %q", guestCH)
	}
	guestPatchRec := httptest.NewRecorder()
	guestPatchReq := httptest.NewRequest(http.MethodPatch, "/api/v1/devices/pixel-phone-1", strings.NewReader(`{"device_name":"Pwned"}`))
	guestHandler.ServeHTTP(guestPatchRec, guestPatchReq)
	if guestPatchRec.Code != http.StatusNotFound && guestPatchRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("Guest Funnel PATCH /api/v1/devices/{id} status = %d, want 404/405", guestPatchRec.Code)
	}

	_, aliceTok, _ := env.registerUser(t, "alice-devmodel@lan.local", "Alice", "StrongPassword123!")
	_, bobTok, _ := env.registerUser(t, "bob-devmodel@lan.local", "Bob", "StrongPassword123!")

	type sseMsg struct {
		event string
		data  string
	}
	openSSE := func(tok string, query url.Values, headers map[string]string) (context.CancelFunc, <-chan sseMsg) {
		ctx, cancel := context.WithCancel(t.Context())
		u := env.server.URL + "/api/v1/events?" + query.Encode()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil || resp.StatusCode != http.StatusOK {
			cancel()
			t.Fatalf("openSSE %s failed: resp=%v err=%v", u, resp, err)
		}
		ch := make(chan sseMsg, 32)
		go func() {
			defer resp.Body.Close()
			defer close(ch)
			rd := bufio.NewReader(resp.Body)
			var curEvent, curData string
			for {
				line, readErr := rd.ReadString('\n')
				if readErr != nil {
					return
				}
				line = strings.TrimRight(line, "\r\n")
				if line == "" {
					if curEvent != "" || curData != "" {
						select {
						case ch <- sseMsg{event: curEvent, data: curData}:
						case <-ctx.Done():
							return
						}
						curEvent, curData = "", ""
					}
					continue
				}
				if strings.HasPrefix(line, "event:") {
					curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
				} else if strings.HasPrefix(line, "data:") {
					curData = strings.TrimSpace(strings.TrimPrefix(line, "data:"))
				}
			}
		}()
		// Wait for initial "connected" handshake so presence & broker subscriptions are active.
		select {
		case msg := <-ch:
			if msg.event != "connected" {
				t.Fatalf("expected initial connected event, got %+v", msg)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("timed out waiting for SSE connected handshake")
		}
		return cancel, ch
	}

	waitForDeviceEvent := func(ch <-chan sseMsg, wantEvent, wantDeviceID string) map[string]any {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case msg, ok := <-ch:
				if !ok {
					t.Fatalf("SSE stream closed before receiving %s for %s", wantEvent, wantDeviceID)
				}
				if msg.event != wantEvent {
					continue
				}
				var envelope struct {
					Type string         `json:"type"`
					Data map[string]any `json:"data"`
				}
				if err := json.Unmarshal([]byte(msg.data), &envelope); err != nil {
					continue
				}
				if envelope.Data["device_id"] == wantDeviceID {
					return envelope.Data
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE %s for device_id=%s", wantEvent, wantDeviceID)
			}
		}
	}

	// 2. Open Alice's laptop observer stream first.
	laptopCancel, laptopEvents := openSSE(aliceTok, url.Values{
		"device_id":   {"alice-laptop"},
		"device_name": {"MacBook Pro"},
		"platform":    {"macos"},
	}, nil)
	defer laptopCancel()

	// 3. Connect Alice's Android phone with generic "Android · Chrome" + Sec-CH-UA-Model: "Pixel 9 Pro".
	reducedChromeUA := "Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36"
	pixelCancel, _ := openSSE(aliceTok, url.Values{
		"device_id":   {"pixel-phone-1"},
		"device_name": {"Android · Chrome"},
		"platform":    {"android"},
	}, map[string]string{
		"User-Agent":      reducedChromeUA,
		"Sec-CH-UA-Model": `"Pixel 9 Pro"`,
	})
	defer pixelCancel()

	connEv := waitForDeviceEvent(laptopEvents, "device.connected", "pixel-phone-1")
	if connEv["device_name"] != "Pixel 9 Pro" || connEv["device_model"] != "Pixel 9 Pro" {
		t.Fatalf("device.connected did not upgrade generic Android · Chrome: %+v", connEv)
	}

	// 4. Reduced UA "K" and XSS/control-char Client Hints must be ignored.
	kCancel, _ := openSSE(aliceTok, url.Values{
		"device_id":   {"reduced-k-phone"},
		"device_name": {"Android · Chrome"},
		"platform":    {"android"},
	}, map[string]string{
		"User-Agent":      reducedChromeUA,
		"Sec-CH-UA-Model": `"K"`,
	})
	defer kCancel()
	kEv := waitForDeviceEvent(laptopEvents, "device.connected", "reduced-k-phone")
	if kEv["device_name"] != "Android · Chrome" || kEv["device_model"] != nil {
		t.Fatalf("expected reduced-UA K to be ignored, got %+v", kEv)
	}

	xssCancel, _ := openSSE(aliceTok, url.Values{
		"device_id":    {"xss-phone"},
		"device_name":  {"Android · Chrome"},
		"device_model": {"<script>alert(1)</script>"},
		"platform":     {"android"},
	}, map[string]string{
		"User-Agent":      reducedChromeUA,
		"Sec-CH-UA-Model": `"<img src=x onerror=alert(1)>"`,
	})
	defer xssCancel()
	xssEv := waitForDeviceEvent(laptopEvents, "device.connected", "xss-phone")
	if xssEv["device_name"] != "Android · Chrome" || xssEv["device_model"] != nil {
		t.Fatalf("XSS Client Hint was not rejected: %+v", xssEv)
	}

	// 5. Verify mobile-claim captures Sec-CH-UA-Model and upgrades generic name + carries into SSE.
	qrResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/mobile-qr", aliceTok, map[string]any{}, nil)
	var qrOut struct {
		ClaimURL string `json:"claim_url"`
	}
	_ = json.NewDecoder(qrResp.Body).Decode(&qrOut)
	qrResp.Body.Close()
	handoffTok := strings.SplitN(qrOut.ClaimURL, "#t=", 2)[1]

	claimBody, _ := json.Marshal(map[string]string{
		"token":       handoffTok,
		"device_id":   "realme-claim-1",
		"device_name": "Android · Chrome",
		"platform":    "android",
	})
	claimReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/auth/mobile-claim", bytes.NewReader(claimBody))
	claimReq.Header.Set("Content-Type", "application/json")
	claimReq.Header.Set("User-Agent", reducedChromeUA)
	claimReq.Header.Set("Sec-CH-UA-Model", `"RMX3851"`)
	claimResp, err := client.Do(claimReq)
	if err != nil || claimResp.StatusCode != http.StatusOK {
		t.Fatalf("mobile-claim failed: resp=%v err=%v", claimResp, err)
	}
	var claimOut struct {
		AccessToken string `json:"access_token"`
		DeviceID    string `json:"device_id"`
		DeviceName  string `json:"device_name"`
		DeviceModel string `json:"device_model"`
	}
	_ = json.NewDecoder(claimResp.Body).Decode(&claimOut)
	claimResp.Body.Close()
	if claimOut.DeviceName != "RMX3851" || claimOut.DeviceModel != "RMX3851" {
		t.Fatalf("mobile-claim did not upgrade model: %+v", claimOut)
	}

	// Connect SSE for claimed device WITHOUT Sec-CH-UA-Model header or device_model param:
	// remembered hint from mobile-claim still supplies RMX3851.
	realmeCancel, _ := openSSE(claimOut.AccessToken, url.Values{
		"device_name": {"Android · Chrome"},
		"platform":    {"android"},
	}, map[string]string{
		"User-Agent": reducedChromeUA,
	})
	defer realmeCancel()
	realmeEv := waitForDeviceEvent(laptopEvents, "device.connected", "realme-claim-1")
	if realmeEv["device_name"] != "RMX3851" || realmeEv["device_model"] != "RMX3851" {
		t.Fatalf("SSE after mobile-claim did not inherit RMX3851: %+v", realmeEv)
	}

	type nearbyClientDev struct {
		ID          string `json:"id"`
		Kind        string `json:"kind"`
		Name        string `json:"name"`
		DeviceModel string `json:"device_model"`
	}
	fetchNearbyClientDevices := func(tok string) map[string]nearbyClientDev {
		t.Helper()
		resp := env.doJSON(t, http.MethodGet, "/api/v1/nearby", tok, nil, nil)
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET /api/v1/nearby status = %d, want 200", resp.StatusCode)
		}
		var out struct {
			Devices []nearbyClientDev `json:"devices"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
			t.Fatalf("decode GET /api/v1/nearby: %v", err)
		}
		byID := make(map[string]nearbyClientDev, len(out.Devices))
		for _, d := range out.Devices {
			if d.Kind == "client_device" {
				byID[d.ID] = d
			}
		}
		return byID
	}

	// Verify GET /api/v1/nearby populates device_model for client_device entries BEFORE rename.
	nearbyBefore := fetchNearbyClientDevices(aliceTok)
	if got, ok := nearbyBefore["pixel-phone-1"]; !ok || got.Name != "Pixel 9 Pro" || got.DeviceModel != "Pixel 9 Pro" {
		t.Fatalf("GET /api/v1/nearby before PATCH pixel-phone-1 = %+v (present=%v)", got, ok)
	}
	if got, ok := nearbyBefore["realme-claim-1"]; !ok || got.Name != "RMX3851" || got.DeviceModel != "RMX3851" {
		t.Fatalf("GET /api/v1/nearby before PATCH realme-claim-1 = %+v (present=%v)", got, ok)
	}
	if got, ok := nearbyBefore["reduced-k-phone"]; !ok || got.Name != "Android · Chrome" || got.DeviceModel != "" {
		t.Fatalf("GET /api/v1/nearby reduced-k-phone = %+v (present=%v)", got, ok)
	}
	if got, ok := nearbyBefore["xss-phone"]; !ok || got.Name != "Android · Chrome" || got.DeviceModel != "" {
		t.Fatalf("GET /api/v1/nearby xss-phone = %+v (present=%v)", got, ok)
	}

	// 6. Owner-scoped PATCH /api/v1/devices/{id}: Alice renames her Pixel -> 200 + device.updated SSE.
	renameResp := env.doJSON(t, http.MethodPatch, "/api/v1/devices/pixel-phone-1", aliceTok, map[string]string{
		"device_name": "Sambit's Phone",
	}, nil)
	if renameResp.StatusCode != http.StatusOK {
		t.Fatalf("owner PATCH /api/v1/devices/pixel-phone-1 status = %d, want 200", renameResp.StatusCode)
	}
	var renamedDev struct {
		DeviceID    string `json:"device_id"`
		DeviceName  string `json:"device_name"`
		DeviceModel string `json:"device_model"`
	}
	_ = json.NewDecoder(renameResp.Body).Decode(&renamedDev)
	renameResp.Body.Close()
	if renamedDev.DeviceID != "pixel-phone-1" || renamedDev.DeviceName != "Sambit's Phone" || renamedDev.DeviceModel != "Pixel 9 Pro" {
		t.Fatalf("unexpected PATCH response: %+v", renamedDev)
	}

	updEv := waitForDeviceEvent(laptopEvents, "device.updated", "pixel-phone-1")
	if updEv["device_name"] != "Sambit's Phone" || updEv["device_model"] != "Pixel 9 Pro" {
		t.Fatalf("device.updated SSE mismatch: %+v", updEv)
	}

	// GET /api/v1/devices reflects renamed device + preserved device_model.
	listResp := env.doJSON(t, http.MethodGet, "/api/v1/devices", aliceTok, nil, nil)
	var listOut struct {
		Devices []struct {
			DeviceID    string `json:"device_id"`
			DeviceName  string `json:"device_name"`
			DeviceModel string `json:"device_model"`
		} `json:"devices"`
	}
	_ = json.NewDecoder(listResp.Body).Decode(&listOut)
	listResp.Body.Close()
	foundPixel := false
	for _, d := range listOut.Devices {
		if d.DeviceID == "pixel-phone-1" {
			foundPixel = true
			if d.DeviceName != "Sambit's Phone" || d.DeviceModel != "Pixel 9 Pro" {
				t.Fatalf("GET /api/v1/devices pixel-phone-1 = %+v", d)
			}
		}
	}
	if !foundPixel {
		t.Fatalf("pixel-phone-1 missing from GET /api/v1/devices: %+v", listOut.Devices)
	}

	// Verify GET /api/v1/nearby preserves device_model alongside renamed name AFTER PATCH /api/v1/devices/{id}.
	nearbyAfter := fetchNearbyClientDevices(aliceTok)
	if got, ok := nearbyAfter["pixel-phone-1"]; !ok || got.Name != "Sambit's Phone" || got.DeviceModel != "Pixel 9 Pro" {
		t.Fatalf("GET /api/v1/nearby after PATCH pixel-phone-1 = %+v (present=%v), want Name=%q DeviceModel=%q", got, ok, "Sambit's Phone", "Pixel 9 Pro")
	}
	if got, ok := nearbyAfter["realme-claim-1"]; !ok || got.Name != "RMX3851" || got.DeviceModel != "RMX3851" {
		t.Fatalf("GET /api/v1/nearby after PATCH realme-claim-1 = %+v (present=%v)", got, ok)
	}

	// 7. PATCH validation & sanitization: empty/control-only -> 400; HTML/control chars stripped; length capped to 64 runes.
	blankResp := env.doJSON(t, http.MethodPatch, "/api/v1/devices/pixel-phone-1", aliceTok, map[string]string{
		"device_name": "  \x00\r\n  ",
	}, nil)
	blankResp.Body.Close()
	if blankResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("blank/control PATCH status = %d, want 400", blankResp.StatusCode)
	}

	sanResp := env.doJSON(t, http.MethodPatch, "/api/v1/devices/pixel-phone-1", aliceTok, map[string]string{
		"device_name": "<script>Work\x00\r\nPhone</script>",
	}, nil)
	var sanDev struct {
		DeviceName string `json:"device_name"`
	}
	_ = json.NewDecoder(sanResp.Body).Decode(&sanDev)
	sanResp.Body.Close()
	if sanResp.StatusCode != http.StatusOK || strings.ContainsAny(sanDev.DeviceName, "<>\x00\r\n") {
		t.Fatalf("unsanitized PATCH result: status=%d name=%q", sanResp.StatusCode, sanDev.DeviceName)
	}

	longResp := env.doJSON(t, http.MethodPatch, "/api/v1/devices/pixel-phone-1", aliceTok, map[string]string{
		"device_name": strings.Repeat("Z", 80),
	}, nil)
	var longDev struct {
		DeviceName string `json:"device_name"`
	}
	_ = json.NewDecoder(longResp.Body).Decode(&longDev)
	longResp.Body.Close()
	if longResp.StatusCode != http.StatusOK || len([]rune(longDev.DeviceName)) != 64 {
		t.Fatalf("expected 64-rune cap on PATCH, got status=%d len=%d", longResp.StatusCode, len([]rune(longDev.DeviceName)))
	}

	// 8. Strict cross-user ownership: Bob (member) cannot rename Alice's device; Alice (admin!) cannot rename Bob's device!
	bobCancel, _ := openSSE(bobTok, url.Values{
		"device_id":   {"bob-phone-1"},
		"device_name": {"Bob's Phone"},
		"platform":    {"android"},
	}, nil)
	defer bobCancel()

	bobPatchAlice := env.doJSON(t, http.MethodPatch, "/api/v1/devices/pixel-phone-1", bobTok, map[string]string{
		"device_name": "Hijacked By Bob",
	}, nil)
	bobPatchAlice.Body.Close()
	if bobPatchAlice.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: member renaming another user's device returned %d, want 403", bobPatchAlice.StatusCode)
	}

	alicePatchBob := env.doJSON(t, http.MethodPatch, "/api/v1/devices/bob-phone-1", aliceTok, map[string]string{
		"device_name": "Renamed By Admin",
	}, nil)
	alicePatchBob.Body.Close()
	if alicePatchBob.StatusCode != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: admin renaming another user's device returned %d, want 403", alicePatchBob.StatusCode)
	}

	missingPatch := env.doJSON(t, http.MethodPatch, "/api/v1/devices/does-not-exist", aliceTok, map[string]string{
		"device_name": "Ghost",
	}, nil)
	missingPatch.Body.Close()
	if missingPatch.StatusCode != http.StatusNotFound {
		t.Fatalf("PATCH unknown device status = %d, want 404", missingPatch.StatusCode)
	}
}

func TestC1_H1_StreamingMultipartLargeUploadOrderingFailClosedAndTruncation(t *testing.T) {
	ctx := context.Background()
	env := newTestEnv(t, 0, 0)
	aliceID, aliceTok, _ := env.registerUser(t, "c1-multipart@lan.local", "Alice", "StrongPassword123!")

	// > 4 MiB payload so fileHandler.upload takes the streaming r.MultipartReader() path.
	const largeSize = (4 << 20) + (256 << 10) + 73
	payload := make([]byte, largeSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	sum256 := sha256.Sum256(payload)
	want256 := hex.EncodeToString(sum256[:])
	sum384 := sha512.Sum384(payload)
	want384 := hex.EncodeToString(sum384[:])

	type formField struct {
		key string
		val string
	}
	buildMultipart := func(before []formField, fileName string, fileData []byte, after []formField) ([]byte, string) {
		var body bytes.Buffer
		mw := multipart.NewWriter(&body)
		for _, kv := range before {
			if err := mw.WriteField(kv.key, kv.val); err != nil {
				t.Fatalf("WriteField(%s): %v", kv.key, err)
			}
		}
		part, err := mw.CreateFormFile("file", fileName)
		if err != nil {
			t.Fatalf("CreateFormFile: %v", err)
		}
		if _, err := part.Write(fileData); err != nil {
			t.Fatalf("Write file part: %v", err)
		}
		for _, kv := range after {
			if err := mw.WriteField(kv.key, kv.val); err != nil {
				t.Fatalf("WriteField(%s): %v", kv.key, err)
			}
		}
		if err := mw.Close(); err != nil {
			t.Fatalf("Close multipart: %v", err)
		}
		return body.Bytes(), mw.FormDataContentType()
	}

	assertVaultCompletelyEmpty := func(label string) {
		t.Helper()
		allFiles, err := env.memStore.Files().ListAll(ctx)
		if err != nil {
			t.Fatalf("%s ListAll: %v", label, err)
		}
		if len(allFiles) != 0 {
			t.Fatalf("SECURITY FAILURE (%s): expected 0 files in repository, got %d (%+v)", label, len(allFiles), allFiles[0])
		}
		entries, err := os.ReadDir(filepath.Join(env.storageDir, aliceID))
		if err != nil && !os.IsNotExist(err) {
			t.Fatalf("%s ReadDir: %v", label, err)
		}
		if len(entries) != 0 {
			t.Fatalf("SECURITY FAILURE (%s): expected 0 blobs/temp files on disk, found %d (%s)", label, len(entries), entries[0].Name())
		}
	}

	// 1. Metadata BEFORE > 4 MiB file (matching fixed web/src/lib/uploader.ts): 201 Created
	// with exact encryption_mode=passphrase, sync_policy=replicate, folder_path, and description.
	passphrase := "ZeroKnowledgeVaultPass99!"
	goodRaw, goodCT := buildMultipart(
		[]formField{
			{"encryption_mode", "passphrase"},
			{"sync_policy", "replicate"},
			{"folder_path", "trips/tokyo"},
			{"description", "4K clip"},
		},
		"tokyo-clip.mp4",
		payload,
		nil,
	)
	goodReq, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/files", bytes.NewReader(goodRaw))
	if err != nil {
		t.Fatalf("NewRequest good: %v", err)
	}
	goodReq.Header.Set("Authorization", "Bearer "+aliceTok)
	goodReq.Header.Set("Content-Type", goodCT)
	goodReq.Header.Set("X-File-Passphrase", passphrase)
	goodResp, err := env.server.Client().Do(goodReq)
	if err != nil {
		t.Fatalf("Do good upload: %v", err)
	}
	if goodResp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(goodResp.Body)
		goodResp.Body.Close()
		t.Fatalf("metadata-before-file (>4MiB) status = %d, want 201: %s", goodResp.StatusCode, b)
	}
	var uploaded domain.File
	if err := json.NewDecoder(goodResp.Body).Decode(&uploaded); err != nil {
		goodResp.Body.Close()
		t.Fatalf("decode uploaded: %v", err)
	}
	goodResp.Body.Close()

	if uploaded.EncryptionMode != domain.EncryptionPassphrase {
		t.Fatalf("EncryptionMode = %q, want %q", uploaded.EncryptionMode, domain.EncryptionPassphrase)
	}
	if uploaded.SyncPolicy != domain.SyncPolicyReplicate {
		t.Fatalf("SyncPolicy = %q, want %q", uploaded.SyncPolicy, domain.SyncPolicyReplicate)
	}
	if uploaded.FolderPath != "trips/tokyo" {
		t.Fatalf("FolderPath = %q, want %q", uploaded.FolderPath, "trips/tokyo")
	}
	if uploaded.Description != "4K clip" {
		t.Fatalf("Description = %q, want %q", uploaded.Description, "4K clip")
	}
	if uploaded.Size != largeSize || uploaded.SHA256 != want256 || uploaded.SHA384 != want384 {
		t.Fatalf("digest/size mismatch: size=%d sha256=%s sha384=%s", uploaded.Size, uploaded.SHA256, uploaded.SHA384)
	}

	// Verify file truly requires passphrase (not downgraded to managed/none) and decrypts intact.
	noPassDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/download", aliceTok, nil, nil)
	noPassDL.Body.Close()
	if noPassDL.StatusCode == http.StatusOK {
		t.Fatal("SECURITY FAILURE: passphrase-encrypted >4MiB upload downloaded without passphrase")
	}
	okDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/download", aliceTok, nil, map[string]string{
		"X-File-Passphrase": passphrase,
	})
	gotBytes, rErr := io.ReadAll(okDL.Body)
	okDL.Body.Close()
	if okDL.StatusCode != http.StatusOK || rErr != nil || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("passphrase download failed: status=%d err=%v len=%d", okDL.StatusCode, rErr, len(gotBytes))
	}

	// Delete the valid upload so subsequent fail-closed checks assert an empty vault & disk.
	delResp := env.doJSON(t, http.MethodDelete, "/api/v1/files/"+uploaded.ID, aliceTok, nil, nil)
	delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete status = %d, want 204", delResp.StatusCode)
	}
	assertVaultCompletelyEmpty("after-delete-baseline")

	// 2. Trailing security/routing fields AFTER > 4 MiB file MUST fail closed (400 Bad Request)
	// and immediately purge the already-streamed file & blob!
	trailingCases := []struct {
		name    string
		after   []formField
		headers map[string]string
	}{
		{
			name:  "trailing_encryption_mode_passphrase",
			after: []formField{{"encryption_mode", "passphrase"}, {"passphrase", passphrase}},
		},
		{
			name:    "trailing_encryption_mode_passphrase_with_header",
			after:   []formField{{"encryption_mode", "passphrase"}},
			headers: map[string]string{"X-File-Passphrase": passphrase},
		},
		{
			name:  "trailing_passphrase_without_header",
			after: []formField{{"passphrase", passphrase}},
		},
		{
			name:  "trailing_sync_policy_replicate",
			after: []formField{{"sync_policy", "replicate"}},
		},
		{
			name:  "trailing_folder_path",
			after: []formField{{"folder_path", "trips/tokyo"}},
		},
	}

	for _, tc := range trailingCases {
		t.Run(tc.name, func(t *testing.T) {
			rawBody, ct := buildMultipart(nil, "trailing.bin", payload, tc.after)
			req, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/files", bytes.NewReader(rawBody))
			if err != nil {
				t.Fatalf("NewRequest: %v", err)
			}
			req.Header.Set("Authorization", "Bearer "+aliceTok)
			req.Header.Set("Content-Type", ct)
			for k, v := range tc.headers {
				req.Header.Set(k, v)
			}
			resp, err := env.server.Client().Do(req)
			if err != nil {
				t.Fatalf("Do: %v", err)
			}
			respBytes, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode != http.StatusBadRequest {
				t.Fatalf("SECURITY FAILURE (%s): expected 400 Bad Request, got %d: %s", tc.name, resp.StatusCode, respBytes)
			}
			assertVaultCompletelyEmpty(tc.name)
		})
	}

	// 3. H1 end-to-end HTTP check: severed chunked multipart upload cut at 1.5 MiB mid-file
	// MUST return 400/error (never 201 Created) and commit zero file/blob!
	truncatedRaw := goodRaw[:(1<<20)+(512<<10)]
	truncReq, err := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/files", io.NopCloser(bytes.NewReader(truncatedRaw)))
	if err != nil {
		t.Fatalf("NewRequest truncated: %v", err)
	}
	truncReq.ContentLength = -1 // force HTTP chunked streaming -> r.MultipartReader() path
	truncReq.Header.Set("Authorization", "Bearer "+aliceTok)
	truncReq.Header.Set("Content-Type", goodCT)
	truncReq.Header.Set("X-File-Passphrase", passphrase)
	truncResp, err := env.server.Client().Do(truncReq)
	if err != nil {
		t.Fatalf("Do truncated: %v", err)
	}
	_, _ = io.ReadAll(truncResp.Body)
	truncResp.Body.Close()
	if truncResp.StatusCode == http.StatusCreated || truncResp.StatusCode == http.StatusOK {
		t.Fatalf("SECURITY FAILURE (H1): severed multipart upload returned %d instead of failing", truncResp.StatusCode)
	}
	assertVaultCompletelyEmpty("severed_multipart_mid_file")
}
