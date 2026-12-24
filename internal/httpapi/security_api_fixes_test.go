package httpapi_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
