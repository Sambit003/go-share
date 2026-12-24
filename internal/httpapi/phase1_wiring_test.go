package httpapi_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/clipbridge"
	"go-share/internal/clipboard"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/logging"
	"go-share/internal/mesh"
	"go-share/internal/presence"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
)

type phase1Env struct {
	server     *httptest.Server
	authSvc    *service.AuthService
	fileSvc    *service.FileService
	shareSvc   *service.ShareService
	dropSvc    *service.DropService
	quickSvc   *service.QuickSessionService
	mobileQR   *service.MobileQRService
	presence   *presence.Registry
	broker     *events.Broker
	meshReg    *mesh.PeerRegistry
	clipBridge *clipbridge.Bridge
	tokens     *auth.TokenManager
}

func newPhase1Env(t *testing.T, withQuick bool, stagedFiles []string, wanMode string) *phase1Env {
	t.Helper()
	mem := memory.NewStore()
	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	masterKey := bytes.Repeat([]byte{0x42}, 32)
	envelope, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("k"), 32), "go-share-p1-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	pqcSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "sign.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}

	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)
	uploadMgr, err := service.NewUploadSessionManager(filepath.Join(storageDir, ".staging"), fileSvc, 10<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	dropSvc := service.NewDropService(fileSvc, 10<<20)
	dropSvc.SetHostName("Studio-Mac")

	var quickSvc *service.QuickSessionService
	if withQuick {
		quickSvc, err = service.NewQuickSessionService(service.QuickSessionConfig{
			TTL:            30 * time.Minute,
			StagedFiles:    stagedFiles,
			Storage:        localStore,
			Envelope:       envelope,
			FileService:    fileSvc,
			MaxUploadBytes: 10 << 20,
		})
		if err != nil {
			t.Fatalf("NewQuickSessionService: %v", err)
		}
	}

	broker := events.NewBroker()
	t.Cleanup(broker.Close)
	pres := presence.NewRegistry(200 * time.Millisecond)
	t.Cleanup(pres.Close)
	mobileQR := service.NewMobileQRService()

	localNode := mesh.BuildLocalNodeInfo(pqcSigner, "Studio-Mac", "goshare-studio", []string{"https://192.168.1.50:8443"}, true)
	meshReg := mesh.NewPeerRegistry(localNode, nil)
	meshPair, err := mesh.NewPairingService(t.Context(), meshReg, mem.TrustedPeers(), pqcSigner, []byte("-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n"))
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}
	clipStore, err := clipboard.NewStore()
	if err != nil {
		t.Fatalf("clipboard.NewStore: %v", err)
	}
	clipBridge := clipbridge.NewBridge(nil, 0, nil)
	clipBridge.SetPaused(true)
	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), pqcSigner, localNode.NodeID)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })
	logHub := logging.NewHub(64)
	t.Cleanup(logHub.Close)

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:             logger,
		Tokens:             tokens,
		AuthService:        authSvc,
		FileService:        fileSvc,
		ShareService:       shareSvc,
		UploadService:      uploadMgr,
		DropService:        dropSvc,
		MobileQR:           mobileQR,
		QuickService:       quickSvc,
		Presence:           pres,
		DBHealth:           mem,
		Storage:            localStore,
		MaxUploadBytes:     10 << 20,
		CORSAllowedOrigins: []string{"*"},
		RateLimitRPS:       1000,
		RateLimitBurst:     1000,
		DropRateLimitRPS:   100,
		DropRateLimitBurst: 100,
		AllowedCIDRs:       lan.OverlayPrivateCIDRs(),
		LANOnly:            true,
		WANMode:            wanMode,
		HTTPRedirectAddr:   ":8080",
		BindMode:           "lan",
		ReachableURLs:      []string{"https://192.168.1.50:8443"},
		DiscoveryStatusProvider: func() mdns.DiscoveryStatus {
			return mdns.DiscoveryStatus{
				MDNSActive: true,
				Backend:    "bonjour",
				Hostname:   "goshare-studio.local",
				Interface:  "en0",
				IP:         "192.168.1.50",
			}
		},
		CryptoPosture:   crypto.BuildPosture(crypto.ProfileHybrid, "sha384", true),
		TLSMode:         tlsutil.ModeAuto,
		CACertPEM:       []byte("-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n"),
		NodeName:        "Studio-Mac",
		PQCSigner:       pqcSigner,
		MeshRegistry:    meshReg,
		MeshPairing:     meshPair,
		EventBroker:     broker,
		Clipboard:       clipStore,
		ClipboardBridge: clipBridge,
		AuditLog:        auditLog,
		LogHub:          logHub,
	})

	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)

	return &phase1Env{
		server:     srv,
		authSvc:    authSvc,
		fileSvc:    fileSvc,
		shareSvc:   shareSvc,
		dropSvc:    dropSvc,
		quickSvc:   quickSvc,
		mobileQR:   mobileQR,
		presence:   pres,
		broker:     broker,
		meshReg:    meshReg,
		clipBridge: clipBridge,
		tokens:     tokens,
	}
}

func p1JSON(t *testing.T, method, url, token string, body any) (*http.Response, map[string]any) {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, url, err)
	}
	defer resp.Body.Close()
	rawResp, _ := io.ReadAll(resp.Body)
	var out map[string]any
	if len(rawResp) > 0 {
		_ = json.Unmarshal(rawResp, &out)
	}
	return resp, out
}

func TestPhase1RBACSetupStatusAdminUsersAndClipBridgeAutoBind(t *testing.T) {
	env := newPhase1Env(t, false, nil, "off")

	// 1. setup-status before 1st registration.
	resp, st := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/auth/setup-status", "", nil)
	if resp.StatusCode != http.StatusOK || st["needs_setup"] != true || st["registration_open"] != true || st["wan_mode"] != "off" || st["tls_mode"] != "auto" {
		t.Fatalf("unexpected initial setup-status (%d): %v", resp.StatusCode, st)
	}
	if trustURL, _ := st["trust_url"].(string); !strings.HasSuffix(trustURL, "/trust") {
		t.Fatalf("expected trust_url ending in /trust, got %q", trustURL)
	}

	// 2. First signup gets admin role, sudo_token, and auto-binds clipBridge!
	resp, reg1 := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/register", "", map[string]string{
		"email":    "admin@lan.local",
		"name":     "Admin",
		"password": "AdminPassword123!",
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("first register failed (%d): %v", resp.StatusCode, reg1)
	}
	adminUser := reg1["user"].(map[string]any)
	if adminUser["role"] != "admin" {
		t.Fatalf("expected first user role=admin, got %v", adminUser["role"])
	}
	if sudoTok, _ := reg1["sudo_token"].(string); sudoTok == "" {
		t.Fatalf("expected 5m sudo_token on fresh register, got %v", reg1)
	}
	if env.clipBridge.OwnerID() != adminUser["id"] {
		t.Fatalf("expected clipBridge auto-bound to first user %v, got %q", adminUser["id"], env.clipBridge.OwnerID())
	}
	adminTok := reg1["tokens"].(map[string]any)["access_token"].(string)

	// 3. setup-status immediately flips to needs_setup=false, registration_open=false.
	resp, st = p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/auth/setup-status", "", nil)
	if resp.StatusCode != http.StatusOK || st["needs_setup"] != false || st["registration_open"] != false {
		t.Fatalf("expected locked setup-status after 1st user, got %v", st)
	}

	// 4. Second unauthenticated signup is rejected with 403 registration_closed.
	resp, reg2 := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/register", "", map[string]string{
		"email":    "intruder@lan.local",
		"name":     "Intruder",
		"password": "Password12345!",
	})
	if resp.StatusCode != http.StatusForbidden || reg2["code"] != "registration_closed" {
		t.Fatalf("expected 403 registration_closed, got %d %v", resp.StatusCode, reg2)
	}

	// 5. Admin creates a member via POST /api/v1/admin/users.
	resp, createdMember := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/admin/users", adminTok, map[string]string{
		"email":    "member@lan.local",
		"password": "MemberPassword123!",
		"role":     "member",
	})
	if resp.StatusCode != http.StatusCreated || createdMember["role"] != "member" {
		t.Fatalf("admin create user failed (%d): %v", resp.StatusCode, createdMember)
	}
	memberID := createdMember["id"].(string)

	// Member logs in.
	resp, loginMember := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "member@lan.local",
		"password": "MemberPassword123!",
	})
	if resp.StatusCode != http.StatusOK || loginMember["sudo_token"] == "" {
		t.Fatalf("member login failed (%d): %v", resp.StatusCode, loginMember)
	}
	memberTok := loginMember["tokens"].(map[string]any)["access_token"].(string)

	// 6. Member is blocked (403) from all admin endpoints.
	for _, tc := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/system/audit"},
		{http.MethodGet, "/api/v1/system/logs"},
		{http.MethodGet, "/api/v1/system/logs/stream"},
		{http.MethodGet, "/api/v1/system/network"},
		{http.MethodPost, "/api/v1/mesh/pair/start"},
		{http.MethodDelete, "/api/v1/mesh/pair/start"},
		{http.MethodPost, "/api/v1/mesh/pair/accept"},
		{http.MethodDelete, "/api/v1/mesh/peers/fake-node"},
		{http.MethodPost, "/api/v1/mesh/pki/rotate-root"},
		{http.MethodGet, "/api/v1/admin/users"},
		{http.MethodPost, "/api/v1/admin/users"},
		{http.MethodPatch, "/api/v1/admin/users/" + memberID + "/role"},
	} {
		r, body := p1JSON(t, tc.method, env.server.URL+tc.path, memberTok, nil)
		if r.StatusCode != http.StatusForbidden {
			t.Fatalf("member %s %s expected 403, got %d (%v)", tc.method, tc.path, r.StatusCode, body)
		}
	}

	// 7. Member CAN still access read-only /system/storage and /system/crypto.
	for _, path := range []string{"/api/v1/system/storage", "/api/v1/system/crypto"} {
		r, body := p1JSON(t, http.MethodGet, env.server.URL+path, memberTok, nil)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("member GET %s expected 200, got %d (%v)", path, r.StatusCode, body)
		}
	}

	// 8. Admin can list users & update role, but cannot demote the last admin.
	resp, listUsers := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/admin/users", adminTok, nil)
	if resp.StatusCode != http.StatusOK || len(listUsers["users"].([]any)) != 2 {
		t.Fatalf("admin list users unexpected (%d): %v", resp.StatusCode, listUsers)
	}
	resp, demoteErr := p1JSON(t, http.MethodPatch, env.server.URL+"/api/v1/admin/users/"+adminUser["id"].(string)+"/role", adminTok, map[string]string{"role": "member"})
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when demoting last admin, got %d (%v)", resp.StatusCode, demoteErr)
	}
	resp, promoted := p1JSON(t, http.MethodPatch, env.server.URL+"/api/v1/admin/users/"+memberID+"/role", adminTok, map[string]string{"role": "admin"})
	if resp.StatusCode != http.StatusOK || promoted["role"] != "admin" {
		t.Fatalf("expected role promotion to admin, got %d (%v)", resp.StatusCode, promoted)
	}
}

func TestPhase1MobileQRPresenceDevicesBeamAndNearby(t *testing.T) {
	env := newPhase1Env(t, false, nil, "overlay")

	// Register admin + create a second user to verify cross-user beam-file isolation.
	_, reg := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/register", "", map[string]string{
		"email":    "alice@lan.local",
		"name":     "Alice",
		"password": "StrongPassword123!",
	})
	aliceTok := reg["tokens"].(map[string]any)["access_token"].(string)
	aliceID := reg["user"].(map[string]any)["id"].(string)

	_, bobCreated := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/admin/users", aliceTok, map[string]string{
		"email":    "bob@lan.local",
		"password": "StrongPassword123!",
		"role":     "member",
	})
	_ = bobCreated
	_, bobLogin := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "bob@lan.local",
		"password": "StrongPassword123!",
	})
	bobTok := bobLogin["tokens"].(map[string]any)["access_token"].(string)
	bobID := bobLogin["user"].(map[string]any)["id"].(string)

	// 1. Mint mobile QR with for_trust_onboarding=true (180s TTL).
	resp, qrData := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/mobile-qr", aliceTok, map[string]bool{
		"for_trust_onboarding": true,
	})
	if resp.StatusCode != http.StatusCreated {
		t.Fatalf("mobile-qr failed (%d): %v", resp.StatusCode, qrData)
	}
	if int(qrData["ttl_seconds"].(float64)) != 180 {
		t.Fatalf("expected 180s TTL, got %v", qrData["ttl_seconds"])
	}
	claimURL := qrData["claim_url"].(string)
	trustClaimURL := qrData["trust_claim_url"].(string)
	if !strings.Contains(claimURL, "/?mobile_login=1#t=") || !strings.Contains(trustClaimURL, "/trust?next=mobile_login#t=") {
		t.Fatalf("unexpected claim URLs: claim=%q trust=%q", claimURL, trustClaimURL)
	}
	if !strings.Contains(qrData["qr_svg"].(string), "<svg") || !strings.Contains(qrData["trust_qr_svg"].(string), "<svg") {
		t.Fatal("expected rendered SVG QR codes")
	}
	rawToken := strings.SplitN(claimURL, "#t=", 2)[1]

	// 2. Claim mobile QR -> gets device-bound access token + HttpOnly refresh cookie, NO sudo_token.
	claimBody, _ := json.Marshal(map[string]string{
		"token":       rawToken,
		"device_id":   "iphone-15-pro",
		"device_name": "Alice iPhone",
		"platform":    "ios",
	})
	claimResp, err := http.Post(env.server.URL+"/api/v1/auth/mobile-claim", "application/json", bytes.NewReader(claimBody))
	if err != nil {
		t.Fatalf("mobile-claim post: %v", err)
	}
	var claimed map[string]any
	_ = json.NewDecoder(claimResp.Body).Decode(&claimed)
	claimResp.Body.Close()
	if claimResp.StatusCode != http.StatusOK {
		t.Fatalf("mobile-claim expected 200, got %d (%v)", claimResp.StatusCode, claimed)
	}
	if _, hasSudo := claimed["sudo_token"]; hasSudo {
		t.Fatalf("mobile-claim must NEVER return sudo_token: %v", claimed)
	}
	phoneAccessTok := claimed["access_token"].(string)
	if claimed["device_id"] != "iphone-15-pro" || phoneAccessTok == "" {
		t.Fatalf("unexpected mobile-claim response: %v", claimed)
	}
	foundRefreshCookie := false
	for _, c := range claimResp.Cookies() {
		if strings.HasPrefix(c.Name, "goshare_refresh") && c.HttpOnly {
			foundRefreshCookie = true
		}
	}
	if !foundRefreshCookie {
		t.Fatal("expected HttpOnly refresh cookie on mobile-claim")
	}

	// Replaying the same single-use token fails with 401.
	replayResp, _ := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/mobile-claim", "", map[string]string{
		"token":     rawToken,
		"device_id": "iphone-15-pro",
	})
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on replay, got %d", replayResp.StatusCode)
	}

	// Cancel unused QR handoff.
	_, qr2 := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/mobile-qr", aliceTok, nil)
	delResp, _ := p1JSON(t, http.MethodDelete, env.server.URL+"/api/v1/auth/mobile-qr/"+qr2["handoff_id"].(string), aliceTok, nil)
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 cancel mobile-qr, got %d", delResp.StatusCode)
	}

	// 3. Connect phone via SSE GET /api/v1/events with device params -> appears in GET /api/v1/devices & /api/v1/nearby.
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet,
		env.server.URL+"/api/v1/events?access_token="+phoneAccessTok+"&device_id=iphone-15-pro&device_name=Alice+iPhone&platform=ios", nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("SSE connect failed: resp=%v err=%v", sseResp, err)
	}
	defer sseResp.Body.Close()

	// Read initial connected event so presence registration is guaranteed complete.
	sseScanner := bufio.NewScanner(sseResp.Body)
	for sseScanner.Scan() {
		if strings.HasPrefix(sseScanner.Text(), "data:") {
			break
		}
	}

	_, devList := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/devices", aliceTok, nil)
	devs := devList["devices"].([]any)
	if len(devs) != 1 || devs[0].(map[string]any)["device_id"] != "iphone-15-pro" {
		t.Fatalf("expected 1 connected phone in /api/v1/devices, got %v", devList)
	}

	// 4. Upload a file for Alice and beam it to Alice's connected phone.
	uploaded, err := env.fileSvc.Upload(context.Background(), service.UploadInput{
		OwnerID:        aliceID,
		FileName:       "hello.txt",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader("beam-payload-bytes"),
	})
	if err != nil {
		t.Fatalf("upload alice file: %v", err)
	}

	// Bob attempting to beam his file to Alice's device must be rejected with 403!
	bobFile, _ := env.fileSvc.Upload(context.Background(), service.UploadInput{
		OwnerID:        bobID,
		FileName:       "bob.txt",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader("bob-data"),
	})
	rCross, _ := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/devices/iphone-15-pro/beam-file", bobTok, map[string]string{
		"file_id": bobFile.ID,
	})
	if rCross.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 beaming to another user's device, got %d", rCross.StatusCode)
	}

	// Subscribe both target device and a non-target sender device to verify PublishToDevice isolation.
	subCh, unsub := env.broker.SubscribeDevice(aliceID, "iphone-15-pro")
	defer unsub()
	senderCh, senderUnsub := env.broker.SubscribeDevice(aliceID, "macbook-sender")
	defer senderUnsub()

	beamResp, beamData := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/devices/iphone-15-pro/beam-file", aliceTok, map[string]string{
		"file_id": uploaded.ID,
	})
	if beamResp.StatusCode != http.StatusOK || beamData["status"] != "sent" {
		t.Fatalf("beam-file failed (%d): %v", beamResp.StatusCode, beamData)
	}
	dlURL := beamData["download_url"].(string)

	select {
	case ev := <-subCh:
		if ev.Type != events.TypeDeviceFileOffer {
			t.Fatalf("expected device.file_offer event, got %s", ev.Type)
		}
		evData, _ := ev.Data.(map[string]any)
		if evData["from_device"] == "" || evData["from_device_name"] == "" || evData["from_device"] != evData["from_device_name"] {
			t.Fatalf("expected both from_device and from_device_name populated, got %v", evData)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for device.file_offer SSE event")
	}
	select {
	case leaked := <-senderCh:
		t.Fatalf("non-target device unexpectedly received device.file_offer: %+v", leaked)
	default:
	}

	// Single-use download grant: 1st GET succeeds, 2nd GET returns 401!
	dlPath := dlURL[strings.Index(dlURL, "/api/v1/stream/"):]
	r1, err := http.Get(env.server.URL + dlPath)
	if err != nil || r1.StatusCode != http.StatusOK {
		t.Fatalf("1st beam download failed: resp=%v err=%v", r1, err)
	}
	b1, _ := io.ReadAll(r1.Body)
	r1.Body.Close()
	if string(b1) != "beam-payload-bytes" {
		t.Fatalf("unexpected beam download body: %q", string(b1))
	}
	r2, err := http.Get(env.server.URL + dlPath)
	if err != nil {
		t.Fatalf("2nd beam download err: %v", err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on single-use beam download replay, got %d", r2.StatusCode)
	}

	// 5. Unified /api/v1/nearby + /api/v1/mesh/self + /api/v1/system/network include discovery telemetry & devices.
	env.meshReg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: "peer-overlay-1",
		Name:   "Work-Laptop",
		OS:     "darwin",
		URLs:   []string{"https://100.64.1.10:8443"},
		Paired: true,
		Online: true,
	})
	_, selfData := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/mesh/self", "", nil)
	if selfData["discovery"].(map[string]any)["backend"] != "bonjour" {
		t.Fatalf("expected discovery telemetry on /mesh/self: %v", selfData)
	}
	_, nearbyData := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/nearby", aliceTok, nil)
	nearbyDevs := nearbyData["devices"].([]any)
	if len(nearbyDevs) != 2 {
		t.Fatalf("expected 2 nearby devices (1 mesh_node + 1 client_device), got %v", nearbyData)
	}
	foundMeshOverlay := false
	foundClient := false
	for _, raw := range nearbyDevs {
		d := raw.(map[string]any)
		if d["kind"] == "mesh_node" && d["transport"] == "overlay" {
			foundMeshOverlay = true
		}
		if d["kind"] == "client_device" && d["id"] == "iphone-15-pro" {
			foundClient = true
		}
	}
	if !foundMeshOverlay || !foundClient {
		t.Fatalf("unexpected nearby merge: %v", nearbyDevs)
	}

	// 6. DELETE /api/v1/devices/{deviceId} force-disconnects & revokes device JWT immediately!
	revResp, _ := p1JSON(t, http.MethodDelete, env.server.URL+"/api/v1/devices/iphone-15-pro", aliceTok, nil)
	if revResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 device revoke, got %d", revResp.StatusCode)
	}
	revokedCheck, _ := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/auth/me", phoneAccessTok, nil)
	if revokedCheck.StatusCode != http.StatusUnauthorized {
		t.Fatalf("revoked device access token must fail with 401, got %d", revokedCheck.StatusCode)
	}
}

func TestPhase1QuickDropZeroCAInboxAdoptionAndScopeIsolation(t *testing.T) {
	stagedPath := filepath.Join(t.TempDir(), "staged-hello.txt")
	if err := os.WriteFile(stagedPath, []byte("staged-download-content"), 0o600); err != nil {
		t.Fatalf("write staged file: %v", err)
	}
	env := newPhase1Env(t, true, []string{stagedPath}, "off")

	// 1. GET /api/v1/quick/info?s=<nonce>
	nonce := env.quickSvc.Nonce()
	pin := env.quickSvc.PIN()
	resp, info := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/quick/info?s="+nonce, "", nil)
	if resp.StatusCode != http.StatusOK || info["active"] != true || info["verification_code"] == "" {
		t.Fatalf("unexpected quick info (%d): %v", resp.StatusCode, info)
	}
	staged := info["staged_files"].([]any)
	if len(staged) != 1 || staged[0].(map[string]any)["name"] != "staged-hello.txt" {
		t.Fatalf("unexpected staged files: %v", staged)
	}
	stagedID := staged[0].(map[string]any)["id"].(string)

	// 2. Verify PIN -> receives scoped quick token & HttpOnly goshare_quick cookie.
	vBody, _ := json.Marshal(map[string]string{"nonce": nonce, "pin": pin})
	vResp, err := http.Post(env.server.URL+"/api/v1/quick/verify", "application/json", bytes.NewReader(vBody))
	if err != nil || vResp.StatusCode != http.StatusOK {
		t.Fatalf("quick verify failed: resp=%v err=%v", vResp, err)
	}
	var verified map[string]any
	_ = json.NewDecoder(vResp.Body).Decode(&verified)
	vResp.Body.Close()
	quickTok := verified["token"].(string)
	if !strings.HasPrefix(quickTok, service.QuickTokenPrefix) {
		t.Fatalf("unexpected quick token: %q", quickTok)
	}

	// 3. Scope isolation: quick token MUST NOT access /dav/, /api/v1/clipboard, /api/v1/files, or /api/v1/system/audit.
	for _, protectedPath := range []string{"/dav/", "/api/v1/clipboard", "/api/v1/files", "/api/v1/system/audit"} {
		r, _ := p1JSON(t, http.MethodGet, env.server.URL+protectedPath, quickTok, nil)
		if r.StatusCode != http.StatusUnauthorized {
			t.Fatalf("quick token accessing %s must be 401, got %d", protectedPath, r.StatusCode)
		}
	}

	// 4. Download staged file via quick token.
	dlReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/quick/files/"+stagedID, nil)
	dlReq.Header.Set("X-GoShare-Quick-Token", quickTok)
	dlResp, err := http.DefaultClient.Do(dlReq)
	if err != nil || dlResp.StatusCode != http.StatusOK {
		t.Fatalf("quick staged download failed: resp=%v err=%v", dlResp, err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	dlResp.Body.Close()
	if string(dlBytes) != "staged-download-content" {
		t.Fatalf("unexpected staged content: %q", string(dlBytes))
	}

	// 5. Upload a file while 0 users exist -> goes to encrypted 0-user quick-inbox!
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	fw, _ := mw.CreateFormFile("file", "phone-photo.jpg")
	_, _ = fw.Write([]byte("quick-inbox-photo-bytes"))
	_ = mw.Close()

	upReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/quick/upload", &mpBuf)
	upReq.Header.Set("Content-Type", mw.FormDataContentType())
	upReq.Header.Set("X-GoShare-Quick-Token", quickTok)
	upResp, err := http.DefaultClient.Do(upReq)
	if err != nil || upResp.StatusCode != http.StatusCreated {
		t.Fatalf("quick upload failed: resp=%v err=%v", upResp, err)
	}
	var upOut map[string]any
	_ = json.NewDecoder(upResp.Body).Decode(&upOut)
	upResp.Body.Close()
	if upOut["inbox"] != true {
		t.Fatalf("expected 0-user quick upload to store in inbox, got %v", upOut)
	}

	// 6. First admin registers -> quick-inbox files are automatically adopted into /Quick Drop!
	regResp, regData := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/register", "", map[string]string{
		"email":    "owner@lan.local",
		"name":     "Owner",
		"password": "StrongPassword123!",
	})
	if regResp.StatusCode != http.StatusCreated {
		t.Fatalf("admin register failed: %d %v", regResp.StatusCode, regData)
	}
	ownerTok := regData["tokens"].(map[string]any)["access_token"].(string)
	_, filesResp := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/files", ownerTok, nil)
	items := filesResp["items"].([]any)
	if len(items) != 1 || items[0].(map[string]any)["name"] != "phone-photo.jpg" || items[0].(map[string]any)["folder_path"] != "Quick Drop" {
		t.Fatalf("expected adopted quick-inbox file in owner's Quick Drop folder, got %v", filesResp)
	}
}

func TestPhase1DropOverhaulSharePreviewAndClipboardOrigin(t *testing.T) {
	env := newPhase1Env(t, false, nil, "overlay")
	_, reg := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/register", "", map[string]string{
		"email":    "host@lan.local",
		"name":     "Host",
		"password": "StrongPassword123!",
	})
	tok := reg["tokens"].(map[string]any)["access_token"].(string)

	// 1. Create Drop session & verify PIN info + Cache-Control: no-store.
	_, sess := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/drop-sessions", tok, map[string]any{
		"description": "Team Photos",
	})
	pin := sess["pin"].(string)

	infoResp, info := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/drop/"+pin+"/info", "", nil)
	if infoResp.StatusCode != http.StatusOK || infoResp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("unexpected drop info: status=%d cc=%q body=%v", infoResp.StatusCode, infoResp.Header.Get("Cache-Control"), info)
	}
	dropTok := info["drop_token"].(string)
	if dropTok == "" || info["host_name"] != "Studio-Mac" {
		t.Fatalf("unexpected drop info payload: %v", info)
	}

	// 2. Chunked guest upload using X-GoShare-Drop-Token.
	payload := []byte("chunk-one-and-chunk-two-payload")
	createReqBody, _ := json.Marshal(map[string]any{
		"filename":     "clip.bin",
		"content_type": "application/octet-stream",
		"total_size":   len(payload),
		"sender_name":  "Guest Phone",
		"note":         "from hallway",
	})
	cReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin+"/uploads", bytes.NewReader(createReqBody))
	cReq.Header.Set("Content-Type", "application/json")
	cReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	cResp, err := http.DefaultClient.Do(cReq)
	if err != nil || cResp.StatusCode != http.StatusCreated {
		t.Fatalf("create drop upload failed: resp=%v err=%v", cResp, err)
	}
	var upSess map[string]any
	_ = json.NewDecoder(cResp.Body).Decode(&upSess)
	cResp.Body.Close()
	upID := upSess["id"].(string)

	// PATCH chunk 1 & chunk 2.
	p1Req, _ := http.NewRequest(http.MethodPatch, env.server.URL+"/api/v1/drop/"+pin+"/uploads/"+upID, bytes.NewReader(payload[:10]))
	p1Req.Header.Set("X-GoShare-Drop-Token", dropTok)
	p1Req.Header.Set("Upload-Offset", "0")
	p1Resp, err := http.DefaultClient.Do(p1Req)
	if err != nil || p1Resp.StatusCode != http.StatusOK {
		t.Fatalf("patch chunk 1 failed: %v %v", p1Resp, err)
	}
	p1Resp.Body.Close()

	p2Req, _ := http.NewRequest(http.MethodPatch, env.server.URL+"/api/v1/drop/"+pin+"/uploads/"+upID, bytes.NewReader(payload[10:]))
	p2Req.Header.Set("X-GoShare-Drop-Token", dropTok)
	p2Req.Header.Set("Upload-Offset", "10")
	p2Resp, err := http.DefaultClient.Do(p2Req)
	if err != nil || p2Resp.StatusCode != http.StatusOK {
		t.Fatalf("patch chunk 2 failed: %v %v", p2Resp, err)
	}
	p2Resp.Body.Close()

	compReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin+"/uploads/"+upID+"/complete", nil)
	compReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	compResp, err := http.DefaultClient.Do(compReq)
	if err != nil || compResp.StatusCode != http.StatusCreated {
		t.Fatalf("complete drop upload failed: %v %v", compResp, err)
	}
	compResp.Body.Close()

	// 3. Text drop via POST /api/v1/drop/{pin}/text.
	txtBody, _ := json.Marshal(map[string]string{"text": "https://example.local/meeting", "sender_name": "Guest Phone"})
	tReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin+"/text", bytes.NewReader(txtBody))
	tReq.Header.Set("Content-Type", "application/json")
	tReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	tResp, err := http.DefaultClient.Do(tReq)
	if err != nil || tResp.StatusCode != http.StatusCreated {
		t.Fatalf("drop text failed: %v %v", tResp, err)
	}
	var textFile map[string]any
	_ = json.NewDecoder(tResp.Body).Decode(&textFile)
	tResp.Body.Close()

	// 4. GET /api/v1/drop-sessions returns enriched drop_url, folder_path, received_files, scope.
	_, listSess := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/drop-sessions", tok, nil)
	sItem := listSess["items"].([]any)[0].(map[string]any)
	if sItem["scope"] != "overlay" || !strings.Contains(sItem["drop_url"].(string), "/drop?pin="+pin) {
		t.Fatalf("unexpected enriched drop session: %v", sItem)
	}
	recFiles := sItem["received_files"].([]any)
	if len(recFiles) != 2 {
		t.Fatalf("expected 2 received files (chunked + text), got %v", recFiles)
	}

	// 5. Share Links: ListLinks includes url/token/scope; ?preview=1 does NOT decrement; download decrements & enforces cap!
	fileID := textFile["id"].(string)
	_, createdLink := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/files/"+fileID+"/links", tok, map[string]any{
		"max_downloads": 1,
	})
	shareToken := createdLink["token"].(string)

	_, listedLinks := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/files/"+fileID+"/links", tok, nil)
	l0 := listedLinks["items"].([]any)[0].(map[string]any)
	if l0["token"] != shareToken || !strings.HasSuffix(l0["url"].(string), "/s/"+shareToken) || l0["scope"] != "overlay" {
		t.Fatalf("unexpected ListLinks enrichment: %v", l0)
	}

	// ?preview=1 keeps remaining=1!
	prevResp, err := http.Get(env.server.URL + "/api/v1/s/" + shareToken + "/download?preview=1")
	if err != nil || prevResp.StatusCode != http.StatusOK || prevResp.Header.Get("X-GoShare-Remaining-Downloads") != "1" {
		t.Fatalf("preview download failed: resp=%v rem=%q err=%v", prevResp, prevResp.Header.Get("X-GoShare-Remaining-Downloads"), err)
	}
	prevResp.Body.Close()

	// Actual download decrements remaining to 0!
	dlResp, err := http.Get(env.server.URL + "/api/v1/s/" + shareToken + "/download")
	if err != nil || dlResp.StatusCode != http.StatusOK || dlResp.Header.Get("X-GoShare-Remaining-Downloads") != "0" {
		t.Fatalf("actual download failed: resp=%v rem=%q err=%v", dlResp, dlResp.Header.Get("X-GoShare-Remaining-Downloads"), err)
	}
	dlResp.Body.Close()

	// ?preview=1 after remaining==0 MUST fail with 410 download_limit_reached!
	afterCap, err := http.Get(env.server.URL + "/api/v1/s/" + shareToken + "/download?preview=1")
	if err != nil {
		t.Fatalf("after-cap preview err: %v", err)
	}
	afterCap.Body.Close()
	if afterCap.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 download_limit_reached on preview after cap exhausted, got %d", afterCap.StatusCode)
	}

	// 6. Clipboard OriginDeviceName wired through REST.
	_, clipOut := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/clipboard", tok, map[string]any{
		"text":               "hello from phone",
		"origin_device_name": "iPhone · Safari",
		"gossip":             false,
	})
	if clipOut["origin_device_name"] != "iPhone · Safari" {
		t.Fatalf("expected origin_device_name preserved, got %v", clipOut)
	}
}

func TestPhase1AuditFixesClipboardBridgeAdminNameDevicesAndDropQuotas(t *testing.T) {
	env := newPhase1Env(t, false, nil, "off")

	// Setup admin + named member + unnamed member (Finding #7).
	_, reg := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/register", "", map[string]string{
		"email":    "admin@lan.local",
		"name":     "Host Admin",
		"password": "AdminPassword123!",
	})
	adminTok := reg["tokens"].(map[string]any)["access_token"].(string)
	adminID := reg["user"].(map[string]any)["id"].(string)

	resp, namedMember := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/admin/users", adminTok, map[string]string{
		"email":    "bob@lan.local",
		"name":     "Bob Designer",
		"password": "MemberPassword123!",
		"role":     "member",
	})
	if resp.StatusCode != http.StatusCreated || namedMember["name"] != "Bob Designer" {
		t.Fatalf("expected POST /api/v1/admin/users to preserve name, got status=%d body=%v", resp.StatusCode, namedMember)
	}
	if uObj, _ := namedMember["user"].(map[string]any); uObj["name"] != "Bob Designer" {
		t.Fatalf("expected nested user.name='Bob Designer', got %v", uObj)
	}

	resp, fallbackMember := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/admin/users", adminTok, map[string]string{
		"email":    "carol@lan.local",
		"password": "MemberPassword123!",
		"role":     "member",
	})
	if resp.StatusCode != http.StatusCreated || fallbackMember["name"] != "carol" {
		t.Fatalf("expected email prefix fallback when name omitted, got status=%d body=%v", resp.StatusCode, fallbackMember)
	}

	_, loginBob := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/auth/login", "", map[string]string{
		"email":    "bob@lan.local",
		"password": "MemberPassword123!",
	})
	bobTok := loginBob["tokens"].(map[string]any)["access_token"].(string)

	// Finding #1: Member cannot toggle host OS clipboard bridge (403) and GET hides host bridge status.
	resp, bridgeErr := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/clipboard/bridge", bobTok, map[string]any{"enabled": true})
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member POST /api/v1/clipboard/bridge, got %d (%v)", resp.StatusCode, bridgeErr)
	}
	if env.clipBridge.OwnerID() != adminID {
		t.Fatalf("member must not hijack clipBridge owner: got %q, want %q", env.clipBridge.OwnerID(), adminID)
	}
	resp, memberBridgeSt := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/clipboard/bridge", bobTok, nil)
	if resp.StatusCode != http.StatusOK || memberBridgeSt["available"] != false || memberBridgeSt["running"] != false || memberBridgeSt["paused"] != true {
		t.Fatalf("expected redacted bridge status for member, got %d %v", resp.StatusCode, memberBridgeSt)
	}
	if _, leakedOwner := memberBridgeSt["owner_id"]; leakedOwner && memberBridgeSt["owner_id"] != "" {
		t.Fatalf("member GET /api/v1/clipboard/bridge leaked owner_id: %v", memberBridgeSt)
	}
	// Admin can still toggle bridge.
	resp, adminBridgeSt := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/clipboard/bridge", adminTok, map[string]any{"enabled": false})
	if resp.StatusCode != http.StatusOK || adminBridgeSt["paused"] != true {
		t.Fatalf("expected admin POST /api/v1/clipboard/bridge to succeed, got %d %v", resp.StatusCode, adminBridgeSt)
	}

	// Finding #6: Member revoking unknown unowned deviceId gets 404 and does NOT pollute RevokeDevice list.
	resp, _ = p1JSON(t, http.MethodDelete, env.server.URL+"/api/v1/devices/arbitrary-unowned-dev-999", bobTok, nil)
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for non-admin revoking unknown deviceId, got %d", resp.StatusCode)
	}
	if env.tokens.IsDeviceRevoked("arbitrary-unowned-dev-999") {
		t.Fatal("non-admin unknown deviceId must not be added to DeviceRevocationList")
	}

	// Finding #6: Admin revoking another user's live SSE device disconnects THAT owner's stream!
	sseCtx, sseCancel := context.WithCancel(context.Background())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, env.server.URL+"/api/v1/events?device_id=bob-pixel-9&device_name=Pixel+9&platform=android", nil)
	sseReq.Header.Set("Authorization", "Bearer "+bobTok)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil || sseResp.StatusCode != http.StatusOK {
		t.Fatalf("bob SSE connect failed: resp=%v err=%v", sseResp, err)
	}
	defer sseResp.Body.Close()
	sseReader := bufio.NewReader(sseResp.Body)
	// Read initial connected handshake.
	for i := 0; i < 3; i++ {
		if _, err := sseReader.ReadString('\n'); err != nil {
			t.Fatalf("read initial bob SSE handshake: %v", err)
		}
	}

	// Drain SSE stream in background to observe disconnect when admin revokes bob-pixel-9.
	streamClosed := make(chan struct{})
	go func() {
		defer close(streamClosed)
		_, _ = io.Copy(io.Discard, sseReader)
	}()

	resp, _ = p1JSON(t, http.MethodDelete, env.server.URL+"/api/v1/devices/bob-pixel-9", adminTok, nil)
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 for admin revoking member device, got %d", resp.StatusCode)
	}
	select {
	case <-streamClosed:
	case <-time.After(2 * time.Second):
		t.Fatal("expected admin DELETE /api/v1/devices/{id} to force-disconnect owner's SSE stream")
	}
	if !env.tokens.IsDeviceRevoked("bob-pixel-9") {
		t.Fatal("expected bob-pixel-9 to be marked revoked")
	}

	// Finding #2: Concurrent chunked drop uploads strictly bounded by MaxFiles & MaxBytes,
	// DELETE releases reservation, and mid-flight close deletes orphaned file.
	_, dropSess := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/drop-sessions", adminTok, map[string]any{
		"max_files": 1,
		"max_bytes": 1024,
	})
	pin := dropSess["pin"].(string)
	_, info := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/drop/"+pin+"/info", "", nil)
	dropTok := info["drop_token"].(string)

	const concurrentCreates = 16
	var createdCount atomic.Int32
	var createdIDMu sync.Mutex
	var createdUploadID string
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < concurrentCreates; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			payload, _ := json.Marshal(map[string]any{
				"file_name":    "race.bin",
				"content_type": "application/octet-stream",
				"total_size":   512,
			})
			req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin+"/uploads", bytes.NewReader(payload))
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-GoShare-Drop-Token", dropTok)
			r, err := http.DefaultClient.Do(req)
			if err != nil {
				return
			}
			defer r.Body.Close()
			if r.StatusCode == http.StatusCreated {
				createdCount.Add(1)
				var out map[string]any
				_ = json.NewDecoder(r.Body).Decode(&out)
				createdIDMu.Lock()
				createdUploadID, _ = out["id"].(string)
				createdIDMu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if createdCount.Load() != 1 || createdUploadID == "" {
		t.Fatalf("expected strictly 1 concurrent chunked drop upload for MaxFiles=1, got %d (id=%q)", createdCount.Load(), createdUploadID)
	}

	// Abort via DELETE releases reservation so a new upload of size 600 can succeed!
	abortReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/drop/"+pin+"/uploads/"+createdUploadID, nil)
	abortReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	abortResp, err := http.DefaultClient.Do(abortReq)
	if err != nil || abortResp.StatusCode != http.StatusNoContent {
		t.Fatalf("abort drop upload failed: resp=%v err=%v", abortResp, err)
	}
	abortResp.Body.Close()

	// Create + chunk + complete 1 upload cleanly (consuming the full MaxFiles=1 slot).
	bodyBytes := bytes.Repeat([]byte("Q"), 600)
	initPayload, _ := json.Marshal(map[string]any{
		"file_name":    "valid.bin",
		"content_type": "application/octet-stream",
		"total_size":   len(bodyBytes),
	})
	initReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin+"/uploads", bytes.NewReader(initPayload))
	initReq.Header.Set("Content-Type", "application/json")
	initReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	initResp, err := http.DefaultClient.Do(initReq)
	if err != nil || initResp.StatusCode != http.StatusCreated {
		t.Fatalf("re-create after abort failed: resp=%v err=%v", initResp, err)
	}
	var upMeta map[string]any
	_ = json.NewDecoder(initResp.Body).Decode(&upMeta)
	initResp.Body.Close()
	upID := upMeta["id"].(string)

	patchReq, _ := http.NewRequest(http.MethodPatch, env.server.URL+"/api/v1/drop/"+pin+"/uploads/"+upID, bytes.NewReader(bodyBytes))
	patchReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	patchReq.Header.Set("Upload-Offset", "0")
	patchResp, err := http.DefaultClient.Do(patchReq)
	if err != nil || patchResp.StatusCode != http.StatusOK {
		t.Fatalf("PATCH drop chunk failed: resp=%v err=%v", patchResp, err)
	}
	patchResp.Body.Close()

	compReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin+"/uploads/"+upID+"/complete", nil)
	compReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	compResp, err := http.DefaultClient.Do(compReq)
	if err != nil || compResp.StatusCode != http.StatusCreated {
		t.Fatalf("complete drop upload failed: resp=%v err=%v", compResp, err)
	}
	compResp.Body.Close()

	// Next upload after completion must be rejected (MaxFiles=1 reached).
	extraReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin+"/uploads", bytes.NewReader(initPayload))
	extraReq.Header.Set("Content-Type", "application/json")
	extraReq.Header.Set("X-GoShare-Drop-Token", dropTok)
	extraResp, err := http.DefaultClient.Do(extraReq)
	if err != nil {
		t.Fatalf("extra drop upload err: %v", err)
	}
	extraResp.Body.Close()
	if extraResp.StatusCode == http.StatusCreated {
		t.Fatal("expected upload beyond MaxFiles=1 to be rejected")
	}

	// Finding #2 (MaxBytes across concurrent uploads): MaxFiles=5, MaxBytes=100 -> two 60-byte uploads only allow 1.
	_, byteDropSess := p1JSON(t, http.MethodPost, env.server.URL+"/api/v1/drop-sessions", adminTok, map[string]any{
		"max_files": 5,
		"max_bytes": 100,
	})
	bytePin := byteDropSess["pin"].(string)
	_, byteInfo := p1JSON(t, http.MethodGet, env.server.URL+"/api/v1/drop/"+bytePin+"/info", "", nil)
	byteDropTok := byteInfo["drop_token"].(string)
	sixtyPayload, _ := json.Marshal(map[string]any{
		"file_name":    "sixty.bin",
		"content_type": "application/octet-stream",
		"total_size":   60,
	})
	r1Req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+bytePin+"/uploads", bytes.NewReader(sixtyPayload))
	r1Req.Header.Set("Content-Type", "application/json")
	r1Req.Header.Set("X-GoShare-Drop-Token", byteDropTok)
	r1, err := http.DefaultClient.Do(r1Req)
	if err != nil || r1.StatusCode != http.StatusCreated {
		t.Fatalf("first 60-byte reservation failed: resp=%v err=%v", r1, err)
	}
	r1.Body.Close()
	r2Req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+bytePin+"/uploads", bytes.NewReader(sixtyPayload))
	r2Req.Header.Set("Content-Type", "application/json")
	r2Req.Header.Set("X-GoShare-Drop-Token", byteDropTok)
	r2, err := http.DefaultClient.Do(r2Req)
	if err != nil {
		t.Fatalf("second 60-byte reservation err: %v", err)
	}
	r2.Body.Close()
	if r2.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for second 60-byte reservation exceeding MaxBytes=100, got %d (Header=%s)", r2.StatusCode, strconv.Itoa(r2.StatusCode))
	}
}
