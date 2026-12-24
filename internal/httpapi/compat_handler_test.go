package httpapi_test

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/compat/localsend"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

type compatAPIEnv struct {
	server    *httptest.Server
	bridge    *localsend.Bridge
	fileSvc   *service.FileService
	authSvc   *service.AuthService
	broker    *events.Broker
	auditLog  *audit.Logger
	adminTok  string
	memberTok string
	adminID   string
	memberID  string
}

func newCompatAPIEnv(t *testing.T) *compatAPIEnv {
	t.Helper()
	mem := memory.NewStore()
	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	masterKey := bytes.Repeat([]byte{0x33}, 32)
	envelope, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("t"), 32), "go-share-compat-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	signer, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "sign.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}
	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), signer, "node-api")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	authSvc.SetRegistrationMode("open")
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)
	broker := events.NewBroker()
	t.Cleanup(broker.Close)

	bridge := localsend.NewBridge(t.Context(), localsend.BridgeConfig{
		Enabled:         false,
		BindAddr:        "127.0.0.1:0",
		DisableUDP:      true,
		Alias:           "Go-Share (API)",
		AutoAccept:      false,
		TargetFolder:    localsend.DefaultTargetFolder,
		ApprovalTimeout: 5 * time.Second,
	}, localsend.BridgeDeps{
		FileService: fileSvc,
		UserRepo:    mem.Users(),
		EventBroker: broker,
		AuditLog:    auditLog,
	})
	t.Cleanup(func() { _ = bridge.Close() })

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		ShareService:   shareSvc,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 10 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		EventBroker:    broker,
		LocalSend:      bridge,
		AuditLog:       auditLog,
		NodeName:       "API-Host",
	})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	// Register first user (admin) and second user (member).
	adminPair, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "admin@lan.local",
		Name:     "Admin",
		Password: "StrongPass123!",
	})
	if err != nil {
		t.Fatalf("register admin: %v", err)
	}
	memberPair, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "member@lan.local",
		Name:     "Member",
		Password: "StrongPass123!",
	})
	if err != nil {
		t.Fatalf("register member: %v", err)
	}

	return &compatAPIEnv{
		server:    ts,
		bridge:    bridge,
		fileSvc:   fileSvc,
		authSvc:   authSvc,
		broker:    broker,
		auditLog:  auditLog,
		adminTok:  adminPair.Tokens.AccessToken,
		memberTok: memberPair.Tokens.AccessToken,
		adminID:   adminPair.User.ID,
		memberID:  memberPair.User.ID,
	}
}

func doAuthedJSON(t *testing.T, method, url, token string, body any) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		raw, _ := json.Marshal(body)
		rdr = bytes.NewReader(raw)
	}
	req, err := http.NewRequest(method, url, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("HTTP %s %s: %v", method, url, err)
	}
	return resp
}

func TestCompatLocalSendAdminAPIAndRuntimeToggle(t *testing.T) {
	env := newCompatAPIEnv(t)

	// Non-admin member is rejected with 403 on GET/PATCH /api/v1/system/compat/localsend.
	resp := doAuthedJSON(t, http.MethodGet, env.server.URL+"/api/v1/system/compat/localsend", env.memberTok, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member GET compat/localsend, got %d", resp.StatusCode)
	}
	resp = doAuthedJSON(t, http.MethodPatch, env.server.URL+"/api/v1/system/compat/localsend", env.memberTok, map[string]any{"enabled": true})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member PATCH compat/localsend, got %d", resp.StatusCode)
	}

	// Admin GET returns disabled default state.
	resp = doAuthedJSON(t, http.MethodGet, env.server.URL+"/api/v1/system/compat/localsend", env.adminTok, nil)
	var st localsend.Status
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Enabled || st.Running || st.AutoAccept || st.PINEnabled || st.TargetFolder != "LocalSend Inbox" {
		t.Fatalf("unexpected initial status: code=%d st=%+v", resp.StatusCode, st)
	}

	// Admin PATCH toggles LocalSend ON + sets PIN + custom alias + folder at runtime.
	resp = doAuthedJSON(t, http.MethodPatch, env.server.URL+"/api/v1/system/compat/localsend", env.adminTok, map[string]any{
		"enabled":       true,
		"alias":         "Studio Vault",
		"pin":           "2468",
		"auto_accept":   true,
		"target_folder": "Incoming/Phones",
	})
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !st.Enabled || !st.Running || st.Alias != "Studio Vault" || !st.PINEnabled || !st.AutoAccept || st.TargetFolder != "Incoming/Phones" || len(st.Fingerprint) != 64 {
		t.Fatalf("unexpected enabled status: code=%d st=%+v", resp.StatusCode, st)
	}

	// Clear PIN while keeping bridge running.
	resp = doAuthedJSON(t, http.MethodPatch, env.server.URL+"/api/v1/system/compat/localsend", env.adminTok, map[string]any{
		"clear_pin": true,
	})
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.PINEnabled || !st.Running {
		t.Fatalf("expected PIN cleared while running: code=%d st=%+v", resp.StatusCode, st)
	}

	// Toggle OFF cleanly at runtime.
	resp = doAuthedJSON(t, http.MethodPatch, env.server.URL+"/api/v1/system/compat/localsend", env.adminTok, map[string]any{
		"enabled": false,
	})
	_ = json.NewDecoder(resp.Body).Decode(&st)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || st.Enabled || st.Running {
		t.Fatalf("expected disabled status: code=%d st=%+v", resp.StatusCode, st)
	}
}

func TestCompatLocalSendSessionDecisionAPI(t *testing.T) {
	env := newCompatAPIEnv(t)

	// Enable bridge with ask-first (auto_accept=false).
	resp := doAuthedJSON(t, http.MethodPatch, env.server.URL+"/api/v1/system/compat/localsend", env.adminTok, map[string]any{
		"enabled":     true,
		"auto_accept": false,
	})
	_ = resp.Body.Close()

	// Unknown session returns 404.
	resp = doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/compat/localsend/sessions/unknown-id/decision", env.adminTok, map[string]any{"accept": true})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for unknown session, got %d", resp.StatusCode)
	}

	// Trigger prepare-upload against the live LocalSend listener.
	sseCh, cancelSSE := env.broker.Subscribe(env.adminID)
	defer cancelSSE()

	lsClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, //nolint:gosec
		},
	}
	prepRaw, _ := json.Marshal(localsend.PrepareUploadRequest{
		Info:  localsend.Announcement{Alias: "iPhone 15", Version: "2.1"},
		Files: map[string]localsend.FileMetadata{"f1": {ID: "f1", FileName: "pic.jpg", Size: 12}},
	})
	prepCodeCh := make(chan int, 1)
	go func() {
		r, err := lsClient.Post("https://"+env.bridge.ListenAddrs()[0]+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(prepRaw))
		if err != nil {
			prepCodeCh <- -1
			return
		}
		_ = r.Body.Close()
		prepCodeCh <- r.StatusCode
	}()

	var sessID string
	select {
	case ev := <-sseCh:
		if ev.Type != events.TypeLocalSendIncoming {
			t.Fatalf("unexpected SSE event: %+v", ev)
		}
		sessID = ev.Data.(map[string]any)["session_id"].(string)
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for localsend.incoming")
	}

	// Non-admin member cannot decide session (403).
	resp = doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/compat/localsend/sessions/"+sessID+"/decision", env.memberTok, map[string]any{"accept": true})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member decision, got %d", resp.StatusCode)
	}

	// Admin accepts -> 200 { "status": "accepted" }.
	resp = doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/compat/localsend/sessions/"+sessID+"/decision", env.adminTok, map[string]any{"accept": true})
	var decBody map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&decBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || decBody["status"] != "accepted" {
		t.Fatalf("expected 200 accepted, got %d %+v", resp.StatusCode, decBody)
	}
	if code := <-prepCodeCh; code != http.StatusOK {
		t.Fatalf("expected prepare-upload 200 after accept, got %d", code)
	}

	// Second decision on same session -> 409 Conflict.
	resp = doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/compat/localsend/sessions/"+sessID+"/decision", env.adminTok, map[string]any{"accept": false})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on duplicate decision, got %d", resp.StatusCode)
	}
}

func TestNearbyIncludesLocalSendPeersAndOutboundSendEndpoint(t *testing.T) {
	env := newCompatAPIEnv(t)

	// Start a second LocalSend bridge simulating a nearby LocalSend phone/device with PIN "7777".
	remoteMem := memory.NewStore()
	remoteStore, _ := storage.NewLocalStorage(t.TempDir())
	remoteEnv, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x77}, 32), 1000)
	remoteFileSvc := service.NewFileService(remoteMem.Files(), remoteMem.Shares(), remoteStore, remoteEnv)
	remoteAdminID, _ := domain.NewUUID()
	_ = remoteMem.Users().Create(t.Context(), &domain.User{
		ID: remoteAdminID, Email: "phone@lan.local", PasswordHash: "h", Role: domain.RoleAdmin, CreatedAt: time.Now().UTC(),
	})
	remotePeerBridge := localsend.NewBridge(t.Context(), localsend.BridgeConfig{
		BindAddr:   "127.0.0.1:0",
		DisableUDP: true,
		Alias:      "Pixel 9",
		PIN:        "7777",
		AutoAccept: true,
	}, localsend.BridgeDeps{
		FileService: remoteFileSvc,
		UserRepo:    remoteMem.Users(),
	})
	if err := remotePeerBridge.Start(); err != nil {
		t.Fatalf("remotePeerBridge.Start: %v", err)
	}
	t.Cleanup(func() { _ = remotePeerBridge.Close() })

	// Enable our main server's LocalSend bridge and record the nearby Pixel 9 peer.
	resp := doAuthedJSON(t, http.MethodPatch, env.server.URL+"/api/v1/system/compat/localsend", env.adminTok, map[string]any{
		"enabled": true,
	})
	_ = resp.Body.Close()

	env.bridge.RecordPeer("127.0.0.1", localsend.Announcement{
		Alias:       "Pixel 9",
		Version:     "2.1",
		DeviceModel: "Google Pixel 9",
		DeviceType:  "mobile",
		Fingerprint: remotePeerBridge.Fingerprint(),
		Port:        remotePeerBridge.BoundPort(),
		Protocol:    "https",
	})

	// GET /api/v1/nearby MUST include Pixel 9 with kind="localsend_device", transport="lan", paired=false, online=true.
	nearbyResp := doAuthedJSON(t, http.MethodGet, env.server.URL+"/api/v1/nearby", env.adminTok, nil)
	var nearbyPayload struct {
		Devices []struct {
			ID        string `json:"id"`
			Kind      string `json:"kind"`
			Name      string `json:"name"`
			Platform  string `json:"platform"`
			OS        string `json:"os"`
			Paired    bool   `json:"paired"`
			Online    bool   `json:"online"`
			Transport string `json:"transport"`
			IP        string `json:"ip"`
		} `json:"devices"`
	}
	_ = json.NewDecoder(nearbyResp.Body).Decode(&nearbyPayload)
	_ = nearbyResp.Body.Close()
	if nearbyResp.StatusCode != http.StatusOK {
		t.Fatalf("GET /api/v1/nearby returned %d", nearbyResp.StatusCode)
	}
	found := false
	for _, d := range nearbyPayload.Devices {
		if d.Kind == "localsend_device" && d.ID == remotePeerBridge.Fingerprint() {
			found = true
			if d.Name != "Pixel 9" || d.Transport != "lan" || d.Paired || !d.Online || d.IP != "127.0.0.1" {
				t.Fatalf("unexpected localsend_device entry in /api/v1/nearby: %+v", d)
			}
		}
	}
	if !found {
		t.Fatalf("expected localsend_device in GET /api/v1/nearby, got %+v", nearbyPayload.Devices)
	}

	// POST /api/v1/nearby/scan also succeeds and preserves the LocalSend device.
	scanResp := doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/nearby/scan", env.adminTok, nil)
	_ = scanResp.Body.Close()
	if scanResp.StatusCode != http.StatusOK {
		t.Fatalf("POST /api/v1/nearby/scan returned %d", scanResp.StatusCode)
	}

	// Upload a managed-encrypted file to Admin's Vault.
	secretText := "Confidential Vault document beamed to Pixel 9 via LocalSend!"
	uploaded, err := env.fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:        env.adminID,
		FileName:       "design.txt",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader(secretText),
	})
	if err != nil {
		t.Fatalf("Upload to vault: %v", err)
	}

	// Non-owner (member) MUST get 403 when trying to send admin's file.
	resp = doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/compat/localsend/send", env.memberTok, map[string]any{
		"peer_id": remotePeerBridge.Fingerprint(),
		"file_id": uploaded.ID,
		"pin":     "7777",
	})
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for non-owner send, got %d", resp.StatusCode)
	}

	// Missing PIN against PIN-protected remote LocalSend peer returns 401 pin_required.
	resp = doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/compat/localsend/send", env.adminTok, map[string]any{
		"peer_id": remotePeerBridge.Fingerprint(),
		"file_id": uploaded.ID,
	})
	var errBody httpapi.ErrorBody
	_ = json.NewDecoder(resp.Body).Decode(&errBody)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized || errBody.Code != "pin_required" {
		t.Fatalf("expected 401 pin_required, got %d %+v", resp.StatusCode, errBody)
	}

	// Valid owner + PIN streams decrypted Vault file to Pixel 9 and returns 200 { "status": "sent" }!
	resp = doAuthedJSON(t, http.MethodPost, env.server.URL+"/api/v1/compat/localsend/send", env.adminTok, map[string]any{
		"peer_id": remotePeerBridge.Fingerprint(),
		"file_id": uploaded.ID,
		"pin":     "7777",
	})
	var sendRes map[string]string
	_ = json.NewDecoder(resp.Body).Decode(&sendRes)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || sendRes["status"] != "sent" {
		t.Fatalf("expected 200 sent, got %d %+v", resp.StatusCode, sendRes)
	}

	// Confirm remote LocalSend peer actually received and stored the exact file contents!
	remoteFiles, err := remoteFileSvc.List(t.Context(), domain.ListFilesFilter{OwnerID: remoteAdminID})
	if err != nil || len(remoteFiles.Items) != 1 || remoteFiles.Items[0].Name != "design.txt" {
		t.Fatalf("expected design.txt on remote LocalSend peer, got %+v err=%v", remoteFiles.Items, err)
	}
	dl, err := remoteFileSvc.Download(t.Context(), remoteAdminID, remoteFiles.Items[0].ID, "")
	if err != nil {
		t.Fatalf("download from remote peer: %v", err)
	}
	gotBytes, _ := io.ReadAll(dl.Reader)
	_ = dl.Reader.Close()
	if string(gotBytes) != secretText {
		t.Fatalf("received content mismatch: got %q, want %q", string(gotBytes), secretText)
	}
}
