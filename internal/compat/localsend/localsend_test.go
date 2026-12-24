package localsend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

type testFixture struct {
	mem        *memory.Store
	storageDir string
	fileSvc    *service.FileService
	broker     *events.Broker
	auditLog   *audit.Logger
	signer     crypto.Signer
	adminUser  *domain.User
	memberUser *domain.User
}

func newTestFixture(t *testing.T) *testFixture {
	t.Helper()
	mem := memory.NewStore()
	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	masterKey := bytes.Repeat([]byte{0x5A}, 32)
	envelope, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	broker := events.NewBroker()
	t.Cleanup(broker.Close)

	signer, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "sign.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}
	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), signer, "node-test")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	adminID, _ := domain.NewUUID()
	adminUser := &domain.User{
		ID:           adminID,
		Email:        "admin@lan.local",
		PasswordHash: "hash",
		Role:         domain.RoleAdmin,
		CreatedAt:    time.Now().UTC().Add(-time.Hour),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := mem.Users().Create(t.Context(), adminUser); err != nil {
		t.Fatalf("create admin: %v", err)
	}

	memberID, _ := domain.NewUUID()
	memberUser := &domain.User{
		ID:           memberID,
		Email:        "member@lan.local",
		PasswordHash: "hash",
		Role:         domain.RoleMember,
		CreatedAt:    time.Now().UTC(),
		UpdatedAt:    time.Now().UTC(),
	}
	if err := mem.Users().Create(t.Context(), memberUser); err != nil {
		t.Fatalf("create member: %v", err)
	}

	return &testFixture{
		mem:        mem,
		storageDir: storageDir,
		fileSvc:    fileSvc,
		broker:     broker,
		auditLog:   auditLog,
		signer:     signer,
		adminUser:  adminUser,
		memberUser: memberUser,
	}
}

func newTestBridge(t *testing.T, fx *testFixture, cfg BridgeConfig) *Bridge {
	t.Helper()
	if cfg.BindAddr == "" {
		cfg.BindAddr = "127.0.0.1:0"
	}
	cfg.DisableUDP = true
	b := NewBridge(t.Context(), cfg, BridgeDeps{
		FileService: fx.fileSvc,
		UserRepo:    fx.mem.Users(),
		EventBroker: fx.broker,
		AuditLog:    fx.auditLog,
	})
	if err := b.Start(); err != nil {
		t.Fatalf("bridge.Start: %v", err)
	}
	t.Cleanup(func() { _ = b.Close() })
	return b
}

func insecurePinnedClient(fp string) *http.Client {
	return newPeerHTTPClient("https", fp)
}

func TestEphemeralTLS13AndInfoRegister(t *testing.T) {
	fx := newTestFixture(t)
	b := newTestBridge(t, fx, BridgeConfig{
		Alias:      "Go-Share (Lab)",
		AutoAccept: true,
	})

	fp := b.Fingerprint()
	if len(fp) != 64 {
		t.Fatalf("expected 64-char SHA-256 hex fingerprint, got %q (len=%d)", fp, len(fp))
	}

	baseURL := "https://" + b.ListenAddrs()[0]
	client := insecurePinnedClient(fp)

	resp, err := client.Get(baseURL + "/api/localsend/v2/info")
	if err != nil {
		t.Fatalf("GET /info failed: %v", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200, got %d", resp.StatusCode)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection, got %+v", resp.TLS)
	}
	// Verify reported fingerprint matches actual leaf certificate SHA-256.
	leafSum := sha256.Sum256(resp.TLS.PeerCertificates[0].Raw)
	if hex.EncodeToString(leafSum[:]) != fp {
		t.Fatalf("leaf cert SHA-256 mismatch: %s vs %s", hex.EncodeToString(leafSum[:]), fp)
	}

	var info Announcement
	if err := json.NewDecoder(resp.Body).Decode(&info); err != nil {
		t.Fatalf("decode /info: %v", err)
	}
	if info.Alias != "Go-Share (Lab)" || info.Version != "2.1" || info.DeviceModel != "Go-Share Vault" || info.DeviceType != "server" || info.Protocol != "https" || info.Download {
		t.Fatalf("unexpected /info announcement: %+v", info)
	}
	if info.Fingerprint != fp || info.Port != b.BoundPort() {
		t.Fatalf("unexpected fingerprint/port: %+v", info)
	}

	// POST /register records the calling peer and emits localsend.peers_updated.
	sseCh, cancelSSE := fx.broker.Subscribe(fx.adminUser.ID)
	defer cancelSSE()

	peerAnn := Announcement{
		Alias:       "Pixel 9",
		Version:     "2.1",
		DeviceModel: "Pixel 9 Pro",
		DeviceType:  "mobile",
		Fingerprint: strings.Repeat("a", 64),
		Port:        53317,
		Protocol:    "https",
	}
	regBody, _ := json.Marshal(peerAnn)
	regResp, err := client.Post(baseURL+"/api/localsend/v2/register", "application/json", bytes.NewReader(regBody))
	if err != nil {
		t.Fatalf("POST /register: %v", err)
	}
	_ = regResp.Body.Close()
	if regResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from /register, got %d", regResp.StatusCode)
	}

	peers := b.ListPeers()
	if len(peers) != 1 || peers[0].Alias != "Pixel 9" || peers[0].IP != "127.0.0.1" {
		t.Fatalf("expected recorded peer Pixel 9, got %+v", peers)
	}

	select {
	case ev := <-sseCh:
		if ev.Type != events.TypeLocalSendPeersUpdated {
			t.Fatalf("expected %s event, got %+v", events.TypeLocalSendPeersUpdated, ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for localsend.peers_updated SSE event")
	}
}

func waitForEvent(t *testing.T, ch <-chan events.Event, wantType string) events.Event {
	t.Helper()
	deadline := time.After(2 * time.Second)
	for {
		select {
		case ev := <-ch:
			if ev.Type == wantType {
				return ev
			}
		case <-deadline:
			t.Fatalf("timed out waiting for SSE event %q", wantType)
		}
	}
}

func TestFullPrepareUploadEncryptedGSHRv2AndAuditLog(t *testing.T) {
	fx := newTestFixture(t)
	b := newTestBridge(t, fx, BridgeConfig{
		Alias:        "Go-Share (Studio)",
		AutoAccept:   true,
		TargetFolder: "LocalSend Inbox",
	})

	sseCh, cancelSSE := fx.broker.Subscribe(fx.adminUser.ID)
	defer cancelSSE()

	baseURL := "https://" + b.ListenAddrs()[0]
	client := insecurePinnedClient(b.Fingerprint())

	payload := []byte("Top secret camera raw photo payload for LocalSend -> GSHR v2 vault encryption!")
	prepReq := PrepareUploadRequest{
		Info: Announcement{
			Alias:       "iPhone 16 Pro",
			Version:     "2.1",
			DeviceModel: "iPhone",
			DeviceType:  "mobile",
			Fingerprint: strings.Repeat("b", 64),
			Port:        53317,
			Protocol:    "https",
		},
		Files: map[string]FileMetadata{
			"f1": {
				ID:       "f1",
				FileName: "../../../evil/dir/vacation\r\n.jpg",
				Size:     int64(len(payload)),
				FileType: "image/jpeg",
			},
		},
	}
	rawPrep, _ := json.Marshal(prepReq)
	resp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(rawPrep))
	if err != nil {
		t.Fatalf("prepare-upload: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		t.Fatalf("expected 200 from prepare-upload, got %d: %s", resp.StatusCode, string(body))
	}
	var prepared PrepareUploadResponse
	if err := json.NewDecoder(resp.Body).Decode(&prepared); err != nil {
		t.Fatalf("decode prepare response: %v", err)
	}
	if prepared.SessionID == "" || prepared.Files["f1"] == "" {
		t.Fatalf("missing sessionId or token: %+v", prepared)
	}

	// Verify SSE localsend.incoming received with sanitized filename.
	incEv := waitForEvent(t, sseCh, events.TypeLocalSendIncoming)
	if incData, ok := incEv.Data.(map[string]any); !ok || incData["sender_alias"] != "iPhone 16 Pro" || incData["requires_approval"] != false {
		t.Fatalf("unexpected localsend.incoming payload: %+v", incEv.Data)
	}

	// Upload file with issued token.
	uploadURL := baseURL + "/api/localsend/v2/upload?sessionId=" + prepared.SessionID + "&fileId=f1&token=" + prepared.Files["f1"]
	upResp, err := client.Post(uploadURL, "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from upload, got %d", upResp.StatusCode)
	}

	// Replaying the same single-use upload token MUST return 403!
	replayResp, err := client.Post(uploadURL, "application/octet-stream", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("replay upload: %v", err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on replayed single-use upload token, got %d", replayResp.StatusCode)
	}

	// Verify SSE localsend.completed emitted.
	compEv := waitForEvent(t, sseCh, events.TypeLocalSendCompleted)
	data, _ := compEv.Data.(map[string]any)
	if data["folder_path"] != "LocalSend Inbox" || data["file_count"] != 1 || data["sender_alias"] != "iPhone 16 Pro" {
		t.Fatalf("unexpected localsend.completed payload: %+v", data)
	}

	// Verify file in Vault: sanitized filename, folder, managed encryption, SHA-384, and raw disk blob is GSHR v2!
	files, err := fx.fileSvc.List(t.Context(), domain.ListFilesFilter{OwnerID: fx.adminUser.ID})
	if err != nil {
		t.Fatalf("List files: %v", err)
	}
	if len(files.Items) != 1 {
		t.Fatalf("expected 1 file in vault, got %d", len(files.Items))
	}
	stored := files.Items[0]
	if stored.Name != "vacation.jpg" {
		t.Fatalf("expected sanitized filename vacation.jpg, got %q", stored.Name)
	}
	if stored.FolderPath != "LocalSend Inbox" {
		t.Fatalf("expected folder 'LocalSend Inbox', got %q", stored.FolderPath)
	}
	if stored.EncryptionMode != domain.EncryptionManaged {
		t.Fatalf("expected managed encryption, got %q", stored.EncryptionMode)
	}
	if len(stored.SHA384) != 96 {
		t.Fatalf("expected 96-char SHA-384 digest, got %q", stored.SHA384)
	}

	// Inspect raw blob on disk: MUST start with GSHR v2 magic ("GSHR\x02") and NOT contain plaintext!
	rawDiskPath := filepath.Join(fx.storageDir, filepath.FromSlash(stored.StorageKey))
	rawBlob, err := os.ReadFile(rawDiskPath)
	if err != nil {
		t.Fatalf("read raw encrypted blob %s: %v", rawDiskPath, err)
	}
	if len(rawBlob) < 5 || string(rawBlob[:4]) != "GSHR" || rawBlob[4] != 2 {
		t.Fatalf("expected GSHR v2 encrypted magic header on disk, got %x", rawBlob[:min(8, len(rawBlob))])
	}
	if bytes.Contains(rawBlob, []byte("Top secret camera raw")) {
		t.Fatal("raw storage blob on disk contains plaintext!")
	}

	// Decrypt via FileService.Download and verify exact round-trip plaintext.
	dl, err := fx.fileSvc.Download(t.Context(), fx.adminUser.ID, stored.ID, "")
	if err != nil {
		t.Fatalf("Download decrypted file: %v", err)
	}
	decrypted, _ := io.ReadAll(dl.Reader)
	_ = dl.Reader.Close()
	if !bytes.Equal(decrypted, payload) {
		t.Fatalf("decrypted content mismatch: got %q", string(decrypted))
	}

	// Verify ML-DSA-87 signed audit log entry recorded and passes cryptographic verification.
	entries, total := fx.auditLog.ListRecent(10, 0)
	if total < 1 || entries[0].Action != "localsend_receive" || entries[0].TargetID != stored.ID {
		t.Fatalf("expected localsend_receive audit entry, got %+v", entries)
	}
	report, err := audit.VerifyFile(fx.auditLog.Path(), func(string) ([]byte, error) {
		return fx.signer.PublicKeyBytes(), nil
	})
	if err != nil || report.VerifiedCount < 1 {
		t.Fatalf("ML-DSA-87 audit verification failed: err=%v report=%+v", err, report)
	}
}

func TestPINVerificationRateLimitAndWrongUploadToken(t *testing.T) {
	fx := newTestFixture(t)
	b := newTestBridge(t, fx, BridgeConfig{
		Alias:      "Go-Share PIN",
		PIN:        "987654",
		AutoAccept: true,
	})

	baseURL := "https://" + b.ListenAddrs()[0]
	client := insecurePinnedClient(b.Fingerprint())

	reqBody, _ := json.Marshal(PrepareUploadRequest{
		Info: Announcement{Alias: "Sender", Version: "2.1"},
		Files: map[string]FileMetadata{
			"f1": {ID: "f1", FileName: "doc.txt", Size: 5, FileType: "text/plain"},
		},
	})

	// 10 wrong PIN attempts return 401; 11th returns 429 Too Many Requests!
	for i := 0; i < 10; i++ {
		resp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload?pin=000000", "application/json", bytes.NewReader(reqBody))
		if err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: expected 401, got %d", i, resp.StatusCode)
		}
	}
	rateResp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload?pin=987654", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("11th attempt: %v", err)
	}
	_ = rateResp.Body.Close()
	if rateResp.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after 10 PIN failures/min, got %d", rateResp.StatusCode)
	}

	// Advance clock by 61s -> rate limit window clears and valid PIN succeeds.
	b.now = func() time.Time { return time.Now().Add(61 * time.Second) }
	okResp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload?pin=987654", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		t.Fatalf("valid PIN after window: %v", err)
	}
	defer okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid PIN, got %d", okResp.StatusCode)
	}
	var prep PrepareUploadResponse
	_ = json.NewDecoder(okResp.Body).Decode(&prep)

	// Wrong token returns 403.
	badTokResp, err := client.Post(
		baseURL+"/api/localsend/v2/upload?sessionId="+prep.SessionID+"&fileId=f1&token=wrongtoken",
		"application/octet-stream",
		strings.NewReader("hello"),
	)
	if err != nil {
		t.Fatalf("wrong token upload: %v", err)
	}
	_ = badTokResp.Body.Close()
	if badTokResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for wrong upload token, got %d", badTokResp.StatusCode)
	}
}

func TestAskFirstAcceptDeclineTimeoutAnd409AlreadyResolved(t *testing.T) {
	fx := newTestFixture(t)
	b := newTestBridge(t, fx, BridgeConfig{
		Alias:           "Go-Share AskFirst",
		AutoAccept:      false,
		ApprovalTimeout: 400 * time.Millisecond,
	})

	baseURL := "https://" + b.ListenAddrs()[0]
	client := insecurePinnedClient(b.Fingerprint())

	adminCh, cancelAdmin := fx.broker.Subscribe(fx.adminUser.ID)
	defer cancelAdmin()
	memberCh, cancelMember := fx.broker.Subscribe(fx.memberUser.ID)
	defer cancelMember()

	makeReq := func() []byte {
		raw, _ := json.Marshal(PrepareUploadRequest{
			Info: Announcement{Alias: "iPad Air", Version: "2.1", DeviceModel: "iPad"},
			Files: map[string]FileMetadata{
				"f1": {ID: "f1", FileName: "sketch.png", Size: 4, FileType: "image/png"},
			},
		})
		return raw
	}

	// 1. Accept flow
	acceptStatusCh := make(chan int, 1)
	go func() {
		resp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(makeReq()))
		if err != nil {
			acceptStatusCh <- -1
			return
		}
		_ = resp.Body.Close()
		acceptStatusCh <- resp.StatusCode
	}()

	var acceptedSessID string
	select {
	case ev := <-adminCh:
		if ev.Type != events.TypeLocalSendIncoming {
			t.Fatalf("expected localsend.incoming, got %+v", ev)
		}
		data := ev.Data.(map[string]any)
		if data["requires_approval"] != true {
			t.Fatalf("expected requires_approval=true, got %+v", data)
		}
		acceptedSessID = data["session_id"].(string)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for admin localsend.incoming")
	}

	// Non-admin member MUST NOT receive localsend.incoming approval prompt.
	select {
	case ev := <-memberCh:
		t.Fatalf("non-admin member should not receive localsend.incoming: %+v", ev)
	default:
	}

	dec, err := b.DecideSession(acceptedSessID, true)
	if err != nil || dec != "accepted" {
		t.Fatalf("DecideSession accept failed: dec=%q err=%v", dec, err)
	}
	// Second decision on same session MUST return ErrSessionAlreadyResolved (409).
	if _, err := b.DecideSession(acceptedSessID, false); !errors.Is(err, ErrSessionAlreadyResolved) {
		t.Fatalf("expected ErrSessionAlreadyResolved on duplicate decision, got %v", err)
	}
	if code := <-acceptStatusCh; code != http.StatusOK {
		t.Fatalf("expected 200 after accept, got %d", code)
	}

	// 2. Decline flow
	declineStatusCh := make(chan int, 1)
	go func() {
		resp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(makeReq()))
		if err != nil {
			declineStatusCh <- -1
			return
		}
		_ = resp.Body.Close()
		declineStatusCh <- resp.StatusCode
	}()

	var declinedSessID string
	select {
	case ev := <-adminCh:
		declinedSessID = ev.Data.(map[string]any)["session_id"].(string)
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for second localsend.incoming")
	}
	dec, err = b.DecideSession(declinedSessID, false)
	if err != nil || dec != "declined" {
		t.Fatalf("DecideSession decline failed: dec=%q err=%v", dec, err)
	}
	if code := <-declineStatusCh; code != http.StatusForbidden {
		t.Fatalf("expected 403 after decline, got %d", code)
	}
	// Calling DecideSession after decline MUST return ErrSessionAlreadyResolved (409).
	if _, err := b.DecideSession(declinedSessID, true); !errors.Is(err, ErrSessionAlreadyResolved) {
		t.Fatalf("expected ErrSessionAlreadyResolved after decline, got %v", err)
	}

	// 3. Timeout flow (400ms approval timeout -> 403)
	toResp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(makeReq()))
	if err != nil {
		t.Fatalf("timeout prepare-upload: %v", err)
	}
	_ = toResp.Body.Close()
	if toResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on approval timeout, got %d", toResp.StatusCode)
	}
}

func TestPureLANEnforcementRejectsCGNATAndPublicEvenWithSpoofedXFF(t *testing.T) {
	fx := newTestFixture(t)
	b := NewBridge(t.Context(), BridgeConfig{DisableUDP: true}, BridgeDeps{
		FileService: fx.fileSvc,
		UserRepo:    fx.mem.Users(),
	})

	h := b.pureLANMiddleware(http.HandlerFunc(b.handleInfo))

	cases := []struct {
		remoteAddr string
		wantStatus int
	}{
		{"192.168.1.42:54321", http.StatusOK},
		{"10.0.0.5:54321", http.StatusOK},
		{"127.0.0.1:54321", http.StatusOK},
		{"100.64.0.10:54321", http.StatusForbidden},  // CGNAT/Tailscale MUST be blocked on LocalSend!
		{"203.0.113.5:54321", http.StatusForbidden},  // Public internet MUST be blocked!
	}
	for _, tc := range cases {
		req := httptest.NewRequest(http.MethodGet, "/api/localsend/v2/info", nil)
		req.RemoteAddr = tc.remoteAddr
		req.Header.Set("X-Forwarded-For", "127.0.0.1") // Spoofed XFF MUST be ignored!
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != tc.wantStatus {
			t.Fatalf("remoteAddr=%s: got %d, want %d", tc.remoteAddr, rec.Code, tc.wantStatus)
		}
	}
}

func TestLimitsSizeCapQuotaFileCountAndCancel(t *testing.T) {
	fx := newTestFixture(t)
	fx.fileSvc.SetQuotas(2048, 0) // 2 KiB user quota
	b := newTestBridge(t, fx, BridgeConfig{
		AutoAccept:     true,
		MaxUploadBytes: 1024, // 1 KiB max upload
	})
	baseURL := "https://" + b.ListenAddrs()[0]
	client := insecurePinnedClient(b.Fingerprint())

	// 1. >500 files rejected
	many := make(map[string]FileMetadata, MaxFilesPerSession+1)
	for i := 0; i <= MaxFilesPerSession; i++ {
		id := "f" + string(rune('a'+i%26)) + string(rune('0'+i/26))
		many[id] = FileMetadata{ID: id, FileName: "x.txt", Size: 1}
	}
	rawMany, _ := json.Marshal(PrepareUploadRequest{Info: Announcement{Alias: "Spam"}, Files: many})
	resp, err := client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(rawMany))
	if err != nil {
		t.Fatalf("many files: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >500 files, got %d", resp.StatusCode)
	}

	// 2. Single file exceeding MAX_UPLOAD_BYTES -> 413
	rawBig, _ := json.Marshal(PrepareUploadRequest{
		Info:  Announcement{Alias: "Big"},
		Files: map[string]FileMetadata{"f1": {ID: "f1", FileName: "big.bin", Size: 2048}},
	})
	resp, _ = client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(rawBig))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 for >MAX_UPLOAD_BYTES, got %d", resp.StatusCode)
	}

	// 3. Multiple small files exceeding 2 KiB user quota -> 507
	rawQuota, _ := json.Marshal(PrepareUploadRequest{
		Info: Announcement{Alias: "Quota"},
		Files: map[string]FileMetadata{
			"f1": {ID: "f1", FileName: "a.bin", Size: 900},
			"f2": {ID: "f2", FileName: "b.bin", Size: 900},
			"f3": {ID: "f3", FileName: "c.bin", Size: 900},
		},
	})
	resp, _ = client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(rawQuota))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 for quota exceeded, got %d", resp.StatusCode)
	}

	// 4. Upload body exceeding declared size (+ 4 KiB) / MaxUploadBytes -> 413
	rawDecl, _ := json.Marshal(PrepareUploadRequest{
		Info:  Announcement{Alias: "Liar"},
		Files: map[string]FileMetadata{"f1": {ID: "f1", FileName: "tiny.bin", Size: 10}},
	})
	resp, _ = client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(rawDecl))
	var prep PrepareUploadResponse
	_ = json.NewDecoder(resp.Body).Decode(&prep)
	_ = resp.Body.Close()

	oversized := bytes.Repeat([]byte("A"), 8192)
	upResp, _ := client.Post(baseURL+"/api/localsend/v2/upload?sessionId="+prep.SessionID+"&fileId=f1&token="+prep.Files["f1"], "application/octet-stream", bytes.NewReader(oversized))
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusRequestEntityTooLarge {
		t.Fatalf("expected 413 when upload exceeds declared size limit, got %d", upResp.StatusCode)
	}

	// 5. Cancel session invalidates further uploads (403)
	resp, _ = client.Post(baseURL+"/api/localsend/v2/prepare-upload", "application/json", bytes.NewReader(rawDecl))
	var prep2 PrepareUploadResponse
	_ = json.NewDecoder(resp.Body).Decode(&prep2)
	_ = resp.Body.Close()

	cancelResp, err := client.Post(baseURL+"/api/localsend/v2/cancel?sessionId="+prep2.SessionID, "application/json", nil)
	if err != nil {
		t.Fatalf("cancel: %v", err)
	}
	_ = cancelResp.Body.Close()
	if cancelResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 from cancel, got %d", cancelResp.StatusCode)
	}
	afterCancel, _ := client.Post(baseURL+"/api/localsend/v2/upload?sessionId="+prep2.SessionID+"&fileId=f1&token="+prep2.Files["f1"], "application/octet-stream", strings.NewReader("1234567890"))
	_ = afterCancel.Body.Close()
	if afterCancel.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on upload after cancel, got %d", afterCancel.StatusCode)
	}
}

func TestRuntimeToggleOnOffNoGoroutineOrSocketLeak(t *testing.T) {
	fx := newTestFixture(t)
	// Pick a free ephemeral port, release it, then toggle bridge ON/OFF on that fixed port 3 times.
	probeLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("probe port: %v", err)
	}
	fixedAddr := probeLn.Addr().String()
	fixedPort := probeLn.Addr().(*net.TCPAddr).Port
	_ = probeLn.Close()

	b := NewBridge(t.Context(), BridgeConfig{
		Enabled:    false,
		Port:       fixedPort,
		BindAddr:   fixedAddr,
		DisableUDP: true,
		Alias:      "Toggle Test",
	}, BridgeDeps{
		FileService: fx.fileSvc,
		UserRepo:    fx.mem.Users(),
		EventBroker: fx.broker,
	})

	// Initially disabled: ZERO sockets bound!
	if b.IsRunning() {
		t.Fatal("bridge must not run before Start/Enable")
	}
	if conn, dialErr := net.DialTimeout("tcp", fixedAddr, 100*time.Millisecond); dialErr == nil {
		_ = conn.Close()
		t.Fatal("disabled bridge unexpectedly opened a socket")
	}

	runtime.GC()
	time.Sleep(20 * time.Millisecond)
	baseGoroutines := runtime.NumGoroutine()

	tr := true
	fl := false
	for i := 0; i < 3; i++ {
		st, err := b.UpdateConfig(ConfigUpdate{Enabled: &tr})
		if err != nil || !st.Running || !st.Enabled {
			t.Fatalf("cycle %d enable failed: st=%+v err=%v", i, st, err)
		}
		// Verify listener is reachable.
		client := insecurePinnedClient(st.Fingerprint)
		resp, err := client.Get("https://" + fixedAddr + "/api/localsend/v2/info")
		if err != nil {
			t.Fatalf("cycle %d GET /info failed: %v", i, err)
		}
		_ = resp.Body.Close()
		client.CloseIdleConnections()

		st, err = b.UpdateConfig(ConfigUpdate{Enabled: &fl})
		if err != nil || st.Running || st.Enabled {
			t.Fatalf("cycle %d disable failed: st=%+v err=%v", i, st, err)
		}
		// Verify port is cleanly closed immediately after Stop!
		ln, bindErr := net.Listen("tcp", fixedAddr)
		if bindErr != nil {
			t.Fatalf("cycle %d socket leaked after Stop: %v", i, bindErr)
		}
		_ = ln.Close()
	}

	// Wait briefly for HTTP idle/shutdown goroutines to settle and verify no leak.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		runtime.GC()
		if runtime.NumGoroutine() <= baseGoroutines+4 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if got := runtime.NumGoroutine(); got > baseGoroutines+4 {
		t.Fatalf("goroutine leak detected after runtime ON/OFF cycles: base=%d now=%d", baseGoroutines, got)
	}
}

func TestOutboundSendFileWithFingerprintPinning(t *testing.T) {
	fx := newTestFixture(t)
	receiver := newTestBridge(t, fx, BridgeConfig{
		Alias:      "Receiver Vault",
		AutoAccept: true,
		PIN:        "4321",
	})

	peer := DiscoveredPeer{
		ID:          receiver.Fingerprint(),
		Alias:       "Receiver Vault",
		Version:     "2.1",
		Fingerprint: receiver.Fingerprint(),
		IP:          "127.0.0.1",
		Port:        receiver.BoundPort(),
		Protocol:    "https",
	}

	content := []byte("Outbound LocalSend stream from Go-Share Vault!")
	meta := FileMetadata{
		ID:       "out-1",
		FileName: "report.pdf",
		Size:     int64(len(content)),
		FileType: "application/pdf",
	}

	// 1. Wrong fingerprint MUST fail with ErrFingerprintMismatch!
	badFPPeer := peer
	badFPPeer.Fingerprint = strings.Repeat("f", 64)
	if err := SendFile(t.Context(), badFPPeer, meta, bytes.NewReader(content), "4321"); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("expected ErrFingerprintMismatch, got %v", err)
	}

	// 2. Non-LAN peer IP MUST fail with ErrNonLANPeer!
	publicPeer := peer
	publicPeer.IP = "203.0.113.99"
	if err := SendFile(t.Context(), publicPeer, meta, bytes.NewReader(content), "4321"); !errors.Is(err, ErrNonLANPeer) {
		t.Fatalf("expected ErrNonLANPeer for public IP, got %v", err)
	}
	cgnatPeer := peer
	cgnatPeer.IP = "100.64.0.10"
	if err := SendFile(t.Context(), cgnatPeer, meta, bytes.NewReader(content), "4321"); !errors.Is(err, ErrNonLANPeer) {
		t.Fatalf("expected ErrNonLANPeer for CGNAT IP, got %v", err)
	}

	// 3. Missing/wrong PIN returns ErrPINRequired (401)!
	if err := SendFile(t.Context(), peer, meta, bytes.NewReader(content), "0000"); !errors.Is(err, ErrPINRequired) {
		t.Fatalf("expected ErrPINRequired, got %v", err)
	}

	// 4. Matching fingerprint + valid PIN succeeds end-to-end!
	if err := SendFile(t.Context(), peer, meta, bytes.NewReader(content), "4321"); err != nil {
		t.Fatalf("SendFile with valid PIN & pinned fingerprint failed: %v", err)
	}

	files, err := fx.fileSvc.List(t.Context(), domain.ListFilesFilter{OwnerID: fx.adminUser.ID})
	if err != nil || len(files.Items) != 1 || files.Items[0].Name != "report.pdf" {
		t.Fatalf("expected report.pdf received in vault, got %+v err=%v", files.Items, err)
	}
}

// fakePacketConn simulates a UDP multicast socket for deterministic Discovery tests.
type fakePacketConn struct {
	mu      sync.Mutex
	inCh    chan fakePacket
	sent    [][]byte
	closed  bool
	closeCh chan struct{}
}

type fakePacket struct {
	data []byte
	src  net.Addr
}

func newFakePacketConn() *fakePacketConn {
	return &fakePacketConn{
		inCh:    make(chan fakePacket, 16),
		closeCh: make(chan struct{}),
	}
}

func (f *fakePacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case <-f.closeCh:
		return 0, nil, net.ErrClosed
	case pkt := <-f.inCh:
		n := copy(p, pkt.data)
		return n, pkt.src, nil
	}
}

func (f *fakePacketConn) WriteTo(p []byte, _ net.Addr) (int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.closed {
		return 0, net.ErrClosed
	}
	cp := append([]byte(nil), p...)
	f.sent = append(f.sent, cp)
	return len(p), nil
}

func (f *fakePacketConn) Close() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.closeCh)
	}
	return nil
}

func (f *fakePacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53317} }
func (f *fakePacketConn) SetDeadline(time.Time) error        { return nil }
func (f *fakePacketConn) SetReadDeadline(time.Time) error    { return nil }
func (f *fakePacketConn) SetWriteDeadline(time.Time) error   { return nil }
func (f *fakePacketConn) sentCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.sent)
}
func (f *fakePacketConn) sentSnapshot() [][]byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([][]byte, len(f.sent))
	copy(out, f.sent)
	return out
}

func TestUDPMulticastDiscoveryAnnounceRespondExpiryAndLANFilter(t *testing.T) {
	fakeConn := newFakePacketConn()
	selfFP := strings.Repeat("1", 64)
	var peerUpdates []int
	var mu sync.Mutex

	disc, err := newDiscovery(discoveryOptions{
		MulticastAddr: DefaultMulticastAddr,
		Port:          DefaultPort,
		PeerTTL:       50 * time.Millisecond,
		SelfProvider: func(announce bool) Announcement {
			return Announcement{
				Alias:       "Go-Share (Desk)",
				Version:     ProtocolVersion,
				DeviceModel: DefaultDeviceModel,
				DeviceType:  DefaultDeviceType,
				Fingerprint: selfFP,
				Port:        DefaultPort,
				Protocol:    "https",
				Download:    false,
				Announce:    announce,
			}
		},
		OnPeersChanged: func(count int) {
			mu.Lock()
			peerUpdates = append(peerUpdates, count)
			mu.Unlock()
		},
		InjectedConn:   fakeConn,
		InjectedTarget: &net.UDPAddr{IP: net.IPv4(224, 0, 0, 167), Port: DefaultPort},
	})
	if err != nil {
		t.Fatalf("newDiscovery: %v", err)
	}
	if err := disc.Start(t.Context()); err != nil {
		t.Fatalf("disc.Start: %v", err)
	}
	t.Cleanup(func() { _ = disc.Close() })

	// Wait for initial startup announcement (announce: true).
	deadline := time.Now().Add(time.Second)
	for fakeConn.sentCount() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if fakeConn.sentCount() == 0 {
		t.Fatal("expected initial multicast announcement")
	}
	var firstAnn Announcement
	if err := json.Unmarshal(fakeConn.sentSnapshot()[0], &firstAnn); err != nil {
		t.Fatalf("unmarshal startup announce: %v", err)
	}
	if !firstAnn.Announce || firstAnn.Version != "2.1" || firstAnn.DeviceModel != "Go-Share Vault" || firstAnn.DeviceType != "server" {
		t.Fatalf("unexpected startup multicast announcement: %+v", firstAnn)
	}

	// Non-LAN packet (CGNAT / public) MUST be ignored!
	cgnatPkt, _ := json.Marshal(Announcement{Alias: "Overlay", Fingerprint: strings.Repeat("c", 64), Port: 53317, Announce: true})
	fakeConn.inCh <- fakePacket{data: cgnatPkt, src: &net.UDPAddr{IP: net.IPv4(100, 64, 0, 5), Port: 53317}}
	// Self packet MUST be ignored!
	selfPkt, _ := json.Marshal(Announcement{Alias: "Go-Share (Desk)", Fingerprint: selfFP, Port: 53317, Announce: true})
	fakeConn.inCh <- fakePacket{data: selfPkt, src: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 53317}}

	// Valid pure-LAN peer announcement with announce:true -> recorded AND triggers announce:false reply!
	beforeReply := fakeConn.sentCount()
	peerPkt, _ := json.Marshal(Announcement{
		Alias:       "Samsung S25",
		Version:     "2.1",
		DeviceModel: "Galaxy S25",
		DeviceType:  "mobile",
		Fingerprint: strings.Repeat("d", 64),
		Port:        53317,
		Protocol:    "https",
		Announce:    true,
	})
	fakeConn.inCh <- fakePacket{data: peerPkt, src: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 77), Port: 53317}}

	deadline = time.Now().Add(time.Second)
	for disc.Count() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	peers := disc.ListPeers()
	if len(peers) != 1 || peers[0].Alias != "Samsung S25" || peers[0].IP != "192.168.1.77" {
		t.Fatalf("expected Samsung S25 peer, got %+v", peers)
	}

	// Confirm announce:false reply was sent.
	deadline = time.Now().Add(time.Second)
	for fakeConn.sentCount() <= beforeReply && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	sent := fakeConn.sentSnapshot()
	var replyAnn Announcement
	_ = json.Unmarshal(sent[len(sent)-1], &replyAnn)
	if replyAnn.Announce {
		t.Fatalf("expected multicast reply to have announce=false, got %+v", replyAnn)
	}

	// TriggerScan broadcasts announce:true.
	beforeScan := fakeConn.sentCount()
	disc.TriggerScan(t.Context())
	if fakeConn.sentCount() <= beforeScan {
		t.Fatal("expected TriggerScan to broadcast announcement")
	}

	// After PeerTTL (50ms), SweepExpired removes the peer.
	time.Sleep(70 * time.Millisecond)
	if removed := disc.SweepExpired(); removed != 1 {
		t.Fatalf("expected 1 expired peer removed, got %d", removed)
	}
	if disc.Count() != 0 {
		t.Fatalf("expected 0 peers after expiry sweep, got %d", disc.Count())
	}
}

func TestH1OutboundTLSPinningHTTPSOnlyAntiOverwriteAndLoopbackSSRF(t *testing.T) {
	fx := newTestFixture(t)
	receiver := newTestBridge(t, fx, BridgeConfig{
		Alias:      "Pinned Receiver",
		AutoAccept: true,
	})
	validFP := receiver.Fingerprint()

	// 1. Outbound SendFile & newPeerHTTPClient MUST reject empty/invalid fingerprint with ErrFingerprintMismatch
	//    and MUST reject cleartext http downgrade.
	content := []byte("confidential vault bytes")
	meta := FileMetadata{ID: "f1", FileName: "secret.txt", Size: int64(len(content)), FileType: "text/plain"}
	basePeer := DiscoveredPeer{
		ID:          validFP,
		Alias:       "Pinned Receiver",
		Version:     ProtocolVersion,
		Fingerprint: validFP,
		IP:          "127.0.0.1",
		Port:        receiver.BoundPort(),
		Protocol:    "https",
	}

	for _, badFP := range []string{"", "   ", "deadbeef", strings.Repeat("g", 64), strings.Repeat("a", 63)} {
		p := basePeer
		p.Fingerprint = badFP
		err := SendFile(t.Context(), p, meta, bytes.NewReader(content), "")
		if !errors.Is(err, ErrFingerprintMismatch) {
			t.Fatalf("SendFile with bad fingerprint %q: expected ErrFingerprintMismatch, got %v", badFP, err)
		}
	}

	// Verify newPeerHTTPClient VerifyPeerCertificate itself refuses empty/invalid expectedNorm!
	unpinnedClient := newPeerHTTPClient("https", "")
	defer unpinnedClient.CloseIdleConnections()
	if _, err := unpinnedClient.Get("https://" + receiver.ListenAddrs()[0] + "/api/localsend/v2/info"); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("newPeerHTTPClient with empty fingerprint: expected ErrFingerprintMismatch, got %v", err)
	}
	shortFPClient := newPeerHTTPClient("https", "abcd")
	defer shortFPClient.CloseIdleConnections()
	if _, err := shortFPClient.Get("https://" + receiver.ListenAddrs()[0] + "/api/localsend/v2/info"); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("newPeerHTTPClient with short fingerprint: expected ErrFingerprintMismatch, got %v", err)
	}

	// HTTP downgrade MUST be rejected by SendFile.
	httpPeer := basePeer
	httpPeer.Protocol = "http"
	if err := SendFile(t.Context(), httpPeer, meta, bytes.NewReader(content), ""); err == nil {
		t.Fatal("expected SendFile to reject protocol=http downgrade")
	}

	// 2. Discovery.RecordPeer (with default AllowLoopback=false, matching production BindAddr == "")
	//    MUST reject: empty/invalid fingerprint, http protocol, loopback IPs, and cross-IP overwrite of active peer.
	curTime := time.Now().UTC()
	disc, err := newDiscovery(discoveryOptions{
		MulticastAddr: DefaultMulticastAddr,
		Port:          DefaultPort,
		DisableUDP:    true,
		AllowLoopback: false,
		PeerTTL:       60 * time.Second,
	})
	if err != nil {
		t.Fatalf("newDiscovery: %v", err)
	}
	disc.now = func() time.Time { return curTime }

	victimFP := strings.Repeat("a", 64)
	validAnn := Announcement{
		Alias:       "Victim Phone",
		Version:     ProtocolVersion,
		Fingerprint: victimFP,
		Port:        53317,
		Protocol:    "https",
	}

	// Empty / invalid fingerprints rejected.
	for _, badFP := range []string{"", "short", strings.Repeat("z", 64)} {
		ann := validAnn
		ann.Fingerprint = badFP
		if disc.RecordPeer("192.168.1.50", ann) {
			t.Fatalf("RecordPeer must reject invalid fingerprint %q", badFP)
		}
	}
	// HTTP protocol rejected.
	httpAnn := validAnn
	httpAnn.Protocol = "http"
	if disc.RecordPeer("192.168.1.50", httpAnn) {
		t.Fatal("RecordPeer must reject protocol=http")
	}
	// Loopback addresses rejected when AllowLoopback == false (BindAddr == "").
	if disc.RecordPeer("127.0.0.1", validAnn) {
		t.Fatal("RecordPeer must reject 127.0.0.1 when AllowLoopback is false")
	}
	if disc.RecordPeer("::1", validAnn) {
		t.Fatal("RecordPeer must reject ::1 when AllowLoopback is false")
	}

	// Legitimate LAN peer is recorded.
	if !disc.RecordPeer("192.168.1.50", validAnn) {
		t.Fatal("expected legitimate LAN peer to be recorded")
	}
	got, ok := disc.GetPeer(victimFP)
	if !ok || got.IP != "192.168.1.50" || got.Port != 53317 || got.Protocol != "https" {
		t.Fatalf("unexpected recorded peer: %+v ok=%v", got, ok)
	}

	// Unverified multicast/register packet from a DIFFERENT IP claiming the victim's fingerprint
	// MUST NOT overwrite IP or Port while the existing entry is unexpired!
	attackerAnn := validAnn
	attackerAnn.Alias = "Attacker Spoof"
	attackerAnn.Port = 54444
	if disc.RecordPeer("192.168.1.99", attackerAnn) {
		t.Fatal("RecordPeer must refuse to overwrite active peer IP from another IP")
	}
	got, ok = disc.GetPeer(victimFP)
	if !ok || got.IP != "192.168.1.50" || got.Port != 53317 || got.Alias != "Victim Phone" {
		t.Fatalf("active peer was modified by cross-IP overwrite attempt: %+v", got)
	}

	// After PeerTTL expires, the same fingerprint can legitimately register from a new IP.
	curTime = curTime.Add(61 * time.Second)
	if !disc.RecordPeer("192.168.1.99", attackerAnn) {
		t.Fatal("expected expired peer entry to accept new IP registration")
	}
	got, ok = disc.GetPeer(victimFP)
	if !ok || got.IP != "192.168.1.99" || got.Port != 54444 {
		t.Fatalf("expected updated peer after TTL expiry, got %+v ok=%v", got, ok)
	}
}

func TestH2SessionCapsAndPrepareUploadRateLimit(t *testing.T) {
	makePrepareBody := func(alias string) []byte {
		raw, _ := json.Marshal(PrepareUploadRequest{
			Info: Announcement{Alias: alias, Version: ProtocolVersion},
			Files: map[string]FileMetadata{
				"f1": {ID: "f1", FileName: "note.txt", Size: 5, FileType: "text/plain"},
			},
		})
		return raw
	}

	// 1. Per-IP pending cap (MaxPendingSessionsPerIP = 2) with auto_accept = false.
	t.Run("PerIPPendingCap", func(t *testing.T) {
		fx := newTestFixture(t)
		b := NewBridge(t.Context(), BridgeConfig{
			AutoAccept:      false,
			ApprovalTimeout: 5 * time.Second,
			DisableUDP:      true,
		}, BridgeDeps{
			FileService: fx.fileSvc,
			UserRepo:    fx.mem.Users(),
			EventBroker: fx.broker,
		})
		runCtx, runCancel := context.WithCancel(t.Context())
		defer runCancel()
		b.runCtx = runCtx
		b.runCancel = runCancel

		sseCh, cancelSSE := fx.broker.Subscribe(fx.adminUser.ID)
		defer cancelSSE()

		var wg sync.WaitGroup
		for i := 0; i < MaxPendingSessionsPerIP; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				req := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Phone")))
				req.RemoteAddr = "192.168.1.20:50000"
				rec := httptest.NewRecorder()
				b.handlePrepareUpload(rec, req)
			}()
		}

		// Wait until both pending sessions emit localsend.incoming SSE events.
		for i := 0; i < MaxPendingSessionsPerIP; i++ {
			waitForEvent(t, sseCh, events.TypeLocalSendIncoming)
		}

		// 3rd concurrent pending prepare-upload from same IP MUST return 429 with Retry-After: 60
		// and MUST NOT publish an SSE event or allocate a 3rd session!
		req3 := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Phone")))
		req3.RemoteAddr = "192.168.1.20:50001"
		rec3 := httptest.NewRecorder()
		b.handlePrepareUpload(rec3, req3)
		if rec3.Code != http.StatusTooManyRequests {
			t.Fatalf("expected 429 on 3rd pending session from same IP, got %d: %s", rec3.Code, rec3.Body.String())
		}
		if rec3.Header().Get("Retry-After") != "60" {
			t.Fatalf("expected Retry-After: 60, got %q", rec3.Header().Get("Retry-After"))
		}
		select {
		case ev := <-sseCh:
			t.Fatalf("unexpected SSE event published for rejected 429 request: %+v", ev)
		default:
		}
		b.sessionsMu.Lock()
		gotSessions := len(b.sessions)
		b.sessionsMu.Unlock()
		if gotSessions != MaxPendingSessionsPerIP {
			t.Fatalf("expected exactly %d sessions allocated, got %d", MaxPendingSessionsPerIP, gotSessions)
		}

		// Clean up waiting goroutines.
		b.cancelAllSessions()
		wg.Wait()
	})

	// 2. Per-IP active cap (MaxActiveSessionsPerIP = 8) & Global active cap (MaxActiveSessions = 32)
	//    with expired-session sweeping under b.sessionsMu.
	t.Run("PerIPActiveAndGlobalCap", func(t *testing.T) {
		fx := newTestFixture(t)
		curTime := time.Now().UTC()
		b := NewBridge(t.Context(), BridgeConfig{
			AutoAccept: true,
			DisableUDP: true,
		}, BridgeDeps{
			FileService: fx.fileSvc,
			UserRepo:    fx.mem.Users(),
		})
		runCtx, runCancel := context.WithCancel(t.Context())
		defer runCancel()
		b.runCtx = runCtx
		b.runCancel = runCancel
		b.now = func() time.Time { return curTime }

		ips := []string{"192.168.1.31", "192.168.1.32", "192.168.1.33", "192.168.1.34"}
		for idx, ip := range ips {
			for i := 0; i < MaxActiveSessionsPerIP; i++ {
				req := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Host")))
				req.RemoteAddr = ip + ":51000"
				rec := httptest.NewRecorder()
				b.handlePrepareUpload(rec, req)
				if rec.Code != http.StatusOK {
					t.Fatalf("ip=%s session %d: expected 200, got %d (%s)", ip, i, rec.Code, rec.Body.String())
				}
			}
			// 9th active session from the same IP MUST return 429 with Retry-After: 60.
			if idx == 0 {
				req9 := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Host")))
				req9.RemoteAddr = ip + ":51001"
				rec9 := httptest.NewRecorder()
				b.handlePrepareUpload(rec9, req9)
				if rec9.Code != http.StatusTooManyRequests || rec9.Header().Get("Retry-After") != "60" {
					t.Fatalf("expected 429 Retry-After:60 on 9th active session for %s, got %d (%q)", ip, rec9.Code, rec9.Header().Get("Retry-After"))
				}
			}
		}

		// Now 4 * 8 = 32 global active sessions exist -> a 5th distinct IP MUST hit MaxActiveSessions (32) -> 429!
		reqGlobal := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Fifth")))
		reqGlobal.RemoteAddr = "192.168.1.35:51000"
		recGlobal := httptest.NewRecorder()
		b.handlePrepareUpload(recGlobal, reqGlobal)
		if recGlobal.Code != http.StatusTooManyRequests || recGlobal.Header().Get("Retry-After") != "60" {
			t.Fatalf("expected 429 Retry-After:60 on 33rd global session, got %d (%q)", recGlobal.Code, recGlobal.Header().Get("Retry-After"))
		}

		// Advance clock past SessionTTL -> expired sessions are swept under b.sessionsMu and 5th IP succeeds!
		curTime = curTime.Add(SessionTTL + time.Second)
		reqAfterSweep := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Fifth")))
		reqAfterSweep.RemoteAddr = "192.168.1.35:51002"
		recAfterSweep := httptest.NewRecorder()
		b.handlePrepareUpload(recAfterSweep, reqAfterSweep)
		if recAfterSweep.Code != http.StatusOK {
			t.Fatalf("expected 200 after expired sessions swept, got %d (%s)", recAfterSweep.Code, recAfterSweep.Body.String())
		}
		b.cancelAllSessions()
	})

	// 3. Per-IP prepare-upload creation rate limit (20/min/IP).
	t.Run("PerIPCreationRateLimit", func(t *testing.T) {
		fx := newTestFixture(t)
		curTime := time.Now().UTC()
		b := NewBridge(t.Context(), BridgeConfig{
			AutoAccept: true,
			DisableUDP: true,
		}, BridgeDeps{
			FileService: fx.fileSvc,
			UserRepo:    fx.mem.Users(),
		})
		runCtx, runCancel := context.WithCancel(t.Context())
		defer runCancel()
		b.runCtx = runCtx
		b.runCancel = runCancel
		b.now = func() time.Time { return curTime }

		for i := 0; i < prepareUploadRateLimitPerMin; i++ {
			req := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Burst")))
			req.RemoteAddr = "192.168.1.40:52000"
			rec := httptest.NewRecorder()
			b.handlePrepareUpload(rec, req)
			if rec.Code != http.StatusOK {
				t.Fatalf("request %d: expected 200, got %d (%s)", i+1, rec.Code, rec.Body.String())
			}
			var prep PrepareUploadResponse
			_ = json.NewDecoder(rec.Body).Decode(&prep)
			// Cancel immediately so we stay below MaxActiveSessionsPerIP (8) and test the 20/min creation limit.
			cancelReq := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/cancel?sessionId="+prep.SessionID, nil)
			cancelReq.RemoteAddr = "192.168.1.40:52000"
			cancelRec := httptest.NewRecorder()
			b.handleCancel(cancelRec, cancelReq)
			if cancelRec.Code != http.StatusOK {
				t.Fatalf("cancel %d: expected 200, got %d", i+1, cancelRec.Code)
			}
		}

		// 21st prepare-upload within 1 minute MUST return 429 with Retry-After: 60.
		req21 := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Burst")))
		req21.RemoteAddr = "192.168.1.40:52000"
		rec21 := httptest.NewRecorder()
		b.handlePrepareUpload(rec21, req21)
		if rec21.Code != http.StatusTooManyRequests || rec21.Header().Get("Retry-After") != "60" {
			t.Fatalf("expected 429 Retry-After:60 on 21st prepare-upload/min, got %d (%q)", rec21.Code, rec21.Header().Get("Retry-After"))
		}

		// Advancing clock by 61s clears the window -> next request succeeds.
		curTime = curTime.Add(61 * time.Second)
		reqAfter := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(makePrepareBody("Burst")))
		reqAfter.RemoteAddr = "192.168.1.40:52000"
		recAfter := httptest.NewRecorder()
		b.handlePrepareUpload(recAfter, reqAfter)
		if recAfter.Code != http.StatusOK {
			t.Fatalf("expected 200 after 61s window reset, got %d (%s)", recAfter.Code, recAfter.Body.String())
		}
		b.cancelAllSessions()
	})
}

func TestL1CancelVerifiesSenderIP(t *testing.T) {
	fx := newTestFixture(t)
	b := NewBridge(t.Context(), BridgeConfig{
		AutoAccept: true,
		DisableUDP: true,
	}, BridgeDeps{
		FileService: fx.fileSvc,
		UserRepo:    fx.mem.Users(),
	})
	runCtx, runCancel := context.WithCancel(t.Context())
	defer runCancel()
	b.runCtx = runCtx
	b.runCancel = runCancel

	prepRaw, _ := json.Marshal(PrepareUploadRequest{
		Info:  Announcement{Alias: "Legit Sender", Version: ProtocolVersion},
		Files: map[string]FileMetadata{"f1": {ID: "f1", FileName: "doc.txt", Size: 5, FileType: "text/plain"}},
	})
	prepReq := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/prepare-upload", bytes.NewReader(prepRaw))
	prepReq.RemoteAddr = "192.168.1.60:53000"
	prepRec := httptest.NewRecorder()
	b.handlePrepareUpload(prepRec, prepReq)
	if prepRec.Code != http.StatusOK {
		t.Fatalf("prepare-upload failed: %d %s", prepRec.Code, prepRec.Body.String())
	}
	var prep PrepareUploadResponse
	_ = json.NewDecoder(prepRec.Body).Decode(&prep)

	// Cross-IP cancel attempt MUST return 403 and leave session intact.
	evilCancel := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/cancel?sessionId="+prep.SessionID, nil)
	evilCancel.RemoteAddr = "192.168.1.99:53001"
	evilRec := httptest.NewRecorder()
	b.handleCancel(evilRec, evilCancel)
	if evilRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-IP /cancel, got %d: %s", evilRec.Code, evilRec.Body.String())
	}

	b.sessionsMu.Lock()
	_, stillActive := b.sessions[prep.SessionID]
	b.sessionsMu.Unlock()
	if !stillActive {
		t.Fatal("session was unexpectedly removed after rejected cross-IP /cancel")
	}

	// Original sender IP CAN cancel the session -> 200 OK.
	ownCancel := httptest.NewRequest(http.MethodPost, "/api/localsend/v2/cancel?sessionId="+prep.SessionID, nil)
	ownCancel.RemoteAddr = "192.168.1.60:53002"
	ownRec := httptest.NewRecorder()
	b.handleCancel(ownRec, ownCancel)
	if ownRec.Code != http.StatusOK {
		t.Fatalf("expected 200 on same-IP /cancel, got %d: %s", ownRec.Code, ownRec.Body.String())
	}
	b.sessionsMu.Lock()
	_, existsAfter := b.sessions[prep.SessionID]
	b.sessionsMu.Unlock()
	if existsAfter {
		t.Fatal("session still present after authorized /cancel")
	}
}
