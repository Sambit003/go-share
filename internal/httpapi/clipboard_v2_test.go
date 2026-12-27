package httpapi_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/clipbridge"
	"go-share/internal/clipboard"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func TestClipboardV2HistoryImagesPinAndDelete(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	client := env.server.Client()

	tok := registerAndGetAccessToken(t, env, "clip@lan.local", "clipboard-password-1")

	// 1. Set a secret + a link -> history ring keeps both
	for _, txt := range []string{"AKIAIOSFODNN7EXAMPLE", "https://192.168.0.129:8443"} {
		body, _ := json.Marshal(map[string]any{"text": txt, "ttl_seconds": 300})
		req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST clipboard: %v", err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST clipboard status = %d, want 201", resp.StatusCode)
		}
	}

	// 2. Upload a valid PNG image to RAM clipboard; reject SVG
	svgReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/image", bytes.NewReader([]byte("<svg></svg>")))
	svgReq.Header.Set("Content-Type", "image/svg+xml")
	svgReq.Header.Set("Authorization", "Bearer "+tok)
	svgResp, err := client.Do(svgReq)
	if err != nil {
		t.Fatalf("POST svg: %v", err)
	}
	svgResp.Body.Close()
	if svgResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for SVG clipboard image, got %d", svgResp.StatusCode)
	}

	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	imgReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/image?ttl_seconds=300", bytes.NewReader(pngBytes))
	imgReq.Header.Set("Content-Type", "image/png")
	imgReq.Header.Set("Authorization", "Bearer "+tok)
	imgResp, err := client.Do(imgReq)
	if err != nil {
		t.Fatalf("POST png: %v", err)
	}
	defer imgResp.Body.Close()
	if imgResp.StatusCode != http.StatusCreated {
		t.Fatalf("POST png status = %d, want 201", imgResp.StatusCode)
	}
	var imgSnip struct {
		ID       string `json:"id"`
		Kind     string `json:"kind"`
		MimeType string `json:"mime_type"`
	}
	if err := json.NewDecoder(imgResp.Body).Decode(&imgSnip); err != nil {
		t.Fatalf("decode imgSnip: %v", err)
	}
	if imgSnip.ID == "" || imgSnip.Kind != "image" || imgSnip.MimeType != "image/png" {
		t.Fatalf("unexpected image snippet: %+v", imgSnip)
	}

	// 3. Fetch history -> 3 items newest first
	histReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/clipboard/history", nil)
	histReq.Header.Set("Authorization", "Bearer "+tok)
	histResp, err := client.Do(histReq)
	if err != nil {
		t.Fatalf("GET history: %v", err)
	}
	defer histResp.Body.Close()
	var histOut struct {
		Items []struct {
			ID        string `json:"id"`
			Kind      string `json:"kind"`
			Category  string `json:"category"`
			Sensitive bool   `json:"sensitive"`
			Pinned    bool   `json:"pinned"`
		} `json:"items"`
	}
	if err := json.NewDecoder(histResp.Body).Decode(&histOut); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	if len(histOut.Items) != 3 {
		t.Fatalf("expected 3 history items, got %d", len(histOut.Items))
	}
	if histOut.Items[0].Kind != "image" || histOut.Items[1].Category != "link" || !histOut.Items[2].Sensitive {
		t.Fatalf("unexpected history ordering/classification: %+v", histOut.Items)
	}

	// 4. Stream raw image content back
	cReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/clipboard/items/"+imgSnip.ID+"/content", nil)
	cReq.Header.Set("Authorization", "Bearer "+tok)
	cResp, err := client.Do(cReq)
	if err != nil {
		t.Fatalf("GET content: %v", err)
	}
	gotBytes, _ := io.ReadAll(cResp.Body)
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, pngBytes) {
		t.Fatalf("content mismatch: status=%d len=%d", cResp.StatusCode, len(gotBytes))
	}

	// 5. Pin item
	pinReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/items/"+imgSnip.ID+"/pin", bytes.NewReader([]byte(`{"pinned":true}`)))
	pinReq.Header.Set("Content-Type", "application/json")
	pinReq.Header.Set("Authorization", "Bearer "+tok)
	pinResp, err := client.Do(pinReq)
	if err != nil {
		t.Fatalf("POST pin: %v", err)
	}
	pinResp.Body.Close()
	if pinResp.StatusCode != http.StatusOK {
		t.Fatalf("pin status = %d, want 200", pinResp.StatusCode)
	}

	// 6. Delete single item, then wipe all
	delItemReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/clipboard/items/"+imgSnip.ID, nil)
	delItemReq.Header.Set("Authorization", "Bearer "+tok)
	delItemResp, err := client.Do(delItemReq)
	if err != nil {
		t.Fatalf("DELETE item: %v", err)
	}
	delItemResp.Body.Close()
	if delItemResp.StatusCode != http.StatusNoContent {
		t.Fatalf("delete item status = %d, want 204", delItemResp.StatusCode)
	}

	wipeReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/clipboard", nil)
	wipeReq.Header.Set("Authorization", "Bearer "+tok)
	wipeResp, err := client.Do(wipeReq)
	if err != nil {
		t.Fatalf("DELETE all: %v", err)
	}
	wipeResp.Body.Close()
	if wipeResp.StatusCode != http.StatusNoContent {
		t.Fatalf("wipe status = %d, want 204", wipeResp.StatusCode)
	}
}

func TestClipboardShortcutTokenScopeAndRevocation(t *testing.T) {
	env := newTestEnv(t, 100, 100)
	client := env.server.Client()

	tok := registerAndGetAccessToken(t, env, "ios@lan.local", "shortcut-password-1")

	// 1. Mint scoped clipboard shortcut token
	createReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard/shortcut-tokens", bytes.NewReader([]byte(`{"label":"iPhone Back-Tap","ttl_days":30}`)))
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+tok)
	createReq.Header.Set("X-GoShare-Sudo", env.sudo(t, tok, "shortcut-password-1")["X-GoShare-Sudo"])
	createResp, err := client.Do(createReq)
	if err != nil {
		t.Fatalf("create shortcut token: %v", err)
	}
	defer createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create shortcut status = %d, want 201", createResp.StatusCode)
	}
	var created struct {
		Item struct {
			ID     string `json:"id"`
			Label  string `json:"label"`
			Prefix string `json:"prefix"`
		} `json:"item"`
		Token string `json:"token"`
	}
	if err := json.NewDecoder(createResp.Body).Decode(&created); err != nil {
		t.Fatalf("decode shortcut token: %v", err)
	}
	if created.Token == "" || created.Item.ID == "" {
		t.Fatalf("unexpected shortcut token response: %+v", created)
	}

	// 2. Scoped token CAN push & read clipboard via X-Clipboard-Token
	pushReq, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/clipboard", bytes.NewReader([]byte(`{"text":"pushed-from-iphone-shortcut"}`)))
	pushReq.Header.Set("Content-Type", "application/json")
	pushReq.Header.Set("X-Clipboard-Token", created.Token)
	pushResp, err := client.Do(pushReq)
	if err != nil {
		t.Fatalf("push via shortcut token: %v", err)
	}
	pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusCreated {
		t.Fatalf("shortcut push status = %d, want 201", pushResp.StatusCode)
	}

	// 3. Scoped token MUST be rejected on vault files, mesh peers, and shortcut management endpoints
	for _, forbiddenPath := range []string{"/api/v1/files", "/api/v1/mesh/peers", "/api/v1/clipboard/shortcut-tokens"} {
		fReq, _ := http.NewRequest(http.MethodGet, env.server.URL+forbiddenPath, nil)
		fReq.Header.Set("Authorization", "Bearer "+created.Token)
		fResp, err := client.Do(fReq)
		if err != nil {
			t.Fatalf("GET %s: %v", forbiddenPath, err)
		}
		fResp.Body.Close()
		if fResp.StatusCode != http.StatusUnauthorized {
			t.Fatalf("expected 401 when using shortcut token on %s, got %d", forbiddenPath, fResp.StatusCode)
		}
	}

	// 4. Revoke shortcut token -> immediately rejected on /api/v1/clipboard
	revReq, _ := http.NewRequest(http.MethodDelete, env.server.URL+"/api/v1/clipboard/shortcut-tokens/"+created.Item.ID, nil)
	revReq.Header.Set("Authorization", "Bearer "+tok)
	revResp, err := client.Do(revReq)
	if err != nil {
		t.Fatalf("revoke shortcut token: %v", err)
	}
	revResp.Body.Close()
	if revResp.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke status = %d, want 204", revResp.StatusCode)
	}

	afterReq, _ := http.NewRequest(http.MethodGet, env.server.URL+"/api/v1/clipboard", nil)
	afterReq.Header.Set("X-Clipboard-Token", created.Token)
	afterResp, err := client.Do(afterReq)
	if err != nil {
		t.Fatalf("after revoke GET: %v", err)
	}
	afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 after revoking shortcut token, got %d", afterResp.StatusCode)
	}
}

type mockOSAdapter struct {
	mu      sync.Mutex
	seq     uint32
	payload *clipbridge.Payload
	writes  []clipbridge.Payload
}

func (m *mockOSAdapter) Name() string { return "Mock OS Adapter" }
func (m *mockOSAdapter) SequenceNumber() (uint32, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.seq, true
}
func (m *mockOSAdapter) Read(context.Context) (*clipbridge.Payload, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.payload == nil {
		return nil, clipbridge.ErrEmpty
	}
	cp := *m.payload
	cp.SHA256 = ""
	return &cp, nil
}
func (m *mockOSAdapter) Write(_ context.Context, p clipbridge.Payload) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := p
	m.payload = &cp
	m.seq++
	m.writes = append(m.writes, p)
	return nil
}
func (m *mockOSAdapter) setLocal(text string) {
	m.mu.Lock()
	m.payload = &clipbridge.Payload{Kind: clipboard.KindText, Text: text}
	m.seq++
	m.mu.Unlock()
}
func (m *mockOSAdapter) writeCount() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.writes)
}
func (m *mockOSAdapter) lastWrittenText() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	if len(m.writes) == 0 {
		return ""
	}
	return m.writes[len(m.writes)-1].Text
}

func TestClipboardBridgeTelemetryPersistPrefAndSSEEvent(t *testing.T) {
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	tokens, err := auth.NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), "go-share-test", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(mem.Users(), crypto.NewPasswordHasher(1000), tokens)
	authSvc.SetRegistrationMode(service.RegistrationModeOpen)
	clipStore, err := clipboard.NewStore()
	if err != nil {
		t.Fatalf("clipboard.NewStore: %v", err)
	}
	broker := events.NewBroker()

	prefPath := filepath.Join(t.TempDir(), clipbridge.SyncPrefFilename)
	prefStore := clipbridge.NewPrefStore(prefPath)
	adapter := &mockOSAdapter{seq: 1}
	bridge := clipbridge.NewBridge(adapter, 20*time.Millisecond, nil)
	bridge.SetPrefStore(prefStore)
	bridge.SetPaused(false) // Default ON!

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:          tokens,
		AuthService:     authSvc,
		FileService:     service.NewFileService(mem.Files(), mem.Shares(), localStore, nil),
		DBHealth:        mem,
		Storage:         localStore,
		MaxUploadBytes:  5 << 20,
		AllowedCIDRs:    lan.DefaultPrivateCIDRs(),
		EventBroker:     broker,
		Clipboard:       clipStore,
		ClipboardBridge: bridge,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	adminReg, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email: "admin@lan.local", Name: "Admin", Password: "StrongPassword#123",
	})
	if err != nil {
		t.Fatalf("register admin: %v", err)
	}
	bridge.SetOwner(adminReg.User.ID)

	memberReg, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email: "member@lan.local", Name: "Member", Password: "StrongPassword#123",
	})
	if err != nil {
		t.Fatalf("register member: %v", err)
	}

	// Connect SSE stream as admin to verify clipboard.bridge_updated events on toggle.
	sseCtx, sseCancel := context.WithCancel(t.Context())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, srv.URL+"/api/v1/events", nil)
	sseReq.Header.Set("Authorization", "Bearer "+adminReg.Tokens.AccessToken)
	sseResp, err := srv.Client().Do(sseReq)
	if err != nil {
		t.Fatalf("SSE connect: %v", err)
	}
	defer sseResp.Body.Close()

	lineCh := make(chan string, 64)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()
	waitLine := func(substr string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case l, ok := <-lineCh:
				if !ok {
					t.Fatalf("SSE closed before %q", substr)
				}
				if strings.Contains(l, substr) {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE %q", substr)
			}
		}
	}
	waitLine("event: connected")

	// 1. GET /api/v1/clipboard/bridge returns rich telemetry for admin.
	getReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/clipboard/bridge", nil)
	getReq.Header.Set("Authorization", "Bearer "+adminReg.Tokens.AccessToken)
	getResp, err := srv.Client().Do(getReq)
	if err != nil {
		t.Fatalf("GET bridge: %v", err)
	}
	var st map[string]any
	_ = json.NewDecoder(getResp.Body).Decode(&st)
	getResp.Body.Close()
	if getResp.StatusCode != http.StatusOK || st["enabled"] != true || st["paused"] != false || st["bound"] != true || st["available"] != true {
		t.Fatalf("unexpected initial bridge telemetry: status=%d body=%v", getResp.StatusCode, st)
	}
	for _, field := range []string{"adapter", "pushed_count", "applied_count", "skipped_concealed"} {
		if _, ok := st[field]; !ok {
			t.Fatalf("missing telemetry field %q in %v", field, st)
		}
	}

	// 2. Non-admin POST is strictly 403 Forbidden.
	memPost, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/clipboard/bridge", bytes.NewReader([]byte(`{"enabled":false}`)))
	memPost.Header.Set("Content-Type", "application/json")
	memPost.Header.Set("Authorization", "Bearer "+memberReg.Tokens.AccessToken)
	memResp, err := srv.Client().Do(memPost)
	if err != nil {
		t.Fatalf("member POST bridge: %v", err)
	}
	memResp.Body.Close()
	if memResp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for member POST bridge, got %d", memResp.StatusCode)
	}

	// 3. Admin pauses via POST -> persists to clipboard-sync-pref.json (0600) AND emits clipboard.bridge_updated SSE!
	pauseReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/clipboard/bridge", bytes.NewReader([]byte(`{"enabled":false}`)))
	pauseReq.Header.Set("Content-Type", "application/json")
	pauseReq.Header.Set("Authorization", "Bearer "+adminReg.Tokens.AccessToken)
	pauseResp, err := srv.Client().Do(pauseReq)
	if err != nil {
		t.Fatalf("admin pause bridge: %v", err)
	}
	var pausedSt map[string]any
	_ = json.NewDecoder(pauseResp.Body).Decode(&pausedSt)
	pauseResp.Body.Close()
	if pauseResp.StatusCode != http.StatusOK || pausedSt["paused"] != true || pausedSt["enabled"] != false {
		t.Fatalf("expected paused=true enabled=false, got status=%d body=%v", pauseResp.StatusCode, pausedSt)
	}
	waitLine("event: clipboard.bridge_updated")

	pref, found, err := prefStore.Load()
	if err != nil || !found || pref.Enabled != false || pref.OwnerID != adminReg.User.ID {
		t.Fatalf("expected persisted paused pref, got pref=%+v found=%v err=%v", pref, found, err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(prefPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got err=%v mode=%v", prefPath, err, fi.Mode())
		}
	}
}

func TestClipboardParallelGossipAndHistoryRecopyPromotion(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	// Attach a live mock OS bridge on Node B so we verify history re-copies apply to Node B's OS clipboard!
	adapterB := &mockOSAdapter{seq: 1}
	bridgeB := clipbridge.NewBridge(adapterB, 20*time.Millisecond, nil)
	bridgeB.SetPaused(false)
	// Replace Node B's handler with one wired with bridgeB (reuse same memStore/pairing/clipboard).
	nodeBHandler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:           slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:           mustTokenManagerFromEnv(t, nodeB),
		AuthService:      nil,
		FileService:      nodeB.fileSvc,
		ShareService:     nodeB.shareSvc,
		DropService:      nodeB.dropSvc,
		DBHealth:         nodeB.memStore,
		Storage:          mustLocalStorage(t, nodeB.storageDir),
		MaxUploadBytes:   10 << 20,
		AllowedCIDRs:     lan.DefaultPrivateCIDRs(),
		PQCSigner:        nodeB.pqcSigner,
		MeshRegistry:     nodeB.meshReg,
		MeshPairing:      nodeB.meshPair,
		MeshIdentitySync: nodeB.meshIDSync,
		MeshCatalog:      nodeB.meshCatalog,
		MeshTransfers:    nodeB.meshTransfers,
		EventBroker:      nodeB.eventBroker,
		Clipboard:        nodeB.clipboard,
		ClipboardBridge:  bridgeB,
	})
	nodeB.server.Config.Handler = nodeBHandler

	aliceID, aliceTokenA, _ := nodeA.registerUser(t, "alice-gossip@lan.local", "Alice", "Password123!")
	bridgeB.SetOwner(aliceID)

	// Pair Node A -> Node B directly in peer repo AND add a slow hanging peer that sleeps 2.5s!
	slowDone := make(chan struct{})
	defer close(slowDone)
	slowPeerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-time.After(2500 * time.Millisecond):
		case <-r.Context().Done():
		case <-slowDone:
		}
		w.WriteHeader(http.StatusGatewayTimeout)
	}))
	defer slowPeerSrv.Close()

	// Insert slowPeer FIRST (so serial gossip would stall for 2.5s before reaching Node B!) and Node B SECOND.
	now := time.Now().UTC()
	slowSigner, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	_ = nodeA.memStore.TrustedPeers().Upsert(t.Context(), &domain.TrustedPeer{
		NodeID:            "peer-slow-offline",
		Name:              "Slow Offline Peer",
		BaseURLs:          []string{slowPeerSrv.URL},
		SigningAlgorithm:  string(slowSigner.Algorithm()),
		SigningPublicKey:  slowSigner.PublicKeyBytes(),
		FingerprintSHA384: crypto.PublicKeyRecordFromSigner(slowSigner).FingerprintSHA384,
		PairedAt:          now,
	})
	_ = nodeA.memStore.TrustedPeers().Upsert(t.Context(), &domain.TrustedPeer{
		NodeID:            nodeB.meshReg.Self().NodeID,
		Name:              "Fast Peer B",
		BaseURLs:          []string{nodeB.server.URL},
		SigningAlgorithm:  string(nodeB.pqcSigner.Algorithm()),
		SigningPublicKey:  nodeB.pqcSigner.PublicKeyBytes(),
		FingerprintSHA384: crypto.PublicKeyRecordFromSigner(nodeB.pqcSigner).FingerprintSHA384,
		PairedAt:          now,
	})
	// Trust Node A on Node B so PeerAuthMiddleware accepts signed gossip from Node A.
	_ = nodeB.memStore.TrustedPeers().Upsert(t.Context(), &domain.TrustedPeer{
		NodeID:            nodeA.meshReg.Self().NodeID,
		Name:              "Node A",
		BaseURLs:          []string{nodeA.server.URL},
		SigningAlgorithm:  string(nodeA.pqcSigner.Algorithm()),
		SigningPublicKey:  nodeA.pqcSigner.PublicKeyBytes(),
		FingerprintSHA384: crypto.PublicKeyRecordFromSigner(nodeA.pqcSigner).FingerprintSHA384,
		PairedAt:          now,
	})

	postClip := func(txt string) {
		t.Helper()
		resp := nodeA.doJSON(t, http.MethodPost, "/api/v1/clipboard", aliceTokenA, map[string]any{
			"text":   txt,
			"gossip": true,
		}, nil)
		resp.Body.Close()
		if resp.StatusCode != http.StatusCreated {
			t.Fatalf("POST clipboard %q status=%d", txt, resp.StatusCode)
		}
	}

	waitNodeBOS := func(want string, maxWait time.Duration) {
		t.Helper()
		deadline := time.Now().Add(maxWait)
		for time.Now().Before(deadline) {
			if adapterB.lastWrittenText() == want {
				return
			}
			time.Sleep(15 * time.Millisecond)
		}
		t.Fatalf("Node B OS bridge did not receive %q within %v (last=%q writes=%d)", want, maxWait, adapterB.lastWrittenText(), adapterB.writeCount())
	}

	// 1. Parallel gossip: Node B must receive "item-A" well before slowPeerSrv's 2.5s delay!
	start := time.Now()
	postClip("item-A")
	waitNodeBOS("item-A", 1200*time.Millisecond)
	if elapsed := time.Since(start); elapsed >= 2*time.Second {
		t.Fatalf("parallel gossip stalled behind slow peer (%v)", elapsed)
	}

	// 2. Copy "item-B" -> Node B OS updates to "item-B".
	postClip("item-B")
	waitNodeBOS("item-B", 1200*time.Millisecond)

	// 3. Re-copy "item-A" (already in history ring!) -> MUST promote and update Node B's OS clipboard back to "item-A"!
	postClip("item-A")
	waitNodeBOS("item-A", 1200*time.Millisecond)
	if adapterB.writeCount() < 3 {
		t.Fatalf("expected at least 3 OS clipboard writes (A -> B -> A), got %d", adapterB.writeCount())
	}
}

func mustTokenManagerFromEnv(t *testing.T, env *testEnv) *auth.TokenManager {
	t.Helper()
	tm, err := auth.NewTokenManagerWithOptions(auth.TokenManagerOptions{
		Algorithm:  auth.AlgMLDSA87,
		Secret:     []byte("integration-test-jwt-secret-key-at-least-32-bytes"),
		Signer:     env.pqcSigner,
		Issuer:     "go-share-test",
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTokenManagerWithOptions: %v", err)
	}
	return tm
}

func mustLocalStorage(t *testing.T, dir string) *storage.LocalStorage {
	t.Helper()
	st, err := storage.NewLocalStorage(dir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	return st
}

func TestClipboardPreSignupNoPhantomSyncAndMultiAdminToggleMasking(t *testing.T) {
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	tokens, err := auth.NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), "go-share-test", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(mem.Users(), crypto.NewPasswordHasher(1000), tokens)
	authSvc.SetRegistrationMode(service.RegistrationModeOpen)
	clipStore, err := clipboard.NewStore()
	if err != nil {
		t.Fatalf("clipboard.NewStore: %v", err)
	}
	broker := events.NewBroker()

	adapter := &mockOSAdapter{seq: 1}
	adapter.setLocal("boot-host-text")
	bridge := clipbridge.NewBridge(adapter, 15*time.Millisecond, nil)
	bridge.SetPaused(false) // Default ON before first-admin signup (OwnerID == "")

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:          tokens,
		AuthService:     authSvc,
		FileService:     service.NewFileService(mem.Files(), mem.Shares(), localStore, nil),
		DBHealth:        mem,
		Storage:         localStore,
		MaxUploadBytes:  10 << 20,
		AllowedCIDRs:    lan.DefaultPrivateCIDRs(),
		EventBroker:     broker,
		Clipboard:       clipStore,
		ClipboardBridge: bridge,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	bridgeCtx, bridgeCancel := context.WithCancel(t.Context())
	bridgeDone := make(chan error, 1)
	go func() { bridgeDone <- bridge.Run(bridgeCtx) }()
	defer func() {
		bridgeCancel()
		<-bridgeDone
	}()
	time.Sleep(40 * time.Millisecond)

	// 1. Copy on host OS BEFORE first admin signs up: zero phantom SyncedOut / LastDirection / LastError.
	adapter.setLocal("pre-signup-host-secret")
	time.Sleep(60 * time.Millisecond)
	preSt := bridge.Status()
	if preSt.SyncedOut != 0 || preSt.PushedCount != 0 || preSt.LastDirection != "" || preSt.LastError != "" || preSt.Bound {
		t.Fatalf("expected zero phantom telemetry while unbound before signup, got %+v", preSt)
	}

	// 2. Copy immediately before first-admin HTTP registration (which calls h.clipBridge.SetOwner).
	adapter.setLocal("copied-just-before-signup")
	regBody, _ := json.Marshal(map[string]string{
		"email":    "admin-a@lan.local",
		"name":     "Admin A",
		"password": "StrongPassword#123",
	})
	regResp, err := srv.Client().Post(srv.URL+"/api/v1/auth/register", "application/json", bytes.NewReader(regBody))
	if err != nil {
		t.Fatalf("POST register admin-a: %v", err)
	}
	var adminAReg struct {
		User struct {
			ID string `json:"id"`
		} `json:"user"`
		Tokens struct {
			AccessToken string `json:"access_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(regResp.Body).Decode(&adminAReg); err != nil {
		t.Fatalf("decode admin-a register: %v", err)
	}
	regResp.Body.Close()
	if regResp.StatusCode != http.StatusCreated || adminAReg.User.ID == "" {
		t.Fatalf("expected 201 admin-a signup, got status=%d body=%+v", regResp.StatusCode, adminAReg)
	}
	time.Sleep(60 * time.Millisecond)

	// Pre-signup copies must NOT appear in Admin A's clipboard store!
	items, err := clipStore.List(adminAReg.User.ID)
	if err != nil || len(items) != 0 {
		t.Fatalf("pre-signup clipboard leaked into Admin A history: items=%+v err=%v", items, err)
	}

	// 3. Post-signup copy syncs into Admin A's clipboard store cleanly.
	adapter.setLocal("post-signup-hello")
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		items, _ = clipStore.List(adminAReg.User.ID)
		if len(items) == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if len(items) != 1 || items[0].Text != "post-signup-hello" {
		t.Fatalf("expected post-signup copy synced to Admin A, got %+v", items)
	}

	// 4. Create a second RoleAdmin user to verify caller-relative masking in bridgeStatus & toggleBridge.
	adminBID, err := domain.NewUUID()
	if err != nil {
		t.Fatalf("NewUUID admin-b: %v", err)
	}
	if err := mem.Users().Create(t.Context(), &domain.User{
		ID:           adminBID,
		Email:        "admin-b@lan.local",
		Name:         "Admin B",
		PasswordHash: "h",
		Role:         domain.RoleAdmin,
		CreatedAt:    time.Now().UTC(),
	}); err != nil {
		t.Fatalf("create admin-b: %v", err)
	}
	adminBPair, err := tokens.IssuePair(adminBID, "admin-b@lan.local", domain.RoleAdmin)
	if err != nil {
		t.Fatalf("IssuePair admin-b: %v", err)
	}

	// Admin B sending {"enabled": false} while Admin A owns the bridge must return caller-masked status
	// (bound=false, enabled=false, paused=true, no owner_id leak) and leave Admin A's bridge active!
	toggleBReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/clipboard/bridge", bytes.NewReader([]byte(`{"enabled":false}`)))
	toggleBReq.Header.Set("Content-Type", "application/json")
	toggleBReq.Header.Set("Authorization", "Bearer "+adminBPair.AccessToken)
	toggleBResp, err := srv.Client().Do(toggleBReq)
	if err != nil {
		t.Fatalf("Admin B POST bridge false: %v", err)
	}
	var toggleBSt map[string]any
	_ = json.NewDecoder(toggleBResp.Body).Decode(&toggleBSt)
	toggleBResp.Body.Close()
	if toggleBResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on Admin B toggle false, got %d", toggleBResp.StatusCode)
	}
	if toggleBSt["bound"] != false || toggleBSt["enabled"] != false || toggleBSt["paused"] != true {
		t.Fatalf("expected caller-masked status for non-owner Admin B on toggleBridge(false), got %v", toggleBSt)
	}
	if ownerField, exists := toggleBSt["owner_id"]; exists && ownerField != "" {
		t.Fatalf("toggleBridge(false) leaked Admin A owner_id to Admin B: %v", toggleBSt)
	}
	if liveSt := bridge.Status(); liveSt.Paused || liveSt.OwnerID != adminAReg.User.ID {
		t.Fatalf("Admin B toggle(false) unexpectedly altered Admin A's active bridge: %+v", liveSt)
	}

	// 5. POST /api/v1/clipboard/image rejects a 10000x10000 PNG decompression bomb at API ingress with 400.
	var bomb bytes.Buffer
	bomb.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	writePNGChunk := func(typ string, data []byte) {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(data)))
		bomb.Write(l[:])
		bomb.WriteString(typ)
		bomb.Write(data)
		c := crc32.NewIEEE()
		c.Write([]byte(typ))
		c.Write(data)
		var cb [4]byte
		binary.BigEndian.PutUint32(cb[:], c.Sum32())
		bomb.Write(cb[:])
	}
	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], 10000)
	binary.BigEndian.PutUint32(ihdr[4:8], 10000)
	ihdr[8] = 8
	ihdr[9] = 6
	writePNGChunk("IHDR", ihdr[:])
	writePNGChunk("IEND", nil)

	bombReq, _ := http.NewRequest(http.MethodPost, srv.URL+"/api/v1/clipboard/image", bytes.NewReader(bomb.Bytes()))
	bombReq.Header.Set("Content-Type", "image/png")
	bombReq.Header.Set("Authorization", "Bearer "+adminAReg.Tokens.AccessToken)
	bombResp, err := srv.Client().Do(bombReq)
	if err != nil {
		t.Fatalf("POST bomb PNG: %v", err)
	}
	bombResp.Body.Close()
	if bombResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 Bad Request for 10000x10000 PNG bomb at API ingress, got %d", bombResp.StatusCode)
	}
}
