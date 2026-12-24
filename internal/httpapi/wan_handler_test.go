package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/wan"
)

type fakeGuestListener struct {
	mu        sync.Mutex
	running   bool
	publicURL string
	startErr  error
	starts    int
	stops     int
}

func (f *fakeGuestListener) Start(_ context.Context, _ http.Handler) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.starts++
	if f.startErr != nil {
		return "", f.startErr
	}
	f.running = true
	if f.publicURL == "" {
		f.publicURL = "https://goshare-node.tail42.ts.net"
	}
	return f.publicURL, nil
}

func (f *fakeGuestListener) Stop() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.stops++
	f.running = false
	return nil
}

func (f *fakeGuestListener) Status() wan.GuestFunnelStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	u := ""
	if f.running {
		u = f.publicURL
	}
	return wan.GuestFunnelStatus{
		Enabled:   f.running,
		Running:   f.running,
		PublicURL: u,
	}
}

func TestWANGuestFunnelAdminKillSwitchAndMeshDirectoryMount(t *testing.T) {
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	masterKey := bytes.Repeat([]byte{0x55}, 32)
	envelope, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("w"), 32), "go-share-wan-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	signer, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "sign.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner: %v", err)
	}
	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), signer, "node-wan")
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	t.Cleanup(func() { _ = auditLog.Close() })

	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	authSvc.SetRegistrationMode("open")
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)

	adminPair, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "admin@lan.local",
		Name:     "Admin",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("register admin: %v", err)
	}
	memberPair, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "member@lan.local",
		Name:     "Member",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("register member: %v", err)
	}

	fakeListener := &fakeGuestListener{}
	guestRouter := httpapi.NewGuestFunnelRouter(httpapi.GuestRouterDeps{
		ShareService: shareSvc,
		FileService:  fileSvc,
		AuditLog:     auditLog,
	})
	funnelCtrl := wan.NewGuestFunnelController(t.Context(), fakeListener, guestRouter, 1<<30, 5)
	t.Cleanup(func() { _ = funnelCtrl.Close() })

	meshDirHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"records":[{"node_id":"self-1"}]}`))
	})

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:               tokens,
		AuthService:          authSvc,
		FileService:          fileSvc,
		ShareService:         shareSvc,
		DBHealth:             mem,
		Storage:              localStore,
		MaxUploadBytes:       10 << 20,
		AllowedCIDRs:         lan.DefaultPrivateCIDRs(),
		WANMode:              "guest-funnel",
		MeshDirectoryHandler: meshDirHandler,
		GuestFunnel:          funnelCtrl,
		GuestFunnelMaxBytes:  1 << 30,
		GuestFunnelRateRPS:   5,
		AuditLog:             auditLog,
	})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	// 1. Optional MeshDirectoryHandler mounted at GET /api/v1/mesh/directory under requireAuth
	unauthDir, err := http.Get(ts.URL + "/api/v1/mesh/directory")
	if err != nil {
		t.Fatalf("GET unauth mesh/directory: %v", err)
	}
	unauthDir.Body.Close()
	if unauthDir.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/mesh/directory: got %d, want 401", unauthDir.StatusCode)
	}

	memberDir := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/mesh/directory", memberPair.Tokens.AccessToken, nil)
	memberDir.Body.Close()
	if memberDir.StatusCode != http.StatusOK {
		t.Fatalf("authed GET /api/v1/mesh/directory: got %d, want 200", memberDir.StatusCode)
	}

	// 2. RBAC on GET/POST /api/v1/system/wan/guest-funnel: unauth=401, member=403
	unauthGF, err := http.Get(ts.URL + "/api/v1/system/wan/guest-funnel")
	if err != nil {
		t.Fatalf("GET unauth guest-funnel: %v", err)
	}
	unauthGF.Body.Close()
	if unauthGF.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unauth GET guest-funnel: got %d, want 401", unauthGF.StatusCode)
	}

	memGet := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/system/wan/guest-funnel", memberPair.Tokens.AccessToken, nil)
	memGet.Body.Close()
	if memGet.StatusCode != http.StatusForbidden {
		t.Fatalf("member GET guest-funnel: got %d, want 403", memGet.StatusCode)
	}

	memPost := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/system/wan/guest-funnel", memberPair.Tokens.AccessToken, map[string]any{"enabled": true})
	memPost.Body.Close()
	if memPost.StatusCode != http.StatusForbidden {
		t.Fatalf("member POST guest-funnel: got %d, want 403", memPost.StatusCode)
	}

	// 3. Admin GET initial status -> disabled
	admGet := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/system/wan/guest-funnel", adminPair.Tokens.AccessToken, nil)
	var st wan.GuestFunnelStatus
	_ = json.NewDecoder(admGet.Body).Decode(&st)
	admGet.Body.Close()
	if admGet.StatusCode != http.StatusOK || st.Enabled || st.Running || st.MaxUploadBytes != 1<<30 || st.RateLimitRPS != 5 {
		t.Fatalf("unexpected initial admin guest-funnel status: code=%d st=%+v", admGet.StatusCode, st)
	}

	// 4. Admin POST {enabled: true} -> starts GuestListener live
	admOn := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/system/wan/guest-funnel", adminPair.Tokens.AccessToken, map[string]any{"enabled": true})
	st = wan.GuestFunnelStatus{}
	_ = json.NewDecoder(admOn.Body).Decode(&st)
	admOn.Body.Close()
	if admOn.StatusCode != http.StatusOK || !st.Enabled || !st.Running || st.PublicURL != "https://goshare-node.tail42.ts.net" {
		t.Fatalf("unexpected enabled guest-funnel status: code=%d st=%+v", admOn.StatusCode, st)
	}

	// 5. Admin POST {enabled: false} -> instant kill switch stops GuestListener live
	admOff := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/system/wan/guest-funnel", adminPair.Tokens.AccessToken, map[string]any{"enabled": false})
	st = wan.GuestFunnelStatus{}
	_ = json.NewDecoder(admOff.Body).Decode(&st)
	admOff.Body.Close()
	if admOff.StatusCode != http.StatusOK || st.Enabled || st.Running || st.PublicURL != "" {
		t.Fatalf("unexpected stopped guest-funnel status: code=%d st=%+v", admOff.StatusCode, st)
	}
	if fakeListener.starts != 1 || fakeListener.stops != 1 {
		t.Fatalf("expected 1 start and 1 stop on GuestListener, got starts=%d stops=%d", fakeListener.starts, fakeListener.stops)
	}

	// 6. ErrTSNetNotBuilt returns 501 and records last_error cleanly
	fakeListener.startErr = wan.ErrTSNetNotBuilt
	admErr := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/system/wan/guest-funnel", adminPair.Tokens.AccessToken, map[string]any{"enabled": true})
	admErr.Body.Close()
	if admErr.StatusCode != http.StatusNotImplemented {
		t.Fatalf("expected 501 when tsnet is not built, got %d", admErr.StatusCode)
	}

	admAfterErr := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/system/wan/guest-funnel", adminPair.Tokens.AccessToken, nil)
	st = wan.GuestFunnelStatus{}
	_ = json.NewDecoder(admAfterErr.Body).Decode(&st)
	admAfterErr.Body.Close()
	if st.Enabled || st.Running || st.LastError == "" {
		t.Fatalf("expected last_error populated after failed start, got %+v", st)
	}
}

func TestGuestFunnelLiveShareDropURLsScopePublicAndSetupStatusKillSwitch(t *testing.T) {
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	masterKey := bytes.Repeat([]byte{0x66}, 32)
	envelope, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("f"), 32), "go-share-funnel-urls-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)
	dropSvc := service.NewDropService(fileSvc, 10<<20)

	adminPair, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "admin@lan.local",
		Name:     "Admin",
		Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("register admin: %v", err)
	}
	uploaded, err := fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:     adminPair.User.ID,
		FileName:    "deck.pdf",
		ContentType: "application/pdf",
		Content:     bytes.NewReader([]byte("%PDF-1.7 test")),
	})
	if err != nil {
		t.Fatalf("upload file: %v", err)
	}

	fakeListener := &fakeGuestListener{
		publicURL: "https://goshare-studio.tail42.ts.net",
	}
	guestRouter := httpapi.NewGuestFunnelRouter(httpapi.GuestRouterDeps{
		ShareService: shareSvc,
		FileService:  fileSvc,
		DropService:  dropSvc,
	})
	funnelCtrl := wan.NewGuestFunnelController(t.Context(), fakeListener, guestRouter, 1<<30, 5)
	t.Cleanup(func() { _ = funnelCtrl.Close() })

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:              tokens,
		AuthService:         authSvc,
		FileService:         fileSvc,
		ShareService:        shareSvc,
		DropService:         dropSvc,
		DBHealth:            mem,
		Storage:             localStore,
		MaxUploadBytes:      10 << 20,
		AllowedCIDRs:        lan.DefaultPrivateCIDRs(),
		ReachableURLs:       []string{"https://192.168.1.42:8443"},
		WANMode:             "guest-funnel",
		GuestFunnel:         funnelCtrl,
		GuestFunnelMaxBytes: 1 << 30,
		GuestFunnelRateRPS:  5,
	})
	ts := httptest.NewServer(handler)
	t.Cleanup(ts.Close)

	getSetupWANMode := func() string {
		resp, err := http.Get(ts.URL + "/api/v1/auth/setup-status")
		if err != nil {
			t.Fatalf("GET setup-status: %v", err)
		}
		defer resp.Body.Close()
		var body map[string]any
		if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
			t.Fatalf("decode setup-status: %v", err)
		}
		v, _ := body["wan_mode"].(string)
		return v
	}

	// 1. Before Guest Funnel is enabled, configured "guest-funnel" with disabled controller reports "off" / scope "lan".
	if got := getSetupWANMode(); got != "off" {
		t.Fatalf("setup-status wan_mode before enable = %q, want off", got)
	}
	createLinkOff := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/files/"+uploaded.ID+"/links", adminPair.Tokens.AccessToken, map[string]any{})
	var linkOffResp map[string]any
	_ = json.NewDecoder(createLinkOff.Body).Decode(&linkOffResp)
	createLinkOff.Body.Close()
	if createLinkOff.StatusCode != http.StatusCreated {
		t.Fatalf("create link while off: status=%d", createLinkOff.StatusCode)
	}
	if linkOffResp["scope"] != "lan" {
		t.Fatalf("create link scope while funnel off = %v, want lan", linkOffResp["scope"])
	}
	if shareURL, _ := linkOffResp["share_url"].(string); strings.Contains(shareURL, ".ts.net") {
		t.Fatalf("create link share_url while funnel off leaked ts.net: %q", shareURL)
	}

	// 2. Toggle Guest Funnel ON via live admin kill switch.
	toggleOn := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/system/wan/guest-funnel", adminPair.Tokens.AccessToken, map[string]any{"enabled": true})
	toggleOn.Body.Close()
	if toggleOn.StatusCode != http.StatusOK {
		t.Fatalf("toggle guest-funnel on: status=%d", toggleOn.StatusCode)
	}

	if got := getSetupWANMode(); got != "guest-funnel" {
		t.Fatalf("setup-status wan_mode after enable = %q, want guest-funnel", got)
	}

	// Create share link -> emits https://goshare-studio.tail42.ts.net/s/<token> + scope: "public".
	createLinkOn := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/files/"+uploaded.ID+"/links", adminPair.Tokens.AccessToken, map[string]any{})
	var linkOnResp map[string]any
	_ = json.NewDecoder(createLinkOn.Body).Decode(&linkOnResp)
	createLinkOn.Body.Close()
	if createLinkOn.StatusCode != http.StatusCreated {
		t.Fatalf("create link while funnel on: status=%d", createLinkOn.StatusCode)
	}
	tokenOn, _ := linkOnResp["token"].(string)
	wantShareURL := "https://goshare-studio.tail42.ts.net/s/" + tokenOn
	if linkOnResp["scope"] != "public" || linkOnResp["share_url"] != wantShareURL {
		t.Fatalf("create link while funnel on: got scope=%v share_url=%v, want public & %q", linkOnResp["scope"], linkOnResp["share_url"], wantShareURL)
	}

	// List links -> all items carry scope: "public" and public Funnel URL.
	listLinksOn := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/files/"+uploaded.ID+"/links", adminPair.Tokens.AccessToken, nil)
	var listLinksOnResp struct {
		Items []struct {
			URL   string `json:"url"`
			Scope string `json:"scope"`
		} `json:"items"`
	}
	_ = json.NewDecoder(listLinksOn.Body).Decode(&listLinksOnResp)
	listLinksOn.Body.Close()
	if len(listLinksOnResp.Items) == 0 || listLinksOnResp.Items[0].Scope != "public" || !strings.HasPrefix(listLinksOnResp.Items[0].URL, "https://goshare-studio.tail42.ts.net/s/") {
		t.Fatalf("list links while funnel on: %+v", listLinksOnResp.Items)
	}

	// Create drop session -> emits https://goshare-studio.tail42.ts.net/drop?pin=<pin> + scope: "public".
	createDropOn := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/drop-sessions", adminPair.Tokens.AccessToken, map[string]any{"description": "Client files"})
	var dropOnResp map[string]any
	_ = json.NewDecoder(createDropOn.Body).Decode(&dropOnResp)
	createDropOn.Body.Close()
	if createDropOn.StatusCode != http.StatusCreated {
		t.Fatalf("create drop session while funnel on: status=%d", createDropOn.StatusCode)
	}
	pinOn, _ := dropOnResp["pin"].(string)
	wantDropURL := "https://goshare-studio.tail42.ts.net/drop?pin=" + pinOn
	if dropOnResp["scope"] != "public" || dropOnResp["drop_url"] != wantDropURL {
		t.Fatalf("create drop while funnel on: got scope=%v drop_url=%v, want public & %q", dropOnResp["scope"], dropOnResp["drop_url"], wantDropURL)
	}

	// List drop sessions -> scope: "public" and public Funnel drop_url.
	listDropsOn := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/drop-sessions", adminPair.Tokens.AccessToken, nil)
	var listDropsOnResp struct {
		Items []struct {
			DropURL string `json:"drop_url"`
			Scope   string `json:"scope"`
		} `json:"items"`
	}
	_ = json.NewDecoder(listDropsOn.Body).Decode(&listDropsOnResp)
	listDropsOn.Body.Close()
	if len(listDropsOnResp.Items) != 1 || listDropsOnResp.Items[0].Scope != "public" || listDropsOnResp.Items[0].DropURL != wantDropURL {
		t.Fatalf("list drop sessions while funnel on: %+v", listDropsOnResp.Items)
	}

	// 3. Toggle Guest Funnel OFF via kill switch -> setup-status & URLs immediately revert to "off" / "lan".
	toggleOff := doAuthedJSON(t, http.MethodPost, ts.URL+"/api/v1/system/wan/guest-funnel", adminPair.Tokens.AccessToken, map[string]any{"enabled": false})
	toggleOff.Body.Close()
	if toggleOff.StatusCode != http.StatusOK {
		t.Fatalf("toggle guest-funnel off: status=%d", toggleOff.StatusCode)
	}

	if got := getSetupWANMode(); got != "off" {
		t.Fatalf("setup-status wan_mode after kill switch = %q, want off", got)
	}

	listLinksOff := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/files/"+uploaded.ID+"/links", adminPair.Tokens.AccessToken, nil)
	var listLinksOffResp struct {
		Items []struct {
			URL   string `json:"url"`
			Scope string `json:"scope"`
		} `json:"items"`
	}
	_ = json.NewDecoder(listLinksOff.Body).Decode(&listLinksOffResp)
	listLinksOff.Body.Close()
	if len(listLinksOffResp.Items) == 0 || listLinksOffResp.Items[0].Scope != "lan" || strings.Contains(listLinksOffResp.Items[0].URL, ".ts.net") {
		t.Fatalf("list links after kill switch should revert to lan: %+v", listLinksOffResp.Items)
	}

	listDropsOff := doAuthedJSON(t, http.MethodGet, ts.URL+"/api/v1/drop-sessions", adminPair.Tokens.AccessToken, nil)
	var listDropsOffResp struct {
		Items []struct {
			DropURL string `json:"drop_url"`
			Scope   string `json:"scope"`
		} `json:"items"`
	}
	_ = json.NewDecoder(listDropsOff.Body).Decode(&listDropsOffResp)
	listDropsOff.Body.Close()
	if len(listDropsOffResp.Items) != 1 || listDropsOffResp.Items[0].Scope != "lan" || strings.Contains(listDropsOffResp.Items[0].DropURL, ".ts.net") {
		t.Fatalf("list drops after kill switch should revert to lan: %+v", listDropsOffResp.Items)
	}

	// 4. Verify tsnet WAN mode maps to scope: "overlay".
	tsnetHandler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		ShareService:   shareSvc,
		DropService:    dropSvc,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		ReachableURLs:  []string{"https://100.80.12.5:8443"},
		WANMode:        "tsnet",
		RateLimitRPS:   100,
		RateLimitBurst: 200,
	})
	tsnetSrv := httptest.NewServer(tsnetHandler)
	t.Cleanup(tsnetSrv.Close)
	tsnetLink := doAuthedJSON(t, http.MethodPost, tsnetSrv.URL+"/api/v1/files/"+uploaded.ID+"/links", adminPair.Tokens.AccessToken, map[string]any{})
	var tsnetLinkResp map[string]any
	_ = json.NewDecoder(tsnetLink.Body).Decode(&tsnetLinkResp)
	tsnetLink.Body.Close()
	if tsnetLink.StatusCode != http.StatusCreated || tsnetLinkResp["scope"] != "overlay" {
		t.Fatalf("tsnet share link: status=%d scope=%v, want 201 & overlay", tsnetLink.StatusCode, tsnetLinkResp["scope"])
	}
}
