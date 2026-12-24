package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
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
