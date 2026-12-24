package wan

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func TestTSNetStubReturnsActionableError(t *testing.T) {
	if TSNetBuildEnabled() {
		t.Skip("built with -tags tsnet")
	}

	prov := NewTSNetProvider(OverlayConfig{
		Hostname:   "StudioMac.local",
		ControlURL: "https://headscale.example.org",
	})
	if _, err := prov.Start(context.Background()); !errors.Is(err, ErrTSNetNotBuilt) {
		t.Fatalf("expected ErrTSNetNotBuilt from Start, got %v", err)
	}
	if _, err := prov.ListenTLS("tcp", ":443"); !errors.Is(err, ErrTSNetNotBuilt) {
		t.Fatalf("expected ErrTSNetNotBuilt from ListenTLS, got %v", err)
	}
	if prov.AuthURL() != "" {
		t.Fatalf("expected empty AuthURL on stub, got %q", prov.AuthURL())
	}
	st := prov.Status()
	if st.Running || st.Connected {
		t.Fatalf("expected stub status not running/connected, got %+v", st)
	}
	for _, want := range []string{"make build-wan", "-tags tsnet", "go-share-wan"} {
		if !strings.Contains(st.LastError, want) {
			t.Fatalf("expected stub error to mention %q, got %q", want, st.LastError)
		}
	}
	if err := prov.Close(); err != nil {
		t.Fatalf("stub Close returned error: %v", err)
	}

	funnel := NewTSNetFunnelListener(GuestFunnelConfig{
		MaxUploadBytes: 1 << 30,
		RateLimitRPS:   5,
	})
	if _, err := funnel.Start(context.Background(), http.NotFoundHandler()); !errors.Is(err, ErrTSNetNotBuilt) {
		t.Fatalf("expected ErrTSNetNotBuilt from Funnel stub Start, got %v", err)
	}
	fst := funnel.Status()
	if fst.Running || fst.Enabled || fst.MaxUploadBytes != 1<<30 || fst.RateLimitRPS != 5 {
		t.Fatalf("unexpected funnel stub status: %+v", fst)
	}
	if err := funnel.Stop(); err != nil {
		t.Fatalf("funnel stub Stop returned error: %v", err)
	}
}

func TestEnsureStateDirPermissionsAndValidation(t *testing.T) {
	if _, err := EnsureStateDir("   "); err == nil {
		t.Fatal("expected empty state dir to fail")
	}
	dir := filepath.Join(t.TempDir(), "nested", "tsnet")
	got, err := EnsureStateDir(dir)
	if err != nil {
		t.Fatalf("EnsureStateDir: %v", err)
	}
	info, err := os.Stat(got)
	if err != nil {
		t.Fatalf("Stat(%s): %v", got, err)
	}
	if !info.IsDir() {
		t.Fatalf("expected directory at %s", got)
	}
	if runtime.GOOS != "windows" {
		if perm := info.Mode().Perm(); perm != 0o700 {
			t.Fatalf("expected 0700 permissions on tsnet state dir, got %o", perm)
		}
	}
}

func TestSanitizeHostname(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"StudioMac.local", "studiomac"},
		{"Go-Share (Office)!", "go-share-office"},
		{"  my_nas.internal  ", "my-nas"},
		{"---", "go-share"},
		{"", "go-share"},
		{strings.Repeat("a", 80), strings.Repeat("a", 63)},
	}
	for _, tc := range cases {
		if got := SanitizeHostname(tc.in); got != tc.want {
			t.Fatalf("SanitizeHostname(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

type mockGuestListener struct {
	mu        sync.Mutex
	running   bool
	publicURL string
	startErr  error
	stopErr   error
	starts    int
	stops     int
	lastH     http.Handler
}

func (m *mockGuestListener) Start(_ context.Context, h http.Handler) (string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.starts++
	m.lastH = h
	if m.startErr != nil {
		return "", m.startErr
	}
	m.running = true
	if m.publicURL == "" {
		m.publicURL = "https://studio.tail1234.ts.net"
	}
	return m.publicURL, nil
}

func (m *mockGuestListener) Stop() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.stops++
	m.running = false
	return m.stopErr
}

func (m *mockGuestListener) Status() GuestFunnelStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	u := ""
	if m.running {
		u = m.publicURL
	}
	return GuestFunnelStatus{
		Enabled:   m.running,
		Running:   m.running,
		PublicURL: u,
	}
}

func TestGuestFunnelControllerLiveToggleAndErrorHandling(t *testing.T) {
	mock := &mockGuestListener{publicURL: "https://goshare-box.tail9999.ts.net/"}
	ctrl := NewGuestFunnelController(context.Background(), mock, http.NotFoundHandler(), 512<<20, 5)

	initial := ctrl.Status()
	if initial.Enabled || initial.Running || initial.PublicURL != "" || initial.MaxUploadBytes != 512<<20 || initial.RateLimitRPS != 5 {
		t.Fatalf("unexpected initial status: %+v", initial)
	}

	// Live start
	st, err := ctrl.SetEnabled(true)
	if err != nil {
		t.Fatalf("SetEnabled(true): %v", err)
	}
	if !st.Enabled || !st.Running || st.PublicURL != "https://goshare-box.tail9999.ts.net" || st.LastError != "" {
		t.Fatalf("unexpected running status: %+v", st)
	}
	if ctrl.PublicURL() != "https://goshare-box.tail9999.ts.net" {
		t.Fatalf("unexpected PublicURL: %q", ctrl.PublicURL())
	}

	// Idempotent start should not call listener.Start again
	if _, err := ctrl.SetEnabled(true); err != nil {
		t.Fatalf("idempotent SetEnabled(true): %v", err)
	}
	if mock.starts != 1 {
		t.Fatalf("expected 1 Start call on idempotent enable, got %d", mock.starts)
	}

	// Instant kill switch (live stop)
	st, err = ctrl.SetEnabled(false)
	if err != nil {
		t.Fatalf("SetEnabled(false): %v", err)
	}
	if st.Enabled || st.Running || st.PublicURL != "" || st.LastError != "" {
		t.Fatalf("unexpected stopped status: %+v", st)
	}
	if mock.stops != 1 {
		t.Fatalf("expected 1 Stop call, got %d", mock.stops)
	}

	// Start failure records last_error cleanly
	mock.startErr = ErrTSNetNotBuilt
	st, err = ctrl.SetEnabled(true)
	if !errors.Is(err, ErrTSNetNotBuilt) {
		t.Fatalf("expected ErrTSNetNotBuilt, got %v", err)
	}
	if st.Enabled || st.Running || st.LastError == "" {
		t.Fatalf("expected disabled status with last_error set, got %+v", st)
	}
}
