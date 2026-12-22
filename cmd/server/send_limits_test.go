package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

// A node with a tight request limit, and an account on it.
func newRateLimitedNode(t *testing.T, rps float64, burst int) *httptest.Server {
	t.Helper()
	mem := memory.NewStore()
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	envCipher, err := crypto.NewEnvelopeCipher(key, 10000)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := auth.NewTokenManager(key, "go-share-test", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	const maxUpload = 64 << 20
	authSvc := service.NewAuthService(mem.Users(), crypto.NewPasswordHasher(10000), tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	uploads, err := service.NewUploadSessionManager(t.TempDir(), fileSvc, maxUpload, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := authSvc.Register(context.Background(), service.RegisterInput{
		Email: "limits@example.com", Name: "Limits", Password: "Test-Only-Pass-4821",
	}); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		UploadService:  uploads,
		DBHealth:       mem,
		Storage:        store,
		MaxUploadBytes: maxUpload,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		LANOnly:        true,
		RateLimitRPS:   rps,
		RateLimitBurst: burst,
	}))
	t.Cleanup(srv.Close)
	return srv
}

func sendForTest(t *testing.T, srv *httptest.Server, path string, extra ...string) string {
	t.Helper()
	t.Setenv("XDG_CONFIG_HOME", t.TempDir())
	var out, errOut bytes.Buffer
	args := append([]string{path, "--to", srv.URL, "--email", "limits@example.com", "--password", "Test-Only-Pass-4821"}, extra...)
	if err := runSend(args, &out, &errOut); err != nil {
		t.Fatalf("send: %v\n%s%s", err, out.String(), errOut.String())
	}
	return out.String()
}

// The limits here are the defaults every node ships with.
func TestSendLargeFileWithDefaultRateLimit(t *testing.T) {
	srv := newRateLimitedNode(t, 20, 40)
	path := filepath.Join(t.TempDir(), "clip.mov")
	data := make([]byte, 40<<20)
	_, _ = rand.Read(data)
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if out := sendForTest(t, srv, path); !strings.Contains(out, "SHA-384 verified") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// Once the limit is reached, send waits and carries on; every byte still arrives in order.
func TestSendWaitsWhenRateLimited(t *testing.T) {
	srv := newRateLimitedNode(t, 6, 3)
	dir := filepath.Join(t.TempDir(), "photos")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	data := make([]byte, 5<<20)
	_, _ = rand.Read(data)
	for _, name := range []string{"a.jpg", "b.jpg"} {
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if out := sendForTest(t, srv, dir, "--chunk-size", "2097152"); !strings.Contains(out, "Sent 2 file(s)") {
		t.Fatalf("unexpected output: %s", out)
	}
}

// A lockout asks for a long wait, or none at all. Neither is ours to sit out.
func TestRateLimitRetryLeavesLockoutsAlone(t *testing.T) {
	for _, retryAfter := range []string{"", "60", "soon"} {
		calls := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			calls++
			if retryAfter != "" {
				w.Header().Set("Retry-After", retryAfter)
			}
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		resp, err := newUploadHTTPClient(5*time.Second).Post(srv.URL, "text/plain", strings.NewReader("x"))
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		srv.Close()
		if resp.StatusCode != http.StatusTooManyRequests || calls != 1 {
			t.Fatalf("Retry-After %q: status %d after %d calls", retryAfter, resp.StatusCode, calls)
		}
	}
}

func TestPeerDialURLFallsBackToAddress(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	port := netip.MustParseAddrPort(ln.Addr().String()).Port()
	closed, err := net.Listen("tcp4", "127.0.0.2:0") // nothing answers on this address at the peer's port
	if err == nil {
		defer closed.Close()
	}
	peer := mdns.DiscoveredPeer{
		Hostname: "goshare-no-such-computer.local",
		Addrs:    []netip.Addr{netip.MustParseAddr("127.0.0.2"), netip.MustParseAddr("127.0.0.1")},
		Port:     port,
		TXT:      map[string]string{"tls": "true"},
	}
	want := "https://" + ln.Addr().String()
	if got := peerDialURL(context.Background(), peer); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	// A name that can be looked up is kept, so certificates are checked against it
	peer.Hostname = "localhost"
	if got := peerDialURL(context.Background(), peer); got != peer.URL() {
		t.Fatalf("got %s, want %s", got, peer.URL())
	}
}
