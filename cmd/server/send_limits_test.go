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
	"go-share/internal/termui"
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

func TestUploadFileResumableWithUITTYProgressAndAbort(t *testing.T) {
	srv := newRateLimitedNode(t, 50, 100)
	client := newUploadHTTPClient(30 * time.Second)
	token, err := resolveAuthToken(t.Context(), client, srv.URL, meshCLIOptions{
		email:    "limits@example.com",
		password: "Test-Only-Pass-4821",
	})
	if err != nil {
		t.Fatalf("resolveAuthToken: %v", err)
	}

	srcPath := filepath.Join(t.TempDir(), "sample.bin")
	payload := make([]byte, 384<<10) // 384 KiB across 3 chunks
	_, _ = rand.Read(payload)
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}

	opts := meshCLIOptions{
		encryptionMode: "managed",
		chunkSize:      128 << 10,
	}

	// 1. Simulated TrueColor TTY: emits live Signal progress bar + verified ✓ line, zero Cyan.
	var ttyBuf bytes.Buffer
	ttyUI := termui.NewWithCaps(&ttyBuf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.ProfileTrueColor,
		Width:   100,
	})
	if _, err := uploadFileResumableWithUI(t.Context(), client, srv.URL, token, srcPath, "media", opts, ttyUI); err != nil {
		t.Fatalf("uploadFileResumableWithUI (TTY): %v", err)
	}
	ttyOut := ttyBuf.String()
	if !strings.Contains(ttyOut, "\r\x1b[2K") {
		t.Fatalf("expected TTY progress bar redraw/clear escape, got %q", ttyOut)
	}
	if !strings.Contains(ttyOut, "\x1b[38;2;16;185;129m") {
		t.Fatalf("expected Brand Signal #10B981 in TTY output, got %q", ttyOut)
	}
	if strings.Contains(ttyOut, "[36m") || strings.Contains(ttyOut, "1;36m") {
		t.Fatalf("found forbidden Cyan ANSI in TTY output: %q", ttyOut)
	}
	plainTTY := termui.StripANSI(ttyOut)
	for _, want := range []string{"✓ media/sample.bin", "384.0 KiB", "SHA-384 verified"} {
		if !strings.Contains(plainTTY, want) {
			t.Fatalf("TTY summary missing %q; got %q", want, plainTTY)
		}
	}

	// 2. Non-TTY: zero ANSI, zero carriage returns, preserves [OK] compatibility line.
	var plainBuf bytes.Buffer
	if _, err := uploadFileResumableWithResult(t.Context(), client, srv.URL, token, srcPath, "media", opts, &plainBuf); err != nil {
		t.Fatalf("uploadFileResumableWithResult (plain): %v", err)
	}
	plainOut := plainBuf.String()
	if strings.Contains(plainOut, "\x1b[") || strings.Contains(plainOut, "\r") {
		t.Fatalf("non-TTY upload emitted ANSI or CR: %q", plainOut)
	}
	if !strings.Contains(plainOut, "[OK] media/sample.bin (393216 bytes,") || !strings.Contains(plainOut, "SHA-384 verified)") {
		t.Fatalf("non-TTY upload format mismatch: %q", plainOut)
	}

	// 3. Failing PATCH mid-upload calls pb.Abort() cleanly without committing a verified line.
	failSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.Method {
		case http.MethodPost:
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"sess-abort"}`))
		case http.MethodPatch:
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer failSrv.Close()

	var abortBuf bytes.Buffer
	abortUI := termui.NewWithCaps(&abortBuf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.Profile256,
		Width:   90,
	})
	if _, err := uploadFileResumableWithUI(t.Context(), failSrv.Client(), failSrv.URL, "tok", srcPath, "", opts, abortUI); err == nil {
		t.Fatal("expected error on failing chunk upload")
	}
	if !strings.HasSuffix(abortBuf.String(), "\r\x1b[2K") {
		t.Fatalf("expected pb.Abort() to clear partial TTY bar at end, got %q", abortBuf.String())
	}
	if strings.Contains(abortBuf.String(), "SHA-384 verified") {
		t.Fatalf("aborted upload must not print verified summary: %q", abortBuf.String())
	}
}

func TestAdaptiveUploadChunkSize(t *testing.T) {
	cases := []struct {
		total     int64
		requested int64
		want      int64
	}{
		{total: 1 << 20, requested: 0, want: defaultUploadChunkSize},
		{total: 31 << 20, requested: 0, want: defaultUploadChunkSize},
		{total: 32 << 20, requested: 0, want: mediumUploadChunkSize},
		{total: 127 << 20, requested: 0, want: mediumUploadChunkSize},
		{total: 128 << 20, requested: 0, want: largeUploadChunkSize},
		{total: 512 << 20, requested: 0, want: largeUploadChunkSize},
		{total: 512 << 20, requested: 2 << 20, want: 2 << 20},
	}
	for _, tc := range cases {
		if got := adaptiveUploadChunkSize(tc.total, tc.requested); got != tc.want {
			t.Fatalf("adaptiveUploadChunkSize(%d, %d) = %d, want %d", tc.total, tc.requested, got, tc.want)
		}
	}
}
