package httpapi

import (
	"bytes"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/rooms"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func TestPreferredShareBaseURLForMobileQR(t *testing.T) {
	reachable := []string{
		"http://goshare-sambit-avb-s14o.local:8080",
		"http://192.168.0.129:8080",
		"http://127.0.0.1:8080",
	}

	cases := []struct {
		name      string
		host      string
		reachable []string
		want      string
	}{
		{"localhost resolves to LAN IP", "localhost:8080", reachable, "http://192.168.0.129:8080"},
		{"127.0.0.1 resolves to LAN IP", "127.0.0.1:8080", reachable, "http://192.168.0.129:8080"},
		{"mDNS .local resolves to LAN IP", "goshare-sambit-avb-s14o.local:8080", reachable, "http://192.168.0.129:8080"},
		{"LAN IP is preserved", "192.168.0.129:8080", reachable, "http://192.168.0.129:8080"},
		{"custom DNS host is preserved", "files.home.arpa:8080", reachable, "http://files.home.arpa:8080"},
		{"PUBLIC_BASE_URL takes precedence over LAN IP for localhost", "localhost:8080", []string{"https://share.example.com", "http://192.168.0.129:8080"}, "https://share.example.com"},
		{"loopback fallback when no LAN URL exists", "127.0.0.1:9999", []string{"http://127.0.0.1:9999"}, "http://127.0.0.1:9999"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "http://"+tc.host+"/api/v1/s/tok/qr", nil)
			req.Host = tc.host
			got := preferredShareBaseURL(req, tc.reachable, "", nil)
			if got != tc.want {
				t.Fatalf("preferredShareBaseURL(host=%q) = %q, want %q", tc.host, got, tc.want)
			}
		})
	}
}

func TestSanitizeLogPathRedactsTokensAndRoomCodes(t *testing.T) {
	cases := map[string]string{
		"/api/v1/s/secretToken123/download":   "/api/v1/s/[REDACTED]/download",
		"/api/v1/drop/482910":                 "/api/v1/drop/[REDACTED]",
		"/api/v1/stream/liveStreamBearerTok":  "/api/v1/stream/[REDACTED]",
		"/api/v1/rooms/K9P4X2/events":         "/api/v1/rooms/[REDACTED]/events",
		"/room/K9P4X2":                        "/room/[REDACTED]",
		"/s/secretToken123":                   "/s/[REDACTED]",
		"/api/v1/rooms":                       "/api/v1/rooms",
		"/api/v1/files/1234/download":         "/api/v1/files/1234/download",
	}
	for in, want := range cases {
		if got := sanitizeLogPath(in); got != want {
			t.Fatalf("sanitizeLogPath(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPreferredShareBaseURLRejectsMalformedHostHeaders(t *testing.T) {
	reachable := []string{"https://192.168.0.129:8443"}
	for _, badHost := range []string{
		"evil.com/phish",
		"victim@evil.com",
		"evil.com?next=1",
		"evil.com\r\nX-Injected: 1",
	} {
		req := httptest.NewRequest(http.MethodGet, "http://localhost/api/v1/s/tok/qr", nil)
		req.Host = badHost
		if got := preferredShareBaseURL(req, reachable, "", nil); got != "https://192.168.0.129:8443" {
			t.Fatalf("expected fallback to reachable LAN URL for bad Host %q, got %q", badHost, got)
		}
	}
}

func TestPreferredShareBaseURLProxyPublicBaseURLAndHTTPSHardening(t *testing.T) {
	trustedProxy := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32"), netip.MustParsePrefix("10.0.0.0/8")}
	reachable := []string{"http://192.168.0.129:8080"}

	t.Run("TLS_MODE=off + PUBLIC_BASE_URL + trusted proxy emits https PUBLIC_BASE_URL", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://files.example.com/api/v1/s/tok/qr", nil)
		req.RemoteAddr = "10.0.0.5:44321"
		req.Host = "files.example.com"
		req.Header.Set("X-Forwarded-Proto", "https")
		got := preferredShareBaseURL(req, reachable, "https://files.example.com/", trustedProxy)
		if got != "https://files.example.com" {
			t.Fatalf("got %q, want https://files.example.com", got)
		}
	})

	t.Run("TLS_MODE=off + PUBLIC_BASE_URL matches host without TRUSTED_PROXIES", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://files.example.com/api/v1/s/tok/qr", nil)
		req.RemoteAddr = "192.168.0.50:55555"
		req.Host = "files.example.com"
		got := preferredShareBaseURL(req, reachable, "https://files.example.com", nil)
		if got != "https://files.example.com" {
			t.Fatalf("got %q, want https://files.example.com", got)
		}
	})

	t.Run("trusted proxy X-Forwarded-Proto upgrades scheme when PUBLIC_BASE_URL unset", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://files.example.com/api/v1/s/tok/qr", nil)
		req.RemoteAddr = "10.0.0.5:44321"
		req.Host = "files.example.com"
		req.Header.Set("X-Forwarded-Proto", "https")
		if !isRequestHTTPS(req, trustedProxy) {
			t.Fatal("expected isRequestHTTPS=true from trusted proxy")
		}
		got := preferredShareBaseURL(req, reachable, "", trustedProxy)
		if got != "https://files.example.com" {
			t.Fatalf("got %q, want https://files.example.com", got)
		}
	})

	t.Run("untrusted peer spoofing X-Forwarded-Proto over HTTP is ignored", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "http://192.168.0.129:8080/api/v1/auth/login", nil)
		req.RemoteAddr = "192.168.0.99:55555"
		req.Host = "192.168.0.129:8080"
		req.Header.Set("X-Forwarded-Proto", "https")
		if isRequestHTTPS(req, trustedProxy) {
			t.Fatal("expected isRequestHTTPS=false for untrusted peer spoofing X-Forwarded-Proto")
		}
		if isRequestHTTPS(req, nil) {
			t.Fatal("expected isRequestHTTPS=false when trustedProxies is empty")
		}
		got := preferredShareBaseURL(req, reachable, "", trustedProxy)
		if got != "http://192.168.0.129:8080" {
			t.Fatalf("got %q, want http://192.168.0.129:8080", got)
		}
	})

	t.Run("direct TLS connection is always HTTPS", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "https://192.168.0.129:8443/api/v1/auth/login", nil)
		req.TLS = &tls.ConnectionState{}
		if !isRequestHTTPS(req, nil) {
			t.Fatal("expected isRequestHTTPS=true for direct TLS connection")
		}
	})
}

func TestCORSMiddlewareCredentialsAndVaryOrigin(t *testing.T) {
	specific := CORSMiddleware([]string{"https://app.example.com"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/auth/me", nil)
	req.Header.Set("Origin", "https://app.example.com")
	rec := httptest.NewRecorder()
	specific.ServeHTTP(rec, req)
	if rec.Header().Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("unexpected ACAO: %q", rec.Header().Get("Access-Control-Allow-Origin"))
	}
	if rec.Header().Get("Access-Control-Allow-Credentials") != "true" {
		t.Fatalf("expected Access-Control-Allow-Credentials=true for specific origin, got %q", rec.Header().Get("Access-Control-Allow-Credentials"))
	}
	if !strings.Contains(rec.Header().Get("Vary"), "Origin") {
		t.Fatalf("expected Vary: Origin, got %q", rec.Header().Get("Vary"))
	}

	// Wildcard origin must NOT emit Access-Control-Allow-Credentials: true.
	wildcard := CORSMiddleware([]string{"*"})(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	recW := httptest.NewRecorder()
	wildcard.ServeHTTP(recW, req)
	if recW.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("expected wildcard ACAO, got %q", recW.Header().Get("Access-Control-Allow-Origin"))
	}
	if recW.Header().Get("Access-Control-Allow-Credentials") != "" {
		t.Fatalf("wildcard CORS must not emit Access-Control-Allow-Credentials, got %q", recW.Header().Get("Access-Control-Allow-Credentials"))
	}
}

func TestLiveURLProviderUpdatesAllHandlersAndRoomTxtMounted(t *testing.T) {
	var liveURLs atomic.Pointer[[]string]
	initial := []string{"https://192.168.1.10:8443"}
	liveURLs.Store(&initial)

	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000)
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x22}, 32), 1000)
	tokens, _ := auth.NewTokenManager([]byte("test-live-url-provider-secret-32-bytes!"), "go-share", time.Hour, 24*time.Hour)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)
	dropSvc := service.NewDropService(fileSvc, 10<<20)
	roomMgr, _ := rooms.NewManager("")
	defer roomMgr.Close()

	reg, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "live@lan.local",
		Name:     "Live",
		Password: "Password123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	file, err := fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:        reg.User.ID,
		FileName:       "clip.mp4",
		ContentType:    "video/mp4",
		EncryptionMode: domain.EncryptionManaged,
		Content:        bytes.NewReader([]byte("video-bytes")),
	})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}

	h := NewHandler(Dependencies{
		Logger:                slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:                tokens,
		AuthService:           authSvc,
		FileService:           fileSvc,
		ShareService:          shareSvc,
		DropService:           dropSvc,
		Rooms:                 roomMgr,
		DBHealth:              mem,
		Storage:               store,
		MaxUploadBytes:        10 << 20,
		AllowedCIDRs:          lan.DefaultPrivateCIDRs(),
		ReachableURLsProvider: func() []string { return *liveURLs.Load() },
	})

	// Simulate DHCP lease change without server restart.
	updated := []string{"https://192.168.1.99:8443"}
	liveURLs.Store(&updated)

	doAuthReq := func(method, path string) map[string]any {
		t.Helper()
		req := httptest.NewRequest(method, "http://localhost:8443"+path, nil)
		req.Host = "localhost:8443"
		req.RemoteAddr = "127.0.0.1:50000"
		req.Header.Set("Authorization", "Bearer "+reg.Tokens.AccessToken)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code < 200 || rec.Code >= 300 {
			t.Fatalf("%s %s failed: status=%d body=%s", method, path, rec.Code, rec.Body.String())
		}
		var out map[string]any
		_ = json.NewDecoder(rec.Body).Decode(&out)
		return out
	}

	netResp := doAuthReq(http.MethodGet, "/api/v1/system/network")
	gotNetURLs, _ := netResp["reachable_urls"].([]any)
	if len(gotNetURLs) != 1 || gotNetURLs[0] != "https://192.168.1.99:8443" {
		t.Fatalf("expected live updated /system/network URL, got %+v", netResp["reachable_urls"])
	}

	shareResp := doAuthReq(http.MethodPost, "/api/v1/files/"+file.ID+"/links")
	if !strings.HasPrefix(shareResp["share_url"].(string), "https://192.168.1.99:8443/s/") {
		t.Fatalf("expected updated share_url, got %q", shareResp["share_url"])
	}

	dropResp := doAuthReq(http.MethodPost, "/api/v1/drop-sessions")
	if !strings.HasPrefix(dropResp["drop_url"].(string), "https://192.168.1.99:8443/drop?pin=") {
		t.Fatalf("expected updated drop_url, got %q", dropResp["drop_url"])
	}

	roomResp := doAuthReq(http.MethodPost, "/api/v1/rooms")
	if !strings.HasPrefix(roomResp["share_url"].(string), "https://192.168.1.99:8443/room/") {
		t.Fatalf("expected updated room share_url, got %q", roomResp["share_url"])
	}

	streamResp := doAuthReq(http.MethodPost, "/api/v1/files/"+file.ID+"/stream-token")
	if !strings.HasPrefix(streamResp["stream_url"].(string), "https://192.168.1.99:8443/api/v1/stream/") {
		t.Fatalf("expected updated stream_url, got %q", streamResp["stream_url"])
	}

	// Verify /room.txt is registered in the router (routed to webui.ServeAsset, NOT the API JSON 404 handler).
	reqRoomTxt := httptest.NewRequest(http.MethodGet, "http://localhost:8443/room.txt", nil)
	reqRoomTxt.RemoteAddr = "127.0.0.1:50000"
	recRoomTxt := httptest.NewRecorder()
	h.ServeHTTP(recRoomTxt, reqRoomTxt)
	if strings.Contains(recRoomTxt.Header().Get("Content-Type"), "application/json") {
		t.Fatalf("expected /room.txt to be routed to static webui asset handler, got JSON API response: %s", recRoomTxt.Body.String())
	}
}

type slowReader struct {
	data  []byte
	chunk int
	delay time.Duration
	pos   int
}

func (s *slowReader) Read(p []byte) (int, error) {
	if s.pos >= len(s.data) {
		return 0, io.EOF
	}
	time.Sleep(s.delay)
	n := s.chunk
	if n > len(p) {
		n = len(p)
	}
	if s.pos+n > len(s.data) {
		n = len(s.data) - s.pos
	}
	copy(p[:n], s.data[s.pos:s.pos+n])
	s.pos += n
	return n, nil
}

func TestStreamingDownloadAndUploadClearServerDeadlines(t *testing.T) {
	// 1. Verify streamDownload clears http.Server.WriteTimeout (100ms timeout, 260ms slow stream).
	payload := bytes.Repeat([]byte("A"), 4096)
	dlSrv := &http.Server{
		WriteTimeout: 100 * time.Millisecond,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			streamDownload(w, r, nil, &service.DownloadResult{
				File: domain.File{
					ID:          "f-slow",
					Name:        "slow.bin",
					ContentType: "application/octet-stream",
					Size:        int64(len(payload)),
				},
				Reader:     io.NopCloser(&slowReader{data: payload, chunk: 1024, delay: 65 * time.Millisecond}),
				AllowRange: false,
			})
		}),
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	go func() { _ = dlSrv.Serve(ln) }()
	defer dlSrv.Close()

	resp, err := http.Get("http://" + ln.Addr().String() + "/dl")
	if err != nil {
		t.Fatalf("slow download request failed: %v", err)
	}
	got, err := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("expected full slow download past 100ms WriteTimeout, got len=%d err=%v", len(got), err)
	}

	// 2. Verify multipart upload handler clears http.Server.ReadTimeout (100ms timeout, ~240ms slow upload).
	store, _ := storage.NewLocalStorage(t.TempDir())
	mem := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000)
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x33}, 32), 1000)
	tokens, _ := auth.NewTokenManager([]byte("test-deadline-secret-at-least-32-bytes!!"), "go-share", time.Hour, 24*time.Hour)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	reg, _ := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "slowup@lan.local",
		Name:     "SlowUp",
		Password: "Password123!",
	})

	apiHandler := NewHandler(Dependencies{
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		DBHealth:       mem,
		Storage:        store,
		MaxUploadBytes: 10 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
	})
	upSrv := &http.Server{
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       100 * time.Millisecond,
		WriteTimeout:      100 * time.Millisecond,
		Handler:           apiHandler,
	}
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer ln2.Close()
	go func() { _ = upSrv.Serve(ln2) }()
	defer upSrv.Close()

	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)
	fw, _ := mw.CreateFormFile("file", "slow-upload.bin")
	_, _ = fw.Write(payload)
	_ = mw.Close()

	req, _ := http.NewRequest(http.MethodPost, "http://"+ln2.Addr().String()+"/api/v1/files",
		&slowReader{data: bodyBuf.Bytes(), chunk: 1200, delay: 65 * time.Millisecond})
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+reg.Tokens.AccessToken)
	upResp, err := (&http.Client{Timeout: 5 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("slow upload failed past 100ms ReadTimeout: %v", err)
	}
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 Created for slow upload, got %d", upResp.StatusCode)
	}
}

