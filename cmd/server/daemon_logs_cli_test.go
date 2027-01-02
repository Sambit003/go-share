package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/clipbridge"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/logging"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func TestLoopbackControlServerAuthAndGracefulShutdown(t *testing.T) {
	var called atomic.Int32
	doneCh := make(chan struct{})
	addr, token, closeFn, err := startLoopbackControlServer(func() {
		if called.Add(1) == 1 {
			close(doneCh)
		}
	})
	if err != nil {
		t.Fatalf("startLoopbackControlServer: %v", err)
	}
	defer closeFn()

	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("control server must bind strictly on 127.0.0.1, got %q", addr)
	}

	// 1. Wrong/missing token rejected with 401
	badState := daemonState{ControlAddr: addr, ControlToken: "wrong-token"}
	if pingDaemonControl(badState, time.Second) {
		t.Fatal("expected pingDaemonControl with wrong token to fail")
	}
	if err := requestDaemonShutdown(badState, time.Second); err == nil {
		t.Fatal("expected requestDaemonShutdown with wrong token to fail")
	}
	if called.Load() != 0 {
		t.Fatal("shutdown callback must not run on unauthorized request")
	}

	// 2. Valid token succeeds on /ping and triggers graceful shutdown on POST /shutdown
	goodState := daemonState{PID: os.Getpid(), ControlAddr: addr, ControlToken: token}
	if !pingDaemonControl(goodState, time.Second) {
		t.Fatal("expected pingDaemonControl with valid token to succeed")
	}
	if err := requestDaemonShutdown(goodState, time.Second); err != nil {
		t.Fatalf("requestDaemonShutdown: %v", err)
	}
	select {
	case <-doneCh:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for shutdown callback")
	}
}

func TestDaemonPIDStateWriteReadAndOwnershipGuard(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "state", "go-share.pid")
	want := daemonState{
		PID:          42424,
		Version:      "v0.2.4",
		StartedAt:    time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC),
		URL:          "https://192.168.0.129:8443",
		ListenPort:   8443,
		LogFile:      "/tmp/server.log",
		ControlAddr:  "127.0.0.1:54321",
		ControlToken: "abcdef",
	}
	if err := writeDaemonState(pidFile, want); err != nil {
		t.Fatalf("writeDaemonState: %v", err)
	}
	got, err := readDaemonState(pidFile)
	if err != nil {
		t.Fatalf("readDaemonState: %v", err)
	}
	if got.PID != want.PID || got.ControlToken != want.ControlToken || got.LogFile != want.LogFile || got.ListenPort != want.ListenPort {
		t.Fatalf("unexpected daemonState: %+v", got)
	}
	gotSec, err := readDaemonStateSecure(pidFile)
	if err != nil {
		t.Fatalf("readDaemonStateSecure: %v", err)
	}
	if gotSec.ListenPort != 8443 || gotSec.ControlAddr != want.ControlAddr {
		t.Fatalf("unexpected secure daemonState: %+v", gotSec)
	}

	// Another PID must not remove the file.
	removeDaemonStateIfOwned(pidFile, 99999)
	if _, err := os.Stat(pidFile); err != nil {
		t.Fatalf("expected PID file preserved when owned by another PID: %v", err)
	}
	// Owning PID removes cleanly.
	removeDaemonStateIfOwned(pidFile, 42424)
	if _, err := os.Stat(pidFile); !os.IsNotExist(err) {
		t.Fatalf("expected PID file removed by owner, err=%v", err)
	}
}

func TestTailLocalLogFileFollowsAcrossRotation(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "server.log")
	rw, err := logging.NewRotatingWriterBytes(logPath, 260, 2)
	if err != nil {
		t.Fatalf("NewRotatingWriterBytes: %v", err)
	}
	defer rw.Close()

	_, _ = rw.Write([]byte(`{"time":"2026-12-08T10:00:01Z","level":"INFO","msg":"before-tail-ignored"}` + "\n"))
	_, _ = rw.Write([]byte(`{"time":"2026-12-08T10:00:02Z","level":"WARN","msg":"initial-warn-match"}` + "\n"))

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- tailLocalLogFile(ctx, logPath, 5, true, logging.Filter{MinLevel: slog.LevelWarn}, false, false, &out)
	}()

	time.Sleep(250 * time.Millisecond)
	// Write a line right before rotation, then force rotation into .1 and write a post-rotation ERROR line.
	_, _ = rw.Write([]byte(`{"time":"2026-12-08T10:00:03Z","level":"WARN","msg":"pre-rotation-warn-line"}` + "\n"))
	_, _ = rw.Write([]byte(`{"time":"2026-12-08T10:00:04Z","level":"ERROR","msg":"after-rotation-error-padding-padding"}` + "\n"))

	time.Sleep(450 * time.Millisecond)
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("tailLocalLogFile: %v", err)
	}

	rendered := out.String()
	if strings.Contains(rendered, "before-tail-ignored") {
		t.Fatalf("INFO line should have been filtered out by MinLevel=WARN: %s", rendered)
	}
	for _, want := range []string{"initial-warn-match", "pre-rotation-warn-line", "after-rotation-error-padding-padding"} {
		if !strings.Contains(rendered, want) {
			t.Fatalf("missing expected tailed line %q in output:\n%s", want, rendered)
		}
	}
}

func TestStreamRemoteLogsOverAuthenticatedSSE(t *testing.T) {
	mem := memory.NewStore()
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	tokens, err := auth.NewTokenManager([]byte("0123456789abcdef0123456789abcdef"), "go-share-test", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	regRes, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "ops@lan.local",
		Name:     "Ops",
		Password: "StrongPassword#123",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	hub := logging.NewHub(64)
	defer hub.Close()
	logger := logging.NewLogger(logging.BuildLoggerOptions{
		Level: "debug",
		Hub:   hub,
	})
	logger.Info("server booted cleanly", "port", 8443)
	logger.Warn("peer reconnect delayed", "node", "linux-box")

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:         slog.New(slog.NewTextHandler(io.Discard, nil)),
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    service.NewFileService(mem.Files(), mem.Shares(), store, nil),
		DBHealth:       mem,
		Storage:        store,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		LogHub:         hub,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Unauthenticated request to /api/v1/system/logs/stream must return 401.
	unauthResp, err := http.Get(srv.URL + "/api/v1/system/logs/stream")
	if err != nil {
		t.Fatalf("GET unauth: %v", err)
	}
	_ = unauthResp.Body.Close()
	if unauthResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated log stream, got %d", unauthResp.StatusCode)
	}

	// Authenticated remote `go-share logs -f --url ... --level warn` receives buffered + live WARN/ERROR logs.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var out bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- streamRemoteLogs(ctx, srv.URL, meshCLIOptions{token: regRes.Tokens.AccessToken}, 20, true, "warn", "", "", false, false, &out)
	}()

	time.Sleep(150 * time.Millisecond)
	logger.Error("disk threshold warning", "free_mb", 128)
	time.Sleep(200 * time.Millisecond)
	cancel()

	if err := <-done; err != nil {
		t.Fatalf("streamRemoteLogs: %v", err)
	}
	got := out.String()
	if strings.Contains(got, "server booted cleanly") {
		t.Fatalf("INFO log should not appear when --level=warn:\n%s", got)
	}
	if !strings.Contains(got, "peer reconnect delayed") || !strings.Contains(got, "disk threshold warning") {
		t.Fatalf("expected buffered WARN and live ERROR logs in remote SSE output:\n%s", got)
	}
}

func TestBuildDetachedServeArgsForwardsAutoInitFalseAndInsecureHTTP(t *testing.T) {
	argsDisabled := buildDetachedServeArgs("/etc/go-share.env", "", false, true, false, "/var/log/goshare.log")
	joined := strings.Join(argsDisabled, " ")
	if !strings.Contains(joined, "--auto-init=false") {
		t.Fatalf("expected --auto-init=false forwarded to detached child, got %v", argsDisabled)
	}

	argsExplicit := buildDetachedServeArgs("", "/data", true, true, true, "")
	joined2 := strings.Join(argsExplicit, " ")
	if !strings.Contains(joined2, "--auto-init=true") || !strings.Contains(joined2, "--insecure-http") {
		t.Fatalf("expected --auto-init=true and --insecure-http forwarded, got %v", argsExplicit)
	}

	argsClipOff := buildDetachedServeArgsWithOptions("", "", true, false, false, "", "", false, true)
	if !strings.Contains(strings.Join(argsClipOff, " "), "--clip-sync=false") {
		t.Fatalf("expected --clip-sync=false propagated to detached child, got %v", argsClipOff)
	}
	argsClipDefault := buildDetachedServeArgsWithOptions("", "", true, false, false, "", "", true, false)
	if strings.Contains(strings.Join(argsClipDefault, " "), "--clip-sync") {
		t.Fatalf("did not expect implicit --clip-sync forwarded when not explicit, got %v", argsClipDefault)
	}
}

func TestResolveInitialClipboardSyncAndMultiUserAdminAutoBind(t *testing.T) {
	prefPath := filepath.Join(t.TempDir(), clipbridge.SyncPrefFilename)
	prefStore := clipbridge.NewPrefStore(prefPath)

	// 1. Fresh install (no pref, no CLI/env override) defaults ON (true)!
	if enabled, owner := resolveInitialClipboardSync(true, false, true, false, prefStore, nil); !enabled || owner != "" {
		t.Fatalf("expected fresh install default enabled=true owner='', got enabled=%v owner=%q", enabled, owner)
	}

	// 2. Persisted WebUI pause survives restart!
	if err := prefStore.Save(clipbridge.SyncPref{Enabled: false, OwnerID: "admin-2"}); err != nil {
		t.Fatalf("Save pref: %v", err)
	}
	if enabled, owner := resolveInitialClipboardSync(true, false, true, false, prefStore, nil); enabled || owner != "admin-2" {
		t.Fatalf("expected persisted pause honored (enabled=false owner=admin-2), got enabled=%v owner=%q", enabled, owner)
	}

	// 3. Explicit env overrides persisted pref; explicit CLI overrides both!
	if enabled, _ := resolveInitialClipboardSync(true, false, true, true, prefStore, nil); !enabled {
		t.Fatal("expected explicit CLIPBOARD_SYNC=true to override persisted pause")
	}
	if enabled, _ := resolveInitialClipboardSync(false, true, true, true, prefStore, nil); enabled {
		t.Fatal("expected explicit --clip-sync=false to override CLIPBOARD_SYNC=true")
	}

	// 4. Multi-user boot auto-bind: adding a 2nd/3rd user MUST still bind primary/earliest admin!
	t0 := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	users := []domain.User{
		{ID: "member-1", Email: "bob@lan.local", Role: domain.RoleMember, CreatedAt: t0.Add(-time.Hour)},
		{ID: "admin-2", Email: "second-admin@lan.local", Role: domain.RoleAdmin, CreatedAt: t0.Add(time.Hour)},
		{ID: "admin-1", Email: "first-admin@lan.local", Role: domain.RoleAdmin, CreatedAt: t0},
	}
	chosen, ok := selectPrimaryClipboardAdmin(users, "")
	if !ok || chosen.ID != "admin-1" {
		t.Fatalf("expected earliest admin 'admin-1' selected with 3 users, got ok=%v user=%+v", ok, chosen)
	}

	// Preferred owner ID wins if still an admin.
	chosenPref, ok := selectPrimaryClipboardAdmin(users, "admin-2")
	if !ok || chosenPref.ID != "admin-2" {
		t.Fatalf("expected preferred admin 'admin-2', got ok=%v user=%+v", ok, chosenPref)
	}

	// Preferred owner ID who is a non-admin falls back to earliest admin!
	chosenNonAdmin, ok := selectPrimaryClipboardAdmin(users, "member-1")
	if !ok || chosenNonAdmin.ID != "admin-1" {
		t.Fatalf("non-admin preferred owner must fall back to earliest admin, got ok=%v user=%+v", ok, chosenNonAdmin)
	}
}

func TestDumpRecentLogTailPrettyFormatsJSONL(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "server.log")
	content := `{"time":"2026-12-24T10:00:01Z","level":"INFO","msg":"booting listener","addr":":8443"}` + "\n" +
		`{"time":"2026-12-24T10:00:02Z","level":"ERROR","msg":"port already in use","addr":":8443"}` + "\n"
	if err := os.WriteFile(logPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write log: %v", err)
	}

	var buf bytes.Buffer
	dumpRecentLogTail(logPath, 10, &buf)
	got := buf.String()
	if strings.Contains(got, `{"time":`) {
		t.Fatalf("dumpRecentLogTail should pretty-format JSONL instead of dumping raw JSON:\n%s", got)
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("non-TTY dumpRecentLogTail must not emit ANSI escapes:\n%s", got)
	}
	for _, want := range []string{"INF booting listener", "ERR port already in use", "addr=:8443"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected pretty-formatted log tail to contain %q, got:\n%s", want, got)
		}
	}
}
