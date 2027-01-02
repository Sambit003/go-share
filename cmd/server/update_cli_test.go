package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/mesh"
	"go-share/internal/termui"
	"go-share/internal/updater"
)

func buildTestReleaseArchive(t *testing.T, tag, goos, goarch string, binContent []byte) (assetName string, archiveBytes []byte) {
	t.Helper()
	assetName = expectedReleaseAssetName(tag, goos, goarch)
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(fmt.Sprintf("go-share_%s_windows_%s/go-share.exe", tag, goarch))
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		_, _ = w.Write(binContent)
		_ = zw.Close()
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		entryName := fmt.Sprintf("go-share_%s_%s_%s/go-share", tag, goos, goarch)
		_ = tw.WriteHeader(&tar.Header{
			Name:     entryName,
			Mode:     0o755,
			Size:     int64(len(binContent)),
			Typeflag: tar.TypeReg,
		})
		_, _ = tw.Write(binContent)
		_ = tw.Close()
		_ = gw.Close()
	}
	return assetName, buf.Bytes()
}

func TestSelfUpdaterVerifiesSHA384AndReplacesBinary(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho go-share v0.3.0\n")
	assetName, archiveBytes := buildTestReleaseArchive(t, "v0.3.0", runtime.GOOS, runtime.GOARCH, newBin)
	sum := sha512.Sum384(archiveBytes)
	sumsTxt := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(sumsTxt))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exePath := filepath.Join(t.TempDir(), "go-share-test-bin")
	if runtime.GOOS == "windows" {
		exePath += ".exe"
	}
	if err := os.WriteFile(exePath, []byte("old-binary-v0.2.3"), 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	// 1. --check does not modify binary
	var checkOut bytes.Buffer
	err := performSelfUpdate(t.Context(), updateOptions{
		repo:           defaultUpdateRepo,
		apiBaseURL:     srv.URL,
		checkOnly:      true,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		currentVersion: "v0.2.3",
		exePath:        exePath,
		httpClient:     srv.Client(),
	}, &checkOut)
	if err != nil || !strings.Contains(checkOut.String(), "Update available") {
		t.Fatalf("checkOnly failed: err=%v out=%q", err, checkOut.String())
	}
	stillOld, _ := os.ReadFile(exePath)
	if string(stillOld) != "old-binary-v0.2.3" {
		t.Fatal("expected --check not to modify binary")
	}

	// 2. Full verified update replaces binary atomically
	var updOut bytes.Buffer
	err = performSelfUpdate(t.Context(), updateOptions{
		repo:           defaultUpdateRepo,
		apiBaseURL:     srv.URL,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		currentVersion: "v0.2.3",
		exePath:        exePath,
		httpClient:     srv.Client(),
		smokeTestFn:    func(context.Context, string) error { return nil },
	}, &updOut)
	if err != nil {
		t.Fatalf("performSelfUpdate failed: %v\nout=%s", err, updOut.String())
	}
	gotBin, err := os.ReadFile(exePath)
	if err != nil || !bytes.Equal(gotBin, newBin) {
		t.Fatalf("updated binary mismatch: got=%q err=%v", gotBin, err)
	}
}

func TestSelfUpdaterRejectsTamperedArchive(t *testing.T) {
	assetName, archiveBytes := buildTestReleaseArchive(t, "v0.3.0", runtime.GOOS, runtime.GOARCH, []byte("tampered"))
	// Wrong SHA-384 digest in SHA384SUMS.txt
	wrongSums := strings.Repeat("a", 96) + "  " + assetName + "\n"

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.3.0",
				Assets: []githubAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(wrongSums))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exePath := filepath.Join(t.TempDir(), "go-share-orig")
	_ = os.WriteFile(exePath, []byte("intact-original"), 0o755)

	var out bytes.Buffer
	err := performSelfUpdate(t.Context(), updateOptions{
		repo:           defaultUpdateRepo,
		apiBaseURL:     srv.URL,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		currentVersion: "v0.2.3",
		exePath:        exePath,
		httpClient:     srv.Client(),
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "SHA-384 checksum mismatch") {
		t.Fatalf("expected SHA-384 checksum mismatch error, got: %v", err)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "intact-original" {
		t.Fatalf("CRITICAL: original binary was modified despite checksum failure!")
	}
}

func TestValidateUpdateURLBlocksInsecureRemoteHTTP(t *testing.T) {
	for _, allowed := range []string{
		"https://api.github.com/repos/Sambit003/go-share/releases/latest",
		"https://github.com/Sambit003/go-share/releases/download/v0.2.4/SHA384SUMS.txt",
		"http://127.0.0.1:54321/releases",
		"http://localhost:8080/test.zip",
	} {
		if err := validateUpdateURL(allowed); err != nil {
			t.Fatalf("expected %q allowed, got %v", allowed, err)
		}
	}
	for _, blocked := range []string{
		"http://evil.example.com/go-share.zip",
		"http://192.168.0.50:8080/go-share.zip",
		"ftp://github.com/release.zip",
		"file:///tmp/go-share.zip",
	} {
		if err := validateUpdateURL(blocked); err == nil {
			t.Fatalf("expected %q blocked as insecure updater URL", blocked)
		}
	}
}

func TestUpdateDownloadProgressBarTTYAndNonTTY(t *testing.T) {
	payload := bytes.Repeat([]byte("go-share-release-chunk-"), 1024)
	wantSum := sha512.Sum384(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			w.Header().Set("Content-Length", fmt.Sprintf("%d", len(payload)))
			_, _ = w.Write(payload)
		case "/fail":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. Simulated TTY renders Signal progress bar and finishes cleanly.
	var ttyBuf, dst bytes.Buffer
	ttyUI := termui.NewWithCaps(&ttyBuf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.Profile256,
		Width:   100,
	})
	gotHex, err := downloadToFileSHA384WithProgress(t.Context(), srv.Client(), srv.URL+"/ok", &dst, maxUpdateBinarySize, int64(len(payload)), ttyUI, "go-share_v0.4.0.tar.gz")
	if err != nil {
		t.Fatalf("downloadToFileSHA384WithProgress TTY failed: %v", err)
	}
	if gotHex != wantHex {
		t.Fatalf("SHA-384 mismatch: got %s want %s", gotHex, wantHex)
	}
	if !strings.Contains(ttyBuf.String(), "\x1b[38;5;36m") || !strings.Contains(ttyBuf.String(), "Downloaded") {
		t.Fatalf("expected Signal progress bar and summary on TTY, got:\n%q", ttyBuf.String())
	}

	// 2. Non-TTY emits zero ANSI escapes and zero carriage returns.
	var plainBuf, dstPlain bytes.Buffer
	plainUI := termui.NewPlain(&plainBuf)
	gotHex, err = downloadToFileSHA384WithProgress(t.Context(), srv.Client(), srv.URL+"/ok", &dstPlain, maxUpdateBinarySize, int64(len(payload)), plainUI, "go-share_v0.4.0.tar.gz")
	if err != nil || gotHex != wantHex {
		t.Fatalf("downloadToFileSHA384WithProgress plain failed: err=%v hex=%s", err, gotHex)
	}
	if strings.Contains(plainBuf.String(), "\x1b[") || strings.Contains(plainBuf.String(), "\r") {
		t.Fatalf("non-TTY download emitted ANSI or carriage return:\n%q", plainBuf.String())
	}

	// 3. Error path returns HTTP error cleanly.
	var errDst bytes.Buffer
	if _, err := downloadToFileSHA384WithProgress(t.Context(), srv.Client(), srv.URL+"/fail", &errDst, maxUpdateBinarySize, 1024, ttyUI, "bad.tar.gz"); err == nil {
		t.Fatal("expected error on HTTP 500")
	}
}

func TestUpdateCLIAutoAndIntervalPersistsAndUpdatesLiveDaemon(t *testing.T) {
	var patched updater.ConfigUpdate
	var patchCalled atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPatch && r.URL.Path == "/api/v1/system/update/config" {
			if r.Header.Get("Authorization") != "Bearer test-admin-jwt" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_ = json.NewDecoder(r.Body).Decode(&patched)
			patchCalled.Store(true)
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(updater.StatusSnapshot{
				CurrentVersion:  "v0.4.0",
				Mode:            updater.ModeCheck,
				IntervalSeconds: 3600,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	stateDir := t.TempDir()
	var out bytes.Buffer
	if err := applyCLIAutoUpdatePrefs(t.Context(), autoUpdatePrefsOptions{
		Mode:        "check",
		ModeSet:     true,
		Interval:    time.Hour,
		IntervalSet: true,
		StateDir:    stateDir,
		BaseURL:     srv.URL,
		Token:       "test-admin-jwt",
		HTTPClient:  srv.Client(),
	}, &out); err != nil {
		t.Fatalf("applyCLIAutoUpdatePrefs failed: %v", err)
	}

	if !patchCalled.Load() {
		t.Fatal("expected live PATCH /api/v1/system/update/config call")
	}
	if patched.Mode == nil || *patched.Mode != updater.ModeCheck || patched.IntervalSeconds == nil || *patched.IntervalSeconds != 3600 {
		t.Fatalf("unexpected PATCH payload: %+v", patched)
	}
	prefs, err := updater.LoadPrefs(stateDir)
	if err != nil || prefs == nil || prefs.Mode != updater.ModeCheck || prefs.IntervalSeconds != 3600 {
		t.Fatalf("expected persisted prefs, got prefs=%+v err=%v", prefs, err)
	}
	if !strings.Contains(out.String(), "updated live") {
		t.Fatalf("expected live update confirmation in output, got:\n%s", out.String())
	}

	// Reject invalid mode and below-minimum interval.
	if err := applyCLIAutoUpdatePrefs(t.Context(), autoUpdatePrefsOptions{
		Mode:     "invalid",
		ModeSet:  true,
		StateDir: stateDir,
	}, &out); err == nil {
		t.Fatal("expected invalid --auto mode error")
	}
	if err := applyCLIAutoUpdatePrefs(t.Context(), autoUpdatePrefsOptions{
		Interval:    5 * time.Minute,
		IntervalSet: true,
		StateDir:    stateDir,
	}, &out); err == nil {
		t.Fatal("expected below-minimum --interval error")
	}
}

func TestMeshUpdateCLIDryRunRolloutAndCoordinatorRestart(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	origPoll := meshUpdatePollInterval
	origReconn := meshUpdateReconnectDeadline
	meshUpdatePollInterval = 15 * time.Millisecond
	meshUpdateReconnectDeadline = 2 * time.Second
	t.Cleanup(func() {
		meshUpdatePollInterval = origPoll
		meshUpdateReconnectDeadline = origReconn
	})

	var (
		rolloutCalls atomic.Int32
		sudoCalls    atomic.Int32
		pollCount    atomic.Int32
		lastRollReq  updater.RolloutRequest
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-jwt" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/verify-password":
			sudoCalls.Add(1)
			var in struct {
				Password string `json:"password"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Password != "test-password" {
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte(`{"error":"invalid credentials"}`))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"verified": true, "sudo_token": "test-sudo"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mesh/peers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"self": mesh.NodeInfo{NodeID: "node-self", Name: "Studio-Mac", OS: "darwin", Arch: "arm64", Version: "v0.4.0"},
				"peers": []mesh.NodeInfo{
					{NodeID: "node-peer-1", Name: "Laptop-B", OS: "linux", Arch: "amd64", Version: "v0.4.0", Paired: true, Online: true},
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/system/update":
			n := pollCount.Add(1)
			if rolloutCalls.Load() == 0 {
				_ = json.NewEncoder(w).Encode(updater.StatusSnapshot{
					CurrentVersion:  "v0.4.0",
					GOOS:            "darwin",
					GOARCH:          "arm64",
					Mode:            updater.ModeOff,
					LatestVersion:   "v0.4.1",
					UpdateAvailable: true,
				})
				return
			}
			switch n {
			case 2:
				_ = json.NewEncoder(w).Encode(updater.StatusSnapshot{
					CurrentVersion: "v0.4.0",
					Rollout: &updater.RolloutStatus{
						ID:            "roll-1",
						State:         updater.RolloutStateRunning,
						TargetVersion: "v0.4.1",
						Scope:         updater.ScopeMesh,
						Nodes: []updater.NodeRolloutStatus{
							{NodeID: "node-peer-1", Name: "Laptop-B", GOOS: "linux", GOARCH: "amd64", FromVersion: "v0.4.0", TargetVersion: "v0.4.1", State: updater.NodeStateHealthy, Message: "updated to v0.4.1"},
							{NodeID: "node-self", Name: "Studio-Mac", Self: true, GOOS: "darwin", GOARCH: "arm64", FromVersion: "v0.4.0", TargetVersion: "v0.4.1", State: updater.NodeStateRestarting, Message: "restarting with v0.4.1"},
						},
					},
				})
			case 3:
				// Simulate coordinator briefly returning 503 while restarting itself.
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = w.Write([]byte(`{"error":"restarting"}`))
			default:
				// Coordinator came back up freshly on v0.4.1 (rollout=nil after fresh boot).
				_ = json.NewEncoder(w).Encode(updater.StatusSnapshot{
					CurrentVersion: "v0.4.1",
					GOOS:           "darwin",
					GOARCH:         "arm64",
					Mode:           updater.ModeOff,
					Rollout:        nil,
				})
			}
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/system/update/rollout":
			if strings.TrimSpace(r.Header.Get("X-GoShare-Sudo")) != "test-sudo" {
				w.WriteHeader(http.StatusForbidden)
				_, _ = w.Write([]byte(`{"error":{"code":"sudo_required","message":"please confirm your password to do this"}}`))
				return
			}
			rolloutCalls.Add(1)
			_ = json.NewDecoder(r.Body).Decode(&lastRollReq)
			w.WriteHeader(http.StatusAccepted)
			_ = json.NewEncoder(w).Encode(updater.RolloutStatus{
				ID:            "roll-1",
				State:         updater.RolloutStateRunning,
				TargetVersion: "v0.4.1",
				Scope:         updater.ScopeMesh,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// 1. --dry-run prints plan without invoking POST /verify-password or POST /rollout.
	var dryOut, errOut bytes.Buffer
	if err := runMesh([]string{"update", "--dry-run", "--peer", "Laptop-B", "--url", srv.URL, "--token", "test-jwt"}, &dryOut, &errOut); err != nil {
		t.Fatalf("mesh update --dry-run failed: %v", err)
	}
	if rolloutCalls.Load() != 0 || sudoCalls.Load() != 0 {
		t.Fatalf("expected zero rollout/sudo calls on --dry-run, got rollout=%d sudo=%d", rolloutCalls.Load(), sudoCalls.Load())
	}
	if !strings.Contains(dryOut.String(), "Laptop-B") || !strings.Contains(dryOut.String(), "v0.4.1") {
		t.Fatalf("unexpected dry-run output:\n%s", dryOut.String())
	}

	// 1b. Non-interactive live rollout without password fails before hitting /rollout.
	if err := runMesh([]string{"update", "--peer", "Laptop-B", "--version", "v0.4.1", "--url", srv.URL, "--token", "test-jwt"}, &bytes.Buffer{}, &errOut); err == nil {
		t.Fatal("expected live mesh update without password confirmation to fail")
	}
	if rolloutCalls.Load() != 0 {
		t.Fatalf("expected zero rollout calls without password, got %d", rolloutCalls.Load())
	}

	// 2. Live rollout confirms password via X-GoShare-Sudo, resolves --peer name -> node ID, survives coordinator restart disconnect, and completes!
	pollCount.Store(0)
	var liveOut bytes.Buffer
	if err := runMesh([]string{"update", "--peer", "Laptop-B", "--version", "v0.4.1", "--url", srv.URL, "--token", "test-jwt", "--password", "test-password"}, &liveOut, &errOut); err != nil {
		t.Fatalf("mesh update live failed: %v\nout=%s", err, liveOut.String())
	}
	if sudoCalls.Load() != 1 {
		t.Fatalf("expected 1 verify-password sudo exchange, got %d", sudoCalls.Load())
	}
	if rolloutCalls.Load() != 1 || len(lastRollReq.PeerIDs) != 1 || lastRollReq.PeerIDs[0] != "node-peer-1" || lastRollReq.Scope != updater.ScopeMesh {
		t.Fatalf("unexpected rollout request: %+v calls=%d", lastRollReq, rolloutCalls.Load())
	}
	if !strings.Contains(liveOut.String(), "Coordinator restarting") || !strings.Contains(liveOut.String(), "v0.4.1") {
		t.Fatalf("expected coordinator restart reconnect and completion summary, got:\n%s", liveOut.String())
	}
	if strings.Contains(liveOut.String(), "\x1b[36m") || strings.Contains(liveOut.String(), "\x1b[1;36m") {
		t.Fatalf("forbidden cyan ANSI found in mesh update output:\n%q", liveOut.String())
	}
}

func TestRunStatusShowsUpdateRowWhenAvailable(t *testing.T) {
	isolateEnv := func(t *testing.T) {
		t.Helper()
		tmp := t.TempDir()
		t.Setenv("HOME", tmp)
		t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "config"))
		t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
		t.Setenv("APPDATA", filepath.Join(tmp, "appdata"))
		t.Setenv("LOCALAPPDATA", filepath.Join(tmp, "localappdata"))
		t.Setenv("GOSHARE_TOKEN", "status-admin-jwt")
	}

	newTargetServer := func(t *testing.T) *httptest.Server {
		t.Helper()
		return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch r.URL.Path {
			case "/api/v1/mesh/self":
				_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
					NodeID:  "9f15c03fd942b9cb",
					Name:    "WORKSTATION",
					OS:      "linux",
					Arch:    "amd64",
					Version: "v0.4.0",
					URLs:    []string{"https://192.168.1.50:8443"},
					Online:  true,
				})
			case "/api/v1/system/update":
				if r.Header.Get("Authorization") != "Bearer status-admin-jwt" {
					http.Error(w, "unauthorized", http.StatusUnauthorized)
					return
				}
				_ = json.NewEncoder(w).Encode(updater.StatusSnapshot{
					CurrentVersion:  "v0.4.0",
					LatestVersion:   "v0.4.1",
					UpdateAvailable: true,
				})
			default:
				http.NotFound(w, r)
			}
		}))
	}

	t.Run("remote_url_api_fallback", func(t *testing.T) {
		isolateEnv(t)
		srv := newTargetServer(t)
		defer srv.Close()

		var out, errOut bytes.Buffer
		if err := runStatus([]string{"--url", srv.URL}, &out, &errOut); err != nil {
			t.Fatalf("runStatus failed: %v", err)
		}
		got := out.String()
		if !strings.Contains(got, "Update") || !strings.Contains(got, "v0.4.0 -> v0.4.1  run go-share update") {
			t.Fatalf("expected Update row in status output, got:\n%s", got)
		}
		if strings.Contains(got, "\x1b[36m") || strings.Contains(got, "\x1b[1;36m") {
			t.Fatalf("forbidden cyan ANSI found in status output:\n%q", got)
		}
	})

	t.Run("explicit_url_ignores_unrelated_local_daemon", func(t *testing.T) {
		isolateEnv(t)

		var localControlCalls atomic.Int32
		ctrlAddr, ctrlToken, closeCtrl, err := startLoopbackControlServerWithStatus(func() {}, func() any {
			localControlCalls.Add(1)
			return updater.StatusSnapshot{
				CurrentVersion:  "v0.4.0",
				LatestVersion:   "v0.4.0",
				UpdateAvailable: false,
			}
		})
		if err != nil {
			t.Fatalf("startLoopbackControlServerWithStatus failed: %v", err)
		}
		defer closeCtrl()

		_, _, _, pidFile, _ := resolveDaemonPaths("")
		if err := writeDaemonState(pidFile, daemonState{
			PID:          os.Getpid(),
			Version:      "v0.4.0",
			StartedAt:    time.Now().UTC(),
			URL:          "https://127.0.0.1:8443",
			ControlAddr:  ctrlAddr,
			ControlToken: ctrlToken,
		}); err != nil {
			t.Fatalf("writeDaemonState failed: %v", err)
		}

		srv := newTargetServer(t)
		defer srv.Close()

		var out, errOut bytes.Buffer
		if err := runStatus([]string{"--url", srv.URL}, &out, &errOut); err != nil {
			t.Fatalf("runStatus failed: %v", err)
		}
		if localControlCalls.Load() != 0 {
			t.Fatalf("expected explicit --url to skip unrelated local daemon control socket, got %d calls", localControlCalls.Load())
		}
		got := out.String()
		if !strings.Contains(got, "Update") || !strings.Contains(got, "v0.4.0 -> v0.4.1  run go-share update") {
			t.Fatalf("expected Update row from --url target server, got:\n%s", got)
		}
	})
}

func TestUpdateRestartHelperHealthVerifiedSuccessAndAutomaticRollback(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script fake binary restart test runs on Unix")
	}

	// 1. Success path: new binary stays alive, /healthz returns 200, and GOSHARE_UPDATE_CONTROL_TOKEN is NOT leaked to child env!
	t.Run("healthy_new_binary", func(t *testing.T) {
		dir := t.TempDir()
		envDumpFile := filepath.Join(dir, "child-env.txt")
		exePath := filepath.Join(dir, "fake-goshare")
		script := fmt.Sprintf("#!/bin/sh\nenv > %q\nsleep 2\n", envDumpFile)
		if err := os.WriteFile(exePath, []byte(script), 0o755); err != nil {
			t.Fatalf("write fake binary: %v", err)
		}
		if err := os.WriteFile(exePath+".prev", []byte("#!/bin/sh\necho old\n"), 0o755); err != nil {
			t.Fatalf("write backup: %v", err)
		}

		healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
		}))
		defer healthSrv.Close()

		t.Setenv(envUpdateControlToken, "super-secret-control-token")
		err := executeUpdateRestart(t.Context(), updateRestartConfig{
			OldPID:        0,
			ExePath:       exePath,
			BackupPath:    exePath + ".prev",
			HealthURL:     healthSrv.URL + "/healthz",
			InitialDelay:  10 * time.Millisecond,
			StopTimeout:   1 * time.Second,
			HealthTimeout: 3 * time.Second,
		})
		if err != nil {
			t.Fatalf("expected healthy restart to succeed, got: %v", err)
		}
		// Give child a tiny moment to write env file.
		time.Sleep(80 * time.Millisecond)
		envBytes, _ := os.ReadFile(envDumpFile)
		if strings.Contains(string(envBytes), "super-secret-control-token") {
			t.Fatalf("SECURITY VIOLATION: %s leaked into restarted child env!", envUpdateControlToken)
		}
	})

	// 2. Rollback path: broken new binary exits non-zero; helper restores <exe>.prev and relaunches previous binary!
	t.Run("automatic_rollback_on_crash", func(t *testing.T) {
		dir := t.TempDir()
		relaunchMarker := filepath.Join(dir, "previous-relaunched.txt")
		exePath := filepath.Join(dir, "fake-goshare")

		// Known-good previous binary writes marker file when relaunched.
		goodScript := fmt.Sprintf("#!/bin/sh\necho restored-ok > %q\n", relaunchMarker)
		if err := os.WriteFile(exePath+".prev", []byte(goodScript), 0o755); err != nil {
			t.Fatalf("write good backup: %v", err)
		}
		// Broken updated binary exits immediately with code 1.
		badScript := "#!/bin/sh\nexit 1\n"
		if err := os.WriteFile(exePath, []byte(badScript), 0o755); err != nil {
			t.Fatalf("write broken new binary: %v", err)
		}

		// Health server returns 503 so even if probed it would fail.
		healthSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusServiceUnavailable)
		}))
		defer healthSrv.Close()

		err := executeUpdateRestart(t.Context(), updateRestartConfig{
			OldPID:        0,
			ExePath:       exePath,
			BackupPath:    exePath + ".prev",
			HealthURL:     healthSrv.URL + "/healthz",
			InitialDelay:  10 * time.Millisecond,
			StopTimeout:   1 * time.Second,
			HealthTimeout: 2 * time.Second,
		})
		if err == nil || !strings.Contains(err.Error(), "automatically rolled back") {
			t.Fatalf("expected automatic rollback error, got: %v", err)
		}

		// Verify exePath content was restored from .prev!
		restoredContent, rErr := os.ReadFile(exePath)
		if rErr != nil || string(restoredContent) != goodScript {
			t.Fatalf("expected exePath restored to goodScript, got %q err=%v", restoredContent, rErr)
		}

		// Verify the restored previous binary was actually relaunched!
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if raw, mErr := os.ReadFile(relaunchMarker); mErr == nil && strings.Contains(string(raw), "restored-ok") {
				return
			}
			time.Sleep(30 * time.Millisecond)
		}
		t.Fatal("expected restored previous binary to be relaunched after automatic rollback")
	})
}

func TestWatchMeshRolloutDetectsSubSecondRollbackWithoutSawDisconnect(t *testing.T) {
	origPoll := meshUpdatePollInterval
	meshUpdatePollInterval = 10 * time.Millisecond
	t.Cleanup(func() { meshUpdatePollInterval = origPoll })

	// Simulate coordinator restarting + rolling back to v0.4.0 between two poll ticks (zero HTTP errors observed!).
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(updater.StatusSnapshot{
			CurrentVersion: "v0.4.0",
			GOOS:           runtime.GOOS,
			GOARCH:         runtime.GOARCH,
			Rollout:        nil,
		})
	}))
	defer srv.Close()

	ctx, cancel := context.WithTimeout(t.Context(), 1*time.Second)
	defer cancel()
	var out bytes.Buffer
	ui := termui.NewPlain(&out)
	err := watchMeshRollout(ctx, srv.Client(), srv.URL, "test-jwt", "v0.4.0", updater.RolloutStatus{
		ID:            "roll-fast-rb",
		State:         updater.RolloutStateRunning,
		TargetVersion: "v0.4.1",
		Scope:         updater.ScopeMesh,
	}, false, ui, &out)
	if err == nil || !strings.Contains(err.Error(), "automatic rollback likely occurred") {
		t.Fatalf("H3 regression: expected rollback error when Rollout==nil on old version without sawDisconnect, got: %v", err)
	}
}

func TestUpdateCLIHardeningAllowlistRedirectsRepoTagOversizeAndSmokeTest(t *testing.T) {
	// 1. Bad --repo and path-traversal --version tags rejected before network or path interpolation.
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/redirect-evil":
			http.Redirect(w, r, "https://evil.example.com/malicious.tar.gz", http.StatusFound)
		case "/oversize-sums":
			_, _ = w.Write(bytes.Repeat([]byte("a"), 1025))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	for _, badRepo := range []string{"", "onlyowner", "../evil/repo", "owner/repo/extra", "owner/.."} {
		if _, err := fetchGitHubRelease(t.Context(), srv.Client(), srv.URL, badRepo, ""); err == nil {
			t.Fatalf("expected bad repo %q to be rejected", badRepo)
		}
	}
	for _, badTag := range []string{"../v0.4.0", "v0.4.0/../../users", "v0.4.0?draft=1", "v0.4.0#frag", "v0.4.0%2f.."} {
		if _, err := fetchGitHubRelease(t.Context(), srv.Client(), srv.URL, defaultUpdateRepo, badTag); err == nil {
			t.Fatalf("expected bad tag %q to be rejected", badTag)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("expected zero HTTP requests for invalid repo/tag inputs, got %d", hits.Load())
	}

	// 2. Host allowlist & redirect enforcement.
	if err := validateUpdateURL("https://evil.example.com/go-share.tar.gz"); err == nil || !strings.Contains(err.Error(), "outside GitHub allowlist") {
		t.Fatalf("expected non-GitHub HTTPS host to be rejected, got: %v", err)
	}
	// When apiBaseURL == defaultGitHubAPIURL (strict production policy), loopback URLs are also rejected.
	if err := validateUpdateURLPolicy("http://127.0.0.1:8080/SHA384SUMS.txt", false); err == nil {
		t.Fatal("expected strict GitHub policy to reject loopback URL")
	}
	// Redirect to https://evil.example.com MUST be blocked before following.
	if _, err := downloadBytes(t.Context(), srv.Client(), srv.URL+"/redirect-evil", 1024); err == nil || !strings.Contains(err.Error(), "outside GitHub allowlist") {
		t.Fatalf("expected redirect to evil.example.com to be blocked, got: %v", err)
	}
	redirectAPISrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com/fake-release.json", http.StatusFound)
	}))
	defer redirectAPISrv.Close()
	if _, err := fetchGitHubRelease(t.Context(), redirectAPISrv.Client(), redirectAPISrv.URL, defaultUpdateRepo, ""); err == nil || !strings.Contains(err.Error(), "outside GitHub allowlist") {
		t.Fatalf("expected release API redirect to evil.example.com to be blocked, got: %v", err)
	}

	// 3. Oversize metadata download MUST fail instead of silently truncating at maxBytes.
	if data, err := downloadBytes(t.Context(), srv.Client(), srv.URL+"/oversize-sums", 1024); err == nil {
		t.Fatalf("M3 regression: expected oversize metadata error, got %d truncated bytes", len(data))
	}

	// 4. Staged binary smoke-test failure MUST abort BEFORE atomicReplaceExecutable!
	badBin := []byte("#!/bin/sh\necho crashed >&2\nexit 1\n")
	assetName, archiveBytes := buildTestReleaseArchive(t, "v0.4.1", runtime.GOOS, runtime.GOARCH, badBin)
	sum := sha512.Sum384(archiveBytes)
	sumsTxt := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName)

	var relSrv *httptest.Server
	relSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(githubRelease{
				TagName: "v0.4.1",
				Assets: []githubAsset{
					{Name: assetName, BrowserDownloadURL: relSrv.URL + "/dl/" + assetName, Size: int64(len(archiveBytes))},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: relSrv.URL + "/dl/SHA384SUMS.txt", Size: int64(len(sumsTxt))},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(sumsTxt))
		default:
			http.NotFound(w, r)
		}
	}))
	defer relSrv.Close()

	dir := t.TempDir()
	exePath := filepath.Join(dir, "go-share")
	if runtime.GOOS == "windows" {
		exePath += ".exe"
	}
	origContent := []byte("known-good-v0.4.0")
	if err := os.WriteFile(exePath, origContent, 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	// 4a. Injectable smokeTestFn failure across all OSes.
	var smokeCalled atomic.Bool
	err := performSelfUpdate(t.Context(), updateOptions{
		repo:           defaultUpdateRepo,
		apiBaseURL:     relSrv.URL,
		goos:           runtime.GOOS,
		goarch:         runtime.GOARCH,
		currentVersion: "v0.4.0",
		exePath:        exePath,
		httpClient:     relSrv.Client(),
		smokeTestFn: func(_ context.Context, stagedPath string) error {
			smokeCalled.Store(true)
			if _, statErr := os.Stat(stagedPath); statErr != nil {
				t.Errorf("expected staged binary to exist during smoke test: %v", statErr)
			}
			return errors.New("simulated broken binary")
		},
	}, &bytes.Buffer{})
	if err == nil || !strings.Contains(err.Error(), "smoke test failed") || !smokeCalled.Load() {
		t.Fatalf("expected smoke test failure, got err=%v smokeCalled=%t", err, smokeCalled.Load())
	}
	gotOrig, _ := os.ReadFile(exePath)
	if !bytes.Equal(gotOrig, origContent) {
		t.Fatal("CRITICAL: live binary was overwritten despite smoke test failure!")
	}
	entries, _ := os.ReadDir(dir)
	if len(entries) != 1 {
		t.Fatalf("expected staged temp binary cleaned up after failed smoke test, found %d files in %s", len(entries), dir)
	}

	// 4b. Real updater.DefaultSmokeTest on Unix rejects exiting-1 binary before swap.
	if runtime.GOOS != "windows" {
		err = performSelfUpdate(t.Context(), updateOptions{
			repo:           defaultUpdateRepo,
			apiBaseURL:     relSrv.URL,
			goos:           runtime.GOOS,
			goarch:         runtime.GOARCH,
			currentVersion: "v0.4.0",
			exePath:        exePath,
			httpClient:     relSrv.Client(),
		}, &bytes.Buffer{})
		if err == nil || !strings.Contains(err.Error(), "smoke test failed") {
			t.Fatalf("expected DefaultSmokeTest to reject broken binary, got: %v", err)
		}
		gotOrig, _ = os.ReadFile(exePath)
		if !bytes.Equal(gotOrig, origContent) {
			t.Fatal("CRITICAL: live binary was overwritten despite DefaultSmokeTest failure!")
		}
	}
}


