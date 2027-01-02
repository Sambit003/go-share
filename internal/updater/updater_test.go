package updater

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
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
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/events"
)

func buildTestArchive(t *testing.T, tag, goos, goarch string, binContent []byte) (assetName string, archiveBytes []byte, sha384Hex string) {
	t.Helper()
	assetName = ExpectedReleaseAssetName(tag, goos, goarch)
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(fmt.Sprintf("go-share_%s_windows_%s/go-share.exe", tag, goarch))
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		if _, err := w.Write(binContent); err != nil {
			t.Fatalf("zip write: %v", err)
		}
		if err := zw.Close(); err != nil {
			t.Fatalf("zip close: %v", err)
		}
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		entryName := fmt.Sprintf("go-share_%s_%s_%s/go-share", tag, goos, goarch)
		if err := tw.WriteHeader(&tar.Header{
			Name:     entryName,
			Mode:     0o755,
			Size:     int64(len(binContent)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("tar header: %v", err)
		}
		if _, err := tw.Write(binContent); err != nil {
			t.Fatalf("tar write: %v", err)
		}
		if err := tw.Close(); err != nil {
			t.Fatalf("tar close: %v", err)
		}
		if err := gw.Close(); err != nil {
			t.Fatalf("gzip close: %v", err)
		}
	}
	archiveBytes = buf.Bytes()
	sum := sha512.Sum384(archiveBytes)
	return assetName, archiveBytes, hex.EncodeToString(sum[:])
}

func signSumsManifest(t *testing.T, signer crypto.Signer, sumsBytes []byte) []byte {
	t.Helper()
	s256 := sha256.Sum256(sumsBytes)
	s384 := sha512.Sum384(sumsBytes)
	m := crypto.FileManifest{
		Version:        1,
		Name:           "SHA384SUMS.txt",
		Size:           int64(len(sumsBytes)),
		SHA256:         hex.EncodeToString(s256[:]),
		SHA384:         hex.EncodeToString(s384[:]),
		EncryptionMode: "none",
		SignedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if err := crypto.SignFileManifest(signer, &m); err != nil {
		t.Fatalf("SignFileManifest: %v", err)
	}
	raw, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

func makeRunnableBinScript(version string) []byte {
	return []byte(fmt.Sprintf("#!/bin/sh\necho go-share %s\n", version))
}

func boolPtr(v bool) *bool    { return &v }
func strPtr(v string) *string { return &v }
func intPtr(v int) *int       { return &v }

func TestModeOffZeroOutboundRequests(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(GitHubRelease{
			TagName: "v0.4.0",
			HTMLURL: "https://github.com/Sambit003/go-share/releases/tag/v0.4.0",
		})
	}))
	defer srv.Close()

	broker := events.NewBroker()
	defer broker.Close()
	evCh, cancelSub := broker.Subscribe("admin")
	defer cancelSub()

	orch, err := New(Options{
		CurrentVersion:      "v0.3.4",
		Repo:                DefaultRepo,
		Mode:                ModeOff,
		Interval:            15 * time.Millisecond,
		MinIntervalOverride: 10 * time.Millisecond,
		DisableJitter:       true,
		APIBaseURL:          srv.URL,
		GitHubWebURL:        srv.URL,
		AllowLoopback:       true,
		HTTPClient:          srv.Client(),
		Broker:              broker,
		StateDir:            t.TempDir(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	orch.Start(ctx)
	defer orch.Stop()

	time.Sleep(100 * time.Millisecond)
	if got := hits.Load(); got != 0 {
		t.Fatalf("PURE-LAN VIOLATION: mode=off made %d outbound requests (want 0)", got)
	}

	// Switching mode to "check" wakes the scheduler and emits update.available.
	if _, err := orch.UpdateConfig(ConfigUpdate{Mode: strPtr(ModeCheck)}); err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}

	select {
	case ev := <-evCh:
		if ev.Type != events.TypeUpdateAvailable {
			t.Fatalf("expected %s event, got %s", events.TypeUpdateAvailable, ev.Type)
		}
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for update.available after toggling mode=check (hits=%d)", hits.Load())
	}
	if hits.Load() == 0 {
		t.Fatal("expected at least 1 check request after switching mode=check")
	}
}

func TestETag304CachingAndDraftPrereleaseIgnored(t *testing.T) {
	var (
		mu          sync.Mutex
		mode        = "stable"
		requestNum  int
		sawIfNone   string
		lastEtagVal = `"etag-v040"`
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		requestNum++
		sawIfNone = r.Header.Get("If-None-Match")

		switch mode {
		case "stable":
			if sawIfNone == lastEtagVal {
				w.WriteHeader(http.StatusNotModified)
				return
			}
			w.Header().Set("ETag", lastEtagVal)
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName: "v0.4.0",
				HTMLURL: "https://github.com/Sambit003/go-share/releases/tag/v0.4.0",
			})
		case "draft":
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName: "v0.5.0",
				Draft:   true,
			})
		case "prerelease":
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName:    "v0.5.0-rc.1",
				Prerelease: true,
			})
		case "semver-pre-unflagged":
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName:    "v0.5.0-beta.2",
				Prerelease: false,
			})
		}
	}))
	defer srv.Close()

	chk, err := NewChecker(CheckerOptions{
		Repo:          DefaultRepo,
		APIBaseURL:    srv.URL,
		GitHubWebURL:  srv.URL,
		HTTPClient:    srv.Client(),
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}

	// 1st call: 200 OK populates ETag cache.
	rel1, notMod1, err := chk.CheckLatest(context.Background())
	if err != nil || notMod1 || rel1.TagName != "v0.4.0" {
		t.Fatalf("first CheckLatest: rel=%+v notMod=%v err=%v", rel1, notMod1, err)
	}

	// 2nd call: sends If-None-Match, gets 304 Not Modified, returns cached release.
	rel2, notMod2, err := chk.CheckLatest(context.Background())
	if err != nil || !notMod2 || rel2.TagName != "v0.4.0" {
		t.Fatalf("second CheckLatest expected 304 cached release, got rel=%+v notMod=%v err=%v", rel2, notMod2, err)
	}
	mu.Lock()
	gotIfNone := sawIfNone
	mu.Unlock()
	if gotIfNone != lastEtagVal {
		t.Fatalf("expected If-None-Match=%s, got %q", lastEtagVal, gotIfNone)
	}

	// Draft & prerelease releases on /releases/latest must be rejected.
	for _, m := range []string{"draft", "prerelease", "semver-pre-unflagged"} {
		mu.Lock()
		mode = m
		mu.Unlock()

		freshChk, err := NewChecker(CheckerOptions{
			Repo:          DefaultRepo,
			APIBaseURL:    srv.URL,
			GitHubWebURL:  srv.URL,
			HTTPClient:    srv.Client(),
			AllowLoopback: true,
		})
		if err != nil {
			t.Fatalf("NewChecker(%s): %v", m, err)
		}
		if rel, _, err := freshChk.CheckLatest(context.Background()); !errors.Is(err, ErrNoStableRelease) {
			t.Fatalf("mode=%s expected ErrNoStableRelease, got rel=%+v err=%v", m, rel, err)
		}
	}
}

func TestSemverAndAntiDowngrade(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"v0.3.4", "v0.4.0", -1},
		{"v0.4.0", "v0.3.4", 1},
		{"v0.4.0", "0.4.0", 0},
		{"v0.4.0-rc.1", "v0.4.0", -1},
		{"v0.4.0", "v0.4.0-rc.1", 1},
		{"v0.4.0-rc.2", "v0.4.0-rc.10", -1},
		{"v0.4.0-alpha", "v0.4.0-beta", -1},
		{"v0.4.0+build1", "v0.4.0+build2", 0},
		{"v1.0.0", "v0.9.9", 1},
	}
	for _, tc := range cases {
		if got := CompareSemver(tc.a, tc.b); got != tc.want {
			t.Errorf("CompareSemver(%q, %q) = %d, want %d", tc.a, tc.b, got, tc.want)
		}
	}
	if !IsDevVersion("dev") || !IsDevVersion("dev-abc123") || !IsDevVersion("") || IsDevVersion("v0.4.0") {
		t.Fatal("IsDevVersion returned unexpected result")
	}

	if err := CheckVersionTransition("v0.4.0", "v0.3.4", false); !errors.Is(err, ErrDowngradeNotAllowed) {
		t.Fatalf("expected ErrDowngradeNotAllowed, got %v", err)
	}
	if err := CheckVersionTransition("v0.4.0", "v0.4.0", false); !errors.Is(err, ErrAlreadyUpToDate) {
		t.Fatalf("expected ErrAlreadyUpToDate, got %v", err)
	}
	if err := CheckVersionTransition("v0.4.0", "v0.3.4", true); err != nil {
		t.Fatalf("expected force=true to permit downgrade, got %v", err)
	}
	if err := CheckVersionTransition("dev", "v0.4.0", false); err != nil {
		t.Fatalf("expected dev build to permit release upgrade, got %v", err)
	}

	// Orchestrator rollout rejects unattended downgrade before downloading or touching binary.
	var assetDownloads atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/tags/v0.3.4":
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName: "v0.3.4",
				Assets: []GitHubAsset{
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: "http://" + r.Host + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(strings.Repeat("a", 96) + "  dummy.tar.gz\n"))
		default:
			assetDownloads.Add(1)
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exePath := filepath.Join(t.TempDir(), "go-share")
	_ = os.WriteFile(exePath, []byte("current-v0.4.0"), 0o755)

	orch, err := New(Options{
		CurrentVersion: "v0.4.0",
		ExePath:        exePath,
		APIBaseURL:     srv.URL,
		GitHubWebURL:   srv.URL,
		AllowLoopback:  true,
		HTTPClient:     srv.Client(),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer orch.Stop()

	if _, err := orch.StartRollout(context.Background(), RolloutRequest{
		Scope:         ScopeSelf,
		TargetVersion: "v0.3.4",
		Force:         false,
	}); err != nil {
		t.Fatalf("StartRollout: %v", err)
	}
	res, err := orch.WaitRollout(context.Background())
	if err != nil {
		t.Fatalf("WaitRollout: %v", err)
	}
	if res.State != RolloutStateFailed || !strings.Contains(res.Error, "downgrade") {
		t.Fatalf("expected failed downgrade rollout, got %+v", res)
	}
	if assetDownloads.Load() != 0 {
		t.Fatalf("expected zero asset downloads on rejected downgrade, got %d", assetDownloads.Load())
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "current-v0.4.0" {
		t.Fatal("live binary was modified during rejected downgrade")
	}
}

func TestURLAllowlistAndRedirectValidation(t *testing.T) {
	for _, allowed := range []string{
		"https://api.github.com/repos/Sambit003/go-share/releases/latest",
		"https://github.com/Sambit003/go-share/releases/download/v0.4.0/SHA384SUMS.txt",
		"https://objects.githubusercontent.com/github-production-release-asset/foo.tar.gz",
		"https://release-assets.githubusercontent.com/github-production-release-asset/foo.tar.gz",
	} {
		if err := ValidateUpdateURL(allowed); err != nil {
			t.Fatalf("expected %q allowed, got %v", allowed, err)
		}
	}
	for _, blocked := range []string{
		"http://api.github.com/repos/Sambit003/go-share/releases/latest",
		"http://127.0.0.1:8080/releases",
		"https://evil.example.com/go-share.tar.gz",
		"https://api.github.com.evil.com/repos/a/b",
		"https://user:pass@github.com/Sambit003/go-share",
		"ftp://github.com/release.tar.gz",
	} {
		if err := ValidateUpdateURL(blocked); err == nil {
			t.Fatalf("expected %q rejected by ValidateUpdateURL", blocked)
		}
	}

	// Redirect to non-allowlisted host MUST be blocked even when AllowLoopback=true.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://evil.example.com/backdoor.tar.gz", http.StatusFound)
	}))
	defer srv.Close()

	chk, err := NewChecker(CheckerOptions{
		Repo:          DefaultRepo,
		APIBaseURL:    srv.URL,
		GitHubWebURL:  srv.URL,
		HTTPClient:    srv.Client(),
		AllowLoopback: true,
	})
	if err != nil {
		t.Fatalf("NewChecker: %v", err)
	}
	if _, err := chk.DownloadBytes(context.Background(), srv.URL+"/redirect", MaxUpdateMetadataSize); err == nil || !strings.Contains(err.Error(), "outside GitHub allowlist") {
		t.Fatalf("expected redirect to evil.example.com to be blocked, got: %v", err)
	}
}

func TestMLDSA87ManifestVerification(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	otherSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner other: %v", err)
	}

	sumsBytes := []byte(strings.Repeat("b", 96) + "  go-share_v0.4.0_linux_amd64.tar.gz\n")
	manifestBytes := signSumsManifest(t, signer, sumsBytes)

	// 1. Key file path
	pubPath := filepath.Join(t.TempDir(), "release.pub")
	pubRec := crypto.PublicKeyRecordFromSigner(signer)
	pubJSON, _ := json.Marshal(pubRec)
	if err := os.WriteFile(pubPath, pubJSON, 0o600); err != nil {
		t.Fatalf("write pub file: %v", err)
	}
	if err := VerifyReleaseSumsManifest(context.Background(), nil, manifestBytes, pubPath, sumsBytes); err != nil {
		t.Fatalf("VerifyReleaseSumsManifest (file path) failed: %v", err)
	}

	// 2. Inline raw base64 public key
	rawB64 := base64.StdEncoding.EncodeToString(signer.PublicKeyBytes())
	if err := VerifyReleaseSumsManifest(context.Background(), nil, manifestBytes, rawB64, sumsBytes); err != nil {
		t.Fatalf("VerifyReleaseSumsManifest (inline base64) failed: %v", err)
	}

	// 3. Inline JSON PublicKeyRecord
	if err := VerifyReleaseSumsManifest(context.Background(), nil, manifestBytes, string(pubJSON), sumsBytes); err != nil {
		t.Fatalf("VerifyReleaseSumsManifest (inline JSON) failed: %v", err)
	}

	// 4. Tampered sumsBytes rejected
	tamperedSums := append([]byte(nil), sumsBytes...)
	tamperedSums[0] = 'c'
	if err := VerifyReleaseSumsManifest(context.Background(), nil, manifestBytes, rawB64, tamperedSums); err == nil {
		t.Fatal("expected tampered SHA384SUMS.txt to fail manifest verification")
	}

	// 5. Wrong public key rejected
	wrongB64 := base64.StdEncoding.EncodeToString(otherSigner.PublicKeyBytes())
	if err := VerifyReleaseSumsManifest(context.Background(), nil, manifestBytes, wrongB64, sumsBytes); err == nil {
		t.Fatal("expected wrong ML-DSA-87 public key to fail manifest verification")
	}

	// 6. Digest-only verification accepts valid binding and rejects mismatch
	if err := VerifyReleaseSumsManifestDigestOnly(manifestBytes, sumsBytes); err != nil {
		t.Fatalf("VerifyReleaseSumsManifestDigestOnly failed: %v", err)
	}
	if err := VerifyReleaseSumsManifestDigestOnly(manifestBytes, tamperedSums); err == nil {
		t.Fatal("expected tampered sums to fail digest-only verification")
	}
}

func TestPeerRelayedVerificationPolicies(t *testing.T) {
	goodBin := makeRunnableBinScript("v0.4.0")
	assetName, goodArchive, goodSHA := buildTestArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, goodBin)
	goodSums := []byte(fmt.Sprintf("%s  %s\n", goodSHA, assetName))

	tamperedBin := makeRunnableBinScript("v0.4.0-evil")
	_, tamperedArchive, tamperedSHA := buildTestArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, tamperedBin)
	forgedSums := []byte(fmt.Sprintf("%s  %s\n", tamperedSHA, assetName))

	var githubHits atomic.Int32
	githubSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		githubHits.Add(1)
		if r.URL.Path == "/Sambit003/go-share/releases/download/v0.4.0/SHA384SUMS.txt" {
			_, _ = w.Write(goodSums)
			return
		}
		http.NotFound(w, r)
	}))
	defer githubSrv.Close()

	// Case A: allowMesh=false rejects immediately.
	t.Run("rejects_when_allow_mesh_false", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "go-share")
		_ = os.WriteFile(exe, []byte("orig"), 0o755)
		orch, err := New(Options{
			CurrentVersion: "v0.3.4",
			ExePath:        exe,
			AllowMesh:      false,
			APIBaseURL:     githubSrv.URL,
			GitHubWebURL:   githubSrv.URL,
			AllowLoopback:  true,
			HTTPClient:     githubSrv.Client(),
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}
		err = orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
			TargetVersion: "v0.4.0",
			AssetName:     assetName,
			ArchiveReader: bytes.NewReader(goodArchive),
			SumsBytes:     goodSums,
		})
		if !errors.Is(err, ErrMeshUpdateDisabled) {
			t.Fatalf("expected ErrMeshUpdateDisabled, got %v", err)
		}
	})

	// Case B: Default fail-closed (no pinned key, !allowUnpinnedRelay) cross-checks GitHub directly
	// and rejects a tampered archive even when the relaying peer sends matching forged checksums!
	t.Run("default_direct_github_crosscheck_rejects_tampered_and_accepts_good", func(t *testing.T) {
		githubHits.Store(0)
		exe := filepath.Join(t.TempDir(), "go-share")
		_ = os.WriteFile(exe, []byte("orig-v0.3.4"), 0o755)
		orch, err := New(Options{
			CurrentVersion:     "v0.3.4",
			ExePath:            exe,
			StateDir:           t.TempDir(),
			AllowMesh:          true,
			AllowUnpinnedRelay: false,
			APIBaseURL:         githubSrv.URL,
			GitHubWebURL:       githubSrv.URL,
			AllowLoopback:      true,
			HTTPClient:         githubSrv.Client(),
			SmokeTestFn:        func(context.Context, string) error { return nil },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		// Tampered archive with forged matching SumsBytes MUST be rejected by direct GitHub check.
		err = orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
			TargetVersion: "v0.4.0",
			AssetName:     assetName,
			ArchiveReader: bytes.NewReader(tamperedArchive),
			SumsBytes:     forgedSums,
		})
		if err == nil || !strings.Contains(err.Error(), "SHA-384 checksum mismatch") {
			t.Fatalf("expected SHA-384 mismatch against GitHub SHA384SUMS.txt, got: %v", err)
		}
		if githubHits.Load() != 1 {
			t.Fatalf("expected 1 direct GitHub fetch, got %d", githubHits.Load())
		}
		stillOrig, _ := os.ReadFile(exe)
		if string(stillOrig) != "orig-v0.3.4" {
			t.Fatal("live binary modified despite tampered archive rejection")
		}

		// Genuine relayed archive passes direct GitHub verification and installs.
		if err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
			TargetVersion: "v0.4.0",
			AssetName:     assetName,
			ArchiveReader: bytes.NewReader(goodArchive),
			SumsBytes:     forgedSums, // intentionally ignored in favor of GitHub's direct SHA384SUMS.txt
		}); err != nil {
			t.Fatalf("expected valid relayed archive to succeed: %v", err)
		}
		updated, _ := os.ReadFile(exe)
		if !bytes.Equal(updated, goodBin) {
			t.Fatalf("updated binary mismatch: got %q", updated)
		}
	})

	// Case C: Pinned ML-DSA-87 key verifies completely air-gapped with zero GitHub hits.
	t.Run("pinned_mldsa87_airgapped_verification", func(t *testing.T) {
		githubHits.Store(0)
		signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
		if err != nil {
			t.Fatalf("GenerateMLDSASigner: %v", err)
		}
		manifestBytes := signSumsManifest(t, signer, goodSums)
		pubB64 := base64.StdEncoding.EncodeToString(signer.PublicKeyBytes())

		exe := filepath.Join(t.TempDir(), "go-share")
		_ = os.WriteFile(exe, []byte("orig-v0.3.4"), 0o755)
		orch, err := New(Options{
			CurrentVersion:  "v0.3.4",
			ExePath:         exe,
			StateDir:        t.TempDir(),
			AllowMesh:       true,
			VerifyKeySource: pubB64,
			APIBaseURL:      githubSrv.URL,
			GitHubWebURL:    githubSrv.URL,
			AllowLoopback:   true,
			HTTPClient:      githubSrv.Client(),
			SmokeTestFn:     func(context.Context, string) error { return nil },
		})
		if err != nil {
			t.Fatalf("New: %v", err)
		}

		// Missing manifest is rejected when pinned key is configured.
		if err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
			TargetVersion: "v0.4.0",
			AssetName:     assetName,
			ArchiveReader: bytes.NewReader(goodArchive),
			SumsBytes:     goodSums,
		}); err == nil {
			t.Fatal("expected missing manifest to be rejected when VerifyKeySource is configured")
		}

		// Valid ML-DSA-87 signed manifest + sums succeeds with ZERO GitHub requests.
		if err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
			TargetVersion: "v0.4.0",
			AssetName:     assetName,
			ArchiveReader: bytes.NewReader(goodArchive),
			SumsBytes:     goodSums,
			ManifestBytes: manifestBytes,
		}); err != nil {
			t.Fatalf("air-gapped pinned verification failed: %v", err)
		}
		if githubHits.Load() != 0 {
			t.Fatalf("expected 0 GitHub requests with pinned ML-DSA-87 key, got %d", githubHits.Load())
		}
		updated, _ := os.ReadFile(exe)
		if !bytes.Equal(updated, goodBin) {
			t.Fatalf("updated binary mismatch")
		}
	})
}

func TestStagedSmokeTestFailureAbortsBeforeSwap(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell script smoke test requires Unix /bin/sh")
	}

	failingBin := []byte("#!/bin/sh\necho broken >&2\nexit 1\n")
	assetName, failArchive, failSHA := buildTestArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, failingBin)
	sums := []byte(fmt.Sprintf("%s  %s\n", failSHA, assetName))

	dir := t.TempDir()
	exe := filepath.Join(dir, "go-share")
	origContent := makeRunnableBinScript("v0.3.4")
	if err := os.WriteFile(exe, origContent, 0o755); err != nil {
		t.Fatalf("write exe: %v", err)
	}

	orch, err := New(Options{
		CurrentVersion:     "v0.3.4",
		ExePath:            exe,
		StateDir:           t.TempDir(),
		AllowMesh:          true,
		AllowUnpinnedRelay: true,
		// Uses DefaultSmokeTest (execs staged binary with `version`).
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
		TargetVersion: "v0.4.0",
		AssetName:     assetName,
		ArchiveReader: bytes.NewReader(failArchive),
		SumsBytes:     sums,
	})
	if err == nil || !strings.Contains(err.Error(), "smoke test failed") {
		t.Fatalf("expected smoke test failure, got: %v", err)
	}

	// Original executable MUST be untouched and no .prev backup should have been created.
	got, _ := os.ReadFile(exe)
	if !bytes.Equal(got, origContent) {
		t.Fatal("CRITICAL: live executable was modified despite smoke test failure")
	}
	if _, statErr := os.Stat(exe + ".prev"); !errors.Is(statErr, os.ErrNotExist) {
		t.Fatalf("expected no .prev backup after aborted smoke test, stat err=%v", statErr)
	}

	// Now test a passing executable with DefaultSmokeTest.
	goodBin := makeRunnableBinScript("v0.4.0")
	_, goodArchive, goodSHA := buildTestArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, goodBin)
	goodSums := []byte(fmt.Sprintf("%s  %s\n", goodSHA, assetName))
	if err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
		TargetVersion: "v0.4.0",
		AssetName:     assetName,
		ArchiveReader: bytes.NewReader(goodArchive),
		SumsBytes:     goodSums,
	}); err != nil {
		t.Fatalf("expected valid executable to pass DefaultSmokeTest: %v", err)
	}
	gotNew, _ := os.ReadFile(exe)
	if !bytes.Equal(gotNew, goodBin) {
		t.Fatalf("expected swapped binary to match goodBin")
	}
}

func TestRollbackRestorationAndConfirmHealthyStart(t *testing.T) {
	dir := t.TempDir()
	stateDir := t.TempDir()
	exe := filepath.Join(dir, "go-share")
	origBin := []byte("original-v0.3.4-binary")
	newBin := []byte("new-v0.4.0-binary")
	if err := os.WriteFile(exe, origBin, 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	assetName, archiveBytes, shaHex := buildTestArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, newBin)
	sums := []byte(fmt.Sprintf("%s  %s\n", shaHex, assetName))

	// 1. RestartFn failure triggers automatic rollback to original binary.
	var restartCalled bool
	orch, err := New(Options{
		CurrentVersion:     "v0.3.4",
		ExePath:            exe,
		StateDir:           stateDir,
		AllowMesh:          true,
		AllowUnpinnedRelay: true,
		SmokeTestFn:        func(context.Context, string) error { return nil },
		RestartFn: func(ctx context.Context, targetVersion, backupPath string) error {
			restartCalled = true
			if targetVersion != "v0.4.0" || backupPath != exe+".prev" {
				t.Errorf("unexpected RestartFn args: target=%s backup=%s", targetVersion, backupPath)
			}
			// Verify new binary is currently installed and backup holds original.
			cur, _ := os.ReadFile(exe)
			prev, _ := os.ReadFile(backupPath)
			if !bytes.Equal(cur, newBin) || !bytes.Equal(prev, origBin) {
				t.Errorf("unexpected pre-restart binaries: cur=%q prev=%q", cur, prev)
			}
			return errors.New("health check failed after restart")
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	err = orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
		TargetVersion: "v0.4.0",
		AssetName:     assetName,
		ArchiveReader: bytes.NewReader(archiveBytes),
		SumsBytes:     sums,
	})
	if err == nil || !strings.Contains(err.Error(), "rolled back") {
		t.Fatalf("expected rollback error, got: %v", err)
	}
	if !restartCalled {
		t.Fatal("expected RestartFn to be called")
	}

	// Binary MUST be restored back to origBin!
	restored, err := os.ReadFile(exe)
	if err != nil || !bytes.Equal(restored, origBin) {
		t.Fatalf("rollback failed to restore original binary: got=%q err=%v", restored, err)
	}

	// 2. Verify update-rollback.json permissions (0600) & ConfirmHealthyStart lifecycle.
	recPath := filepath.Join(stateDir, RollbackFileName)
	fi, err := os.Stat(recPath)
	if err != nil {
		t.Fatalf("stat rollback record: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on update-rollback.json, got %o", fi.Mode().Perm())
	}

	// Wrong version does NOT clear pending rollback state.
	cleared, err := ConfirmHealthyStart(stateDir, "v0.3.4")
	if err != nil || cleared {
		t.Fatalf("expected ConfirmHealthyStart(v0.3.4) to return (false, nil), got (%v, %v)", cleared, err)
	}

	// Matching target version clears pending rollback state.
	cleared, err = ConfirmHealthyStart(stateDir, "v0.4.0")
	if err != nil || !cleared {
		t.Fatalf("expected ConfirmHealthyStart(v0.4.0) to return (true, nil), got (%v, %v)", cleared, err)
	}
	if _, err := os.Stat(recPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected update-rollback.json removed after ConfirmHealthyStart, stat err=%v", err)
	}
}

func TestPrefsPersistenceAndSecurity(t *testing.T) {
	stateDir := t.TempDir()
	orch1, err := New(Options{
		CurrentVersion: "v0.3.4",
		StateDir:       stateDir,
		Mode:           ModeOff,
		AllowMesh:      true,
	})
	if err != nil {
		t.Fatalf("New orch1: %v", err)
	}
	snap, err := orch1.UpdateConfig(ConfigUpdate{
		Mode:            strPtr(ModeMesh),
		IntervalSeconds: intPtr(3600),
		AllowMesh:       boolPtr(false),
	})
	if err != nil {
		t.Fatalf("UpdateConfig: %v", err)
	}
	if snap.Mode != ModeMesh || snap.IntervalSeconds != 3600 || snap.AllowMesh {
		t.Fatalf("unexpected snap: %+v", snap)
	}

	prefsPath := filepath.Join(stateDir, PrefsFileName)
	fi, err := os.Stat(prefsPath)
	if err != nil {
		t.Fatalf("stat prefs: %v", err)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perms on update-prefs.json, got %o", fi.Mode().Perm())
	}

	// Restarting a fresh Orchestrator restores persisted prefs over defaults.
	orch2, err := New(Options{
		CurrentVersion: "v0.3.4",
		StateDir:       stateDir,
		Mode:           ModeOff,
		AllowMesh:      true,
	})
	if err != nil {
		t.Fatalf("New orch2: %v", err)
	}
	s2 := orch2.Status()
	if s2.Mode != ModeMesh || s2.IntervalSeconds != 3600 || s2.AllowMesh {
		t.Fatalf("persisted prefs were not restored across restart: %+v", s2)
	}

	// Symlink refusal
	if runtime.GOOS != "windows" {
		symDir := t.TempDir()
		target := filepath.Join(symDir, "secret.txt")
		_ = os.WriteFile(target, []byte(`{"mode":"mesh"}`), 0o600)
		_ = os.Symlink(target, filepath.Join(symDir, PrefsFileName))
		if _, err := LoadPrefs(symDir); err == nil {
			t.Fatal("expected symlink update-prefs.json to be rejected on load")
		}
		if err := SavePrefs(symDir, Prefs{Mode: ModeCheck}); err == nil {
			t.Fatal("expected symlink update-prefs.json to be rejected on save")
		}
	}

	// Oversized (> 64 KiB) prefs file rejected.
	bigDir := t.TempDir()
	_ = os.WriteFile(filepath.Join(bigDir, PrefsFileName), bytes.Repeat([]byte(" "), MaxPrefsFileSize+10), 0o600)
	if _, err := LoadPrefs(bigDir); err == nil {
		t.Fatal("expected >64KiB update-prefs.json to be rejected")
	}
}

type mockMeshPeer struct {
	mu              sync.Mutex
	status          PeerUpdateStatus
	relayed         bool
	relayErr        error
	pollsAfterRelay int
	upgradeOnPoll   int // after this many status polls post-relay, report targetVersion (<=0 means never)
	targetVersion   string
}

type mockPeerClient struct {
	mu         sync.Mutex
	order      []string
	peers      map[string]*mockMeshPeer
	relayLog   []string
	healthyLog []string
	onRelay    func(nodeID string, payload RelayPayload)
}

func (m *mockPeerClient) ListOnlinePeers(_ context.Context) ([]PeerDescriptor, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]PeerDescriptor, 0, len(m.order))
	for _, id := range m.order {
		p := m.peers[id]
		p.mu.Lock()
		name := p.status.Name
		p.mu.Unlock()
		out = append(out, PeerDescriptor{NodeID: id, Name: name})
	}
	return out, nil
}

func (m *mockPeerClient) GetPeerUpdateStatus(_ context.Context, nodeID string) (*PeerUpdateStatus, error) {
	m.mu.Lock()
	p, ok := m.peers[nodeID]
	m.mu.Unlock()
	if !ok {
		return nil, fmt.Errorf("unknown peer %s", nodeID)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.relayed {
		p.pollsAfterRelay++
		if p.upgradeOnPoll > 0 && p.pollsAfterRelay >= p.upgradeOnPoll {
			p.status.Version = p.targetVersion
			m.mu.Lock()
			m.healthyLog = append(m.healthyLog, nodeID)
			m.mu.Unlock()
		}
	}
	cp := p.status
	return &cp, nil
}

func (m *mockPeerClient) RelayApply(_ context.Context, nodeID string, payload RelayPayload) error {
	m.mu.Lock()
	p, ok := m.peers[nodeID]
	onRelay := m.onRelay
	m.relayLog = append(m.relayLog, nodeID)
	m.mu.Unlock()
	if !ok {
		return fmt.Errorf("unknown peer %s", nodeID)
	}
	if onRelay != nil {
		onRelay(nodeID, payload)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.relayErr != nil {
		return p.relayErr
	}
	p.relayed = true
	p.targetVersion = payload.TargetVersion
	return nil
}

func TestFullRollingMeshWave2PeersAndSelfLast(t *testing.T) {
	selfGOOS, selfGOARCH := runtime.GOOS, runtime.GOARCH
	peerGOOS, peerGOARCH := "linux", "arm64"
	if selfGOOS == "linux" && selfGOARCH == "arm64" {
		peerGOARCH = "amd64"
	}

	selfNewBin := makeRunnableBinScript("v0.4.0")
	selfAsset, selfArchive, selfSHA := buildTestArchive(t, "v0.4.0", selfGOOS, selfGOARCH, selfNewBin)
	peerAsset, peerArchive, peerSHA := buildTestArchive(t, "v0.4.0", peerGOOS, peerGOARCH, []byte("peer-arm64-v0.4.0"))
	sumsTxt := fmt.Sprintf("%s  %s\n%s  %s\n", selfSHA, selfAsset, peerSHA, peerAsset)

	var (
		dlMu     sync.Mutex
		dlCounts = map[string]int{}
	)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName: "v0.4.0",
				HTMLURL: "https://github.com/Sambit003/go-share/releases/tag/v0.4.0",
				Assets: []GitHubAsset{
					{Name: selfAsset, BrowserDownloadURL: srv.URL + "/dl/" + selfAsset},
					{Name: peerAsset, BrowserDownloadURL: srv.URL + "/dl/" + peerAsset},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(sumsTxt))
		case "/dl/" + selfAsset:
			dlMu.Lock()
			dlCounts[selfAsset]++
			dlMu.Unlock()
			_, _ = w.Write(selfArchive)
		case "/dl/" + peerAsset:
			dlMu.Lock()
			dlCounts[peerAsset]++
			dlMu.Unlock()
			_, _ = w.Write(peerArchive)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var (
		seqMu     sync.Mutex
		eventSeq  []string
		drainDone atomic.Bool
	)

	var peerClient *mockPeerClient
	peerClient = &mockPeerClient{
		order: []string{"peer-1", "peer-2", "peer-disabled"},
		peers: map[string]*mockMeshPeer{
			"peer-1": {
				status: PeerUpdateStatus{
					NodeID: "peer-1", Name: "Living Room Pi", Version: "v0.3.4",
					GOOS: peerGOOS, GOARCH: peerGOARCH, CanSelfUpdate: true, AllowMesh: true,
				},
				upgradeOnPoll: 2,
			},
			"peer-2": {
				status: PeerUpdateStatus{
					NodeID: "peer-2", Name: "Studio Pi", Version: "v0.3.4",
					GOOS: peerGOOS, GOARCH: peerGOARCH, CanSelfUpdate: true, AllowMesh: true,
				},
				upgradeOnPoll: 2,
			},
			"peer-disabled": {
				status: PeerUpdateStatus{
					NodeID: "peer-disabled", Name: "Locked Laptop", Version: "v0.3.4",
					GOOS: peerGOOS, GOARCH: peerGOARCH, CanSelfUpdate: true, AllowMesh: false,
				},
			},
		},
		onRelay: func(nodeID string, payload RelayPayload) {
			seqMu.Lock()
			eventSeq = append(eventSeq, "relay:"+nodeID)
			seqMu.Unlock()
			if payload.AssetName != peerAsset || payload.ArchiveSHA384 != peerSHA {
				t.Errorf("unexpected relay payload for %s: %+v", nodeID, payload)
			}
			// Verify peer-2 is NOT started until peer-1 is already healthy!
			if nodeID == "peer-2" {
				p1 := peerClient.peers["peer-1"]
				p1.mu.Lock()
				v1 := p1.status.Version
				p1.mu.Unlock()
				if v1 != "v0.4.0" {
					t.Errorf("sequential wave violated: peer-2 relayed while peer-1 is still %q", v1)
				}
			}
		},
	}

	exe := filepath.Join(t.TempDir(), "go-share")
	_ = os.WriteFile(exe, []byte("self-v0.3.4"), 0o755)
	stateDir := t.TempDir()

	broker := events.NewBroker()
	defer broker.Close()
	sseCh, cancelSSE := broker.Subscribe("admin")
	defer cancelSSE()

	orch, err := New(Options{
		CurrentVersion:     "v0.3.4",
		NodeID:             "coord-self",
		NodeName:           "MacBook Pro",
		ExePath:            exe,
		StateDir:           stateDir,
		APIBaseURL:         srv.URL,
		GitHubWebURL:       srv.URL,
		AllowLoopback:      true,
		HTTPClient:         srv.Client(),
		Broker:             broker,
		PeerClient:         peerClient,
		PeerHealthyTimeout: 2 * time.Second,
		PeerPollInterval:   5 * time.Millisecond,
		DrainFn: func(ctx context.Context) error {
			drainDone.Store(true)
			seqMu.Lock()
			eventSeq = append(eventSeq, "drain:self")
			seqMu.Unlock()
			return nil
		},
		SmokeTestFn: func(ctx context.Context, stagedPath string) error {
			return nil
		},
		RestartFn: func(ctx context.Context, targetVersion, backupPath string) error {
			seqMu.Lock()
			eventSeq = append(eventSeq, "restart:self")
			seqMu.Unlock()
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer orch.Stop()

	initial, err := orch.StartRollout(context.Background(), RolloutRequest{Scope: ScopeMesh})
	if err != nil {
		t.Fatalf("StartRollout: %v", err)
	}
	if initial.State != RolloutStateRunning || initial.ID == "" {
		t.Fatalf("unexpected initial rollout: %+v", initial)
	}

	// Single-flight guard: concurrent rollout must fail with ErrRolloutInProgress.
	if _, err := orch.StartRollout(context.Background(), RolloutRequest{Scope: ScopeSelf}); err != nil && !errors.Is(err, ErrRolloutInProgress) {
		t.Fatalf("unexpected concurrent StartRollout error: %v", err)
	}

	res, err := orch.WaitRollout(context.Background())
	if err != nil {
		t.Fatalf("WaitRollout: %v", err)
	}
	if res.State != RolloutStateCompleted {
		t.Fatalf("expected completed rollout, got state=%s err=%q nodes=%+v", res.State, res.Error, res.Nodes)
	}
	if len(res.Nodes) != 4 {
		t.Fatalf("expected 4 nodes (3 peers + self), got %d: %+v", len(res.Nodes), res.Nodes)
	}

	// Verify states of all 4 nodes.
	byID := map[string]NodeRolloutStatus{}
	for _, n := range res.Nodes {
		byID[n.NodeID] = n
	}
	if byID["peer-1"].State != NodeStateHealthy || byID["peer-2"].State != NodeStateHealthy {
		t.Fatalf("expected peer-1 and peer-2 healthy, got p1=%+v p2=%+v", byID["peer-1"], byID["peer-2"])
	}
	if byID["peer-disabled"].State != NodeStateSkipped {
		t.Fatalf("expected peer-disabled skipped, got %+v", byID["peer-disabled"])
	}
	if byID["coord-self"].State != NodeStateHealthy || !byID["coord-self"].Self {
		t.Fatalf("expected coord-self healthy, got %+v", byID["coord-self"])
	}

	// Verify peer platform archive was downloaded ONCE despite 2 peers sharing (peerGOOS, peerGOARCH).
	dlMu.Lock()
	peerDLs := dlCounts[peerAsset]
	selfDLs := dlCounts[selfAsset]
	dlMu.Unlock()
	if peerDLs != 1 || selfDLs != 1 {
		t.Fatalf("expected exactly 1 download per distinct platform, got peer=%d self=%d", peerDLs, selfDLs)
	}

	// Verify strict sequential order: relay:peer-1 -> relay:peer-2 -> drain:self -> restart:self.
	wantSeq := []string{"relay:peer-1", "relay:peer-2", "drain:self", "restart:self"}
	seqMu.Lock()
	gotSeq := append([]string(nil), eventSeq...)
	seqMu.Unlock()
	if strings.Join(gotSeq, ",") != strings.Join(wantSeq, ",") {
		t.Fatalf("unexpected execution order: got %v, want %v", gotSeq, wantSeq)
	}
	if !drainDone.Load() {
		t.Fatal("expected DrainFn to run before self swap")
	}

	// Verify self binary was updated.
	gotBin, _ := os.ReadFile(exe)
	if !bytes.Equal(gotBin, selfNewBin) {
		t.Fatalf("self binary was not updated")
	}

	// Verify SSE received update.progress and update.completed.
	sawProgress := false
	sawCompleted := false
drainSSE:
	for {
		select {
		case ev := <-sseCh:
			if ev.Type == events.TypeUpdateProgress {
				sawProgress = true
			}
			if ev.Type == events.TypeUpdateCompleted {
				sawCompleted = true
			}
		default:
			break drainSSE
		}
	}
	if !sawProgress || !sawCompleted {
		t.Fatalf("expected SSE update.progress and update.completed, got progress=%v completed=%v", sawProgress, sawCompleted)
	}
}

func TestCircuitBreakerHaltsWhenPeer1FailsHealthCheck(t *testing.T) {
	selfGOOS, selfGOARCH := runtime.GOOS, runtime.GOARCH
	assetName, archiveBytes, shaHex := buildTestArchive(t, "v0.4.0", selfGOOS, selfGOARCH, makeRunnableBinScript("v0.4.0"))
	sumsTxt := fmt.Sprintf("%s  %s\n", shaHex, assetName)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName: "v0.4.0",
				Assets: []GitHubAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(sumsTxt))
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	peerClient := &mockPeerClient{
		order: []string{"peer-1", "peer-2"},
		peers: map[string]*mockMeshPeer{
			"peer-1": {
				status: PeerUpdateStatus{
					NodeID: "peer-1", Name: "Canary Node", Version: "v0.3.4",
					GOOS: selfGOOS, GOARCH: selfGOARCH, CanSelfUpdate: true, AllowMesh: true,
				},
				upgradeOnPoll: 0, // NEVER comes back on v0.4.0 -> triggers circuit breaker!
			},
			"peer-2": {
				status: PeerUpdateStatus{
					NodeID: "peer-2", Name: "Protected Node", Version: "v0.3.4",
					GOOS: selfGOOS, GOARCH: selfGOARCH, CanSelfUpdate: true, AllowMesh: true,
				},
				upgradeOnPoll: 1,
			},
		},
	}

	exe := filepath.Join(t.TempDir(), "go-share")
	origSelf := []byte("intact-coordinator-v0.3.4")
	_ = os.WriteFile(exe, origSelf, 0o755)

	broker := events.NewBroker()
	defer broker.Close()
	sseCh, cancelSSE := broker.Subscribe("admin")
	defer cancelSSE()

	var selfRestartCalled atomic.Bool
	orch, err := New(Options{
		CurrentVersion:     "v0.3.4",
		NodeID:             "coord-self",
		NodeName:           "Coordinator",
		ExePath:            exe,
		StateDir:           t.TempDir(),
		APIBaseURL:         srv.URL,
		GitHubWebURL:       srv.URL,
		AllowLoopback:      true,
		HTTPClient:         srv.Client(),
		Broker:             broker,
		PeerClient:         peerClient,
		PeerHealthyTimeout: 40 * time.Millisecond,
		PeerPollInterval:   5 * time.Millisecond,
		SmokeTestFn:        func(context.Context, string) error { return nil },
		RestartFn: func(context.Context, string, string) error {
			selfRestartCalled.Store(true)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer orch.Stop()

	if _, err := orch.StartRollout(context.Background(), RolloutRequest{Scope: ScopeMesh}); err != nil {
		t.Fatalf("StartRollout: %v", err)
	}
	res, err := orch.WaitRollout(context.Background())
	if err != nil {
		t.Fatalf("WaitRollout: %v", err)
	}

	if res.State != RolloutStateHalted {
		t.Fatalf("CIRCUIT BREAKER FAILURE: expected state=%q, got %q (err=%q)", RolloutStateHalted, res.State, res.Error)
	}

	byID := map[string]NodeRolloutStatus{}
	for _, n := range res.Nodes {
		byID[n.NodeID] = n
	}
	if byID["peer-1"].State != NodeStateFailed {
		t.Fatalf("expected peer-1 failed, got %+v", byID["peer-1"])
	}
	if byID["peer-2"].State != NodeStatePending {
		t.Fatalf("expected peer-2 untouched (pending), got %+v", byID["peer-2"])
	}
	if byID["coord-self"].State != NodeStatePending {
		t.Fatalf("expected coord-self untouched (pending), got %+v", byID["coord-self"])
	}

	// peer-2 MUST NOT have been relayed to!
	peerClient.mu.Lock()
	relays := append([]string(nil), peerClient.relayLog...)
	peerClient.mu.Unlock()
	if len(relays) != 1 || relays[0] != "peer-1" {
		t.Fatalf("expected only peer-1 to be relayed before halt, got %v", relays)
	}

	// Coordinator binary MUST be completely untouched!
	if selfRestartCalled.Load() {
		t.Fatal("coordinator restart should NEVER be called after circuit breaker halt")
	}
	stillOrig, _ := os.ReadFile(exe)
	if !bytes.Equal(stillOrig, origSelf) {
		t.Fatal("coordinator binary was modified despite circuit breaker halt")
	}

	// SSE broker must have published update.failed.
	sawFailed := false
drainFailSSE:
	for {
		select {
		case ev := <-sseCh:
			if ev.Type == events.TypeUpdateFailed {
				sawFailed = true
			}
		default:
			break drainFailSSE
		}
	}
	if !sawFailed {
		t.Fatal("expected SSE update.failed event on circuit breaker halt")
	}
}

func TestApplyRelayedArchiveRejectsForcedDowngradeAndNormalizesTag(t *testing.T) {
	oldBin := []byte("peer-v0.3.4-vulnerable")
	oldAsset, oldArchive, oldSHA := buildTestArchive(t, "v0.3.4", runtime.GOOS, runtime.GOARCH, oldBin)
	oldSums := []byte(fmt.Sprintf("%s  %s\n", oldSHA, oldAsset))

	sameBin := makeRunnableBinScript("v0.4.0-reinstall")
	sameAsset, sameArchive, sameSHA := buildTestArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, sameBin)
	sameSums := []byte(fmt.Sprintf("%s  %s\n", sameSHA, sameAsset))

	newBin := makeRunnableBinScript("v0.4.1")
	newAsset, newArchive, newSHA := buildTestArchive(t, "v0.4.1", runtime.GOOS, runtime.GOARCH, newBin)
	newSums := []byte(fmt.Sprintf("%s  %s\n", newSHA, newAsset))

	exe := filepath.Join(t.TempDir(), "go-share")
	origBytes := []byte("patched-v0.4.0")
	if err := os.WriteFile(exe, origBytes, 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	orch, err := New(Options{
		CurrentVersion:     "v0.4.0",
		ExePath:            exe,
		StateDir:           t.TempDir(),
		AllowMesh:          true,
		AllowUnpinnedRelay: true,
		SmokeTestFn:        func(context.Context, string) error { return nil },
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer orch.Stop()

	// 1. H1: Peer-relayed Force=true with an older version MUST be rejected unconditionally.
	for _, downgradeTag := range []string{"v0.3.4", "0.3.4", "V0.3.4", "v0.4.0-rc.1"} {
		err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
			TargetVersion: downgradeTag,
			AssetName:     oldAsset,
			ArchiveReader: bytes.NewReader(oldArchive),
			SumsBytes:     oldSums,
			Force:         true,
		})
		if !errors.Is(err, ErrDowngradeNotAllowed) {
			t.Fatalf("tag=%q force=true: expected ErrDowngradeNotAllowed, got %v", downgradeTag, err)
		}
	}
	got, _ := os.ReadFile(exe)
	if !bytes.Equal(got, origBytes) {
		t.Fatal("CRITICAL: live binary was downgraded by peer-relayed force=true!")
	}

	// 2. Malformed / path-traversal tags MUST fail validation even when Force=true.
	for _, badTag := range []string{"", "../v0.4.1", "v0.4.1/../../etc", "v0.4.1%2f..", "not-a-semver", "vabc.1.2"} {
		err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
			TargetVersion: badTag,
			ArchiveReader: bytes.NewReader(newArchive),
			SumsBytes:     newSums,
			Force:         true,
		})
		if !errors.Is(err, ErrInvalidConfig) {
			t.Fatalf("badTag=%q: expected ErrInvalidConfig, got %v", badTag, err)
		}
	}

	// 3. Same-version reinstall with bare tag "0.4.0" and Force=true normalizes to "v0.4.0" and succeeds.
	if err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
		TargetVersion: "0.4.0",
		ArchiveReader: bytes.NewReader(sameArchive),
		SumsBytes:     sameSums,
		Force:         true,
	}); err != nil {
		t.Fatalf("expected same-version force=true reinstall with bare tag 0.4.0 to succeed: %v", err)
	}
	got, _ = os.ReadFile(exe)
	if !bytes.Equal(got, sameBin) {
		t.Fatalf("expected reinstalled binary, got %q (asset=%s)", got, sameAsset)
	}

	// 4. Forward upgrade with bare tag "0.4.1" (no leading "v") normalizes to "v0.4.1" and matches go-share_v0.4.1_*!
	if err := orch.ApplyRelayedArchive(context.Background(), RelayedArchiveRequest{
		TargetVersion: "0.4.1",
		ArchiveReader: bytes.NewReader(newArchive),
		SumsBytes:     newSums,
		Force:         false,
	}); err != nil {
		t.Fatalf("expected forward upgrade with bare tag 0.4.1 to normalize and succeed: %v", err)
	}
	got, _ = os.ReadFile(exe)
	if !bytes.Equal(got, newBin) {
		t.Fatalf("expected upgraded v0.4.1 binary, got %q (asset=%s)", got, newAsset)
	}
}

func TestOrchestratorRestartAsyncLeavesRolloutRunningForOutgoingProcess(t *testing.T) {
	newBin := makeRunnableBinScript("v0.4.1")
	assetName, archiveBytes, shaHex := buildTestArchive(t, "v0.4.1", runtime.GOOS, runtime.GOARCH, newBin)
	sumsTxt := fmt.Sprintf("%s  %s\n", shaHex, assetName)

	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			_ = json.NewEncoder(w).Encode(GitHubRelease{
				TagName: "v0.4.1",
				Assets: []GitHubAsset{
					{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
				},
			})
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write([]byte(sumsTxt))
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exe := filepath.Join(t.TempDir(), "go-share")
	if err := os.WriteFile(exe, []byte("old-v0.4.0"), 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	broker := events.NewBroker()
	defer broker.Close()
	sseCh, cancelSSE := broker.Subscribe("admin")
	defer cancelSSE()

	var restartHelperSpawned atomic.Bool
	orch, err := New(Options{
		CurrentVersion: "v0.4.0",
		NodeID:         "coord-self",
		NodeName:       "Coordinator",
		ExePath:        exe,
		StateDir:       t.TempDir(),
		AllowMesh:      true,
		APIBaseURL:     srv.URL,
		GitHubWebURL:   srv.URL,
		AllowLoopback:  true,
		HTTPClient:     srv.Client(),
		Broker:         broker,
		RestartAsync:   true,
		SmokeTestFn:    func(context.Context, string) error { return nil },
		RestartFn: func(context.Context, string, string) error {
			restartHelperSpawned.Store(true)
			return nil
		},
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	defer orch.Stop()

	if _, err := orch.StartRollout(context.Background(), RolloutRequest{Scope: ScopeSelf}); err != nil {
		t.Fatalf("StartRollout: %v", err)
	}
	res, err := orch.WaitRollout(context.Background())
	if err != nil {
		t.Fatalf("WaitRollout: %v", err)
	}
	if !restartHelperSpawned.Load() {
		t.Fatal("expected RestartFn to be invoked")
	}
	if res.State != RolloutStateRunning || res.FinishedAt != nil {
		t.Fatalf("H3 regression: outgoing process emitted state=%q finishedAt=%v instead of staying %q until helper restarts server",
			res.State, res.FinishedAt, RolloutStateRunning)
	}
	if len(res.Nodes) != 1 || res.Nodes[0].State != NodeStateRestarting {
		t.Fatalf("H3 regression: expected self node in %q, got %+v", NodeStateRestarting, res.Nodes)
	}
	if orch.PeerStatus().State != RolloutStateRunning {
		t.Fatalf("expected PeerStatus().State=%q during pending async restart, got %q", RolloutStateRunning, orch.PeerStatus().State)
	}
	if _, err := orch.StartRollout(context.Background(), RolloutRequest{Scope: ScopeSelf}); !errors.Is(err, ErrRolloutInProgress) {
		t.Fatalf("expected concurrent StartRollout during pending async restart to return ErrRolloutInProgress, got %v", err)
	}

	// Outgoing process MUST NOT emit update.completed before the new binary starts!
	sawProgress := false
drainAsyncSSE:
	for {
		select {
		case ev := <-sseCh:
			if ev.Type == events.TypeUpdateCompleted {
				t.Fatal("H3 regression: outgoing process prematurely published SSE update.completed before async restart!")
			}
			if ev.Type == events.TypeUpdateProgress {
				sawProgress = true
			}
		default:
			break drainAsyncSSE
		}
	}
	if !sawProgress {
		t.Fatal("expected SSE update.progress events up to restarting stage")
	}
}
