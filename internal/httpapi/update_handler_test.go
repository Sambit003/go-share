package httpapi_test

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/mesh"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/updater"
)

func buildUpdateTestArchive(t *testing.T, tag, goos, goarch string, content []byte) (string, []byte) {
	t.Helper()
	assetName := updater.ExpectedReleaseAssetName(tag, goos, goarch)
	var buf bytes.Buffer
	if goos == "windows" {
		zw := zip.NewWriter(&buf)
		w, err := zw.Create(fmt.Sprintf("go-share_%s_windows_%s/go-share.exe", tag, goarch))
		if err != nil {
			t.Fatalf("zip create: %v", err)
		}
		_, _ = w.Write(content)
		_ = zw.Close()
	} else {
		gw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(gw)
		_ = tw.WriteHeader(&tar.Header{
			Name:     fmt.Sprintf("go-share_%s_%s_%s/go-share", tag, goos, goarch),
			Mode:     0o755,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		})
		_, _ = tw.Write(content)
		_ = tw.Close()
		_ = gw.Close()
	}
	return assetName, buf.Bytes()
}

func signTestSumsManifest(t *testing.T, signer crypto.Signer, sumsBytes []byte) []byte {
	t.Helper()
	s256 := sha256.Sum256(sumsBytes)
	s384 := sha512.Sum384(sumsBytes)
	mf := crypto.FileManifest{
		Version:        1,
		FileID:         "release-sums",
		Name:           "SHA384SUMS.txt",
		Size:           int64(len(sumsBytes)),
		SHA256:         hex.EncodeToString(s256[:]),
		SHA384:         hex.EncodeToString(s384[:]),
		EncryptionMode: string(domain.EncryptionNone),
		SignedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if err := crypto.SignFileManifest(signer, &mf); err != nil {
		t.Fatalf("SignFileManifest: %v", err)
	}
	raw, err := json.Marshal(mf)
	if err != nil {
		t.Fatalf("marshal manifest: %v", err)
	}
	return raw
}

type updateAPIEnv struct {
	handler   http.Handler
	adminTok  string
	adminID   string
	memberTok string
	memberID  string
	broker    *events.Broker
}

func newUpdateAPIEnvFull(t *testing.T, orch *updater.Orchestrator, pairing *mesh.PairingService, active *atomic.Int64, broker *events.Broker) updateAPIEnv {
	t.Helper()
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	envelope, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x22}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("u"), 32), "go-share-update-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	authSvc.SetRegistrationMode("open")
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)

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

	h := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:          tokens,
		AuthService:     authSvc,
		FileService:     fileSvc,
		Storage:         localStore,
		MeshPairing:     pairing,
		Updater:         orch,
		EventBroker:     broker,
		TransferCounter: active,
	})
	return updateAPIEnv{
		handler:   h,
		adminTok:  adminPair.Tokens.AccessToken,
		adminID:   adminPair.User.ID,
		memberTok: memberPair.Tokens.AccessToken,
		memberID:  memberPair.User.ID,
		broker:    broker,
	}
}

func newUpdateAPIEnv(t *testing.T, orch *updater.Orchestrator, pairing *mesh.PairingService, active *atomic.Int64) (http.Handler, string, string) {
	t.Helper()
	env := newUpdateAPIEnvFull(t, orch, pairing, active, nil)
	return env.handler, env.adminTok, env.memberTok
}

func obtainTestSudoToken(t *testing.T, handler http.Handler, accessTok, password string) string {
	t.Helper()
	body := fmt.Sprintf(`{"password":%q}`, password)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/verify-password", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+accessTok)
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("verify-password: got %d (%s)", rec.Code, rec.Body.String())
	}
	var out struct {
		SudoToken string `json:"sudo_token"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&out); err != nil || out.SudoToken == "" {
		t.Fatalf("decode sudo_token: err=%v body=%s", err, rec.Body.String())
	}
	return out.SudoToken
}

func TestGuestFunnelRouterIsolatesAllUpdateRoutes(t *testing.T) {
	env := newGuestRouterTestEnv(t, 1<<20, 100, 200)

	updateRoutes := []struct {
		method string
		path   string
	}{
		{http.MethodGet, "/api/v1/system/update"},
		{http.MethodPatch, "/api/v1/system/update/config"},
		{http.MethodPost, "/api/v1/system/update/check"},
		{http.MethodPost, "/api/v1/system/update/rollout"},
		{http.MethodGet, "/api/v1/mesh/update/status"},
		{http.MethodPost, "/api/v1/mesh/update/apply"},
	}

	for _, tc := range updateRoutes {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.RemoteAddr = "203.0.113.55:44444"
		rec := httptest.NewRecorder()
		env.handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Errorf("GUEST FUNNEL LEAK: %s %s returned HTTP %d, MUST be 404 Not Found (body=%s)",
				tc.method, tc.path, rec.Code, rec.Body.String())
		}
	}
}

func TestUpdateAdminEndpointsRBACConfigCheckAndRollout(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho v0.4.1\n")
	assetName, archiveBytes := buildUpdateTestArchive(t, "v0.4.1", runtime.GOOS, runtime.GOARCH, newBin)
	sum := sha512.Sum384(archiveBytes)
	sumsTxt := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName))

	var ghSrv *httptest.Server
	ghSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest", "/repos/Sambit003/go-share/releases/tags/v0.4.1":
			_ = json.NewEncoder(w).Encode(updater.GitHubRelease{
				TagName: "v0.4.1",
				HTMLURL: "https://github.com/Sambit003/go-share/releases/tag/v0.4.1",
				Assets: []updater.GitHubAsset{
					{Name: assetName, BrowserDownloadURL: ghSrv.URL + "/dl/" + assetName, Size: int64(len(archiveBytes))},
					{Name: "SHA384SUMS.txt", BrowserDownloadURL: ghSrv.URL + "/dl/SHA384SUMS.txt", Size: int64(len(sumsTxt))},
				},
			})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write(sumsTxt)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ghSrv.Close()

	stateDir := t.TempDir()
	exePath := filepath.Join(t.TempDir(), "go-share-bin")
	if err := os.WriteFile(exePath, []byte("old-v0.4.0"), 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	restartGate := make(chan struct{})
	var restartCalled atomic.Bool
	orch, err := updater.New(updater.Options{
		CurrentVersion: "v0.4.0",
		GOOS:           runtime.GOOS,
		GOARCH:         runtime.GOARCH,
		NodeID:         "node-coord",
		NodeName:       "Coord",
		ExePath:        exePath,
		StateDir:       stateDir,
		Mode:           updater.ModeOff,
		AllowMesh:      true,
		APIBaseURL:     ghSrv.URL,
		GitHubWebURL:   ghSrv.URL,
		HTTPClient:     ghSrv.Client(),
		AllowLoopback:  true,
		SmokeTestFn:    func(_ context.Context, _ string) error { return nil },
		RestartFn: func(_ context.Context, targetVersion, backupPath string) error {
			restartCalled.Store(true)
			<-restartGate
			return nil
		},
	})
	if err != nil {
		t.Fatalf("updater.New: %v", err)
	}
	defer orch.Stop()

	handler, adminTok, memberTok := newUpdateAPIEnv(t, orch, nil, nil)

	// 1. Unauthenticated -> 401; non-admin member -> 403 across all 4 admin endpoints.
	for _, tc := range []struct {
		method string
		path   string
		body   string
	}{
		{http.MethodGet, "/api/v1/system/update", ""},
		{http.MethodPatch, "/api/v1/system/update/config", `{"mode":"check"}`},
		{http.MethodPost, "/api/v1/system/update/check", ""},
		{http.MethodPost, "/api/v1/system/update/rollout", `{"scope":"self"}`},
	} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body)))
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("unauthenticated %s %s: got %d, want 401", tc.method, tc.path, rec.Code)
		}

		req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(tc.body))
		req.Header.Set("Authorization", "Bearer "+memberTok)
		rec = httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("non-admin %s %s: got %d, want 403", tc.method, tc.path, rec.Code)
		}
	}

	// 2. Admin GET /api/v1/system/update returns initial snapshot (mode=off).
	req := httptest.NewRequest(http.MethodGet, "/api/v1/system/update", nil)
	req.Header.Set("Authorization", "Bearer "+adminTok)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/system/update: got %d (%s)", rec.Code, rec.Body.String())
	}
	var snap updater.StatusSnapshot
	if err := json.NewDecoder(rec.Body).Decode(&snap); err != nil {
		t.Fatalf("decode status: %v", err)
	}
	if snap.Mode != updater.ModeOff || snap.CurrentVersion != "v0.4.0" || !snap.CanSelfUpdate {
		t.Fatalf("unexpected initial status: %+v", snap)
	}

	// 3. Admin PATCH /api/v1/system/update/config validates bad input (400) and persists valid prefs (200).
	badReq := httptest.NewRequest(http.MethodPatch, "/api/v1/system/update/config", strings.NewReader(`{"mode":"bogus"}`))
	badReq.Header.Set("Authorization", "Bearer "+adminTok)
	badRec := httptest.NewRecorder()
	handler.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid config mode: got %d, want 400", badRec.Code)
	}

	cfgReq := httptest.NewRequest(http.MethodPatch, "/api/v1/system/update/config", strings.NewReader(`{"mode":"check","interval_seconds":3600,"allow_mesh":true}`))
	cfgReq.Header.Set("Authorization", "Bearer "+adminTok)
	cfgRec := httptest.NewRecorder()
	handler.ServeHTTP(cfgRec, cfgReq)
	if cfgRec.Code != http.StatusOK {
		t.Fatalf("PATCH config: got %d (%s)", cfgRec.Code, cfgRec.Body.String())
	}
	if err := json.NewDecoder(cfgRec.Body).Decode(&snap); err != nil {
		t.Fatalf("decode patched status: %v", err)
	}
	if snap.Mode != updater.ModeCheck || snap.IntervalSeconds != 3600 || !snap.AllowMesh {
		t.Fatalf("unexpected patched status: %+v", snap)
	}
	prefs, err := updater.LoadPrefs(stateDir)
	if err != nil || prefs == nil || prefs.Mode != updater.ModeCheck || prefs.IntervalSeconds != 3600 {
		t.Fatalf("expected persisted update-prefs.json, got prefs=%+v err=%v", prefs, err)
	}

	// 4. Admin POST /api/v1/system/update/check discovers v0.4.1.
	chkReq := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/check", nil)
	chkReq.Header.Set("Authorization", "Bearer "+adminTok)
	chkRec := httptest.NewRecorder()
	handler.ServeHTTP(chkRec, chkReq)
	if chkRec.Code != http.StatusOK {
		t.Fatalf("POST check: got %d (%s)", chkRec.Code, chkRec.Body.String())
	}
	if err := json.NewDecoder(chkRec.Body).Decode(&snap); err != nil {
		t.Fatalf("decode check status: %v", err)
	}
	if !snap.UpdateAvailable || snap.LatestVersion != "v0.4.1" {
		t.Fatalf("expected update_available=true v0.4.1, got %+v", snap)
	}

	// 5. H2: POST /api/v1/system/update/rollout MUST require X-GoShare-Sudo step-up token!
	noSudoRoll := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/rollout", strings.NewReader(`{"scope":"self","target_version":"v0.4.1"}`))
	noSudoRoll.Header.Set("Authorization", "Bearer "+adminTok)
	noSudoRec := httptest.NewRecorder()
	handler.ServeHTTP(noSudoRec, noSudoRoll)
	if noSudoRec.Code != http.StatusForbidden || !strings.Contains(noSudoRec.Body.String(), "sudo_required") {
		t.Fatalf("POST rollout without X-GoShare-Sudo: got %d (%s), want 403 sudo_required", noSudoRec.Code, noSudoRec.Body.String())
	}

	reuseAccessRoll := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/rollout", strings.NewReader(`{"scope":"self","target_version":"v0.4.1"}`))
	reuseAccessRoll.Header.Set("Authorization", "Bearer "+adminTok)
	reuseAccessRoll.Header.Set("X-GoShare-Sudo", adminTok)
	reuseAccessRec := httptest.NewRecorder()
	handler.ServeHTTP(reuseAccessRec, reuseAccessRoll)
	if reuseAccessRec.Code != http.StatusForbidden || !strings.Contains(reuseAccessRec.Body.String(), "sudo_expired") {
		t.Fatalf("POST rollout with access token as sudo: got %d (%s), want 403 sudo_expired", reuseAccessRec.Code, reuseAccessRec.Body.String())
	}

	adminSudoTok := obtainTestSudoToken(t, handler, adminTok, "StrongPassword123!")

	// 6. Invalid rollout scope (with valid sudo) -> 400.
	badRoll := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/rollout", strings.NewReader(`{"scope":"planet"}`))
	badRoll.Header.Set("Authorization", "Bearer "+adminTok)
	badRoll.Header.Set("X-GoShare-Sudo", adminSudoTok)
	badRollRec := httptest.NewRecorder()
	handler.ServeHTTP(badRollRec, badRoll)
	if badRollRec.Code != http.StatusBadRequest {
		t.Fatalf("invalid rollout scope: got %d, want 400", badRollRec.Code)
	}

	// 7. Start rollout with valid X-GoShare-Sudo -> 202 Accepted; concurrent second rollout -> 409 Conflict.
	rollReq := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/rollout", strings.NewReader(`{"scope":"self","target_version":"v0.4.1"}`))
	rollReq.Header.Set("Authorization", "Bearer "+adminTok)
	rollReq.Header.Set("X-GoShare-Sudo", adminSudoTok)
	rollRec := httptest.NewRecorder()
	handler.ServeHTTP(rollRec, rollReq)
	if rollRec.Code != http.StatusAccepted {
		t.Fatalf("POST rollout: got %d (%s)", rollRec.Code, rollRec.Body.String())
	}
	var rs updater.RolloutStatus
	if err := json.NewDecoder(rollRec.Body).Decode(&rs); err != nil {
		t.Fatalf("decode rollout status: %v", err)
	}
	if rs.State != updater.RolloutStateRunning || rs.Scope != updater.ScopeSelf {
		t.Fatalf("unexpected rollout status: %+v", rs)
	}

	// Concurrent rollout MUST return 409 Conflict.
	dupReq := httptest.NewRequest(http.MethodPost, "/api/v1/system/update/rollout", strings.NewReader(`{"scope":"self"}`))
	dupReq.Header.Set("Authorization", "Bearer "+adminTok)
	dupReq.Header.Set("X-GoShare-Sudo", adminSudoTok)
	dupRec := httptest.NewRecorder()
	handler.ServeHTTP(dupRec, dupReq)
	if dupRec.Code != http.StatusConflict {
		t.Fatalf("concurrent rollout: got %d, want 409 (%s)", dupRec.Code, dupRec.Body.String())
	}

	close(restartGate)
	finalRollout, err := orch.WaitRollout(t.Context())
	if err != nil {
		t.Fatalf("WaitRollout: %v", err)
	}
	if finalRollout.State != updater.RolloutStateCompleted || !restartCalled.Load() {
		t.Fatalf("expected completed rollout with restart invoked, got %+v restart=%t", finalRollout, restartCalled.Load())
	}
}

func TestMeshUpdatePeerRPCStreamingVerificationAndEndToEndRelay(t *testing.T) {
	restore := mesh.SetAllowLoopbackPeersForTest(true)
	defer restore()

	// Release signing key pinned on peer.
	releaseSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "release.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("release signer: %v", err)
	}
	pinnedPubB64 := base64.StdEncoding.EncodeToString(releaseSigner.PublicKeyBytes())

	newBin := []byte("#!/bin/sh\necho go-share v0.4.1\n")
	assetName, archiveBytes := buildUpdateTestArchive(t, "v0.4.1", runtime.GOOS, runtime.GOARCH, newBin)
	sum := sha512.Sum384(archiveBytes)
	sumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName))
	manifestBytes := signTestSumsManifest(t, releaseSigner, sumsBytes)

	// Coordinator & Peer ML-DSA-87 identities.
	coordSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "coord.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("coord signer: %v", err)
	}
	peerSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "peer.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("peer signer: %v", err)
	}
	untrustedSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "evil.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("untrusted signer: %v", err)
	}

	// Peer node setup.
	peerMem := memory.NewStore()
	peerExePath := filepath.Join(t.TempDir(), "go-share-peer")
	if err := os.WriteFile(peerExePath, []byte("peer-old-v0.4.0"), 0o755); err != nil {
		t.Fatalf("seed peer exe: %v", err)
	}
	var peerActiveTransfers atomic.Int64
	peerActiveTransfers.Store(3)
	var peerRestarted atomic.Bool

	peerOrch, err := updater.New(updater.Options{
		CurrentVersion:  "v0.4.0",
		GOOS:            runtime.GOOS,
		GOARCH:          runtime.GOARCH,
		NodeID:          peerSigner.KeyID(),
		NodeName:        "Peer-Node",
		ExePath:         peerExePath,
		StateDir:        t.TempDir(),
		Mode:            updater.ModeOff,
		AllowMesh:       true,
		VerifyKeySource: pinnedPubB64,
		Broker:          events.NewBroker(),
		SmokeTestFn:     func(_ context.Context, _ string) error { return nil },
		RestartFn: func(_ context.Context, targetVersion, backupPath string) error {
			peerRestarted.Store(true)
			return nil
		},
		ActiveTransfersFn: func() int { return int(peerActiveTransfers.Load()) },
	})
	if err != nil {
		t.Fatalf("peer updater.New: %v", err)
	}
	defer peerOrch.Stop()

	peerSelf := mesh.BuildLocalNodeInfo(peerSigner, "Peer-Node", "peer.local", []string{"https://127.0.0.1:8443"}, true)
	peerReg := mesh.NewPeerRegistry(peerSelf, nil)
	peerReg.SetAllowLoopbackForTest(true)
	peerPairing, err := mesh.NewPairingService(t.Context(), peerReg, peerMem.TrustedPeers(), peerSigner, nil)
	if err != nil {
		t.Fatalf("peer pairing: %v", err)
	}
	coordFP := sha512.Sum384(coordSigner.PublicKeyBytes())
	if err := peerMem.TrustedPeers().Upsert(t.Context(), &domain.TrustedPeer{
		NodeID:            coordSigner.KeyID(),
		Name:              "Coord-Node",
		SigningAlgorithm:  string(coordSigner.Algorithm()),
		SigningPublicKey:  coordSigner.PublicKeyBytes(),
		FingerprintSHA384: hex.EncodeToString(coordFP[:]),
		BaseURLs:          []string{"https://127.0.0.1:8443"},
		PairedAt:          time.Now().UTC(),
	}); err != nil {
		t.Fatalf("upsert coord on peer: %v", err)
	}

	peerHandler, _, _ := newUpdateAPIEnv(t, peerOrch, peerPairing, &peerActiveTransfers)
	peerSrv := httptest.NewTLSServer(peerHandler)
	defer peerSrv.Close()
	peerCAPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: peerSrv.Certificate().Raw})

	// 1. Unsigned GET /api/v1/mesh/update/status -> 401.
	rec := httptest.NewRecorder()
	peerHandler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mesh/update/status", nil))
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("unsigned mesh status: got %d, want 401", rec.Code)
	}

	// 2. Untrusted peer POST /api/v1/mesh/update/apply -> 403.
	untrustedReq := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/update/apply", strings.NewReader("ignored"))
	emptySum := sha512.Sum384([]byte("ignored"))
	if err := mesh.SignPeerRequestHash(untrustedSigner, untrustedReq, hex.EncodeToString(emptySum[:]), time.Now().UTC()); err != nil {
		t.Fatalf("sign untrusted: %v", err)
	}
	rec = httptest.NewRecorder()
	peerHandler.ServeHTTP(rec, untrustedReq)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("untrusted peer apply: got %d, want 403 (%s)", rec.Code, rec.Body.String())
	}

	// 3. Tampered body (valid signature over digest A, actual body has digest B) MUST be rejected with 401 BEFORE ApplyRelayedArchive!
	var mpBuf bytes.Buffer
	mw := multipart.NewWriter(&mpBuf)
	_ = mw.WriteField("tag", "v0.4.1")
	_ = mw.WriteField("asset_name", assetName)
	_ = mw.WriteField("sums", string(sumsBytes))
	_ = mw.WriteField("manifest", string(manifestBytes))
	part, _ := mw.CreateFormFile("archive", assetName)
	_, _ = part.Write(archiveBytes)
	_ = mw.Close()

	origSum := sha512.Sum384(mpBuf.Bytes())
	tamperedBody := append([]byte(nil), mpBuf.Bytes()...)
	tamperedBody[len(tamperedBody)-1] ^= 0xff // flip last byte after signing!

	tamperedReq := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/update/apply", bytes.NewReader(tamperedBody))
	tamperedReq.Header.Set("Content-Type", mw.FormDataContentType())
	if err := mesh.SignPeerRequestHash(coordSigner, tamperedReq, hex.EncodeToString(origSum[:]), time.Now().UTC()); err != nil {
		t.Fatalf("sign tampered: %v", err)
	}
	rec = httptest.NewRecorder()
	peerHandler.ServeHTTP(rec, tamperedReq)
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("tampered streaming body: got %d, want 401 (%s)", rec.Code, rec.Body.String())
	}
	if peerRestarted.Load() {
		t.Fatal("CRITICAL: peer applied update despite body SHA-384 mismatch!")
	}

	// 4. End-to-end Coordinator UpdatePeerClient -> Peer TLS Server -> ApplyRelayedArchive!
	coordMem := memory.NewStore()
	coordSelf := mesh.BuildLocalNodeInfo(coordSigner, "Coord-Node", "coord.local", []string{"https://127.0.0.1:8443"}, true)
	coordReg := mesh.NewPeerRegistry(coordSelf, nil)
	coordReg.SetAllowLoopbackForTest(true)
	coordPairing, err := mesh.NewPairingService(t.Context(), coordReg, coordMem.TrustedPeers(), coordSigner, peerCAPEM)
	if err != nil {
		t.Fatalf("coord pairing: %v", err)
	}
	peerFP := sha512.Sum384(peerSigner.PublicKeyBytes())
	if err := coordMem.TrustedPeers().Upsert(t.Context(), &domain.TrustedPeer{
		NodeID:            peerSigner.KeyID(),
		Name:              "Peer-Node",
		SigningAlgorithm:  string(peerSigner.Algorithm()),
		SigningPublicKey:  peerSigner.PublicKeyBytes(),
		FingerprintSHA384: hex.EncodeToString(peerFP[:]),
		CACertPEM:         peerCAPEM,
		BaseURLs:          []string{peerSrv.URL},
		PairedAt:          time.Now().UTC(),
	}); err != nil {
		t.Fatalf("upsert peer on coord: %v", err)
	}

	updateClient := mesh.NewUpdatePeerClient(coordReg, coordPairing, nil)
	peerSt, err := updateClient.GetPeerUpdateStatus(t.Context(), peerSigner.KeyID())
	if err != nil {
		t.Fatalf("GetPeerUpdateStatus: %v", err)
	}
	if peerSt.ActiveTransfers != 3 || !peerSt.AllowMesh || !peerSt.HasPinnedKey || peerSt.Version != "v0.4.0" {
		t.Fatalf("unexpected peer status over mTLS RPC: %+v", peerSt)
	}

	archivePath := filepath.Join(t.TempDir(), assetName)
	if err := os.WriteFile(archivePath, archiveBytes, 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	if err := updateClient.RelayApply(t.Context(), peerSigner.KeyID(), updater.RelayPayload{
		TargetVersion: "v0.4.1",
		AssetName:     assetName,
		ArchivePath:   archivePath,
		ArchiveSHA384: hex.EncodeToString(sum[:]),
		SumsBytes:     sumsBytes,
		ManifestBytes: manifestBytes,
	}); err != nil {
		t.Fatalf("RelayApply end-to-end failed: %v", err)
	}
	if !peerRestarted.Load() {
		t.Fatal("expected peer RestartFn to be invoked after verified relay")
	}
	swappedBin, err := os.ReadFile(peerExePath)
	if err != nil || !bytes.Equal(swappedBin, newBin) {
		t.Fatalf("expected peer binary replaced with v0.4.1, got %q err=%v", swappedBin, err)
	}
	backupBin, err := os.ReadFile(peerExePath + ".prev")
	if err != nil || string(backupBin) != "peer-old-v0.4.0" {
		t.Fatalf("expected <exe>.prev backup preserved, got %q err=%v", backupBin, err)
	}

	// 5. Disabling AllowMesh on peer causes RelayApply to fail with HTTP 403.
	allowFalse := false
	if _, err := peerOrch.UpdateConfig(updater.ConfigUpdate{AllowMesh: &allowFalse}); err != nil {
		t.Fatalf("disable allow_mesh: %v", err)
	}
	err = updateClient.RelayApply(t.Context(), peerSigner.KeyID(), updater.RelayPayload{
		TargetVersion: "v0.4.2",
		AssetName:     updater.ExpectedReleaseAssetName("v0.4.2", runtime.GOOS, runtime.GOARCH),
		ArchivePath:   archivePath,
		SumsBytes:     sumsBytes,
		ManifestBytes: manifestBytes,
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("expected HTTP 403 when allow_mesh=false, got: %v", err)
	}
}

type failOnReadReader struct {
	reads atomic.Int64
}

func (f *failOnReadReader) Read(p []byte) (int, error) {
	f.reads.Add(1)
	if len(p) == 0 {
		return 0, nil
	}
	p[0] = 'x'
	return 1, nil
}

func setupPairedPeerRelayTarget(t *testing.T, orch *updater.Orchestrator, coordSigner, peerSigner crypto.Signer) http.Handler {
	t.Helper()
	peerMem := memory.NewStore()
	peerSelf := mesh.BuildLocalNodeInfo(peerSigner, "Peer-Node", "peer.local", []string{"https://127.0.0.1:8443"}, true)
	peerReg := mesh.NewPeerRegistry(peerSelf, nil)
	peerReg.SetAllowLoopbackForTest(true)
	peerPairing, err := mesh.NewPairingService(t.Context(), peerReg, peerMem.TrustedPeers(), peerSigner, nil)
	if err != nil {
		t.Fatalf("peer pairing: %v", err)
	}
	coordFP := sha512.Sum384(coordSigner.PublicKeyBytes())
	if err := peerMem.TrustedPeers().Upsert(t.Context(), &domain.TrustedPeer{
		NodeID:            coordSigner.KeyID(),
		Name:              "Coord-Node",
		SigningAlgorithm:  string(coordSigner.Algorithm()),
		SigningPublicKey:  coordSigner.PublicKeyBytes(),
		FingerprintSHA384: hex.EncodeToString(coordFP[:]),
		BaseURLs:          []string{"https://127.0.0.1:8443"},
		PairedAt:          time.Now().UTC(),
	}); err != nil {
		t.Fatalf("upsert coord on peer: %v", err)
	}
	h, _, _ := newUpdateAPIEnv(t, orch, peerPairing, nil)
	return h
}

func TestMeshUpdateApplyRejectsForcedRemoteDowngradeAndBadTags(t *testing.T) {
	releaseSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "release.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("release signer: %v", err)
	}
	pinnedPubB64 := base64.StdEncoding.EncodeToString(releaseSigner.PublicKeyBytes())

	coordSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "coord.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("coord signer: %v", err)
	}
	peerSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "peer.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("peer signer: %v", err)
	}

	oldBin := []byte("#!/bin/sh\necho vulnerable-v0.3.4\n")
	oldAsset, oldArchive := buildUpdateTestArchive(t, "v0.3.4", runtime.GOOS, runtime.GOARCH, oldBin)
	oldSum := sha512.Sum384(oldArchive)
	oldSumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(oldSum[:]), oldAsset))
	oldManifest := signTestSumsManifest(t, releaseSigner, oldSumsBytes)

	sameBin := []byte("#!/bin/sh\necho reinstalled-v0.4.0\n")
	sameAsset, sameArchive := buildUpdateTestArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, sameBin)
	sameSum := sha512.Sum384(sameArchive)
	sameSumsBytes := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sameSum[:]), sameAsset))
	sameManifest := signTestSumsManifest(t, releaseSigner, sameSumsBytes)

	peerExe := filepath.Join(t.TempDir(), "go-share-peer")
	if err := os.WriteFile(peerExe, []byte("patched-v0.4.0"), 0o755); err != nil {
		t.Fatalf("seed exe: %v", err)
	}

	orch, err := updater.New(updater.Options{
		CurrentVersion:  "v0.4.0",
		GOOS:            runtime.GOOS,
		GOARCH:          runtime.GOARCH,
		NodeID:          peerSigner.KeyID(),
		NodeName:        "Peer-Node",
		ExePath:         peerExe,
		StateDir:        t.TempDir(),
		AllowMesh:       true,
		VerifyKeySource: pinnedPubB64,
		SmokeTestFn:     func(context.Context, string) error { return nil },
	})
	if err != nil {
		t.Fatalf("updater.New: %v", err)
	}
	defer orch.Stop()

	peerHandler := setupPairedPeerRelayTarget(t, orch, coordSigner, peerSigner)

	sendRelayed := func(tag, asset string, archive, sums, manifest []byte, force string) *httptest.ResponseRecorder {
		t.Helper()
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		_ = mw.WriteField("tag", tag)
		if asset != "" {
			_ = mw.WriteField("asset_name", asset)
		}
		if force != "" {
			_ = mw.WriteField("force", force)
		}
		_ = mw.WriteField("sums", string(sums))
		_ = mw.WriteField("manifest", string(manifest))
		part, _ := mw.CreateFormFile("archive", "archive.bin")
		_, _ = part.Write(archive)
		_ = mw.Close()

		bodySum := sha512.Sum384(buf.Bytes())
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/update/apply", bytes.NewReader(buf.Bytes()))
		req.Header.Set("Content-Type", mw.FormDataContentType())
		if err := mesh.SignPeerRequestHash(coordSigner, req, hex.EncodeToString(bodySum[:]), time.Now().UTC()); err != nil {
			t.Fatalf("sign relay req: %v", err)
		}
		rec := httptest.NewRecorder()
		peerHandler.ServeHTTP(rec, req)
		return rec
	}

	// 1. H1: force=true with older version (v0.3.4 and bare 0.3.4) MUST return 400 downgrade_not_allowed!
	for _, tag := range []string{"v0.3.4", "0.3.4"} {
		rec := sendRelayed(tag, oldAsset, oldArchive, oldSumsBytes, oldManifest, "true")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "downgrade_not_allowed") {
			t.Fatalf("tag=%q force=true: got HTTP %d (%s), want 400 downgrade_not_allowed", tag, rec.Code, rec.Body.String())
		}
	}
	curBytes, _ := os.ReadFile(peerExe)
	if string(curBytes) != "patched-v0.4.0" {
		t.Fatal("CRITICAL: peer executable was downgraded by remote peer force=true!")
	}

	// 2. Malformed / path-traversal tags return 400 validation_error.
	for _, badTag := range []string{"../v0.4.1", "not-semver"} {
		rec := sendRelayed(badTag, "", sameArchive, sameSumsBytes, sameManifest, "true")
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), "validation_error") {
			t.Fatalf("badTag=%q: got HTTP %d (%s), want 400 validation_error", badTag, rec.Code, rec.Body.String())
		}
	}

	// 3. Same-version reinstall with bare tag "0.4.0" and force=true returns 202 Accepted (normalized to v0.4.0).
	rec := sendRelayed("0.4.0", "", sameArchive, sameSumsBytes, sameManifest, "true")
	if rec.Code != http.StatusAccepted || !strings.Contains(rec.Body.String(), `"target_version":"v0.4.0"`) {
		t.Fatalf("same-version force=true reinstall: got HTTP %d (%s), want 202 Accepted", rec.Code, rec.Body.String())
	}
	curBytes, _ = os.ReadFile(peerExe)
	if !bytes.Equal(curBytes, sameBin) {
		t.Fatalf("expected reinstalled binary, got %q (asset=%s)", curBytes, sameAsset)
	}
}

func TestMeshUpdateApplyFailFastBeforeSpoolingBody(t *testing.T) {
	coordSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "coord.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("coord signer: %v", err)
	}
	peerSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "peer.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("peer signer: %v", err)
	}

	dummyHash := strings.Repeat("a", 96)

	assertFailFast := func(t *testing.T, orch *updater.Orchestrator, wantStatus int, wantCode string) {
		t.Helper()
		peerHandler := setupPairedPeerRelayTarget(t, orch, coordSigner, peerSigner)
		spyBody := &failOnReadReader{}
		req := httptest.NewRequest(http.MethodPost, "/api/v1/mesh/update/apply", spyBody)
		req.Header.Set("Content-Type", "multipart/form-data; boundary=testboundary")
		if err := mesh.SignPeerRequestHash(coordSigner, req, dummyHash, time.Now().UTC()); err != nil {
			t.Fatalf("sign: %v", err)
		}
		rec := httptest.NewRecorder()
		peerHandler.ServeHTTP(rec, req)
		if rec.Code != wantStatus || !strings.Contains(rec.Body.String(), wantCode) {
			t.Fatalf("got HTTP %d (%s), want %d %s", rec.Code, rec.Body.String(), wantStatus, wantCode)
		}
		if reads := spyBody.reads.Load(); reads != 0 {
			t.Fatalf("M2 regression: meshUpdateApply read %d time(s) from r.Body instead of failing fast before spooling!", reads)
		}
	}

	// 1. allow_mesh == false -> 403 mesh_update_disabled with 0 body reads.
	t.Run("allow_mesh_disabled", func(t *testing.T) {
		exe := filepath.Join(t.TempDir(), "go-share")
		_ = os.WriteFile(exe, []byte("bin"), 0o755)
		orch, err := updater.New(updater.Options{
			CurrentVersion: "v0.4.0",
			ExePath:        exe,
			AllowMesh:      false,
		})
		if err != nil {
			t.Fatalf("updater.New: %v", err)
		}
		defer orch.Stop()
		assertFailFast(t, orch, http.StatusForbidden, "mesh_update_disabled")
	})

	// 2. can_self_update == false -> 400 self_update_unsupported with 0 body reads.
	t.Run("self_update_unsupported", func(t *testing.T) {
		canSelf := false
		orch, err := updater.New(updater.Options{
			CurrentVersion: "v0.4.0",
			AllowMesh:      true,
			CanSelfUpdate:  &canSelf,
		})
		if err != nil {
			t.Fatalf("updater.New: %v", err)
		}
		defer orch.Stop()
		assertFailFast(t, orch, http.StatusBadRequest, "self_update_unsupported")
	})

	// 3. rollout already running -> 409 rollout_in_progress with 0 body reads.
	t.Run("rollout_in_progress", func(t *testing.T) {
		blockCh := make(chan struct{})
		ghSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			<-blockCh
			http.NotFound(w, r)
		}))
		defer ghSrv.Close()
		defer close(blockCh)

		exe := filepath.Join(t.TempDir(), "go-share")
		_ = os.WriteFile(exe, []byte("bin"), 0o755)
		orch, err := updater.New(updater.Options{
			CurrentVersion: "v0.4.0",
			ExePath:        exe,
			AllowMesh:      true,
			APIBaseURL:     ghSrv.URL,
			GitHubWebURL:   ghSrv.URL,
			AllowLoopback:  true,
			HTTPClient:     ghSrv.Client(),
		})
		if err != nil {
			t.Fatalf("updater.New: %v", err)
		}
		defer orch.Stop()

		if _, err := orch.StartRollout(t.Context(), updater.RolloutRequest{Scope: updater.ScopeSelf}); err != nil {
			t.Fatalf("StartRollout: %v", err)
		}
		assertFailFast(t, orch, http.StatusConflict, "rollout_in_progress")
	})
}

func TestUpdateSSEEventsRestrictedToAdminsOnly(t *testing.T) {
	broker := events.NewBroker()
	defer broker.Close()

	orch, err := updater.New(updater.Options{
		CurrentVersion: "v0.4.0",
		Mode:           updater.ModeOff,
		Broker:         broker,
	})
	if err != nil {
		t.Fatalf("updater.New: %v", err)
	}
	defer orch.Stop()

	env := newUpdateAPIEnvFull(t, orch, nil, nil, broker)
	srv := httptest.NewServer(env.handler)
	defer srv.Close()

	connectSSE := func(tok string) (<-chan string, context.CancelFunc) {
		t.Helper()
		ctx, cancel := context.WithCancel(t.Context())
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, srv.URL+"/api/v1/events", nil)
		if err != nil {
			t.Fatalf("new SSE req: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+tok)
		resp, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("connect SSE: %v", err)
		}
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("SSE status: %d", resp.StatusCode)
		}
		lines := make(chan string, 128)
		go func() {
			defer resp.Body.Close()
			defer close(lines)
			sc := bufio.NewScanner(resp.Body)
			for sc.Scan() {
				lines <- sc.Text()
			}
		}()
		return lines, cancel
	}

	waitForEvent := func(ch <-chan string, want string) []string {
		t.Helper()
		var collected []string
		deadline := time.After(3 * time.Second)
		for {
			select {
			case line, ok := <-ch:
				if !ok {
					t.Fatalf("SSE stream closed before receiving %q (got=%v)", want, collected)
				}
				collected = append(collected, line)
				if strings.Contains(line, want) {
					return collected
				}
			case <-deadline:
				t.Fatalf("timed out waiting for %q (got=%v)", want, collected)
			}
		}
	}

	adminLines, cancelAdmin := connectSSE(env.adminTok)
	defer cancelAdmin()
	memberLines, cancelMember := connectSSE(env.memberTok)
	defer cancelMember()

	waitForEvent(adminLines, "event: connected")
	waitForEvent(memberLines, "event: connected")

	// Broadcast all 4 admin-only update.* event types, followed by a non-update sentinel event for member.
	for _, evType := range []string{
		events.TypeUpdateAvailable,
		events.TypeUpdateProgress,
		events.TypeUpdateCompleted,
		events.TypeUpdateFailed,
	} {
		broker.Publish(events.Event{
			Type: evType,
			Data: map[string]any{"secret_node_inventory": "Studio-Mac", "raw_error": "/var/lib/goshare/go-share"},
		})
	}
	broker.Publish(events.Event{
		Type:   events.TypeClipboardUpdated,
		UserID: env.memberID,
		Data:   map[string]any{"sentinel": true},
	})

	// Admin MUST receive all 4 update.* events.
	waitForEvent(adminLines, "event: "+events.TypeUpdateAvailable)
	waitForEvent(adminLines, "event: "+events.TypeUpdateProgress)
	waitForEvent(adminLines, "event: "+events.TypeUpdateCompleted)
	waitForEvent(adminLines, "event: "+events.TypeUpdateFailed)

	// Member receives the post-update sentinel event, proving all preceding update.* events were processed and filtered!
	memberReceived := waitForEvent(memberLines, "event: "+events.TypeClipboardUpdated)
	for _, line := range memberReceived {
		if strings.Contains(line, "update.") || strings.Contains(line, "secret_node_inventory") || strings.Contains(line, "/var/lib/goshare") {
			t.Fatalf("M1 SECURITY LEAK: non-admin member SSE stream received admin-only update event line: %q", line)
		}
	}
}

// Keep unused io import clean if needed.
var _ = io.Discard
