package httpapi_test

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/jpeg"
	"image/png"
	"io"
	"log/slog"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/clipboard"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/repository/memory"
	"go-share/internal/rooms"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
	"go-share/internal/webui"
)

type testEnv struct {
	server     *httptest.Server
	storageDir string
	stagingDir string
	memStore   *memory.Store
	fileSvc    *service.FileService
	shareSvc   *service.ShareService
	uploadMgr  *service.UploadSessionManager
	dropSvc    *service.DropService
	meshReg       *mesh.PeerRegistry
	meshPair      *mesh.PairingService
	meshIDSync    *mesh.IdentitySyncService
	meshCatalog   *mesh.CatalogService
	meshTransfers *mesh.TransferQueue
	eventBroker   *events.Broker
	clipboard     *clipboard.Store
	auditLog      *audit.Logger
	pqcSigner     crypto.Signer
	now        time.Time
	mu         sync.Mutex
}

func newTestEnv(t *testing.T, rps float64, burst int) *testEnv {
	return newTestEnvWithJWTAlg(t, rps, burst, auth.AlgHS256)
}

func newTestEnvWithJWTAlg(t *testing.T, rps float64, burst int, jwtAlg string) *testEnv {
	t.Helper()

	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000) // fast deterministic iterations for tests
	pqcSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	masterKey := append([]byte(nil), pqcSigner.PublicKeyBytes()[:32]...)
	envelope, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	jwtSecret := []byte("integration-test-jwt-secret-key-at-least-32-bytes")
	tokens, err := auth.NewTokenManagerWithOptions(auth.TokenManagerOptions{
		Algorithm:  jwtAlg,
		Secret:     jwtSecret,
		Signer:     pqcSigner,
		Issuer:     "go-share-test",
		AccessTTL:  15 * time.Minute,
		RefreshTTL: 24 * time.Hour,
	})
	if err != nil {
		t.Fatalf("NewTokenManagerWithOptions: %v", err)
	}

	env := &testEnv{
		storageDir: storageDir,
		memStore:   mem,
		now:        time.Date(2026, 12, 5, 10, 0, 0, 0, time.UTC),
	}
	clock := func() time.Time {
		env.mu.Lock()
		defer env.mu.Unlock()
		return env.now
	}
	tokens.SetClock(clock)

	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	authSvc.SetRegistrationMode(service.RegistrationModeOpen)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envelope)
	fileSvc.SetClock(clock)
	fileSvc.SetPQCKeyRepository(mem.PQCKeys())
	env.fileSvc = fileSvc
	pqcSvc := service.NewPQCService(mem.PQCKeys(), mem.Files(), mem.Shares())
	shareSvc := service.NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)
	shareSvc.SetPQCService(pqcSvc)
	shareSvc.SetClock(clock)
	env.shareSvc = shareSvc

	stagingDir := filepath.Join(storageDir, ".staging")
	uploadMgr, err := service.NewUploadSessionManager(stagingDir, fileSvc, 5<<20, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	uploadMgr.SetClock(clock)
	env.stagingDir = stagingDir
	env.uploadMgr = uploadMgr

	dropSvc := service.NewDropService(fileSvc, 5<<20)
	dropSvc.SetClock(clock)
	env.dropSvc = dropSvc
	env.pqcSigner = pqcSigner

	localNode := mesh.BuildLocalNodeInfo(pqcSigner, "Test-Node", "goshare-test", []string{"http://127.0.0.1:8080"}, false)
	meshReg := mesh.NewPeerRegistry(localNode, nil)
	meshReg.SetClock(clock)
	env.meshReg = meshReg

	meshPair, err := mesh.NewPairingService(t.Context(), meshReg, mem.TrustedPeers(), pqcSigner, []byte("-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n"))
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}
	meshPair.SetClock(clock)
	env.meshPair = meshPair

	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	meshIDSync := mesh.NewIdentitySyncService(t.Context(), meshPair, mem.Users(), mem.PQCKeys(), tokens, logger)
	env.meshIDSync = meshIDSync
	fileSvc.SetLocalNodeID(localNode.NodeID)
	meshCatalog, err := mesh.NewCatalogService(meshPair, meshReg, mem.Files(), fileSvc, logger)
	if err != nil {
		t.Fatalf("NewCatalogService: %v", err)
	}
	env.meshCatalog = meshCatalog
	meshTransfers := mesh.NewTransferQueue(mem.MeshTransfers(), meshCatalog, meshPair, meshReg, mem.Files(), logger)
	meshTransfers.SetClock(clock)
	env.meshTransfers = meshTransfers
	eventBroker := events.NewBroker()
	env.eventBroker = eventBroker
	clipStore, err := clipboard.NewStore()
	if err != nil {
		t.Fatalf("clipboard.NewStore: %v", err)
	}
	clipStore.SetClock(clock)
	env.clipboard = clipStore
	auditLog, err := audit.Open(filepath.Join(t.TempDir(), "audit.jsonl"), pqcSigner, localNode.NodeID)
	if err != nil {
		t.Fatalf("audit.Open: %v", err)
	}
	auditLog.SetClock(clock)
	env.auditLog = auditLog
	t.Cleanup(func() { _ = auditLog.Close() })
	authSvc.SetOnUserRegistered(func(u domain.User) {
		meshIDSync.BroadcastUser(t.Context(), u)
	})
	pqcSvc.SetOnKeyRegistered(func(k domain.UserPQCKey) {
		meshIDSync.BroadcastPQCKey(t.Context(), k)
	})
	fileSvc.SetMeshHooks(
		func(f domain.File) {
			eventBroker.Publish(events.Event{
				Type:   events.TypeFileCreated,
				UserID: f.OwnerID,
				Data:   map[string]any{"file_id": f.ID, "name": f.Name},
			})
			meshCatalog.BroadcastFile(t.Context(), f)
			meshTransfers.EnqueueForReplicatePolicy(t.Context(), f)
		},
		func(ownerID, fileID string) {
			eventBroker.Publish(events.Event{
				Type:   events.TypeFileDeleted,
				UserID: ownerID,
				Data:   map[string]any{"file_id": fileID},
			})
			meshCatalog.BroadcastDelete(t.Context(), fileID)
		},
	)

	roomMgr, err := rooms.NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("rooms.NewManager: %v", err)
	}
	t.Cleanup(roomMgr.Close)

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:             logger,
		Tokens:             tokens,
		AuthService:        authSvc,
		FileService:        fileSvc,
		ShareService:       shareSvc,
		PQCService:         pqcSvc,
		UploadService:      uploadMgr,
		DropService:        dropSvc,
		DBHealth:           mem,
		Storage:            localStore,
		MaxUploadBytes:     5 << 20,
		CORSAllowedOrigins: []string{"https://app.example.com"},
		RateLimitRPS:       rps,
		RateLimitBurst:     burst,
		AllowedCIDRs:       lan.DefaultPrivateCIDRs(),
		LANOnly:            true,
		BindMode:           "lan",
		ReachableURLs:      []string{"http://127.0.0.1:8080"},
		CryptoPosture:      crypto.BuildPosture(crypto.ProfileHybrid, "sha384", true),
		TLSMode:            tlsutil.ModeAuto,
		CACertPEM:          []byte("-----BEGIN CERTIFICATE-----\nTESTCA\n-----END CERTIFICATE-----\n"),
		PQCSigner:          pqcSigner,
		MeshRegistry:       meshReg,
		MeshPairing:        meshPair,
		MeshIdentitySync:   meshIDSync,
		MeshCatalog:        meshCatalog,
		MeshTransfers:      meshTransfers,
		EventBroker:        eventBroker,
		Clipboard:          clipStore,
		Rooms:              roomMgr,
		AuditLog:           auditLog,
	})

	env.server = httptest.NewServer(handler)
	meshReg.SetSelfURLs([]string{env.server.URL})
	t.Cleanup(env.server.Close)
	return env
}

func (e *testEnv) advanceClock(d time.Duration) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.now = e.now.Add(d)
}

func (e *testEnv) doJSON(t *testing.T, method, path, bearer string, body any, headers map[string]string) *http.Response {
	t.Helper()
	var rdr io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			t.Fatalf("marshal body: %v", err)
		}
		rdr = bytes.NewReader(b)
	}
	req, err := http.NewRequest(method, e.server.URL+path, rdr)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.server.Client().Do(req)
	if err != nil {
		t.Fatalf("Do %s %s: %v", method, path, err)
	}
	return resp
}

// sudo confirms the user's password and returns the header that guarded actions require.
func (e *testEnv) sudo(t *testing.T, bearer, password string) map[string]string {
	t.Helper()
	resp := e.doJSON(t, http.MethodPost, "/api/v1/auth/verify-password", bearer, map[string]string{"password": password}, nil)
	defer resp.Body.Close()
	var out struct {
		SudoToken string `json:"sudo_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil || out.SudoToken == "" {
		t.Fatalf("verify-password status=%d err=%v", resp.StatusCode, err)
	}
	return map[string]string{"X-GoShare-Sudo": out.SudoToken}
}

func (e *testEnv) registerUser(t *testing.T, email, name, password string) (userID, accessToken, refreshToken string) {
	t.Helper()
	resp := e.doJSON(t, http.MethodPost, "/api/v1/auth/register", "", map[string]string{
		"email":    email,
		"name":     name,
		"password": password,
	}, nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("register %s failed (%d): %s", email, resp.StatusCode, b)
	}
	var out service.AuthResult
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		t.Fatalf("decode register response: %v", err)
	}
	return out.User.ID, out.Tokens.AccessToken, out.Tokens.RefreshToken
}

func (e *testEnv) uploadFile(t *testing.T, bearer, filename string, content []byte, fields map[string]string, headers map[string]string) (*http.Response, *domain.File) {
	t.Helper()
	var body bytes.Buffer
	mw := multipart.NewWriter(&body)
	part, err := mw.CreateFormFile("file", filename)
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(content); err != nil {
		t.Fatalf("write part: %v", err)
	}
	for k, v := range fields {
		if err := mw.WriteField(k, v); err != nil {
			t.Fatalf("WriteField %s: %v", k, err)
		}
	}
	if err := mw.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}

	req, err := http.NewRequest(http.MethodPost, e.server.URL+"/api/v1/files", &body)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+bearer)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := e.server.Client().Do(req)
	if err != nil {
		t.Fatalf("upload Do: %v", err)
	}
	if resp.StatusCode == http.StatusCreated {
		var f domain.File
		if err := json.NewDecoder(resp.Body).Decode(&f); err != nil {
			t.Fatalf("decode uploaded file: %v", err)
		}
		_ = resp.Body.Close()
		return resp, &f
	}
	return resp, nil
}

func TestHealthDocsAndCORS(t *testing.T) {
	env := newTestEnv(t, 0, 0)

	resp := env.doJSON(t, http.MethodGet, "/healthz", "", nil, map[string]string{"Origin": "https://app.example.com"})
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("healthz status = %d", resp.StatusCode)
	}
	if resp.Header.Get("X-Request-ID") == "" {
		t.Fatal("expected X-Request-ID header")
	}
	if resp.Header.Get("Access-Control-Allow-Origin") != "https://app.example.com" {
		t.Fatalf("unexpected CORS header: %q", resp.Header.Get("Access-Control-Allow-Origin"))
	}

	readyResp := env.doJSON(t, http.MethodGet, "/readyz", "", nil, nil)
	defer readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusOK {
		t.Fatalf("readyz status = %d", readyResp.StatusCode)
	}

	specResp := env.doJSON(t, http.MethodGet, "/openapi.yaml", "", nil, nil)
	defer specResp.Body.Close()
	specBody, _ := io.ReadAll(specResp.Body)
	if specResp.StatusCode != http.StatusOK || !strings.Contains(string(specBody), "openapi: 3.1.0") {
		t.Fatalf("unexpected openapi response: %d", specResp.StatusCode)
	}

	caResp := env.doJSON(t, http.MethodGet, "/ca.crt", "", nil, nil)
	defer caResp.Body.Close()
	caBody, _ := io.ReadAll(caResp.Body)
	if caResp.StatusCode != http.StatusOK || !strings.Contains(string(caBody), "BEGIN CERTIFICATE") {
		t.Fatalf("unexpected /ca.crt response: %d", caResp.StatusCode)
	}
}

func TestAuthFlowAndSecurity(t *testing.T) {
	env := newTestEnv(t, 0, 0)

	// Weak password rejected
	resp := env.doJSON(t, http.MethodPost, "/api/v1/auth/register", "", map[string]string{
		"email": "weak@example.com", "password": "short",
	}, nil)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for weak password, got %d", resp.StatusCode)
	}

	_, access, refresh := env.registerUser(t, "Alice@Example.com", "Alice", "CorrectPassword!99")

	// Duplicate email rejected (case-insensitive)
	dup := env.doJSON(t, http.MethodPost, "/api/v1/auth/register", "", map[string]string{
		"email": "alice@example.com", "password": "CorrectPassword!99",
	}, nil)
	_ = dup.Body.Close()
	if dup.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 for duplicate email, got %d", dup.StatusCode)
	}

	// Wrong password & unknown email return identical generic 401
	badPass := env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "alice@example.com", "password": "WrongPassword!99",
	}, nil)
	var err1 httpapi.ErrorBody
	_ = json.NewDecoder(badPass.Body).Decode(&err1)
	_ = badPass.Body.Close()

	badUser := env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "nobody@example.com", "password": "WrongPassword!99",
	}, nil)
	var err2 httpapi.ErrorBody
	_ = json.NewDecoder(badUser.Body).Decode(&err2)
	_ = badUser.Body.Close()

	if badPass.StatusCode != http.StatusUnauthorized || badUser.StatusCode != http.StatusUnauthorized || err1.Error != err2.Error {
		t.Fatalf("login errors leaked user existence: %+v vs %+v", err1, err2)
	}

	// Valid login succeeds (regression test for old ComparePassword bug!)
	okLogin := env.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", map[string]string{
		"email": "alice@example.com", "password": "CorrectPassword!99",
	}, nil)
	_ = okLogin.Body.Close()
	if okLogin.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on valid login, got %d", okLogin.StatusCode)
	}

	// /me works with Bearer access token, rejects refresh token
	meOK := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", access, nil, nil)
	_ = meOK.Body.Close()
	if meOK.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /me, got %d", meOK.StatusCode)
	}
	meRefresh := env.doJSON(t, http.MethodGet, "/api/v1/auth/me", refresh, nil, nil)
	_ = meRefresh.Body.Close()
	if meRefresh.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected refresh token to be rejected on /me, got %d", meRefresh.StatusCode)
	}

	// Refresh exchanges refresh token for fresh pair
	refResp := env.doJSON(t, http.MethodPost, "/api/v1/auth/refresh", "", map[string]string{
		"refresh_token": refresh,
	}, nil)
	defer refResp.Body.Close()
	if refResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on refresh, got %d", refResp.StatusCode)
	}
}

func TestFileUploadEncryptionIsolationAndDeletion(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	aliceID, aliceToken, _ := env.registerUser(t, "alice@example.com", "Alice", "Password123!")
	_, bobToken, _ := env.registerUser(t, "bob@example.com", "Bob", "Password123!")

	// Upload large multi-chunk (>150 KiB) managed-encrypted file
	largePayload := make([]byte, 160*1024+77)
	_, _ = rand.Read(largePayload)
	sum := sha256.Sum256(largePayload)
	expectedSHA := hex.EncodeToString(sum[:])
	sum384 := sha512.Sum384(largePayload)
	expectedSHA384 := hex.EncodeToString(sum384[:])

	_, managedFile := env.uploadFile(t, aliceToken, `quarterly "report".bin`, largePayload, map[string]string{
		"description":     "Q4 encrypted report",
		"encryption_mode": "managed",
	}, nil)
	if managedFile.EncryptionMode != domain.EncryptionManaged {
		t.Fatalf("expected managed encryption, got %s", managedFile.EncryptionMode)
	}
	if managedFile.SHA256 != expectedSHA || managedFile.SHA384 != expectedSHA384 || managedFile.Size != int64(len(largePayload)) {
		t.Fatalf("checksum/size mismatch: got sha256=%s sha384=%s size=%d", managedFile.SHA256, managedFile.SHA384, managedFile.Size)
	}

	// Verify file on disk is actually encrypted with GSHR v2 header (not plaintext)
	diskPath := filepath.Join(env.storageDir, aliceID, managedFile.ID)
	rawDisk, err := os.ReadFile(diskPath)
	if err != nil {
		t.Fatalf("expected encrypted blob at %s: %v", diskPath, err)
	}
	if !bytes.HasPrefix(rawDisk, []byte{'G', 'S', 'H', 'R', 0x02}) {
		t.Fatal("stored blob does not start with GSHR v2 encrypted stream header")
	}

	// Download and verify byte-for-byte plaintext match + safe Content-Disposition
	dlResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+managedFile.ID+"/download", aliceToken, nil, nil)
	downloaded, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK {
		t.Fatalf("download failed: %d", dlResp.StatusCode)
	}
	if !bytes.Equal(downloaded, largePayload) {
		t.Fatal("downloaded decrypted payload mismatch")
	}
	if cd := dlResp.Header.Get("Content-Disposition"); !strings.Contains(cd, "attachment;") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}

	// Upload passphrase-encrypted zero-knowledge file
	secretNote := []byte("top-secret-zero-knowledge-content")
	_, passFile := env.uploadFile(t, aliceToken, "vault.txt", secretNote, map[string]string{
		"encryption_mode": "passphrase",
		"passphrase":      "my-vault-passphrase",
	}, nil)

	// Missing/wrong passphrase returns 401; right passphrase succeeds
	noPass := env.doJSON(t, http.MethodGet, "/api/v1/files/"+passFile.ID+"/download", aliceToken, nil, nil)
	_ = noPass.Body.Close()
	if noPass.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without passphrase, got %d", noPass.StatusCode)
	}
	wrongPass := env.doJSON(t, http.MethodGet, "/api/v1/files/"+passFile.ID+"/download", aliceToken, nil, map[string]string{
		"X-File-Passphrase": "wrong-passphrase",
	})
	_ = wrongPass.Body.Close()
	if wrongPass.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong passphrase, got %d", wrongPass.StatusCode)
	}
	rightPass := env.doJSON(t, http.MethodGet, "/api/v1/files/"+passFile.ID+"/download", aliceToken, nil, map[string]string{
		"X-File-Passphrase": "my-vault-passphrase",
	})
	gotSecret, _ := io.ReadAll(rightPass.Body)
	_ = rightPass.Body.Close()
	if rightPass.StatusCode != http.StatusOK || !bytes.Equal(gotSecret, secretNote) {
		t.Fatalf("passphrase download failed: status=%d body=%q", rightPass.StatusCode, gotSecret)
	}

	// Cross-user isolation: Bob sees 0 files and gets 403 on Alice's file
	bobList := env.doJSON(t, http.MethodGet, "/api/v1/files", bobToken, nil, nil)
	var bobPage domain.Page[domain.File]
	_ = json.NewDecoder(bobList.Body).Decode(&bobPage)
	_ = bobList.Body.Close()
	if bobPage.Total != 0 {
		t.Fatalf("cross-user leak! Bob saw %d files", bobPage.Total)
	}
	bobGet := env.doJSON(t, http.MethodGet, "/api/v1/files/"+managedFile.ID, bobToken, nil, nil)
	_ = bobGet.Body.Close()
	if bobGet.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Bob reading Alice's file, got %d", bobGet.StatusCode)
	}

	// LFI regression test: PATCH rejects unknown/path fields
	lfiResp := env.doJSON(t, http.MethodPatch, "/api/v1/files/"+managedFile.ID, aliceToken, map[string]string{
		"path": "/etc/passwd",
	}, nil)
	_ = lfiResp.Body.Close()
	if lfiResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 rejecting unknown path field in PATCH, got %d", lfiResp.StatusCode)
	}

	// Alice search & pagination
	listResp := env.doJSON(t, http.MethodGet, "/api/v1/files?q=vault&limit=1&offset=0", aliceToken, nil, nil)
	var alicePage domain.Page[domain.File]
	_ = json.NewDecoder(listResp.Body).Decode(&alicePage)
	_ = listResp.Body.Close()
	if alicePage.Total != 1 || len(alicePage.Items) != 1 || alicePage.Items[0].ID != passFile.ID {
		t.Fatalf("unexpected search/pagination result: %+v", alicePage)
	}

	// Delete removes both DB record AND physical blob from disk
	delResp := env.doJSON(t, http.MethodDelete, "/api/v1/files/"+managedFile.ID, aliceToken, nil, nil)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on delete, got %d", delResp.StatusCode)
	}
	if _, err := os.Stat(diskPath); !os.IsNotExist(err) {
		t.Fatalf("expected blob %s to be deleted from disk, stat err=%v", diskPath, err)
	}
}

func TestPublicShareLinksAndConcurrentBurnAfterReading(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, aliceToken, _ := env.registerUser(t, "alice@example.com", "Alice", "Password123!")

	payload := []byte("shared-confidential-document-v1")
	_, file := env.uploadFile(t, aliceToken, "contract.pdf", payload, map[string]string{
		"encryption_mode": "managed",
	}, nil)

	// 1. One-time password-protected link
	ttl := int64(3600)
	maxDL := 1
	createResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/links", aliceToken, map[string]any{
		"expires_in_seconds": ttl,
		"max_downloads":      maxDL,
		"password":           "s3cr3t",
	}, nil)
	var created struct {
		Link  domain.ShareLink `json:"link"`
		Token string           `json:"token"`
		URL   string           `json:"url"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&created)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated || created.Token == "" {
		t.Fatalf("create link failed: status=%d", createResp.StatusCode)
	}

	// Public preview hides owner internals and reports password requirement
	prevResp := env.doJSON(t, http.MethodGet, "/api/v1/s/"+created.Token, "", nil, nil)
	var preview service.PublicLinkPreview
	_ = json.NewDecoder(prevResp.Body).Decode(&preview)
	_ = prevResp.Body.Close()
	if prevResp.StatusCode != http.StatusOK || !preview.RequiresLinkPassword || preview.FileName != "contract.pdf" {
		t.Fatalf("unexpected public preview: status=%d preview=%+v", prevResp.StatusCode, preview)
	}

	// Wrong password fails with 401 and does NOT consume the one-time download
	wrongResp := env.doJSON(t, http.MethodPost, "/api/v1/s/"+created.Token+"/download", "", map[string]string{
		"password": "wrong",
	}, nil)
	_ = wrongResp.Body.Close()
	if wrongResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong link password, got %d", wrongResp.StatusCode)
	}

	// Correct password succeeds
	okResp := env.doJSON(t, http.MethodPost, "/api/v1/s/"+created.Token+"/download", "", map[string]string{
		"password": "s3cr3t",
	}, nil)
	gotBody, _ := io.ReadAll(okResp.Body)
	_ = okResp.Body.Close()
	if okResp.StatusCode != http.StatusOK || !bytes.Equal(gotBody, payload) {
		t.Fatalf("public link download failed: status=%d body=%q", okResp.StatusCode, gotBody)
	}

	// Second download fails with 410 Gone (burn-after-reading exhausted)
	secondResp := env.doJSON(t, http.MethodPost, "/api/v1/s/"+created.Token+"/download", "", map[string]string{
		"password": "s3cr3t",
	}, nil)
	_ = secondResp.Body.Close()
	if secondResp.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone after max_downloads reached, got %d", secondResp.StatusCode)
	}

	// 2. Concurrent race test: 10 goroutines racing on max_downloads=2 -> exactly 2 succeed
	raceResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/links", aliceToken, map[string]any{
		"max_downloads": 2,
	}, nil)
	var raceLink struct {
		Link  domain.ShareLink `json:"link"`
		Token string           `json:"token"`
	}
	_ = json.NewDecoder(raceResp.Body).Decode(&raceLink)
	_ = raceResp.Body.Close()

	var okCount, goneCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			r := env.doJSON(t, http.MethodGet, "/api/v1/s/"+raceLink.Token+"/download", "", nil, nil)
			_, _ = io.Copy(io.Discard, r.Body)
			_ = r.Body.Close()
			switch r.StatusCode {
			case http.StatusOK:
				okCount.Add(1)
			case http.StatusGone:
				goneCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 2 || goneCount.Load() != 8 {
		t.Fatalf("race condition on max_downloads: ok=%d gone=%d (want 2 ok, 8 gone)", okCount.Load(), goneCount.Load())
	}

	// 3. Expiry and revocation enforcement
	expResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/links", aliceToken, map[string]any{
		"expires_in_seconds": 60,
	}, nil)
	var expLink struct {
		Link  domain.ShareLink `json:"link"`
		Token string           `json:"token"`
	}
	_ = json.NewDecoder(expResp.Body).Decode(&expLink)
	_ = expResp.Body.Close()

	env.advanceClock(61 * time.Second)
	expiredInspect := env.doJSON(t, http.MethodGet, "/api/v1/s/"+expLink.Token, "", nil, nil)
	_ = expiredInspect.Body.Close()
	if expiredInspect.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone for expired link, got %d", expiredInspect.StatusCode)
	}

	// Revocation
	revCreate := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/links", aliceToken, map[string]any{}, nil)
	var revLink struct {
		Link  domain.ShareLink `json:"link"`
		Token string           `json:"token"`
	}
	_ = json.NewDecoder(revCreate.Body).Decode(&revLink)
	_ = revCreate.Body.Close()

	revDel := env.doJSON(t, http.MethodDelete, "/api/v1/links/"+revLink.Link.ID, aliceToken, nil, nil)
	_ = revDel.Body.Close()
	if revDel.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on revoke, got %d", revDel.StatusCode)
	}
	afterRev := env.doJSON(t, http.MethodGet, "/api/v1/s/"+revLink.Token, "", nil, nil)
	_ = afterRev.Body.Close()
	if afterRev.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone for revoked link, got %d", afterRev.StatusCode)
	}
}

func TestUserToUserSharingPermissions(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, aliceToken, _ := env.registerUser(t, "alice@example.com", "Alice", "Password123!")
	_, bobToken, _ := env.registerUser(t, "bob@example.com", "Bob", "Password123!")

	payload := []byte("collaborative-design-doc")
	_, file := env.uploadFile(t, aliceToken, "design.md", payload, map[string]string{
		"encryption_mode": "managed",
	}, nil)

	// Share with Bob as viewer
	shResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/shares", aliceToken, map[string]string{
		"email": "bob@example.com",
		"role":  "viewer",
	}, nil)
	var share domain.FileShare
	_ = json.NewDecoder(shResp.Body).Decode(&share)
	_ = shResp.Body.Close()
	if shResp.StatusCode != http.StatusCreated || share.Role != domain.ShareRoleViewer {
		t.Fatalf("share failed: status=%d share=%+v", shResp.StatusCode, share)
	}

	// Bob sees file in /shared-with-me and can download it
	swmResp := env.doJSON(t, http.MethodGet, "/api/v1/shared-with-me", bobToken, nil, nil)
	var swmPage domain.Page[domain.SharedFileView]
	_ = json.NewDecoder(swmResp.Body).Decode(&swmPage)
	_ = swmResp.Body.Close()
	if swmPage.Total != 1 || swmPage.Items[0].File.ID != file.ID || swmPage.Items[0].Role != domain.ShareRoleViewer {
		t.Fatalf("unexpected shared-with-me page: %+v", swmPage)
	}

	bobDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", bobToken, nil, nil)
	bobBytes, _ := io.ReadAll(bobDL.Body)
	_ = bobDL.Body.Close()
	if bobDL.StatusCode != http.StatusOK || !bytes.Equal(bobBytes, payload) {
		t.Fatalf("viewer download failed: %d", bobDL.StatusCode)
	}

	// Viewer CANNOT edit metadata or delete
	viewerPatch := env.doJSON(t, http.MethodPatch, "/api/v1/files/"+file.ID, bobToken, map[string]string{
		"description": "viewer edit attempt",
	}, nil)
	_ = viewerPatch.Body.Close()
	if viewerPatch.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for viewer PATCH, got %d", viewerPatch.StatusCode)
	}

	// Upgrade Bob to editor -> PATCH succeeds, DELETE still forbidden
	upResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/shares", aliceToken, map[string]string{
		"email": "bob@example.com",
		"role":  "editor",
	}, nil)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upgrade to editor failed: %d", upResp.StatusCode)
	}

	editorPatch := env.doJSON(t, http.MethodPatch, "/api/v1/files/"+file.ID, bobToken, map[string]string{
		"description": "updated by editor Bob",
	}, nil)
	var updated domain.File
	_ = json.NewDecoder(editorPatch.Body).Decode(&updated)
	_ = editorPatch.Body.Close()
	if editorPatch.StatusCode != http.StatusOK || updated.Description != "updated by editor Bob" {
		t.Fatalf("editor PATCH failed: status=%d file=%+v", editorPatch.StatusCode, updated)
	}

	editorDel := env.doJSON(t, http.MethodDelete, "/api/v1/files/"+file.ID, bobToken, nil, nil)
	_ = editorDel.Body.Close()
	if editorDel.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for editor DELETE, got %d", editorDel.StatusCode)
	}

	// Revoke Bob's share -> Bob immediately loses access
	revShare := env.doJSON(t, http.MethodDelete, "/api/v1/files/"+file.ID+"/shares/"+share.ID, aliceToken, nil, nil)
	_ = revShare.Body.Close()
	if revShare.StatusCode != http.StatusNoContent {
		t.Fatalf("revoke share failed: %d", revShare.StatusCode)
	}
	afterRev := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", bobToken, nil, nil)
	_ = afterRev.Body.Close()
	if afterRev.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 after share revoked, got %d", afterRev.StatusCode)
	}
}

func TestRateLimiting(t *testing.T) {
	env := newTestEnv(t, 1, 2) // 1 req/s, burst 2

	var limited bool
	for i := 0; i < 5; i++ {
		resp := env.doJSON(t, http.MethodGet, "/api/v1/s/nonexistent-token", "", nil, nil)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			limited = true
			if resp.Header.Get("Retry-After") == "" {
				t.Fatal("expected Retry-After header on 429")
			}
			break
		}
	}
	if !limited {
		t.Fatal("expected rate limiter to return 429 Too Many Requests")
	}
}

func TestSystemNetworkEndpointRequiresAuth(t *testing.T) {
	env := newTestEnv(t, 0, 0)

	unauth := env.doJSON(t, http.MethodGet, "/api/v1/system/network", "", nil, nil)
	_ = unauth.Body.Close()
	if unauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth, got %d", unauth.StatusCode)
	}

	_, token, _ := env.registerUser(t, "net@example.com", "Net", "Password123!")
	resp := env.doJSON(t, http.MethodGet, "/api/v1/system/network", token, nil, nil)
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/system/network, got %d", resp.StatusCode)
	}
	var body struct {
		LANOnly       bool     `json:"lan_only"`
		BindMode      string   `json:"bind_mode"`
		ReachableURLs []string `json:"reachable_urls"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&body); err != nil {
		t.Fatalf("decode network info: %v", err)
	}
	if !body.LANOnly || body.BindMode != "lan" || len(body.ReachableURLs) == 0 {
		t.Fatalf("unexpected network info: %+v", body)
	}

	// Verify /api/v1/system/crypto returns active CNSA 2.0 / PQC posture
	cryptoUnauth := env.doJSON(t, http.MethodGet, "/api/v1/system/crypto", "", nil, nil)
	_ = cryptoUnauth.Body.Close()
	if cryptoUnauth.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without auth on /system/crypto, got %d", cryptoUnauth.StatusCode)
	}
	cryptoResp := env.doJSON(t, http.MethodGet, "/api/v1/system/crypto", token, nil, nil)
	defer cryptoResp.Body.Close()
	if cryptoResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /api/v1/system/crypto, got %d", cryptoResp.StatusCode)
	}
	var posture crypto.CryptoPosture
	if err := json.NewDecoder(cryptoResp.Body).Decode(&posture); err != nil {
		t.Fatalf("decode crypto posture: %v", err)
	}
	if posture.StreamFormat != "GSHR-v2" || posture.SymmetricCipher != "AES-256-GCM" || posture.PasswordKDF != "PBKDF2-HMAC-SHA512" {
		t.Fatalf("unexpected crypto posture: %+v", posture)
	}
}

func TestPQCEndToEndRecipientSharing(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	aliceID, aliceToken, _ := env.registerUser(t, "alice-pqc@example.com", "Alice", "Password123!")
	bobID, bobToken, _ := env.registerUser(t, "bob-pqc@example.com", "Bob", "Password123!")
	_, eveToken, _ := env.registerUser(t, "eve-pqc@example.com", "Eve", "Password123!")

	// 1. Alice and Bob each generate ML-KEM-1024 recipient key pairs locally
	aliceKP, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair(alice): %v", err)
	}
	bobKP, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair(bob): %v", err)
	}

	// Register Alice's key (with encrypted private key backup)
	regAlice := env.doJSON(t, http.MethodPost, "/api/v1/auth/keys", aliceToken, service.RegisterPQCKeyInput{
		Algorithm:           string(crypto.KEM_MLKEM1024),
		PublicKey:           aliceKP.EncapsulationKey,
		EncryptedPrivateKey: []byte("alice-client-encrypted-sk-blob"),
	}, nil)
	var aliceKeyResp domain.UserPQCKey
	_ = json.NewDecoder(regAlice.Body).Decode(&aliceKeyResp)
	_ = regAlice.Body.Close()
	if regAlice.StatusCode != http.StatusCreated || aliceKeyResp.ID == "" || len(aliceKeyResp.EncryptedPrivateKey) == 0 {
		t.Fatalf("register Alice PQC key failed: status=%d key=%+v", regAlice.StatusCode, aliceKeyResp)
	}

	// Register Bob's key (with encrypted private key backup)
	regBob := env.doJSON(t, http.MethodPost, "/api/v1/auth/keys", bobToken, service.RegisterPQCKeyInput{
		Algorithm:           string(crypto.KEM_MLKEM1024),
		PublicKey:           bobKP.EncapsulationKey,
		EncryptedPrivateKey: []byte("bob-client-encrypted-sk-blob"),
	}, nil)
	_ = regBob.Body.Close()
	if regBob.StatusCode != http.StatusCreated {
		t.Fatalf("register Bob PQC key failed: status=%d", regBob.StatusCode)
	}

	// 2. Alice uploads a multi-chunk file (~180 KiB) with encryption_mode=pqc
	payload := make([]byte, 180*1024+77)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	upResp, file := env.uploadFile(t, aliceToken, "quantum-blueprint.bin", payload, map[string]string{
		"encryption_mode": "pqc",
		"description":     "ML-KEM-1024 recipient-encrypted file",
	}, nil)
	if upResp.StatusCode != http.StatusCreated || file.EncryptionMode != domain.EncryptionPQC {
		t.Fatalf("pqc upload failed: status=%d mode=%s", upResp.StatusCode, file.EncryptionMode)
	}

	// Verify blob on disk is encrypted (no plaintext prefix leaked)
	storedMeta, err := env.memStore.Files().GetByID(t.Context(), file.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	diskBytes, err := os.ReadFile(filepath.Join(env.storageDir, filepath.FromSlash(storedMeta.StorageKey)))
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.HasPrefix(diskBytes, []byte("GSHR")) || bytes.Contains(diskBytes, payload[:64]) {
		t.Fatal("expected GSHR encrypted blob on disk for encryption_mode=pqc")
	}

	// 3. Alice downloads her own file using X-PQC-Decap-Key -> byte-for-byte match
	alicePrivB64 := base64.StdEncoding.EncodeToString(aliceKP.DecapsulationKey)
	aliceDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", aliceToken, nil, map[string]string{
		"X-PQC-Decap-Key": alicePrivB64,
	})
	gotAlice, _ := io.ReadAll(aliceDL.Body)
	_ = aliceDL.Body.Close()
	if aliceDL.StatusCode != http.StatusOK || !bytes.Equal(gotAlice, payload) {
		t.Fatalf("Alice PQC download mismatch: status=%d len=%d", aliceDL.StatusCode, len(gotAlice))
	}

	// Missing or wrong decapsulation key MUST fail with 401
	noKeyDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", aliceToken, nil, nil)
	_ = noKeyDL.Body.Close()
	if noKeyDL.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 without X-PQC-Decap-Key, got %d", noKeyDL.StatusCode)
	}
	wrongKeyDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", aliceToken, nil, map[string]string{
		"X-PQC-Decap-Key": base64.StdEncoding.EncodeToString(bobKP.DecapsulationKey),
	})
	_ = wrongKeyDL.Body.Close()
	if wrongKeyDL.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 with wrong X-PQC-Decap-Key, got %d", wrongKeyDL.StatusCode)
	}

	// 4. Alice fetches her own envelope, decapsulates DEK locally, fetches Bob's public key,
	//    verifies Bob's EncryptedPrivateKey is stripped, and re-encapsulates DEK for Bob.
	envResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/envelope", aliceToken, nil, nil)
	var aliceEnv domain.FileKeyEnvelope
	_ = json.NewDecoder(envResp.Body).Decode(&aliceEnv)
	_ = envResp.Body.Close()
	if envResp.StatusCode != http.StatusOK {
		t.Fatalf("get Alice envelope failed: status=%d", envResp.StatusCode)
	}

	aliceAAD := crypto.BuildRecipientEnvelopeAAD(file.ID, aliceID, crypto.KEMAlgorithm(aliceEnv.Algorithm))
	dek, err := crypto.DecapsulateDEK(aliceKP.DecapsulationKey, &crypto.WrappedRecipientDEK{
		Algorithm:  crypto.KEMAlgorithm(aliceEnv.Algorithm),
		Encap:      aliceEnv.Encap,
		Ciphertext: aliceEnv.WrappedDEK,
	}, aliceAAD)
	if err != nil {
		t.Fatalf("Alice local DecapsulateDEK failed: %v", err)
	}

	bobPubResp := env.doJSON(t, http.MethodGet, "/api/v1/users/"+bobID+"/public-key", aliceToken, nil, nil)
	var bobPubKey domain.UserPQCKey
	_ = json.NewDecoder(bobPubResp.Body).Decode(&bobPubKey)
	_ = bobPubResp.Body.Close()
	if bobPubResp.StatusCode != http.StatusOK {
		t.Fatalf("get Bob public key failed: status=%d", bobPubResp.StatusCode)
	}
	if len(bobPubKey.EncryptedPrivateKey) != 0 {
		t.Fatal("SECURITY VIOLATION: public key endpoint leaked EncryptedPrivateKey")
	}

	bobAAD := crypto.BuildRecipientEnvelopeAAD(file.ID, bobID, crypto.KEMAlgorithm(bobPubKey.Algorithm))
	bobWrapped, err := crypto.EncapsulateDEK(crypto.KEMAlgorithm(bobPubKey.Algorithm), bobPubKey.PublicKey, dek, bobAAD)
	if err != nil {
		t.Fatalf("EncapsulateDEK to Bob failed: %v", err)
	}

	// 5. Alice shares the file + Bob's HPKE envelope atomically via POST /api/v1/files/{id}/shares
	shareResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/shares", aliceToken, service.ShareWithUserInput{
		Email: "bob-pqc@example.com",
		Role:  domain.ShareRoleViewer,
		WrappedEnvelope: &service.RecipientEnvelopeInput{
			KeyID:      bobPubKey.ID,
			Algorithm:  string(bobWrapped.Algorithm),
			Encap:      bobWrapped.Encap,
			WrappedDEK: bobWrapped.Ciphertext,
		},
	}, nil)
	var share domain.FileShare
	_ = json.NewDecoder(shareResp.Body).Decode(&share)
	_ = shareResp.Body.Close()
	if shareResp.StatusCode != http.StatusCreated {
		t.Fatalf("share with PQC envelope failed: status=%d", shareResp.StatusCode)
	}

	// 6. Bob downloads & decrypts using his own ML-KEM-1024 private key -> exact byte-for-byte match!
	bobDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", bobToken, nil, map[string]string{
		"X-PQC-Decap-Key": base64.StdEncoding.EncodeToString(bobKP.DecapsulationKey),
	})
	gotBob, _ := io.ReadAll(bobDL.Body)
	_ = bobDL.Body.Close()
	if bobDL.StatusCode != http.StatusOK || !bytes.Equal(gotBob, payload) {
		t.Fatalf("Bob PQC download failed: status=%d len=%d", bobDL.StatusCode, len(gotBob))
	}

	// 7. Eve cannot fetch envelope or download (403 Forbidden)
	eveEnv := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/envelope", eveToken, nil, nil)
	_ = eveEnv.Body.Close()
	if eveEnv.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Eve fetching envelope, got %d", eveEnv.StatusCode)
	}
	eveDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", eveToken, nil, map[string]string{
		"X-PQC-Decap-Key": base64.StdEncoding.EncodeToString(bobKP.DecapsulationKey),
	})
	_ = eveDL.Body.Close()
	if eveDL.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Eve downloading, got %d", eveDL.StatusCode)
	}

	// 8. Revoking Bob's share deletes Bob's recipient envelope and denies future downloads
	revResp := env.doJSON(t, http.MethodDelete, "/api/v1/files/"+file.ID+"/shares/"+share.ID, aliceToken, nil, nil)
	_ = revResp.Body.Close()
	if revResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 revoking Bob's share, got %d", revResp.StatusCode)
	}
	bobAfterRev := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", bobToken, nil, map[string]string{
		"X-PQC-Decap-Key": base64.StdEncoding.EncodeToString(bobKP.DecapsulationKey),
	})
	_ = bobAfterRev.Body.Close()
	if bobAfterRev.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Bob after revocation, got %d", bobAfterRev.StatusCode)
	}
}

func TestMLDSA87PublicKeyDiscoveryAndSignedManifests(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, aliceToken, _ := env.registerUser(t, "alice-sig@example.com", "Alice", "Password123!")
	_, eveToken, _ := env.registerUser(t, "eve-sig@example.com", "Eve", "Password123!")

	// 1. Fetch public ML-DSA-87 key set from /.well-known/pqc-keys.json (no auth required)
	keysResp := env.doJSON(t, http.MethodGet, "/.well-known/pqc-keys.json", "", nil, nil)
	var keySet struct {
		Keys []crypto.PublicKeyRecord `json:"keys"`
	}
	if err := json.NewDecoder(keysResp.Body).Decode(&keySet); err != nil {
		t.Fatalf("decode pqc-keys.json: %v", err)
	}
	_ = keysResp.Body.Close()
	if keysResp.StatusCode != http.StatusOK || len(keySet.Keys) != 1 {
		t.Fatalf("expected 1 key in /.well-known/pqc-keys.json, status=%d keys=%+v", keysResp.StatusCode, keySet.Keys)
	}
	pubKeyRec := keySet.Keys[0]
	if pubKeyRec.Algorithm != string(crypto.SignMLDSA87) || pubKeyRec.KeyID == "" {
		t.Fatalf("unexpected public key record: %+v", pubKeyRec)
	}
	pubKeyBytes, err := base64.StdEncoding.DecodeString(pubKeyRec.PublicKeyB64)
	if err != nil {
		t.Fatalf("decode public_key_b64: %v", err)
	}

	// 2. Upload file and fetch authenticated manifest
	payload := []byte("signed-lan-release-artifact-payload")
	_, file := env.uploadFile(t, aliceToken, "artifact.tar.gz", payload, map[string]string{
		"encryption_mode": "managed",
	}, nil)

	manResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/manifest", aliceToken, nil, nil)
	var manifest crypto.FileManifest
	if err := json.NewDecoder(manResp.Body).Decode(&manifest); err != nil {
		t.Fatalf("decode file manifest: %v", err)
	}
	_ = manResp.Body.Close()
	if manResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on /manifest, got %d", manResp.StatusCode)
	}
	if err := crypto.VerifyFileManifest(manifest, pubKeyBytes); err != nil {
		t.Fatalf("offline ML-DSA-87 verification of file manifest failed: %v", err)
	}
	if manifest.FileID != file.ID || manifest.Size != int64(len(payload)) || manifest.SHA384 == "" {
		t.Fatalf("unexpected manifest metadata: %+v", manifest)
	}

	// Eve cannot fetch Alice's private file manifest (403)
	eveMan := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/manifest", eveToken, nil, nil)
	_ = eveMan.Body.Close()
	if eveMan.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for Eve requesting manifest, got %d", eveMan.StatusCode)
	}

	// 3. Create public share link and verify /api/v1/s/{token}/manifest works unauthenticated
	linkResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/links", aliceToken, map[string]any{}, nil)
	var created struct {
		Link  domain.ShareLink `json:"link"`
		Token string           `json:"token"`
	}
	_ = json.NewDecoder(linkResp.Body).Decode(&created)
	_ = linkResp.Body.Close()

	pubManResp := env.doJSON(t, http.MethodGet, "/api/v1/s/"+created.Token+"/manifest", "", nil, nil)
	var pubManifest crypto.FileManifest
	if err := json.NewDecoder(pubManResp.Body).Decode(&pubManifest); err != nil {
		t.Fatalf("decode public link manifest: %v", err)
	}
	_ = pubManResp.Body.Close()
	if pubManResp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on public link manifest, got %d", pubManResp.StatusCode)
	}
	if err := crypto.VerifyFileManifest(pubManifest, pubKeyBytes); err != nil {
		t.Fatalf("offline ML-DSA-87 verification of public link manifest failed: %v", err)
	}

	// Revoking the share link returns 410 Gone on /manifest
	revResp := env.doJSON(t, http.MethodDelete, "/api/v1/links/"+created.Link.ID, aliceToken, nil, nil)
	_ = revResp.Body.Close()
	goneMan := env.doJSON(t, http.MethodGet, "/api/v1/s/"+created.Token+"/manifest", "", nil, nil)
	_ = goneMan.Body.Close()
	if goneMan.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone for revoked public link manifest, got %d", goneMan.StatusCode)
	}
}

func TestResumableChunkedUploadAndEncryptedRangeDownloads(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, aliceToken, _ := env.registerUser(t, "alice-range@example.com", "Alice", "Password123!")

	// 1. Generate 300 KiB random payload (spans 5 GSHR 64 KiB chunks)
	const totalSize = 300 * 1024
	payload := make([]byte, totalSize)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum256 := sha256.Sum256(payload)
	wantHex256 := hex.EncodeToString(wantSum256[:])
	wantSum384 := sha512.Sum384(payload)
	wantHex384 := hex.EncodeToString(wantSum384[:])

	// 2. Create resumable upload session (encryption_mode=passphrase)
	createResp := env.doJSON(t, http.MethodPost, "/api/v1/uploads", aliceToken, service.CreateUploadRequest{
		FileName:       "4k-sample.mkv",
		ContentType:    "video/x-matroska",
		Description:    "Resumable chunked test",
		EncryptionMode: domain.EncryptionPassphrase,
		TotalSize:      totalSize,
	}, nil)
	var sess service.UploadSession
	if err := json.NewDecoder(createResp.Body).Decode(&sess); err != nil {
		t.Fatalf("decode upload session: %v", err)
	}
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated || sess.ID == "" || sess.TotalSize != totalSize {
		t.Fatalf("create upload session failed: status=%d sess=%+v", createResp.StatusCode, sess)
	}

	patchChunk := func(offset int64, chunk []byte) *http.Response {
		req, err := http.NewRequest(http.MethodPatch, env.server.URL+"/api/v1/uploads/"+sess.ID, bytes.NewReader(chunk))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+aliceToken)
		req.Header.Set("Content-Type", "application/offset+octet-stream")
		req.Header.Set("Upload-Offset", strconv.FormatInt(offset, 10))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("PATCH chunk: %v", err)
		}
		return resp
	}

	// Upload in 5 chunks of 60 KiB each, simulating disconnect + conflict + HEAD recovery after chunk 2
	const chunkLen = 60 * 1024
	for i := 0; i < 2; i++ {
		off := int64(i * chunkLen)
		r := patchChunk(off, payload[off:off+chunkLen])
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK || r.Header.Get("Upload-Offset") != strconv.FormatInt(off+chunkLen, 10) {
			t.Fatalf("chunk %d failed: status=%d offset=%q", i, r.StatusCode, r.Header.Get("Upload-Offset"))
		}
	}

	// Wrong Upload-Offset MUST return 409 Conflict with true Upload-Offset header
	conflictResp := patchChunk(0, payload[:chunkLen])
	_ = conflictResp.Body.Close()
	if conflictResp.StatusCode != http.StatusConflict || conflictResp.Header.Get("Upload-Offset") != strconv.Itoa(2*chunkLen) {
		t.Fatalf("expected 409 with Upload-Offset=%d, got status=%d offset=%q", 2*chunkLen, conflictResp.StatusCode, conflictResp.Header.Get("Upload-Offset"))
	}

	// Simulated disconnect -> recover exact offset via HEAD /api/v1/uploads/{id}
	headResp := env.doJSON(t, http.MethodHead, "/api/v1/uploads/"+sess.ID, aliceToken, nil, nil)
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK || headResp.Header.Get("Upload-Offset") != strconv.Itoa(2*chunkLen) || headResp.Header.Get("Upload-Length") != strconv.Itoa(totalSize) {
		t.Fatalf("HEAD recovery failed: status=%d offset=%q len=%q", headResp.StatusCode, headResp.Header.Get("Upload-Offset"), headResp.Header.Get("Upload-Length"))
	}

	// Resume remaining 3 chunks
	for i := 2; i < 5; i++ {
		off := int64(i * chunkLen)
		r := patchChunk(off, payload[off:off+chunkLen])
		_ = r.Body.Close()
		if r.StatusCode != http.StatusOK {
			t.Fatalf("resumed chunk %d failed: status=%d", i, r.StatusCode)
		}
	}

	// Finalize upload with passphrase
	compResp := env.doJSON(t, http.MethodPost, "/api/v1/uploads/"+sess.ID+"/complete", aliceToken, nil, map[string]string{
		"X-File-Passphrase": "chunk-secret-pass",
	})
	var file domain.File
	if err := json.NewDecoder(compResp.Body).Decode(&file); err != nil {
		t.Fatalf("decode completed file: %v", err)
	}
	_ = compResp.Body.Close()
	if compResp.StatusCode != http.StatusCreated || file.SHA256 != wantHex256 || file.SHA384 != wantHex384 {
		t.Fatalf("complete failed: status=%d sha256=%s want=%s", compResp.StatusCode, file.SHA256, wantHex256)
	}
	if _, err := os.Stat(filepath.Join(env.stagingDir, sess.ID+".part")); !os.IsNotExist(err) {
		t.Fatalf("expected staging file to be removed on complete, err=%v", err)
	}

	// 3. O(1) encrypted HTTP Range download (mid-file bytes=70000-140000 across multiple GCM chunks)
	rangeResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", aliceToken, nil, map[string]string{
		"X-File-Passphrase": "chunk-secret-pass",
		"Range":             "bytes=70000-140000",
	})
	rangeBody, _ := io.ReadAll(rangeResp.Body)
	_ = rangeResp.Body.Close()
	if rangeResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d", rangeResp.StatusCode)
	}
	if gotCR := rangeResp.Header.Get("Content-Range"); gotCR != "bytes 70000-140000/307200" {
		t.Fatalf("unexpected Content-Range: %q", gotCR)
	}
	if !bytes.Equal(rangeBody, payload[70000:140001]) {
		t.Fatalf("encrypted Range slice mismatch: got %d bytes, want %d", len(rangeBody), 70001)
	}

	// Invalid out-of-bounds Range returns 416 Range Not Satisfiable
	badRange := env.doJSON(t, http.MethodGet, "/api/v1/files/"+file.ID+"/download", aliceToken, nil, map[string]string{
		"X-File-Passphrase": "chunk-secret-pass",
		"Range":             "bytes=9999999-",
	})
	_ = badRange.Body.Close()
	if badRange.StatusCode != http.StatusRequestedRangeNotSatisfiable {
		t.Fatalf("expected 416 Range Not Satisfiable, got %d", badRange.StatusCode)
	}

	// 4. Managed-encrypted file Range download + unlimited public share link Range download
	_, managedFile := env.uploadFile(t, aliceToken, "movie.mp4", payload, map[string]string{
		"encryption_mode": "managed",
	}, nil)
	mRange := env.doJSON(t, http.MethodGet, "/api/v1/files/"+managedFile.ID+"/download", aliceToken, nil, map[string]string{
		"Range": "bytes=150000-210000",
	})
	mBody, _ := io.ReadAll(mRange.Body)
	_ = mRange.Body.Close()
	if mRange.StatusCode != http.StatusPartialContent || !bytes.Equal(mBody, payload[150000:210001]) {
		t.Fatalf("managed Range download failed: status=%d len=%d", mRange.StatusCode, len(mBody))
	}

	// Public share link (unlimited) supports 206 Range
	linkResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+managedFile.ID+"/links", aliceToken, map[string]any{}, nil)
	var createdLink struct {
		Token string `json:"token"`
	}
	_ = json.NewDecoder(linkResp.Body).Decode(&createdLink)
	_ = linkResp.Body.Close()

	pubRange := env.doJSON(t, http.MethodGet, "/api/v1/s/"+createdLink.Token+"/download", "", nil, map[string]string{
		"Range": "bytes=65530-65550",
	})
	pubBody, _ := io.ReadAll(pubRange.Body)
	_ = pubRange.Body.Close()
	if pubRange.StatusCode != http.StatusPartialContent || !bytes.Equal(pubBody, payload[65530:65551]) {
		t.Fatalf("public link Range download failed: status=%d len=%d", pubRange.StatusCode, len(pubBody))
	}

	// 5. Abort & SweepExpired clean up staging files
	abortCreate := env.doJSON(t, http.MethodPost, "/api/v1/uploads", aliceToken, service.CreateUploadRequest{
		FileName:  "aborted.bin",
		TotalSize: 1024,
	}, nil)
	var abortSess service.UploadSession
	_ = json.NewDecoder(abortCreate.Body).Decode(&abortSess)
	_ = abortCreate.Body.Close()

	delResp := env.doJSON(t, http.MethodDelete, "/api/v1/uploads/"+abortSess.ID, aliceToken, nil, nil)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on abort, got %d", delResp.StatusCode)
	}
	if _, err := os.Stat(filepath.Join(env.stagingDir, abortSess.ID+".part")); !os.IsNotExist(err) {
		t.Fatalf("expected aborted staging file to be deleted")
	}

	// Expired session swept by janitor
	expCreate := env.doJSON(t, http.MethodPost, "/api/v1/uploads", aliceToken, service.CreateUploadRequest{
		FileName:  "expired.bin",
		TotalSize: 1024,
	}, nil)
	var expSess service.UploadSession
	_ = json.NewDecoder(expCreate.Body).Decode(&expSess)
	_ = expCreate.Body.Close()

	env.advanceClock(25 * time.Hour)
	swept, err := env.uploadMgr.SweepExpired(t.Context())
	if err != nil || swept != 1 {
		t.Fatalf("expected 1 swept expired session, got swept=%d err=%v", swept, err)
	}
	if _, err := os.Stat(filepath.Join(env.stagingDir, expSess.ID+".part")); !os.IsNotExist(err) {
		t.Fatalf("expected expired staging file to be deleted")
	}
}

func TestEmbeddedWebUIShareQRAndPINQuickDrop(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, aliceToken, _ := env.registerUser(t, "alice-ui@example.com", "Alice", "Password123!")

	// 1. Embedded Next.js + shadcn/ui Web UI & strict SHA-256 CSP headers (zero external CDNs)
	for _, path := range []string{"/", "/app", "/nodes", "/clipboard", "/drop", "/security", "/index.txt", "/nodes.txt", "/logo.svg", "/icon.svg", "/s/dummy-token"} {
		resp := env.doJSON(t, http.MethodGet, path, "", nil, nil)
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("GET %s failed: status=%d", path, resp.StatusCode)
		}
		if csp := resp.Header.Get("Content-Security-Policy"); csp != webui.CSPHeader {
			t.Fatalf("GET %s missing strict CSP: got %q", path, csp)
		}
		if strings.Contains(string(body), "https://cdn") || strings.Contains(string(body), "fonts.googleapis.com") {
			t.Fatalf("GET %s contains external CDN reference", path)
		}
	}

	// 2. Share link SVG QR endpoint
	_, file := env.uploadFile(t, aliceToken, "photo.jpg", []byte("jpeg-bytes"), map[string]string{
		"encryption_mode": "managed",
	}, nil)
	linkResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+file.ID+"/links", aliceToken, map[string]any{}, nil)
	var created struct {
		Link  domain.ShareLink `json:"link"`
		Token string           `json:"token"`
	}
	_ = json.NewDecoder(linkResp.Body).Decode(&created)
	_ = linkResp.Body.Close()

	qrResp := env.doJSON(t, http.MethodGet, "/api/v1/s/"+created.Token+"/qr", "", nil, nil)
	qrBody, _ := io.ReadAll(qrResp.Body)
	_ = qrResp.Body.Close()
	if qrResp.StatusCode != http.StatusOK || !strings.Contains(qrResp.Header.Get("Content-Type"), "image/svg+xml") || !strings.HasPrefix(string(qrBody), "<svg ") {
		t.Fatalf("unexpected QR response: status=%d ct=%q", qrResp.StatusCode, qrResp.Header.Get("Content-Type"))
	}

	// Revoking share link makes QR endpoint return 410 Gone
	revResp := env.doJSON(t, http.MethodDelete, "/api/v1/links/"+created.Link.ID, aliceToken, nil, nil)
	_ = revResp.Body.Close()
	qrGone := env.doJSON(t, http.MethodGet, "/api/v1/s/"+created.Token+"/qr", "", nil, nil)
	_ = qrGone.Body.Close()
	if qrGone.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 Gone on revoked share QR, got %d", qrGone.StatusCode)
	}

	// Helper to POST multipart file to /api/v1/drop/{pin}
	postDrop := func(pin, fname string, data []byte) *http.Response {
		var buf bytes.Buffer
		mw := multipart.NewWriter(&buf)
		fw, _ := mw.CreateFormFile("file", fname)
		_, _ = fw.Write(data)
		_ = mw.Close()
		req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/drop/"+pin, &buf)
		req.Header.Set("Content-Type", mw.FormDataContentType())
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("POST /api/v1/drop/%s: %v", pin, err)
		}
		return resp
	}

	// 3. Time-boxed 6-digit PIN Quick-Drop lifecycle
	dropCreate := env.doJSON(t, http.MethodPost, "/api/v1/drop-sessions", aliceToken, service.CreateDropSessionInput{
		TTLSeconds: 300,
		MaxFiles:   1,
	}, nil)
	var dropSess service.DropSession
	_ = json.NewDecoder(dropCreate.Body).Decode(&dropSess)
	_ = dropCreate.Body.Close()
	if dropCreate.StatusCode != http.StatusCreated || len(dropSess.PIN) != 6 {
		t.Fatalf("create drop session failed: status=%d sess=%+v", dropCreate.StatusCode, dropSess)
	}

	// Listing active sessions MUST NOT leak plaintext PIN
	listDrop := env.doJSON(t, http.MethodGet, "/api/v1/drop-sessions", aliceToken, nil, nil)
	var dropList struct {
		Items []service.DropSession `json:"items"`
	}
	_ = json.NewDecoder(listDrop.Body).Decode(&dropList)
	_ = listDrop.Body.Close()
	if len(dropList.Items) != 1 || dropList.Items[0].PIN != "" {
		t.Fatalf("drop session list leaked PIN or missing item: %+v", dropList.Items)
	}

	// Guest uploads file using active PIN without any account
	guestPayload := []byte("guest-phone-photo-over-lan-pin")
	guestResp := postDrop(dropSess.PIN, "phone.png", guestPayload)
	var droppedFile domain.File
	_ = json.NewDecoder(guestResp.Body).Decode(&droppedFile)
	_ = guestResp.Body.Close()
	if guestResp.StatusCode != http.StatusCreated || droppedFile.EncryptionMode != domain.EncryptionManaged {
		t.Fatalf("guest drop failed: status=%d file=%+v", guestResp.StatusCode, droppedFile)
	}

	// Owner downloads guest-dropped file and verifies plaintext matches
	ownerDL := env.doJSON(t, http.MethodGet, "/api/v1/files/"+droppedFile.ID+"/download", aliceToken, nil, nil)
	gotGuest, _ := io.ReadAll(ownerDL.Body)
	_ = ownerDL.Body.Close()
	if ownerDL.StatusCode != http.StatusOK || !bytes.Equal(gotGuest, guestPayload) {
		t.Fatalf("owner download of quick-dropped file failed: status=%d", ownerDL.StatusCode)
	}

	// Exceeding max_files=1 returns 410 Gone
	overCap := postDrop(dropSess.PIN, "second.png", []byte("nope"))
	_ = overCap.Body.Close()
	if overCap.StatusCode != http.StatusGone {
		t.Fatalf("expected 410 when drop session max_files reached, got %d", overCap.StatusCode)
	}

	// 4. Expiry enforcement
	expDropCreate := env.doJSON(t, http.MethodPost, "/api/v1/drop-sessions", aliceToken, service.CreateDropSessionInput{
		TTLSeconds: 60,
		MaxFiles:   5,
	}, nil)
	var expDrop service.DropSession
	_ = json.NewDecoder(expDropCreate.Body).Decode(&expDrop)
	_ = expDropCreate.Body.Close()

	env.advanceClock(61 * time.Second)
	expAttempt := postDrop(expDrop.PIN, "late.txt", []byte("too-late"))
	_ = expAttempt.Body.Close()
	if expAttempt.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on expired drop PIN, got %d", expAttempt.StatusCode)
	}

	// 5. Brute-force lockout after 10 consecutive wrong PINs
	bfCreate := env.doJSON(t, http.MethodPost, "/api/v1/drop-sessions", aliceToken, service.CreateDropSessionInput{
		TTLSeconds: 300,
		MaxFiles:   5,
	}, nil)
	var bfSess service.DropSession
	_ = json.NewDecoder(bfCreate.Body).Decode(&bfSess)
	_ = bfCreate.Body.Close()

	wrongPIN := "000000"
	if bfSess.PIN == wrongPIN {
		wrongPIN = "999999"
	}
	lockedSeen := false
	for i := 0; i < service.DropLockoutFailedLimit; i++ {
		r := postDrop(wrongPIN, "guess.bin", []byte("x"))
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			lockedSeen = true
		}
	}
	if !lockedSeen {
		t.Fatal("expected 429 lockout after 10 consecutive failed PIN guesses")
	}

	// Even valid PIN is now rejected with 429 due to lockout
	afterLock := postDrop(bfSess.PIN, "valid-after-lock.bin", []byte("x"))
	_ = afterLock.Body.Close()
	if afterLock.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after brute-force lockout, got %d", afterLock.StatusCode)
	}
}

func TestMeshNodeIdentityAndPeerDiscoveryEndpoints(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, token, _ := env.registerUser(t, "mesh-user@example.com", "MeshUser", "Password123!")

	// 1. GET /api/v1/mesh/self is public and exposes node identity & ML-DSA-87 fingerprint
	selfResp := env.doJSON(t, http.MethodGet, "/api/v1/mesh/self", "", nil, nil)
	var selfInfo mesh.NodeInfo
	if err := json.NewDecoder(selfResp.Body).Decode(&selfInfo); err != nil {
		t.Fatalf("decode /mesh/self: %v", err)
	}
	_ = selfResp.Body.Close()
	if selfResp.StatusCode != http.StatusOK || selfInfo.NodeID == "" || selfInfo.Hostname != "goshare-test.local" || len(selfInfo.SigningKeyFP) != 96 {
		t.Fatalf("unexpected /mesh/self: status=%d info=%+v", selfResp.StatusCode, selfInfo)
	}

	// 2. GET /api/v1/mesh/peers requires authentication
	unauthPeers := env.doJSON(t, http.MethodGet, "/api/v1/mesh/peers", "", nil, nil)
	_ = unauthPeers.Body.Close()
	if unauthPeers.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /mesh/peers, got %d", unauthPeers.StatusCode)
	}

	// Register a discovered remote peer and verify /mesh/peers returns it cleanly
	env.meshReg.UpsertDiscovered(mesh.NodeInfo{
		NodeID:       "linux-node-01",
		Name:         "Linux-Box",
		Hostname:     "goshare-linux.local",
		OS:           "linux",
		Arch:         "amd64",
		URLs:         []string{"http://192.168.0.105:8080"},
		SigningKeyFP: "abcd1234",
	})

	peersResp := env.doJSON(t, http.MethodGet, "/api/v1/mesh/peers", token, nil, nil)
	var payload struct {
		Self  mesh.NodeInfo   `json:"self"`
		Peers []mesh.NodeInfo `json:"peers"`
	}
	if err := json.NewDecoder(peersResp.Body).Decode(&payload); err != nil {
		t.Fatalf("decode /mesh/peers: %v", err)
	}
	_ = peersResp.Body.Close()
	if peersResp.StatusCode != http.StatusOK || len(payload.Peers) != 1 || payload.Peers[0].NodeID != "linux-node-01" || !payload.Peers[0].Online {
		t.Fatalf("unexpected /mesh/peers response: status=%d payload=%+v", peersResp.StatusCode, payload)
	}
}

func TestMeshTwoNodePairingSignedRPCAndRevocation(t *testing.T) {
	nodeA := newTestEnv(t, 0, 0)
	nodeB := newTestEnv(t, 0, 0)
	nodeC := newTestEnv(t, 0, 0) // Unpaired attacker / outsider node

	_, tokenA, _ := nodeA.registerUser(t, "alice@lan.local", "Alice", "Password123!")
	_, tokenB, _ := nodeB.registerUser(t, "alice@lan.local", "Alice", "Password123!")

	// 1. Node A starts a 6-digit pairing window
	startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", tokenA, nil, nodeA.sudo(t, tokenA, "Password123!"))
	var offer mesh.PairingOffer
	if err := json.NewDecoder(startResp.Body).Decode(&offer); err != nil {
		t.Fatalf("decode pairing offer: %v", err)
	}
	_ = startResp.Body.Close()
	if startResp.StatusCode != http.StatusCreated || len(offer.Code) != 6 || offer.NodeID == "" {
		t.Fatalf("unexpected pairing offer: status=%d offer=%+v", startResp.StatusCode, offer)
	}

	// 2. Node B accepts pairing with Node A's URL + 6-digit code + verified SHA-384 fingerprint
	accResp := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", tokenB, mesh.AcceptPairingInput{
		PeerURL:             nodeA.server.URL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	}, nil)
	var pairedPeer domain.TrustedPeer
	if err := json.NewDecoder(accResp.Body).Decode(&pairedPeer); err != nil {
		t.Fatalf("decode accepted peer: %v", err)
	}
	_ = accResp.Body.Close()
	if accResp.StatusCode != http.StatusCreated || pairedPeer.NodeID != offer.NodeID {
		t.Fatalf("pair accept failed: status=%d peer=%+v", accResp.StatusCode, pairedPeer)
	}

	// 3. Node B sends a live ML-DSA-87 signed RPC ping to Node A -> succeeds!
	pongNode, err := nodeB.meshPair.PingPeer(t.Context(), offer.NodeID)
	if err != nil || pongNode.NodeID != offer.NodeID {
		t.Fatalf("signed ML-DSA-87 peer ping failed: node=%+v err=%v", pongNode, err)
	}

	// 4. Tampered body & replayed timestamp MUST be rejected with 401
	reqTamper, _ := http.NewRequest(http.MethodPost, nodeA.server.URL+"/api/v1/mesh/rpc/ping", bytes.NewReader([]byte(`{"ping":false}`)))
	_ = mesh.SignPeerRequest(nodeB.pqcSigner, reqTamper, []byte(`{"ping":true}`), nodeB.now) // signed different body!
	tamperResp, err := http.DefaultClient.Do(reqTamper)
	if err != nil {
		t.Fatalf("tampered RPC request error: %v", err)
	}
	_ = tamperResp.Body.Close()
	if tamperResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for tampered ML-DSA-87 peer RPC body, got %d", tamperResp.StatusCode)
	}

	reqReplay, _ := http.NewRequest(http.MethodPost, nodeA.server.URL+"/api/v1/mesh/rpc/ping", bytes.NewReader([]byte(`{"ping":true}`)))
	_ = mesh.SignPeerRequest(nodeB.pqcSigner, reqReplay, []byte(`{"ping":true}`), nodeB.now.Add(-5*time.Minute))
	replayResp, err := http.DefaultClient.Do(reqReplay)
	if err != nil {
		t.Fatalf("replayed RPC request error: %v", err)
	}
	_ = replayResp.Body.Close()
	if replayResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for expired replay timestamp, got %d", replayResp.StatusCode)
	}

	// 5. Unpaired Node C sending a validly signed RPC to Node A MUST be rejected with 403
	reqC, _ := http.NewRequest(http.MethodPost, nodeA.server.URL+"/api/v1/mesh/rpc/ping", bytes.NewReader([]byte(`{"ping":true}`)))
	_ = mesh.SignPeerRequest(nodeC.pqcSigner, reqC, []byte(`{"ping":true}`), nodeC.now)
	respC, err := http.DefaultClient.Do(reqC)
	if err != nil {
		t.Fatalf("unpaired RPC error: %v", err)
	}
	_ = respC.Body.Close()
	if respC.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for unpaired Node C, got %d", respC.StatusCode)
	}

	// 6. Unpairing Node B on Node A immediately revokes Node B's RPC access
	nodeBID := nodeB.meshReg.Self().NodeID
	unpairResp := nodeA.doJSON(t, http.MethodDelete, "/api/v1/mesh/peers/"+nodeBID, tokenA, nil, nodeA.sudo(t, tokenA, "Password123!"))
	_ = unpairResp.Body.Close()
	if unpairResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 on unpair, got %d", unpairResp.StatusCode)
	}
	if _, err := nodeB.meshPair.PingPeer(t.Context(), offer.NodeID); err == nil {
		t.Fatal("expected Node B ping to fail immediately after Node A unpaired it")
	}

	// 7. 5 consecutive wrong pairing codes trigger 429 lockout
	start2 := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", tokenA, nil, nodeA.sudo(t, tokenA, "Password123!"))
	var offer2 mesh.PairingOffer
	_ = json.NewDecoder(start2.Body).Decode(&offer2)
	_ = start2.Body.Close()

	wrongCode := "000000"
	if offer2.Code == wrongCode {
		wrongCode = "999999"
	}
	locked := false
	for i := 0; i < mesh.PairingFailedLimit; i++ {
		r := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", tokenB, mesh.AcceptPairingInput{
			PeerURL: nodeA.server.URL,
			Code:    wrongCode,
		}, nil)
		_ = r.Body.Close()
		if r.StatusCode == http.StatusTooManyRequests {
			locked = true
		}
	}
	if !locked {
		t.Fatal("expected 429 lockout after 5 wrong pairing attempts")
	}
}

func TestMeshFederatedSingleAccountAndMLDSA87JWTs(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	// 1. Register Alice on Node A and Bob on Node B independently
	aliceID, aliceTokenA, _ := nodeA.registerUser(t, "alice-fed@lan.local", "Alice", "Password123!")
	_, bobTokenB, _ := nodeB.registerUser(t, "bob-fed@lan.local", "Bob", "Password123!")

	// Alice registers an ML-KEM-1024 recipient key on Node A
	aliceKP, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair: %v", err)
	}
	regKeyResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/auth/keys", aliceTokenA, service.RegisterPQCKeyInput{
		Algorithm:           string(crypto.KEM_MLKEM1024),
		PublicKey:           aliceKP.EncapsulationKey,
		EncryptedPrivateKey: []byte("do-not-gossip-private-backup"),
	}, nil)
	_ = regKeyResp.Body.Close()
	if regKeyResp.StatusCode != http.StatusCreated {
		t.Fatalf("register Alice PQC key failed: status=%d", regKeyResp.StatusCode)
	}

	// Before pairing, Node A's ML-DSA-87 JWT MUST fail on Node B
	beforeResp := nodeB.doJSON(t, http.MethodGet, "/api/v1/auth/me", aliceTokenA, nil, nil)
	_ = beforeResp.Body.Close()
	if beforeResp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 before pairing, got %d", beforeResp.StatusCode)
	}

	// 2. Pair Node A and Node B (triggers automatic ML-DSA-87 JWT key registration + bidirectional user sync)
	startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", aliceTokenA, nil, nodeA.sudo(t, aliceTokenA, "Password123!"))
	var offer mesh.PairingOffer
	_ = json.NewDecoder(startResp.Body).Decode(&offer)
	_ = startResp.Body.Close()

	accResp := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", bobTokenB, mesh.AcceptPairingInput{
		PeerURL:             nodeA.server.URL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	}, nil)
	_ = accResp.Body.Close()
	if accResp.StatusCode != http.StatusCreated {
		t.Fatalf("pair accept failed: status=%d", accResp.StatusCode)
	}

	// 3. Alice's Node A ML-DSA-87 access token works DIRECTLY against Node B /api/v1/auth/me!
	meOnB := nodeB.doJSON(t, http.MethodGet, "/api/v1/auth/me", aliceTokenA, nil, nil)
	var meResp struct {
		User domain.User `json:"user"`
	}
	_ = json.NewDecoder(meOnB.Body).Decode(&meResp)
	_ = meOnB.Body.Close()
	if meOnB.StatusCode != http.StatusOK || meResp.User.ID != aliceID || meResp.User.Email != "alice-fed@lan.local" {
		t.Fatalf("federated ML-DSA-87 JWT failed on Node B: status=%d user=%+v", meOnB.StatusCode, meResp.User)
	}

	// 4. Alice logs in on Node B using the EXACT SAME email & password -> same canonical ID!
	loginB := nodeB.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", service.LoginInput{
		Email:    "alice-fed@lan.local",
		Password: "Password123!",
	}, nil)
	var loginRes service.AuthResult
	_ = json.NewDecoder(loginB.Body).Decode(&loginRes)
	_ = loginB.Body.Close()
	if loginB.StatusCode != http.StatusOK || loginRes.User.ID != aliceID {
		t.Fatalf("federated login on Node B failed: status=%d res=%+v", loginB.StatusCode, loginRes)
	}

	// 5. Alice's public ML-KEM-1024 key was gossiped to Node B (with private backup strictly stripped!)
	pubOnB := nodeB.doJSON(t, http.MethodGet, "/api/v1/users/"+aliceID+"/public-key", bobTokenB, nil, nil)
	var gossipedKey domain.UserPQCKey
	_ = json.NewDecoder(pubOnB.Body).Decode(&gossipedKey)
	_ = pubOnB.Body.Close()
	if pubOnB.StatusCode != http.StatusOK || !bytes.Equal(gossipedKey.PublicKey, aliceKP.EncapsulationKey) || len(gossipedKey.EncryptedPrivateKey) != 0 {
		t.Fatalf("gossiped PQC key mismatch on Node B: status=%d key=%+v", pubOnB.StatusCode, gossipedKey)
	}

	// 6. Newly registered Carol on Node A automatically gossips to Node B
	carolID, _, _ := nodeA.registerUser(t, "carol-fed@lan.local", "Carol", "Password123!")
	carolLoginB := nodeB.doJSON(t, http.MethodPost, "/api/v1/auth/login", "", service.LoginInput{
		Email:    "carol-fed@lan.local",
		Password: "Password123!",
	}, nil)
	var carolRes service.AuthResult
	_ = json.NewDecoder(carolLoginB.Body).Decode(&carolRes)
	_ = carolLoginB.Body.Close()
	if carolLoginB.StatusCode != http.StatusOK || carolRes.User.ID != carolID {
		t.Fatalf("live gossiped Carol login on Node B failed: status=%d res=%+v", carolLoginB.StatusCode, carolRes)
	}

	// 7. Unpairing Node A on Node B immediately revokes Node A's ML-DSA-87 JWT trust!
	unpairB := nodeB.doJSON(t, http.MethodDelete, "/api/v1/mesh/peers/"+offer.NodeID, bobTokenB, nil, nodeB.sudo(t, bobTokenB, "Password123!"))
	_ = unpairB.Body.Close()
	if unpairB.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 unpairing Node A on Node B, got %d", unpairB.StatusCode)
	}
	afterUnpair := nodeB.doJSON(t, http.MethodGet, "/api/v1/auth/me", aliceTokenA, nil, nil)
	_ = afterUnpair.Body.Close()
	if afterUnpair.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for Node A JWT after unpairing, got %d", afterUnpair.StatusCode)
	}
}

func TestMeshUnifiedCatalogProxyDownloadAndHPKEPush(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	_, aliceTokenA, _ := nodeA.registerUser(t, "alice-mesh@lan.local", "Alice", "Password123!")
	_, bobTokenB, _ := nodeB.registerUser(t, "bob-mesh@lan.local", "Bob", "Password123!")

	// Pair Node A <-> Node B
	startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", aliceTokenA, nil, nodeA.sudo(t, aliceTokenA, "Password123!"))
	var offer mesh.PairingOffer
	_ = json.NewDecoder(startResp.Body).Decode(&offer)
	_ = startResp.Body.Close()

	accResp := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", bobTokenB, mesh.AcceptPairingInput{
		PeerURL:             nodeA.server.URL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	}, nil)
	_ = accResp.Body.Close()
	if accResp.StatusCode != http.StatusCreated {
		t.Fatalf("pair accept failed: status=%d", accResp.StatusCode)
	}

	nodeAID := nodeA.meshReg.Self().NodeID
	nodeBID := nodeB.meshReg.Self().NodeID

	// 1. Alice uploads a 150 KiB managed-encrypted file on Node A
	payload := make([]byte, 150*1024)
	for i := range payload {
		payload[i] = byte((i*31 + 17) & 0xFF)
	}
	upResp, uploaded := nodeA.uploadFile(t, aliceTokenA, "algo-midsems.pdf", payload, map[string]string{"encryption_mode": "managed"}, nil)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated || uploaded == nil {
		t.Fatalf("upload failed: status=%d", upResp.StatusCode)
	}
	if uploaded.OriginNodeID != nodeAID || len(uploaded.Replicas) != 1 || uploaded.Replicas[0] != nodeAID {
		t.Fatalf("unexpected origin/replicas on Node A upload: %+v", uploaded)
	}

	// 2. Unified mesh catalog on Node B immediately shows algo-midsems.pdf; ?scope=local excludes it
	listMeshB := nodeB.doJSON(t, http.MethodGet, "/api/v1/files", aliceTokenA, nil, nil)
	var pageMesh domain.Page[domain.File]
	_ = json.NewDecoder(listMeshB.Body).Decode(&pageMesh)
	_ = listMeshB.Body.Close()
	if listMeshB.StatusCode != http.StatusOK || len(pageMesh.Items) != 1 || pageMesh.Items[0].ID != uploaded.ID {
		t.Fatalf("expected unified catalog on Node B to include Node A file: status=%d page=%+v", listMeshB.StatusCode, pageMesh)
	}

	listLocalB := nodeB.doJSON(t, http.MethodGet, "/api/v1/files?scope=local", aliceTokenA, nil, nil)
	var pageLocal domain.Page[domain.File]
	_ = json.NewDecoder(listLocalB.Body).Decode(&pageLocal)
	_ = listLocalB.Body.Close()
	if listLocalB.StatusCode != http.StatusOK || len(pageLocal.Items) != 0 {
		t.Fatalf("expected ?scope=local on Node B to be empty before push, got %+v", pageLocal.Items)
	}

	// 3. Transparent proxy download from Node B (full 200 OK AND Range 206 Partial Content)
	fullDL := nodeB.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/download", aliceTokenA, nil, nil)
	gotFull, _ := io.ReadAll(fullDL.Body)
	_ = fullDL.Body.Close()
	if fullDL.StatusCode != http.StatusOK || !bytes.Equal(gotFull, payload) || fullDL.Header.Get("X-GoShare-Served-By") != nodeAID {
		t.Fatalf("proxy full download failed: status=%d len=%d servedBy=%q", fullDL.StatusCode, len(gotFull), fullDL.Header.Get("X-GoShare-Served-By"))
	}

	rangeDL := nodeB.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/download", aliceTokenA, nil, map[string]string{
		"Range": "bytes=20000-90000",
	})
	gotRange, _ := io.ReadAll(rangeDL.Body)
	_ = rangeDL.Body.Close()
	if rangeDL.StatusCode != http.StatusPartialContent || !bytes.Equal(gotRange, payload[20000:90001]) {
		t.Fatalf("proxy range download failed: status=%d len=%d", rangeDL.StatusCode, len(gotRange))
	}

	// 4. Delete propagation tombstone check on a second temporary file
	tmpResp, tempFile := nodeA.uploadFile(t, aliceTokenA, "ephemeral.txt", []byte("bye"), map[string]string{"encryption_mode": "managed"}, nil)
	_ = tmpResp.Body.Close()
	if tmpResp.StatusCode != http.StatusCreated || tempFile == nil {
		t.Fatalf("upload temp file failed: status=%d", tmpResp.StatusCode)
	}
	delResp := nodeA.doJSON(t, http.MethodDelete, "/api/v1/files/"+tempFile.ID, aliceTokenA, nil, nil)
	_ = delResp.Body.Close()
	if delResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 deleting temp file, got %d", delResp.StatusCode)
	}
	checkDelB := nodeB.doJSON(t, http.MethodGet, "/api/v1/files/"+tempFile.ID, aliceTokenA, nil, nil)
	_ = checkDelB.Body.Close()
	if checkDelB.StatusCode != http.StatusNotFound {
		t.Fatalf("expected deleted file tombstone to remove metadata on Node B (404), got %d", checkDelB.StatusCode)
	}

	// 5. One-click encrypted push (ML-KEM-1024 HPKE DEK re-wrapping across different STORAGE_MASTER_KEYs!)
	pushResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/push", aliceTokenA, map[string]string{
		"file_id":        uploaded.ID,
		"target_node_id": nodeBID,
	}, nil)
	var pushed domain.File
	_ = json.NewDecoder(pushResp.Body).Decode(&pushed)
	_ = pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusOK || len(pushed.Replicas) != 2 {
		t.Fatalf("mesh push failed: status=%d replicas=%v", pushResp.StatusCode, pushed.Replicas)
	}

	// Node B ?scope=local now has the replica locally
	listLocalBAfter := nodeB.doJSON(t, http.MethodGet, "/api/v1/files?scope=local", aliceTokenA, nil, nil)
	var pageLocalAfter domain.Page[domain.File]
	_ = json.NewDecoder(listLocalBAfter.Body).Decode(&pageLocalAfter)
	_ = listLocalBAfter.Body.Close()
	if len(pageLocalAfter.Items) != 1 || pageLocalAfter.Items[0].ID != uploaded.ID {
		t.Fatalf("expected ?scope=local on Node B to contain pushed file, got %+v", pageLocalAfter.Items)
	}

	// 6. Shut down Node A completely — Node B serves the decrypted file locally using its OWN master key!
	nodeA.server.Close()

	offlineDL := nodeB.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/download", aliceTokenA, nil, nil)
	gotOffline, _ := io.ReadAll(offlineDL.Body)
	_ = offlineDL.Body.Close()
	if offlineDL.StatusCode != http.StatusOK || !bytes.Equal(gotOffline, payload) || offlineDL.Header.Get("X-GoShare-Served-By") != "" {
		t.Fatalf("offline download on Node B after push failed: status=%d len=%d servedBy=%q", offlineDL.StatusCode, len(gotOffline), offlineDL.Header.Get("X-GoShare-Served-By"))
	}
}

func TestMeshOfflineTransferQueueAndWakeOnReconnect(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	_, aliceTokenA, _ := nodeA.registerUser(t, "alice-queue@lan.local", "Alice", "Password123!")
	_, bobTokenB, _ := nodeB.registerUser(t, "bob-queue@lan.local", "Bob", "Password123!")

	// Pair Node A <-> Node B
	startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", aliceTokenA, nil, nodeA.sudo(t, aliceTokenA, "Password123!"))
	var offer mesh.PairingOffer
	_ = json.NewDecoder(startResp.Body).Decode(&offer)
	_ = startResp.Body.Close()

	accResp := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", bobTokenB, mesh.AcceptPairingInput{
		PeerURL:             nodeA.server.URL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	}, nil)
	_ = accResp.Body.Close()
	if accResp.StatusCode != http.StatusCreated {
		t.Fatalf("pair accept failed: status=%d", accResp.StatusCode)
	}

	nodeBID := nodeB.meshReg.Self().NodeID

	// Simulate Node B going offline (unreachable endpoint + stale in mDNS PeerRegistry)
	peerB, err := nodeA.memStore.TrustedPeers().GetByNodeID(t.Context(), nodeBID)
	if err != nil {
		t.Fatalf("GetByNodeID: %v", err)
	}
	peerB.BaseURLs = []string{"http://127.0.0.1:1"}
	if err := nodeA.memStore.TrustedPeers().Upsert(t.Context(), peerB); err != nil {
		t.Fatalf("Upsert offline peer URL: %v", err)
	}
	nodeA.advanceClock(2 * time.Minute)
	nodeB.advanceClock(2 * time.Minute)
	nodeA.meshReg.MarkStaleOffline(mesh.DefaultPeerTTL)

	// 1. Upload offline-notes.pdf and push while Node B is offline -> 202 Accepted with durable queued job
	payload1 := []byte("queued-while-laptop-asleep-pqc-encrypted-payload")
	up1, f1 := nodeA.uploadFile(t, aliceTokenA, "offline-notes.pdf", payload1, map[string]string{"encryption_mode": "managed"}, nil)
	_ = up1.Body.Close()
	if up1.StatusCode != http.StatusCreated {
		t.Fatalf("upload 1 failed: %d", up1.StatusCode)
	}

	push1 := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/push", aliceTokenA, map[string]string{
		"file_id":        f1.ID,
		"target_node_id": nodeBID,
	}, nil)
	var queued1 struct {
		Queued bool                   `json:"queued"`
		Job    domain.MeshTransferJob `json:"job"`
	}
	_ = json.NewDecoder(push1.Body).Decode(&queued1)
	_ = push1.Body.Close()
	if push1.StatusCode != http.StatusAccepted || !queued1.Queued || queued1.Job.Status != domain.TransferStatusPending {
		t.Fatalf("expected 202 queued transfer, got status=%d resp=%+v", push1.StatusCode, queued1)
	}

	// Duplicate push deduplicates to the EXACT same pending job ID
	push1Dup := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/push", aliceTokenA, map[string]string{
		"file_id":        f1.ID,
		"target_node_id": nodeBID,
	}, nil)
	var queued1Dup struct {
		Queued bool                   `json:"queued"`
		Job    domain.MeshTransferJob `json:"job"`
	}
	_ = json.NewDecoder(push1Dup.Body).Decode(&queued1Dup)
	_ = push1Dup.Body.Close()
	if push1Dup.StatusCode != http.StatusAccepted || queued1Dup.Job.ID != queued1.Job.ID {
		t.Fatalf("expected duplicate push to deduplicate to job %s, got %+v", queued1.Job.ID, queued1Dup)
	}

	// 2. Upload with sync_policy=replicate -> auto-enqueues durable transfer job
	payload2 := []byte("auto-replicated-policy-file-contents")
	up2, f2 := nodeA.uploadFile(t, aliceTokenA, "auto-sync.txt", payload2, map[string]string{
		"encryption_mode": "managed",
		"sync_policy":     "replicate",
	}, nil)
	_ = up2.Body.Close()
	if up2.StatusCode != http.StatusCreated {
		t.Fatalf("upload 2 failed: %d", up2.StatusCode)
	}

	// 3. Upload a 3rd file, queue it, and test DELETE /api/v1/mesh/transfers/{id} cancellation
	up3, f3 := nodeA.uploadFile(t, aliceTokenA, "cancel-me.txt", []byte("cancel"), map[string]string{"encryption_mode": "managed"}, nil)
	_ = up3.Body.Close()
	push3 := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/push", aliceTokenA, map[string]string{
		"file_id":        f3.ID,
		"target_node_id": nodeBID,
	}, nil)
	var queued3 struct {
		Job domain.MeshTransferJob `json:"job"`
	}
	_ = json.NewDecoder(push3.Body).Decode(&queued3)
	_ = push3.Body.Close()

	delJob := nodeA.doJSON(t, http.MethodDelete, "/api/v1/mesh/transfers/"+queued3.Job.ID, aliceTokenA, nil, nil)
	_ = delJob.Body.Close()
	if delJob.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 cancelling queued transfer, got %d", delJob.StatusCode)
	}

	// 4. Worker attempt while still offline applies exponential backoff (remains pending with Attempts=1)
	if n := nodeA.meshTransfers.ProcessDue(t.Context()); n != 2 {
		t.Fatalf("expected 2 pending jobs processed while offline, got %d", n)
	}
	afterFail, _ := nodeA.memStore.MeshTransfers().GetByID(t.Context(), queued1.Job.ID)
	if afterFail.Status != domain.TransferStatusPending || afterFail.Attempts != 1 || !afterFail.NextRetryAt.After(nodeA.now) {
		t.Fatalf("expected exponential backoff after offline attempt, got %+v", afterFail)
	}

	// 5. Wake-on-mDNS: Node B reconnects on the LAN -> updates peer URL, clears backoff immediately!
	nodeA.meshReg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: nodeBID,
		Name:   "Node-B-Reconnected",
		URLs:   []string{nodeB.server.URL},
	})
	if n := nodeA.meshTransfers.ProcessDue(t.Context()); n != 2 {
		t.Fatalf("expected wake-on-mDNS to make both backed-off jobs immediately due, processed=%d", n)
	}

	// Verify GET /api/v1/mesh/transfers shows 2 completed + 1 cancelled
	listT := nodeA.doJSON(t, http.MethodGet, "/api/v1/mesh/transfers", aliceTokenA, nil, nil)
	var tResp struct {
		Items []domain.MeshTransferJob `json:"items"`
	}
	_ = json.NewDecoder(listT.Body).Decode(&tResp)
	_ = listT.Body.Close()
	if listT.StatusCode != http.StatusOK || len(tResp.Items) != 3 {
		t.Fatalf("unexpected transfers list: status=%d items=%+v", listT.StatusCode, tResp.Items)
	}
	completedCount, cancelledCount := 0, 0
	for _, j := range tResp.Items {
		switch j.Status {
		case domain.TransferStatusCompleted:
			completedCount++
		case domain.TransferStatusCancelled:
			cancelledCount++
		}
	}
	if completedCount != 2 || cancelledCount != 1 {
		t.Fatalf("expected 2 completed and 1 cancelled jobs, got %+v", tResp.Items)
	}

	// Verify Node B now holds BOTH local encrypted replicas and decrypts both byte-for-byte!
	dl1 := nodeB.doJSON(t, http.MethodGet, "/api/v1/files/"+f1.ID+"/download", aliceTokenA, nil, nil)
	got1, _ := io.ReadAll(dl1.Body)
	_ = dl1.Body.Close()
	if dl1.StatusCode != http.StatusOK || !bytes.Equal(got1, payload1) || dl1.Header.Get("X-GoShare-Served-By") != "" {
		t.Fatalf("Node B local download of queued file 1 failed: status=%d servedBy=%q", dl1.StatusCode, dl1.Header.Get("X-GoShare-Served-By"))
	}

	dl2 := nodeB.doJSON(t, http.MethodGet, "/api/v1/files/"+f2.ID+"/download", aliceTokenA, nil, nil)
	got2, _ := io.ReadAll(dl2.Body)
	_ = dl2.Body.Close()
	if dl2.StatusCode != http.StatusOK || !bytes.Equal(got2, payload2) || dl2.Header.Get("X-GoShare-Served-By") != "" {
		t.Fatalf("Node B local download of auto-replicated file 2 failed: status=%d servedBy=%q", dl2.StatusCode, dl2.Header.Get("X-GoShare-Served-By"))
	}
}

func TestSSEEventsClipboardGossipAndPWAAssets(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	_, aliceTokenA, _ := nodeA.registerUser(t, "alice-sse@lan.local", "Alice", "Password123!")
	_, bobTokenB, _ := nodeB.registerUser(t, "bob-sse@lan.local", "Bob", "Password123!")

	// Pair Node A <-> Node B
	startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", aliceTokenA, nil, nodeA.sudo(t, aliceTokenA, "Password123!"))
	var offer mesh.PairingOffer
	_ = json.NewDecoder(startResp.Body).Decode(&offer)
	_ = startResp.Body.Close()

	accResp := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", bobTokenB, mesh.AcceptPairingInput{
		PeerURL:             nodeA.server.URL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	}, nil)
	_ = accResp.Body.Close()
	if accResp.StatusCode != http.StatusCreated {
		t.Fatalf("pair accept failed: status=%d", accResp.StatusCode)
	}

	// 1. PWA assets (manifest, service worker, SVG icon) with strict CSP
	manResp := nodeA.doJSON(t, http.MethodGet, "/manifest.webmanifest", "", nil, nil)
	var manifest map[string]any
	_ = json.NewDecoder(manResp.Body).Decode(&manifest)
	_ = manResp.Body.Close()
	if manResp.StatusCode != http.StatusOK || !strings.Contains(manResp.Header.Get("Content-Type"), "application/manifest+json") ||
		manResp.Header.Get("Content-Security-Policy") != webui.CSPHeader || manifest["short_name"] != "Go-Share" {
		t.Fatalf("unexpected manifest response: status=%d ct=%q csp=%q body=%+v",
			manResp.StatusCode, manResp.Header.Get("Content-Type"), manResp.Header.Get("Content-Security-Policy"), manifest)
	}

	swResp := nodeA.doJSON(t, http.MethodGet, "/sw.js", "", nil, nil)
	swBody, _ := io.ReadAll(swResp.Body)
	_ = swResp.Body.Close()
	if swResp.StatusCode != http.StatusOK || swResp.Header.Get("Service-Worker-Allowed") != "/" || !strings.Contains(string(swBody), "goshare-shell") {
		t.Fatalf("unexpected sw.js response: status=%d sw-allowed=%q", swResp.StatusCode, swResp.Header.Get("Service-Worker-Allowed"))
	}

	iconResp := nodeA.doJSON(t, http.MethodGet, "/app/assets/icon.svg", "", nil, nil)
	iconBody, _ := io.ReadAll(iconResp.Body)
	_ = iconResp.Body.Close()
	if iconResp.StatusCode != http.StatusOK || !strings.Contains(iconResp.Header.Get("Content-Type"), "image/svg+xml") || !strings.Contains(string(iconBody), "<svg") {
		t.Fatalf("unexpected icon.svg response: status=%d ct=%q", iconResp.StatusCode, iconResp.Header.Get("Content-Type"))
	}

	// 2. Unauthenticated SSE stream is rejected with 401
	unauthSSE := nodeA.doJSON(t, http.MethodGet, "/api/v1/events", "", nil, nil)
	_ = unauthSSE.Body.Close()
	if unauthSSE.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 on unauthenticated /api/v1/events, got %d", unauthSSE.StatusCode)
	}

	// 3. Connect live SSE stream on Node B as Alice (using Node A's federated ML-DSA-87 JWT!)
	sseCtx, sseCancel := context.WithCancel(t.Context())
	defer sseCancel()
	sseReq, _ := http.NewRequestWithContext(sseCtx, http.MethodGet, nodeB.server.URL+"/api/v1/events?access_token="+aliceTokenA, nil)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatalf("connect SSE on Node B: %v", err)
	}
	if sseResp.StatusCode != http.StatusOK || !strings.Contains(sseResp.Header.Get("Content-Type"), "text/event-stream") {
		_ = sseResp.Body.Close()
		t.Fatalf("unexpected SSE headers: status=%d ct=%q", sseResp.StatusCode, sseResp.Header.Get("Content-Type"))
	}

	lineCh := make(chan string, 32)
	go func() {
		sc := bufio.NewScanner(sseResp.Body)
		for sc.Scan() {
			lineCh <- sc.Text()
		}
		close(lineCh)
	}()

	waitForLine := func(substr string) {
		t.Helper()
		deadline := time.After(3 * time.Second)
		for {
			select {
			case line, ok := <-lineCh:
				if !ok {
					t.Fatalf("SSE stream closed before seeing %q", substr)
				}
				if strings.Contains(line, substr) {
					return
				}
			case <-deadline:
				t.Fatalf("timed out waiting for SSE line containing %q", substr)
			}
		}
	}

	waitForLine("event: connected")

	// 4. Set RAM-only encrypted clipboard on Node A -> gossips over ML-DSA-87 peer RPC to Node B AND triggers SSE event on Node B!
	secretSnippet := "https://goshare-win.local:8443/s/demo-lan-snippet"
	clipSet := nodeA.doJSON(t, http.MethodPost, "/api/v1/clipboard", aliceTokenA, map[string]any{
		"text":        secretSnippet,
		"ttl_seconds": 120,
		"gossip":      true,
	}, nil)
	_ = clipSet.Body.Close()
	if clipSet.StatusCode != http.StatusCreated {
		t.Fatalf("POST /api/v1/clipboard failed: %d", clipSet.StatusCode)
	}

	// Node B receives real-time clipboard.updated SSE event from gossip!
	waitForLine("event: clipboard.updated")

	// Verify GET /api/v1/clipboard on Node B returns the exact decrypted snippet
	clipGetB := nodeB.doJSON(t, http.MethodGet, "/api/v1/clipboard", aliceTokenA, nil, nil)
	var gotClip clipboard.Snippet
	_ = json.NewDecoder(clipGetB.Body).Decode(&gotClip)
	_ = clipGetB.Body.Close()
	if clipGetB.StatusCode != http.StatusOK || gotClip.Text != secretSnippet {
		t.Fatalf("gossiped clipboard mismatch on Node B: status=%d clip=%+v", clipGetB.StatusCode, gotClip)
	}

	// Confirm ZERO files were written to Node A's storage dir for the RAM-only clipboard!
	entries, _ := os.ReadDir(nodeA.storageDir)
	for _, ent := range entries {
		if ent.Name() != ".staging" {
			t.Fatalf("RAM-only clipboard should never write to disk, found %q", ent.Name())
		}
	}

	// Advance clock past TTL -> clipboard automatically vanishes (404)
	nodeA.advanceClock(3 * time.Minute)
	expiredGet := nodeA.doJSON(t, http.MethodGet, "/api/v1/clipboard", aliceTokenA, nil, nil)
	_ = expiredGet.Body.Close()
	if expiredGet.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for expired RAM clipboard, got %d", expiredGet.StatusCode)
	}

	// Close SSE client and verify subscriber count drops to 0 cleanly
	sseCancel()
	_ = sseResp.Body.Close()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && nodeB.eventBroker.SubscriberCount() > 0 {
		time.Sleep(10 * time.Millisecond)
	}
	if nodeB.eventBroker.SubscriberCount() != 0 {
		t.Fatalf("expected 0 active SSE subscribers after disconnect, got %d", nodeB.eventBroker.SubscriberCount())
	}
}

func TestFolderHierarchyUploadsAndStreamingZipArchive(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, token, _ := env.registerUser(t, "folders@lan.local", "FolderUser", "Password123!")

	// 1. Path traversal in folder_path MUST be rejected with 400
	badUp, _ := env.uploadFile(t, token, "evil.txt", []byte("x"), map[string]string{
		"folder_path": "../../etc/passwd",
	}, nil)
	_ = badUp.Body.Close()
	if badUp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on path traversal folder_path, got %d", badUp.StatusCode)
	}

	// 2. Upload nested hierarchy (managed encrypted) + a file outside the target folder
	p1 := []byte("readme contents for project alpha")
	p2 := []byte("nested module source code bytes 0123456789")
	p3 := []byte("unrelated root note")

	r1, f1 := env.uploadFile(t, token, "README.md", p1, map[string]string{"folder_path": "projects/alpha", "encryption_mode": "managed"}, nil)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusCreated || f1.FolderPath != "projects/alpha" {
		t.Fatalf("upload 1 failed: status=%d file=%+v", r1.StatusCode, f1)
	}
	r2, f2 := env.uploadFile(t, token, "main.go", p2, map[string]string{"folder_path": "projects/alpha/cmd", "encryption_mode": "managed"}, nil)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusCreated || f2.FolderPath != "projects/alpha/cmd" {
		t.Fatalf("upload 2 failed: status=%d file=%+v", r2.StatusCode, f2)
	}
	r3, _ := env.uploadFile(t, token, "root.txt", p3, map[string]string{"encryption_mode": "managed"}, nil)
	_ = r3.Body.Close()

	// 3. GET /api/v1/files?folder=projects/alpha returns exactly the 2 files inside projects/alpha
	listResp := env.doJSON(t, http.MethodGet, "/api/v1/files?folder=projects/alpha", token, nil, nil)
	var page domain.Page[domain.File]
	_ = json.NewDecoder(listResp.Body).Decode(&page)
	_ = listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK || len(page.Items) != 2 {
		t.Fatalf("expected 2 files under projects/alpha, got status=%d items=%+v", listResp.StatusCode, page.Items)
	}

	// 4. GET /api/v1/folders/archive?prefix=../bad MUST reject traversal with 400
	badZip := env.doJSON(t, http.MethodGet, "/api/v1/folders/archive?prefix=../bad", token, nil, nil)
	_ = badZip.Body.Close()
	if badZip.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 on traversal archive prefix, got %d", badZip.StatusCode)
	}

	// 5. GET /api/v1/folders/archive?prefix=projects/alpha streams valid decrypted ZIP!
	zipResp := env.doJSON(t, http.MethodGet, "/api/v1/folders/archive?prefix=projects/alpha", token, nil, nil)
	zipBytes, _ := io.ReadAll(zipResp.Body)
	_ = zipResp.Body.Close()
	if zipResp.StatusCode != http.StatusOK || zipResp.Header.Get("Content-Type") != "application/zip" {
		t.Fatalf("archive download failed: status=%d ct=%q", zipResp.StatusCode, zipResp.Header.Get("Content-Type"))
	}

	zr, err := zip.NewReader(bytes.NewReader(zipBytes), int64(len(zipBytes)))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("expected 2 entries in streamed ZIP, got %d", len(zr.File))
	}
	gotEntries := make(map[string][]byte, 2)
	for _, zf := range zr.File {
		rc, err := zf.Open()
		if err != nil {
			t.Fatalf("open zip entry %s: %v", zf.Name, err)
		}
		data, _ := io.ReadAll(rc)
		_ = rc.Close()
		gotEntries[zf.Name] = data
	}
	if !bytes.Equal(gotEntries["README.md"], p1) || !bytes.Equal(gotEntries["cmd/main.go"], p2) {
		t.Fatalf("unexpected ZIP contents: %v", gotEntries)
	}
}

func TestAuditLogChainAPIAndStorageQuotas(t *testing.T) {
	env := newTestEnv(t, 0, 0)

	// 1. Trigger audited operations: register, upload, download, delete
	_, aliceToken, _ := env.registerUser(t, "audit-alice@lan.local", "Alice", "Password123!")
	_, bobToken, _ := env.registerUser(t, "audit-bob@lan.local", "Bob", "Password123!")

	upResp, uploaded := env.uploadFile(t, aliceToken, "audit-doc.txt", bytes.Repeat([]byte("A"), 200), map[string]string{"encryption_mode": "managed"}, nil)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: %d", upResp.StatusCode)
	}
	dlResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/download", aliceToken, nil, nil)
	_, _ = io.Copy(io.Discard, dlResp.Body)
	_ = dlResp.Body.Close()

	delResp := env.doJSON(t, http.MethodDelete, "/api/v1/files/"+uploaded.ID, aliceToken, nil, nil)
	_ = delResp.Body.Close()

	// Query GET /api/v1/system/audit
	auditResp := env.doJSON(t, http.MethodGet, "/api/v1/system/audit?limit=10", aliceToken, nil, nil)
	var auditPage struct {
		Items []audit.Entry `json:"items"`
		Total int           `json:"total"`
	}
	_ = json.NewDecoder(auditResp.Body).Decode(&auditPage)
	_ = auditResp.Body.Close()
	if auditResp.StatusCode != http.StatusOK || auditPage.Total < 5 || len(auditPage.Items) < 5 {
		t.Fatalf("expected >=5 audit entries, got status=%d total=%d items=%+v", auditResp.StatusCode, auditPage.Total, auditPage.Items)
	}
	if auditPage.Items[0].Action != "file.delete" || auditPage.Items[1].Action != "file.download" || auditPage.Items[2].Action != "file.upload" {
		t.Fatalf("unexpected audit action order: %+v", auditPage.Items[:3])
	}

	// Verify the entire on-disk ML-DSA-87 hash-chained audit log offline
	rep, err := audit.VerifyFile(env.auditLog.Path(), func(string) ([]byte, error) {
		return env.pqcSigner.PublicKeyBytes(), nil
	})
	if err != nil || rep.VerifiedCount != auditPage.Total {
		t.Fatalf("offline audit chain verification failed: rep=%+v err=%v", rep, err)
	}

	// 2. Per-user storage quota enforcement (1000 bytes per user)
	env.fileSvc.SetQuotas(1000, 0)

	r1, f1 := env.uploadFile(t, aliceToken, "part1.bin", bytes.Repeat([]byte("1"), 600), map[string]string{"encryption_mode": "managed"}, nil)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 within quota, got %d", r1.StatusCode)
	}

	// Exceeding per-user quota via multipart returns 507 Insufficient Storage
	r2, _ := env.uploadFile(t, aliceToken, "part2.bin", bytes.Repeat([]byte("2"), 500), map[string]string{"encryption_mode": "managed"}, nil)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage on multipart quota exceeded, got %d", r2.StatusCode)
	}

	// Exceeding per-user quota via resumable upload creation also fast-fails with 507
	resCreate := env.doJSON(t, http.MethodPost, "/api/v1/uploads", aliceToken, service.CreateUploadRequest{
		FileName:       "huge-resumable.bin",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      500,
	}, nil)
	_ = resCreate.Body.Close()
	if resCreate.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage on resumable upload quota exceeded, got %d", resCreate.StatusCode)
	}

	// Deleting part1 frees Alice's quota so part2 now succeeds
	del1 := env.doJSON(t, http.MethodDelete, "/api/v1/files/"+f1.ID, aliceToken, nil, nil)
	_ = del1.Body.Close()
	r2Ok, _ := env.uploadFile(t, aliceToken, "part2.bin", bytes.Repeat([]byte("2"), 500), map[string]string{"encryption_mode": "managed"}, nil)
	_ = r2Ok.Body.Close()
	if r2Ok.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 after freeing quota, got %d", r2Ok.StatusCode)
	}

	// 3. Node-wide total storage quota (700 bytes total across all users; Alice already holds 500 bytes)
	env.fileSvc.SetQuotas(0, 700)
	bobOver, _ := env.uploadFile(t, bobToken, "bob-big.bin", bytes.Repeat([]byte("B"), 300), map[string]string{"encryption_mode": "managed"}, nil)
	_ = bobOver.Body.Close()
	if bobOver.StatusCode != http.StatusInsufficientStorage {
		t.Fatalf("expected 507 Insufficient Storage on node-wide quota exceeded, got %d", bobOver.StatusCode)
	}
	bobFits, _ := env.uploadFile(t, bobToken, "bob-small.bin", bytes.Repeat([]byte("B"), 150), map[string]string{"encryption_mode": "managed"}, nil)
	_ = bobFits.Body.Close()
	if bobFits.StatusCode != http.StatusCreated {
		t.Fatalf("expected 201 for Bob within node-wide quota, got %d", bobFits.StatusCode)
	}
}

func TestMeshBroadcastToAllPairedNodes(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeC := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	_, aliceTokenA, _ := nodeA.registerUser(t, "alice-bcast@lan.local", "Alice", "Password123!")
	_, bobTokenB, _ := nodeB.registerUser(t, "bob-bcast@lan.local", "Bob", "Password123!")
	_, carolTokenC, _ := nodeC.registerUser(t, "carol-bcast@lan.local", "Carol", "Password123!")

	pairWithA := func(peer *testEnv, peerToken string) {
		startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", aliceTokenA, nil, nodeA.sudo(t, aliceTokenA, "Password123!"))
		var offer mesh.PairingOffer
		_ = json.NewDecoder(startResp.Body).Decode(&offer)
		_ = startResp.Body.Close()
		accResp := peer.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", peerToken, mesh.AcceptPairingInput{
			PeerURL:             nodeA.server.URL,
			Code:                offer.Code,
			ExpectedFingerprint: offer.FingerprintSHA384,
		}, nil)
		_ = accResp.Body.Close()
		if accResp.StatusCode != http.StatusCreated {
			t.Fatalf("pair accept failed: status=%d", accResp.StatusCode)
		}
	}

	pairWithA(nodeB, bobTokenB)
	pairWithA(nodeC, carolTokenC)

	nodeBID := nodeB.meshReg.Self().NodeID
	nodeCID := nodeC.meshReg.Self().NodeID

	// Make Node C unreachable so broadcast pushes immediately to Node B and queues for Node C.
	peerC, err := nodeA.memStore.TrustedPeers().GetByNodeID(t.Context(), nodeCID)
	if err != nil {
		t.Fatalf("GetByNodeID nodeC: %v", err)
	}
	peerC.BaseURLs = []string{"http://127.0.0.1:1"}
	if err := nodeA.memStore.TrustedPeers().Upsert(t.Context(), peerC); err != nil {
		t.Fatalf("Upsert offline nodeC: %v", err)
	}

	payload := []byte("broadcast-to-all-paired-nodes-pqc-payload")
	upResp, uploaded := nodeA.uploadFile(t, aliceTokenA, "team-brief.pdf", payload, map[string]string{
		"encryption_mode": "managed",
	}, nil)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: %d", upResp.StatusCode)
	}

	// 1. Broadcast via POST /api/v1/mesh/push with all=true
	bcastResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/push", aliceTokenA, map[string]any{
		"file_id": uploaded.ID,
		"all":     true,
	}, nil)
	var res struct {
		Broadcast  bool                     `json:"broadcast"`
		TotalPeers int                      `json:"total_peers"`
		Pushed     []string                 `json:"pushed"`
		Queued     []string                 `json:"queued"`
		Skipped    []string                 `json:"skipped"`
		Failed     []map[string]any         `json:"failed"`
		Jobs       []domain.MeshTransferJob `json:"jobs"`
	}
	_ = json.NewDecoder(bcastResp.Body).Decode(&res)
	_ = bcastResp.Body.Close()
	if bcastResp.StatusCode != http.StatusAccepted || !res.Broadcast || res.TotalPeers != 2 {
		t.Fatalf("expected 202 broadcast over 2 peers, got status=%d res=%+v", bcastResp.StatusCode, res)
	}
	if len(res.Pushed) != 1 || res.Pushed[0] != nodeBID {
		t.Fatalf("expected Node B pushed immediately, got pushed=%v", res.Pushed)
	}
	if len(res.Queued) != 1 || res.Queued[0] != nodeCID || len(res.Jobs) != 1 {
		t.Fatalf("expected Node C queued, got queued=%v jobs=%d", res.Queued, len(res.Jobs))
	}
	if len(res.Failed) != 0 {
		t.Fatalf("expected zero failures, got %+v", res.Failed)
	}

	// Verify Node B immediately serves the local replica!
	localB := nodeB.doJSON(t, http.MethodGet, "/api/v1/files?scope=local", aliceTokenA, nil, nil)
	var pageB domain.Page[domain.File]
	_ = json.NewDecoder(localB.Body).Decode(&pageB)
	_ = localB.Body.Close()
	if len(pageB.Items) != 1 || pageB.Items[0].ID != uploaded.ID {
		t.Fatalf("expected Node B to hold local replica after broadcast, got %+v", pageB.Items)
	}

	// 2. Re-broadcast via POST /api/v1/mesh/broadcast -> skips Node B (already has replica) and keeps Node C queued
	bcast2Resp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/broadcast", aliceTokenA, map[string]any{
		"file_id": uploaded.ID,
	}, nil)
	var res2 struct {
		Pushed  []string `json:"pushed"`
		Queued  []string `json:"queued"`
		Skipped []string `json:"skipped"`
	}
	_ = json.NewDecoder(bcast2Resp.Body).Decode(&res2)
	_ = bcast2Resp.Body.Close()
	if bcast2Resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 on second broadcast, got %d", bcast2Resp.StatusCode)
	}
	if len(res2.Pushed) != 0 || len(res2.Skipped) != 1 || res2.Skipped[0] != nodeBID || len(res2.Queued) != 1 || res2.Queued[0] != nodeCID {
		t.Fatalf("unexpected second broadcast summary: %+v", res2)
	}
}

func TestMeshBeamURLAndNoteDelivery(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	aliceA, aliceTokenA, _ := nodeA.registerUser(t, "alice-beam@lan.local", "Alice", "Password123!")
	_, bobTokenB, _ := nodeB.registerUser(t, "bob-beam@lan.local", "Bob", "Password123!")

	startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", aliceTokenA, nil, nodeA.sudo(t, aliceTokenA, "Password123!"))
	var offer mesh.PairingOffer
	_ = json.NewDecoder(startResp.Body).Decode(&offer)
	_ = startResp.Body.Close()

	accResp := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", bobTokenB, mesh.AcceptPairingInput{
		PeerURL:             nodeA.server.URL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	}, nil)
	_ = accResp.Body.Close()
	if accResp.StatusCode != http.StatusCreated {
		t.Fatalf("pair accept failed: %d", accResp.StatusCode)
	}

	// Reject dangerous javascript: URLs
	badResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/beam", aliceTokenA, map[string]any{
		"url": "javascript:alert(1)",
		"all": true,
	}, nil)
	_ = badResp.Body.Close()
	if badResp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 for javascript: URL, got %d", badResp.StatusCode)
	}

	// Subscribe on Node B for Alice's SSE stream and beam a valid HTTPS URL from Node A
	subCh, cancel := nodeB.eventBroker.Subscribe(aliceA)
	defer cancel()

	beamResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/beam", aliceTokenA, map[string]any{
		"url":   "https://example.com/docs/v2",
		"title": "Design Spec",
		"note":  "Check section 3",
		"all":   true,
	}, nil)
	var res struct {
		Delivered []string `json:"delivered"`
		Failed    []any    `json:"failed"`
	}
	_ = json.NewDecoder(beamResp.Body).Decode(&res)
	_ = beamResp.Body.Close()
	if beamResp.StatusCode != http.StatusOK || len(res.Delivered) != 1 || len(res.Failed) != 0 {
		t.Fatalf("expected successful beam delivery to 1 peer, got status=%d res=%+v", beamResp.StatusCode, res)
	}

	select {
	case ev := <-subCh:
		if ev.Type != events.TypeMeshBeam {
			t.Fatalf("expected %s event, got %s", events.TypeMeshBeam, ev.Type)
		}
		data, _ := ev.Data.(map[string]any)
		if data["url"] != "https://example.com/docs/v2" || data["title"] != "Design Spec" {
			t.Fatalf("unexpected beam event payload: %+v", data)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for mesh.beam SSE event on Node B")
	}
}

func TestBroadcastRoomHTTPAPI(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, token, _ := env.registerUser(t, "host-room@lan.local", "Host", "Password123!")

	// 1. Create room (authenticated)
	createResp := env.doJSON(t, http.MethodPost, "/api/v1/rooms", token, map[string]any{
		"name":             "Design Review",
		"ttl_seconds":      1800,
		"allow_guest_post": true,
	}, nil)
	var created struct {
		Code     string `json:"code"`
		Name     string `json:"name"`
		ShareURL string `json:"share_url"`
		QRURL    string `json:"qr_url"`
	}
	_ = json.NewDecoder(createResp.Body).Decode(&created)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated || len(created.Code) != 6 || created.Name != "Design Review" {
		t.Fatalf("unexpected create room response: status=%d body=%+v", createResp.StatusCode, created)
	}

	// 2. Guest fetches QR SVG & room metadata with ZERO auth
	qrResp, err := http.Get(env.server.URL + created.QRURL)
	if err != nil {
		t.Fatalf("GET room QR: %v", err)
	}
	qrBytes, _ := io.ReadAll(qrResp.Body)
	_ = qrResp.Body.Close()
	if qrResp.StatusCode != http.StatusOK || !bytes.Contains(qrBytes, []byte("<svg")) {
		t.Fatalf("expected SVG QR, got status=%d", qrResp.StatusCode)
	}

	// 3. Guest posts a URL message without auth
	msgResp := env.doJSON(t, http.MethodPost, "/api/v1/rooms/"+created.Code+"/messages", "", map[string]any{
		"author": "Phone",
		"text":   "https://example.com/room-link",
	}, nil)
	var msgItem rooms.RoomItem
	_ = json.NewDecoder(msgResp.Body).Decode(&msgItem)
	_ = msgResp.Body.Close()
	if msgResp.StatusCode != http.StatusCreated || msgItem.URL != "https://example.com/room-link" {
		t.Fatalf("guest message post failed: status=%d item=%+v", msgResp.StatusCode, msgItem)
	}

	// 4. Guest drops a file via multipart upload and another guest downloads it
	var bodyBuf bytes.Buffer
	mw := multipart.NewWriter(&bodyBuf)
	_ = mw.WriteField("author", "Phone")
	fw, _ := mw.CreateFormFile("file", "notes.txt")
	fileData := []byte("hello-lan-broadcast-room")
	_, _ = fw.Write(fileData)
	_ = mw.Close()

	req, _ := http.NewRequest(http.MethodPost, env.server.URL+"/api/v1/rooms/"+created.Code+"/files", &bodyBuf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	fileResp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("guest file post: %v", err)
	}
	var fileItem rooms.RoomItem
	_ = json.NewDecoder(fileResp.Body).Decode(&fileItem)
	_ = fileResp.Body.Close()
	if fileResp.StatusCode != http.StatusCreated || fileItem.FileName != "notes.txt" || fileItem.Size != int64(len(fileData)) {
		t.Fatalf("unexpected file upload response: status=%d item=%+v", fileResp.StatusCode, fileItem)
	}

	dlResp, err := http.Get(env.server.URL + "/api/v1/rooms/" + created.Code + "/items/" + fileItem.ID + "/download")
	if err != nil {
		t.Fatalf("download room file: %v", err)
	}
	dlBytes, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(dlBytes, fileData) {
		t.Fatalf("room file download mismatch: status=%d body=%q", dlResp.StatusCode, dlBytes)
	}

	// 5. Host closes room -> subsequent GET returns 404
	closeResp := env.doJSON(t, http.MethodDelete, "/api/v1/rooms/"+created.Code, token, nil, nil)
	_ = closeResp.Body.Close()
	if closeResp.StatusCode != http.StatusNoContent {
		t.Fatalf("expected 204 closing room, got %d", closeResp.StatusCode)
	}
	afterResp, _ := http.Get(env.server.URL + "/api/v1/rooms/" + created.Code)
	_ = afterResp.Body.Close()
	if afterResp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 after room close, got %d", afterResp.StatusCode)
	}
}

func TestDirectMediaStreamTokenRangeAndThumbnail(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, token, _ := env.registerUser(t, "media@lan.local", "Media", "Password123!")

	// 1. Encrypted media file -> stream token -> 206 Partial Content seeking without Bearer header
	mediaBytes := bytes.Repeat([]byte("0123456789"), 20) // 200 bytes
	upResp, mediaFile := env.uploadFile(t, token, "clip.mp4", mediaBytes, map[string]string{
		"encryption_mode": "managed",
	}, nil)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload media failed: %d", upResp.StatusCode)
	}

	tokResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+mediaFile.ID+"/stream-token", token, map[string]any{
		"ttl_seconds": 3600,
	}, nil)
	var tokOut struct {
		Token      string `json:"token"`
		StreamPath string `json:"stream_path"`
		StreamURL  string `json:"stream_url"`
	}
	_ = json.NewDecoder(tokResp.Body).Decode(&tokOut)
	_ = tokResp.Body.Close()
	if tokResp.StatusCode != http.StatusCreated || len(tokOut.Token) < 32 || !strings.HasPrefix(tokOut.StreamPath, "/api/v1/stream/") {
		t.Fatalf("unexpected stream-token response: status=%d body=%+v", tokResp.StatusCode, tokOut)
	}

	rangeReq, _ := http.NewRequest(http.MethodGet, env.server.URL+tokOut.StreamPath, nil)
	rangeReq.Header.Set("Range", "bytes=15-34")
	streamResp, err := http.DefaultClient.Do(rangeReq)
	if err != nil {
		t.Fatalf("GET stream range: %v", err)
	}
	gotSlice, _ := io.ReadAll(streamResp.Body)
	_ = streamResp.Body.Close()
	if streamResp.StatusCode != http.StatusPartialContent {
		t.Fatalf("expected 206 Partial Content, got %d", streamResp.StatusCode)
	}
	if !strings.HasPrefix(streamResp.Header.Get("Content-Disposition"), "inline") {
		t.Fatalf("expected inline disposition for media streaming, got %q", streamResp.Header.Get("Content-Disposition"))
	}
	if !bytes.Equal(gotSlice, mediaBytes[15:35]) {
		t.Fatalf("range bytes mismatch: got=%q want=%q", gotSlice, mediaBytes[15:35])
	}

	// 2. Encrypted 800x400 PNG -> downscaled 200x100 JPEG thumbnail via /thumbnail?w=200
	srcImg := image.NewRGBA(image.Rect(0, 0, 800, 400))
	for y := 0; y < 400; y++ {
		for x := 0; x < 800; x++ {
			srcImg.Set(x, y, color.RGBA{R: 40, G: 120, B: 200, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, srcImg); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	imgResp, imgFile := env.uploadFile(t, token, "photo.png", pngBuf.Bytes(), map[string]string{
		"encryption_mode": "managed",
	}, nil)
	_ = imgResp.Body.Close()
	if imgResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload png failed: %d", imgResp.StatusCode)
	}

	thumbResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+imgFile.ID+"/thumbnail?w=200", token, nil, nil)
	thumbBytes, _ := io.ReadAll(thumbResp.Body)
	_ = thumbResp.Body.Close()
	if thumbResp.StatusCode != http.StatusOK || thumbResp.Header.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("expected 200 image/jpeg thumbnail, got status=%d ct=%q", thumbResp.StatusCode, thumbResp.Header.Get("Content-Type"))
	}
	decodedThumb, err := jpeg.Decode(bytes.NewReader(thumbBytes))
	if err != nil {
		t.Fatalf("decode JPEG thumbnail: %v", err)
	}
	if decodedThumb.Bounds().Dx() != 200 || decodedThumb.Bounds().Dy() != 100 {
		t.Fatalf("expected 200x100 thumbnail, got %dx%d", decodedThumb.Bounds().Dx(), decodedThumb.Bounds().Dy())
	}
}

func TestTrashUndoAndAutoVersioning(t *testing.T) {
	env := newTestEnv(t, 0, 0)
	_, token, _ := env.registerUser(t, "versions@lan.local", "Ver", "Password123!")

	// 1. Upload report.txt v1, then re-upload report.txt -> automatically creates v2 and archives v1
	r1, f1 := env.uploadFile(t, token, "report.txt", []byte("version-one-content"), map[string]string{"encryption_mode": "managed"}, nil)
	_ = r1.Body.Close()
	if r1.StatusCode != http.StatusCreated || f1.Version != 1 {
		t.Fatalf("upload v1 failed: status=%d version=%d", r1.StatusCode, f1.Version)
	}

	r2, f2 := env.uploadFile(t, token, "report.txt", []byte("version-two-updated"), map[string]string{"encryption_mode": "managed"}, nil)
	_ = r2.Body.Close()
	if r2.StatusCode != http.StatusCreated || f2.Version != 2 {
		t.Fatalf("expected auto-bumped v2 on same-name upload, got status=%d version=%d", r2.StatusCode, f2.Version)
	}

	// Active listing shows ONLY v2
	listResp := env.doJSON(t, http.MethodGet, "/api/v1/files", token, nil, nil)
	var listPage domain.Page[domain.File]
	_ = json.NewDecoder(listResp.Body).Decode(&listPage)
	_ = listResp.Body.Close()
	if len(listPage.Items) != 1 || listPage.Items[0].ID != f2.ID || listPage.Items[0].Version != 2 {
		t.Fatalf("expected only v2 in active list, got %+v", listPage.Items)
	}

	// GET /versions lists [v2, v1], and downloading v1 returns original encrypted bytes
	verResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+f2.ID+"/versions", token, nil, nil)
	var verOut struct {
		Items []domain.File `json:"items"`
	}
	_ = json.NewDecoder(verResp.Body).Decode(&verOut)
	_ = verResp.Body.Close()
	if verResp.StatusCode != http.StatusOK || len(verOut.Items) != 2 || verOut.Items[1].ID != f1.ID {
		t.Fatalf("unexpected versions list: status=%d items=%+v", verResp.StatusCode, verOut.Items)
	}

	dlV1 := env.doJSON(t, http.MethodGet, "/api/v1/files/"+f2.ID+"/versions/"+f1.ID+"/download", token, nil, nil)
	v1Bytes, _ := io.ReadAll(dlV1.Body)
	_ = dlV1.Body.Close()
	if dlV1.StatusCode != http.StatusOK || string(v1Bytes) != "version-one-content" {
		t.Fatalf("v1 download failed: status=%d body=%q", dlV1.StatusCode, v1Bytes)
	}

	// Restore v1 -> becomes active v3 with v1's content!
	restVerResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+f2.ID+"/versions/"+f1.ID+"/restore", token, nil, nil)
	var f3 domain.File
	_ = json.NewDecoder(restVerResp.Body).Decode(&f3)
	_ = restVerResp.Body.Close()
	if restVerResp.StatusCode != http.StatusOK || f3.Version != 3 || f3.ID != f1.ID {
		t.Fatalf("restore version failed: status=%d file=%+v", restVerResp.StatusCode, f3)
	}

	// 2. Soft-delete to Trash -> hidden from active list, visible in /trash, 1-click restore brings it back!
	trashResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+f3.ID+"/trash", token, nil, nil)
	_ = trashResp.Body.Close()
	if trashResp.StatusCode != http.StatusOK {
		t.Fatalf("moveToTrash failed: %d", trashResp.StatusCode)
	}
	getTrashed := env.doJSON(t, http.MethodGet, "/api/v1/files/"+f3.ID, token, nil, nil)
	_ = getTrashed.Body.Close()
	if getTrashed.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for trashed file metadata, got %d", getTrashed.StatusCode)
	}
	trashListResp := env.doJSON(t, http.MethodGet, "/api/v1/files/trash", token, nil, nil)
	var trashList struct {
		Items []domain.File `json:"items"`
	}
	_ = json.NewDecoder(trashListResp.Body).Decode(&trashList)
	_ = trashListResp.Body.Close()
	if len(trashList.Items) != 1 || trashList.Items[0].ID != f3.ID {
		t.Fatalf("expected 1 file in trash, got %+v", trashList.Items)
	}

	// 1-click Undo restore
	restoreResp := env.doJSON(t, http.MethodPost, "/api/v1/files/"+f3.ID+"/restore", token, nil, nil)
	_ = restoreResp.Body.Close()
	if restoreResp.StatusCode != http.StatusOK {
		t.Fatalf("restoreFromTrash failed: %d", restoreResp.StatusCode)
	}
	getRestored := env.doJSON(t, http.MethodGet, "/api/v1/files/"+f3.ID, token, nil, nil)
	_ = getRestored.Body.Close()
	if getRestored.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 after restoreFromTrash, got %d", getRestored.StatusCode)
	}

	// Trash again and Empty Trash -> permanently gone
	_ = env.doJSON(t, http.MethodPost, "/api/v1/files/"+f3.ID+"/trash", token, nil, nil).Body.Close()
	emptyResp := env.doJSON(t, http.MethodDelete, "/api/v1/files/trash", token, nil, env.sudo(t, token, "Password123!"))
	var emptyOut struct {
		Purged int `json:"purged"`
	}
	_ = json.NewDecoder(emptyResp.Body).Decode(&emptyOut)
	_ = emptyResp.Body.Close()
	if emptyResp.StatusCode != http.StatusOK || emptyOut.Purged != 1 {
		t.Fatalf("expected empty trash purged=1, got status=%d out=%+v", emptyResp.StatusCode, emptyOut)
	}
}

func TestSmartStorageSummaryAndEvictLocalCopy(t *testing.T) {
	nodeA := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)
	nodeB := newTestEnvWithJWTAlg(t, 0, 0, auth.AlgMLDSA87)

	_, aliceTokenA, _ := nodeA.registerUser(t, "alice-evict@lan.local", "Alice", "Password123!")
	_, bobTokenB, _ := nodeB.registerUser(t, "bob-evict@lan.local", "Bob", "Password123!")

	startResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/start", aliceTokenA, nil, nodeA.sudo(t, aliceTokenA, "Password123!"))
	var offer mesh.PairingOffer
	_ = json.NewDecoder(startResp.Body).Decode(&offer)
	_ = startResp.Body.Close()

	accResp := nodeB.doJSON(t, http.MethodPost, "/api/v1/mesh/pair/accept", bobTokenB, mesh.AcceptPairingInput{
		PeerURL:             nodeA.server.URL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	}, nil)
	_ = accResp.Body.Close()
	if accResp.StatusCode != http.StatusCreated {
		t.Fatalf("pair accept failed: %d", accResp.StatusCode)
	}

	payload := bytes.Repeat([]byte("replicated-movie-data-"), 50)
	upResp, uploaded := nodeA.uploadFile(t, aliceTokenA, "archive.bin", payload, map[string]string{
		"encryption_mode": "managed",
	}, nil)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("upload failed: %d", upResp.StatusCode)
	}

	// 1. Evicting the ONLY copy MUST be rejected with 409 Conflict
	denyResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/evict", aliceTokenA, nil, nil)
	_ = denyResp.Body.Close()
	if denyResp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when evicting only copy, got %d", denyResp.StatusCode)
	}

	// 2. Push replica to Node B -> /api/v1/system/storage reports reclaimable_files=1
	pushResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/mesh/push", aliceTokenA, map[string]any{
		"file_id":        uploaded.ID,
		"target_node_id": nodeB.meshReg.Self().NodeID,
	}, nil)
	_ = pushResp.Body.Close()
	if pushResp.StatusCode != http.StatusOK {
		t.Fatalf("push to Node B failed: %d", pushResp.StatusCode)
	}

	sumResp := nodeA.doJSON(t, http.MethodGet, "/api/v1/system/storage", aliceTokenA, nil, nil)
	var sum service.StorageSummary
	_ = json.NewDecoder(sumResp.Body).Decode(&sum)
	_ = sumResp.Body.Close()
	if sumResp.StatusCode != http.StatusOK || sum.LocalFiles != 1 || sum.ReclaimableFiles != 1 || sum.ReclaimableBytes != int64(len(payload)) {
		t.Fatalf("unexpected storage summary before eviction: status=%d sum=%+v", sumResp.StatusCode, sum)
	}

	// 3. Evict local copy on Node A -> local disk freed, transparent download via Node B still succeeds!
	evictResp := nodeA.doJSON(t, http.MethodPost, "/api/v1/files/"+uploaded.ID+"/evict", aliceTokenA, nil, nil)
	var evicted domain.File
	_ = json.NewDecoder(evictResp.Body).Decode(&evicted)
	_ = evictResp.Body.Close()
	if evictResp.StatusCode != http.StatusOK || len(evicted.Replicas) != 1 || evicted.Replicas[0] != nodeB.meshReg.Self().NodeID {
		t.Fatalf("evict failed: status=%d file=%+v", evictResp.StatusCode, evicted)
	}

	sumAfterResp := nodeA.doJSON(t, http.MethodGet, "/api/v1/system/storage", aliceTokenA, nil, nil)
	var sumAfter service.StorageSummary
	_ = json.NewDecoder(sumAfterResp.Body).Decode(&sumAfter)
	_ = sumAfterResp.Body.Close()
	if sumAfter.LocalFiles != 0 || sumAfter.RemoteOnlyFiles != 1 || sumAfter.UserUsedBytes != 0 {
		t.Fatalf("unexpected storage summary after eviction: %+v", sumAfter)
	}

	proxyDL := nodeA.doJSON(t, http.MethodGet, "/api/v1/files/"+uploaded.ID+"/download", aliceTokenA, nil, nil)
	gotBytes, _ := io.ReadAll(proxyDL.Body)
	_ = proxyDL.Body.Close()
	if proxyDL.StatusCode != http.StatusOK || !bytes.Equal(gotBytes, payload) {
		t.Fatalf("transparent mesh proxy download after eviction failed: status=%d len=%d", proxyDL.StatusCode, len(gotBytes))
	}
}

func TestHighBandwidthUploadChunkRateLimiterStreamingMultipartAndFastDownload(t *testing.T) {
	// Tight control rate limit (5 RPS / 5 burst) while upload PATCH/HEAD gets high-bandwidth bucket (200 RPS / 400 burst).
	env := newTestEnv(t, 5, 5)
	_, aliceToken, _ := env.registerUser(t, "fast@example.com", "Fast", "Password123!")

	// 1. Send 25 rapid resumable PATCH chunks + HEAD status without hitting 429, then Complete.
	const totalChunks = 25
	const chunkBytes = 64 * 1024
	totalPayload := make([]byte, totalChunks*chunkBytes)
	if _, err := rand.Read(totalPayload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantSum256 := sha256.Sum256(totalPayload)
	wantHex256 := hex.EncodeToString(wantSum256[:])
	wantSum384 := sha512.Sum384(totalPayload)
	wantHex384 := hex.EncodeToString(wantSum384[:])

	createResp := env.doJSON(t, http.MethodPost, "/api/v1/uploads", aliceToken, service.CreateUploadRequest{
		FileName:       "burst-upload.bin",
		ContentType:    "application/octet-stream",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      int64(len(totalPayload)),
	}, nil)
	var sess service.UploadSession
	_ = json.NewDecoder(createResp.Body).Decode(&sess)
	_ = createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		t.Fatalf("create upload failed: status=%d", createResp.StatusCode)
	}

	for i := 0; i < totalChunks; i++ {
		off := int64(i * chunkBytes)
		req, err := http.NewRequest(http.MethodPatch, env.server.URL+"/api/v1/uploads/"+sess.ID, bytes.NewReader(totalPayload[off:off+chunkBytes]))
		if err != nil {
			t.Fatalf("NewRequest: %v", err)
		}
		req.Header.Set("Authorization", "Bearer "+aliceToken)
		req.Header.Set("Content-Type", "application/offset+octet-stream")
		req.Header.Set("Upload-Offset", strconv.FormatInt(off, 10))
		resp, err := env.server.Client().Do(req)
		if err != nil {
			t.Fatalf("PATCH %d: %v", i, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("PATCH %d expected 200 on high-bandwidth chunk bucket, got %d", i, resp.StatusCode)
		}
	}

	headResp := env.doJSON(t, http.MethodHead, "/api/v1/uploads/"+sess.ID, aliceToken, nil, nil)
	_ = headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK || headResp.Header.Get("Upload-Offset") != strconv.Itoa(len(totalPayload)) {
		t.Fatalf("HEAD status failed: status=%d offset=%q", headResp.StatusCode, headResp.Header.Get("Upload-Offset"))
	}

	compResp := env.doJSON(t, http.MethodPost, "/api/v1/uploads/"+sess.ID+"/complete", aliceToken, nil, nil)
	var completed domain.File
	_ = json.NewDecoder(compResp.Body).Decode(&completed)
	_ = compResp.Body.Close()
	if compResp.StatusCode != http.StatusCreated || completed.SHA256 != wantHex256 || completed.SHA384 != wantHex384 {
		t.Fatalf("complete failed: status=%d sha256=%s sha384=%s", compResp.StatusCode, completed.SHA256, completed.SHA384)
	}

	// 2. Verify fast full-file download sets exact security/caching/range headers and streams exact bytes.
	dlResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+completed.ID+"/download", aliceToken, nil, nil)
	gotDL, _ := io.ReadAll(dlResp.Body)
	_ = dlResp.Body.Close()
	if dlResp.StatusCode != http.StatusOK || !bytes.Equal(gotDL, totalPayload) {
		t.Fatalf("fast download mismatch: status=%d len=%d", dlResp.StatusCode, len(gotDL))
	}
	if dlResp.Header.Get("Accept-Ranges") != "bytes" ||
		dlResp.Header.Get("Content-Length") != strconv.Itoa(len(totalPayload)) ||
		dlResp.Header.Get("ETag") != `"`+wantHex256+`"` ||
		dlResp.Header.Get("Last-Modified") == "" ||
		dlResp.Header.Get("Cache-Control") != "no-store" ||
		dlResp.Header.Get("X-Content-Type-Options") != "nosniff" ||
		dlResp.Header.Get("Content-Security-Policy") == "" {
		t.Fatalf("fast download missing expected headers: %+v", dlResp.Header)
	}

	// 3. Verify conditional If-None-Match still routes through http.ServeContent (304 Not Modified).
	condResp := env.doJSON(t, http.MethodGet, "/api/v1/files/"+completed.ID+"/download", aliceToken, nil, map[string]string{
		"If-None-Match": `"` + wantHex256 + `"`,
	})
	_ = condResp.Body.Close()
	if condResp.StatusCode != http.StatusNotModified {
		t.Fatalf("expected 304 Not Modified on matching ETag, got %d", condResp.StatusCode)
	}

	// 4. Verify zero-spill streaming multipart POST /api/v1/files (> 4 MiB, metadata fields before file).
	streamEnv := newTestEnv(t, 0, 0)
	_, streamToken, _ := streamEnv.registerUser(t, "stream@example.com", "Stream", "Password123!")
	streamPayload := make([]byte, (4<<20)+(256<<10)) // 4.25 MiB (> 4 MiB streaming threshold, <= 5 MiB test limit)
	if _, err := rand.Read(streamPayload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	wantS256 := sha256.Sum256(streamPayload)
	wantS384 := sha512.Sum384(streamPayload)

	var mpBody bytes.Buffer
	mw := multipart.NewWriter(&mpBody)
	_ = mw.WriteField("encryption_mode", "managed")
	_ = mw.WriteField("description", "zero-spill-stream")
	_ = mw.WriteField("folder_path", "bench/large")
	part, err := mw.CreateFormFile("file", "streamed.bin")
	if err != nil {
		t.Fatalf("CreateFormFile: %v", err)
	}
	if _, err := part.Write(streamPayload); err != nil {
		t.Fatalf("part.Write: %v", err)
	}
	_ = mw.Close()

	req, err := http.NewRequest(http.MethodPost, streamEnv.server.URL+"/api/v1/files", &mpBody)
	if err != nil {
		t.Fatalf("NewRequest: %v", err)
	}
	req.Header.Set("Content-Type", mw.FormDataContentType())
	req.Header.Set("Authorization", "Bearer "+streamToken)
	upResp, err := streamEnv.server.Client().Do(req)
	if err != nil {
		t.Fatalf("streaming multipart POST: %v", err)
	}
	var streamed domain.File
	_ = json.NewDecoder(upResp.Body).Decode(&streamed)
	_ = upResp.Body.Close()
	if upResp.StatusCode != http.StatusCreated {
		t.Fatalf("streaming multipart POST failed: status=%d", upResp.StatusCode)
	}
	if streamed.SHA256 != hex.EncodeToString(wantS256[:]) ||
		streamed.SHA384 != hex.EncodeToString(wantS384[:]) ||
		streamed.Description != "zero-spill-stream" ||
		streamed.FolderPath != "bench/large" ||
		streamed.EncryptionMode != domain.EncryptionManaged {
		t.Fatalf("streaming multipart metadata mismatch: %+v", streamed)
	}

	dlStream := streamEnv.doJSON(t, http.MethodGet, "/api/v1/files/"+streamed.ID+"/download", streamToken, nil, nil)
	gotStream, _ := io.ReadAll(dlStream.Body)
	_ = dlStream.Body.Close()
	if dlStream.StatusCode != http.StatusOK || !bytes.Equal(gotStream, streamPayload) {
		t.Fatalf("streaming multipart download mismatch: status=%d len=%d", dlStream.StatusCode, len(gotStream))
	}
}
