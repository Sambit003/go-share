package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/termui"
)

func TestTwoWayFolderSyncIgnoreDownloadAndConflictCopy(t *testing.T) {
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("storage.NewLocal: %v", err)
	}
	masterKey := make([]byte, 32)
	_, _ = rand.Read(masterKey)
	envCipher, err := crypto.NewEnvelopeCipher(masterKey, 10000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	jwtSecret := make([]byte, 32)
	_, _ = rand.Read(jwtSecret)
	tokens, err := auth.NewTokenManager(jwtSecret, "go-share-test", time.Hour, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	hasher := crypto.NewPasswordHasher(10000)
	authSvc := service.NewAuthService(mem.Users(), hasher, tokens)
	fileSvc := service.NewFileService(mem.Files(), mem.Shares(), localStore, envCipher)
	uploadMgr, err := service.NewUploadSessionManager(t.TempDir(), fileSvc, 5<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}

	handler := httpapi.NewHandler(httpapi.Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		UploadService:  uploadMgr,
		DBHealth:       mem,
		Storage:        localStore,
		MaxUploadBytes: 5 << 20,
		AllowedCIDRs:   lan.DefaultPrivateCIDRs(),
		LANOnly:        true,
	})
	srv := httptest.NewServer(handler)
	defer srv.Close()

	// Register test user
	regRes, err := authSvc.Register(t.Context(), service.RegisterInput{
		Email:    "sync@lan.local",
		Name:     "SyncUser",
		Password: "Password123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	token := regRes.Tokens.AccessToken

	// Seed a remote-only file in folder "notes"
	if _, err := fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:        regRes.User.ID,
		FileName:       "from-remote.txt",
		FolderPath:     "notes",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader("remote-initial-content"),
	}); err != nil {
		t.Fatalf("seed remote file: %v", err)
	}

	syncDir := filepath.Join(t.TempDir(), "notes")
	if err := os.MkdirAll(syncDir, 0o755); err != nil {
		t.Fatalf("mkdir syncDir: %v", err)
	}
	// .goshareignore excludes *.tmp and build/
	_ = os.WriteFile(filepath.Join(syncDir, ".goshareignore"), []byte("*.tmp\nbuild/\n"), 0o644)
	_ = os.WriteFile(filepath.Join(syncDir, "local-doc.txt"), []byte("local-v1"), 0o644)
	_ = os.WriteFile(filepath.Join(syncDir, "scratch.tmp"), []byte("should-be-ignored"), 0o644)
	_ = os.MkdirAll(filepath.Join(syncDir, "build"), 0o755)
	_ = os.WriteFile(filepath.Join(syncDir, "build", "out.bin"), []byte("ignored-dir"), 0o644)

	opts := meshCLIOptions{encryptionMode: "managed", chunkSize: 64 << 10}
	var out bytes.Buffer

	// Pass 1: uploads local-doc.txt, downloads from-remote.txt, ignores scratch.tmp & build/
	stats1, err := runSyncPass(t.Context(), srv.Client(), srv.URL, token, syncDir, "notes", opts, &out, nil)
	if err != nil {
		t.Fatalf("sync pass 1: %v", err)
	}
	if stats1.Uploaded != 1 || stats1.Downloaded != 1 || stats1.Conflicts != 0 {
		t.Fatalf("unexpected pass 1 stats: %+v\nlog:\n%s", stats1, out.String())
	}
	gotRemote, err := os.ReadFile(filepath.Join(syncDir, "from-remote.txt"))
	if err != nil || string(gotRemote) != "remote-initial-content" {
		t.Fatalf("expected downloaded from-remote.txt, got %q err=%v", gotRemote, err)
	}

	// Verify ignored files were NOT uploaded
	page, err := fileSvc.List(t.Context(), domain.ListFilesFilter{OwnerID: regRes.User.ID, FolderPrefix: "notes", Limit: 50})
	if err != nil {
		t.Fatalf("list files: %v", err)
	}
	if len(page.Items) != 2 {
		t.Fatalf("expected exactly 2 synced files (not ignored ones), got %d", len(page.Items))
	}

	// Pass 2: Conflict test — modify BOTH local and remote copies of local-doc.txt independently!
	_ = os.WriteFile(filepath.Join(syncDir, "local-doc.txt"), []byte("local-divergent-edit"), 0o644)
	if _, err := fileSvc.Upload(t.Context(), service.UploadInput{
		OwnerID:        regRes.User.ID,
		FileName:       "local-doc.txt",
		FolderPath:     "notes",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader("remote-divergent-edit"),
	}); err != nil {
		t.Fatalf("upload divergent remote: %v", err)
	}

	stats2, err := runSyncPass(t.Context(), srv.Client(), srv.URL, token, syncDir, "notes", opts, &out, nil)
	if err != nil {
		t.Fatalf("sync pass 2: %v", err)
	}
	if stats2.Conflicts != 1 {
		t.Fatalf("expected 1 conflict handled safely, got %+v\nlog:\n%s", stats2, out.String())
	}
	gotAfterConflict, _ := os.ReadFile(filepath.Join(syncDir, "local-doc.txt"))
	if string(gotAfterConflict) != "remote-divergent-edit" {
		t.Fatalf("expected remote version at local-doc.txt, got %q", gotAfterConflict)
	}
	conflictMatches, _ := filepath.Glob(filepath.Join(syncDir, "local-doc.conflict-*.txt"))
	if len(conflictMatches) != 1 {
		t.Fatalf("expected 1 preserved conflict copy, got %v", conflictMatches)
	}
	conflictBytes, _ := os.ReadFile(conflictMatches[0])
	if string(conflictBytes) != "local-divergent-edit" {
		t.Fatalf("conflict copy mismatch: %q", conflictBytes)
	}

	// Pass 3: Delete from-remote.txt locally -> moves remote file to 7-day Trash!
	_ = os.Remove(filepath.Join(syncDir, "from-remote.txt"))
	stats3, err := runSyncPass(t.Context(), srv.Client(), srv.URL, token, syncDir, "notes", opts, &out, nil)
	if err != nil {
		t.Fatalf("sync pass 3: %v", err)
	}
	if stats3.Removed != 1 {
		t.Fatalf("expected 1 remote file moved to trash, got %+v", stats3)
	}

	// Confirm remote file is in 7-day Trash (not permanently lost!)
	trashReq, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/v1/files/trash", nil)
	trashReq.Header.Set("Authorization", "Bearer "+token)
	trashResp, err := srv.Client().Do(trashReq)
	if err != nil {
		t.Fatalf("GET trash: %v", err)
	}
	var trashOut struct {
		Items []domain.File `json:"items"`
	}
	_ = json.NewDecoder(trashResp.Body).Decode(&trashOut)
	_ = trashResp.Body.Close()
	if len(trashOut.Items) != 1 || trashOut.Items[0].Name != "from-remote.txt" {
		t.Fatalf("expected from-remote.txt safely in Trash, got %+v", trashOut.Items)
	}
}

func TestSyncResolveSafePathRejectsTraversalAndReservedNames(t *testing.T) {
	base := t.TempDir()
	for _, unsafe := range []string{
		"../outside.txt",
		"sub/../../outside.txt",
		"/etc/passwd",
		`sub\escape.txt`,
		"C:escape.txt",
		".goshare-sync-state.json",
		"sub/.goshare-sync-state.json",
		"payload.goshare-tmp",
	} {
		if _, err := resolveSafeSyncPath(base, unsafe); err == nil {
			t.Fatalf("expected resolveSafeSyncPath to reject %q", unsafe)
		}
	}
	if got := remoteRelPath("Sync/../../etc", "passwd", "Sync"); got != "" {
		t.Fatalf("expected remoteRelPath to reject traversal folder, got %q", got)
	}
	if got := remoteRelPath("Sync", "../authorized_keys", "Sync"); got != "" {
		t.Fatalf("expected remoteRelPath to reject traversal filename, got %q", got)
	}
}

func TestSyncBrandUXHeaderAndStopSummary(t *testing.T) {
	var buf bytes.Buffer
	ttyUI := termui.NewWithCaps(&buf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.ProfileTrueColor,
		Width:   100,
	})
	renderSyncHeader(ttyUI, "/tmp/docs", "https://192.168.0.10:8443", "docs", 3*time.Second, true)
	renderSyncStopSummary(ttyUI, syncPassStats{Uploaded: 2, Downloaded: 1, Conflicts: 1, Removed: 1})

	raw := buf.String()
	if strings.Contains(raw, "[36m") || strings.Contains(raw, "1;36m") {
		t.Fatalf("sync TTY output contained forbidden Cyan ANSI: %q", raw)
	}
	if !strings.Contains(raw, "\x1b[38;2;16;185;129m") {
		t.Fatalf("sync TTY header missing Brand Signal #10B981: %q", raw)
	}
	plain := termui.StripANSI(raw)
	for _, want := range []string{"Go-Share", "Folder Sync", "Directory", "/tmp/docs", "Target", "2 uploaded", "1 downloaded", "1 conflicts", "1 removed"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("sync TTY output missing %q:\n%s", want, plain)
		}
	}
}

