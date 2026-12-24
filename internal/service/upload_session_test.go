package service

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/storage"
)

func newTestUploadFileService(t *testing.T) (*FileService, *memory.Store) {
	t.Helper()
	mem := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	env, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x42}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	return NewFileService(mem.Files(), mem.Shares(), localStore, env), mem
}

func TestFinding06_PredictableTempStagingRedirectedToPrivate0700Dir(t *testing.T) {
	fileSvc, _ := newTestUploadFileService(t)
	predictable := filepath.Join(os.TempDir(), "go-share-staging")

	mgr, err := NewUploadSessionManager(predictable, fileSvc, 10<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	t.Cleanup(func() {
		if mgr.root != nil {
			_ = mgr.root.Close()
		}
		_ = os.RemoveAll(mgr.stagingDir)
	})

	if filepath.Clean(mgr.stagingDir) == filepath.Clean(predictable) {
		t.Fatalf("expected predictable %q to be replaced with randomized private temp dir, got %q", predictable, mgr.stagingDir)
	}
	fi, err := os.Lstat(mgr.stagingDir)
	if err != nil {
		t.Fatalf("Lstat(%s): %v", mgr.stagingDir, err)
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		t.Fatalf("expected real directory, got mode %v", fi.Mode())
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0700 permissions on staging dir, got %04o", fi.Mode().Perm())
	}
}

func TestFinding06_UploadSessionRejectsSymlinkDirPartMetaAndHardlinks(t *testing.T) {
	ctx := context.Background()
	fileSvc, mem := newTestUploadFileService(t)

	secretDir := t.TempDir()
	secretPath := filepath.Join(secretDir, "go-share.env")
	secretContent := []byte("STORAGE_MASTER_KEY=super-secret-master-key-do-not-steal")
	if err := os.WriteFile(secretPath, secretContent, 0o600); err != nil {
		t.Fatalf("write secret file: %v", err)
	}

	// 1. Symlinked staging directory MUST be rejected.
	realTarget := t.TempDir()
	symlinkDir := filepath.Join(t.TempDir(), "staging-link")
	if err := os.Symlink(realTarget, symlinkDir); err == nil {
		if _, err := NewUploadSessionManager(symlinkDir, fileSvc, 10<<20, time.Hour); err == nil {
			t.Fatal("SECURITY FAILURE: symlink staging directory was accepted")
		}
	}

	// 2. Planted symlink .part + crafted .meta.json before startup MUST NOT be recovered or read.
	stageDir := filepath.Join(t.TempDir(), "private-staging")
	if err := os.MkdirAll(stageDir, 0o700); err != nil {
		t.Fatalf("mkdir stageDir: %v", err)
	}
	plantedID := "11111111-1111-4111-8111-111111111111"
	ownerID := "22222222-2222-4222-8222-222222222222"
	now := time.Now().UTC()
	metaBytes, _ := json.Marshal(UploadSession{
		ID:             plantedID,
		OwnerID:        ownerID,
		FileName:       "stolen.env",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      int64(len(secretContent)),
		Offset:         int64(len(secretContent)),
		CreatedAt:      now,
		ExpiresAt:      now.Add(time.Hour),
	})
	if err := os.WriteFile(filepath.Join(stageDir, plantedID+".meta.json"), metaBytes, 0o600); err != nil {
		t.Fatalf("write planted meta: %v", err)
	}
	if err := os.Symlink(secretPath, filepath.Join(stageDir, plantedID+".part")); err != nil {
		t.Fatalf("symlink planted .part: %v", err)
	}

	mgr, err := NewUploadSessionManager(stageDir, fileSvc, 10<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	t.Cleanup(func() {
		if mgr.root != nil {
			_ = mgr.root.Close()
		}
	})

	if _, err := mgr.Status(ctx, ownerID, plantedID); err == nil {
		t.Fatal("SECURITY FAILURE: recovered upload session backed by symlink .part")
	}
	if _, err := mgr.Complete(ctx, ownerID, plantedID, ""); err == nil {
		t.Fatal("SECURITY FAILURE: completed upload session backed by symlink .part")
	}

	// 3. Mid-session swap of .part to symlink or hardlink before Complete MUST be rejected.
	sess, err := mgr.Create(ctx, ownerID, CreateUploadRequest{
		FileName:       "legit.txt",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      int64(len(secretContent)),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	// Pre-plant a predictable <meta>.tmp symlink to ensure saveMetaLocked ignores predictable .tmp paths.
	canaryPath := filepath.Join(secretDir, "canary.txt")
	_ = os.WriteFile(canaryPath, []byte("untouched"), 0o600)
	_ = os.Symlink(canaryPath, filepath.Join(stageDir, sess.ID+".meta.json.tmp"))

	if _, err := mgr.AppendChunk(ctx, ownerID, sess.ID, 0, bytes.NewReader(bytes.Repeat([]byte("A"), len(secretContent)))); err != nil {
		t.Fatalf("AppendChunk: %v", err)
	}
	gotCanary, _ := os.ReadFile(canaryPath)
	if string(gotCanary) != "untouched" {
		t.Fatalf("predictable .meta.json.tmp symlink clobbered canary file: %q", gotCanary)
	}
	_ = os.Remove(filepath.Join(stageDir, sess.ID+".meta.json.tmp"))

	// Swap <id>.part with a symlink to secretPath mid-session!
	partPath := filepath.Join(stageDir, sess.ID+".part")
	_ = os.Remove(partPath)
	if err := os.Symlink(secretPath, partPath); err != nil {
		t.Fatalf("mid-session symlink swap: %v", err)
	}
	if _, err := mgr.Complete(ctx, ownerID, sess.ID, ""); err == nil {
		t.Fatal("SECURITY FAILURE: Complete() followed mid-session symlink .part into vault")
	}

	// Swap <id>.part with a hardlink (if on same filesystem) and verify Nlink > 1 is also rejected!
	_ = os.Remove(partPath)
	sameFS := filepath.Join(stageDir, "outside-hardlink-source")
	if err := os.WriteFile(sameFS, secretContent, 0o600); err == nil {
		if linkErr := os.Link(sameFS, partPath); linkErr == nil {
			if _, err := mgr.Complete(ctx, ownerID, sess.ID, ""); err == nil {
				t.Fatal("SECURITY FAILURE: Complete() accepted multi-hardlinked .part file")
			}
		}
		_ = os.Remove(sameFS)
	}

	// Verify attacker vault contains ZERO files.
	allFiles, err := mem.Files().ListAll(ctx)
	if err != nil {
		t.Fatalf("ListAll: %v", err)
	}
	if len(allFiles) != 0 {
		t.Fatalf("expected 0 files in vault after blocked symlink/hardlink attacks, got %d", len(allFiles))
	}

	// 4. Legitimate end-to-end resumable upload + crash recovery still succeeds cleanly.
	cleanDir := filepath.Join(t.TempDir(), "clean-staging")
	mgr1, err := NewUploadSessionManager(cleanDir, fileSvc, 10<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager clean: %v", err)
	}
	payload := []byte("resumable-chunk-1|resumable-chunk-2")
	s1, err := mgr1.Create(ctx, ownerID, CreateUploadRequest{
		FileName:       "notes.txt",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      int64(len(payload)),
	})
	if err != nil {
		t.Fatalf("Create clean: %v", err)
	}
	if _, err := mgr1.AppendChunk(ctx, ownerID, s1.ID, 0, bytes.NewReader(payload[:18])); err != nil {
		t.Fatalf("AppendChunk 1: %v", err)
	}
	_ = mgr1.root.Close()

	// Re-open manager on cleanDir to verify crash recovery of legitimate regular files.
	mgr2, err := NewUploadSessionManager(cleanDir, fileSvc, 10<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager reopen: %v", err)
	}
	defer mgr2.root.Close()

	st, err := mgr2.Status(ctx, ownerID, s1.ID)
	if err != nil || st.Offset != 18 {
		t.Fatalf("expected recovered offset 18, got st=%+v err=%v", st, err)
	}
	if _, err := mgr2.AppendChunk(ctx, ownerID, s1.ID, 18, bytes.NewReader(payload[18:])); err != nil {
		t.Fatalf("AppendChunk 2: %v", err)
	}
	uploaded, err := mgr2.Complete(ctx, ownerID, s1.ID, "")
	if err != nil {
		t.Fatalf("Complete clean: %v", err)
	}
	dl, err := fileSvc.Download(ctx, ownerID, uploaded.ID, "")
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	gotBytes, _ := io.ReadAll(dl.Reader)
	_ = dl.Reader.Close()
	if !bytes.Equal(gotBytes, payload) {
		t.Fatalf("downloaded payload mismatch: got %q want %q", gotBytes, payload)
	}
	entries, _ := os.ReadDir(cleanDir)
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") {
			t.Fatalf("unexpected leftover temp file %s", e.Name())
		}
	}
}
