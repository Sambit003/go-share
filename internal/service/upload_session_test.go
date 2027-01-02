package service

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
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

type failingTailReader struct {
	data []byte
	pos  int
	err  error
}

func (r *failingTailReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, r.err
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}

func TestUploadSessionLiveSinglePassManagedAndNone(t *testing.T) {
	ctx := context.Background()
	mem := memory.NewStore()
	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	env, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x5A}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), localStore, env)

	stageDir := filepath.Join(t.TempDir(), "live-staging")
	mgr, err := NewUploadSessionManager(stageDir, fileSvc, 32<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	t.Cleanup(func() {
		if mgr.root != nil {
			_ = mgr.root.Close()
		}
	})

	ownerID := "33333333-3333-4333-8333-333333333333"
	payload := make([]byte, (2<<20)+(384<<10)+19) // ~2.375 MiB (> 1 MiB threshold)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}
	sum256 := sha256.Sum256(payload)
	want256 := hex.EncodeToString(sum256[:])
	sum384 := sha512.Sum384(payload)
	want384 := hex.EncodeToString(sum384[:])

	for _, mode := range []domain.EncryptionMode{domain.EncryptionManaged, domain.EncryptionNone} {
		t.Run(string(mode), func(t *testing.T) {
			sess, err := mgr.Create(ctx, ownerID, CreateUploadRequest{
				FileName:       "big-" + string(mode) + ".bin",
				ContentType:    "application/octet-stream",
				EncryptionMode: mode,
				TotalSize:      int64(len(payload)),
			})
			if err != nil {
				t.Fatalf("Create: %v", err)
			}

			// Chunk 1: 1 MiB
			cut1 := 1 << 20
			st, err := mgr.AppendChunk(ctx, ownerID, sess.ID, 0, bytes.NewReader(payload[:cut1]))
			if err != nil || st.Offset != int64(cut1) {
				t.Fatalf("AppendChunk 1: st=%+v err=%v", st, err)
			}

			// Chunk 2: simulate mid-chunk disconnect after 512 KiB -> resume via Status()
			cut2 := cut1 + (512 << 10)
			if _, err := mgr.AppendChunk(ctx, ownerID, sess.ID, int64(cut1), &failingTailReader{
				data: payload[cut1:cut2],
				err:  errors.New("simulated network drop"),
			}); err == nil {
				t.Fatal("expected error from simulated network drop")
			}
			st, err = mgr.Status(ctx, ownerID, sess.ID)
			if err != nil || st.Offset != int64(cut2) {
				t.Fatalf("expected resumed offset %d after mid-chunk drop, got st=%+v err=%v", cut2, st, err)
			}

			// Chunk 3: remainder to EOF
			st, err = mgr.AppendChunk(ctx, ownerID, sess.ID, int64(cut2), bytes.NewReader(payload[cut2:]))
			if err != nil || st.Offset != int64(len(payload)) {
				t.Fatalf("AppendChunk 3: st=%+v err=%v", st, err)
			}

			uploaded, err := mgr.Complete(ctx, ownerID, sess.ID, "")
			if err != nil {
				t.Fatalf("Complete: %v", err)
			}
			if uploaded.Size != int64(len(payload)) || uploaded.SHA256 != want256 || uploaded.SHA384 != want384 {
				t.Fatalf("metadata mismatch: size=%d sha256=%s sha384=%s", uploaded.Size, uploaded.SHA256, uploaded.SHA384)
			}

			if mode == domain.EncryptionManaged {
				rawBlob, err := os.ReadFile(filepath.Join(storageDir, ownerID, uploaded.ID))
				if err != nil {
					t.Fatalf("read stored blob: %v", err)
				}
				if !bytes.HasPrefix(rawBlob, []byte{'G', 'S', 'H', 'R', 0x02}) {
					t.Fatal("expected GSHR v2 header on live-streamed managed blob")
				}
			}

			// Verify both DownloadSequential (NewDecryptReader) and Download (NewDecryptReadSeeker + Range seek)
			dlSeq, err := fileSvc.DownloadSequential(ctx, ownerID, uploaded.ID, "")
			if err != nil {
				t.Fatalf("DownloadSequential: %v", err)
			}
			gotSeq, err := io.ReadAll(dlSeq.Reader)
			_ = dlSeq.Reader.Close()
			if err != nil || !bytes.Equal(gotSeq, payload) {
				t.Fatalf("DownloadSequential mismatch: err=%v len=%d", err, len(gotSeq))
			}

			dlSeek, err := fileSvc.Download(ctx, ownerID, uploaded.ID, "")
			if err != nil {
				t.Fatalf("Download: %v", err)
			}
			rs := dlSeek.Reader.(io.ReadSeeker)
			const seekOff = (1 << 20) + 12345
			if _, err := rs.Seek(seekOff, io.SeekStart); err != nil {
				t.Fatalf("Seek: %v", err)
			}
			gotTail, err := io.ReadAll(dlSeek.Reader)
			_ = dlSeek.Reader.Close()
			if err != nil || !bytes.Equal(gotTail, payload[seekOff:]) {
				t.Fatalf("Download seek mismatch: err=%v len=%d", err, len(gotTail))
			}
		})
	}

	// Verify overflow (> TotalSize) returns ErrTooLarge and Abort/SweepExpired clean up temp files.
	overSess, err := mgr.Create(ctx, ownerID, CreateUploadRequest{
		FileName:       "overflow.bin",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      crypto.HighThroughputChunkSize,
	})
	if err != nil {
		t.Fatalf("Create overflow: %v", err)
	}
	if _, err := mgr.AppendChunk(ctx, ownerID, overSess.ID, 0, bytes.NewReader(make([]byte, crypto.HighThroughputChunkSize+16))); !errors.Is(err, domain.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge on live-stream overflow, got %v", err)
	}
	if err := mgr.Abort(ctx, ownerID, overSess.ID); err != nil {
		t.Fatalf("Abort after overflow: %v", err)
	}

	abortSess, err := mgr.Create(ctx, ownerID, CreateUploadRequest{
		FileName:       "abort.bin",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      2 << 20,
	})
	if err != nil {
		t.Fatalf("Create abort: %v", err)
	}
	if _, err := mgr.AppendChunk(ctx, ownerID, abortSess.ID, 0, bytes.NewReader(make([]byte, 512<<10))); err != nil {
		t.Fatalf("AppendChunk abort: %v", err)
	}
	if err := mgr.Abort(ctx, ownerID, abortSess.ID); err != nil {
		t.Fatalf("Abort: %v", err)
	}

	// Verify zero leftover .upload-*.tmp files under storageDir/<ownerID>
	ownerEntries, _ := os.ReadDir(filepath.Join(storageDir, ownerID))
	for _, e := range ownerEntries {
		if strings.HasSuffix(e.Name(), ".tmp") {
			t.Fatalf("leftover temp object file %s after live-stream abort/complete", e.Name())
		}
	}
}

func TestH1_UnexpectedEOFRejectedInUploadAndAppendChunk(t *testing.T) {
	ctx := context.Background()
	mem := memory.NewStore()
	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	env, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x6B}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), localStore, env)

	stageDir := filepath.Join(t.TempDir(), "h1-staging")
	mgr, err := NewUploadSessionManager(stageDir, fileSvc, 32<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	t.Cleanup(func() {
		if mgr.root != nil {
			_ = mgr.root.Close()
		}
	})

	ownerID := "44444444-4444-4444-8444-444444444444"
	const truncatedLen = (1 << 20) + (512 << 10) // 1.5 MiB
	payload := make([]byte, truncatedLen)
	if _, err := rand.Read(payload); err != nil {
		t.Fatalf("rand.Read: %v", err)
	}

	assertZeroCommittedFiles := func(step string) {
		t.Helper()
		files, err := mem.Files().ListAll(ctx)
		if err != nil {
			t.Fatalf("%s ListAll: %v", step, err)
		}
		if len(files) != 0 {
			t.Fatalf("SECURITY FAILURE (%s): expected 0 committed files, got %d", step, len(files))
		}
		entries, _ := os.ReadDir(filepath.Join(storageDir, ownerID))
		for _, e := range entries {
			if !strings.HasSuffix(e.Name(), ".tmp") {
				t.Fatalf("SECURITY FAILURE (%s): unexpected committed blob %s on disk", step, e.Name())
			}
		}
	}

	// 1. FileService.Upload (both EncryptionNone and EncryptionManaged) with 1.5 MiB + io.ErrUnexpectedEOF
	for _, mode := range []domain.EncryptionMode{domain.EncryptionNone, domain.EncryptionManaged} {
		_, upErr := fileSvc.Upload(ctx, UploadInput{
			OwnerID:        ownerID,
			FileName:       "truncated-" + string(mode) + ".bin",
			EncryptionMode: mode,
			Content:        &failingTailReader{data: payload, err: io.ErrUnexpectedEOF},
		})
		if !errors.Is(upErr, io.ErrUnexpectedEOF) {
			t.Fatalf("FileService.Upload(%s) expected io.ErrUnexpectedEOF, got %v", mode, upErr)
		}
		assertZeroCommittedFiles("FileService.Upload/" + string(mode))
		entries, _ := os.ReadDir(filepath.Join(storageDir, ownerID))
		if len(entries) != 0 {
			t.Fatalf("FileService.Upload(%s) left %d temp files in storageDir", mode, len(entries))
		}
	}

	// 2. UploadSessionManager.AppendChunk (live-stream managed & none, plus staged passphrase) with 1.5 MiB + io.ErrUnexpectedEOF
	for _, mode := range []domain.EncryptionMode{domain.EncryptionManaged, domain.EncryptionNone, domain.EncryptionPassphrase} {
		sess, err := mgr.Create(ctx, ownerID, CreateUploadRequest{
			FileName:       "patch-trunc-" + string(mode) + ".bin",
			EncryptionMode: mode,
			TotalSize:      3 << 20, // 3 MiB expected, severed at 1.5 MiB
		})
		if err != nil {
			t.Fatalf("Create(%s): %v", mode, err)
		}
		_, appErr := mgr.AppendChunk(ctx, ownerID, sess.ID, 0, &failingTailReader{
			data: payload,
			err:  io.ErrUnexpectedEOF,
		})
		if !errors.Is(appErr, io.ErrUnexpectedEOF) {
			t.Fatalf("AppendChunk(%s, 3MiB) expected io.ErrUnexpectedEOF, got %v", mode, appErr)
		}
		if _, compErr := mgr.Complete(ctx, ownerID, sess.ID, "StrongPassphrase123!"); compErr == nil {
			t.Fatalf("SECURITY FAILURE: Complete(%s) succeeded after truncated AppendChunk", mode)
		}
		if err := mgr.Abort(ctx, ownerID, sess.ID); err != nil {
			t.Fatalf("Abort(%s): %v", mode, err)
		}
		assertZeroCommittedFiles("AppendChunk-3MiB/" + string(mode))

		// Also test severed chunked stream right at TotalSize (1.5 MiB data + io.ErrUnexpectedEOF before clean EOF).
		exactSess, err := mgr.Create(ctx, ownerID, CreateUploadRequest{
			FileName:       "exact-trunc-" + string(mode) + ".bin",
			EncryptionMode: mode,
			TotalSize:      truncatedLen,
		})
		if err != nil {
			t.Fatalf("Create exact(%s): %v", mode, err)
		}
		_, exactErr := mgr.AppendChunk(ctx, ownerID, exactSess.ID, 0, &failingTailReader{
			data: payload,
			err:  io.ErrUnexpectedEOF,
		})
		if !errors.Is(exactErr, io.ErrUnexpectedEOF) {
			t.Fatalf("AppendChunk(%s, exact TotalSize) expected io.ErrUnexpectedEOF, got %v", mode, exactErr)
		}
		if _, compErr := mgr.Complete(ctx, ownerID, exactSess.ID, "StrongPassphrase123!"); compErr == nil {
			t.Fatalf("SECURITY FAILURE: Complete(%s, exact TotalSize) succeeded on stream ending with ErrUnexpectedEOF", mode)
		}
		if err := mgr.Abort(ctx, ownerID, exactSess.ID); err != nil {
			t.Fatalf("Abort exact(%s): %v", mode, err)
		}
		assertZeroCommittedFiles("AppendChunk-Exact/" + string(mode))
	}

	entries, _ := os.ReadDir(filepath.Join(storageDir, ownerID))
	if len(entries) != 0 {
		t.Fatalf("expected 0 files/temps in storageDir after aborted truncated sessions, got %d", len(entries))
	}
}

func TestH2_FileCopyPoolScrubAndDownloadCloseForwardsToInnerDecryptor(t *testing.T) {
	bp := getFileCopyBuf()
	full := (*bp)[:cap(*bp)]
	for i := range full {
		full[i] = 0x7E
	}
	*bp = (*bp)[:33]
	putFileCopyBuf(bp)
	for i, b := range full {
		if b != 0 {
			t.Fatalf("putFileCopyBuf failed to zero byte %d (got 0x%02x)", i, b)
		}
	}

	ctx := context.Background()
	fileSvc, _ := newTestUploadFileService(t)
	ownerID := "55555555-5555-4555-8555-555555555555"
	secret := "ZeroKnowledgePass123!"
	plain := bytes.Repeat([]byte("CONFIDENTIAL-VAULT-BLOCK-DATA!!"), 4096) // 124 KiB

	uploaded, err := fileSvc.Upload(ctx, UploadInput{
		OwnerID:        ownerID,
		FileName:       "secret.bin",
		EncryptionMode: domain.EncryptionPassphrase,
		Passphrase:     secret,
		Content:        bytes.NewReader(plain),
	})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}

	// Sequential stream (readCloserWrap -> decryptStreamReader): early Close invokes inner Close.
	seqRes, err := fileSvc.DownloadSequential(ctx, ownerID, uploaded.ID, secret)
	if err != nil {
		t.Fatalf("DownloadSequential: %v", err)
	}
	buf := make([]byte, 32)
	if _, err := io.ReadFull(seqRes.Reader, buf); err != nil {
		t.Fatalf("DownloadSequential partial Read: %v", err)
	}
	if err := seqRes.Reader.Close(); err != nil {
		t.Fatalf("DownloadSequential Close: %v", err)
	}
	if _, err := seqRes.Reader.Read(buf); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe from closed decryptStreamReader, got %v", err)
	}

	// Seekable stream (readSeekCloserWrap -> decryptReadSeeker): early Close invokes inner Close.
	seekRes, err := fileSvc.Download(ctx, ownerID, uploaded.ID, secret)
	if err != nil {
		t.Fatalf("Download: %v", err)
	}
	if _, err := io.ReadFull(seekRes.Reader, buf); err != nil {
		t.Fatalf("Download partial Read: %v", err)
	}
	if err := seekRes.Reader.Close(); err != nil {
		t.Fatalf("Download Close: %v", err)
	}
	if _, err := seekRes.Reader.Read(buf); !errors.Is(err, io.ErrClosedPipe) {
		t.Fatalf("expected io.ErrClosedPipe from closed decryptReadSeeker, got %v", err)
	}
}

func TestL1_CompleteCleansUpZombieSessionOnFinalizeNewFileError(t *testing.T) {
	ctx := context.Background()
	mem := memory.NewStore()
	storageDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	env, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x3C}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), localStore, env)
	fileSvc.SetQuotas(3<<20, 0) // 3 MiB per-user quota

	stageDir := filepath.Join(t.TempDir(), "l1-staging")
	mgr, err := NewUploadSessionManager(stageDir, fileSvc, 32<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}
	t.Cleanup(func() {
		if mgr.root != nil {
			_ = mgr.root.Close()
		}
	})

	ownerID := "66666666-6666-4666-8666-666666666666"
	twoMiB := bytes.Repeat([]byte("Q"), 2<<20)

	// 1. Start a 2 MiB live-stream session while 0 / 3 MiB quota is used, and stream all 2 MiB.
	sess, err := mgr.Create(ctx, ownerID, CreateUploadRequest{
		FileName:       "live-quota-race.bin",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      int64(len(twoMiB)),
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if _, err := mgr.AppendChunk(ctx, ownerID, sess.ID, 0, bytes.NewReader(twoMiB)); err != nil {
		t.Fatalf("AppendChunk: %v", err)
	}

	// 2. Concurrent upload consumes 2 MiB of the 3 MiB quota before Complete() runs.
	otherFile, err := fileSvc.Upload(ctx, UploadInput{
		OwnerID:        ownerID,
		FileName:       "concurrent.bin",
		EncryptionMode: domain.EncryptionManaged,
		Content:        bytes.NewReader(twoMiB),
	})
	if err != nil {
		t.Fatalf("concurrent Upload: %v", err)
	}

	// 3. Complete() commits temp blob then fails inside finalizeNewFile with ErrQuotaExceeded.
	if _, err := mgr.Complete(ctx, ownerID, sess.ID, ""); !errors.Is(err, domain.ErrQuotaExceeded) {
		t.Fatalf("expected ErrQuotaExceeded from Complete, got %v", err)
	}

	// 4. Session and metadata file MUST be cleaned up (zero zombie session in memory or on disk).
	if _, err := mgr.Status(ctx, ownerID, sess.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected zombie session to be removed (ErrNotFound), got %v", err)
	}
	stageEntries, err := os.ReadDir(stageDir)
	if err != nil {
		t.Fatalf("ReadDir(stageDir): %v", err)
	}
	if len(stageEntries) != 0 {
		t.Fatalf("expected 0 staging files after failed Complete, found %d", len(stageEntries))
	}

	// 5. Storage directory contains ONLY the concurrent valid upload (no leaked blob or .tmp).
	ownerBlobs, err := os.ReadDir(filepath.Join(storageDir, ownerID))
	if err != nil {
		t.Fatalf("ReadDir(storageDir/owner): %v", err)
	}
	if len(ownerBlobs) != 1 || ownerBlobs[0].Name() != otherFile.ID {
		t.Fatalf("unexpected blobs in storageDir: %+v (want only %s)", ownerBlobs, otherFile.ID)
	}
}
