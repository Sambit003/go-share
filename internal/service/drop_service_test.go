package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/storage"
)

func TestDropServiceZeroUnlimitedAndNegativeDefault(t *testing.T) {
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x11}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)

	// 1. maxUploadBytes=0 means unlimited (must NOT coerce back to 100 MiB).
	unlimitedSvc := NewDropService(fileSvc, 0)
	sess, err := unlimitedSvc.Create(context.Background(), "owner-1", CreateDropSessionInput{})
	if err != nil {
		t.Fatalf("Create unlimited drop session: %v", err)
	}
	if sess.MaxBytes != 0 {
		t.Fatalf("expected MaxBytes=0 (unlimited), got %d", sess.MaxBytes)
	}
	uploaded, err := unlimitedSvc.UploadByPIN(context.Background(), "192.168.1.5", sess.PIN, "big.bin", "application/octet-stream", bytes.NewReader([]byte("unlimited-drop-payload")))
	if err != nil {
		t.Fatalf("UploadByPIN on unlimited session failed: %v", err)
	}
	if uploaded.Size != int64(len("unlimited-drop-payload")) {
		t.Fatalf("unexpected uploaded size: %d", uploaded.Size)
	}

	// 2. Caller-provided explicit MaxBytes on unlimited service still applies per-session cap.
	cappedSess, err := unlimitedSvc.Create(context.Background(), "owner-1", CreateDropSessionInput{MaxBytes: 5})
	if err != nil {
		t.Fatalf("Create capped session: %v", err)
	}
	if cappedSess.MaxBytes != 5 {
		t.Fatalf("expected explicit MaxBytes=5, got %d", cappedSess.MaxBytes)
	}
	if _, err := unlimitedSvc.UploadByPIN(context.Background(), "192.168.1.5", cappedSess.PIN, "over.bin", "application/octet-stream", bytes.NewReader([]byte("0123456789"))); !errors.Is(err, domain.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge exceeding per-session MaxBytes=5, got %v", err)
	}

	// 3. Negative maxUploadBytes defaults to 10 GiB.
	negSvc := NewDropService(fileSvc, -5)
	negSess, err := negSvc.Create(context.Background(), "owner-1", CreateDropSessionInput{})
	if err != nil {
		t.Fatalf("Create default session: %v", err)
	}
	if negSess.MaxBytes != 10<<30 {
		t.Fatalf("expected negative fallback MaxBytes=10GiB (%d), got %d", int64(10<<30), negSess.MaxBytes)
	}
}

func TestFileServiceManagedEncryptionDisabledActionableError(t *testing.T) {
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, err := crypto.NewEnvelopeCipher(nil, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)

	_, err = fileSvc.Upload(context.Background(), UploadInput{
		OwnerID:        "owner-1",
		FileName:       "doc.txt",
		EncryptionMode: domain.EncryptionManaged,
		Content:        bytes.NewReader([]byte("hello")),
	})
	if !errors.Is(err, domain.ErrEncryptionDisabled) {
		t.Fatalf("expected errors.Is(err, ErrEncryptionDisabled), got %v", err)
	}
	if !strings.Contains(err.Error(), "go-share init") || !strings.Contains(err.Error(), "STORAGE_MASTER_KEY") {
		t.Fatalf("expected actionable error mentioning go-share init and STORAGE_MASTER_KEY, got %q", err.Error())
	}
}

func TestDropServiceAuthorizePINPreFlightAndLockout(t *testing.T) {
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x12}, 32), 1000)
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	dropSvc := NewDropService(fileSvc, 1024)

	sess, err := dropSvc.Create(context.Background(), "owner-1", CreateDropSessionInput{MaxFiles: 1, MaxBytes: 512})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// Wrong PIN rejected before any upload body is read.
	if _, err := dropSvc.AuthorizePIN("192.168.1.9", "000000"); !errors.Is(err, domain.ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase for wrong PIN, got %v", err)
	}

	// Valid PIN returns exact remaining byte budget.
	rem, err := dropSvc.AuthorizePIN("192.168.1.9", sess.PIN)
	if err != nil || rem != 512 {
		t.Fatalf("expected remainingBytes=512, got rem=%d err=%v", rem, err)
	}

	// After 1 upload reaching MaxFiles=1, pre-flight rejects immediately with ErrDownloadLimitReached.
	if _, err := dropSvc.UploadByPIN(context.Background(), "192.168.1.9", sess.PIN, "ok.txt", "text/plain", bytes.NewReader([]byte("hello"))); err != nil {
		t.Fatalf("UploadByPIN: %v", err)
	}
	if _, err := dropSvc.AuthorizePIN("192.168.1.9", sess.PIN); !errors.Is(err, domain.ErrDownloadLimitReached) {
		t.Fatalf("expected ErrDownloadLimitReached after MaxFiles reached, got %v", err)
	}
}

type blockingChunkReader struct {
	started chan struct{}
	release chan struct{}
	data    []byte
	sent    bool
}

func (b *blockingChunkReader) Read(p []byte) (int, error) {
	if b.sent {
		return 0, io.EOF
	}
	select {
	case <-b.started:
	default:
		close(b.started)
	}
	<-b.release
	n := copy(p, b.data)
	b.sent = true
	return n, nil
}

func TestUploadSessionAppendChunkNonBlockingAcrossUsersAndSameSessionConflict(t *testing.T) {
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x13}, 32), 1000)
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	mgr, err := NewUploadSessionManager(t.TempDir(), fileSvc, 10<<20, time.Hour)
	if err != nil {
		t.Fatalf("NewUploadSessionManager: %v", err)
	}

	ctx := context.Background()
	sessA, err := mgr.Create(ctx, "user-A", CreateUploadRequest{
		FileName:       "slow-a.bin",
		ContentType:    "application/octet-stream",
		EncryptionMode: domain.EncryptionManaged,
		TotalSize:      5,
	})
	if err != nil {
		t.Fatalf("Create A: %v", err)
	}

	blockR := &blockingChunkReader{
		started: make(chan struct{}),
		release: make(chan struct{}),
		data:    []byte("hello"),
	}
	errCh := make(chan error, 1)
	go func() {
		_, aErr := mgr.AppendChunk(ctx, "user-A", sessA.ID, 0, blockR)
		errCh <- aErr
	}()

	// Wait until user A is actively inside io.Copy with m.mu unlocked.
	select {
	case <-blockR.started:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for user A AppendChunk to enter io.Copy")
	}

	// 1. Concurrent second AppendChunk / Complete / Abort on the SAME session must fail immediately with ErrConflict.
	if _, err := mgr.AppendChunk(ctx, "user-A", sessA.ID, 0, bytes.NewReader([]byte("x"))); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for concurrent AppendChunk on same session, got %v", err)
	}
	if _, err := mgr.Complete(ctx, "user-A", sessA.ID, ""); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for Complete while AppendChunk in flight, got %v", err)
	}
	if err := mgr.Abort(ctx, "user-A", sessA.ID); !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict for Abort while AppendChunk in flight, got %v", err)
	}

	// 2. Another user (user B) MUST NOT be blocked while user A is stalled in io.Copy.
	userBDone := make(chan error, 1)
	go func() {
		sessB, err := mgr.Create(ctx, "user-B", CreateUploadRequest{
			FileName:       "fast-b.bin",
			ContentType:    "application/octet-stream",
			EncryptionMode: domain.EncryptionManaged,
			TotalSize:      4,
		})
		if err != nil {
			userBDone <- err
			return
		}
		if _, err := mgr.Status(ctx, "user-B", sessB.ID); err != nil {
			userBDone <- err
			return
		}
		if _, err := mgr.AppendChunk(ctx, "user-B", sessB.ID, 0, bytes.NewReader([]byte("fast"))); err != nil {
			userBDone <- err
			return
		}
		if _, err := mgr.Complete(ctx, "user-B", sessB.ID, ""); err != nil {
			userBDone <- err
			return
		}
		if _, err := mgr.SweepExpired(ctx); err != nil {
			userBDone <- err
			return
		}
		userBDone <- nil
	}()

	select {
	case bErr := <-userBDone:
		if bErr != nil {
			t.Fatalf("user B operations failed while user A was stalled: %v", bErr)
		}
	case <-time.After(1 * time.Second):
		close(blockR.release)
		t.Fatal("user B was blocked by user A's stalled AppendChunk (global mutex still held during io.Copy!)")
	}

	// 3. Release user A and verify user A finishes and commits cleanly.
	close(blockR.release)
	if aErr := <-errCh; aErr != nil {
		t.Fatalf("user A AppendChunk failed after release: %v", aErr)
	}
	if _, err := mgr.Complete(ctx, "user-A", sessA.ID, ""); err != nil {
		t.Fatalf("user A Complete failed: %v", err)
	}
}
