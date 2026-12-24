package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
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

func TestDropServicePerIPLockoutIsolation(t *testing.T) {
	ctx := context.Background()
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x21}, 32), 1000)
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	dropSvc := NewDropService(fileSvc, 0)

	sessA, err := dropSvc.Create(ctx, "owner-A", CreateDropSessionInput{Description: "Alice Inbox"})
	if err != nil {
		t.Fatalf("Create A: %v", err)
	}
	sessB, err := dropSvc.Create(ctx, "owner-B", CreateDropSessionInput{Description: "Bob Inbox"})
	if err != nil {
		t.Fatalf("Create B: %v", err)
	}

	// Attacker at IP X makes DropLockoutFailedLimit wrong PIN guesses
	for i := 0; i < DropLockoutFailedLimit-1; i++ {
		if _, err := dropSvc.VerifyPIN("192.168.1.99", "000000"); !errors.Is(err, domain.ErrInvalidPassphrase) {
			t.Fatalf("guess %d expected ErrInvalidPassphrase, got %v", i, err)
		}
	}
	if _, err := dropSvc.VerifyPIN("192.168.1.99", "000000"); !errors.Is(err, ErrDropLockedOut) {
		t.Fatalf("expected ErrDropLockedOut for attacker IP on guess #%d, got %v", DropLockoutFailedLimit, err)
	}
	// Even with a valid PIN, the locked attacker IP remains locked out
	if _, err := dropSvc.VerifyPIN("192.168.1.99", sessA.PIN); !errors.Is(err, ErrDropLockedOut) {
		t.Fatalf("expected locked attacker IP to stay blocked, got %v", err)
	}

	// Legitimate clients at other IPs MUST NOT be locked out of User A's or User B's sessions!
	if _, err := dropSvc.VerifyPIN("192.168.1.10", sessA.PIN); err != nil {
		t.Fatalf("User A session was locked out by attacker IP: %v", err)
	}
	if _, err := dropSvc.VerifyPIN("192.168.1.20", sessB.PIN); err != nil {
		t.Fatalf("User B session was locked out by attacker IP: %v", err)
	}
	if _, err := dropSvc.UploadByPIN(ctx, "192.168.1.20", sessB.PIN, "photo.jpg", "image/jpeg", bytes.NewReader([]byte("jpg-data"))); err != nil {
		t.Fatalf("User B upload failed after unrelated IP lockout: %v", err)
	}
}

func TestDropServiceDefaultsVerifyPINDropTokenAutoFolderAndDropText(t *testing.T) {
	ctx := context.Background()
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x22}, 32), 1000)
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	dropSvc := NewDropService(fileSvc, 10<<20)
	now := time.Date(2026, 12, 24, 15, 30, 0, 0, time.UTC)
	dropSvc.SetClock(func() time.Time { return now })
	dropSvc.SetHostName("Studio-MacBook")

	// 1. Raised defaults & auto-folder with date when description omitted
	defaultSess, err := dropSvc.Create(ctx, "owner-1", CreateDropSessionInput{})
	if err != nil {
		t.Fatalf("Create default: %v", err)
	}
	if defaultSess.MaxFiles != DefaultDropMaxFiles || DefaultDropMaxFiles != 50 {
		t.Fatalf("expected DefaultDropMaxFiles=50, got %d", defaultSess.MaxFiles)
	}
	if gotTTL := defaultSess.ExpiresAt.Sub(now); gotTTL != DefaultDropTTL || DefaultDropTTL != 30*time.Minute {
		t.Fatalf("expected DefaultDropTTL=30m, got %v", gotTTL)
	}
	if defaultSess.FolderPath != "Quick Drop/2026-12-24" {
		t.Fatalf("expected auto date folder 'Quick Drop/2026-12-24', got %q", defaultSess.FolderPath)
	}

	// 2. Max TTL 24h & MaxFiles 500 allowed; above rejected
	labeledSess, err := dropSvc.Create(ctx, "owner-1", CreateDropSessionInput{
		TTLSeconds:  int64((24 * time.Hour).Seconds()),
		MaxFiles:    500,
		Description: "Client Assets",
	})
	if err != nil {
		t.Fatalf("Create 24h/500 session: %v", err)
	}
	if labeledSess.FolderPath != "Quick Drop/Client Assets" {
		t.Fatalf("expected labeled auto folder 'Quick Drop/Client Assets', got %q", labeledSess.FolderPath)
	}
	if _, err := dropSvc.Create(ctx, "owner-1", CreateDropSessionInput{TTLSeconds: int64((24*time.Hour + time.Second).Seconds())}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for TTL > 24h, got %v", err)
	}
	if _, err := dropSvc.Create(ctx, "owner-1", CreateDropSessionInput{MaxFiles: 501}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for MaxFiles > 500, got %v", err)
	}

	// 3. VerifyPIN returns metadata + scoped DropToken
	verifyRes, err := dropSvc.VerifyPIN("192.168.1.50", labeledSess.PIN)
	if err != nil {
		t.Fatalf("VerifyPIN: %v", err)
	}
	if verifyRes.SessionID != labeledSess.ID ||
		verifyRes.HostName != "Studio-MacBook" ||
		verifyRes.Description != "Client Assets" ||
		verifyRes.FolderPath != "Quick Drop/Client Assets" ||
		verifyRes.RemainingFiles != 500 ||
		verifyRes.RemainingBytes != 10<<20 ||
		verifyRes.DropToken == "" {
		t.Fatalf("unexpected VerifyPIN result: %+v", verifyRes)
	}

	// 4. ValidateDropToken validates token & optional PIN binding
	validated, err := dropSvc.ValidateDropToken(labeledSess.PIN, verifyRes.DropToken)
	if err != nil || validated.ID != labeledSess.ID || validated.PIN != "" {
		t.Fatalf("ValidateDropToken: sess=%+v err=%v", validated, err)
	}
	if _, err := dropSvc.ValidateDropToken("000000", verifyRes.DropToken); !errors.Is(err, domain.ErrInvalidPassphrase) {
		t.Fatalf("expected ErrInvalidPassphrase for mismatched PIN, got %v", err)
	}
	if _, err := dropSvc.ValidateDropToken(labeledSess.PIN, "forged-token"); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for forged DropToken, got %v", err)
	}

	// 5. Upload using DropToken + sender metadata + subfolder
	uploadedFile, updatedSess, err := dropSvc.UploadByPINWithMeta(
		ctx,
		"192.168.1.50",
		"", // no PIN needed when DropToken is supplied
		verifyRes.DropToken,
		"render.png",
		"image/png",
		bytes.NewReader([]byte("png-binary-payload")),
		DropUploadMeta{SenderName: "Maya", Note: "Final export", SubFolder: "v2/stills"},
	)
	if err != nil {
		t.Fatalf("UploadByPINWithMeta: %v", err)
	}
	if uploadedFile.FolderPath != "Quick Drop/Client Assets/v2/stills" {
		t.Fatalf("unexpected FolderPath: %q", uploadedFile.FolderPath)
	}
	if uploadedFile.EncryptionMode != domain.EncryptionManaged {
		t.Fatalf("expected EncryptionManaged, got %q", uploadedFile.EncryptionMode)
	}
	if updatedSess.Uploaded != 1 || len(updatedSess.ReceivedFiles) != 1 || updatedSess.ReceivedFiles[0].SenderName != "Maya" {
		t.Fatalf("unexpected ReceivedFiles after upload: %+v", updatedSess)
	}

	// 6. DropText stores encrypted UTF-8 .txt note in session folder & updates ReceivedFiles
	textFile, sessAfterText, err := dropSvc.DropText(
		ctx,
		"192.168.1.50",
		labeledSess.PIN,
		verifyRes.DropToken,
		"Alex Phone",
		"https://example.com/meeting-notes\nLine 2",
	)
	if err != nil {
		t.Fatalf("DropText: %v", err)
	}
	if !strings.HasSuffix(textFile.Name, ".txt") || textFile.ContentType != "text/plain; charset=utf-8" {
		t.Fatalf("unexpected text drop file metadata: %+v", textFile)
	}
	if textFile.FolderPath != "Quick Drop/Client Assets" {
		t.Fatalf("unexpected text drop FolderPath: %q", textFile.FolderPath)
	}
	if textFile.EncryptionMode != domain.EncryptionManaged {
		t.Fatalf("expected encrypted text drop, got %q", textFile.EncryptionMode)
	}
	if sessAfterText.Uploaded != 2 || len(sessAfterText.ReceivedFiles) != 2 || sessAfterText.ReceivedFiles[1].SenderName != "Alex Phone" {
		t.Fatalf("unexpected ReceivedFiles after DropText: %+v", sessAfterText.ReceivedFiles)
	}

	// Empty text rejected
	if _, _, err := dropSvc.DropText(ctx, "192.168.1.50", labeledSess.PIN, verifyRes.DropToken, "Alex", "   "); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for empty DropText, got %v", err)
	}

	// Verify decrypted content of DropText matches original UTF-8 text
	dl, err := fileSvc.Download(ctx, "owner-1", textFile.ID, "")
	if err != nil {
		t.Fatalf("Download text drop: %v", err)
	}
	gotText, _ := io.ReadAll(dl.Reader)
	_ = dl.Reader.Close()
	if string(gotText) != "https://example.com/meeting-notes\nLine 2" {
		t.Fatalf("decrypted DropText content mismatch: %q", string(gotText))
	}

	// ListByOwner exposes live ReceivedFiles feed
	sessions, err := dropSvc.ListByOwner(ctx, "owner-1")
	if err != nil {
		t.Fatalf("ListByOwner: %v", err)
	}
	foundLabeled := false
	for _, s := range sessions {
		if s.ID == labeledSess.ID {
			foundLabeled = true
			if len(s.ReceivedFiles) != 2 {
				t.Fatalf("ListByOwner expected 2 received files, got %d", len(s.ReceivedFiles))
			}
		}
	}
	if !foundLabeled {
		t.Fatal("labeled session missing from ListByOwner")
	}

	// Closing session invalidates its DropToken immediately
	if err := dropSvc.Close(ctx, "owner-1", labeledSess.ID); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if _, err := dropSvc.ValidateDropToken(labeledSess.PIN, verifyRes.DropToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected DropToken invalid after session Close, got %v", err)
	}
}

func TestDropServiceReservationQuotaBoundsOrphanCleanupAndSessionPINPruning(t *testing.T) {
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x33}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	dropSvc := NewDropService(fileSvc, 10<<20)

	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	dropSvc.SetClock(func() time.Time { return now })

	ctx := context.Background()
	sess, err := dropSvc.Create(ctx, "owner-1", CreateDropSessionInput{
		TTLSeconds: 600,
		MaxFiles:   2,
		MaxBytes:   100,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}

	// SessionPIN is owner-only.
	if pin, ok := dropSvc.SessionPIN("owner-1", sess.ID); !ok || pin != sess.PIN {
		t.Fatalf("expected owner SessionPIN=%q, got %q ok=%v", sess.PIN, pin, ok)
	}
	if _, ok := dropSvc.SessionPIN("other-user", sess.ID); ok {
		t.Fatal("other user must not be able to read owner SessionPIN")
	}

	vr, err := dropSvc.VerifyPIN("192.168.1.5", sess.PIN)
	if err != nil {
		t.Fatalf("VerifyPIN: %v", err)
	}

	// Concurrent reservations for 60 bytes each against MaxBytes=100: strictly 1 succeeds!
	const workers = 12
	var okCount atomic.Int32
	var winnersMu sync.Mutex
	var winnerResID string
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			_, resID, rErr := dropSvc.ReserveDropUpload(sess.PIN, vr.DropToken, 60, time.Minute)
			if rErr == nil {
				okCount.Add(1)
				winnersMu.Lock()
				winnerResID = resID
				winnersMu.Unlock()
			}
		}()
	}
	close(start)
	wg.Wait()
	if okCount.Load() != 1 {
		t.Fatalf("expected strictly 1 reservation of 60 bytes against MaxBytes=100, got %d", okCount.Load())
	}

	// ValidateReservedUpload succeeds for the active reservation even when remaining bytes < 60.
	if _, err := dropSvc.ValidateReservedUpload(sess.PIN, vr.DropToken, sess.ID, winnerResID); err != nil {
		t.Fatalf("ValidateReservedUpload failed: %v", err)
	}

	// Release frees the slot & bytes immediately.
	dropSvc.ReleaseDropUpload(sess.ID, winnerResID)
	_, resA, err := dropSvc.ReserveDropUpload(sess.PIN, vr.DropToken, 50, time.Minute)
	if err != nil {
		t.Fatalf("ReserveDropUpload after release: %v", err)
	}
	_, resB, err := dropSvc.ReserveDropUpload(sess.PIN, vr.DropToken, 50, time.Minute)
	if err != nil {
		t.Fatalf("second ReserveDropUpload filling 100 bytes: %v", err)
	}
	// Third reservation must be rejected (MaxFiles=2 and MaxBytes=100 both full).
	if _, _, err := dropSvc.ReserveDropUpload(sess.PIN, vr.DropToken, 1, time.Minute); !errors.Is(err, domain.ErrDownloadLimitReached) {
		t.Fatalf("expected ErrDownloadLimitReached when MaxFiles slots reserved, got %v", err)
	}
	_ = resA

	// Upload a file into FileService, then expire the drop session mid-flight:
	// CommitReservedDropUpload must fail with ErrNotFound AND delete the orphaned file!
	orphan, err := fileSvc.Upload(ctx, UploadInput{
		OwnerID:        "owner-1",
		FileName:       "orphan.bin",
		ContentType:    "application/octet-stream",
		EncryptionMode: domain.EncryptionManaged,
		Content:        bytes.NewReader(bytes.Repeat([]byte("z"), 50)),
	})
	if err != nil {
		t.Fatalf("fileSvc.Upload orphan: %v", err)
	}
	now = now.Add(601 * time.Second) // expire drop session
	if _, err := dropSvc.CommitReservedDropUpload(sess.ID, resB, orphan, "Guest", ""); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound committing to expired drop session, got %v", err)
	}
	if _, err := fileSvc.GetMetadata(ctx, "owner-1", orphan.ID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected orphaned file deleted from vault, got err=%v", err)
	}
	// SessionPIN is auto-pruned once session expires.
	if _, ok := dropSvc.SessionPIN("owner-1", sess.ID); ok {
		t.Fatal("expected expired session PIN to be pruned")
	}
}
