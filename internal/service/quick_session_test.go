package service

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/storage"
)

func TestQuickSessionVerifyPINRateLimitTokenScopeAndStagedFiles(t *testing.T) {
	tmpDir := t.TempDir()
	stagedPath := filepath.Join(tmpDir, "welcome.txt")
	if err := os.WriteFile(stagedPath, []byte("hello from --quick-file"), 0o600); err != nil {
		t.Fatalf("write staged file: %v", err)
	}

	// Directories must be rejected from --quick-file staging.
	if _, err := NewQuickSessionService(QuickSessionConfig{StagedFiles: []string{tmpDir}}); err == nil {
		t.Fatal("expected directory to be rejected in StagedFiles")
	}

	svc, err := NewQuickSessionService(QuickSessionConfig{
		TTL:         30 * time.Minute,
		StagedFiles: []string{stagedPath},
	})
	if err != nil {
		t.Fatalf("NewQuickSessionService: %v", err)
	}

	now := time.Now().UTC()
	svc.SetClock(func() time.Time { return now })

	pin := svc.PIN()
	nonce := svc.Nonce()
	verifyCode := svc.VerificationCode()
	if !isSixDigits(pin) {
		t.Fatalf("expected 6-digit PIN, got %q", pin)
	}
	if len(nonce) < 40 {
		t.Fatalf("expected 256-bit URL-safe nonce, got %q", nonce)
	}
	if len(verifyCode) != 9 || verifyCode[4] != '-' {
		t.Fatalf("expected XXXX-XXXX visual verification code, got %q", verifyCode)
	}

	staged := svc.StagedFiles()
	if len(staged) != 1 || staged[0].Name != "welcome.txt" || staged[0].Size != int64(len("hello from --quick-file")) {
		t.Fatalf("unexpected staged files: %+v", staged)
	}
	if got, ok := svc.GetStagedFile(staged[0].ID); !ok || got.Path != stagedPath {
		t.Fatalf("GetStagedFile failed: got=%+v ok=%v", got, ok)
	}

	// Wrong PIN / wrong nonce fail and trigger per-IP rate limit on 6th attempt.
	for i := 1; i <= QuickPINMaxAttemptsPerMin; i++ {
		wrongPIN := "000000"
		if pin == "000000" {
			wrongPIN = "999999"
		}
		if _, err := svc.VerifyPIN("192.168.1.40", nonce, wrongPIN); !errors.Is(err, ErrQuickSessionInvalid) {
			t.Fatalf("attempt %d: expected ErrQuickSessionInvalid, got %v", i, err)
		}
	}
	if _, err := svc.VerifyPIN("192.168.1.40", nonce, pin); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("expected 6th attempt from rate-limited IP to return ErrRateLimited, got %v", err)
	}

	// Wrong nonce with valid PIN from clean IP fails.
	if _, err := svc.VerifyPIN("192.168.1.41", "wrong-nonce", pin); !errors.Is(err, ErrQuickSessionInvalid) {
		t.Fatalf("expected wrong nonce to fail with ErrQuickSessionInvalid, got %v", err)
	}

	// Valid PIN + nonce from clean IP issues scoped gsq_ token.
	tok, err := svc.VerifyPIN("192.168.1.42", nonce, pin)
	if err != nil {
		t.Fatalf("VerifyPIN valid: %v", err)
	}
	if !strings.HasPrefix(tok, QuickTokenPrefix) {
		t.Fatalf("expected scoped %q prefix on quick token, got %q", QuickTokenPrefix, tok)
	}
	if !svc.ValidateToken(tok) {
		t.Fatal("expected freshly issued quick token to validate")
	}

	// Tampered / random / JWT-shaped tokens must be rejected.
	if svc.ValidateToken(tok + "x") || svc.ValidateToken("eyJhbGciOiJIUzM4NCJ9.eyJzdWIiOiIxIn0.sig") || svc.ValidateToken("") {
		t.Fatal("forged or non-quick token unexpectedly validated")
	}

	// RevokeToken invalidates immediately.
	svc.RevokeToken(tok)
	if svc.ValidateToken(tok) {
		t.Fatal("revoked token should fail ValidateToken")
	}

	// Issue another token and advance clock past session TTL -> expired!
	tok2, err := svc.VerifyPIN("192.168.1.42", nonce, pin)
	if err != nil {
		t.Fatalf("VerifyPIN 2: %v", err)
	}
	now = svc.ExpiresAt().Add(time.Second)
	if svc.ValidateToken(tok2) {
		t.Fatal("expired session token must fail ValidateToken")
	}
	if _, err := svc.VerifyPIN("192.168.1.43", nonce, pin); !errors.Is(err, ErrQuickSessionExpired) {
		t.Fatalf("expected ErrQuickSessionExpired after TTL, got %v", err)
	}
}

func TestQuickSessionEncryptedInboxStoreReloadAndAdopt(t *testing.T) {
	storageDir := t.TempDir()
	store, err := storage.NewLocalStorage(storageDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	masterKey := bytes.Repeat([]byte{0x5A}, 32)
	envCipher, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)

	svc, err := NewQuickSessionService(QuickSessionConfig{
		Storage:     store,
		Envelope:    envCipher,
		FileService: fileSvc,
	})
	if err != nil {
		t.Fatalf("NewQuickSessionService: %v", err)
	}

	secretPayload := []byte("confidential-photo-and-notes-dropped-before-setup-wizard")
	item, err := svc.StoreQuickInboxFile(context.Background(), "vacation.txt", "text/plain", bytes.NewReader(secretPayload))
	if err != nil {
		t.Fatalf("StoreQuickInboxFile: %v", err)
	}
	if !item.Encrypted || item.Size != int64(len(secretPayload)) {
		t.Fatalf("unexpected inbox item: %+v", item)
	}

	// Verify on-disk blob uses GSHR v2 header and does NOT contain plaintext!
	rawDiskPath := filepath.Join(storageDir, filepath.FromSlash(item.StorageKey))
	rawBytes, err := os.ReadFile(rawDiskPath)
	if err != nil {
		t.Fatalf("read raw encrypted blob: %v", err)
	}
	if len(rawBytes) < 5 || string(rawBytes[:4]) != "GSHR" || rawBytes[4] != 2 {
		t.Fatalf("expected GSHR v2 magic header on quick-inbox blob, got %x", rawBytes[:min(8, len(rawBytes))])
	}
	if bytes.Contains(rawBytes, []byte("confidential-photo")) {
		t.Fatal("plaintext leaked into encrypted quick-inbox blob on disk")
	}

	// OpenQuickInboxFile decrypts cleanly.
	meta, rc, err := svc.OpenQuickInboxFile(context.Background(), item.ID)
	if err != nil {
		t.Fatalf("OpenQuickInboxFile: %v", err)
	}
	gotPlain, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(gotPlain, secretPayload) || meta.Name != "vacation.txt" {
		t.Fatalf("decrypted quick-inbox content mismatch: err=%v got=%q", err, string(gotPlain))
	}

	// Simulate server restart before Setup Wizard completes -> new service loads manifest!
	svcReloaded, err := NewQuickSessionService(QuickSessionConfig{
		Storage:     store,
		Envelope:    envCipher,
		FileService: fileSvc,
	})
	if err != nil {
		t.Fatalf("NewQuickSessionService reload: %v", err)
	}
	listed := svcReloaded.ListQuickInboxFiles()
	if len(listed) != 1 || listed[0].ID != item.ID {
		t.Fatalf("expected reloaded quick-inbox to preserve item, got %+v", listed)
	}

	// Setup Wizard creates first admin -> AdoptQuickInboxFiles moves files into "/Quick Drop".
	adopted, err := svcReloaded.AdoptQuickInboxFiles(context.Background(), "admin-1")
	if err != nil {
		t.Fatalf("AdoptQuickInboxFiles: %v", err)
	}
	if len(adopted) != 1 {
		t.Fatalf("expected 1 adopted file, got %d", len(adopted))
	}
	if adopted[0].OwnerID != "admin-1" || adopted[0].FolderPath != QuickDropDefaultFolder || adopted[0].Name != "vacation.txt" || adopted[0].EncryptionMode != domain.EncryptionManaged {
		t.Fatalf("unexpected adopted file metadata: %+v", adopted[0])
	}

	// Verify temporary quick-inbox blob and manifest were cleaned up.
	if len(svcReloaded.ListQuickInboxFiles()) != 0 {
		t.Fatalf("expected quick-inbox empty after adoption, got %+v", svcReloaded.ListQuickInboxFiles())
	}
	if _, err := store.Stat(context.Background(), item.StorageKey); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected temporary quick-inbox blob deleted, stat err=%v", err)
	}
	if _, err := store.Stat(context.Background(), QuickInboxManifestKey); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected quick-inbox manifest deleted, stat err=%v", err)
	}

	// Adopted file downloads cleanly from admin's vault with matching plaintext.
	dl, err := fileSvc.Download(context.Background(), "admin-1", adopted[0].ID, "")
	if err != nil {
		t.Fatalf("Download adopted file: %v", err)
	}
	dlPlain, err := io.ReadAll(dl.Reader)
	_ = dl.Reader.Close()
	if err != nil || !bytes.Equal(dlPlain, secretPayload) {
		t.Fatalf("downloaded adopted content mismatch: err=%v got=%q", err, string(dlPlain))
	}
}

func TestQuickSessionConcurrentRaceSafety(t *testing.T) {
	store, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	envCipher, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x7B}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := NewFileService(mem.Files(), mem.Shares(), store, envCipher)
	svc, err := NewQuickSessionService(QuickSessionConfig{
		Storage:     store,
		Envelope:    envCipher,
		FileService: fileSvc,
	})
	if err != nil {
		t.Fatalf("NewQuickSessionService: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			tok, err := svc.VerifyPIN("10.0.1.5", svc.Nonce(), svc.PIN())
			if err == nil {
				_ = svc.ValidateToken(tok)
			}
			_, _ = svc.StoreQuickInboxFile(context.Background(), "f.bin", "application/octet-stream", bytes.NewReader([]byte("abc")))
			_ = svc.ListQuickInboxFiles()
		}(i)
	}
	wg.Wait()

	// Concurrent AdoptQuickInboxFiles calls must adopt each file at most once.
	var adoptWG sync.WaitGroup
	var totalAdopted int
	var mu sync.Mutex
	for i := 0; i < 4; i++ {
		adoptWG.Add(1)
		go func() {
			defer adoptWG.Done()
			res, err := svc.AdoptQuickInboxFiles(context.Background(), "admin-race")
			if err != nil {
				t.Errorf("AdoptQuickInboxFiles: %v", err)
				return
			}
			mu.Lock()
			totalAdopted += len(res)
			mu.Unlock()
		}()
	}
	adoptWG.Wait()
	if totalAdopted != 8 {
		t.Fatalf("expected 8 total adopted files across concurrent adopters, got %d", totalAdopted)
	}
}
