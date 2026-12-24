package service

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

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
