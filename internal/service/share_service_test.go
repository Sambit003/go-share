package service

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/localdb"
	"go-share/internal/repository/memory"
	"go-share/internal/storage"
)

func TestShareServiceEncryptedLinkTokenRoundtripAndFallback(t *testing.T) {
	ctx := context.Background()
	blobDir := t.TempDir()
	blobStore, err := storage.NewLocalStorage(blobDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	dbDir := t.TempDir()
	db, err := localdb.Open(ctx, localdb.Options{Dir: dbDir})
	if err != nil {
		t.Fatalf("localdb.Open: %v", err)
	}

	masterKey := bytes.Repeat([]byte{0x42}, 32)
	envCipher, err := crypto.NewEnvelopeCipher(masterKey, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	fileSvc := NewFileService(db.Files(), db.Shares(), blobStore, envCipher)
	shareSvc := NewShareService(db.Files(), db.Users(), db.Shares(), fileSvc, hasher)

	file, err := fileSvc.Upload(ctx, UploadInput{
		OwnerID:        "owner-1",
		FileName:       "report.pdf",
		ContentType:    "application/pdf",
		EncryptionMode: domain.EncryptionManaged,
		Content:        bytes.NewReader([]byte("confidential pdf payload")),
	})
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}

	created, err := shareSvc.CreateLink(ctx, "owner-1", file.ID, CreateShareLinkInput{})
	if err != nil {
		t.Fatalf("CreateLink: %v", err)
	}
	if created.Token == "" {
		t.Fatal("expected non-empty raw token")
	}
	if created.Link.EncryptedToken == "" || created.Link.EncryptedToken == created.Token {
		t.Fatalf("expected encrypted token distinct from plaintext, got %q", created.Link.EncryptedToken)
	}

	// Owner ListLinks decrypts the token back for re-copying
	links, err := shareSvc.ListLinks(ctx, "owner-1", file.ID)
	if err != nil || len(links) != 1 {
		t.Fatalf("ListLinks: len=%d err=%v", len(links), err)
	}
	if links[0].Token != created.Token {
		t.Fatalf("decrypted Token mismatch: got %q, want %q", links[0].Token, created.Token)
	}

	// Non-owner cannot list links
	if _, err := shareSvc.ListLinks(ctx, "other-user", file.ID); !errors.Is(err, domain.ErrForbidden) {
		t.Fatalf("expected ErrForbidden for non-owner ListLinks, got %v", err)
	}

	// Persists across localdb restart (snapshot + WAL)
	if err := db.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if err := db.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	db2, err := localdb.Open(ctx, localdb.Options{Dir: dbDir})
	if err != nil {
		t.Fatalf("reopen localdb: %v", err)
	}
	defer func() { _ = db2.Close() }()

	fileSvc2 := NewFileService(db2.Files(), db2.Shares(), blobStore, envCipher)
	shareSvc2 := NewShareService(db2.Files(), db2.Users(), db2.Shares(), fileSvc2, hasher)
	reloadedLinks, err := shareSvc2.ListLinks(ctx, "owner-1", file.ID)
	if err != nil || len(reloadedLinks) != 1 || reloadedLinks[0].Token != created.Token {
		t.Fatalf("reloaded ListLinks failed to decrypt token: links=%+v err=%v", reloadedLinks, err)
	}

	// Different/rotated master key gracefully returns empty Token without failing ListLinks
	otherCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x99}, 32), 1000)
	fileSvcRotated := NewFileService(db2.Files(), db2.Shares(), blobStore, otherCipher)
	shareSvcRotated := NewShareService(db2.Files(), db2.Users(), db2.Shares(), fileSvcRotated, hasher)
	rotatedLinks, err := shareSvcRotated.ListLinks(ctx, "owner-1", file.ID)
	if err != nil || len(rotatedLinks) != 1 {
		t.Fatalf("ListLinks with rotated key should not error: len=%d err=%v", len(rotatedLinks), err)
	}
	if rotatedLinks[0].Token != "" {
		t.Fatalf("expected empty Token when master key differs, got %q", rotatedLinks[0].Token)
	}
}

func TestShareServiceNoMasterKeyFallbackAndTamperRejection(t *testing.T) {
	ctx := context.Background()
	blobStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	mem := memory.NewStore()
	noKeyCipher, err := crypto.NewEnvelopeCipher(nil, 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher(nil): %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	fileSvc := NewFileService(mem.Files(), mem.Shares(), blobStore, noKeyCipher)
	shareSvc := NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvc, hasher)

	file, err := fileSvc.Upload(ctx, UploadInput{
		OwnerID:        "owner-1",
		FileName:       "plain.txt",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionNone,
		Content:        bytes.NewReader([]byte("hello world")),
	})
	if err != nil {
		t.Fatalf("Upload(none): %v", err)
	}

	created, err := shareSvc.CreateLink(ctx, "owner-1", file.ID, CreateShareLinkInput{})
	if err != nil {
		t.Fatalf("CreateLink without master key: %v", err)
	}
	if created.Link.EncryptedToken != "" {
		t.Fatalf("expected empty EncryptedToken when HasMasterKey()==false, got %q", created.Link.EncryptedToken)
	}
	links, err := shareSvc.ListLinks(ctx, "owner-1", file.ID)
	if err != nil || len(links) != 1 || links[0].Token != "" {
		t.Fatalf("expected empty Token without master key, got links=%+v err=%v", links, err)
	}

	// Public preview still works cleanly via raw token
	preview, err := shareSvc.InspectPublicLink(ctx, created.Token)
	if err != nil || preview.FileName != "plain.txt" {
		t.Fatalf("InspectPublicLink: preview=%+v err=%v", preview, err)
	}

	// Verify AAD binds EncryptedToken to link ID and file ID (transplanting fails cleanly)
	keyCipher, _ := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x55}, 32), 1000)
	fileSvcWithKey := NewFileService(mem.Files(), mem.Shares(), blobStore, keyCipher)
	shareSvcWithKey := NewShareService(mem.Files(), mem.Users(), mem.Shares(), fileSvcWithKey, hasher)
	c2, err := shareSvcWithKey.CreateLink(ctx, "owner-1", file.ID, CreateShareLinkInput{})
	if err != nil {
		t.Fatalf("CreateLink with key: %v", err)
	}
	transplanted := c2.Link
	transplanted.ID = "different-link-id"
	if tok := shareSvcWithKey.decryptLinkToken(transplanted); tok != "" {
		t.Fatalf("expected transplanted EncryptedToken to fail AAD check, got %q", tok)
	}
}
