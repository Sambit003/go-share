package httpapi

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func TestBatchArchiveAndDedupCheckEndpoints(t *testing.T) {
	store := memory.NewStore()
	blobStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	env, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x11}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("s"), 32), "go-share-test", 15*time.Minute, time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	authSvc := service.NewAuthService(store.Users(), hasher, tokens)
	authSvc.SetRegistrationMode(service.RegistrationModeOpen)
	fileSvc := service.NewFileService(store.Files(), store.Shares(), blobStore, env)

	ctx := context.Background()
	alice, err := authSvc.Register(ctx, service.RegisterInput{Email: "alice@lan.local", Name: "Alice", Password: "StrongPassword123!"})
	if err != nil {
		t.Fatalf("register alice: %v", err)
	}
	bob, err := authSvc.Register(ctx, service.RegisterInput{Email: "bob@lan.local", Name: "Bob", Password: "StrongPassword123!"})
	if err != nil {
		t.Fatalf("register bob: %v", err)
	}

	f1, err := fileSvc.Upload(ctx, service.UploadInput{
		OwnerID:        alice.User.ID,
		FileName:       "photo1.jpg",
		FolderPath:     "Camera Roll",
		ContentType:    "image/jpeg",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader("jpeg-bytes-one"),
	})
	if err != nil {
		t.Fatalf("upload f1: %v", err)
	}
	f2, err := fileSvc.Upload(ctx, service.UploadInput{
		OwnerID:        alice.User.ID,
		FileName:       "photo2.jpg",
		FolderPath:     "Camera Roll",
		ContentType:    "image/jpeg",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader("jpeg-bytes-two"),
	})
	if err != nil {
		t.Fatalf("upload f2: %v", err)
	}
	bobFile, err := fileSvc.Upload(ctx, service.UploadInput{
		OwnerID:        bob.User.ID,
		FileName:       "secret.txt",
		ContentType:    "text/plain",
		EncryptionMode: domain.EncryptionManaged,
		Content:        strings.NewReader("bob-private-secret"),
	})
	if err != nil {
		t.Fatalf("upload bobFile: %v", err)
	}

	handler := NewHandler(Dependencies{
		Tokens:         tokens,
		AuthService:    authSvc,
		FileService:    fileSvc,
		RateLimitRPS:   100,
		RateLimitBurst: 100,
	})

	// 1. POST /api/v1/files/archive includes Alice's 2 files and strictly excludes Bob's file (IDOR guard!)
	archBody, _ := json.Marshal(map[string]any{
		"file_ids":     []string{f1.ID, f2.ID, bobFile.ID},
		"archive_name": "trip-photos",
	})
	reqArch := httptest.NewRequest(http.MethodPost, "/api/v1/files/archive", bytes.NewReader(archBody))
	reqArch.Header.Set("Authorization", "Bearer "+alice.Tokens.AccessToken)
	reqArch.Header.Set("Content-Type", "application/json")
	recArch := httptest.NewRecorder()
	handler.ServeHTTP(recArch, reqArch)
	if recArch.Code != http.StatusOK || recArch.Header().Get("Content-Type") != "application/zip" {
		t.Fatalf("expected 200 application/zip, got code=%d ct=%q body=%q", recArch.Code, recArch.Header().Get("Content-Type"), recArch.Body.String())
	}

	zr, err := zip.NewReader(bytes.NewReader(recArch.Body.Bytes()), int64(recArch.Body.Len()))
	if err != nil {
		t.Fatalf("zip.NewReader: %v", err)
	}
	if len(zr.File) != 2 {
		t.Fatalf("expected exactly 2 files in ZIP (Bob's file must be excluded), got %d", len(zr.File))
	}
	entries := map[string]string{}
	for _, zf := range zr.File {
		rc, _ := zf.Open()
		raw, _ := io.ReadAll(rc)
		_ = rc.Close()
		entries[zf.Name] = string(raw)
	}
	if entries["Camera Roll/photo1.jpg"] != "jpeg-bytes-one" || entries["Camera Roll/photo2.jpg"] != "jpeg-bytes-two" {
		t.Fatalf("unexpected ZIP contents: %+v", entries)
	}

	// 2. POST /api/v1/files/dedup-check matches Alice's SHA-384 & SHA-256 and never leaks Bob's hash!
	dedupBody, _ := json.Marshal(map[string]any{
		"sha256": []string{f1.SHA256, bobFile.SHA256, strings.Repeat("0", 64)},
		"sha384": []string{f2.SHA384, bobFile.SHA384},
	})
	reqDedup := httptest.NewRequest(http.MethodPost, "/api/v1/files/dedup-check", bytes.NewReader(dedupBody))
	reqDedup.Header.Set("Authorization", "Bearer "+alice.Tokens.AccessToken)
	reqDedup.Header.Set("Content-Type", "application/json")
	recDedup := httptest.NewRecorder()
	handler.ServeHTTP(recDedup, reqDedup)
	if recDedup.Code != http.StatusOK {
		t.Fatalf("expected 200 dedup-check, got %d body=%q", recDedup.Code, recDedup.Body.String())
	}
	var dedupResp struct {
		ExistingSHA256 []string `json:"existing_sha256"`
		ExistingSHA384 []string `json:"existing_sha384"`
	}
	if err := json.Unmarshal(recDedup.Body.Bytes(), &dedupResp); err != nil {
		t.Fatalf("decode dedup response: %v", err)
	}
	if len(dedupResp.ExistingSHA256) != 1 || dedupResp.ExistingSHA256[0] != f1.SHA256 {
		t.Fatalf("unexpected existing_sha256 (possible cross-user leak!): %+v", dedupResp.ExistingSHA256)
	}
	if len(dedupResp.ExistingSHA384) != 1 || dedupResp.ExistingSHA384[0] != f2.SHA384 {
		t.Fatalf("unexpected existing_sha384 (possible cross-user leak!): %+v", dedupResp.ExistingSHA384)
	}
}
