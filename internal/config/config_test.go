package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadFromEnvFileAndOverrides(t *testing.T) {
	dir := t.TempDir()
	envPath := filepath.Join(dir, ".env")
	content := `
# Comment
JWT_SECRET=env-file-secret-value-at-least-32-bytes-long
STORAGE_MASTER_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
HTTP_ADDR=":9090"
DB_DRIVER=memory
STORAGE_DRIVER=local
STORAGE_BASE_PATH=./custom-uploads
`
	if err := os.WriteFile(envPath, []byte(content), 0o600); err != nil {
		t.Fatalf("write .env: %v", err)
	}

	// OS env must take precedence over .env file
	t.Setenv("HTTP_ADDR", ":7070")
	// Clear vars that might exist in outer env so .env populates them cleanly
	for _, k := range []string{"JWT_SECRET", "STORAGE_MASTER_KEY", "DB_DRIVER", "STORAGE_DRIVER", "STORAGE_BASE_PATH"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	cfg, err := Load(envPath)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.HTTPAddr != ":7070" {
		t.Fatalf("expected OS env override :7070, got %s", cfg.HTTPAddr)
	}
	if len(cfg.StorageMasterKey) != 32 {
		t.Fatalf("expected 32-byte master key, got %d", len(cfg.StorageMasterKey))
	}
	if cfg.StorageBasePath != "./custom-uploads" {
		t.Fatalf("unexpected storage base path: %s", cfg.StorageBasePath)
	}
}

func TestConfigValidation(t *testing.T) {
	base := Config{
		JWTSecret:       []byte("0123456789abcdef0123456789abcdef"),
		MaxUploadBytes:  1024,
		JWTAccessTTL:    1,
		JWTRefreshTTL:   1,
		DBDriver:        "memory",
		StorageDriver:   "local",
		StorageBasePath: "./uploads",
	}
	if err := base.Validate(); err != nil {
		t.Fatalf("expected valid config, got %v", err)
	}

	badSecret := base
	badSecret.JWTSecret = []byte("short")
	if err := badSecret.Validate(); err == nil {
		t.Fatal("expected error for short JWT_SECRET")
	}

	badS3 := base
	badS3.StorageDriver = "s3"
	if err := badS3.Validate(); err == nil {
		t.Fatal("expected error for incomplete S3 config")
	}
}
