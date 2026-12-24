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

	// MAX_UPLOAD_BYTES=0 (unlimited) must be accepted; negative must be rejected.
	unlimited := base
	unlimited.MaxUploadBytes = 0
	if err := unlimited.Validate(); err != nil {
		t.Fatalf("expected MAX_UPLOAD_BYTES=0 (unlimited) to be valid, got %v", err)
	}
	negUpload := base
	negUpload.MaxUploadBytes = -1
	if err := negUpload.Validate(); err == nil {
		t.Fatal("expected negative MAX_UPLOAD_BYTES to fail validation")
	}
}

func TestDefaultsMLDSA87LargeUploadAndDerivedAuditPath(t *testing.T) {
	for _, k := range []string{
		"APP_ENV", "JWT_ALG", "JWT_SECRET", "SIGNING_KEY_PATH",
		"STORAGE_MASTER_KEY", "MAX_UPLOAD_BYTES", "AUDIT_LOG_PATH",
		"DB_DRIVER", "DB_LOCAL_DIR", "TLS_CERTS_DIR", "STORAGE_DRIVER",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	absStateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("DB_LOCAL_DIR", absStateDir)

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load with default MLDSA87 and no JWT_SECRET failed: %v", err)
	}
	if cfg.JWTAlg != "MLDSA87" {
		t.Fatalf("expected default JWT_ALG=MLDSA87, got %q", cfg.JWTAlg)
	}
	if cfg.MaxUploadBytes != 10<<30 {
		t.Fatalf("expected default MAX_UPLOAD_BYTES=10GiB (%d), got %d", int64(10<<30), cfg.MaxUploadBytes)
	}
	wantAudit := filepath.Join(filepath.Dir(absStateDir), "audit", "audit.jsonl")
	if cfg.AuditLogPath != wantAudit {
		t.Fatalf("expected derived AUDIT_LOG_PATH=%q, got %q", wantAudit, cfg.AuditLogPath)
	}

	// Explicit JWT_ALG=HS384 remains backward compatible and requires >=32-byte JWT_SECRET.
	t.Setenv("JWT_ALG", "HS384")
	if _, err := Load(); err == nil {
		t.Fatal("expected JWT_ALG=HS384 without JWT_SECRET to fail validation")
	}
	t.Setenv("JWT_SECRET", "custom-legacy-hs384-secret-at-least-32-bytes")
	hsCfg, err := Load()
	if err != nil || hsCfg.JWTAlg != "HS384" {
		t.Fatalf("expected explicit JWT_ALG=HS384 to remain compatible, got cfg.JWTAlg=%q err=%v", hsCfg.JWTAlg, err)
	}
}

func TestPlaceholderSecretsRejectedInProductionAndWarnedInDev(t *testing.T) {
	placeholders := []struct {
		name      string
		jwtSecret string
		masterKey string
	}{
		{"env.example JWT_SECRET", "change-me-to-a-strong-random-secret-at-least-32-chars", ""},
		{"docker-compose JWT_SECRET", "replace-me-with-a-strong-random-32-char-secret-key", ""},
		{"env.example STORAGE_MASTER_KEY", "", "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"},
	}

	for _, tc := range placeholders {
		t.Run(tc.name, func(t *testing.T) {
			for _, k := range []string{"APP_ENV", "JWT_ALG", "JWT_SECRET", "STORAGE_MASTER_KEY"} {
				t.Setenv(k, "")
				_ = os.Unsetenv(k)
			}
			if tc.jwtSecret != "" {
				t.Setenv("JWT_SECRET", tc.jwtSecret)
			}
			if tc.masterKey != "" {
				t.Setenv("STORAGE_MASTER_KEY", tc.masterKey)
			}

			// Development mode: loads with warning.
			t.Setenv("APP_ENV", "development")
			devCfg, err := Load()
			if err != nil {
				t.Fatalf("expected development mode to warn (not fail), got %v", err)
			}
			if len(devCfg.PlaceholderSecretWarnings()) == 0 {
				t.Fatal("expected PlaceholderSecretWarnings to report placeholder secret in development")
			}

			// Production mode: rejected.
			t.Setenv("APP_ENV", "production")
			if _, err := Load(); err == nil {
				t.Fatal("expected APP_ENV=production to reject placeholder secret")
			}
		})
	}
}
