package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"go-share/internal/auth"
	"go-share/internal/config"
	"go-share/internal/crypto"
	"go-share/internal/httpapi"
	"go-share/internal/repository"
	"go-share/internal/repository/memory"
	"go-share/internal/repository/postgres"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/migrations"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "go-share fatal error: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	cfg, err := config.Load(".env")
	if err != nil {
		return fmt.Errorf("load configuration: %w", err)
	}

	logger := newLogger(cfg.LogLevel, cfg.LogFormat)
	slog.SetDefault(logger)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	// Initialize repositories
	var (
		userRepo  repository.UserRepository
		fileRepo  repository.FileRepository
		shareRepo repository.ShareRepository
		dbHealth  repository.HealthChecker
	)

	switch cfg.DBDriver {
	case "memory":
		mem := memory.NewStore()
		userRepo = mem.Users()
		fileRepo = mem.Files()
		shareRepo = mem.Shares()
		dbHealth = mem
		logger.Warn("running with in-memory database (data is ephemeral); set DB_DRIVER=postgres for persistence")
	case "postgres":
		pg, err := postgres.Open(ctx, cfg.PostgresDSN(), cfg.DBMaxOpenConns, cfg.DBMaxIdleConns)
		if err != nil {
			return fmt.Errorf("connect postgres (ensure binary was built with -tags postgres): %w", err)
		}
		if err := pg.ApplySchema(ctx, migrations.InitialSchemaUp); err != nil {
			_ = pg.Close()
			return fmt.Errorf("apply postgres schema: %w", err)
		}
		userRepo = pg.Users()
		fileRepo = pg.Files()
		shareRepo = pg.Shares()
		dbHealth = pg
		logger.Info("connected to PostgreSQL database")
	default:
		return fmt.Errorf("unsupported DB_DRIVER: %s", cfg.DBDriver)
	}
	defer func() {
		if err := dbHealth.Close(); err != nil {
			logger.Error("error closing database", "error", err)
		}
	}()

	// Initialize storage backend
	var store storage.Backend
	switch cfg.StorageDriver {
	case "local":
		store, err = storage.NewLocalStorage(cfg.StorageBasePath)
		if err != nil {
			return fmt.Errorf("initialize local storage: %w", err)
		}
		logger.Info("initialized local filesystem storage", "base_path", cfg.StorageBasePath)
	case "s3":
		store, err = storage.NewS3Storage(storage.S3Config{
			Endpoint:     cfg.S3Endpoint,
			Region:       cfg.S3Region,
			Bucket:       cfg.S3Bucket,
			AccessKey:    cfg.S3AccessKey,
			SecretKey:    cfg.S3SecretKey,
			UsePathStyle: cfg.S3UsePathStyle,
		})
		if err != nil {
			return fmt.Errorf("initialize s3 storage: %w", err)
		}
		logger.Info("initialized s3-compatible storage", "endpoint", cfg.S3Endpoint, "bucket", cfg.S3Bucket)
	default:
		return fmt.Errorf("unsupported STORAGE_DRIVER: %s", cfg.StorageDriver)
	}

	// Initialize crypto & auth primitives
	hasher := crypto.NewPasswordHasher(crypto.DefaultPBKDF2Iterations)
	envelope, err := crypto.NewEnvelopeCipher(cfg.StorageMasterKey, crypto.DefaultPBKDF2Iterations)
	if err != nil {
		return fmt.Errorf("initialize envelope cipher: %w", err)
	}
	if !envelope.HasMasterKey() {
		logger.Warn("STORAGE_MASTER_KEY not configured; server-managed encryption is disabled")
	}

	tokens, err := auth.NewTokenManager(cfg.JWTSecret, cfg.JWTIssuer, cfg.JWTAccessTTL, cfg.JWTRefreshTTL)
	if err != nil {
		return fmt.Errorf("initialize JWT manager: %w", err)
	}

	// Wire services
	authSvc := service.NewAuthService(userRepo, hasher, tokens)
	fileSvc := service.NewFileService(fileRepo, shareRepo, store, envelope)
	shareSvc := service.NewShareService(fileRepo, userRepo, shareRepo, fileSvc, hasher)

	// Wire HTTP API
	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:             logger,
		Tokens:             tokens,
		AuthService:        authSvc,
		FileService:        fileSvc,
		ShareService:       shareSvc,
		DBHealth:           dbHealth,
		Storage:            store,
		MaxUploadBytes:     cfg.MaxUploadBytes,
		CORSAllowedOrigins: cfg.CORSAllowedOrigins,
		RateLimitRPS:       cfg.RateLimitRPS,
		RateLimitBurst:     cfg.RateLimitBurst,
	})

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	errCh := make(chan error, 1)
	go func() {
		logger.Info("starting go-share HTTP server", "addr", cfg.HTTPAddr, "env", cfg.AppEnv)
		if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errCh <- err
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown failed: %w", err)
		}
		logger.Info("server stopped cleanly")
		return nil
	}
}

func newLogger(levelStr, format string) *slog.Logger {
	var level slog.Level
	switch strings.ToLower(levelStr) {
	case "debug":
		level = slog.LevelDebug
	case "warn", "warning":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	default:
		level = slog.LevelInfo
	}
	opts := &slog.HandlerOptions{Level: level}
	if strings.EqualFold(format, "json") {
		return slog.New(slog.NewJSONHandler(os.Stdout, opts))
	}
	return slog.New(slog.NewTextHandler(os.Stdout, opts))
}
