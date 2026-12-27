package bootstrap

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"go-share/internal/config"
	"go-share/internal/termui"
)

var (
	// ErrConfigExists is returned when initializing a config path that already exists without Force.
	ErrConfigExists = errors.New("configuration file already exists (pass --force to overwrite)")
	// ErrInsecurePermissions is returned on POSIX systems when a config file is group/world accessible.
	ErrInsecurePermissions = errors.New("configuration file has insecure permissions (recommended: chmod 600)")
)

// Paths holds resolved OS-appropriate filesystem locations for go-share.
type Paths struct {
	ConfigDir  string
	ConfigFile string
	DataDir    string
	StateDir   string
	UploadsDir string
	CertsDir   string
	LogsDir    string
	AuditDir   string
}

// InitOptions controls first-run configuration creation.
type InitOptions struct {
	ConfigPath     string
	DataDir        string
	HTTPAddr       string
	DBDriver       string
	StorageDriver  string
	InsecureHTTP   bool
	Force          bool
	NonInteractive bool
}

// Result summarizes the outcome of a bootstrap operation without exposing raw secret values.
type Result struct {
	ConfigPath           string
	Created              bool
	Paths                Paths
	JWTSecretFingerprint string
	MasterKeyFingerprint string
}

// DoctorStatus represents the health state of an individual diagnostic check.
type DoctorStatus string

const (
	StatusOK   DoctorStatus = "OK"
	StatusWarn DoctorStatus = "WARN"
	StatusFail DoctorStatus = "FAIL"
)

// DoctorCheck records one configuration or environment diagnostic result.
type DoctorCheck struct {
	Name    string
	Status  DoctorStatus
	Message string
}

// DoctorReport aggregates all startup and security hygiene checks.
type DoctorReport struct {
	ConfigPath string
	Healthy    bool
	Checks     []DoctorCheck
}

// KeyFingerprint returns the first 8 hex characters of SHA-256(key),
// safe for logs and diagnostic output without leaking key material.
func KeyFingerprint(key []byte) string {
	if len(key) == 0 {
		return "none"
	}
	sum := sha256.Sum256(key)
	return hex.EncodeToString(sum[:4])
}

// ResolvePaths computes OS-native config and data paths with optional overrides.
func ResolvePaths(configOverride, dataDirOverride string) (Paths, error) {
	cfgDir, err := defaultConfigDir()
	if err != nil {
		return Paths{}, fmt.Errorf("resolve config directory: %w", err)
	}
	dataDir, err := defaultDataDir(cfgDir)
	if err != nil {
		return Paths{}, fmt.Errorf("resolve data directory: %w", err)
	}

	cfgFile := filepath.Join(cfgDir, "go-share.env")
	if strings.TrimSpace(configOverride) != "" {
		absCfg, err := filepath.Abs(strings.TrimSpace(configOverride))
		if err != nil {
			return Paths{}, fmt.Errorf("resolve config path: %w", err)
		}
		cfgFile = absCfg
		cfgDir = filepath.Dir(absCfg)
	}

	if strings.TrimSpace(dataDirOverride) != "" {
		absData, err := filepath.Abs(strings.TrimSpace(dataDirOverride))
		if err != nil {
			return Paths{}, fmt.Errorf("resolve data directory: %w", err)
		}
		dataDir = absData
	}

	return Paths{
		ConfigDir:  cfgDir,
		ConfigFile: cfgFile,
		DataDir:    dataDir,
		StateDir:   filepath.Join(dataDir, "state"),
		UploadsDir: filepath.Join(dataDir, "uploads"),
		CertsDir:   filepath.Join(dataDir, "certs"),
		LogsDir:    filepath.Join(dataDir, "logs"),
		AuditDir:   filepath.Join(dataDir, "audit"),
	}, nil
}

func defaultConfigDir() (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_CONFIG_HOME")); xdg != "" {
		return filepath.Join(xdg, "go-share"), nil
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "go-share"), nil
}

func defaultDataDir(cfgDir string) (string, error) {
	if xdg := strings.TrimSpace(os.Getenv("XDG_DATA_HOME")); xdg != "" {
		return filepath.Join(xdg, "go-share"), nil
	}
	if runtime.GOOS == "linux" {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			return filepath.Join(home, ".local", "share", "go-share"), nil
		}
	}
	return filepath.Join(cfgDir, "data"), nil
}

// InitConfig generates a new cryptographically secure configuration file atomically.
// It refuses to overwrite an existing config file unless opts.Force is true.
func InitConfig(opts InitOptions) (Result, error) {
	paths, err := ResolvePaths(opts.ConfigPath, opts.DataDir)
	if err != nil {
		return Result{}, err
	}

	if _, err := os.Stat(paths.ConfigFile); err == nil {
		if !opts.Force {
			return Result{ConfigPath: paths.ConfigFile, Created: false, Paths: paths}, fmt.Errorf("%w: %s", ErrConfigExists, paths.ConfigFile)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return Result{}, fmt.Errorf("stat config file: %w", err)
	}

	opts = applyDefaults(opts)
	if err := validateInitOptions(opts); err != nil {
		return Result{}, err
	}

	// Ensure directories exist with restrictive permissions.
	if err := os.MkdirAll(paths.ConfigDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("create config directory: %w", err)
	}
	if err := os.MkdirAll(paths.StateDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("create state directory: %w", err)
	}
	if err := os.MkdirAll(paths.UploadsDir, 0o750); err != nil {
		return Result{}, fmt.Errorf("create uploads directory: %w", err)
	}
	if err := os.MkdirAll(paths.CertsDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("create certs directory: %w", err)
	}
	if err := os.MkdirAll(paths.AuditDir, 0o700); err != nil {
		return Result{}, fmt.Errorf("create audit directory: %w", err)
	}

	jwtSecret, err := randomHex32()
	if err != nil {
		return Result{}, fmt.Errorf("generate JWT secret: %w", err)
	}
	masterKeyBytes, masterKeyHex, err := randomKey32()
	if err != nil {
		return Result{}, fmt.Errorf("generate storage master key: %w", err)
	}

	rendered := renderEnvFile(opts, paths, jwtSecret, masterKeyHex)
	if err := writeFileAtomic0600(paths.ConfigFile, []byte(rendered), opts.Force); err != nil {
		return Result{}, err
	}

	return Result{
		ConfigPath:           paths.ConfigFile,
		Created:              true,
		Paths:                paths,
		JWTSecretFingerprint: KeyFingerprint([]byte(jwtSecret)),
		MasterKeyFingerprint: KeyFingerprint(masterKeyBytes),
	}, nil
}

// EnsureConfig checks for an existing config file and atomically generates a secure
// default config if none exists. When the file already exists and Force is false,
// it succeeds with Created=false without modifying the file.
func EnsureConfig(opts InitOptions) (Result, error) {
	res, err := InitConfig(opts)
	if errors.Is(err, ErrConfigExists) && !opts.Force {
		return res, nil
	}
	return res, err
}

// RunInteractive prompts the operator for basic LAN settings (or skips prompts when
// opts.NonInteractive is true) and writes the validated configuration file.
func RunInteractive(in io.Reader, out io.Writer, opts InitOptions) (Result, error) {
	paths, err := ResolvePaths(opts.ConfigPath, opts.DataDir)
	if err != nil {
		return Result{}, err
	}
	if _, err := os.Stat(paths.ConfigFile); err == nil && !opts.Force {
		return Result{ConfigPath: paths.ConfigFile, Created: false, Paths: paths}, fmt.Errorf("%w: %s", ErrConfigExists, paths.ConfigFile)
	}

	ui := termui.New(out)
	opts = applyDefaults(opts)
	if !opts.NonInteractive {
		reader := bufio.NewReader(in)
		fmt.Fprintln(out)
		ui.Header("First-Run Setup", "Set up your private Go-Share preferences (secure keys generated automatically)")

		opts.HTTPAddr, err = promptLine(reader, out, ui, "HTTP listen address", opts.HTTPAddr)
		if err != nil {
			return Result{}, err
		}
		dataDir, err := promptLine(reader, out, ui, "Data directory", paths.DataDir)
		if err != nil {
			return Result{}, err
		}
		opts.DataDir = dataDir

		opts.DBDriver, err = promptChoice(reader, out, ui, "Database driver (local/memory/postgres)", opts.DBDriver, []string{"local", "memory", "postgres"})
		if err != nil {
			return Result{}, err
		}
		opts.StorageDriver, err = promptChoice(reader, out, ui, "Storage driver (local/s3)", opts.StorageDriver, []string{"local", "s3"})
		if err != nil {
			return Result{}, err
		}
	}

	res, err := InitConfig(opts)
	if err != nil {
		return Result{}, err
	}

	fmt.Fprintln(out)
	if ui.Caps.IsTTY {
		fmt.Fprintf(out, "  %s %s\n", ui.Signal("✓"), ui.Bold("Configuration initialized cleanly"))
	} else {
		fmt.Fprintf(out, "Configuration initialized cleanly:\n")
	}
	ui.KV([]termui.KVRow{
		{Key: "Config file", Value: res.ConfigPath, Bold: true},
		{Key: "Uploads dir", Value: res.Paths.UploadsDir},
		{Key: "Certs dir", Value: res.Paths.CertsDir},
		{Key: "Sign-in key ID", Value: fmt.Sprintf("sha256:%s (256-bit random)", res.JWTSecretFingerprint)},
		{Key: "Encryption key ID", Value: fmt.Sprintf("sha256:%s (256-bit random)", res.MasterKeyFingerprint)},
	})
	fmt.Fprintln(out)
	ui.Hint(fmt.Sprintf("run `go-share serve --config %q`", res.ConfigPath))
	return res, nil
}

// CheckPermissions verifies that an existing config file is a regular file and is not
// group- or world-readable on POSIX systems.
func CheckPermissions(configPath string) error {
	fi, err := os.Stat(configPath)
	if err != nil {
		return err
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a regular file", configPath)
	}
	if runtime.GOOS != "windows" {
		if fi.Mode().Perm()&0o077 != 0 {
			return fmt.Errorf("%w (current mode: %04o)", ErrInsecurePermissions, fi.Mode().Perm())
		}
	}
	return nil
}

// Doctor audits config presence, permissions, key strength, and storage writability.
func Doctor(configPath string) (*DoctorReport, error) {
	report := &DoctorReport{
		ConfigPath: configPath,
		Healthy:    true,
	}

	add := func(name string, status DoctorStatus, msg string) {
		report.Checks = append(report.Checks, DoctorCheck{Name: name, Status: status, Message: msg})
		if status == StatusFail {
			report.Healthy = false
		}
	}

	// 1. Config file check
	var envFiles []string
	if configPath != "" {
		if err := CheckPermissions(configPath); err != nil {
			switch {
			case errors.Is(err, os.ErrNotExist):
				add("config_file", StatusWarn, fmt.Sprintf("No settings file yet (%s) — Go-Share will create one automatically on first run", configPath))
			case errors.Is(err, ErrInsecurePermissions):
				add("config_permissions", StatusWarn, fmt.Sprintf("Other users on this computer can read your settings file — fix with: chmod 600 %s", configPath))
				envFiles = append(envFiles, configPath)
			default:
				add("config_file", StatusFail, err.Error())
			}
		} else {
			add("config_permissions", StatusOK, fmt.Sprintf("Private settings file is protected (%s)", configPath))
			envFiles = append(envFiles, configPath)
		}
	}

	// 2. Load & validate configuration without polluting current process env permanently.
	cfg, err := loadConfigIsolated(envFiles...)
	if err != nil {
		add("config_validation", StatusFail, err.Error())
		return report, nil
	}
	add("config_validation", StatusOK, fmt.Sprintf("Ready to run (%s storage on %s)", cfg.StorageDriver, cfg.HTTPAddr))

	// 3. Key fingerprints (never print raw secrets)
	if strings.EqualFold(cfg.JWTAlg, "MLDSA87") {
		add("jwt_secret", StatusOK, fmt.Sprintf("Active (unique device signing key ready: %s)", cfg.SigningKeyPath))
	} else {
		add("jwt_secret", StatusOK, fmt.Sprintf("Active (alg=%s, %d bytes, sha256:%s)", cfg.JWTAlg, len(cfg.JWTSecret), KeyFingerprint(cfg.JWTSecret)))
	}
	if len(cfg.StorageMasterKey) == 32 {
		add("storage_master_key", StatusOK, fmt.Sprintf("On — uploaded files are encrypted on disk (sha256:%s)", KeyFingerprint(cfg.StorageMasterKey)))
	} else {
		add("storage_master_key", StatusWarn, "Off — run `go-share init` to turn on encrypted file storage")
	}
	if warns := cfg.PlaceholderSecretWarnings(); len(warns) > 0 {
		add("placeholder_secrets", StatusWarn, strings.Join(warns, "; ")+" (replace before sharing on a network)")
	}

	// 4. Local database state directory check
	if cfg.DBDriver == "local" {
		if err := probeWritableDir(cfg.DBLocalDir); err != nil {
			add("localdb_writability", StatusFail, err.Error())
		} else {
			add("localdb_writability", StatusOK, fmt.Sprintf("Ready (%s)", cfg.DBLocalDir))
		}
	}

	// 5. Local storage directory writability check
	if cfg.StorageDriver == "local" {
		if err := probeWritableDir(cfg.StorageBasePath); err != nil {
			add("storage_writability", StatusFail, err.Error())
		} else {
			add("storage_writability", StatusOK, fmt.Sprintf("Ready (%s)", cfg.StorageBasePath))
		}
	}

	// 6. TLS CA trust, macOS Application Firewall, and mDNS discovery checks
	addDoctorPlatformChecks(cfg, add)

	return report, nil
}

func loadConfigIsolated(envFiles ...string) (config.Config, error) {
	snapshot := snapshotEnv()
	defer restoreEnv(snapshot)
	return config.Load(envFiles...)
}

func snapshotEnv() map[string]string {
	env := os.Environ()
	m := make(map[string]string, len(env))
	for _, entry := range env {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			m[entry[:idx]] = entry[idx+1:]
		}
	}
	return m
}

func restoreEnv(orig map[string]string) {
	for _, entry := range os.Environ() {
		if idx := strings.IndexByte(entry, '='); idx > 0 {
			k := entry[:idx]
			if _, ok := orig[k]; !ok {
				_ = os.Unsetenv(k)
			}
		}
	}
	for k, v := range orig {
		_ = os.Setenv(k, v)
	}
}

func probeWritableDir(dir string) error {
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return fmt.Errorf("cannot create storage directory %s: %w", dir, err)
	}
	f, err := os.CreateTemp(dir, ".goshare-doctor-*.tmp")
	if err != nil {
		return fmt.Errorf("storage directory %s is not writable: %w", dir, err)
	}
	name := f.Name()
	_ = f.Close()
	_ = os.Remove(name)
	return nil
}

func applyDefaults(opts InitOptions) InitOptions {
	if strings.TrimSpace(opts.HTTPAddr) == "" {
		if opts.InsecureHTTP {
			opts.HTTPAddr = ":8080"
		} else {
			opts.HTTPAddr = ":8443"
		}
	}
	if strings.TrimSpace(opts.DBDriver) == "" {
		opts.DBDriver = "local"
	}
	if strings.TrimSpace(opts.StorageDriver) == "" {
		opts.StorageDriver = "local"
	}
	opts.DBDriver = strings.ToLower(strings.TrimSpace(opts.DBDriver))
	opts.StorageDriver = strings.ToLower(strings.TrimSpace(opts.StorageDriver))
	return opts
}

func validateInitOptions(opts InitOptions) error {
	if opts.DBDriver != "local" && opts.DBDriver != "memory" && opts.DBDriver != "postgres" {
		return fmt.Errorf("unsupported db driver %q (expected local, memory, or postgres)", opts.DBDriver)
	}
	if opts.StorageDriver != "local" && opts.StorageDriver != "s3" {
		return fmt.Errorf("unsupported storage driver %q (expected local or s3)", opts.StorageDriver)
	}
	return nil
}

func promptLine(r *bufio.Reader, out io.Writer, ui *termui.Renderer, label, fallback string) (string, error) {
	fmt.Fprintf(out, "  %s %s: ", ui.Bold(label), ui.Muted("["+fallback+"]"))
	line, err := r.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", err
	}
	val := strings.TrimSpace(line)
	if val == "" {
		return fallback, nil
	}
	return val, nil
}

func promptChoice(r *bufio.Reader, out io.Writer, ui *termui.Renderer, label, fallback string, allowed []string) (string, error) {
	val, err := promptLine(r, out, ui, label, fallback)
	if err != nil {
		return "", err
	}
	val = strings.ToLower(strings.TrimSpace(val))
	for _, a := range allowed {
		if val == a {
			return val, nil
		}
	}
	return "", fmt.Errorf("invalid choice %q (expected one of: %s)", val, strings.Join(allowed, ", "))
}

func randomHex32() (string, error) {
	_, h, err := randomKey32()
	return h, err
}

func randomKey32() ([]byte, string, error) {
	b := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, "", err
	}
	return b, hex.EncodeToString(b), nil
}

func writeFileAtomic0600(dstPath string, data []byte, force bool) error {
	dir := filepath.Dir(dstPath)
	suffix, err := randomHex32()
	if err != nil {
		return err
	}
	tmpPath := filepath.Join(dir, ".go-share-init-"+suffix[:12]+".tmp")
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create temporary config file: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write config file: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync config file: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close config file: %w", err)
	}

	if force {
		_ = os.Remove(dstPath)
	} else {
		// Re-check atomically right before rename to avoid clobbering on Windows.
		if _, err := os.Stat(dstPath); err == nil {
			return fmt.Errorf("%w: %s", ErrConfigExists, dstPath)
		}
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("commit config file: %w", err)
	}
	cleanup = false
	return nil
}

// deriveInitRedirectAddr computes a matching plain-HTTP redirect & /trust port
// for a given HTTPS listen address so `go-share init --http-addr :18443` does
// not hardcode `:8080` and collide with an existing local service.
func deriveInitRedirectAddr(httpAddr string) string {
	trimmed := strings.TrimSpace(httpAddr)
	if trimmed == "" || trimmed == ":8443" {
		return ":8080"
	}
	host, portStr, err := net.SplitHostPort(trimmed)
	if err != nil {
		return ":8080"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return ":8080"
	}
	if port == 8080 {
		return ""
	}
	var redirPort int
	switch {
	case port == 8443:
		redirPort = 8080
	case port == 443:
		redirPort = 80
	case port >= 1443 && port%1000 == 443:
		// e.g. :18443 -> :18080, :28443 -> :28080, :9443 -> :9080
		redirPort = port - 363
	case port > 1025:
		redirPort = port - 1
	case port < 65535:
		redirPort = port + 1
	default:
		redirPort = port - 1
	}
	if host == "" {
		return ":" + strconv.Itoa(redirPort)
	}
	return net.JoinHostPort(host, strconv.Itoa(redirPort))
}

func renderEnvFile(opts InitOptions, paths Paths, jwtSecret, masterKeyHex string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Go-Share configuration generated on %s\n", time.Now().UTC().Format(time.RFC3339))
	fmt.Fprintf(&b, "# Keep this file private (chmod 600). Rotating STORAGE_MASTER_KEY makes existing managed-encrypted files unreadable.\n\n")
	fmt.Fprintf(&b, "APP_ENV=production\n")
	fmt.Fprintf(&b, "HTTP_ADDR=%s\n", opts.HTTPAddr)
	if opts.InsecureHTTP {
		fmt.Fprintf(&b, "TLS_MODE=off\n")
	} else {
		fmt.Fprintf(&b, "TLS_MODE=auto\n")
		fmt.Fprintf(&b, "TLS_CERTS_DIR=%s\n", filepath.ToSlash(paths.CertsDir))
		if redirAddr := deriveInitRedirectAddr(opts.HTTPAddr); redirAddr != "" {
			fmt.Fprintf(&b, "HTTP_REDIRECT_ADDR=%s\n", redirAddr)
		}
	}
	fmt.Fprintf(&b, "PQC_PROFILE=hybrid\n")
	fmt.Fprintf(&b, "LOG_LEVEL=info\n")
	fmt.Fprintf(&b, "LOG_FORMAT=text\n")
	fmt.Fprintf(&b, "LOG_FILE=%s\n", filepath.ToSlash(filepath.Join(paths.LogsDir, "server.log")))
	fmt.Fprintf(&b, "LOG_MAX_SIZE_MB=20\n")
	fmt.Fprintf(&b, "LOG_MAX_BACKUPS=5\n")
	fmt.Fprintf(&b, "AUDIT_LOG_PATH=%s\n", filepath.ToSlash(filepath.Join(paths.AuditDir, "audit.jsonl")))
	fmt.Fprintf(&b, "CORS_ALLOWED_ORIGINS=\n")
	fmt.Fprintf(&b, "MAX_UPLOAD_BYTES=%d\n", config.DefaultMaxUploadBytes)
	fmt.Fprintf(&b, "RATE_LIMIT_RPS=20\n")
	fmt.Fprintf(&b, "RATE_LIMIT_BURST=40\n\n")

	fmt.Fprintf(&b, "# Cryptographically random 256-bit secrets & PQC signing key\n")
	fmt.Fprintf(&b, "JWT_ALG=MLDSA87\n")
	fmt.Fprintf(&b, "JWT_SECRET=%s\n", jwtSecret)
	fmt.Fprintf(&b, "JWT_ISSUER=go-share\n")
	fmt.Fprintf(&b, "JWT_ACCESS_TTL=15m\n")
	fmt.Fprintf(&b, "JWT_REFRESH_TTL=168h\n")
	fmt.Fprintf(&b, "SIGNING_KEY_PATH=%s\n", filepath.ToSlash(filepath.Join(paths.CertsDir, "signing-mldsa87.key")))
	fmt.Fprintf(&b, "STORAGE_MASTER_KEY=%s\n\n", masterKeyHex)

	fmt.Fprintf(&b, "# Database\n")
	fmt.Fprintf(&b, "DB_DRIVER=%s\n", opts.DBDriver)
	if opts.DBDriver == "local" {
		fmt.Fprintf(&b, "DB_LOCAL_DIR=%s\n", filepath.ToSlash(paths.StateDir))
		fmt.Fprintf(&b, "DB_LOCAL_SYNC=full\n")
	}
	if opts.DBDriver == "postgres" {
		fmt.Fprintf(&b, "DB_HOST=localhost\n")
		fmt.Fprintf(&b, "DB_PORT=5432\n")
		fmt.Fprintf(&b, "DB_USER=goshare\n")
		fmt.Fprintf(&b, "DB_PASSWORD=change-me\n")
		fmt.Fprintf(&b, "DB_NAME=goshare_db\n")
		fmt.Fprintf(&b, "DB_SSLMODE=disable\n")
	}
	fmt.Fprintf(&b, "\n# Storage\n")
	fmt.Fprintf(&b, "STORAGE_DRIVER=%s\n", opts.StorageDriver)
	fmt.Fprintf(&b, "STORAGE_BASE_PATH=%s\n", filepath.ToSlash(paths.UploadsDir))
	if opts.StorageDriver == "s3" {
		fmt.Fprintf(&b, "S3_ENDPOINT=http://localhost:9000\n")
		fmt.Fprintf(&b, "S3_REGION=us-east-1\n")
		fmt.Fprintf(&b, "S3_BUCKET=go-share\n")
		fmt.Fprintf(&b, "S3_ACCESS_KEY=change-me\n")
		fmt.Fprintf(&b, "S3_SECRET_KEY=change-me\n")
		fmt.Fprintf(&b, "S3_USE_PATH_STYLE=true\n")
	}
	fmt.Fprintf(&b, "\n# Native OS clipboard auto-sync (enabled by default; set to false to disable at startup)\n")
	fmt.Fprintf(&b, "# CLIPBOARD_SYNC=true\n")
	return b.String()
}

// UpgradeConfigToHTTPS atomically updates an existing go-share.env file to enforce
// TLS_MODE=auto on httpsAddr with an HTTP->HTTPS redirect + /trust bootstrap listener
// on redirectAddr, preserving all existing secrets and data directories.
func UpgradeConfigToHTTPS(configPath, httpsAddr, redirectAddr string) (certsDir string, err error) {
	if strings.TrimSpace(configPath) == "" {
		return "", errors.New("config path is required")
	}
	if strings.TrimSpace(httpsAddr) == "" {
		httpsAddr = ":8443"
	}
	if strings.TrimSpace(redirectAddr) == "" {
		redirectAddr = ":8080"
	}

	raw, err := os.ReadFile(configPath)
	if err != nil {
		return "", fmt.Errorf("read config %s: %w", configPath, err)
	}
	paths, err := ResolvePaths(configPath, "")
	if err != nil {
		return "", err
	}
	certsDir = filepath.ToSlash(paths.CertsDir)

	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	updates := map[string]string{
		"TLS_MODE":           "auto",
		"HTTP_ADDR":          httpsAddr,
		"HTTP_REDIRECT_ADDR": redirectAddr,
	}
	seen := make(map[string]bool)
	for i, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		eq := strings.IndexByte(trimmed, '=')
		if eq <= 0 {
			continue
		}
		key := strings.TrimSpace(trimmed[:eq])
		val := strings.TrimSpace(trimmed[eq+1:])
		if key == "TLS_CERTS_DIR" && val != "" {
			certsDir = val
			seen["TLS_CERTS_DIR"] = true
			continue
		}
		if nextVal, ok := updates[key]; ok {
			lines[i] = key + "=" + nextVal
			seen[key] = true
		}
	}

	var additions []string
	for _, key := range []string{"TLS_MODE", "TLS_CERTS_DIR", "HTTP_ADDR", "HTTP_REDIRECT_ADDR"} {
		if seen[key] {
			continue
		}
		val := updates[key]
		if key == "TLS_CERTS_DIR" {
			val = certsDir
		}
		additions = append(additions, key+"="+val)
	}
	if len(additions) > 0 {
		if len(lines) > 0 && lines[len(lines)-1] != "" {
			lines = append(lines, "")
		}
		lines = append(lines, "# Enforced HTTPS-First LAN TLS (added by go-share tls enable)")
		lines = append(lines, additions...)
		lines = append(lines, "")
	}

	if err := writeFileAtomic0600(configPath, []byte(strings.Join(lines, "\n")), true); err != nil {
		return "", err
	}
	return certsDir, nil
}
