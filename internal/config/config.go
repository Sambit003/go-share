package config

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/tlsutil"
)

// DefaultMaxUploadBytes is the default per-upload size ceiling (10 GiB) for LAN appliance workloads.
// Setting MAX_UPLOAD_BYTES=0 disables the upload size cap.
const DefaultMaxUploadBytes int64 = 10 << 30

const (
	DefaultLocalSendPort         = 53317
	DefaultLocalSendTargetFolder = "LocalSend Inbox"

	DefaultFunnelMaxUploadBytes int64   = 1 << 30 // 1 GiB cap for public guest funnel uploads
	DefaultFunnelRateLimitRPS   float64 = 5       // 5 req/sec default per-IP rate limit for guest funnel

	DefaultAutoUpdateMode     = "off"
	DefaultAutoUpdateInterval = 6 * time.Hour
	MinAutoUpdateInterval     = 15 * time.Minute
	DefaultAutoUpdateRepo     = "Sambit003/go-share"

	AutoUpdateModeOff   = "off"
	AutoUpdateModeCheck = "check"
	AutoUpdateModeApply = "apply"
	AutoUpdateModeMesh  = "mesh"
)

const (
	WANModeOff         = "off"
	WANModeOverlay     = "overlay"
	WANModeTSNet       = "tsnet"
	WANModeGuestFunnel = "guest-funnel"

	RegistrationModeFirstUser = "first-user"
	RegistrationModeOpen      = "open"
	RegistrationModeClosed    = "closed"
)

var (
	placeholderJWTSecrets = []string{
		"change-me-to-a-strong-random-secret-at-least-32-chars",
		"replace-me-with-a-strong-random-32-char-secret-key",
	}
	placeholderMasterKeyBytes = []byte{
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
		0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef,
	}
)

// Config holds all validated runtime configuration for go-share.
type Config struct {
	AppEnv             string
	HTTPAddr           string
	LogLevel           string
	LogFormat          string
	LogFile            string
	LogMaxSizeMB       int
	LogMaxBackups      int
	CORSAllowedOrigins []string
	MaxUploadBytes        int64
	DefaultUserQuotaBytes int64
	MaxTotalStorageBytes  int64
	AuditLogPath          string
	UploadSessionTTL      time.Duration
	RateLimitRPS       float64
	RateLimitBurst     int

	BindMode             string
	PreferredInterface   string
	LANOnly              bool
	WANMode              string
	TSControlURL         string
	TSAuthKey            string
	TSHostname           string
	TSStateDir           string
	FunnelMaxUploadBytes int64
	FunnelRateLimitRPS   float64
	LANAllowedCIDRs      []netip.Prefix
	TrustedProxies       []netip.Prefix
	PublicBaseURL        string

	RegistrationMode       string
	BootstrapAdminEmail    string
	BootstrapAdminPassword string

	NodeName              string
	MDNSEnabled           bool
	MDNSHostname          string
	MDNSInstanceName      string
	StartupQR             bool
	ClipboardSync         bool
	ClipboardSyncExplicit bool

	CompatLocalSend       bool
	LocalSendPort         int
	LocalSendAlias        string
	LocalSendPIN          string
	LocalSendAutoAccept   bool
	LocalSendTargetFolder string

	TLSMode           tlsutil.Mode
	TLSCertsDir       string
	TLSCertFile       string
	TLSKeyFile        string
	TLSAllowCGNAT     bool
	TLSOverlayDomains []string
	HTTPRedirectAddr  string

	JWTSecret      []byte
	JWTAlg         string
	JWTIssuer      string
	JWTAccessTTL   time.Duration
	JWTRefreshTTL  time.Duration
	SigningKeyPath string
	CLILocalAuth   bool

	StorageMasterKey []byte
	PQCProfile       crypto.SecurityProfile
	HashAlgorithm    string

	DBDriver       string
	DBLocalDir     string
	DBLocalSync    string
	DBHost         string
	DBPort         string
	DBUser         string
	DBPassword     string
	DBName         string
	DBSSLMode      string
	DBMaxOpenConns int
	DBMaxIdleConns int

	StorageDriver   string
	StorageBasePath string

	S3Endpoint     string
	S3Region       string
	S3Bucket       string
	S3AccessKey    string
	S3SecretKey    string
	S3UsePathStyle bool

	AutoUpdateMode               string
	AutoUpdateInterval           time.Duration
	AutoUpdateRepo               string
	AutoUpdatePubKey             string
	AutoUpdateAllowMesh          bool
	AutoUpdateAllowUnpinnedRelay bool
}

// PostgresDSN returns a PostgreSQL connection URI / key-value DSN.
func (c Config) PostgresDSN() string {
	return fmt.Sprintf(
		"host=%s port=%s user=%s password=%s dbname=%s sslmode=%s",
		c.DBHost, c.DBPort, c.DBUser, c.DBPassword, c.DBName, c.DBSSLMode,
	)
}

// ResolvedLogFile returns the effective rotating JSONL server log path, or "" if explicitly disabled ("off"/"none").
func (c Config) ResolvedLogFile() string {
	v := strings.TrimSpace(c.LogFile)
	if strings.EqualFold(v, "off") || strings.EqualFold(v, "none") {
		return ""
	}
	if v != "" {
		return v
	}
	base := strings.TrimSpace(c.DBLocalDir)
	if base == "" {
		return filepath.Join(".", "data", "logs", "server.log")
	}
	return filepath.Join(filepath.Dir(filepath.Clean(base)), "logs", "server.log")
}

// ResolvedPIDFile returns the path used to persist detached server PID & loopback control metadata.
func (c Config) ResolvedPIDFile() string {
	base := strings.TrimSpace(c.DBLocalDir)
	if base == "" {
		base = filepath.Join(".", "data", "state")
	}
	return filepath.Join(base, "go-share.pid")
}

// Load reads optional .env files (without overriding existing OS environment variables)
// and builds a validated Config.
func Load(envFiles ...string) (Config, error) {
	for _, f := range envFiles {
		if err := loadDotEnv(f); err != nil && !errors.Is(err, os.ErrNotExist) {
			return Config{}, fmt.Errorf("load env file %s: %w", f, err)
		}
	}

	nodeName := getEnv("NODE_NAME", mesh.DefaultNodeName())
	defaultInstance := "Go-Share"
	if nodeName != "" && nodeName != "Go-Share" {
		defaultInstance = "Go-Share (" + nodeName + ")"
	}
	defaultLocalSendAlias := "Go-Share (" + nodeName + ")"
	if strings.TrimSpace(nodeName) == "" {
		defaultLocalSendAlias = "Go-Share"
	}
	tlsCertsDir := getEnv("TLS_CERTS_DIR", "./data/certs")
	dbLocalDir := getEnv("DB_LOCAL_DIR", "./data/state")
	defaultSigningKeyPath := "./data/certs/signing-mldsa87.key"
	if filepath.IsAbs(tlsCertsDir) {
		defaultSigningKeyPath = filepath.Join(filepath.Clean(tlsCertsDir), "signing-mldsa87.key")
	}
	defaultAuditLogPath := "./data/audit/audit.jsonl"
	defaultTSStateDir := "./data/tsnet"
	if filepath.IsAbs(dbLocalDir) {
		defaultAuditLogPath = filepath.Join(filepath.Dir(filepath.Clean(dbLocalDir)), "audit", "audit.jsonl")
		defaultTSStateDir = filepath.Join(filepath.Dir(filepath.Clean(dbLocalDir)), "tsnet")
	}
	autoUpdatePubKey := getEnv("AUTO_UPDATE_PUBKEY", "")
	if autoUpdatePubKey == "" {
		autoUpdatePubKey = getEnv("GOSHARE_UPDATE_PUBKEY", "")
	}

	var err error
	cfg := Config{
		AppEnv:           getEnv("APP_ENV", "development"),
		HTTPAddr:         getEnv("HTTP_ADDR", ":8080"),
		LogLevel:         getEnv("LOG_LEVEL", "info"),
		LogFormat:        getEnv("LOG_FORMAT", "text"),
		LogFile:          getEnv("LOG_FILE", ""),
		BindMode:               getEnv("BIND_MODE", "lan"),
		PreferredInterface:     getEnv("PREFERRED_INTERFACE", ""),
		WANMode:                strings.ToLower(getEnv("WAN_MODE", WANModeOff)),
		TSControlURL:           getEnv("TS_CONTROL_URL", ""),
		TSAuthKey:              strings.TrimSpace(os.Getenv("TS_AUTHKEY")),
		TSHostname:             getEnv("TS_HOSTNAME", ""),
		TSStateDir:             getEnv("TS_STATE_DIR", defaultTSStateDir),
		PublicBaseURL:          getEnv("PUBLIC_BASE_URL", ""),
		RegistrationMode:       strings.ToLower(getEnv("REGISTRATION_MODE", RegistrationModeFirstUser)),
		BootstrapAdminEmail:    getEnv("BOOTSTRAP_ADMIN_EMAIL", ""),
		BootstrapAdminPassword: os.Getenv("BOOTSTRAP_ADMIN_PASSWORD"),
		NodeName:              nodeName,
		MDNSHostname:          getEnv("MDNS_HOSTNAME", mesh.DefaultMDNSHostname()),
		MDNSInstanceName:      getEnv("MDNS_INSTANCE_NAME", defaultInstance),
		LocalSendAlias:        getEnv("LOCALSEND_ALIAS", defaultLocalSendAlias),
		LocalSendPIN:          strings.TrimSpace(os.Getenv("LOCALSEND_PIN")),
		LocalSendTargetFolder: getEnv("LOCALSEND_TARGET_FOLDER", DefaultLocalSendTargetFolder),
		TLSCertsDir:      tlsCertsDir,
		TLSCertFile:      getEnv("TLS_CERT_FILE", ""),
		TLSKeyFile:       getEnv("TLS_KEY_FILE", ""),
		HTTPRedirectAddr: getEnv("HTTP_REDIRECT_ADDR", ""),
		JWTAlg:           strings.ToUpper(getEnv("JWT_ALG", "MLDSA87")),
		JWTIssuer:        getEnv("JWT_ISSUER", "go-share"),
		SigningKeyPath:   getEnv("SIGNING_KEY_PATH", defaultSigningKeyPath),
		AuditLogPath:     getEnv("AUDIT_LOG_PATH", defaultAuditLogPath),
		DBDriver:        strings.ToLower(getEnv("DB_DRIVER", "local")),
		DBLocalDir:      dbLocalDir,
		DBLocalSync:     strings.ToLower(getEnv("DB_LOCAL_SYNC", "full")),
		DBHost:          getEnv("DB_HOST", "localhost"),
		DBPort:          getEnv("DB_PORT", "5432"),
		DBUser:          getEnv("DB_USER", "goshare"),
		DBPassword:      getEnv("DB_PASSWORD", ""),
		DBName:          getEnv("DB_NAME", "goshare_db"),
		DBSSLMode:       getEnv("DB_SSLMODE", "disable"),
		StorageDriver:   strings.ToLower(getEnv("STORAGE_DRIVER", "local")),
		StorageBasePath: getEnv("STORAGE_BASE_PATH", "./uploads"),
		HashAlgorithm:   strings.ToLower(getEnv("HASH_ALGORITHM", "sha384")),
		S3Endpoint:      getEnv("S3_ENDPOINT", ""),
		S3Region:        getEnv("S3_REGION", "us-east-1"),
		S3Bucket:        getEnv("S3_BUCKET", ""),
		S3AccessKey:      getEnv("S3_ACCESS_KEY", ""),
		S3SecretKey:      getEnv("S3_SECRET_KEY", ""),
		AutoUpdateMode:   strings.ToLower(getEnv("AUTO_UPDATE_MODE", DefaultAutoUpdateMode)),
		AutoUpdateRepo:   getEnv("AUTO_UPDATE_REPO", DefaultAutoUpdateRepo),
		AutoUpdatePubKey: autoUpdatePubKey,
	}

	origins := getEnv("CORS_ALLOWED_ORIGINS", "")
	for _, part := range strings.Split(origins, ",") {
		if trimmed := strings.TrimSpace(part); trimmed != "" {
			cfg.CORSAllowedOrigins = append(cfg.CORSAllowedOrigins, trimmed)
		}
	}

	if cfg.MaxUploadBytes, err = getEnvInt64("MAX_UPLOAD_BYTES", DefaultMaxUploadBytes); err != nil {
		return Config{}, err
	}
	if cfg.FunnelMaxUploadBytes, err = getEnvInt64("FUNNEL_MAX_UPLOAD_BYTES", DefaultFunnelMaxUploadBytes); err != nil {
		return Config{}, err
	}
	if strings.TrimSpace(os.Getenv("FUNNEL_MAX_UPLOAD_BYTES")) != "" && cfg.FunnelMaxUploadBytes <= 0 {
		return Config{}, errors.New("FUNNEL_MAX_UPLOAD_BYTES must be positive")
	}
	if cfg.FunnelRateLimitRPS, err = getEnvFloat64("FUNNEL_RATE_LIMIT_RPS", DefaultFunnelRateLimitRPS); err != nil {
		return Config{}, err
	}
	if strings.TrimSpace(os.Getenv("FUNNEL_RATE_LIMIT_RPS")) != "" && cfg.FunnelRateLimitRPS <= 0 {
		return Config{}, errors.New("FUNNEL_RATE_LIMIT_RPS must be positive")
	}
	if cfg.DefaultUserQuotaBytes, err = getEnvInt64("DEFAULT_USER_QUOTA_BYTES", 0); err != nil {
		return Config{}, err
	}
	if cfg.MaxTotalStorageBytes, err = getEnvInt64("MAX_TOTAL_STORAGE_BYTES", 0); err != nil {
		return Config{}, err
	}
	if cfg.UploadSessionTTL, err = getEnvDuration("UPLOAD_SESSION_TTL", 24*time.Hour); err != nil {
		return Config{}, err
	}
	if cfg.RateLimitRPS, err = getEnvFloat64("RATE_LIMIT_RPS", 20); err != nil {
		return Config{}, err
	}
	if cfg.RateLimitBurst, err = getEnvInt("RATE_LIMIT_BURST", 40); err != nil {
		return Config{}, err
	}
	if cfg.LogMaxSizeMB, err = getEnvInt("LOG_MAX_SIZE_MB", 20); err != nil {
		return Config{}, err
	}
	if cfg.LogMaxBackups, err = getEnvInt("LOG_MAX_BACKUPS", 5); err != nil {
		return Config{}, err
	}
	if cfg.JWTAccessTTL, err = getEnvDuration("JWT_ACCESS_TTL", 15*time.Minute); err != nil {
		return Config{}, err
	}
	if cfg.JWTRefreshTTL, err = getEnvDuration("JWT_REFRESH_TTL", 7*24*time.Hour); err != nil {
		return Config{}, err
	}
	if cfg.CLILocalAuth, err = getEnvBool("CLI_LOCAL_AUTH", true); err != nil {
		return Config{}, err
	}
	if cfg.DBMaxOpenConns, err = getEnvInt("DB_MAX_OPEN_CONNS", 25); err != nil {
		return Config{}, err
	}
	if cfg.DBMaxIdleConns, err = getEnvInt("DB_MAX_IDLE_CONNS", 5); err != nil {
		return Config{}, err
	}
	if cfg.S3UsePathStyle, err = getEnvBool("S3_USE_PATH_STYLE", true); err != nil {
		return Config{}, err
	}
	if cfg.LANOnly, err = getEnvBool("LAN_ONLY", true); err != nil {
		return Config{}, err
	}
	if cfg.MDNSEnabled, err = getEnvBool("MDNS_ENABLED", true); err != nil {
		return Config{}, err
	}
	if cfg.StartupQR, err = getEnvBool("STARTUP_QR", true); err != nil {
		return Config{}, err
	}
	if strings.TrimSpace(os.Getenv("CLIPBOARD_SYNC")) != "" {
		cfg.ClipboardSyncExplicit = true
		if cfg.ClipboardSync, err = getEnvBool("CLIPBOARD_SYNC", true); err != nil {
			return Config{}, err
		}
	} else {
		cfg.ClipboardSync = true
	}
	if cfg.CompatLocalSend, err = getEnvBool("COMPAT_LOCALSEND", false); err != nil {
		return Config{}, err
	}
	if cfg.LocalSendPort, err = getEnvInt("LOCALSEND_PORT", DefaultLocalSendPort); err != nil {
		return Config{}, err
	}
	if cfg.LocalSendAutoAccept, err = getEnvBool("LOCALSEND_AUTO_ACCEPT", false); err != nil {
		return Config{}, err
	}
	if cfg.AutoUpdateInterval, err = getEnvDuration("AUTO_UPDATE_INTERVAL", DefaultAutoUpdateInterval); err != nil {
		return Config{}, err
	}
	if strings.TrimSpace(os.Getenv("AUTO_UPDATE_INTERVAL")) != "" && cfg.AutoUpdateInterval < MinAutoUpdateInterval {
		return Config{}, fmt.Errorf("AUTO_UPDATE_INTERVAL must be at least %s (got %s)", MinAutoUpdateInterval, cfg.AutoUpdateInterval)
	}
	if cfg.AutoUpdateAllowMesh, err = getEnvBool("AUTO_UPDATE_ALLOW_MESH", true); err != nil {
		return Config{}, err
	}
	if cfg.AutoUpdateAllowUnpinnedRelay, err = getEnvBool("AUTO_UPDATE_ALLOW_UNPINNED_RELAY", false); err != nil {
		return Config{}, err
	}
	if cfg.TLSAllowCGNAT, err = getEnvBool("TLS_ALLOW_CGNAT", false); err != nil {
		return Config{}, err
	}
	if rawOverlayDomains := strings.TrimSpace(os.Getenv("TLS_OVERLAY_DOMAINS")); rawOverlayDomains != "" {
		for _, part := range strings.Split(rawOverlayDomains, ",") {
			if trimmed := strings.TrimSpace(part); trimmed != "" {
				cfg.TLSOverlayDomains = append(cfg.TLSOverlayDomains, trimmed)
			}
		}
	}
	if rawCIDRs := strings.TrimSpace(os.Getenv("LAN_ALLOWED_CIDRS")); rawCIDRs != "" {
		cfg.LANAllowedCIDRs, err = lan.ParseCIDRs(strings.Split(rawCIDRs, ","))
		if err != nil {
			return Config{}, fmt.Errorf("LAN_ALLOWED_CIDRS: %w", err)
		}
	}
	if rawProxies := strings.TrimSpace(os.Getenv("TRUSTED_PROXIES")); rawProxies != "" {
		cfg.TrustedProxies, err = lan.ParseCIDRs(strings.Split(rawProxies, ","))
		if err != nil {
			return Config{}, fmt.Errorf("TRUSTED_PROXIES: %w", err)
		}
	}

	jwtSecret := os.Getenv("JWT_SECRET")
	if jwtSecret != "" {
		cfg.JWTSecret = []byte(jwtSecret)
	}

	if masterRaw := strings.TrimSpace(os.Getenv("STORAGE_MASTER_KEY")); masterRaw != "" {
		key, err := decodeKey32(masterRaw)
		if err != nil {
			return Config{}, fmt.Errorf("STORAGE_MASTER_KEY: %w", err)
		}
		cfg.StorageMasterKey = key
	}
	if cfg.PQCProfile, err = crypto.ParseSecurityProfile(os.Getenv("PQC_PROFILE")); err != nil {
		return Config{}, err
	}
	if cfg.TLSMode, err = tlsutil.ParseMode(os.Getenv("TLS_MODE")); err != nil {
		return Config{}, err
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// PlaceholderSecretWarnings returns human-readable warnings if known example/template
// secrets from .env.example or docker-compose.yml are configured.
func (c Config) PlaceholderSecretWarnings() []string {
	var warns []string
	if len(c.JWTSecret) > 0 {
		trimmed := strings.TrimSpace(string(c.JWTSecret))
		for _, bad := range placeholderJWTSecrets {
			if trimmed == bad {
				warns = append(warns, "JWT_SECRET uses an example placeholder value")
				break
			}
		}
	}
	if len(c.StorageMasterKey) == 32 && bytes.Equal(c.StorageMasterKey, placeholderMasterKeyBytes) {
		warns = append(warns, "STORAGE_MASTER_KEY uses the example placeholder value (0123456789abcdef...)")
	}
	return warns
}

// Validate enforces invariants on the loaded configuration.
func (c Config) Validate() error {
	jwtAlg := strings.ToUpper(strings.TrimSpace(c.JWTAlg))
	if jwtAlg != "" && jwtAlg != "HS256" && jwtAlg != "HS384" && jwtAlg != "MLDSA87" {
		return fmt.Errorf("unsupported JWT_ALG %q (expected HS256, HS384, or MLDSA87)", c.JWTAlg)
	}
	if jwtAlg != "MLDSA87" && len(c.JWTSecret) < 32 {
		return errors.New("JWT_SECRET is required and must be at least 32 bytes")
	}
	if jwtAlg == "MLDSA87" && strings.TrimSpace(c.SigningKeyPath) == "" {
		return errors.New("SIGNING_KEY_PATH is required when JWT_ALG=MLDSA87")
	}
	if strings.EqualFold(strings.TrimSpace(c.AppEnv), "production") {
		if warns := c.PlaceholderSecretWarnings(); len(warns) > 0 {
			return fmt.Errorf("refusing placeholder secret in production: %s (run `go-share init` to generate secure random secrets)", strings.Join(warns, "; "))
		}
	}
	if c.MaxUploadBytes < 0 {
		return errors.New("MAX_UPLOAD_BYTES must be non-negative (0 = unlimited)")
	}
	if c.JWTAccessTTL <= 0 || c.JWTRefreshTTL <= 0 {
		return errors.New("JWT TTL durations must be positive")
	}
	if c.DBDriver != "memory" && c.DBDriver != "local" && c.DBDriver != "postgres" {
		return fmt.Errorf("unsupported DB_DRIVER %q (expected memory, local, or postgres)", c.DBDriver)
	}
	if c.DBDriver == "local" {
		if strings.TrimSpace(c.DBLocalDir) == "" {
			return errors.New("DB_LOCAL_DIR is required when DB_DRIVER=local")
		}
		if c.DBLocalSync != "" && c.DBLocalSync != "full" && c.DBLocalSync != "normal" {
			return fmt.Errorf("unsupported DB_LOCAL_SYNC %q (expected full or normal)", c.DBLocalSync)
		}
	}
	if c.StorageDriver != "local" && c.StorageDriver != "s3" {
		return fmt.Errorf("unsupported STORAGE_DRIVER %q (expected local or s3)", c.StorageDriver)
	}
	if c.StorageDriver == "local" && strings.TrimSpace(c.StorageBasePath) == "" {
		return errors.New("STORAGE_BASE_PATH is required when STORAGE_DRIVER=local")
	}
	if c.StorageDriver == "s3" {
		if c.S3Endpoint == "" || c.S3Bucket == "" || c.S3AccessKey == "" || c.S3SecretKey == "" {
			return errors.New("S3_ENDPOINT, S3_BUCKET, S3_ACCESS_KEY, and S3_SECRET_KEY are required when STORAGE_DRIVER=s3")
		}
	}
	if len(c.StorageMasterKey) > 0 && len(c.StorageMasterKey) != 32 {
		return errors.New("STORAGE_MASTER_KEY must decode to exactly 32 bytes")
	}
	if c.PQCProfile != "" && !c.PQCProfile.IsValid() {
		return fmt.Errorf("unsupported PQC_PROFILE %q (expected hybrid or cnsa2)", c.PQCProfile)
	}
	if c.HashAlgorithm != "" && c.HashAlgorithm != "sha384" && c.HashAlgorithm != "sha512" {
		return fmt.Errorf("unsupported HASH_ALGORITHM %q (expected sha384 or sha512)", c.HashAlgorithm)
	}
	if c.TLSMode != "" && c.TLSMode != tlsutil.ModeOff && c.TLSMode != tlsutil.ModeAuto && c.TLSMode != tlsutil.ModeCustom {
		return fmt.Errorf("unsupported TLS_MODE %q (expected off, auto, or custom)", c.TLSMode)
	}
	if c.TLSMode == tlsutil.ModeAuto && strings.TrimSpace(c.TLSCertsDir) == "" {
		return errors.New("TLS_CERTS_DIR is required when TLS_MODE=auto")
	}
	if c.TLSMode == tlsutil.ModeCustom && (strings.TrimSpace(c.TLSCertFile) == "" || strings.TrimSpace(c.TLSKeyFile) == "") {
		return errors.New("TLS_CERT_FILE and TLS_KEY_FILE are required when TLS_MODE=custom")
	}
	bm := strings.ToLower(strings.TrimSpace(c.BindMode))
	if bm != "" && bm != "lan" && bm != "all" && bm != "loopback" && !strings.HasPrefix(bm, "interface:") {
		return fmt.Errorf("unsupported BIND_MODE %q (expected lan, loopback, all, or interface:<name>)", c.BindMode)
	}
	wm := strings.ToLower(strings.TrimSpace(c.WANMode))
	if wm != "" && wm != WANModeOff && wm != WANModeOverlay && wm != WANModeTSNet && wm != WANModeGuestFunnel {
		return fmt.Errorf("unsupported WAN_MODE %q (expected off, overlay, tsnet, or guest-funnel)", c.WANMode)
	}
	if rawCtrl := strings.TrimSpace(c.TSControlURL); rawCtrl != "" {
		u, err := url.Parse(rawCtrl)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || strings.TrimSpace(u.Host) == "" {
			return fmt.Errorf("TS_CONTROL_URL %q must be a valid http(s) URL (e.g. https://headscale.example.org)", c.TSControlURL)
		}
	}
	if c.FunnelMaxUploadBytes < 0 {
		return errors.New("FUNNEL_MAX_UPLOAD_BYTES must be positive")
	}
	if c.FunnelRateLimitRPS < 0 {
		return errors.New("FUNNEL_RATE_LIMIT_RPS must be positive")
	}
	for _, dom := range c.TLSOverlayDomains {
		clean := strings.Trim(strings.TrimSpace(dom), ".")
		if clean == "" {
			continue
		}
		if !tlsutil.IsPermittedOverlayDNS(clean, []string{clean}) {
			return fmt.Errorf("TLS_OVERLAY_DOMAINS: %q is not a permitted private/overlay DNS suffix", dom)
		}
	}
	rm := strings.ToLower(strings.TrimSpace(c.RegistrationMode))
	if rm != "" && rm != RegistrationModeFirstUser && rm != RegistrationModeOpen && rm != RegistrationModeClosed {
		return fmt.Errorf("unsupported REGISTRATION_MODE %q (expected first-user, open, or closed)", c.RegistrationMode)
	}
	if c.LocalSendPort < 0 || c.LocalSendPort > 65535 {
		return fmt.Errorf("LOCALSEND_PORT must be between 1 and 65535 (got %d)", c.LocalSendPort)
	}
	if strings.TrimSpace(c.LocalSendTargetFolder) != "" {
		if _, err := domain.SanitizeFolderPath(c.LocalSendTargetFolder); err != nil {
			return fmt.Errorf("LOCALSEND_TARGET_FOLDER: %w", err)
		}
	}
	um := strings.ToLower(strings.TrimSpace(c.AutoUpdateMode))
	if um != "" && um != AutoUpdateModeOff && um != AutoUpdateModeCheck && um != AutoUpdateModeApply && um != AutoUpdateModeMesh {
		return fmt.Errorf("unsupported AUTO_UPDATE_MODE %q (expected off, check, apply, or mesh)", c.AutoUpdateMode)
	}
	if c.AutoUpdateInterval != 0 && c.AutoUpdateInterval < MinAutoUpdateInterval {
		return fmt.Errorf("AUTO_UPDATE_INTERVAL must be at least %s (got %s)", MinAutoUpdateInterval, c.AutoUpdateInterval)
	}
	if strings.TrimSpace(c.AutoUpdateRepo) != "" && !isValidAutoUpdateRepo(c.AutoUpdateRepo) {
		return fmt.Errorf("AUTO_UPDATE_REPO %q must be in strict owner/repo format", c.AutoUpdateRepo)
	}
	return nil
}

func isValidAutoUpdateRepo(raw string) bool {
	s := strings.TrimSpace(raw)
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return false
	}
	for _, seg := range parts {
		if len(seg) == 0 || len(seg) > 100 || seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return false
		}
		for i := 0; i < len(seg); i++ {
			ch := seg[i]
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
			if i == 0 && !isAlphaNum {
				return false
			}
			if !isAlphaNum && ch != '-' && ch != '_' && ch != '.' {
				return false
			}
		}
	}
	return true
}

// EffectiveOverlayEnabled reports whether --wan=overlay, --wan=tsnet, or deprecated TLS_ALLOW_CGNAT=true is active.
func (c Config) EffectiveOverlayEnabled() bool {
	wm := strings.ToLower(strings.TrimSpace(c.WANMode))
	return wm == WANModeOverlay || wm == WANModeTSNet || c.TLSAllowCGNAT
}

// EffectiveWANMode returns the normalized active WAN mode ("off", "overlay", "tsnet", or "guest-funnel").
func (c Config) EffectiveWANMode() string {
	switch strings.ToLower(strings.TrimSpace(c.WANMode)) {
	case WANModeOverlay:
		return WANModeOverlay
	case WANModeTSNet:
		return WANModeTSNet
	case WANModeGuestFunnel:
		return WANModeGuestFunnel
	}
	if c.TLSAllowCGNAT {
		return WANModeOverlay
	}
	return WANModeOff
}

// EffectiveFunnelMaxUploadBytes returns the configured guest funnel upload ceiling (default 1 GiB).
func (c Config) EffectiveFunnelMaxUploadBytes() int64 {
	if c.FunnelMaxUploadBytes <= 0 {
		return DefaultFunnelMaxUploadBytes
	}
	return c.FunnelMaxUploadBytes
}

// EffectiveFunnelRateLimitRPS returns the configured guest funnel per-IP RPS ceiling (default 5).
func (c Config) EffectiveFunnelRateLimitRPS() float64 {
	if c.FunnelRateLimitRPS <= 0 {
		return DefaultFunnelRateLimitRPS
	}
	return c.FunnelRateLimitRPS
}

// EffectiveAllowedCIDRs returns the active CIDR allowlist (or nil when LAN_ONLY is disabled and no custom list is set).
func (c Config) EffectiveAllowedCIDRs() []netip.Prefix {
	if len(c.LANAllowedCIDRs) > 0 {
		return c.LANAllowedCIDRs
	}
	if c.LANOnly {
		if c.EffectiveOverlayEnabled() {
			return lan.OverlayPrivateCIDRs()
		}
		return lan.DefaultPrivateCIDRs()
	}
	return nil
}

func decodeKey32(raw string) ([]byte, error) {
	if len(raw) == 64 {
		if b, err := hex.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
		if b, err := enc.DecodeString(raw); err == nil && len(b) == 32 {
			return b, nil
		}
	}
	return nil, errors.New("must be a 32-byte hex (64 chars) or base64-encoded key")
}

func loadDotEnv(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}
		idx := strings.IndexByte(line, '=')
		if idx <= 0 {
			continue
		}
		key := strings.TrimSpace(line[:idx])
		val := strings.TrimSpace(line[idx+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		if _, exists := os.LookupEnv(key); !exists {
			_ = os.Setenv(key, val)
		}
	}
	return scanner.Err()
}

func getEnv(key, fallback string) string {
	if v, ok := os.LookupEnv(key); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}

func getEnvInt(key string, fallback int) (int, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	return n, nil
}

func getEnvInt64(key string, fallback int64) (int64, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseInt(v, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be an integer: %w", key, err)
	}
	return n, nil
}

func getEnvFloat64(key string, fallback float64) (float64, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	n, err := strconv.ParseFloat(v, 64)
	if err != nil {
		return 0, fmt.Errorf("%s must be a number: %w", key, err)
	}
	return n, nil
}

func getEnvBool(key string, fallback bool) (bool, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return false, fmt.Errorf("%s must be a boolean: %w", key, err)
	}
	return b, nil
}

func getEnvDuration(key string, fallback time.Duration) (time.Duration, error) {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return 0, fmt.Errorf("%s must be a valid duration: %w", key, err)
	}
	return d, nil
}
