package config

import (
	"os"
	"path/filepath"
	"testing"
	"time"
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

func TestWANModeOverlayCIDRsAndRegistrationConfig(t *testing.T) {
	for _, k := range []string{
		"APP_ENV", "JWT_ALG", "JWT_SECRET", "WAN_MODE", "TLS_ALLOW_CGNAT",
		"TLS_OVERLAY_DOMAINS", "LAN_ONLY", "LAN_ALLOWED_CIDRS",
		"REGISTRATION_MODE", "BOOTSTRAP_ADMIN_EMAIL", "BOOTSTRAP_ADMIN_PASSWORD",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	// Default pure-LAN (--wan=off) excludes 100.64.0.0/10 and defaults REGISTRATION_MODE=first-user.
	cfgOff, err := Load()
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfgOff.WANMode != WANModeOff || cfgOff.EffectiveOverlayEnabled() {
		t.Fatalf("expected default WANMode=off, got %q overlay=%v", cfgOff.WANMode, cfgOff.EffectiveOverlayEnabled())
	}
	if cfgOff.RegistrationMode != RegistrationModeFirstUser {
		t.Fatalf("expected default REGISTRATION_MODE=first-user, got %q", cfgOff.RegistrationMode)
	}
	for _, p := range cfgOff.EffectiveAllowedCIDRs() {
		if p.String() == "100.64.0.0/10" {
			t.Fatalf("pure-LAN mode must exclude CGNAT 100.64.0.0/10, got %v", cfgOff.EffectiveAllowedCIDRs())
		}
	}

	// WAN_MODE=overlay enables CGNAT + Tailscale IPv6 and custom overlay suffixes.
	t.Setenv("WAN_MODE", "overlay")
	t.Setenv("TLS_OVERLAY_DOMAINS", "home.arpa, corp.internal")
	t.Setenv("REGISTRATION_MODE", "closed")
	t.Setenv("BOOTSTRAP_ADMIN_EMAIL", "admin@lan.local")
	t.Setenv("BOOTSTRAP_ADMIN_PASSWORD", "SuperSecret123!")
	cfgOverlay, err := Load()
	if err != nil {
		t.Fatalf("Load overlay: %v", err)
	}
	if !cfgOverlay.EffectiveOverlayEnabled() || cfgOverlay.EffectiveWANMode() != WANModeOverlay {
		t.Fatalf("expected overlay enabled, got %+v", cfgOverlay)
	}
	foundCGNAT := false
	for _, p := range cfgOverlay.EffectiveAllowedCIDRs() {
		if p.String() == "100.64.0.0/10" {
			foundCGNAT = true
		}
	}
	if !foundCGNAT {
		t.Fatalf("expected 100.64.0.0/10 in overlay EffectiveAllowedCIDRs, got %v", cfgOverlay.EffectiveAllowedCIDRs())
	}
	if cfgOverlay.RegistrationMode != RegistrationModeClosed || cfgOverlay.BootstrapAdminEmail != "admin@lan.local" || cfgOverlay.BootstrapAdminPassword != "SuperSecret123!" {
		t.Fatalf("unexpected registration/bootstrap fields: %+v", cfgOverlay)
	}

	// Deprecated TLS_ALLOW_CGNAT=true still maps to overlay CIDRs when WAN_MODE is unset.
	t.Setenv("WAN_MODE", "")
	t.Setenv("TLS_OVERLAY_DOMAINS", "")
	t.Setenv("TLS_ALLOW_CGNAT", "true")
	cfgLegacy, err := Load()
	if err != nil {
		t.Fatalf("Load legacy TLS_ALLOW_CGNAT: %v", err)
	}
	if !cfgLegacy.EffectiveOverlayEnabled() {
		t.Fatal("expected TLS_ALLOW_CGNAT=true to enable overlay")
	}

	// Public domain in TLS_OVERLAY_DOMAINS must be rejected.
	t.Setenv("TLS_OVERLAY_DOMAINS", "example.com")
	if _, err := Load(); err == nil {
		t.Fatal("expected public domain in TLS_OVERLAY_DOMAINS to fail validation")
	}
	t.Setenv("TLS_OVERLAY_DOMAINS", "")

	// Unsupported WAN_MODE and REGISTRATION_MODE fail validation.
	t.Setenv("WAN_MODE", "public")
	if _, err := Load(); err == nil {
		t.Fatal("expected unsupported WAN_MODE=public to fail validation")
	}
	t.Setenv("WAN_MODE", "off")
	t.Setenv("REGISTRATION_MODE", "anyone")
	if _, err := Load(); err == nil {
		t.Fatal("expected unsupported REGISTRATION_MODE=anyone to fail validation")
	}
}

func TestLocalSendConfigDefaultsAndValidation(t *testing.T) {
	for _, k := range []string{
		"APP_ENV", "JWT_ALG", "JWT_SECRET", "NODE_NAME",
		"COMPAT_LOCALSEND", "LOCALSEND_PORT", "LOCALSEND_ALIAS",
		"LOCALSEND_PIN", "LOCALSEND_AUTO_ACCEPT", "LOCALSEND_TARGET_FOLDER",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	t.Setenv("NODE_NAME", "StudioMac")

	cfg, err := Load()
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfg.CompatLocalSend {
		t.Fatal("COMPAT_LOCALSEND must default to false (opt-in only)")
	}
	if cfg.LocalSendPort != DefaultLocalSendPort {
		t.Fatalf("expected LOCALSEND_PORT=%d, got %d", DefaultLocalSendPort, cfg.LocalSendPort)
	}
	if cfg.LocalSendAlias != "Go-Share (StudioMac)" {
		t.Fatalf("expected default alias 'Go-Share (StudioMac)', got %q", cfg.LocalSendAlias)
	}
	if cfg.LocalSendPIN != "" {
		t.Fatalf("expected empty default PIN, got %q", cfg.LocalSendPIN)
	}
	if cfg.LocalSendAutoAccept {
		t.Fatal("LOCALSEND_AUTO_ACCEPT must default to false (ask-first)")
	}
	if cfg.LocalSendTargetFolder != DefaultLocalSendTargetFolder {
		t.Fatalf("expected default target folder %q, got %q", DefaultLocalSendTargetFolder, cfg.LocalSendTargetFolder)
	}

	// Custom valid overrides
	t.Setenv("COMPAT_LOCALSEND", "true")
	t.Setenv("LOCALSEND_PORT", "54000")
	t.Setenv("LOCALSEND_ALIAS", "My Vault")
	t.Setenv("LOCALSEND_PIN", "123456")
	t.Setenv("LOCALSEND_AUTO_ACCEPT", "true")
	t.Setenv("LOCALSEND_TARGET_FOLDER", "Drops/LocalSend")
	cfgCustom, err := Load()
	if err != nil {
		t.Fatalf("Load custom LocalSend config: %v", err)
	}
	if !cfgCustom.CompatLocalSend || cfgCustom.LocalSendPort != 54000 || cfgCustom.LocalSendAlias != "My Vault" ||
		cfgCustom.LocalSendPIN != "123456" || !cfgCustom.LocalSendAutoAccept || cfgCustom.LocalSendTargetFolder != "Drops/LocalSend" {
		t.Fatalf("unexpected custom LocalSend config: %+v", cfgCustom)
	}

	// Invalid port fails validation
	t.Setenv("LOCALSEND_PORT", "70000")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid LOCALSEND_PORT=70000 to fail validation")
	}
	t.Setenv("LOCALSEND_PORT", "53317")

	// Traversal in target folder fails validation
	t.Setenv("LOCALSEND_TARGET_FOLDER", "../escape")
	if _, err := Load(); err == nil {
		t.Fatal("expected traversal LOCALSEND_TARGET_FOLDER to fail validation")
	}
}

func TestWANTSNetAndGuestFunnelConfig(t *testing.T) {
	for _, k := range []string{
		"APP_ENV", "JWT_ALG", "JWT_SECRET", "WAN_MODE", "TLS_ALLOW_CGNAT",
		"TS_CONTROL_URL", "TS_AUTHKEY", "TS_HOSTNAME", "TS_STATE_DIR",
		"FUNNEL_MAX_UPLOAD_BYTES", "FUNNEL_RATE_LIMIT_RPS", "DB_LOCAL_DIR",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	absStateDir := filepath.Join(t.TempDir(), "state")
	t.Setenv("DB_LOCAL_DIR", absStateDir)

	cfgDefault, err := Load()
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfgDefault.WANMode != WANModeOff || cfgDefault.EffectiveWANMode() != WANModeOff {
		t.Fatalf("expected immutable default WAN_MODE=off, got %q / %q", cfgDefault.WANMode, cfgDefault.EffectiveWANMode())
	}
	if cfgDefault.FunnelMaxUploadBytes != DefaultFunnelMaxUploadBytes {
		t.Fatalf("expected default FUNNEL_MAX_UPLOAD_BYTES=1GiB (%d), got %d", DefaultFunnelMaxUploadBytes, cfgDefault.FunnelMaxUploadBytes)
	}
	if cfgDefault.FunnelRateLimitRPS != DefaultFunnelRateLimitRPS {
		t.Fatalf("expected default FUNNEL_RATE_LIMIT_RPS=%v, got %v", DefaultFunnelRateLimitRPS, cfgDefault.FunnelRateLimitRPS)
	}
	wantTSDir := filepath.Join(filepath.Dir(absStateDir), "tsnet")
	if cfgDefault.TSStateDir != wantTSDir {
		t.Fatalf("expected derived TS_STATE_DIR=%q, got %q", wantTSDir, cfgDefault.TSStateDir)
	}

	// WAN_MODE=tsnet with Headscale TS_CONTROL_URL enables overlay CIDRs
	t.Setenv("WAN_MODE", "tsnet")
	t.Setenv("TS_CONTROL_URL", "https://headscale.example.org")
	t.Setenv("TS_AUTHKEY", "tskey-auth-secret")
	t.Setenv("TS_HOSTNAME", "goshare-studio")
	t.Setenv("TS_STATE_DIR", "/tmp/custom-tsnet")
	cfgTS, err := Load()
	if err != nil {
		t.Fatalf("Load tsnet: %v", err)
	}
	if cfgTS.EffectiveWANMode() != WANModeTSNet || !cfgTS.EffectiveOverlayEnabled() {
		t.Fatalf("expected tsnet mode with overlay CIDRs enabled, got %+v", cfgTS)
	}
	if cfgTS.TSControlURL != "https://headscale.example.org" || cfgTS.TSAuthKey != "tskey-auth-secret" ||
		cfgTS.TSHostname != "goshare-studio" || cfgTS.TSStateDir != "/tmp/custom-tsnet" {
		t.Fatalf("unexpected tsnet fields: %+v", cfgTS)
	}

	// WAN_MODE=guest-funnel keeps main LAN listener strictly pure-LAN (unless TLS_ALLOW_CGNAT=true)
	t.Setenv("WAN_MODE", "guest-funnel")
	t.Setenv("FUNNEL_MAX_UPLOAD_BYTES", "536870912")
	t.Setenv("FUNNEL_RATE_LIMIT_RPS", "2.5")
	cfgFunnel, err := Load()
	if err != nil {
		t.Fatalf("Load guest-funnel: %v", err)
	}
	if cfgFunnel.EffectiveWANMode() != WANModeGuestFunnel {
		t.Fatalf("expected EffectiveWANMode=guest-funnel, got %q", cfgFunnel.EffectiveWANMode())
	}
	if cfgFunnel.EffectiveOverlayEnabled() {
		t.Fatal("guest-funnel alone must not weaken main LAN allowlist to CGNAT")
	}
	if cfgFunnel.EffectiveFunnelMaxUploadBytes() != 536870912 || cfgFunnel.EffectiveFunnelRateLimitRPS() != 2.5 {
		t.Fatalf("unexpected funnel limits: bytes=%d rps=%v", cfgFunnel.EffectiveFunnelMaxUploadBytes(), cfgFunnel.EffectiveFunnelRateLimitRPS())
	}

	// Invalid TS_CONTROL_URL rejected
	t.Setenv("TS_CONTROL_URL", "ftp://bad-scheme")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid TS_CONTROL_URL to fail validation")
	}
	t.Setenv("TS_CONTROL_URL", "")

	// Zero/negative funnel limits rejected
	t.Setenv("FUNNEL_MAX_UPLOAD_BYTES", "0")
	if _, err := Load(); err == nil {
		t.Fatal("expected FUNNEL_MAX_UPLOAD_BYTES=0 to fail validation")
	}
	t.Setenv("FUNNEL_MAX_UPLOAD_BYTES", "1048576")
	t.Setenv("FUNNEL_RATE_LIMIT_RPS", "-1")
	if _, err := Load(); err == nil {
		t.Fatal("expected negative FUNNEL_RATE_LIMIT_RPS to fail validation")
	}
}

func TestCORSDefaultSameOriginAndExplicitOverride(t *testing.T) {
	for _, k := range []string{"APP_ENV", "JWT_ALG", "JWT_SECRET", "CORS_ALLOWED_ORIGINS"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	// F-01: Default CORS_ALLOWED_ORIGINS must be empty (same-origin only), never "*".
	cfgDefault, err := Load()
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if len(cfgDefault.CORSAllowedOrigins) != 0 {
		t.Fatalf("SECURITY FAILURE (F-01): expected empty default CORSAllowedOrigins, got %v", cfgDefault.CORSAllowedOrigins)
	}

	// Explicit env configuration continues to work cleanly.
	t.Setenv("CORS_ALLOWED_ORIGINS", "http://localhost:3000, https://portal.home.arpa")
	cfgExplicit, err := Load()
	if err != nil {
		t.Fatalf("Load explicit CORS_ALLOWED_ORIGINS: %v", err)
	}
	if len(cfgExplicit.CORSAllowedOrigins) != 2 ||
		cfgExplicit.CORSAllowedOrigins[0] != "http://localhost:3000" ||
		cfgExplicit.CORSAllowedOrigins[1] != "https://portal.home.arpa" {
		t.Fatalf("unexpected explicit CORSAllowedOrigins: %v", cfgExplicit.CORSAllowedOrigins)
	}
}

func TestClipboardSyncDefaultsOnAndTracksExplicitEnv(t *testing.T) {
	for _, k := range []string{"APP_ENV", "JWT_ALG", "JWT_SECRET", "CLIPBOARD_SYNC"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	cfgDefault, err := Load()
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if !cfgDefault.ClipboardSync || cfgDefault.ClipboardSyncExplicit {
		t.Fatalf("expected ClipboardSync=true ClipboardSyncExplicit=false by default, got sync=%v explicit=%v", cfgDefault.ClipboardSync, cfgDefault.ClipboardSyncExplicit)
	}

	t.Setenv("CLIPBOARD_SYNC", "false")
	cfgOff, err := Load()
	if err != nil {
		t.Fatalf("Load CLIPBOARD_SYNC=false: %v", err)
	}
	if cfgOff.ClipboardSync || !cfgOff.ClipboardSyncExplicit {
		t.Fatalf("expected ClipboardSync=false ClipboardSyncExplicit=true, got sync=%v explicit=%v", cfgOff.ClipboardSync, cfgOff.ClipboardSyncExplicit)
	}

	t.Setenv("CLIPBOARD_SYNC", "true")
	cfgOn, err := Load()
	if err != nil {
		t.Fatalf("Load CLIPBOARD_SYNC=true: %v", err)
	}
	if !cfgOn.ClipboardSync || !cfgOn.ClipboardSyncExplicit {
		t.Fatalf("expected ClipboardSync=true ClipboardSyncExplicit=true, got sync=%v explicit=%v", cfgOn.ClipboardSync, cfgOn.ClipboardSyncExplicit)
	}
}

func TestAutoUpdateConfigDefaultsAndValidation(t *testing.T) {
	for _, k := range []string{
		"APP_ENV", "JWT_ALG", "JWT_SECRET",
		"AUTO_UPDATE_MODE", "AUTO_UPDATE_INTERVAL", "AUTO_UPDATE_REPO",
		"AUTO_UPDATE_PUBKEY", "GOSHARE_UPDATE_PUBKEY",
		"AUTO_UPDATE_ALLOW_MESH", "AUTO_UPDATE_ALLOW_UNPINNED_RELAY",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	// Pure-LAN safe defaults: mode=off, interval=6h, repo=Sambit003/go-share, allowMesh=true, allowUnpinnedRelay=false.
	cfgDef, err := Load()
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if cfgDef.AutoUpdateMode != AutoUpdateModeOff {
		t.Fatalf("expected default AUTO_UPDATE_MODE=off, got %q", cfgDef.AutoUpdateMode)
	}
	if cfgDef.AutoUpdateInterval != 6*time.Hour {
		t.Fatalf("expected default AUTO_UPDATE_INTERVAL=6h, got %s", cfgDef.AutoUpdateInterval)
	}
	if cfgDef.AutoUpdateRepo != DefaultAutoUpdateRepo {
		t.Fatalf("expected default AUTO_UPDATE_REPO=%q, got %q", DefaultAutoUpdateRepo, cfgDef.AutoUpdateRepo)
	}
	if cfgDef.AutoUpdatePubKey != "" {
		t.Fatalf("expected empty default AUTO_UPDATE_PUBKEY, got %q", cfgDef.AutoUpdatePubKey)
	}
	if !cfgDef.AutoUpdateAllowMesh {
		t.Fatal("expected default AUTO_UPDATE_ALLOW_MESH=true")
	}
	if cfgDef.AutoUpdateAllowUnpinnedRelay {
		t.Fatal("expected default AUTO_UPDATE_ALLOW_UNPINNED_RELAY=false")
	}

	// Fallback to GOSHARE_UPDATE_PUBKEY when AUTO_UPDATE_PUBKEY is unset, and override when set.
	t.Setenv("GOSHARE_UPDATE_PUBKEY", "/etc/go-share/release.pub")
	cfgFallback, err := Load()
	if err != nil {
		t.Fatalf("Load GOSHARE_UPDATE_PUBKEY fallback: %v", err)
	}
	if cfgFallback.AutoUpdatePubKey != "/etc/go-share/release.pub" {
		t.Fatalf("expected fallback pubkey, got %q", cfgFallback.AutoUpdatePubKey)
	}
	t.Setenv("AUTO_UPDATE_PUBKEY", "https://github.com/Sambit003/go-share/release.pub")
	cfgOverride, err := Load()
	if err != nil {
		t.Fatalf("Load AUTO_UPDATE_PUBKEY override: %v", err)
	}
	if cfgOverride.AutoUpdatePubKey != "https://github.com/Sambit003/go-share/release.pub" {
		t.Fatalf("expected AUTO_UPDATE_PUBKEY override, got %q", cfgOverride.AutoUpdatePubKey)
	}

	// Valid custom settings
	for _, mode := range []string{"off", "check", "apply", "mesh"} {
		t.Setenv("AUTO_UPDATE_MODE", mode)
		t.Setenv("AUTO_UPDATE_INTERVAL", "15m")
		t.Setenv("AUTO_UPDATE_REPO", "MyOrg-1/go_share.fork")
		t.Setenv("AUTO_UPDATE_ALLOW_MESH", "false")
		t.Setenv("AUTO_UPDATE_ALLOW_UNPINNED_RELAY", "true")
		c, err := Load()
		if err != nil {
			t.Fatalf("Load valid mode=%s: %v", mode, err)
		}
		if c.AutoUpdateMode != mode || c.AutoUpdateInterval != 15*time.Minute || c.AutoUpdateAllowMesh || !c.AutoUpdateAllowUnpinnedRelay {
			t.Fatalf("unexpected custom auto-update config: %+v", c)
		}
	}

	// Invalid mode rejected
	t.Setenv("AUTO_UPDATE_MODE", "auto")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid AUTO_UPDATE_MODE=auto to fail")
	}
	t.Setenv("AUTO_UPDATE_MODE", "check")

	// Interval < 15m or zero or invalid rejected
	for _, badInt := range []string{"5m", "14m59s", "0s", "-1h", "notaduration"} {
		t.Setenv("AUTO_UPDATE_INTERVAL", badInt)
		if _, err := Load(); err == nil {
			t.Fatalf("expected AUTO_UPDATE_INTERVAL=%q to fail validation", badInt)
		}
	}
	t.Setenv("AUTO_UPDATE_INTERVAL", "30m")

	// Invalid repo format rejected
	for _, badRepo := range []string{"onlyowner", "a/b/c", "../evil", "owner/..", "https://github.com/a/b", "owner/repo?x=1", "/repo", "owner/"} {
		t.Setenv("AUTO_UPDATE_REPO", badRepo)
		if _, err := Load(); err == nil {
			t.Fatalf("expected invalid AUTO_UPDATE_REPO=%q to fail validation", badRepo)
		}
	}
}

func TestCLILocalAuthConfigDefaultsAndParsing(t *testing.T) {
	for _, k := range []string{"APP_ENV", "JWT_ALG", "JWT_SECRET", "CLI_LOCAL_AUTH"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	cfgDefault, err := Load()
	if err != nil {
		t.Fatalf("Load default: %v", err)
	}
	if !cfgDefault.CLILocalAuth {
		t.Fatal("expected CLI_LOCAL_AUTH to default to true")
	}

	t.Setenv("CLI_LOCAL_AUTH", "false")
	cfgOff, err := Load()
	if err != nil {
		t.Fatalf("Load CLI_LOCAL_AUTH=false: %v", err)
	}
	if cfgOff.CLILocalAuth {
		t.Fatal("expected CLI_LOCAL_AUTH=false to disable local CLI auth")
	}

	t.Setenv("CLI_LOCAL_AUTH", "true")
	cfgOn, err := Load()
	if err != nil {
		t.Fatalf("Load CLI_LOCAL_AUTH=true: %v", err)
	}
	if !cfgOn.CLILocalAuth {
		t.Fatal("expected CLI_LOCAL_AUTH=true to enable local CLI auth")
	}

	t.Setenv("CLI_LOCAL_AUTH", "not-a-bool")
	if _, err := Load(); err == nil {
		t.Fatal("expected invalid CLI_LOCAL_AUTH value to fail Load")
	}
}
