package main

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/bootstrap"
	"go-share/internal/buildinfo"
	"go-share/internal/clipbridge"
	"go-share/internal/clipboard"
	"go-share/internal/compat/localsend"
	"go-share/internal/config"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/httpapi"
	"go-share/internal/lan"
	"go-share/internal/logging"
	"go-share/internal/mesh"
	"go-share/internal/presence"
	"go-share/internal/qr"
	"go-share/internal/repository"
	"go-share/internal/repository/localdb"
	"go-share/internal/repository/memory"
	"go-share/internal/repository/postgres"
	"go-share/internal/rooms"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
	"go-share/internal/updater"
	"go-share/internal/wan"
	"go-share/migrations"
)

func main() {
	if err := runCLI(os.Args[1:], os.Stdin, os.Stdout, os.Stderr); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return
		}
		termui.New(os.Stderr).ErrorWithHint(err)
		os.Exit(1)
	}
}

func runCLI(args []string, in io.Reader, out, errOut io.Writer) error {
	err := runCLIDispatch(args, in, out, errOut)
	if errors.Is(err, flag.ErrHelp) {
		return nil
	}
	return err
}

func runCLIDispatch(args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) == 0 {
		return runServe(nil, out, errOut)
	}

	switch args[0] {
	case "serve":
		return runServe(args[1:], out, errOut)
	case "start":
		return runStart(args[1:], out, errOut)
	case "stop":
		return runStop(args[1:], out, errOut)
	case "restart":
		return runRestart(args[1:], out, errOut)
	case "logs":
		return runLogs(args[1:], out, errOut)
	case "login":
		return runLoginIO(args[1:], in, out, errOut)
	case "logout":
		return runLogoutIO(args[1:], out, errOut)
	case "qr":
		return runQR(args[1:], out, errOut)
	case "setup", "guide", "welcome":
		return runGuideIO(args[1:], in, out, errOut)
	case "init":
		return runInit(args[1:], in, out, errOut)
	case "doctor":
		return runDoctor(args[1:], out, errOut)
	case "status":
		return runStatus(args[1:], out, errOut)
	case "open":
		return runOpen(args[1:], out, errOut)
	case "trust-ca":
		return runTrustCA(args[1:], out, errOut)
	case "tls":
		return runTLS(args[1:], out, errOut)
	case "discover":
		return runDiscover(args[1:], out, errOut)
	case "devices":
		return runDevicesIO(args[1:], in, out, errOut)
	case "mesh":
		return runMeshIO(args[1:], in, out, errOut)
	case "send":
		return runSend(args[1:], out, errOut)
	case "watch":
		return runWatch(args[1:], out, errOut)
	case "sync":
		return runSync(args[1:], out, errOut)
	case "clip":
		return runClip(args[1:], in, out, errOut)
	case "beam":
		return runBeam(args[1:], out, errOut)
	case "verify":
		return runVerify(args[1:], out, errOut)
	case "audit-verify":
		return runAuditVerify(args[1:], out, errOut)
	case "sign-file":
		return runSignFile(args[1:], out, errOut)
	case "backup":
		return runBackup(args[1:], out, errOut)
	case "restore":
		return runRestore(args[1:], out, errOut)
	case "update":
		return runUpdate(args[1:], out, errOut)
	case "__update-restart":
		return runUpdateRestartHelper(args[1:], out, errOut)
	case "tray":
		return runTray(args[1:], out, errOut)
	case "context-menu":
		return runContextMenu(args[1:], out, errOut)
	case "version", "--version", "-v":
		fmt.Fprintln(out, buildinfo.String())
		return nil
	case "help", "-h", "--help":
		printUsage(out)
		return nil
	default:
		// Backward compatibility: flags passed directly without a subcommand target `serve`.
		if strings.HasPrefix(args[0], "-") {
			return runServe(args, out, errOut)
		}
		printUsage(errOut)
		return fmt.Errorf("unknown command %q", args[0])
	}
}

func printUsage(w io.Writer) {
	ui := termui.New(w)
	sep := " · "
	if !ui.Caps.Unicode {
		sep = " - "
	}

	fmt.Fprintf(w, "\n  %s %s %s %s %s\n\n",
		ui.BrandMark(),
		ui.Bold("Go-Share"),
		ui.Muted(buildinfo.Version),
		ui.Muted(strings.TrimSpace(sep)),
		ui.Muted("Private Wi-Fi file sharing"),
	)

	fmt.Fprintf(w, "  %s\n", ui.Bold("Quick Start"))
	fmt.Fprintf(w, "    %-21s %s\n", "go-share", ui.Muted("Start sharing & show QR code for your phone"))
	fmt.Fprintf(w, "    %-21s %s\n", "go-share --quick", ui.Muted("Instant guest link + 6-digit PIN (no setup)"))
	fmt.Fprintf(w, "    %-21s %s\n", "go-share send <file>", ui.Muted("Send a file straight from this terminal"))
	fmt.Fprintf(w, "    %-21s %s\n\n", "go-share setup", ui.Muted("Resumable first-time setup wizard (alias: guide)"))

	type helpItem struct {
		cmd  string
		desc string
	}
	type helpGroup struct {
		title string
		items []helpItem
	}

	fmt.Fprintf(w, "  %s\n", ui.Bold("Usage"))
	fmt.Fprintf(w, "    %s\n", "go-share [command] [flags]")
	fmt.Fprintf(w, "    %s\n\n", ui.Muted("go-share init | go-share login | go-share logout"))

	groups := []helpGroup{
		{
			title: "Server & Lifecycle",
			items: []helpItem{
				{"serve", "Start server (-d, --quick, --wan, --compat localsend)"},
				{"start", "Run in the background"},
				{"stop", "Stop the background server"},
				{"restart", "Restart the background server"},
				{"status", "Check if Go-Share is running (--qr, --verbose)"},
				{"qr", "Show phone QR code (--ip, --trust, --portal, --verbose)"},
				{"open", "Open Go-Share in your web browser (--no-login)"},
				{"logs", "View live activity logs (-f, --json)"},
			},
		},
		{
			title: "Transfer & Sync",
			items: []helpItem{
				{"send <path>", "Send a file or folder (--to | --all)"},
				{"watch <dir>", "Auto-send files as they change in a folder"},
				{"sync <dir>", "Keep a folder in sync across your devices"},
				{"clip", "Share your clipboard (get, set, sync)"},
				{"beam <target>", "Send a link or note to a paired device"},
			},
		},
		{
			title: "Devices, Sign-In & Security",
			items: []helpItem{
				{"login", "Sign in once for terminal commands"},
				{"logout", "Sign out and remove saved login (--all)"},
				{"discover", "Find other Go-Share devices on this Wi-Fi"},
				{"devices", "List or rename connected phones and paired computers"},
				{"mesh", "Pair & manage devices (peers, pair, rename, unpair, update)"},
				{"tls", "Turn on HTTPS or rotate certs (enable, --overlay)"},
				{"trust-ca", "Remove browser warnings on this computer"},
			},
		},
		{
			title: "Setup, Checks & Backup",
			items: []helpItem{
				{"setup", "Resumable first-time setup wizard (aliases: guide, welcome)"},
				{"init", "Create a fresh config file with secure keys"},
				{"doctor", "Check setup, browser trust, firewall & discovery"},
				{"verify", "Verify a file's signature offline"},
				{"audit-verify", "Verify the tamper-evident activity log offline"},
				{"sign-file", "Sign a local file"},
				{"backup", "Save a verified backup archive"},
				{"restore", "Restore from a backup archive"},
			},
		},
		{
			title: "Desktop & Updates",
			items: []helpItem{
				{"tray", "Run the menu bar / system tray app"},
				{"context-menu", "Add right-click 'Send with Go-Share'"},
				{"update", "Install updates or configure auto-update (--auto, --restart)"},
				{"version", "Show version info"},
			},
		},
	}

	for _, g := range groups {
		fmt.Fprintf(w, "  %s\n", ui.Bold(g.title))
		for _, it := range g.items {
			fmt.Fprintf(w, "    %-15s %s\n", it.cmd, ui.Muted(it.desc))
		}
		fmt.Fprintln(w)
	}

	fmt.Fprintf(w, "  %s\n", ui.Bold("Key Flags"))
	fmt.Fprintf(w, "    %-37s %s\n", "--wan off|overlay|tsnet|guest-funnel", ui.Muted("Remote access (default: Wi-Fi only)"))
	fmt.Fprintf(w, "    %-37s %s\n", "--compat localsend", ui.Muted("Accept files from LocalSend apps"))
	fmt.Fprintf(w, "    %-37s %s\n", "--quick [--quick-ttl 30m]", ui.Muted("Temporary Wi-Fi Instant Drop PIN"))
	fmt.Fprintf(w, "    %s\n\n", ui.Muted("-d, --detach · --no-qr · --no-banner · --insecure-http · --config"))

	ui.Hint("run `go-share <command> --help` for full flag details.")
}

func runInit(args []string, in io.Reader, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("init", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var opts bootstrap.InitOptions
	fs.StringVar(&opts.ConfigPath, "config", "", "Path to configuration file (default: OS user config directory)")
	fs.StringVar(&opts.DataDir, "data-dir", "", "Path to data directory for uploads and certs")
	fs.StringVar(&opts.HTTPAddr, "http-addr", "", "Listen address (default :8443 for HTTPS, or :8080 with --insecure-http)")
	fs.BoolVar(&opts.InsecureHTTP, "insecure-http", false, "Initialize with plain HTTP (TLS_MODE=off) instead of enforced HTTPS")
	fs.StringVar(&opts.DBDriver, "db-driver", "local", "Database driver (local, memory, or postgres)")
	fs.StringVar(&opts.StorageDriver, "storage-driver", "local", "Storage driver (local or s3)")
	fs.BoolVar(&opts.NonInteractive, "non-interactive", false, "Skip interactive prompts and apply defaults/flags")
	fs.BoolVar(&opts.Force, "force", false, "Overwrite an existing configuration file")

	if err := fs.Parse(args); err != nil {
		return err
	}
	_, err := bootstrap.RunInteractive(in, out, opts)
	return err
}

func runDoctor(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("doctor", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		configPath  string
		healthcheck bool
		timeout     time.Duration
	)
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.BoolVar(&healthcheck, "healthcheck", false, "Probe local /healthz over HTTP or HTTPS (trusting local CA) and exit 0 on 200 or 1 otherwise")
	fs.DurationVar(&timeout, "timeout", 3*time.Second, "Timeout for --healthcheck HTTP probe")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if healthcheck {
		return runDoctorHealthcheck(configPath, timeout)
	}

	resolved := resolveExistingConfigPath(configPath)
	report, err := bootstrap.Doctor(resolved)
	if err != nil {
		return err
	}

	ui := termui.New(out)
	var passed, warnings, failed int
	nameW := 20
	for _, c := range report.Checks {
		label := c.Name
		if ui.Caps.IsTTY {
			label = doctorFriendlyLabel(c.Name)
		}
		if len(label) > nameW {
			nameW = len(label)
		}
		switch c.Status {
		case bootstrap.StatusOK:
			passed++
		case bootstrap.StatusWarn:
			warnings++
		case bootstrap.StatusFail:
			failed++
		}
	}

	ruleW := ui.Caps.Width - 4
	if ruleW > 68 {
		ruleW = 68
	}
	if ruleW < 24 {
		ruleW = 24
	}
	sep := " · "
	if !ui.Caps.Unicode {
		sep = " - "
	}

	if ui.Caps.IsTTY {
		fmt.Fprintln(out)
		ui.Header("Health Check", "Checks your settings, browser trust, firewall, and Wi-Fi discovery")
		for _, c := range report.Checks {
			var badge string
			switch c.Status {
			case bootstrap.StatusOK:
				badge = ui.BadgeSignal("OK  ")
			case bootstrap.StatusWarn:
				badge = ui.BadgeWarn("WARN")
			case bootstrap.StatusFail:
				badge = ui.BadgeDanger("FAIL")
			default:
				badge = ui.BadgeMuted(fmt.Sprintf("%-4s", c.Status))
			}
			paddedName := fmt.Sprintf("%-*s", nameW, doctorFriendlyLabel(c.Name))
			fmt.Fprintf(out, "  %s  %s  %s\n", badge, ui.Muted(paddedName), termui.Sanitize(c.Message))
		}
	} else {
		fmt.Fprintln(out, "Go-Share Configuration Doctor")
		fmt.Fprintln(out, "-----------------------------")
		for _, c := range report.Checks {
			fmt.Fprintf(out, "[%-4s] %-*s  %s\n", c.Status, nameW, c.Name, termui.Sanitize(c.Message))
		}
	}

	fmt.Fprintf(out, "  %s\n", ui.Rule(ruleW))
	warnLabel := "warnings"
	if warnings == 1 {
		warnLabel = "warning"
	}
	passPart := fmt.Sprintf("%d passed", passed)
	if passed > 0 && failed == 0 {
		passPart = ui.Signal(passPart)
	} else {
		passPart = ui.Muted(passPart)
	}
	warnPart := fmt.Sprintf("%d %s", warnings, warnLabel)
	if warnings > 0 {
		warnPart = ui.Warn(warnPart)
	} else {
		warnPart = ui.Muted(warnPart)
	}
	failPart := fmt.Sprintf("%d failed", failed)
	if failed > 0 {
		failPart = ui.DangerBold(failPart)
	} else {
		failPart = ui.Muted(failPart)
	}
	fmt.Fprintf(out, "  %s%s%s%s%s\n", passPart, ui.Muted(sep), warnPart, ui.Muted(sep), failPart)
	if ui.Caps.IsTTY {
		if warnings > 0 && failed == 0 {
			ui.Hint("follow the WARN lines above for the smoothest experience, or run `go-share status --verbose` for technical details.")
		} else {
			ui.Hint("run `go-share status --verbose` for certificates, Node ID, and log paths.")
		}
	}

	if !report.Healthy {
		return errors.New("one or more health checks failed")
	}
	return nil
}

func doctorFriendlyLabel(name string) string {
	switch name {
	case "config_file":
		return "Settings file"
	case "config_permissions":
		return "Settings privacy"
	case "config_validation":
		return "Settings check"
	case "jwt_secret":
		return "Sign-in security"
	case "storage_master_key":
		return "File encryption"
	case "placeholder_secrets":
		return "Default passwords"
	case "localdb_writability":
		return "App data folder"
	case "storage_writability":
		return "Uploads folder"
	case "ca_trust":
		return "Browser trust"
	case "mdns_advertise":
		return "Nearby discovery"
	case "macos_firewall":
		return "macOS firewall"
	default:
		return name
	}
}

func runDoctorHealthcheck(configPath string, timeout time.Duration) error {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	resolved := resolveExistingConfigPath(configPath)
	var (
		cfg config.Config
		err error
	)
	if resolved != "" {
		cfg, err = config.Load(resolved)
	} else {
		cfg, err = config.Load()
	}
	if err != nil {
		// Fall back to direct env/defaults so container healthchecks still probe the active listener
		// even if an unrelated validation field is absent.
		tlsMode, _ := tlsutil.ParseMode(os.Getenv("TLS_MODE"))
		addr := strings.TrimSpace(os.Getenv("HTTP_ADDR"))
		if addr == "" {
			if tlsMode == tlsutil.ModeAuto || tlsMode == tlsutil.ModeCustom {
				addr = ":8443"
			} else {
				addr = ":8080"
			}
		}
		certsDir := strings.TrimSpace(os.Getenv("TLS_CERTS_DIR"))
		if certsDir == "" {
			certsDir = "./data/certs"
		}
		cfg = config.Config{
			HTTPAddr:    addr,
			BindMode:    strings.TrimSpace(os.Getenv("BIND_MODE")),
			TLSMode:     tlsMode,
			TLSCertsDir: certsDir,
			TLSCertFile: strings.TrimSpace(os.Getenv("TLS_CERT_FILE")),
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	return probeLocalHealthz(ctx, cfg, timeout)
}

func buildLocalHealthTarget(cfg config.Config, listenAddr string) (healthURL, caFile string) {
	scheme := "http"
	if cfg.TLSMode == tlsutil.ModeAuto || cfg.TLSMode == tlsutil.ModeCustom {
		scheme = "https"
	}
	host := "127.0.0.1"
	port := "8080"
	if scheme == "https" {
		port = "8443"
	}
	addr := strings.TrimSpace(listenAddr)
	if addr == "" {
		addr = strings.TrimSpace(cfg.HTTPAddr)
	}
	if h, p, err := net.SplitHostPort(addr); err == nil {
		if h != "" && h != "0.0.0.0" && h != "::" {
			host = strings.Trim(h, "[]")
		}
		if p != "" {
			port = p
		}
	}
	if cfg.TLSMode == tlsutil.ModeAuto && strings.TrimSpace(cfg.TLSCertsDir) != "" {
		caFile = filepath.Join(cfg.TLSCertsDir, "ca.crt")
	} else if cfg.TLSMode == tlsutil.ModeCustom && strings.TrimSpace(cfg.TLSCertFile) != "" {
		caFile = cfg.TLSCertFile
	}
	return fmt.Sprintf("%s://%s/healthz", scheme, net.JoinHostPort(host, port)), caFile
}

func probeLocalHealthz(ctx context.Context, cfg config.Config, timeout time.Duration) error {
	scheme := "http"
	if cfg.TLSMode == tlsutil.ModeAuto || cfg.TLSMode == tlsutil.ModeCustom {
		scheme = "https"
	}
	host := "127.0.0.1"
	port := "8080"
	if scheme == "https" {
		port = "8443"
	}
	if h, p, err := net.SplitHostPort(strings.TrimSpace(cfg.HTTPAddr)); err == nil {
		if h != "" && h != "0.0.0.0" && h != "::" {
			host = strings.Trim(h, "[]")
		}
		if p != "" {
			port = p
		}
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.BindMode)), "interface:") {
		if eps, err := lan.DiscoverEndpoints(); err == nil {
			if bound, err := lan.ResolveBindAddr(cfg.HTTPAddr, cfg.BindMode, eps); err == nil {
				if h, p, err := net.SplitHostPort(bound); err == nil && h != "" {
					host = strings.Trim(h, "[]")
					if p != "" {
						port = p
					}
				}
			}
		}
	}

	targetURL := fmt.Sprintf("%s://%s/healthz", scheme, net.JoinHostPort(host, port))
	tr := &http.Transport{Proxy: nil}
	if scheme == "https" {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if cfg.TLSMode == tlsutil.ModeAuto && strings.TrimSpace(cfg.TLSCertsDir) != "" {
			if caPEM, rErr := os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt")); rErr == nil {
				pool.AppendCertsFromPEM(caPEM)
			}
		} else if cfg.TLSMode == tlsutil.ModeCustom && strings.TrimSpace(cfg.TLSCertFile) != "" {
			if certPEM, rErr := os.ReadFile(cfg.TLSCertFile); rErr == nil {
				pool.AppendCertsFromPEM(certPEM)
			}
		}
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return err
	}
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("healthcheck %s failed: %w", targetURL, err)
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("healthcheck %s returned HTTP %d", targetURL, resp.StatusCode)
	}
	return nil
}

func runDiscover(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("discover", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		timeout     time.Duration
		serviceType string
	)
	fs.DurationVar(&timeout, "timeout", 2*time.Second, "Discovery browse timeout")
	fs.StringVar(&serviceType, "service", mdns.DefaultServiceType, "DNS-SD service type to browse")
	if err := fs.Parse(args); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout+time.Second)
	defer cancel()

	peers, err := mdns.Browse(ctx, serviceType, timeout)
	if err != nil {
		return fmt.Errorf("mDNS discovery failed: %w", err)
	}
	ui := termui.New(out)
	if len(peers) == 0 {
		fmt.Fprintf(out, "  No %s instances discovered on the local network.\n", serviceType)
		ui.Hint("ensure another go-share node is running on the same LAN with mDNS enabled")
		return nil
	}
	ui.Header("LAN Discovery", fmt.Sprintf("Discovered %d go-share node(s) via %s", len(peers), serviceType))
	rows := make([][]string, 0, len(peers))
	for _, p := range peers {
		tlsVal := p.TXT["tls"]
		if tlsVal == "" {
			tlsVal = "-"
		}
		platform := "-"
		if p.TXT["os"] != "" || p.TXT["arch"] != "" {
			platform = strings.Trim(p.TXT["os"]+"/"+p.TXT["arch"], "/")
		}
		ver := p.TXT["version"]
		if ver == "" {
			ver = "-"
		}
		nodeID := p.TXT["node_id"]
		if nodeID == "" {
			nodeID = "-"
		}
		rows = append(rows, []string{
			p.InstanceName,
			p.URL(),
			tlsVal,
			platform,
			ver,
			nodeID,
		})
	}
	ui.Table([]string{"NODE", "URL", "TLS", "PLATFORM", "VERSION", "NODE ID"}, rows)
	return nil
}

type stringSliceFlag []string

func (s *stringSliceFlag) String() string {
	return strings.Join(*s, ",")
}

func (s *stringSliceFlag) Set(val string) error {
	trimmed := strings.TrimSpace(val)
	if trimmed != "" {
		*s = append(*s, trimmed)
	}
	return nil
}

func parseCompatFlag(raw string) (enableLocalSend bool, err error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return false, nil
	}
	for _, part := range strings.Split(trimmed, ",") {
		tok := strings.ToLower(strings.TrimSpace(part))
		if tok == "" {
			continue
		}
		switch tok {
		case "localsend":
			enableLocalSend = true
		default:
			return false, fmt.Errorf("unsupported --compat protocol %q (supported: localsend)", tok)
		}
	}
	return enableLocalSend, nil
}

func validateQuickAndWANFlags(quickMode bool, wanFlag string, cfg config.Config) error {
	if wf := strings.ToLower(strings.TrimSpace(wanFlag)); wf != "" {
		if quickMode && wf != config.WANModeOff {
			return fmt.Errorf("--quick cannot be combined with --wan=%s (Invariant #1: Zero-CA Quick Drop requires --wan=off pure-LAN mode)", wf)
		}
		if wf != config.WANModeOff && wf != config.WANModeOverlay && wf != config.WANModeTSNet && wf != config.WANModeGuestFunnel {
			return fmt.Errorf("unsupported --wan %q (expected off, overlay, tsnet, or guest-funnel)", wanFlag)
		}
	}
	if quickMode {
		if !cfg.LANOnly {
			return errors.New("--quick cannot be combined with LAN_ONLY=false (Invariant #1: Zero-CA Quick Drop is strictly LAN-only)")
		}
		effWAN := strings.ToLower(strings.TrimSpace(cfg.EffectiveWANMode()))
		if effWAN != "" && effWAN != config.WANModeOff {
			return fmt.Errorf("--quick cannot be combined with WAN_MODE=%s (Invariant #1: Zero-CA Quick Drop requires --wan=off pure-LAN mode)", effWAN)
		}
	}
	return nil
}

func renderTSNetAuthQR(w io.Writer, authURL string, noQR, detached, quiet bool) {
	authURL = strings.TrimSpace(authURL)
	if authURL == "" || w == nil || detached || quiet {
		return
	}
	caps := termui.Detect(w)
	// Strictly cap at Profile256 so TSNet auth QR never emits 24-bit ;2; escapes.
	if caps.Profile > termui.Profile256 {
		caps.Profile = termui.Profile256
	}
	ui := termui.NewWithCaps(w, caps)
	ui.Header("Tailscale / Headscale Auth", "Authenticate this node to join your overlay network")
	if noQR {
		ui.KV([]termui.KVRow{
			{Key: "Auth URL", Value: authURL, Bold: true},
		})
		return
	}
	sym, err := qr.Encode(authURL, qr.Low)
	if err != nil {
		ui.KV([]termui.KVRow{
			{Key: "Auth URL", Value: authURL, Bold: true},
		})
		return
	}
	style, err := resolveQRStyle("", false, w)
	if err != nil {
		style = qr.TerminalCompact
	}
	lines, qrWidth := sym.RenderTerminalLines(qr.TerminalOptions{
		Style:     style,
		QuietZone: 2,
	})
	infoLines := []string{
		ui.Bold("Overlay Authentication Required"),
		ui.Muted("Scan QR or open the URL below in your browser"),
		ui.Rule(41),
		fmt.Sprintf("%s  %s", ui.Muted("Auth URL"), ui.Bold(termui.Sanitize(authURL))),
	}
	allowSideBySide := style == qr.TerminalCompact || style == qr.TerminalInvert
	ui.SideBySideQR(lines, qrWidth, infoLines, allowSideBySide)
}

func shouldQuietForegroundTTY(detached, quiet, verbose, explicitLogLevel, isTTY bool, logFormat string) bool {
	return !detached && !quiet && !verbose &&
		isTTY &&
		!explicitLogLevel &&
		!strings.EqualFold(strings.TrimSpace(logFormat), "json")
}

func buildServeLogger(
	cfg config.Config,
	detached, quiet, verbose, explicitLogLevel bool,
	termOut, fileWriter io.Writer,
	isTTY bool,
	logHub *logging.Hub,
) (*slog.Logger, bool) {
	quietForegroundTTY := shouldQuietForegroundTTY(detached, quiet, verbose, explicitLogLevel, isTTY, cfg.LogFormat)
	if quietForegroundTTY {
		// Keep full INFO/DEBUG structured JSONL logs flowing to disk & logHub while
		// keeping the foreground TTY clean so the Smart Connect QR stays pinned in view.
		bgLogger := logging.NewLogger(logging.BuildLoggerOptions{
			Level:      cfg.LogLevel,
			FileWriter: fileWriter,
			Hub:        logHub,
		})
		termHandler := logging.NewPrettySlogHandler(termOut, slog.LevelWarn, termui.Detect(termOut).Profile)
		return slog.New(logging.NewMultiHandler(termHandler, bgLogger.Handler())), true
	}
	var termWriter io.Writer
	if !detached && !quiet {
		termWriter = termOut
	}
	return logging.NewLogger(logging.BuildLoggerOptions{
		Level:          cfg.LogLevel,
		TerminalFormat: cfg.LogFormat,
		TerminalWriter: termWriter,
		FileWriter:     fileWriter,
		Hub:            logHub,
	}), false
}

func runServe(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("serve", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		configPath      string
		dataDir         string
		autoInit        bool
		noAutoInit      bool
		insecureHTTP    bool
		detach          bool
		quiet           bool
		verbose         bool
		noQR            bool
		noBanner        bool
		clipSync        bool
		logFileOverride string
		wanFlag         string
		compatFlag      string
		quickMode       bool
		quickTTL        time.Duration
		quickFiles      stringSliceFlag
	)
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.StringVar(&dataDir, "data-dir", "", "Data directory used if --auto-init generates a config")
	fs.BoolVar(&autoInit, "auto-init", true, "Automatically generate a secure default config on first run if none exists")
	fs.BoolVar(&noAutoInit, "no-auto-init", false, "Disable automatic first-run config generation (alias for --auto-init=false)")
	fs.BoolVar(&insecureHTTP, "insecure-http", false, "Run over plain HTTP (TLS_MODE=off on :8080) instead of enforced HTTPS")
	fs.BoolVar(&detach, "d", false, "Run server detached in the background (alias for --detach)")
	fs.BoolVar(&detach, "detach", false, "Run server detached in the background")
	fs.BoolVar(&quiet, "q", false, "Suppress terminal log output while still writing to the rotating log file")
	fs.BoolVar(&quiet, "quiet", false, "Suppress terminal log output while still writing to the rotating log file")
	fs.BoolVar(&verbose, "verbose", false, "Show detailed startup logs and technical QR metadata in the terminal")
	fs.BoolVar(&noQR, "no-qr", false, "Suppress startup terminal QR code")
	fs.BoolVar(&noBanner, "no-banner", false, "Suppress startup ASCII brand banner")
	fs.BoolVar(&clipSync, "clip-sync", true, "Enable live native OS clipboard sync in-process (default true; pass --clip-sync=false to disable)")
	fs.StringVar(&logFileOverride, "log-file", "", "Override rotating JSONL log file path (use 'off' to disable)")
	fs.StringVar(&wanFlag, "wan", "", "WAN exposure mode: off (pure-LAN default), overlay (Tailscale/Headscale/NetBird), tsnet (embedded -tags tsnet), or guest-funnel (public /s & /drop only)")
	fs.StringVar(&compatFlag, "compat", "", "Opt-in LAN compatibility bridges (comma-separated, e.g. localsend)")
	fs.BoolVar(&quickMode, "quick", false, "Enable Zero-CA Instant Drop TOFU PIN mode on the local LAN (strictly LAN-only)")
	fs.DurationVar(&quickTTL, "quick-ttl", service.DefaultQuickTTL, "Lifetime of the ephemeral --quick TOFU PIN session (default 30m)")
	fs.Var(&quickFiles, "quick-file", "Pre-stage a local file for instant download during --quick mode (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Early invariant & flag check before touching config/disk.
	if err := validateQuickAndWANFlags(quickMode, wanFlag, config.Config{LANOnly: true}); err != nil {
		return err
	}
	compatLocalSendFlag, err := parseCompatFlag(compatFlag)
	if err != nil {
		return err
	}

	autoInitExplicit := false
	clipSyncExplicit := false
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "auto-init" {
			autoInitExplicit = true
		}
		if f.Name == "clip-sync" {
			clipSyncExplicit = true
		}
	})
	if noAutoInit {
		autoInit = false
		autoInitExplicit = true
	}

	if detach && !isDetachedChild() {
		return spawnDetachedServe(configPath, dataDir, autoInit, autoInitExplicit, insecureHTTP, logFileOverride, wanFlag, clipSync, clipSyncExplicit, noQR, noBanner, quiet, out, errOut)
	}

	// Capture BEFORE config.Load(...) loads go-share.env into the process environment
	// (bootstrap writes LOG_LEVEL=info, which must not defeat quietForegroundTTY).
	explicitLogLevel := strings.TrimSpace(os.Getenv("LOG_LEVEL")) != ""

	cfgFile, bootstrapCreated, err := prepareServeConfigWithOptions(configPath, dataDir, autoInit, autoInitExplicit, insecureHTTP)
	if err != nil {
		return err
	}

	var envFiles []string
	if cfgFile != "" {
		envFiles = append(envFiles, cfgFile)
	}

	cfg, err := config.Load(envFiles...)
	if err != nil {
		return formatConfigLoadError(cfgFile, err)
	}
	if strings.TrimSpace(wanFlag) != "" {
		cfg.WANMode = strings.ToLower(strings.TrimSpace(wanFlag))
		if err := cfg.Validate(); err != nil {
			return err
		}
	}
	if err := validateQuickAndWANFlags(quickMode, wanFlag, cfg); err != nil {
		return err
	}
	effWANMode := cfg.EffectiveWANMode()
	if (effWANMode == config.WANModeTSNet || effWANMode == config.WANModeGuestFunnel) && !wan.TSNetBuildEnabled() {
		return fmt.Errorf("--wan=%s requires embedded tsnet support: %w", effWANMode, wan.ErrTSNetNotBuilt)
	}
	if compatLocalSendFlag {
		cfg.CompatLocalSend = true
	}
	if insecureHTTP {
		cfg.TLSMode = tlsutil.ModeOff
		cfg.HTTPRedirectAddr = ""
		if cfg.HTTPAddr == ":8443" && strings.TrimSpace(os.Getenv("HTTP_ADDR")) == "" {
			cfg.HTTPAddr = ":8080"
		}
	}
	if quickMode && cfg.TLSMode != tlsutil.ModeOff && strings.TrimSpace(cfg.HTTPRedirectAddr) == "" {
		cfg.HTTPRedirectAddr = ":8080"
	}

	detached := isDetachedChild()
	if !detached && !quiet {
		printBrandBanner(errOut, noBanner, false)
	}
	effectiveLogFile := cfg.ResolvedLogFile()
	if strings.TrimSpace(logFileOverride) != "" {
		if strings.EqualFold(strings.TrimSpace(logFileOverride), "off") || strings.EqualFold(strings.TrimSpace(logFileOverride), "none") {
			effectiveLogFile = ""
		} else {
			effectiveLogFile = strings.TrimSpace(logFileOverride)
		}
	}

	logHub := logging.NewHub(logging.DefaultRingCapacity)
	defer logHub.Close()

	var rotWriter *logging.RotatingWriter
	if effectiveLogFile != "" {
		rw, rwErr := logging.NewRotatingWriter(effectiveLogFile, cfg.LogMaxSizeMB, cfg.LogMaxBackups)
		if rwErr != nil {
			fmt.Fprintf(errOut, "warning: could not open rotating log file %s: %v\n", effectiveLogFile, rwErr)
		} else {
			rotWriter = rw
			effectiveLogFile = rw.Path()
			defer func() { _ = rotWriter.Close() }()
		}
	}

	var fileWriter io.Writer
	if rotWriter != nil {
		fileWriter = rotWriter
	}
	logger, quietForegroundTTY := buildServeLogger(
		cfg,
		detached,
		quiet,
		verbose,
		explicitLogLevel,
		os.Stdout,
		fileWriter,
		isInteractiveTTY(os.Stdout),
		logHub,
	)
	slog.SetDefault(logger)

	if bootstrapCreated {
		logger.Info("first-run configuration generated",
			"config_path", cfgFile,
			"jwt_secret_fp", "sha256:"+bootstrap.KeyFingerprint(cfg.JWTSecret),
			"master_key_fp", "sha256:"+bootstrap.KeyFingerprint(cfg.StorageMasterKey),
		)
	}
	if cfgFile != "" {
		if permErr := bootstrap.CheckPermissions(cfgFile); errors.Is(permErr, bootstrap.ErrInsecurePermissions) {
			logger.Warn("insecure configuration file permissions", "config_path", cfgFile, "warning", permErr.Error())
		}
	}
	if warns := cfg.PlaceholderSecretWarnings(); len(warns) > 0 {
		logger.Warn("WARNING: example placeholder secret detected (replace before production; run `go-share init`)",
			"env", cfg.AppEnv,
			"warnings", warns,
		)
	}

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()
	ctx, cancelRun := context.WithCancel(sigCtx)
	defer cancelRun()

	// Initialize repositories
	var (
		userRepo     repository.UserRepository
		fileRepo     repository.FileRepository
		shareRepo    repository.ShareRepository
		pqcKeyRepo   repository.PQCKeyRepository
		peerRepo     repository.TrustedPeerRepository
		transferRepo repository.MeshTransferRepository
		dbHealth     repository.HealthChecker
	)

	switch cfg.DBDriver {
	case "local":
		ldb, err := localdb.Open(ctx, localdb.Options{
			Dir:      cfg.DBLocalDir,
			SyncMode: cfg.DBLocalSync,
			Logger:   logger,
		})
		if err != nil {
			return fmt.Errorf("open embedded local database: %w", err)
		}
		userRepo = ldb.Users()
		fileRepo = ldb.Files()
		shareRepo = ldb.Shares()
		pqcKeyRepo = ldb.PQCKeys()
		peerRepo = ldb.TrustedPeers()
		transferRepo = ldb.MeshTransfers()
		dbHealth = ldb
		logger.Info("opened durable embedded local database", "dir", cfg.DBLocalDir, "sync", cfg.DBLocalSync)
	case "memory":
		mem := memory.NewStore()
		userRepo = mem.Users()
		fileRepo = mem.Files()
		shareRepo = mem.Shares()
		pqcKeyRepo = mem.PQCKeys()
		peerRepo = mem.TrustedPeers()
		transferRepo = mem.MeshTransfers()
		dbHealth = mem
		logger.Warn("running with in-memory database (data is ephemeral); set DB_DRIVER=postgres for persistence")
	case "postgres":
		pg, err := postgres.Open(ctx, cfg.PostgresDSN(), cfg.DBMaxOpenConns, cfg.DBMaxIdleConns)
		if err != nil {
			return fmt.Errorf("connect postgres (ensure binary was built with -tags postgres): %w", err)
		}
		for _, stmt := range migrations.AllUp() {
			if err := pg.ApplySchema(ctx, stmt); err != nil {
				_ = pg.Close()
				return fmt.Errorf("apply postgres schema: %w", err)
			}
		}
		userRepo = pg.Users()
		fileRepo = pg.Files()
		shareRepo = pg.Shares()
		pqcKeyRepo = pg.PQCKeys()
		peerRepo = pg.TrustedPeers()
		transferRepo = pg.MeshTransfers()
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
	envelope, err := crypto.NewEnvelopeCipher(cfg.StorageMasterKey, crypto.DefaultPBKDF2SHA256Iterations)
	if err != nil {
		return fmt.Errorf("initialize envelope cipher: %w", err)
	}
	if !envelope.HasMasterKey() {
		logger.Warn("WARNING: STORAGE_MASTER_KEY is not configured; server-managed encryption is DISABLED (`go-share send` / managed uploads will fail with encryption_disabled). Run `go-share init` or set a 64-char hex STORAGE_MASTER_KEY.")
	}

	pqcSigner, err := crypto.LoadOrCreateMLDSASigner(cfg.SigningKeyPath, crypto.SignMLDSA87)
	if err != nil {
		return fmt.Errorf("initialize ML-DSA-87 signing key: %w", err)
	}
	logger.Info("loaded FIPS 204 ML-DSA-87 signing key",
		"key_id", pqcSigner.KeyID(),
		"algorithm", pqcSigner.Algorithm(),
		"key_path", cfg.SigningKeyPath,
	)

	tokens, err := auth.NewTokenManagerWithOptions(auth.TokenManagerOptions{
		Algorithm:  cfg.JWTAlg,
		Secret:     cfg.JWTSecret,
		Signer:     pqcSigner,
		Issuer:     cfg.JWTIssuer,
		AccessTTL:  cfg.JWTAccessTTL,
		RefreshTTL: cfg.JWTRefreshTTL,
	})
	if err != nil {
		return fmt.Errorf("initialize JWT manager: %w", err)
	}

	// Wire services
	authSvc := service.NewAuthService(userRepo, hasher, tokens)
	authSvc.SetRegistrationMode(cfg.RegistrationMode)
	fileSvc := service.NewFileService(fileRepo, shareRepo, store, envelope)
	fileSvc.SetStreamSuite(cfg.PQCProfile.DefaultStreamSuite(cfg.HashAlgorithm))
	fileSvc.SetPQCKeyRepository(pqcKeyRepo)
	fileSvc.SetQuotas(cfg.DefaultUserQuotaBytes, cfg.MaxTotalStorageBytes)
	pqcSvc := service.NewPQCService(pqcKeyRepo, fileRepo, shareRepo)
	shareSvc := service.NewShareService(fileRepo, userRepo, shareRepo, fileSvc, hasher)
	shareSvc.SetPQCService(pqcSvc)

	stagingDir := filepath.Join(cfg.StorageBasePath, ".staging")
	if cfg.StorageDriver != "local" {
		if strings.TrimSpace(cfg.DBLocalDir) != "" {
			stagingDir = filepath.Join(filepath.Dir(filepath.Clean(cfg.DBLocalDir)), ".upload-staging")
		} else if tmpDir, mkErr := os.MkdirTemp("", "go-share-staging-*"); mkErr == nil {
			stagingDir = tmpDir
			defer func() { _ = os.RemoveAll(tmpDir) }()
		}
	}
	uploadMgr, err := service.NewUploadSessionManager(stagingDir, fileSvc, cfg.MaxUploadBytes, cfg.UploadSessionTTL)
	if err != nil {
		return fmt.Errorf("initialize resumable upload manager: %w", err)
	}
	dropSvc := service.NewDropService(fileSvc, cfg.MaxUploadBytes)
	dropSvc.SetHostName(cfg.NodeName)

	var quickSvc *service.QuickSessionService
	if quickMode {
		quickSvc, err = service.NewQuickSessionService(service.QuickSessionConfig{
			TTL:            quickTTL,
			StagedFiles:    quickFiles,
			Storage:        store,
			Envelope:       envelope,
			FileService:    fileSvc,
			MaxUploadBytes: cfg.MaxUploadBytes,
			StreamSuite:    cfg.PQCProfile.DefaultStreamSuite(cfg.HashAlgorithm),
		})
		if err != nil {
			return fmt.Errorf("initialize quick drop session: %w", err)
		}
		logger.Info("enabled Zero-CA Quick Drop mode (LAN-only)",
			"expires_at", quickSvc.ExpiresAt().Format(time.RFC3339),
			"verify_code", quickSvc.VerificationCode(),
			"staged_files", len(quickSvc.StagedFiles()),
		)
	}
	go func() {
		ticker := time.NewTicker(15 * time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if swept, sweepErr := uploadMgr.SweepExpired(ctx); sweepErr == nil && swept > 0 {
					logger.Info("swept expired resumable upload sessions", "count", swept)
				}
			}
		}
	}()

	posture := crypto.BuildPosture(cfg.PQCProfile, cfg.HashAlgorithm, envelope.HasMasterKey())

	// Discover LAN interfaces and resolve bind address & reachable URLs
	endpoints, err := lan.DiscoverEndpoints()
	if err != nil {
		logger.Warn("failed to enumerate network interfaces", "error", err)
	}
	overlayEnabled := cfg.EffectiveOverlayEnabled()
	if cfg.TLSAllowCGNAT && !strings.EqualFold(strings.TrimSpace(cfg.WANMode), config.WANModeOverlay) {
		logger.Warn("TLS_ALLOW_CGNAT is deprecated; prefer --wan=overlay or WAN_MODE=overlay")
	}
	advOpts := lan.AdvertiseOptions{
		IncludeVPN:         overlayEnabled,
		PreferredInterface: cfg.PreferredInterface,
	}
	if cfg.PreferredInterface != "" && !lan.HasInterface(endpoints, cfg.PreferredInterface) {
		logger.Warn("PREFERRED_INTERFACE not found among active endpoints; falling back to automatic ranking",
			"preferred_interface", cfg.PreferredInterface,
		)
	}
	endpoints = lan.PrioritizeEndpoints(endpoints, cfg.PreferredInterface)
	listenAddr, err := lan.ResolveBindAddr(cfg.HTTPAddr, cfg.BindMode, endpoints)
	if err != nil {
		return fmt.Errorf("resolve listen address: %w", err)
	}
	allowedCIDRs := cfg.EffectiveAllowedCIDRs()

	// Configure transport security (TLS_MODE=off|auto|custom) with hybrid PQC TLS 1.3
	var (
		tlsConfig   *tls.Config
		tlsMgr      *tlsutil.Manager
		caCertPEM   []byte
		tlsCertInfo *tlsutil.CertInfo
		scheme      = "http"
	)
	switch cfg.TLSMode {
	case tlsutil.ModeAuto:
		lanIPs := selectTLSIPs(endpoints, listenAddr, cfg.PublicBaseURL, advOpts)
		if cfg.PreferredInterface != "" && !overlayEnabled {
			for _, ep := range endpoints {
				if strings.EqualFold(ep.InterfaceName, cfg.PreferredInterface) && ep.Class == lan.ClassVPN && !tlsutil.IsPermittedLANIP(ep.Addr, false) {
					logger.Warn("PREFERRED_INTERFACE uses a CGNAT/tailnet IP while --wan=off; run with --wan=overlay (or WAN_MODE=overlay) and `go-share tls rotate-root --overlay` to include it in TLS certificate SANs",
						"preferred_interface", cfg.PreferredInterface,
						"ip", ep.Addr.String(),
					)
					break
				}
			}
		}
		hostnames := selectTLSHostnames(cfg, cfg.MDNSHostname)
		mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
			CertsDir:       cfg.TLSCertsDir,
			NodeID:         pqcSigner.KeyID(),
			Hostnames:      hostnames,
			IPs:            lanIPs,
			AllowCGNAT:     overlayEnabled,
			AllowOverlay:   overlayEnabled,
			OverlayDomains: cfg.TLSOverlayDomains,
			PQCProfile:     cfg.PQCProfile,
		})
		if err != nil {
			return fmt.Errorf("initialize local TLS manager: %w", err)
		}
		tlsMgr = mgr
		tlsConfig = mgr.TLSConfig()
		caCertPEM = mgr.CACertPEM()
		info := mgr.Info()
		tlsCertInfo = &info
		scheme = "https"
		if overlayEnabled && mgr.NeedsOverlayRootRotation() {
			logger.Warn("existing Root CA lacks --wan=overlay Name Constraints (100.64.0.0/10, .internal, .ts.net); run `go-share tls rotate-root --overlay` to migrate cleanly",
				"certs_dir", cfg.TLSCertsDir,
			)
		}
		logger.Info("initialized automatic hybrid PQC LAN TLS",
			"hierarchy_version", info.HierarchyVersion,
			"legacy_v1_root", info.LegacyV1Root,
			"ca_fp_short", info.CAFingerprintShort,
			"ca_sha256", info.CAFingerprintSHA256,
			"ca_sha384", info.CAFingerprintSHA384,
			"san_hosts", info.SANHostnames,
			"san_ips", info.SANIPs,
			"preferred_groups", info.PreferredGroups,
			"ca_download_path", "/ca.crt",
		)
	case tlsutil.ModeCustom:
		var err error
		tlsConfig, err = tlsutil.NewCustomTLSConfig(cfg.TLSCertFile, cfg.TLSKeyFile, cfg.PQCProfile)
		if err != nil {
			return fmt.Errorf("initialize custom TLS: %w", err)
		}
		scheme = "https"
		logger.Info("initialized custom hybrid PQC TLS", "cert_file", cfg.TLSCertFile)
	}

	reachableURLs := lan.ReachableURLsWithOptions(scheme, listenAddr, endpoints, cfg.PublicBaseURL, advOpts)
	localNode := mesh.BuildLocalNodeInfo(pqcSigner, cfg.NodeName, cfg.MDNSHostname, reachableURLs, tlsConfig != nil)

	var (
		liveReachableURLs atomic.Pointer[[]string]
		liveLANEndpoints  atomic.Pointer[[]lan.Endpoint]
	)
	storeLiveURLs := func(urls []string) {
		cp := append([]string(nil), urls...)
		liveReachableURLs.Store(&cp)
	}
	storeLiveEndpoints := func(eps []lan.Endpoint) {
		cp := append([]lan.Endpoint(nil), eps...)
		liveLANEndpoints.Store(&cp)
	}
	storeLiveURLs(reachableURLs)
	storeLiveEndpoints(endpoints)

	// Start mDNS / DNS-SD LAN advertisement (degrades gracefully if UDP 5353 is blocked).
	// Skip mDNS entirely when bound to loopback (BIND_MODE=loopback or loopback HTTP_ADDR)
	// so loopback-only nodes never advertise LAN IPs.
	var (
		mdnsAdv      mdns.Advertiser
		mdnsURL      string
		mdnsStartErr string
	)
	mdnsHostFQDN := strings.TrimSuffix(strings.TrimSpace(cfg.MDNSHostname), ".")
	if mdnsHostFQDN != "" && !strings.HasSuffix(strings.ToLower(mdnsHostFQDN), ".local") {
		mdnsHostFQDN += ".local"
	}
	bindLoopback := isLoopbackBind(cfg.BindMode, listenAddr)
	if cfg.MDNSEnabled && bindLoopback {
		logger.Info("skipping mDNS advertisement in loopback bind mode", "bind_mode", cfg.BindMode, "listen_addr", listenAddr)
	}
	if cfg.MDNSEnabled && !bindLoopback {
		if port, ok := parsePortUint16(listenAddr); ok {
			lanIPs := selectMDNSIPs(endpoints, listenAddr, advOpts)
			pqcFPShort := localNode.SigningKeyFP
			if len(pqcFPShort) > 32 {
				pqcFPShort = pqcFPShort[:32]
			}
			adv, err := mdns.NewAdvertiser(mdns.ServiceConfig{
				InstanceName: cfg.MDNSInstanceName,
				ServiceType:  mdns.DefaultServiceType,
				Hostname:     cfg.MDNSHostname,
				Port:         port,
				IPs:          lanIPs,
				TXT: map[string]string{
					"version":    buildinfo.Version,
					"tls":        strconv.FormatBool(tlsConfig != nil),
					"api":        "/api/v1",
					"node_id":    localNode.NodeID,
					"node_name":  localNode.Name,
					"os":         localNode.OS,
					"arch":       localNode.Arch,
					"pqc_fp":     pqcFPShort,
					"boot_nonce": localNode.BootNonce,
				},
				Logger: logger,
			})
			if err != nil {
				mdnsStartErr = err.Error()
				logger.Warn("mDNS advertiser configuration skipped", "error", err)
			} else if err := adv.Start(ctx); err != nil {
				mdnsStartErr = err.Error()
				logger.Warn("mDNS multicast unavailable; continuing without .local advertisement", "error", err)
				if runtime.GOOS == "darwin" && isLocalNetworkPermissionError(err) {
					logger.Warn("macOS Local Network permission may be denied. Enable Go-Share / your terminal under System Settings -> Privacy & Security -> Local Network.")
				}
			} else {
				mdnsAdv = adv
				defer func() {
					if err := adv.Close(); err != nil {
						logger.Warn("mDNS shutdown error", "error", err)
					}
				}()
				mdnsURL = fmt.Sprintf("%s://%s.local:%d", scheme, strings.TrimSuffix(cfg.MDNSHostname, ".local"), port)
				reachableURLs = insertMDNSReachableURL(reachableURLs, mdnsURL)
				localNode.URLs = append([]string(nil), reachableURLs...)
				storeLiveURLs(reachableURLs)
				logger.Info("advertising go-share via mDNS/DNS-SD", "url", mdnsURL, "node_id", localNode.NodeID, "service", mdns.DefaultServiceType)
			}
		}
	}

	eventBroker := events.NewBroker()
	roomManager, err := rooms.NewManager("")
	if err != nil {
		return fmt.Errorf("init broadcast room manager: %w", err)
	}
	defer roomManager.Close()
	auditLog, err := audit.Open(cfg.AuditLogPath, pqcSigner, localNode.NodeID)
	if err != nil {
		return fmt.Errorf("initialize ML-DSA-87 audit log: %w", err)
	}
	defer func() {
		if err := auditLog.Close(); err != nil {
			logger.Error("error closing audit log", "error", err)
		}
	}()
	clipboardStore, err := clipboard.NewStore()
	if err != nil {
		return fmt.Errorf("initialize encrypted RAM clipboard: %w", err)
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				clipboardStore.SweepExpired()
			}
		}
	}()

	var meshPKI *mesh.PKIService
	meshRegistry := mesh.NewPeerRegistry(localNode, logger)
	if cfg.DBDriver == "local" && strings.TrimSpace(cfg.DBLocalDir) != "" {
		if err := meshRegistry.SetNicknameStorePath(filepath.Join(cfg.DBLocalDir, "peer-names.json")); err != nil {
			logger.Warn("failed to load persisted peer nicknames", "error", err)
		}
	}
	if mdnsAdv != nil {
		mdnsAdv.SetOnPeerEvent(meshRegistry.IngestPassiveEvent)
	}
	meshRegistry.SetOnPeerOnline(func(n mesh.NodeInfo) {
		eventBroker.Publish(events.Event{
			Type: events.TypeMeshPeerOnline,
			Data: map[string]any{"node_id": n.NodeID, "name": n.Name, "custom_name": n.CustomName, "urls": n.URLs, "paired": n.Paired, "online": true},
		})
		if meshPKI != nil {
			go meshPKI.RenewIfNeeded(ctx)
		}
	})
	meshRegistry.SetOnPeerOffline(func(n mesh.NodeInfo) {
		eventBroker.Publish(events.Event{
			Type: events.TypeMeshPeerOffline,
			Data: map[string]any{"node_id": n.NodeID, "name": n.Name, "custom_name": n.CustomName, "urls": n.URLs, "paired": n.Paired, "online": false},
		})
	})
	meshRegistry.SetOnPeerUpdated(func(n mesh.NodeInfo) {
		eventBroker.Publish(events.Event{
			Type: events.TypeMeshPeerUpdated,
			Data: map[string]any{"node_id": n.NodeID, "name": n.Name, "custom_name": n.CustomName, "urls": n.URLs, "paired": n.Paired, "online": n.Online},
		})
	})
	meshRegistry.SetOnCloneDetected(func(remote mesh.NodeInfo) {
		if meshPKI != nil {
			meshPKI.RecordCloneDetected(remote)
		}
		if auditLog != nil {
			_, _ = auditLog.Record(audit.RecordInput{
				ActorID:  remote.NodeID,
				Action:   "mesh.security.cloned_node_detected",
				TargetID: localNode.NodeID,
				Detail:   fmt.Sprintf("local_nonce=%s remote_nonce=%s", localNode.BootNonce, remote.BootNonce),
			})
		}
	})
	fileSvc.SetLocalNodeID(localNode.NodeID)
	meshPairing, err := mesh.NewPairingService(ctx, meshRegistry, peerRepo, pqcSigner, caCertPEM)
	if err != nil {
		return fmt.Errorf("initialize mesh pairing service: %w", err)
	}
	var peerDirPath string
	if envPath := strings.TrimSpace(os.Getenv(mesh.EnvPeerDirectoryFile)); envPath != "" {
		peerDirPath = envPath
	} else if strings.TrimSpace(dataDir) != "" {
		peerDirPath = filepath.Join(strings.TrimSpace(dataDir), "peer-directory.json")
	} else if strings.TrimSpace(cfg.DBLocalDir) != "" {
		peerDirPath = filepath.Join(filepath.Dir(filepath.Clean(cfg.DBLocalDir)), "peer-directory.json")
	} else if p, pErr := mesh.PeerDirectoryPath(); pErr == nil {
		peerDirPath = p
	}
	meshDirectoryStore := mesh.NewPeerDirectoryStore(peerDirPath)
	if peers, pErr := peerRepo.List(ctx); pErr == nil {
		meshDirectoryStore.PinTrustedPeers(peers)
	}
	if _, _, lErr := meshDirectoryStore.LoadVerified(); lErr != nil {
		logger.Warn("failed to load cached peer directory", "path", peerDirPath, "error", lErr)
	}
	meshPairing.SetHooks(
		func(peer domain.TrustedPeer) {
			_ = meshDirectoryStore.PinTrustedPeer(peer)
		},
		func(nodeID string) {
			meshDirectoryStore.UnpinPeerKey(nodeID)
			if peerDirPath != "" {
				_ = meshDirectoryStore.Save()
			}
		},
	)
	if tlsMgr != nil {
		meshPairing.SetCACertProvider(tlsMgr.CACertPEM)
	}
	if tlsMgr != nil {
		meshPKI = mesh.NewPKIService(tlsMgr, meshPairing, meshRegistry, cfg.TLSCertsDir, logger)
		meshPairing.SetOnAcceptPaired(func(peer domain.TrustedPeer) {
			go func() {
				eCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
				defer cancel()
				if _, err := meshPKI.EnrollFromPeer(eCtx, peer, false); err != nil {
					logger.Warn("automatic mesh Sub-CA enrollment deferred", "peer_node_id", peer.NodeID, "error", err)
					return
				}
				// Attempt Dual-CA Standby (CA2) promotion on Founder CA1; succeeds for the first
				// standby candidate and cleanly stays regular member if a standby is already elected.
				if _, sErr := meshPKI.PromoteToStandbyFromPeer(eCtx, peer); sErr != nil {
					logger.Debug("standby CA2 promotion not elected (node remains mesh member)", "peer_node_id", peer.NodeID, "detail", sErr)
				}
			}()
		})
		meshPKI.StartRenewalLoop(ctx, time.Hour)
	}
	meshIdentitySync := mesh.NewIdentitySyncService(ctx, meshPairing, userRepo, pqcKeyRepo, tokens, logger)
	meshCatalog, err := mesh.NewCatalogService(meshPairing, meshRegistry, fileRepo, fileSvc, logger)
	if err != nil {
		return fmt.Errorf("initialize mesh catalog service: %w", err)
	}
	meshTransfers := mesh.NewTransferQueue(transferRepo, meshCatalog, meshPairing, meshRegistry, fileRepo, logger)
	meshTransfers.Start(ctx)

	// Built-in native OS clipboard bridge: enabled by default on fresh installs, while respecting
	// explicit CLI (--clip-sync), env (CLIPBOARD_SYNC), or persisted WebUI pause/resume preference.
	var clipPrefStore *clipbridge.PrefStore
	if cfg.DBDriver == "local" && strings.TrimSpace(cfg.DBLocalDir) != "" {
		clipPrefStore = clipbridge.NewPrefStore(filepath.Join(cfg.DBLocalDir, clipbridge.SyncPrefFilename))
	}
	effectiveClipSync, preferredOwnerID := resolveInitialClipboardSync(clipSync, clipSyncExplicit, cfg.ClipboardSync, cfg.ClipboardSyncExplicit, clipPrefStore, logger)

	clipBridge := clipbridge.NewBridge(nil, 0, nil)
	clipBridge.SetPrefStore(clipPrefStore)
	clipBridge.SetPaused(!effectiveClipSync)
	if users, err := userRepo.ListAll(ctx); err == nil {
		if primaryAdmin, ok := selectPrimaryClipboardAdmin(users, preferredOwnerID); ok {
			clipBridge.SetOwner(primaryAdmin.ID)
			if effectiveClipSync {
				logger.Info("enabled built-in native OS clipboard bridge", "adapter", clipBridge.Status().Adapter, "owner", primaryAdmin.Email)
			}
		} else if effectiveClipSync {
			logger.Info("built-in native OS clipboard bridge ready (will auto-bind on first admin signup or toggle in Web UI /clipboard)", "adapter", clipBridge.Status().Adapter)
		}
	} else if effectiveClipSync {
		logger.Info("built-in native OS clipboard bridge ready (will auto-bind on first admin signup or toggle in Web UI /clipboard)", "adapter", clipBridge.Status().Adapter)
	}
	go func() {
		_ = clipBridge.Run(ctx)
	}()

	authSvc.SetOnUserRegistered(func(u domain.User) {
		if clipBridge != nil && clipBridge.OwnerID() == "" && u.IsAdmin() {
			clipBridge.SetOwner(u.ID)
			logger.Info("auto-bound native OS clipboard bridge to admin user", "user_id", u.ID, "email", u.Email)
		}
		go meshIdentitySync.BroadcastUser(context.Background(), u)
	})

	// Optional headless admin bootstrap (idempotent; creates initial admin ONLY when CountUsers() == 0).
	if cfg.BootstrapAdminEmail != "" && cfg.BootstrapAdminPassword != "" {
		bootUser, created, bootErr := authSvc.BootstrapAdmin(ctx, cfg.BootstrapAdminEmail, cfg.BootstrapAdminPassword)
		if bootErr != nil {
			return fmt.Errorf("bootstrap initial admin account: %w", bootErr)
		}
		if created && bootUser != nil {
			logger.Warn("bootstrapped initial admin account from BOOTSTRAP_ADMIN_* env vars; unset BOOTSTRAP_ADMIN_PASSWORD from your environment now",
				"user_id", bootUser.ID,
				"email", bootUser.Email,
			)
		}
	} else if cfg.BootstrapAdminEmail != "" || cfg.BootstrapAdminPassword != "" {
		logger.Warn("ignoring partial headless admin bootstrap config; both BOOTSTRAP_ADMIN_EMAIL and BOOTSTRAP_ADMIN_PASSWORD must be set")
	}

	pqcSvc.SetOnKeyRegistered(func(k domain.UserPQCKey) {
		go meshIdentitySync.BroadcastPQCKey(context.Background(), k)
	})
	fileSvc.SetMeshHooks(
		func(f domain.File) {
			eventBroker.Publish(events.Event{
				Type:   events.TypeFileCreated,
				UserID: f.OwnerID,
				Data:   map[string]any{"file_id": f.ID, "name": f.Name, "size": f.Size},
			})
			go meshCatalog.BroadcastFile(context.Background(), f)
			go meshTransfers.EnqueueForReplicatePolicy(context.Background(), f)
		},
		func(ownerID, fileID string) {
			eventBroker.Publish(events.Event{
				Type:   events.TypeFileDeleted,
				UserID: ownerID,
				Data:   map[string]any{"file_id": fileID},
			})
			go meshCatalog.BroadcastDelete(context.Background(), fileID)
		},
	)
	meshRegistry.SetMDNSEnabled(cfg.MDNSEnabled && !bindLoopback)
	meshRegistry.StartWatcher(ctx, mesh.DefaultBrowseInterval, mesh.DefaultBrowseTimeout, mesh.DefaultPeerTTL)

	// Periodically refresh LAN endpoints after OS sleep/wake, Wi-Fi reconnects, or DHCP changes:
	// hot-reloads TLS SANs, re-joins UDP 224.0.0.251:5353 multicast sockets, and updates local mesh URLs.
	go func() {
		ticker := time.NewTicker(45 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				eps, dErr := lan.DiscoverEndpoints()
				if dErr != nil {
					continue
				}
				eps = lan.PrioritizeEndpoints(eps, cfg.PreferredInterface)
				if tlsMgr != nil {
					tlsIPs := selectTLSIPs(eps, listenAddr, cfg.PublicBaseURL, advOpts)
					refreshHosts := selectTLSHostnames(cfg, cfg.MDNSHostname)
					if rotated, rErr := tlsMgr.RefreshSANs(refreshHosts, tlsIPs); rErr == nil && rotated {
						logger.Info("hot-reloaded LAN TLS leaf certificate after IP/SAN change", "san_hosts", tlsMgr.Info().SANHostnames, "san_ips", tlsMgr.Info().SANIPs)
					}
				}
				if mdnsAdv != nil {
					mdnsAdv.UpdateIPs(selectMDNSIPs(eps, listenAddr, advOpts))
				}
				updatedURLs := lan.ReachableURLsWithOptions(scheme, listenAddr, eps, cfg.PublicBaseURL, advOpts)
				if mdnsURL != "" {
					updatedURLs = insertMDNSReachableURL(updatedURLs, mdnsURL)
				}
				storeLiveEndpoints(eps)
				storeLiveURLs(updatedURLs)
				meshRegistry.SetSelfURLs(updatedURLs)
			}
		}
	}()

	// Sweep expired soft-deleted Trash files (>7 days) at startup and every 6 hours.
	go func() {
		fileSvc.PurgeExpiredTrash(ctx)
		ticker := time.NewTicker(6 * time.Hour)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				fileSvc.PurgeExpiredTrash(ctx)
			}
		}
	}()

	var onCAExported func()
	if meshPKI != nil {
		onCAExported = meshPKI.RecordCAExported
	}

	var clipTokenPath string
	if cfg.DBDriver == "local" && strings.TrimSpace(cfg.DBLocalDir) != "" {
		clipTokenPath = filepath.Join(cfg.DBLocalDir, "clip-tokens.json")
	}
	clipTokens := clipboard.NewShortcutTokenStore(clipTokenPath)
	presenceReg := presence.NewRegistry(presence.DefaultDisconnectGrace)
	if cfg.DBDriver == "local" && strings.TrimSpace(cfg.DBLocalDir) != "" {
		if err := presenceReg.SetNameStorePath(filepath.Join(cfg.DBLocalDir, "device-names.json")); err != nil {
			logger.Warn("failed to load persisted device names", "error", err)
		}
	}
	defer presenceReg.Close()
	mobileQRSvc := service.NewMobileQRService()

	localSendBridge := localsend.NewBridge(ctx, localsend.BridgeConfig{
		Enabled:        cfg.CompatLocalSend,
		Port:           cfg.LocalSendPort,
		Alias:          cfg.LocalSendAlias,
		PIN:            cfg.LocalSendPIN,
		AutoAccept:     cfg.LocalSendAutoAccept,
		TargetFolder:   cfg.LocalSendTargetFolder,
		MaxUploadBytes: cfg.MaxUploadBytes,
	}, localsend.BridgeDeps{
		FileService: fileSvc,
		UserRepo:    userRepo,
		EventBroker: eventBroker,
		AuditLog:    auditLog,
		Logger:      logger,
	})
	defer func() {
		if err := localSendBridge.Close(); err != nil {
			logger.Warn("error closing LocalSend compatibility bridge", "error", err)
		}
	}()
	if cfg.CompatLocalSend {
		if lsErr := localSendBridge.Start(); lsErr != nil {
			logger.Warn("failed to start opt-in LocalSend compatibility bridge; continuing without LocalSend", "error", lsErr)
		}
	}

	// Construct physically separate Guest Funnel router & pluggable GuestListener controller (Invariant #4).
	tsHostname := strings.TrimSpace(cfg.TSHostname)
	if tsHostname == "" {
		tsHostname = cfg.MDNSHostname
	}
	if tsHostname == "" {
		tsHostname = cfg.NodeName
	}
	onTSAuthURL := func(authURL string) {
		logger.Info("Tailscale/Headscale interactive authentication required", "auth_url", authURL)
		renderTSNetAuthQR(errOut, authURL, noQR, detached, quiet)
	}
	tsOverlayCfg := wan.OverlayConfig{
		ControlURL: cfg.TSControlURL,
		AuthKey:    cfg.TSAuthKey,
		Hostname:   tsHostname,
		StateDir:   cfg.TSStateDir,
		Logger:     logger,
		OnAuthURL:  onTSAuthURL,
	}

	var (
		tsProvider wan.OverlayProvider
		tsSrv      *http.Server
	)
	if effWANMode == config.WANModeTSNet {
		tsProvider = wan.NewTSNetProvider(tsOverlayCfg)
		tsInfo, tsErr := tsProvider.Start(ctx)
		if tsErr != nil {
			return fmt.Errorf("start embedded tsnet WAN provider: %w", tsErr)
		}
		defer func() {
			if closeErr := tsProvider.Close(); closeErr != nil {
				logger.Warn("error closing embedded tsnet provider", "error", closeErr)
			}
		}()
		if tsInfo.PublicURL != "" {
			reachableURLs = append([]string{tsInfo.PublicURL}, reachableURLs...)
			localNode.URLs = append([]string(nil), reachableURLs...)
			storeLiveURLs(reachableURLs)
			meshRegistry.SetSelfURLs(reachableURLs)
		}
		logger.Info("embedded tsnet overlay connected",
			"hostname", tsInfo.Hostname,
			"fqdn", tsInfo.FQDN,
			"public_url", tsInfo.PublicURL,
			"control_url", tsInfo.ControlURL,
		)
	}

	var guestFunnelCtrl *wan.GuestFunnelController
	guestFunnelHandler := httpapi.NewGuestFunnelRouter(httpapi.GuestRouterDeps{
		Logger:         logger,
		ShareService:   shareSvc,
		FileService:    fileSvc,
		DropService:    dropSvc,
		UploadService:  uploadMgr,
		PQCSigner:      pqcSigner,
		EventBroker:    eventBroker,
		AuditLog:       auditLog,
		TrustedProxies: cfg.TrustedProxies,
		PublicBaseURL:  cfg.PublicBaseURL,
		PublicURLFunc: func() string {
			if guestFunnelCtrl != nil {
				return guestFunnelCtrl.PublicURL()
			}
			return ""
		},
		MaxUploadBytes:    cfg.EffectiveFunnelMaxUploadBytes(),
		RateLimitRPS:      cfg.EffectiveFunnelRateLimitRPS(),
		PINRateLimitRPS:   5.0 / 60.0,
		PINRateLimitBurst: 5,
	})
	guestFunnelListener := wan.NewTSNetFunnelListener(wan.GuestFunnelConfig{
		Overlay:        tsOverlayCfg,
		MaxUploadBytes: cfg.EffectiveFunnelMaxUploadBytes(),
		RateLimitRPS:   cfg.EffectiveFunnelRateLimitRPS(),
		SharedProvider: tsProvider,
	})
	guestFunnelCtrl = wan.NewGuestFunnelController(
		ctx,
		guestFunnelListener,
		guestFunnelHandler,
		cfg.EffectiveFunnelMaxUploadBytes(),
		cfg.EffectiveFunnelRateLimitRPS(),
	)
	defer func() {
		if closeErr := guestFunnelCtrl.Close(); closeErr != nil {
			logger.Warn("error closing guest funnel listener", "error", closeErr)
		}
	}()
	if effWANMode == config.WANModeGuestFunnel {
		st, fErr := guestFunnelCtrl.SetEnabled(true)
		if fErr != nil {
			return fmt.Errorf("start public guest funnel listener: %w", fErr)
		}
		logger.Info("started public guest funnel listener (strictly /s/<token> & /drop only)",
			"public_url", st.PublicURL,
			"max_upload_bytes", st.MaxUploadBytes,
			"rate_limit_rps", st.RateLimitRPS,
		)
	}

	// Orchestrated Auto-Update engine (pure-LAN default: AUTO_UPDATE_MODE=off -> zero outbound requests).
	var (
		activeTransfers atomic.Int64
		ctrlMetaMu      sync.RWMutex
		liveCtrlAddr    string
		liveCtrlToken   string
		livePIDFile     = cfg.ResolvedPIDFile()
	)
	exePath, _ := os.Executable()
	if exePath != "" {
		if resolvedExe, rErr := filepath.EvalSymlinks(exePath); rErr == nil {
			exePath = resolvedExe
		}
	}
	preservedServeArgs := buildDetachedServeArgsWithOptions(
		cfgFile, dataDir, autoInit, autoInitExplicit, insecureHTTP, effectiveLogFile, wanFlag, clipSync, clipSyncExplicit,
	)
	if noQR {
		preservedServeArgs = append(preservedServeArgs, "--no-qr")
	}
	if noBanner {
		preservedServeArgs = append(preservedServeArgs, "--no-banner")
	}
	localHealthURL, localHealthCAFile := buildLocalHealthTarget(cfg, listenAddr)

	meshResolver := mesh.NewLocalFirstResolver(meshDirectoryStore)
	meshUpdateClient := mesh.NewUpdatePeerClient(meshRegistry, meshPairing, meshResolver)

	updateOrch, uErr := updater.New(updater.Options{
		CurrentVersion:     buildinfo.Version,
		GOOS:               runtime.GOOS,
		GOARCH:             runtime.GOARCH,
		NodeID:             localNode.NodeID,
		NodeName:           localNode.Name,
		ExePath:            exePath,
		StateDir:           cfg.DBLocalDir,
		Repo:               cfg.AutoUpdateRepo,
		Mode:               cfg.AutoUpdateMode,
		Interval:           cfg.AutoUpdateInterval,
		VerifyKeySource:    cfg.AutoUpdatePubKey,
		AllowMesh:          cfg.AutoUpdateAllowMesh,
		AllowUnpinnedRelay: cfg.AutoUpdateAllowUnpinnedRelay,
		Broker:             eventBroker,
		PeerClient:         meshUpdateClient,
		ActiveTransfersFn: func() int {
			return int(activeTransfers.Load())
		},
		DrainFn: func(dCtx context.Context) error {
			if activeTransfers.Load() <= 0 {
				return nil
			}
			ticker := time.NewTicker(100 * time.Millisecond)
			defer ticker.Stop()
			for {
				if activeTransfers.Load() <= 0 {
					return nil
				}
				select {
				case <-dCtx.Done():
					if activeTransfers.Load() <= 0 {
						return nil
					}
					return fmt.Errorf("timed out draining %d active transfer(s): %w", activeTransfers.Load(), dCtx.Err())
				case <-ticker.C:
				}
			}
		},
		RestartFn: func(_ context.Context, _ string, backupPath string) error {
			ctrlMetaMu.RLock()
			cAddr := liveCtrlAddr
			cToken := liveCtrlToken
			pFile := livePIDFile
			ctrlMetaMu.RUnlock()
			return spawnUpdateRestartHelper(updateRestartConfig{
				OldPID:       os.Getpid(),
				ExePath:      exePath,
				BackupPath:   backupPath,
				PIDFile:      pFile,
				HealthURL:    localHealthURL,
				CAFile:       localHealthCAFile,
				ControlAddr:  cAddr,
				ControlToken: cToken,
				ServeArgs:    preservedServeArgs,
			})
		},
		RestartAsync: true,
	})
	if uErr != nil {
		logger.Warn("auto-update orchestrator initialization skipped", "error", uErr)
	} else {
		updateOrch.Start(ctx)
		defer updateOrch.Stop()
	}

	// Wire HTTP API
	handler := httpapi.NewHandler(httpapi.Dependencies{
		Logger:               logger,
		Tokens:               tokens,
		AuthService:          authSvc,
		FileService:          fileSvc,
		ShareService:         shareSvc,
		PQCService:           pqcSvc,
		UploadService:        uploadMgr,
		DropService:          dropSvc,
		MobileQR:             mobileQRSvc,
		QuickService:         quickSvc,
		Presence:             presenceReg,
		DBHealth:             dbHealth,
		Storage:              store,
		MaxUploadBytes:       cfg.MaxUploadBytes,
		CORSAllowedOrigins:   cfg.CORSAllowedOrigins,
		RateLimitRPS:         cfg.RateLimitRPS,
		RateLimitBurst:       cfg.RateLimitBurst,
		DropRateLimitRPS:     5.0 / 60.0,
		DropRateLimitBurst:   5,
		AllowedCIDRs:         allowedCIDRs,
		TrustedProxies:       cfg.TrustedProxies,
		PublicBaseURL:        cfg.PublicBaseURL,
		LANOnly:              len(allowedCIDRs) > 0,
		WANMode:              effWANMode,
		GuestFunnel:          guestFunnelCtrl,
		GuestFunnelMaxBytes:  cfg.EffectiveFunnelMaxUploadBytes(),
		GuestFunnelRateRPS:   cfg.EffectiveFunnelRateLimitRPS(),
		HTTPRedirectAddr:     cfg.HTTPRedirectAddr,
		BindMode:             cfg.BindMode,
		LANEndpoints:         endpoints,
		LANEndpointsProvider: func() []lan.Endpoint {
			if p := liveLANEndpoints.Load(); p != nil {
				return *p
			}
			return nil
		},
		ReachableURLs: reachableURLs,
		ReachableURLsProvider: func() []string {
			if p := liveReachableURLs.Load(); p != nil {
				return *p
			}
			return nil
		},
		DiscoveryStatusProvider: func() mdns.DiscoveryStatus {
			if mdnsAdv != nil {
				return mdnsAdv.Status()
			}
			return mdns.DiscoveryStatus{
				MDNSActive: false,
				Backend:    "off",
				Hostname:   mdnsHostFQDN,
				LastError:  mdnsStartErr,
			}
		},
		CryptoPosture:      posture,
		TLSMode:            cfg.TLSMode,
		TLSManager:         tlsMgr,
		OnCAExported:       onCAExported,
		CACertPEM:          caCertPEM,
		TLSCertInfo:        tlsCertInfo,
		NodeName:           cfg.NodeName,
		PQCSigner:          pqcSigner,
		MeshRegistry:       meshRegistry,
		MeshPairing:        meshPairing,
		MeshPKI:            meshPKI,
		MeshIdentitySync:   meshIdentitySync,
		MeshCatalog:        meshCatalog,
		MeshTransfers:      meshTransfers,
		MeshDirectoryStore: meshDirectoryStore,
		EventBroker:        eventBroker,
		Clipboard:          clipboardStore,
		ClipboardBridge:    clipBridge,
		ClipboardTokens:    clipTokens,
		Rooms:              roomManager,
		LocalSend:          localSendBridge,
		AuditLog:           auditLog,
		LogHub:             logHub,
		Updater:            updateOrch,
		ActiveTransfers:    activeTransfers.Load,
		TransferCounter:    &activeTransfers,
	})

	srv := &http.Server{
		Addr:              listenAddr,
		Handler:           handler,
		TLSConfig:         tlsConfig,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	if tsProvider != nil {
		tsLn, lnErr := tsProvider.ListenTLS("tcp", ":443")
		if lnErr != nil {
			return fmt.Errorf("listen on embedded tsnet HTTPS :443: %w", lnErr)
		}
		tsSrv = &http.Server{
			Handler:           handler,
			ReadHeaderTimeout: 15 * time.Second,
			ReadTimeout:       5 * time.Minute,
			WriteTimeout:      5 * time.Minute,
			IdleTimeout:       2 * time.Minute,
		}
		go func() {
			logger.Info("serving go-share over embedded tsnet MagicDNS HTTPS (:443)", "public_url", tsProvider.Status().PublicURL)
			if sErr := tsSrv.Serve(tsLn); sErr != nil && !errors.Is(sErr, http.ErrServerClosed) && !errors.Is(sErr, net.ErrClosed) {
				logger.Warn("embedded tsnet HTTPS listener stopped", "error", sErr)
			}
		}()
	}

	// Bind the primary listener BEFORE printing the Smart Connect QR card so a port conflict
	// fails fast with a clear error instead of printing a dead QR code first.
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return err
	}
	defer ln.Close()

	// Confirm healthy boot if a previous update left a pending rollback marker.
	if confirmed, cErr := updater.ConfirmHealthyStart(cfg.DBLocalDir, buildinfo.Version); cErr != nil {
		logger.Warn("failed to confirm healthy startup after software update", "error", cErr)
	} else if confirmed {
		logger.Info("confirmed healthy startup after software update", "version", buildinfo.Version)
	}

	var (
		redirectSrv       *http.Server
		redirectLn        net.Listener
		redirectAddrForQR = cfg.HTTPRedirectAddr
	)
	if tlsConfig != nil && strings.TrimSpace(cfg.HTTPRedirectAddr) != "" {
		rLn, rErr := net.Listen("tcp", cfg.HTTPRedirectAddr)
		if rErr != nil {
			if quickMode {
				return fmt.Errorf("bind quick drop HTTP listener %s: %w", cfg.HTTPRedirectAddr, rErr)
			}
			logger.Warn("HTTP redirect listener unavailable (port busy); QR will point directly to HTTPS",
				"addr", cfg.HTTPRedirectAddr,
				"error", rErr,
			)
			redirectAddrForQR = ""
		} else {
			redirectLn = rLn
			defer redirectLn.Close()
			_, httpsPort, _ := net.SplitHostPort(listenAddr)
			redirectHandler := newHTTPRedirectHandlerWithOptions(httpRedirectOptions{
				HTTPSPort: httpsPort,
				NodeName:  localNode.Name,
				GetCA: func() ([]byte, *tlsutil.CertInfo) {
					if tlsMgr != nil {
						info := tlsMgr.Info()
						return tlsMgr.CACertPEM(), &info
					}
					return caCertPEM, tlsCertInfo
				},
				GetMDNSURL: func() string {
					if mdnsAdv != nil && mdnsAdv.Status().MDNSActive {
						return mdnsURL
					}
					return ""
				},
				OnExported: onCAExported,
				QuickActive: func() bool {
					return quickSvc != nil && !quickSvc.IsExpired()
				},
				QuickDropPath: func() string {
					if quickSvc == nil {
						return ""
					}
					return "/quick?s=" + quickSvc.Nonce()
				},
				QuickHandler: handler,
			})
			if len(allowedCIDRs) > 0 {
				redirectHandler = lan.AllowlistMiddleware(allowedCIDRs, cfg.TrustedProxies, logger)(redirectHandler)
			}
			readTimeout := 10 * time.Second
			writeTimeout := 10 * time.Second
			if quickSvc != nil {
				readTimeout = 5 * time.Minute
				writeTimeout = 5 * time.Minute
			}
			redirectSrv = &http.Server{
				Addr:              cfg.HTTPRedirectAddr,
				ReadHeaderTimeout: 15 * time.Second,
				ReadTimeout:       readTimeout,
				WriteTimeout:      writeTimeout,
				IdleTimeout:       2 * time.Minute,
				Handler:           redirectHandler,
			}
			go func() {
				logger.Info("starting HTTP->HTTPS redirect & /trust CA onboarding listener",
					"addr", cfg.HTTPRedirectAddr,
					"trust_path", "/trust",
					"ca_path", "/ca.crt",
				)
				if err := redirectSrv.Serve(redirectLn); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
					logger.Warn("HTTP redirect listener stopped", "error", err)
				}
			}()
		}
	}

	// Start loopback-only authenticated control listener so `go-share stop` / `restart`
	// can trigger graceful shutdown on Windows, Linux, and macOS, and local CLI commands
	// can obtain a short-lived access token or one-time local web claim when CLI_LOCAL_AUTH=true.
	pidFile := livePIDFile
	var issueCLISessionFn func(context.Context) (*cliLocalSessionResponse, int, error)
	var issueCLIWebClaimFn func(context.Context) (*cliWebClaimResponse, int, error)
	if cfg.CLILocalAuth {
		issueCLISessionFn = newCLILocalSessionIssuer(userRepo, tokens, auditLog)
		issueCLIWebClaimFn = newCLIWebClaimIssuer(userRepo, mobileQRSvc, auditLog)
	}
	ctrlAddr, ctrlToken, closeCtrl, ctrlErr := startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		OnShutdown: cancelRun,
		UpdateStatus: func() any {
			if updateOrch == nil {
				return nil
			}
			return updateOrch.Status()
		},
		IssueCLISession:  issueCLISessionFn,
		IssueCLIWebClaim: issueCLIWebClaimFn,
	})
	if ctrlErr != nil {
		logger.Warn("loopback daemon control listener unavailable", "error", ctrlErr)
	} else {
		defer closeCtrl()
		ctrlMetaMu.Lock()
		liveCtrlAddr = ctrlAddr
		liveCtrlToken = ctrlToken
		ctrlMetaMu.Unlock()
	}
	primaryURL := ""
	if len(reachableURLs) > 0 {
		primaryURL = reachableURLs[0]
	}
	listenPort := 0
	if tcpAddr, ok := ln.Addr().(*net.TCPAddr); ok && tcpAddr.Port > 0 {
		listenPort = tcpAddr.Port
	} else if p, ok := parsePortUint16(listenAddr); ok {
		listenPort = int(p)
	}
	if err := writeDaemonState(pidFile, daemonState{
		PID:          os.Getpid(),
		Version:      buildinfo.Version,
		StartedAt:    time.Now().UTC(),
		ConfigPath:   cfgFile,
		URL:          primaryURL,
		ListenPort:   listenPort,
		LogFile:      effectiveLogFile,
		ControlAddr:  ctrlAddr,
		ControlToken: ctrlToken,
	}); err != nil {
		logger.Warn("could not write daemon pid state file", "pid_file", pidFile, "error", err)
	} else {
		defer removeDaemonStateIfOwned(pidFile, os.Getpid())
	}

	errCh := make(chan error, 1)
	if cfg.StartupQR && !noQR && !detached && !quiet && len(reachableURLs) > 0 {
		details := nodeRuntimeDetails{
			Info:            &localNode,
			TargetURL:       reachableURLs[0],
			PublicBaseURL:   strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/"),
			ConfigPath:      cfgFile,
			TLSMode:         string(cfg.TLSMode),
			PQCProfile:      string(posture.Profile),
			RedirectAddr:    redirectAddrForQR,
			WANMode:         effWANMode,
			CompatLocalSend: cfg.CompatLocalSend,
			PID:             os.Getpid(),
			LogFile:         effectiveLogFile,
		}
		if tlsCertInfo != nil {
			details.CASHA256 = tlsCertInfo.CAFingerprintSHA256
		}
		if cfg.TLSMode == tlsutil.ModeAuto && cfg.TLSCertsDir != "" {
			details.CATrusted = bootstrap.IsLocalCATrusted(cfg.TLSCertsDir)
		}
		populateDerivedURLs(&details, reachableURLs)
		if quickSvc != nil {
			details.QuickURL = deriveQuickDropURL(details.PortalURL, details.RedirectAddr, quickSvc.Nonce())
			details.QuickPIN = quickSvc.PIN()
			details.QuickVerifyCode = quickSvc.VerificationCode()
			details.QuickExpiresAt = quickSvc.ExpiresAt()
			details.QuickStagedCount = len(quickSvc.StagedFiles())
		}
		title, qrURL, pickErr := pickQRTargetURLWithOptions(details, false, false, false)
		if pickErr != nil {
			title = "Go-Share on Wi-Fi"
			qrURL = details.PortalURL
		}
		style, _ := resolveQRStyle("", false, errOut)
		useColor := shouldUseColor(errOut) && style != qr.TerminalASCII
		_ = renderConnectionCardWithVerbose(errOut, title, qrURL, details, style, useColor, verbose)
	} else if quietForegroundTTY && primaryURL != "" {
		ui := termui.New(errOut)
		fmt.Fprintf(errOut, "\n  %s Go-Share is ready at %s  %s\n",
			ui.Signal("✓"),
			ui.Bold(termui.Sanitize(primaryURL)),
			ui.Muted("(Ctrl+C to stop · go-share logs -f for live logs)"),
		)
	}
	go func() {
		logger.Info("starting go-share server",
			"addr", listenAddr,
			"scheme", scheme,
			"tls_mode", cfg.TLSMode,
			"bind_mode", cfg.BindMode,
			"lan_only", len(allowedCIDRs) > 0,
			"reachable_urls", reachableURLs,
			"log_file", effectiveLogFile,
			"detached", detached,
			"pqc_profile", posture.Profile,
			"stream_suite", posture.StreamSuite,
			"env", cfg.AppEnv,
			"jwt_secret_fp", "sha256:"+bootstrap.KeyFingerprint(cfg.JWTSecret),
			"master_key_fp", "sha256:"+bootstrap.KeyFingerprint(cfg.StorageMasterKey),
		)
		var serveErr error
		if tlsConfig != nil {
			serveErr = srv.ServeTLS(ln, "", "")
		} else {
			serveErr = srv.Serve(ln)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			errCh <- serveErr
			return
		}
		errCh <- nil
	}()

	select {
	case err := <-errCh:
		return err
	case <-ctx.Done():
		logger.Info("shutdown signal received, draining connections")
		// Close active SSE streams first so srv.Shutdown drains immediately instead of timing out.
		eventBroker.Close()
		roomManager.Close()
		_ = localSendBridge.Close()
		_ = guestFunnelCtrl.Close()
		logHub.Close()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if tsSrv != nil {
			_ = tsSrv.Shutdown(shutdownCtx)
		}
		if redirectSrv != nil {
			_ = redirectSrv.Shutdown(shutdownCtx)
		}
		if err := srv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("graceful shutdown failed: %w", err)
		}
		logger.Info("server stopped cleanly")
		return nil
	}
}

func formatConfigLoadError(cfgFile string, err error) error {
	if strings.TrimSpace(cfgFile) != "" {
		return fmt.Errorf("load configuration from %s: %w", cfgFile, err)
	}
	return fmt.Errorf("load configuration: %w (tip: run `go-share init` or pass `--auto-init`)", err)
}

func fileExistsNonDir(path string) bool {
	fi, err := os.Stat(path)
	return err == nil && !fi.IsDir()
}

func fileReadableNonDir(path string) bool {
	fi, err := os.Stat(path)
	if err != nil || fi.IsDir() {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	_ = f.Close()
	return true
}

func isLoopbackBind(bindMode, listenAddr string) bool {
	if strings.EqualFold(strings.TrimSpace(bindMode), "loopback") {
		return true
	}
	host := strings.TrimSpace(listenAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if host == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

var goShareSpecificEnvKeys = map[string]struct{}{
	"STORAGE_MASTER_KEY": {},
	"DB_LOCAL_DIR":       {},
	"DB_LOCAL_SYNC":      {},
	"TLS_CERTS_DIR":      {},
	"SIGNING_KEY_PATH":   {},
	"PQC_PROFILE":        {},
	"MDNS_ENABLED":       {},
	"MDNS_HOSTNAME":      {},
	"MDNS_INSTANCE_NAME": {},
	"LAN_ONLY":                {},
	"LAN_ALLOWED_CIDRS":       {},
	"WAN_MODE":                {},
	"TS_CONTROL_URL":          {},
	"TS_HOSTNAME":             {},
	"TS_STATE_DIR":            {},
	"TS_AUTHKEY":              {},
	"FUNNEL_MAX_UPLOAD_BYTES": {},
	"FUNNEL_RATE_LIMIT_RPS":   {},
	"COMPAT_LOCALSEND":        {},
	"LOCALSEND_PORT":          {},
	"LOCALSEND_ALIAS":         {},
	"LOCALSEND_PIN":           {},
	"LOCALSEND_AUTO_ACCEPT":   {},
	"LOCALSEND_TARGET_FOLDER": {},
	"PREFERRED_INTERFACE":     {},
	"STARTUP_QR":         {},
	"CLIPBOARD_SYNC":     {},
	"CLI_LOCAL_AUTH":     {},
	"STORAGE_BASE_PATH":  {},
	"AUDIT_LOG_PATH":     {},
	"UPLOAD_SESSION_TTL": {},
}

// looksLikeGoShareEnvFile guards the legacy ./.env fallback so running go-share from an unrelated
// project directory that happens to contain a .env file never hijacks config resolution.
func looksLikeGoShareEnvFile(path string) bool {
	if !fileExistsNonDir(path) {
		return false
	}
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()

	scanner := bufio.NewScanner(io.LimitReader(f, 64*1024))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "#") {
			if strings.Contains(strings.ToLower(line), "go-share") {
				return true
			}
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
		val := strings.Trim(strings.TrimSpace(line[idx+1:]), `"'`)
		if _, ok := goShareSpecificEnvKeys[key]; ok {
			return true
		}
		if key == "JWT_ALG" && strings.EqualFold(val, "MLDSA87") {
			return true
		}
		if key == "JWT_ISSUER" && strings.EqualFold(val, "go-share") {
			return true
		}
	}
	return false
}

var systemServiceConfigCandidatesFn = systemServiceConfigCandidates

func resolveUserConfigPath(explicit string) string {
	if strings.TrimSpace(explicit) != "" {
		return strings.TrimSpace(explicit)
	}
	// 1. Prefer OS-native user configuration file (e.g. ~/.config/go-share/go-share.env) so
	// running `go-share` from any working directory uses the user's initialized installation
	// rather than getting hijacked by an unrelated project's local .env file.
	if paths, err := bootstrap.ResolvePaths("", ""); err == nil {
		if fileExistsNonDir(paths.ConfigFile) {
			return paths.ConfigFile
		}
	}
	// 2. Cross-platform fallback: also check ~/.config/go-share/go-share.env (helps Windows users
	// who initialized under ~/.config instead of %APPDATA%).
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		xdgFallback := filepath.Join(home, ".config", "go-share", "go-share.env")
		if fileExistsNonDir(xdgFallback) {
			return xdgFallback
		}
	}
	// 3. Explicit local go-share.env in the current directory.
	if fileExistsNonDir("go-share.env") {
		return "go-share.env"
	}
	// 4. Legacy ./.env fallback only when it actually looks like a Go-Share configuration file.
	if looksLikeGoShareEnvFile(".env") {
		return ".env"
	}
	return ""
}

func resolveExistingConfigPath(explicit string) string {
	if userPath := resolveUserConfigPath(explicit); userPath != "" {
		return userPath
	}
	// 5. OS service system-wide config fallback so CLI subcommands (status/qr/trust-ca/doctor)
	// find systemd/Windows service installations without requiring --config, requiring actual
	// read permission so an unreadable 0600 service config never hijacks non-root users.
	for _, sysPath := range systemServiceConfigCandidatesFn(runtime.GOOS) {
		if fileReadableNonDir(sysPath) {
			return sysPath
		}
	}
	return ""
}

func findUnreadableSystemServiceConfig(goos string) string {
	for _, sysPath := range systemServiceConfigCandidatesFn(goos) {
		if fileExistsNonDir(sysPath) && !fileReadableNonDir(sysPath) {
			return sysPath
		}
	}
	return ""
}

func systemServiceConfigCandidates(goos string) []string {
	switch goos {
	case "windows":
		progData := strings.TrimSpace(os.Getenv("ProgramData"))
		if progData == "" {
			progData = `C:\ProgramData`
		}
		return []string{filepath.Join(progData, "go-share", "go-share.env")}
	case "linux":
		return []string{"/var/lib/go-share/go-share.env"}
	default:
		return nil
	}
}

var explicitServerEnvKeys = []string{
	"JWT_SECRET",
	"DB_DRIVER",
	"TLS_MODE",
	"STORAGE_MASTER_KEY",
}

func hasExplicitServerEnv() bool {
	for _, k := range explicitServerEnvKeys {
		if strings.TrimSpace(os.Getenv(k)) != "" {
			return true
		}
	}
	return false
}

func isLocalNetworkPermissionError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, syscall.EPERM) || errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EHOSTUNREACH) {
		return true
	}
	lower := strings.ToLower(err.Error())
	return strings.Contains(lower, "operation not permitted") || strings.Contains(lower, "no route to host")
}

func prepareServeConfig(explicit, dataDir string, autoInit bool) (cfgFile string, created bool, err error) {
	return prepareServeConfigWithOptions(explicit, dataDir, autoInit, autoInit, false)
}

func prepareServeConfigWithOptions(explicit, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool) (cfgFile string, created bool, err error) {
	if strings.TrimSpace(explicit) != "" {
		cfgFile = strings.TrimSpace(explicit)
		if autoInit {
			res, err := bootstrap.EnsureConfig(bootstrap.InitOptions{
				ConfigPath:     cfgFile,
				DataDir:        dataDir,
				InsecureHTTP:   insecureHTTP,
				NonInteractive: true,
			})
			if err != nil {
				return "", false, fmt.Errorf("auto-init config: %w", err)
			}
			return res.ConfigPath, res.Created, nil
		}
		return cfgFile, false, nil
	}

	// Exclude systemServiceConfigCandidates from serve/start/tray config auto-discovery
	// so non-root users never get hijacked by /var/lib/go-share/go-share.env.
	if existing := resolveUserConfigPath(""); existing != "" {
		return existing, false, nil
	}

	if autoInit {
		// Container/env-var guard: when auto-init is only active by default (not explicitly
		// requested via --auto-init=true) and the operator already configured server env vars
		// (e.g. Docker/K8s), do not clobber them by creating ~/.config/go-share/go-share.env.
		if !autoInitExplicit && hasExplicitServerEnv() {
			return "", false, nil
		}
		res, err := bootstrap.EnsureConfig(bootstrap.InitOptions{
			DataDir:        dataDir,
			HTTPAddr:       strings.TrimSpace(os.Getenv("HTTP_ADDR")),
			InsecureHTTP:   insecureHTTP,
			NonInteractive: true,
		})
		if err != nil {
			return "", false, fmt.Errorf("auto-init config: %w", err)
		}
		return res.ConfigPath, res.Created, nil
	}
	return "", false, nil
}

func parsePortUint16(addr string) (uint16, bool) {
	_, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return 0, false
	}
	p, err := strconv.ParseUint(portStr, 10, 16)
	if err != nil || p == 0 {
		return 0, false
	}
	return uint16(p), true
}

// insertMDNSReachableURL places mdnsURL after direct LAN/VPN IP URLs and before loopback URLs
// so the Startup QR code and primary portal URL use a universally resolvable LAN IP first.
func insertMDNSReachableURL(urls []string, mdnsURL string) []string {
	mdnsURL = strings.TrimRight(strings.TrimSpace(mdnsURL), "/")
	if mdnsURL == "" {
		return urls
	}
	for _, existing := range urls {
		if strings.EqualFold(strings.TrimRight(existing, "/"), mdnsURL) {
			return urls
		}
	}
	insertIdx := len(urls)
	for i, u := range urls {
		lower := strings.ToLower(u)
		if strings.Contains(lower, "://127.0.0.1") || strings.Contains(lower, "://localhost") || strings.Contains(lower, "://[::1]") {
			insertIdx = i
			break
		}
	}
	out := make([]string, 0, len(urls)+1)
	out = append(out, urls[:insertIdx]...)
	out = append(out, mdnsURL)
	out = append(out, urls[insertIdx:]...)
	return out
}

// selectTLSHostnames builds the candidate DNS SAN list for automatic TLS leaf certificates:
// localhost, mDNS .local hostnames, any non-IP DNS hostname parsed from PUBLIC_BASE_URL,
// and concrete multi-label overlay hostnames from TLS_OVERLAY_DOMAINS.
// tlsutil.Manager.RefreshSANs filters these strictly against the signing CA's PermittedDNSDomains.
func selectTLSHostnames(cfg config.Config, mdnsHostname string) []string {
	seen := make(map[string]struct{}, 8)
	out := make([]string, 0, 8)
	add := func(raw string) {
		h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
		if h == "" {
			return
		}
		if _, err := netip.ParseAddr(h); err == nil {
			return
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}

	add("localhost")
	mdns := strings.TrimSpace(mdnsHostname)
	if mdns == "" {
		mdns = strings.TrimSpace(cfg.MDNSHostname)
	}
	if mdns != "" {
		add(strings.TrimSuffix(mdns, ".local") + ".local")
	}
	if osHost, err := os.Hostname(); err == nil {
		if cleanLabel := mesh.SanitizeDNSLabel(osHost); cleanLabel != "" {
			add(cleanLabel + ".local")
		}
	}
	if trimmed := strings.TrimSpace(cfg.PublicBaseURL); trimmed != "" {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Hostname() != "" {
			add(parsed.Hostname())
		}
	}
	for _, raw := range cfg.TLSOverlayDomains {
		d := strings.TrimSpace(raw)
		if d == "" || strings.HasPrefix(d, ".") || strings.HasPrefix(d, "*.") {
			continue
		}
		h := strings.ToLower(strings.TrimSuffix(d, "."))
		// Append only concrete multi-label overlay hostnames, skipping single-label TLDs
		// and bare two-label base registry suffixes ("ts.net", "home.arpa").
		if !strings.Contains(h, ".") || h == "ts.net" || h == "home.arpa" {
			continue
		}
		add(h)
	}
	return out
}

// selectTLSIPs picks the IP SANs for automatic LAN TLS certificates:
// physical LAN endpoints, loopback addresses, VPN endpoints only when opted in
// (e.g. TLS_ALLOW_CGNAT=true) or explicitly pinned via PREFERRED_INTERFACE/BIND_MODE,
// and any explicit IP host in PUBLIC_BASE_URL (still bounded by CA Name Constraints).
func selectTLSIPs(endpoints []lan.Endpoint, listenAddr, publicBaseURL string, opts lan.AdvertiseOptions) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(endpoints)+4)
	out := make([]netip.Addr, 0, len(endpoints)+4)
	add := func(addr netip.Addr) {
		addr = addr.Unmap()
		if !addr.IsValid() || addr.IsUnspecified() {
			return
		}
		if _, ok := seen[addr]; !ok {
			seen[addr] = struct{}{}
			out = append(out, addr)
		}
	}

	if host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil && host != "" && host != "0.0.0.0" && host != "::" {
		if addr, err := netip.ParseAddr(host); err == nil {
			add(addr)
		}
	}
	if trimmed := strings.TrimSpace(publicBaseURL); trimmed != "" {
		if parsed, err := url.Parse(trimmed); err == nil && parsed.Hostname() != "" {
			if addr, err := netip.ParseAddr(parsed.Hostname()); err == nil {
				add(addr)
			}
		}
	}
	for _, ep := range lan.SelectAdvertisedEndpoints(endpoints, opts) {
		add(ep.Addr)
	}
	for _, ep := range endpoints {
		if ep.Class == lan.ClassLoopback {
			add(ep.Addr)
		}
	}
	return out
}

// selectMDNSIPs picks the IP addresses advertised in mDNS A/AAAA records:
// strictly physical LAN interfaces (plus an explicitly bound/preferred interface),
// excluding virtualization bridges and VPN tunnels so local .local resolution stays reachable.
func selectMDNSIPs(endpoints []lan.Endpoint, listenAddr string, opts lan.AdvertiseOptions) []netip.Addr {
	if host, _, err := net.SplitHostPort(strings.TrimSpace(listenAddr)); err == nil && host != "" && host != "0.0.0.0" && host != "::" {
		if addr, err := netip.ParseAddr(host); err == nil {
			addr = addr.Unmap()
			if addr.IsLoopback() {
				return nil
			}
			if addr.IsValid() && !addr.IsUnspecified() {
				return []netip.Addr{addr}
			}
		}
	}
	mdnsOpts := lan.AdvertiseOptions{
		IncludeVPN:         false,
		PreferredInterface: opts.PreferredInterface,
	}
	selected := lan.SelectAdvertisedEndpoints(endpoints, mdnsOpts)
	out := make([]netip.Addr, 0, len(selected))
	for _, ep := range selected {
		out = append(out, ep.Addr)
	}
	return out
}

// resolveInitialClipboardSync determines whether the native OS clipboard bridge starts active,
// following strict precedence:
//  1. Explicit CLI flag (--clip-sync=true/false)
//  2. Explicit environment variable (CLIPBOARD_SYNC=true/false)
//  3. Persisted WebUI pause/resume preference (clipboard-sync-pref.json)
//  4. Fresh-install default: true (enabled out-of-the-box)
func resolveInitialClipboardSync(
	cliVal, cliExplicit bool,
	envVal, envExplicit bool,
	prefStore *clipbridge.PrefStore,
	logger *slog.Logger,
) (enabled bool, preferredOwnerID string) {
	var (
		hasPref bool
		pref    clipbridge.SyncPref
	)
	if prefStore != nil {
		var err error
		pref, hasPref, err = prefStore.Load()
		if err != nil && logger != nil {
			logger.Warn("failed to read persisted clipboard sync preference; using default", "path", prefStore.Path(), "error", err)
		}
		if hasPref {
			preferredOwnerID = strings.TrimSpace(pref.OwnerID)
		}
	}
	if cliExplicit {
		return cliVal, preferredOwnerID
	}
	if envExplicit {
		return envVal, preferredOwnerID
	}
	if hasPref {
		return pref.Enabled, preferredOwnerID
	}
	return true, preferredOwnerID
}

// selectPrimaryClipboardAdmin selects the active administrator user to bind to the host OS
// clipboard bridge on boot. If preferredOwnerID matches an active admin, it wins; otherwise
// the earliest-created admin user is selected so adding additional users never breaks auto-sync.
func selectPrimaryClipboardAdmin(users []domain.User, preferredOwnerID string) (domain.User, bool) {
	preferredOwnerID = strings.TrimSpace(preferredOwnerID)
	var (
		chosen    domain.User
		hasChosen bool
	)
	for _, u := range users {
		if !u.IsAdmin() {
			continue
		}
		if preferredOwnerID != "" && u.ID == preferredOwnerID {
			return u, true
		}
		if !hasChosen || u.CreatedAt.Before(chosen.CreatedAt) || (u.CreatedAt.Equal(chosen.CreatedAt) && u.ID < chosen.ID) {
			chosen = u
			hasChosen = true
		}
	}
	return chosen, hasChosen
}

// newCLILocalSessionIssuer builds the loopback control server callback for POST /cli-session.
// It selects the earliest active administrator (deterministic tie-break by ID), mints a
// short-lived access token ONLY (no refresh token, no sudo claim), and records an audit event.
func newCLILocalSessionIssuer(
	userRepo repository.UserRepository,
	tokens *auth.TokenManager,
	auditLog *audit.Logger,
) func(context.Context) (*cliLocalSessionResponse, int, error) {
	return func(ctx context.Context) (*cliLocalSessionResponse, int, error) {
		if userRepo == nil || tokens == nil {
			return nil, http.StatusServiceUnavailable, &controlAPIError{
				Code:    "unavailable",
				Message: "authentication service unavailable",
			}
		}
		users, err := userRepo.ListAll(ctx)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("list users: %w", err)
		}
		admin, ok := selectPrimaryClipboardAdmin(users, "")
		if !ok {
			return nil, http.StatusConflict, &controlAPIError{
				Code:    "setup_required",
				Message: "no account created yet",
			}
		}
		// Mint a short-lived access token ONLY (never return or persist a refresh token; never a sudo token).
		pair, err := tokens.IssuePair(admin.ID, admin.Email, admin.Role)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("issue access token: %w", err)
		}
		pair.RefreshToken = ""
		if auditLog != nil {
			_, _ = auditLog.Record(audit.RecordInput{
				ActorID:  admin.ID,
				Action:   "auth.cli_local_session",
				TargetID: admin.ID,
				RemoteIP: "127.0.0.1",
				Detail:   admin.Email,
			})
		}
		return &cliLocalSessionResponse{
			AccessToken: pair.AccessToken,
			ExpiresIn:   pair.ExpiresIn,
			User: cliLocalSessionUser{
				ID:    admin.ID,
				Email: admin.Email,
				Role:  admin.Role,
			},
		}, http.StatusOK, nil
	}
}

// newCLIWebClaimIssuer builds the loopback control server callback for POST /cli-web-claim.
// It selects the earliest active administrator (deterministic tie-break by ID), mints a
// single-use, 30-second, strictly loopback-only web sign-in claim token in MobileQRService,
// and records an audit event as auth.cli_web_claim_issued.
func newCLIWebClaimIssuer(
	userRepo repository.UserRepository,
	mobileQR *service.MobileQRService,
	auditLog *audit.Logger,
) func(context.Context) (*cliWebClaimResponse, int, error) {
	return func(ctx context.Context) (*cliWebClaimResponse, int, error) {
		if userRepo == nil || mobileQR == nil {
			return nil, http.StatusServiceUnavailable, &controlAPIError{
				Code:    "unavailable",
				Message: "authentication service unavailable",
			}
		}
		users, err := userRepo.ListAll(ctx)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("list users: %w", err)
		}
		admin, ok := selectPrimaryClipboardAdmin(users, "")
		if !ok {
			return nil, http.StatusConflict, &controlAPIError{
				Code:    "setup_required",
				Message: "no account created yet",
			}
		}
		handoff, err := mobileQR.CreateLocalClaim(admin.ID, service.DefaultLocalClaimTTL)
		if err != nil {
			return nil, http.StatusInternalServerError, fmt.Errorf("create local web claim: %w", err)
		}
		if auditLog != nil {
			_, _ = auditLog.Record(audit.RecordInput{
				ActorID:  admin.ID,
				Action:   "auth.cli_web_claim_issued",
				TargetID: handoff.HandoffID,
				RemoteIP: "127.0.0.1",
				Detail:   admin.Email,
			})
		}
		return &cliWebClaimResponse{
			Token:      handoff.Token,
			HandoffID:  handoff.HandoffID,
			ExpiresAt:  handoff.ExpiresAt,
			TTLSeconds: int(service.DefaultLocalClaimTTL.Seconds()),
			User: cliLocalSessionUser{
				ID:    admin.ID,
				Email: admin.Email,
				Role:  admin.Role,
			},
		}, http.StatusOK, nil
	}
}

