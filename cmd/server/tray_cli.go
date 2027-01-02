package main

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"go-share/internal/config"
	"go-share/internal/termui"
)

type trayDeps struct {
	exePath       string
	configPath    string
	serverURL     string
	cliOpts       meshCLIOptions
	autoStart     bool
	pollInterval  time.Duration
	httpClient    *http.Client
	clipboard     osClipboardAdapter
	openURL            func(string) error
	startServerFn      func(ctx context.Context) (*exec.Cmd, error)
	lastServerStderrFn func() string
}

func runTray(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("tray", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		configPath         string
		serverURL          string
		autoStart          bool
		installAutostart   bool
		uninstallAutostart bool
		opts               meshCLIOptions
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&serverURL, "url", "", "Target server base URL (auto-detected from config if omitted)")
	fs.BoolVar(&autoStart, "auto-start-server", true, "Automatically start `go-share serve` if not already running")
	fs.BoolVar(&installAutostart, "install-autostart", false, "Register Go-Share tray to start automatically at OS login")
	fs.BoolVar(&uninstallAutostart, "uninstall-autostart", false, "Remove Go-Share tray from OS login autostart")
	fs.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token for Paste & Broadcast (or GOSHARE_TOKEN)")
	fs.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for Paste & Broadcast login")
	fs.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for Paste & Broadcast login")

	if err := fs.Parse(args); err != nil {
		return err
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}
	resolvedCfg := resolveExistingConfigPath(configPath)

	if installAutostart {
		p, err := installTrayAutostart(runtime.GOOS, "", exePath, resolvedCfg)
		if err != nil {
			return err
		}
		ui := termui.New(out)
		ui.Header("System Tray", "Login Autostart")
		fmt.Fprintf(out, "  %s Installed Go-Share Tray autostart entry\n\n", ui.SignalBold("✓"))
		ui.KV([]termui.KVRow{
			{Key: "Entry", Value: p},
		})
		return nil
	}
	if uninstallAutostart {
		p, err := uninstallTrayAutostart(runtime.GOOS, "")
		if err != nil {
			return err
		}
		ui := termui.New(out)
		fmt.Fprintf(out, "  %s Removed Go-Share Tray autostart entry: %s\n", ui.SignalBold("✓"), ui.Muted(termui.Sanitize(p)))
		return nil
	}

	// Ensure fresh machines auto-initialize config before resolving server URL & CA path
	// so `go-share tray` boots cleanly instead of silently failing on missing config.
	if autoStart && resolvedCfg == "" && strings.TrimSpace(serverURL) == "" {
		if cfgPath, _, pErr := prepareServeConfigWithOptions(configPath, "", true, false, false); pErr == nil && cfgPath != "" {
			resolvedCfg = cfgPath
		} else if pErr != nil {
			termui.New(errOut).WarningBox("tray auto-init", pErr.Error())
		}
	}

	targetURL, _ := resolveLocalServerURL(serverURL, resolvedCfg)
	if resolvedCfg != "" {
		opts.configPath = resolvedCfg
	} else {
		opts.configPath = configPath
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	host, err := startNativeTrayHost(ctx, runtime.GOOS)
	if err != nil {
		return err
	}
	defer host.cleanup()

	var serverStderr *cappedBuffer
	deps := trayDeps{
		exePath:      exePath,
		configPath:   resolvedCfg,
		serverURL:    targetURL,
		cliOpts:      opts,
		autoStart:    autoStart,
		pollInterval: 5 * time.Second,
		httpClient:   newLANHTTPClient(5 * time.Second),
		clipboard:    defaultOSClipboard(),
		openURL:      openBrowser,
		startServerFn: func(sctx context.Context) (*exec.Cmd, error) {
			sArgs := []string{"serve", "--quiet", "--auto-init"}
			if resolvedCfg != "" {
				sArgs = append(sArgs, "--config", resolvedCfg)
			}
			stderrBuf := &cappedBuffer{max: 8192}
			serverStderr = stderrBuf
			cmd := exec.CommandContext(sctx, exePath, sArgs...)
			cmd.Stdout = io.Discard
			cmd.Stderr = stderrBuf
			if err := cmd.Start(); err != nil {
				return nil, err
			}
			return cmd, nil
		},
		lastServerStderrFn: func() string {
			if serverStderr == nil {
				return ""
			}
			return serverStderr.String()
		},
	}

	ctrl := newTrayController(deps, host.stdin, out, errOut)
	ui := termui.New(out)
	ui.Header("System Tray", "")
	fmt.Fprintln(out)
	ui.KV([]termui.KVRow{
		{Key: "Status", Value: ui.BadgeSignal("ACTIVE"), TrustedStyled: true},
		{Key: "Server", Value: targetURL, Bold: true},
	})
	fmt.Fprintln(out)
	ui.Hint("press Ctrl+C or choose Quit from the tray menu to stop.")
	runErr := ctrl.Run(ctx, host.stdout)
	_ = host.stdin.Close()
	var waitErr error
	if host.cmd != nil && host.cmd.Process != nil {
		waitErr = host.cmd.Wait()
	}
	return formatTrayHostExitError(ctx.Err(), runErr, waitErr, host.stderrString())
}

type trayController struct {
	deps   trayDeps
	hostIn io.Writer
	out    io.Writer
	errOut io.Writer

	mu             sync.Mutex
	hostMu         sync.Mutex
	running        bool
	managedCmd     *exec.Cmd
	managedCancel  context.CancelFunc
	lastLANURL     string
	lastStatusLine string
	caPEM          []byte
}

func newTrayController(deps trayDeps, hostIn, out, errOut io.Writer) *trayController {
	if deps.pollInterval <= 0 {
		deps.pollInterval = 5 * time.Second
	}
	if deps.httpClient == nil {
		deps.httpClient = newLANHTTPClient(5 * time.Second)
	}
	var caPEM []byte
	if deps.configPath != "" {
		if cfg, err := config.Load(deps.configPath); err == nil && cfg.TLSCertsDir != "" {
			caPEM, _ = os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt"))
		}
	}
	return &trayController{
		deps:   deps,
		hostIn: hostIn,
		out:    out,
		errOut: errOut,
		caPEM:  caPEM,
	}
}

func (c *trayController) sendHost(line string) {
	c.hostMu.Lock()
	defer c.hostMu.Unlock()
	if c.hostIn != nil {
		_, _ = io.WriteString(c.hostIn, strings.ReplaceAll(line, "\n", " ")+"\n")
	}
}

func (c *trayController) notify(title, msg string) {
	c.sendHost(fmt.Sprintf("NOTIFY|%s|%s", sanitizePipe(title), sanitizePipe(msg)))
}

func (c *trayController) probeStatus(ctx context.Context) bool {
	c.mu.Lock()
	caPEM := c.caPEM
	c.mu.Unlock()
	if len(caPEM) == 0 && c.deps.configPath != "" {
		if cfg, err := config.Load(c.deps.configPath); err == nil && cfg.TLSCertsDir != "" {
			if loaded, rErr := os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt")); rErr == nil && len(loaded) > 0 {
				c.mu.Lock()
				c.caPEM = loaded
				c.mu.Unlock()
				caPEM = loaded
			}
		}
	}
	info, err := fetchNodeSelf(ctx, c.deps.serverURL, caPEM, 2*time.Second)
	running := err == nil && info != nil
	lanURL := c.deps.serverURL
	if running && len(info.URLs) > 0 {
		for _, u := range info.URLs {
			if !strings.Contains(u, "127.0.0.1") && !strings.Contains(u, "localhost") && !strings.Contains(u, ".local") {
				lanURL = u
				break
			}
		}
	}

	var statusLine string
	if running {
		statusLine = fmt.Sprintf("STATUS|running|Go-Share · Running (%s)|Stop Server", sanitizePipe(lanURL))
	} else {
		statusLine = "STATUS|stopped|Go-Share · Stopped|Start Server"
	}

	c.mu.Lock()
	c.running = running
	c.lastLANURL = lanURL
	changed := statusLine != c.lastStatusLine
	if changed {
		c.lastStatusLine = statusLine
	}
	c.mu.Unlock()

	if changed {
		c.sendHost(statusLine)
	}
	return running
}

func (c *trayController) startManagedServer(ctx context.Context) {
	if c.deps.startServerFn == nil {
		return
	}
	c.mu.Lock()
	if c.managedCmd != nil {
		c.mu.Unlock()
		return
	}
	sctx, cancel := context.WithCancel(ctx)
	cmd, err := c.deps.startServerFn(sctx)
	if err != nil {
		cancel()
		c.mu.Unlock()
		c.notify("Go-Share", "Failed to start server: "+err.Error())
		return
	}
	c.managedCmd = cmd
	c.managedCancel = cancel
	c.mu.Unlock()

	doneCh := make(chan error, 1)
	go func() {
		waitErr := cmd.Wait()
		c.mu.Lock()
		if c.managedCmd == cmd {
			c.managedCmd = nil
			c.managedCancel = nil
		}
		c.mu.Unlock()
		doneCh <- waitErr
	}()

	// Wait briefly for server to listen, surfacing any early child exit (<3s) to stderr and tray notification.
	for range 15 {
		select {
		case exitErr := <-doneCh:
			detail := ""
			if c.deps.lastServerStderrFn != nil {
				detail = strings.TrimSpace(c.deps.lastServerStderrFn())
			}
			msg := "Server exited early"
			if exitErr != nil {
				msg = fmt.Sprintf("Server exited early: %v", exitErr)
			}
			if detail != "" {
				if c.errOut != nil {
					fmt.Fprintf(c.errOut, "go-share tray: %s\n%s\n", msg, detail)
				}
				firstLine := detail
				if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
					firstLine = firstLine[:idx]
				}
				c.notify("Go-Share", msg+" ("+firstLine+")")
			} else {
				if c.errOut != nil {
					fmt.Fprintf(c.errOut, "go-share tray: %s\n", msg)
				}
				c.notify("Go-Share", msg)
			}
			return
		default:
		}
		if c.probeStatus(ctx) {
			c.notify("Go-Share", "Server started on "+c.deps.serverURL)
			return
		}
		select {
		case <-ctx.Done():
			return
		case exitErr := <-doneCh:
			detail := ""
			if c.deps.lastServerStderrFn != nil {
				detail = strings.TrimSpace(c.deps.lastServerStderrFn())
			}
			msg := "Server exited early"
			if exitErr != nil {
				msg = fmt.Sprintf("Server exited early: %v", exitErr)
			}
			if detail != "" {
				if c.errOut != nil {
					fmt.Fprintf(c.errOut, "go-share tray: %s\n%s\n", msg, detail)
				}
				firstLine := detail
				if idx := strings.IndexByte(firstLine, '\n'); idx >= 0 {
					firstLine = firstLine[:idx]
				}
				c.notify("Go-Share", msg+" ("+firstLine+")")
			} else {
				if c.errOut != nil {
					fmt.Fprintf(c.errOut, "go-share tray: %s\n", msg)
				}
				c.notify("Go-Share", msg)
			}
			return
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (c *trayController) stopManagedServer(ctx context.Context) {
	c.mu.Lock()
	cmd := c.managedCmd
	cancel := c.managedCancel
	c.managedCmd = nil
	c.managedCancel = nil
	c.mu.Unlock()

	if cmd != nil && cmd.Process != nil {
		_, _, _, pidFile, _ := resolveDaemonPaths(c.deps.configPath)
		if st, err := readDaemonState(pidFile); err == nil && st.PID == cmd.Process.Pid {
			_ = requestDaemonShutdown(*st, 2*time.Second)
			deadline := time.Now().Add(3 * time.Second)
			for time.Now().Before(deadline) {
				if !processAlive(st.PID) {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
	}
	if cancel != nil {
		cancel()
	}
	if cmd != nil && cmd.Process != nil && processAlive(cmd.Process.Pid) {
		_ = cmd.Process.Kill()
	}
	c.probeStatus(ctx)
}

func (c *trayController) handlePasteBroadcast(ctx context.Context) {
	text, err := c.deps.clipboard.read(ctx)
	if err != nil {
		c.notify("Go-Share Clipboard", "Read OS clipboard failed: "+err.Error())
		return
	}
	if strings.TrimSpace(text) == "" {
		c.notify("Go-Share Clipboard", "Local clipboard is empty")
		return
	}
	tok, err := resolveAuthToken(ctx, c.deps.httpClient, c.deps.serverURL, c.deps.cliOpts)
	if err != nil {
		c.notify("Go-Share Clipboard", "Set GOSHARE_TOKEN or GOSHARE_EMAIL/PASSWORD to broadcast")
		return
	}
	if err := pushRemoteClipboard(ctx, c.deps.httpClient, c.deps.serverURL, tok, text, 900, true); err != nil {
		c.notify("Go-Share Clipboard", "Broadcast failed: "+err.Error())
		return
	}
	c.notify("Go-Share Clipboard", fmt.Sprintf("Broadcasted %d bytes to paired LAN nodes", len(text)))
}

func (c *trayController) handleCopyTrustURL(ctx context.Context) {
	c.mu.Lock()
	raw := c.lastLANURL
	c.mu.Unlock()
	if raw == "" {
		raw = c.deps.serverURL
	}
	host := "localhost"
	if parsed, err := url.Parse(raw); err == nil && parsed.Hostname() != "" {
		host = parsed.Hostname()
	}
	trustURL := fmt.Sprintf("http://%s:8080/trust", host)
	if err := c.deps.clipboard.write(ctx, trustURL); err != nil {
		c.notify("Go-Share", "Copy failed: "+err.Error())
		return
	}
	c.notify("Go-Share HTTPS", "Copied phone onboarding URL: "+trustURL)
}

func (c *trayController) Run(ctx context.Context, hostOut io.Reader) error {
	if !c.probeStatus(ctx) && c.deps.autoStart {
		c.startManagedServer(ctx)
	}

	eventsCh := make(chan string, 16)
	go func() {
		defer close(eventsCh)
		sc := bufio.NewScanner(hostOut)
		for sc.Scan() {
			line := strings.TrimSpace(sc.Text())
			if line != "" {
				eventsCh <- line
			}
		}
	}()

	ticker := time.NewTicker(c.deps.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			c.sendHost("EXIT")
			c.stopManagedServer(context.Background())
			return nil
		case <-ticker.C:
			c.probeStatus(ctx)
		case ev, ok := <-eventsCh:
			if !ok {
				c.stopManagedServer(context.Background())
				return nil
			}
			switch ev {
			case "open":
				if c.deps.openURL != nil {
					_ = c.deps.openURL(c.deps.serverURL)
				}
			case "paste_broadcast":
				c.handlePasteBroadcast(ctx)
			case "copy_trust_url":
				c.handleCopyTrustURL(ctx)
			case "toggle_server":
				c.mu.Lock()
				isRunning := c.running
				hasManaged := c.managedCmd != nil
				c.mu.Unlock()
				if isRunning {
					if hasManaged {
						c.stopManagedServer(ctx)
						c.notify("Go-Share", "Server stopped")
					} else {
						c.notify("Go-Share", "Server is running externally (stop it from its terminal/service)")
					}
				} else {
					c.startManagedServer(ctx)
				}
			case "quit":
				c.sendHost("EXIT")
				c.stopManagedServer(context.Background())
				return nil
			}
		}
	}
}

func sanitizePipe(s string) string {
	s = strings.ReplaceAll(s, "|", "-")
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return strings.TrimSpace(s)
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
	max int
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	rem := b.max - b.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			_, _ = b.buf.Write(p[:rem])
		} else {
			_, _ = b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

type nativeTrayHost struct {
	cmd     *exec.Cmd
	stdin   io.WriteCloser
	stdout  io.ReadCloser
	stderr  *cappedBuffer
	cleanup func()
}

func (h *nativeTrayHost) stderrString() string {
	if h == nil || h.stderr == nil {
		return ""
	}
	return h.stderr.String()
}

func formatTrayHostExitError(ctxErr, runErr, waitErr error, stderr string) error {
	if runErr != nil {
		return runErr
	}
	if ctxErr != nil {
		return nil
	}
	if waitErr != nil {
		trimmed := strings.TrimSpace(stderr)
		if trimmed != "" {
			return fmt.Errorf("system tray host exited unexpectedly: %w\n%s", waitErr, trimmed)
		}
		return fmt.Errorf("system tray host exited unexpectedly: %w", waitErr)
	}
	return nil
}

type linuxPythonCaps struct {
	hasGTK          bool
	hasAppIndicator bool
}

func linuxTrayPythonCandidates() []string {
	raw := []string{"/usr/bin/python3", "/usr/local/bin/python3"}
	if p, err := exec.LookPath("python3"); err == nil {
		raw = append(raw, p)
	}
	seen := make(map[string]struct{}, len(raw))
	out := make([]string, 0, len(raw))
	for _, p := range raw {
		if p == "" {
			continue
		}
		info, err := os.Stat(p)
		if err != nil || info.IsDir() {
			continue
		}
		key := p
		if resolved, err := filepath.EvalSymlinks(p); err == nil {
			key = resolved
		}
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, p)
	}
	return out
}

func probeLinuxPython(bin string) linuxPythonCaps {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	const probeScript = `import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk
ind = False
for mod in ("AyatanaAppIndicator3", "AppIndicator3"):
    try:
        gi.require_version(mod, "0.1")
        __import__("gi.repository." + mod, fromlist=[mod])
        ind = True
        break
    except Exception:
        pass
print("INDICATOR" if ind else "GTK")
`
	out, err := exec.CommandContext(ctx, bin, "-c", probeScript).Output()
	if err != nil {
		return linuxPythonCaps{}
	}
	switch strings.TrimSpace(string(out)) {
	case "INDICATOR":
		return linuxPythonCaps{hasGTK: true, hasAppIndicator: true}
	case "GTK":
		return linuxPythonCaps{hasGTK: true}
	default:
		return linuxPythonCaps{}
	}
}

func resolveLinuxTrayPythonWith(candidates []string, probe func(string) linuxPythonCaps) (string, error) {
	if len(candidates) == 0 {
		return "", errors.New("python3 is required for the Linux system tray host (install python3-gi and gir1.2-ayatanaappindicator3-0.1 or gir1.2-appindicator3-0.1)")
	}
	var gtkOnly string
	for _, bin := range candidates {
		caps := probe(bin)
		if caps.hasGTK && caps.hasAppIndicator {
			return bin, nil
		}
		if caps.hasGTK && gtkOnly == "" {
			gtkOnly = bin
		}
	}
	if gtkOnly != "" {
		return gtkOnly, nil
	}
	return "", fmt.Errorf("Linux system tray requires PyGObject (python3-gi + gir1.2-ayatanaappindicator3-0.1 or gir1.2-appindicator3-0.1); none of [%s] have gi/Gtk 3.0", strings.Join(candidates, ", "))
}

func resolveLinuxTrayPython() (string, error) {
	return resolveLinuxTrayPythonWith(linuxTrayPythonCandidates(), probeLinuxPython)
}

func startNativeTrayHost(ctx context.Context, goos string) (*nativeTrayHost, error) {
	switch goos {
	case "windows":
		tmp, err := os.CreateTemp("", "go-share-tray-*.ps1")
		if err != nil {
			return nil, err
		}
		scriptPath := tmp.Name()
		_, _ = tmp.WriteString(windowsTrayPS1)
		_ = tmp.Close()

		cmd := exec.CommandContext(ctx, "powershell", "-NoProfile", "-STA", "-WindowStyle", "Hidden", "-ExecutionPolicy", "Bypass", "-File", scriptPath)
		stderrBuf := &cappedBuffer{max: 8192}
		cmd.Stderr = stderrBuf
		stdin, err := cmd.StdinPipe()
		if err != nil {
			_ = os.Remove(scriptPath)
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			_ = stdin.Close()
			_ = os.Remove(scriptPath)
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			_ = stdout.Close()
			_ = os.Remove(scriptPath)
			return nil, fmt.Errorf("launch Windows tray host: %w", err)
		}
		return &nativeTrayHost{
			cmd:     cmd,
			stdin:   stdin,
			stdout:  stdout,
			stderr:  stderrBuf,
			cleanup: func() { _ = os.Remove(scriptPath) },
		}, nil

	case "linux":
		pythonBin, err := resolveLinuxTrayPython()
		if err != nil {
			return nil, err
		}
		tmp, err := os.CreateTemp("", "go-share-tray-*.py")
		if err != nil {
			return nil, err
		}
		scriptPath := tmp.Name()
		_, _ = tmp.WriteString(linuxTrayPy)
		_ = tmp.Close()

		iconDir, err := os.MkdirTemp("", "go-share-tray-icons-")
		if err != nil {
			_ = os.Remove(scriptPath)
			return nil, err
		}

		cmd := exec.CommandContext(ctx, pythonBin, "-u", scriptPath)
		cmd.Env = append(os.Environ(), "GOSHARE_TRAY_ICON_DIR="+iconDir)
		stderrBuf := &cappedBuffer{max: 8192}
		cmd.Stderr = stderrBuf
		stdin, err := cmd.StdinPipe()
		if err != nil {
			_ = os.Remove(scriptPath)
			_ = os.RemoveAll(iconDir)
			return nil, err
		}
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			_ = stdin.Close()
			_ = os.Remove(scriptPath)
			_ = os.RemoveAll(iconDir)
			return nil, err
		}
		if err := cmd.Start(); err != nil {
			_ = stdin.Close()
			_ = stdout.Close()
			_ = os.Remove(scriptPath)
			_ = os.RemoveAll(iconDir)
			return nil, fmt.Errorf("launch Linux tray host (%s): %w", pythonBin, err)
		}
		return &nativeTrayHost{
			cmd:    cmd,
			stdin:  stdin,
			stdout: stdout,
			stderr: stderrBuf,
			cleanup: func() {
				_ = os.Remove(scriptPath)
				_ = os.RemoveAll(iconDir)
			},
		}, nil

	default:
		return nil, fmt.Errorf("native system tray is supported on Windows and Linux (current OS: %s); use `go-share open` on macOS", goos)
	}
}

func autostartEntryPath(goos, baseOverride string) (string, error) {
	if baseOverride != "" {
		switch goos {
		case "windows":
			return filepath.Join(baseOverride, "Go-Share.vbs"), nil
		case "darwin":
			return filepath.Join(baseOverride, "com.goshare.tray.plist"), nil
		default:
			return filepath.Join(baseOverride, "go-share-tray.desktop"), nil
		}
	}
	switch goos {
	case "windows":
		appData := os.Getenv("APPDATA")
		if appData == "" {
			return "", errors.New("APPDATA environment variable not set")
		}
		return filepath.Join(appData, "Microsoft", "Windows", "Start Menu", "Programs", "Startup", "Go-Share.vbs"), nil
	case "darwin":
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		return filepath.Join(home, "Library", "LaunchAgents", "com.goshare.tray.plist"), nil
	default:
		cfgHome := os.Getenv("XDG_CONFIG_HOME")
		if cfgHome == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", err
			}
			cfgHome = filepath.Join(home, ".config")
		}
		return filepath.Join(cfgHome, "autostart", "go-share-tray.desktop"), nil
	}
}

func installTrayAutostart(goos, baseOverride, exePath, configPath string) (string, error) {
	if strings.ContainsAny(exePath, "\r\n") || strings.ContainsAny(configPath, "\r\n") {
		return "", errors.New("refusing autostart paths containing newline control characters")
	}
	entryPath, err := autostartEntryPath(goos, baseOverride)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(entryPath), 0o755); err != nil {
		return "", err
	}

	var content string
	switch goos {
	case "windows":
		vbsEscape := func(s string) string {
			return strings.ReplaceAll(s, `"`, `""`)
		}
		cmd := fmt.Sprintf(`""%s"" tray`, vbsEscape(exePath))
		if configPath != "" {
			cmd += fmt.Sprintf(` --config ""%s""`, vbsEscape(configPath))
		}
		content = fmt.Sprintf("Set WshShell = CreateObject(\"WScript.Shell\")\r\nWshShell.Run \"%s\", 0, False\r\n", cmd)
	case "darwin":
		argsXML := fmt.Sprintf("    <string>%s</string>\n    <string>tray</string>\n", html.EscapeString(exePath))
		if configPath != "" {
			argsXML += fmt.Sprintf("    <string>--config</string>\n    <string>%s</string>\n", html.EscapeString(configPath))
		}
		content = fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.goshare.tray</string>
  <key>ProgramArguments</key><array>
%s  </array>
  <key>RunAtLoad</key><true/>
</dict></plist>
`, argsXML)
	default:
		desktopQuote := func(s string) string {
			r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`")
			return `"` + r.Replace(s) + `"`
		}
		execLine := fmt.Sprintf("%s tray", desktopQuote(exePath))
		if configPath != "" {
			execLine += fmt.Sprintf(" --config %s", desktopQuote(configPath))
		}
		content = fmt.Sprintf("[Desktop Entry]\nType=Application\nName=Go-Share\nComment=Private Wi-Fi File Sharing\nIcon=go-share\nExec=%s\nTerminal=false\nX-GNOME-Autostart-enabled=true\n", execLine)
	}

	if err := os.WriteFile(entryPath, []byte(content), 0o644); err != nil {
		return "", err
	}
	return entryPath, nil
}

func uninstallTrayAutostart(goos, baseOverride string) (string, error) {
	entryPath, err := autostartEntryPath(goos, baseOverride)
	if err != nil {
		return "", err
	}
	if err := os.Remove(entryPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	return entryPath, nil
}

const windowsTrayPS1 = `
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing

function New-GoShareIcon([bool]$running) {
  $bmp = New-Object System.Drawing.Bitmap 32, 32
  $g = [System.Drawing.Graphics]::FromImage($bmp)
  $g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
  $g.Clear([System.Drawing.Color]::Transparent)
  $bg = New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(255, 9, 9, 11))
  $g.FillRectangle($bg, 2, 2, 28, 28)
  $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::FromArgb(255, 250, 250, 250)), 2.5
  $pen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
  $pen.EndCap = [System.Drawing.Drawing2D.LineCap]::Round
  $g.DrawLine($pen, 10, 22, 22, 10)
  $g.DrawLine($pen, 13, 10, 22, 10)
  $g.DrawLine($pen, 22, 10, 22, 19)
  $dotColor = if ($running) { [System.Drawing.Color]::FromArgb(255, 16, 185, 129) } else { [System.Drawing.Color]::FromArgb(255, 113, 113, 122) }
  $dotBrush = New-Object System.Drawing.SolidBrush $dotColor
  $g.FillEllipse($dotBrush, 22, 22, 7, 7)
  $g.Dispose()
  $hIcon = $bmp.GetHicon()
  return [System.Drawing.Icon]::FromHandle($hIcon)
}

$iconRunning = New-GoShareIcon $true
$iconStopped = New-GoShareIcon $false

$notify = New-Object System.Windows.Forms.NotifyIcon
$notify.Icon = $iconStopped
$notify.Text = "Go-Share"
$notify.Visible = $true

$menu = New-Object System.Windows.Forms.ContextMenuStrip
$itemHeader = $menu.Items.Add("Go-Share · Starting...")
$itemHeader.Enabled = $false
$menu.Items.Add("-") | Out-Null

$itemOpen = $menu.Items.Add("Open Web Portal")
$itemOpen.Add_Click({ [Console]::Out.WriteLine("open"); [Console]::Out.Flush() })

$itemClip = $menu.Items.Add("Paste && Broadcast Clipboard")
$itemClip.Add_Click({ [Console]::Out.WriteLine("paste_broadcast"); [Console]::Out.Flush() })

$itemTrust = $menu.Items.Add("Copy Phone /trust URL")
$itemTrust.Add_Click({ [Console]::Out.WriteLine("copy_trust_url"); [Console]::Out.Flush() })

$menu.Items.Add("-") | Out-Null

$itemToggle = $menu.Items.Add("Start Server")
$itemToggle.Add_Click({ [Console]::Out.WriteLine("toggle_server"); [Console]::Out.Flush() })

$itemQuit = $menu.Items.Add("Quit")
$itemQuit.Add_Click({
  [Console]::Out.WriteLine("quit")
  [Console]::Out.Flush()
  $notify.Visible = $false
  [System.Windows.Forms.Application]::Exit()
})

$notify.ContextMenuStrip = $menu
$notify.Add_DoubleClick({ [Console]::Out.WriteLine("open"); [Console]::Out.Flush() })

$queue = [System.Collections.Concurrent.ConcurrentQueue[string]]::new()
$readerTask = [System.Threading.Tasks.Task]::Run([Action]{
  while ($true) {
    $line = [Console]::In.ReadLine()
    if ($null -eq $line) {
      $queue.Enqueue("EXIT")
      break
    }
    $queue.Enqueue($line)
  }
})

$timer = New-Object System.Windows.Forms.Timer
$timer.Interval = 200
$timer.Add_Tick({
  $line = $null
  while ($queue.TryDequeue([ref]$line)) {
    if ($line -eq "EXIT") {
      $notify.Visible = $false
      $timer.Stop()
      [System.Windows.Forms.Application]::Exit()
      return
    }
    $parts = $line.Split("|", 4)
    if ($parts[0] -eq "STATUS" -and $parts.Length -ge 4) {
      $isRun = ($parts[1] -eq "running")
      $notify.Icon = if ($isRun) { $iconRunning } else { $iconStopped }
      $tip = $parts[2]
      if ($tip.Length -gt 63) { $tip = $tip.Substring(0, 63) }
      $notify.Text = $tip
      $itemHeader.Text = $parts[2]
      $itemToggle.Text = $parts[3]
    } elseif ($parts[0] -eq "NOTIFY" -and $parts.Length -ge 3) {
      $notify.ShowBalloonTip(3500, $parts[1], $parts[2], [System.Windows.Forms.ToolTipIcon]::Info)
    }
  }
})
$timer.Start()

[System.Windows.Forms.Application]::Run()
$notify.Dispose()
`

const linuxTrayPy = `
import os, shutil, signal, subprocess, sys, tempfile, threading
import gi
gi.require_version("Gtk", "3.0")
from gi.repository import Gtk, GLib

AppIndicator = None
for mod in ("AyatanaAppIndicator3", "AppIndicator3"):
    try:
        gi.require_version(mod, "0.1")
        AppIndicator = __import__("gi.repository." + mod, fromlist=[mod])
        break
    except Exception:
        pass

Notify = None
try:
    gi.require_version("Notify", "0.7")
    from gi.repository import Notify as _Notify
    if _Notify.init("Go-Share"):
        Notify = _Notify
except Exception:
    pass

def make_icon_svg(dot_color):
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="32" height="32" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="8" fill="#09090b"/>'
        '<path d="M10 22L22 10M13 10H22V19" stroke="#fafafa" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" fill="none"/>'
        f'<circle cx="24" cy="24" r="4" fill="{dot_color}"/>'
        '</svg>'
    )

icon_dir = os.environ.get("GOSHARE_TRAY_ICON_DIR") or tempfile.mkdtemp(prefix="go-share-tray-icons-")
os.makedirs(icon_dir, exist_ok=True)
running_icon_path = os.path.join(icon_dir, "go-share-running.svg")
stopped_icon_path = os.path.join(icon_dir, "go-share-stopped.svg")
with open(running_icon_path, "w") as f:
    f.write(make_icon_svg("#10b981"))
with open(stopped_icon_path, "w") as f:
    f.write(make_icon_svg("#71717a"))

def emit(cmd):
    sys.stdout.write(cmd + "\n")
    sys.stdout.flush()

def show_notification(title, body):
    try:
        if Notify is not None:
            n = Notify.Notification.new(title, body, running_icon_path)
            n.show()
            return
    except Exception:
        pass
    try:
        if shutil.which("notify-send"):
            subprocess.Popen(["notify-send", "-a", "Go-Share", title, body], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

menu = Gtk.Menu()
item_header = Gtk.MenuItem(label="Go-Share · Starting...")
item_header.set_sensitive(False)
menu.append(item_header)
menu.append(Gtk.SeparatorMenuItem())

for label, action in [
    ("Open Web Portal", "open"),
    ("Paste & Broadcast Clipboard", "paste_broadcast"),
    ("Copy Phone /trust URL", "copy_trust_url"),
]:
    mi = Gtk.MenuItem(label=label)
    mi.connect("activate", lambda _w, a=action: emit(a))
    menu.append(mi)

menu.append(Gtk.SeparatorMenuItem())
item_toggle = Gtk.MenuItem(label="Start Server")
item_toggle.connect("activate", lambda _w: emit("toggle_server"))
menu.append(item_toggle)

item_quit = Gtk.MenuItem(label="Quit")
item_quit.connect("activate", lambda _w: (emit("quit"), Gtk.main_quit()))
menu.append(item_quit)
menu.show_all()

ind = None
st = None
if AppIndicator is not None:
    ind = AppIndicator.Indicator.new("go-share", "go-share-stopped", AppIndicator.IndicatorCategory.APPLICATION_STATUS)
    ind.set_title("Go-Share")
    ind.set_icon_theme_path(icon_dir)
    ind.set_icon_full("go-share-stopped", "Go-Share")
    ind.set_status(AppIndicator.IndicatorStatus.ACTIVE)
    ind.set_menu(menu)
else:
    st = Gtk.StatusIcon.new_from_file(stopped_icon_path)
    st.set_tooltip_text("Go-Share")
    st.connect("activate", lambda _s: emit("open"))
    st.connect("popup-menu", lambda _s, btn, t: menu.popup(None, None, None, None, btn, t))

last_state = {"header": None, "toggle": None, "icon": None}

def apply_line(line):
    if line == "EXIT":
        Gtk.main_quit()
        return False
    parts = line.split("|", 3)
    if parts[0] == "STATUS" and len(parts) >= 4:
        is_run = (parts[1] == "running")
        icon_name = "go-share-running" if is_run else "go-share-stopped"
        if last_state["header"] != parts[2]:
            item_header.set_label(parts[2])
            last_state["header"] = parts[2]
        if last_state["toggle"] != parts[3]:
            item_toggle.set_label(parts[3])
            last_state["toggle"] = parts[3]
        if last_state["icon"] != icon_name:
            if ind is not None:
                ind.set_icon_full(icon_name, parts[2])
            elif st is not None:
                st.set_from_file(running_icon_path if is_run else stopped_icon_path)
                st.set_tooltip_text(parts[2])
            last_state["icon"] = icon_name
    elif parts[0] == "NOTIFY" and len(parts) >= 3:
        show_notification(parts[1], parts[2])
    return False

def reader():
    for raw in sys.stdin:
        GLib.idle_add(apply_line, raw.strip())
    GLib.idle_add(Gtk.main_quit)

for sig in (signal.SIGINT, signal.SIGTERM):
    try:
        GLib.unix_signal_add(GLib.PRIORITY_DEFAULT, sig, lambda: (Gtk.main_quit(), False)[1])
    except Exception:
        pass

threading.Thread(target=reader, daemon=True).start()
try:
    Gtk.main()
finally:
    shutil.rmtree(icon_dir, ignore_errors=True)
`
