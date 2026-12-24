package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go-share/internal/config"
	"go-share/internal/qr"
)

const (
	envDetachedChild   = "GOSHARE_DETACHED"
	controlTokenHeader = "X-GoShare-Control-Token"
)

type daemonState struct {
	PID          int       `json:"pid"`
	Version      string    `json:"version,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	ConfigPath   string    `json:"config_path,omitempty"`
	URL          string    `json:"url,omitempty"`
	LogFile      string    `json:"log_file,omitempty"`
	ControlAddr  string    `json:"control_addr,omitempty"`
	ControlToken string    `json:"control_token,omitempty"`
}

func isDetachedChild() bool {
	return strings.TrimSpace(os.Getenv(envDetachedChild)) == "1"
}

func writeDaemonState(pidFile string, st daemonState) error {
	if strings.TrimSpace(pidFile) == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(pidFile), 0o700); err != nil {
		return fmt.Errorf("create pid directory: %w", err)
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp := pidFile + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	_ = os.Remove(pidFile)
	if err := os.Rename(tmp, pidFile); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func readDaemonState(pidFile string) (*daemonState, error) {
	if strings.TrimSpace(pidFile) == "" {
		return nil, os.ErrNotExist
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		return nil, err
	}
	var st daemonState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse pid file %s: %w", pidFile, err)
	}
	return &st, nil
}

func removeDaemonStateIfOwned(pidFile string, pid int) {
	if strings.TrimSpace(pidFile) == "" {
		return
	}
	st, err := readDaemonState(pidFile)
	if err == nil && st.PID != 0 && st.PID != pid {
		return
	}
	_ = os.Remove(pidFile)
}

// startLoopbackControlServer binds strictly on 127.0.0.1:0 with an ephemeral 256-bit random token
// so `go-share stop` / `restart` / `tray` can trigger clean graceful shutdown (WAL + mDNS + SSE drain)
// across Windows, Linux, and macOS.
func startLoopbackControlServer(onShutdown func()) (addr, token string, closeFn func(), err error) {
	var rawTok [32]byte
	if _, err := io.ReadFull(rand.Reader, rawTok[:]); err != nil {
		return "", "", nil, fmt.Errorf("generate loopback control token: %w", err)
	}
	token = hex.EncodeToString(rawTok[:])

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return "", "", nil, fmt.Errorf("bind loopback control listener: %w", err)
	}

	var stopOnce sync.Once
	mux := http.NewServeMux()
	checkAuth := func(w http.ResponseWriter, r *http.Request) bool {
		got := strings.TrimSpace(r.Header.Get(controlTokenHeader))
		if subtle.ConstantTimeCompare([]byte(got), []byte(token)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return false
		}
		return true
	}
	mux.HandleFunc("/ping", func(w http.ResponseWriter, r *http.Request) {
		if !checkAuth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = fmt.Fprintf(w, `{"status":"ok","pid":%d}`, os.Getpid())
	})
	mux.HandleFunc("/shutdown", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(w, r) {
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusAccepted)
		_, _ = io.WriteString(w, `{"status":"shutting_down"}`)
		if f, ok := w.(http.Flusher); ok {
			f.Flush()
		}
		stopOnce.Do(func() {
			if onShutdown != nil {
				go onShutdown()
			}
		})
	})

	srv := &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: 2 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       15 * time.Second,
	}
	go func() {
		_ = srv.Serve(ln)
	}()

	closeFn = func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
	return ln.Addr().String(), token, closeFn, nil
}

func pingDaemonControl(st daemonState, timeout time.Duration) bool {
	if st.ControlAddr == "" || st.ControlToken == "" {
		return false
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+st.ControlAddr+"/ping", nil)
	if err != nil {
		return false
	}
	req.Header.Set(controlTokenHeader, st.ControlToken)
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func requestDaemonShutdown(st daemonState, timeout time.Duration) error {
	if st.ControlAddr == "" || st.ControlToken == "" {
		return errors.New("pid file does not include loopback control metadata")
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+st.ControlAddr+"/shutdown", nil)
	if err != nil {
		return err
	}
	req.Header.Set(controlTokenHeader, st.ControlToken)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusOK {
		return fmt.Errorf("control shutdown rejected (HTTP %d)", resp.StatusCode)
	}
	return nil
}

func isDaemonAlive(st *daemonState) bool {
	if st == nil || st.PID <= 0 {
		return false
	}
	if !processAlive(st.PID) {
		return false
	}
	if st.ControlAddr != "" && st.ControlToken != "" {
		if pingDaemonControl(*st, 500*time.Millisecond) {
			return true
		}
	}
	return true
}

func resolveDaemonPaths(configPath string) (cfgFile string, cfg config.Config, hasCfg bool, pidFile string, logFile string) {
	cfgFile = resolveExistingConfigPath(configPath)
	if cfgFile != "" {
		if loaded, err := config.Load(cfgFile); err == nil {
			return cfgFile, loaded, true, loaded.ResolvedPIDFile(), loaded.ResolvedLogFile()
		}
	}
	if loaded, err := config.Load(); err == nil {
		return "", loaded, true, loaded.ResolvedPIDFile(), loaded.ResolvedLogFile()
	}
	return cfgFile, config.Config{}, false, filepath.Join(".", "data", "state", "go-share.pid"), filepath.Join(".", "data", "logs", "server.log")
}

func buildDetachedServeArgs(cfgFile, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool, logFile string) []string {
	return buildDetachedServeArgsWithWAN(cfgFile, dataDir, autoInit, autoInitExplicit, insecureHTTP, logFile, "")
}

func buildDetachedServeArgsWithWAN(cfgFile, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool, logFile, wanMode string) []string {
	childArgs := []string{"serve"}
	if cfgFile != "" {
		childArgs = append(childArgs, "--config", cfgFile)
	}
	if strings.TrimSpace(dataDir) != "" {
		childArgs = append(childArgs, "--data-dir", dataDir)
	}
	if !autoInit {
		childArgs = append(childArgs, "--auto-init=false")
	} else if autoInitExplicit {
		childArgs = append(childArgs, "--auto-init=true")
	}
	if insecureHTTP {
		childArgs = append(childArgs, "--insecure-http")
	}
	if strings.TrimSpace(logFile) != "" {
		childArgs = append(childArgs, "--log-file", logFile)
	}
	if w := strings.TrimSpace(wanMode); w != "" {
		childArgs = append(childArgs, "--wan", w)
	}
	return childArgs
}

func spawnDetachedServe(configPath, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool, logFileOverride, wanMode string, noQR, noBanner, quiet bool, out, errOut io.Writer) error {
	cfgFile, _, err := prepareServeConfigWithOptions(configPath, dataDir, autoInit, autoInitExplicit, insecureHTTP)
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

	pidFile := cfg.ResolvedPIDFile()
	logFile := strings.TrimSpace(logFileOverride)
	if logFile == "" {
		logFile = cfg.ResolvedLogFile()
	}
	if logFile == "" {
		logFile = filepath.Join(filepath.Dir(filepath.Clean(cfg.DBLocalDir)), "logs", "server.log")
	}

	if existing, err := readDaemonState(pidFile); err == nil {
		if isDaemonAlive(existing) {
			return fmt.Errorf("go-share is already running (pid=%d, url=%s); run `go-share restart` or `go-share stop`", existing.PID, existing.URL)
		}
		_ = os.Remove(pidFile)
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	childArgs := buildDetachedServeArgsWithWAN(cfgFile, dataDir, autoInit, autoInitExplicit, insecureHTTP, logFile, wanMode)

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()

	cmd := exec.Command(exePath, childArgs...)
	cmd.Env = append(os.Environ(), envDetachedChild+"=1")
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = detachSysProcAttr()

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("start detached go-share process: %w", err)
	}
	childPID := cmd.Process.Pid
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()

	// Wait up to 8 seconds for the detached child to initialize and write its PID + control state.
	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case exitErr := <-waitCh:
			dumpRecentLogTail(logFile, 20, errOut)
			if exitErr != nil {
				return fmt.Errorf("detached server exited prematurely (pid=%d): %w", childPID, exitErr)
			}
			return fmt.Errorf("detached server exited unexpectedly (pid=%d)", childPID)
		default:
		}
		if st, err := readDaemonState(pidFile); err == nil && st.PID == childPID && pingDaemonControl(*st, 500*time.Millisecond) {
			if cfg.StartupQR && !noQR && !quiet && isInteractiveTTY(out) {
				details, qErr := inspectRunningNode("", cfgFile, 2*time.Second)
				if qErr != nil {
					details = nodeRuntimeDetails{
						TargetURL:    st.URL,
						PortalURL:    st.URL,
						ConfigPath:   cfgFile,
						TLSMode:      string(cfg.TLSMode),
						PQCProfile:   string(cfg.PQCProfile),
						RedirectAddr: cfg.HTTPRedirectAddr,
						PID:          st.PID,
						LogFile:      st.LogFile,
					}
					if strings.HasPrefix(strings.ToLower(st.URL), "https://") {
						details.TrustURL = deriveTrustURL(st.URL, cfg.HTTPRedirectAddr)
					}
				}
				if title, qrURL, pErr := pickQRTargetURL(details, false, false); pErr == nil {
					printBrandBanner(out, noBanner, false)
					fmt.Fprintf(out, "\n  Go-Share started in background (pid=%d) — logs: `go-share logs -f` | stop: `go-share stop`\n", st.PID)
					style, _ := resolveQRStyle("", false, out)
					useColor := shouldUseColor(out) && style != qr.TerminalASCII
					_ = renderConnectionCard(out, title, qrURL, details, style, useColor)
					return nil
				}
			}

			printBrandBanner(out, noBanner || quiet, false)
			fmt.Fprintf(out, "Go-Share started in background:\n")
			fmt.Fprintf(out, "  PID:      %d\n", st.PID)
			if st.URL != "" {
				fmt.Fprintf(out, "  Portal:   %s\n", st.URL)
			}
			if st.LogFile != "" {
				fmt.Fprintf(out, "  Log File: %s\n", st.LogFile)
			}
			fmt.Fprintf(out, "  Live Log: go-share logs -f\n")
			fmt.Fprintf(out, "  QR Code:  go-share qr\n")
			fmt.Fprintf(out, "  Stop:     go-share stop\n")
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}

	if !processAlive(childPID) {
		dumpRecentLogTail(logFile, 20, errOut)
		return fmt.Errorf("detached server failed to stay running (pid=%d)", childPID)
	}
	fmt.Fprintf(out, "Go-Share background process launched (pid=%d); inspect startup with `go-share logs -f`.\n", childPID)
	return nil
}

func dumpRecentLogTail(logFile string, lines int, w io.Writer) {
	if strings.TrimSpace(logFile) == "" || w == nil {
		return
	}
	tail, err := readLastLines(logFile, lines)
	if err != nil || len(tail) == 0 {
		return
	}
	fmt.Fprintf(w, "\n--- Last %d lines of %s ---\n", len(tail), logFile)
	for _, line := range tail {
		fmt.Fprintln(w, line)
	}
	fmt.Fprintln(w, "--- end log ---")
}

func runStart(args []string, out, errOut io.Writer) error {
	return runServe(append([]string{"--detach"}, args...), out, errOut)
}

func runStop(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("stop", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		configPath string
		timeout    time.Duration
		force      bool
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "Graceful shutdown wait timeout")
	fs.BoolVar(&force, "force", false, "Force-kill the process if graceful shutdown fails or times out")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, _, _, pidFile, _ := resolveDaemonPaths(configPath)
	return stopDaemonByPIDFile(pidFile, timeout, force, out)
}

func stopDaemonByPIDFile(pidFile string, timeout time.Duration, force bool, out io.Writer) error {
	st, err := readDaemonState(pidFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("no running detached go-share server found (pid file not found: %s)", pidFile)
		}
		return err
	}
	if !processAlive(st.PID) {
		_ = os.Remove(pidFile)
		fmt.Fprintf(out, "Removed stale PID file (pid=%d was not running).\n", st.PID)
		return nil
	}

	// 1. Prefer authenticated loopback control shutdown for clean WAL/mDNS/SSE drain on Windows & Unix.
	shutdownErr := requestDaemonShutdown(*st, 2*time.Second)
	if shutdownErr != nil {
		// 2. Fallback to SIGTERM on Unix if control socket wasn't reachable.
		if sigErr := signalGracefulOS(st.PID); sigErr != nil && !force {
			return fmt.Errorf("graceful stop failed for pid %d (%v; pass --force to terminate): %w", st.PID, sigErr, shutdownErr)
		}
	}

	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !processAlive(st.PID) {
			_ = os.Remove(pidFile)
			fmt.Fprintf(out, "Stopped go-share server cleanly (pid=%d).\n", st.PID)
			return nil
		}
		time.Sleep(120 * time.Millisecond)
	}

	if force {
		if proc, err := os.FindProcess(st.PID); err == nil {
			_ = proc.Kill()
		}
		time.Sleep(200 * time.Millisecond)
		_ = os.Remove(pidFile)
		fmt.Fprintf(out, "Force-stopped go-share server (pid=%d).\n", st.PID)
		return nil
	}
	return fmt.Errorf("timed out waiting for go-share (pid=%d) to exit; retry with --force", st.PID)
}

func runRestart(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("restart", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		configPath string
		dataDir    string
		logFile    string
		foreground bool
		force      bool
		noQR       bool
		noBanner   bool
		timeout    time.Duration
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&dataDir, "data-dir", "", "Override data directory")
	fs.StringVar(&logFile, "log-file", "", "Override rotating server log file path")
	fs.BoolVar(&foreground, "foreground", false, "Run restarted server in foreground instead of detached")
	fs.BoolVar(&force, "force", false, "Force-kill existing server if graceful stop times out")
	fs.BoolVar(&noQR, "no-qr", false, "Suppress startup terminal QR code")
	fs.BoolVar(&noBanner, "no-banner", false, "Suppress startup ASCII brand banner")
	fs.DurationVar(&timeout, "timeout", 10*time.Second, "Graceful shutdown wait timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	_, _, _, pidFile, _ := resolveDaemonPaths(configPath)
	if st, err := readDaemonState(pidFile); err == nil && processAlive(st.PID) {
		if err := stopDaemonByPIDFile(pidFile, timeout, force, out); err != nil {
			return err
		}
	}

	serveArgs := make([]string, 0, 12)
	if !foreground {
		serveArgs = append(serveArgs, "--detach")
	}
	if noQR {
		serveArgs = append(serveArgs, "--no-qr")
	}
	if noBanner {
		serveArgs = append(serveArgs, "--no-banner")
	}
	if configPath != "" {
		serveArgs = append(serveArgs, "--config", configPath)
	}
	if dataDir != "" {
		serveArgs = append(serveArgs, "--data-dir", dataDir)
	}
	if logFile != "" {
		serveArgs = append(serveArgs, "--log-file", logFile)
	}
	return runServe(serveArgs, out, errOut)
}
