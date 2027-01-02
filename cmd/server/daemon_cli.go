package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/config"
	"go-share/internal/logging"
	"go-share/internal/qr"
	"go-share/internal/termui"
	"go-share/internal/updater"
)

const (
	envDetachedChild      = "GOSHARE_DETACHED"
	envUpdateControlToken = "GOSHARE_UPDATE_CONTROL_TOKEN"
	controlTokenHeader    = "X-GoShare-Control-Token"
)

type daemonState struct {
	PID          int       `json:"pid"`
	Version      string    `json:"version,omitempty"`
	StartedAt    time.Time `json:"started_at"`
	ConfigPath   string    `json:"config_path,omitempty"`
	URL          string    `json:"url,omitempty"`
	ListenPort   int       `json:"listen_port,omitempty"`
	LogFile      string    `json:"log_file,omitempty"`
	ControlAddr  string    `json:"control_addr,omitempty"`
	ControlToken string    `json:"control_token,omitempty"`
}

const maxDaemonPIDFileBytes = 64 << 10

type cliLocalSessionUser struct {
	ID    string `json:"id"`
	Email string `json:"email"`
	Role  string `json:"role"`
}

type cliLocalSessionResponse struct {
	AccessToken string              `json:"access_token"`
	ExpiresIn   int64               `json:"expires_in,omitempty"`
	User        cliLocalSessionUser `json:"user"`
}

type cliWebClaimResponse struct {
	Token      string              `json:"token"`
	HandoffID  string              `json:"handoff_id,omitempty"`
	ExpiresAt  time.Time           `json:"expires_at"`
	TTLSeconds int                 `json:"ttl_seconds,omitempty"`
	User       cliLocalSessionUser `json:"user"`
}

type cliLocalSessionError struct {
	Code  string `json:"code,omitempty"`
	Error string `json:"error"`
}

type controlAPIError struct {
	Code    string
	Message string
}

func (e *controlAPIError) Error() string {
	return e.Message
}

type loopbackControlCallbacks struct {
	OnShutdown       func()
	UpdateStatus     func() any
	IssueCLISession  func(context.Context) (*cliLocalSessionResponse, int, error)
	IssueCLIWebClaim func(context.Context) (*cliWebClaimResponse, int, error)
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
	dir := filepath.Dir(pidFile)
	tmpFile, err := os.CreateTemp(dir, ".go-share-pid-*.tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmp)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(0o600); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	_ = os.Remove(pidFile)
	if err := os.Rename(tmp, pidFile); err != nil {
		return err
	}
	keepTmp = true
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

// isLoopbackControlAddr verifies addr is a valid loopback IP:port literal (127.0.0.1 or ::1).
func isLoopbackControlAddr(raw string) bool {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return false
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil || host == "" || portStr == "" {
		return false
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 {
		return false
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return ip.Unmap().IsLoopback()
}

// extractEffectiveURLPort extracts the explicit or scheme-default TCP port from an http(s) URL.
func extractEffectiveURLPort(rawURL string) (int, bool) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return 0, false
	}
	if pStr := u.Port(); pStr != "" {
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return 0, false
		}
		return p, true
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return 443, true
	case "http":
		return 80, true
	default:
		return 0, false
	}
}

func daemonStateListenPort(st *daemonState) (int, bool) {
	if st == nil {
		return 0, false
	}
	if st.ListenPort >= 1 && st.ListenPort <= 65535 {
		return st.ListenPort, true
	}
	if strings.TrimSpace(st.URL) != "" {
		return extractEffectiveURLPort(st.URL)
	}
	return 0, false
}

// readDaemonStateSecure validates pidFile before trusting ControlAddr/ControlToken:
// refuses symlinks/non-regular files, caps read size to 64 KiB, refuses group/world-accessible
// permissions on Unix, and verifies ControlAddr is strictly loopback.
func readDaemonStateSecure(pidFile string) (*daemonState, error) {
	pidFile = strings.TrimSpace(pidFile)
	if pidFile == "" {
		return nil, os.ErrNotExist
	}
	lstatInfo, err := os.Lstat(pidFile)
	if err != nil {
		return nil, err
	}
	if !lstatInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular daemon pid file %s", pidFile)
	}
	if runtime.GOOS != "windows" && lstatInfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing daemon pid file %s with insecure permissions %04o", pidFile, lstatInfo.Mode().Perm())
	}
	if lstatInfo.Size() > maxDaemonPIDFileBytes {
		return nil, fmt.Errorf("refusing oversized daemon pid file %s (%d bytes)", pidFile, lstatInfo.Size())
	}

	f, err := os.Open(pidFile)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fstatInfo, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !os.SameFile(lstatInfo, fstatInfo) || !fstatInfo.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing modified or non-regular daemon pid file %s", pidFile)
	}
	if runtime.GOOS != "windows" && fstatInfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("refusing daemon pid file %s with insecure permissions %04o", pidFile, fstatInfo.Mode().Perm())
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxDaemonPIDFileBytes+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxDaemonPIDFileBytes {
		return nil, fmt.Errorf("refusing oversized daemon pid file %s (>%d bytes)", pidFile, maxDaemonPIDFileBytes)
	}

	var st daemonState
	if err := json.Unmarshal(raw, &st); err != nil {
		return nil, fmt.Errorf("parse pid file %s: %w", pidFile, err)
	}
	if !isLoopbackControlAddr(st.ControlAddr) {
		return nil, fmt.Errorf("refusing non-loopback control_addr %q in %s", st.ControlAddr, pidFile)
	}
	if strings.TrimSpace(st.ControlToken) == "" {
		return nil, fmt.Errorf("pid file %s missing control_token", pidFile)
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
	return startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		OnShutdown: onShutdown,
	})
}

func startLoopbackControlServerWithStatus(onShutdown func(), updateStatusFn func() any) (addr, token string, closeFn func(), err error) {
	return startLoopbackControlServerWithCallbacks(loopbackControlCallbacks{
		OnShutdown:   onShutdown,
		UpdateStatus: updateStatusFn,
	})
}

func startLoopbackControlServerWithCallbacks(cb loopbackControlCallbacks) (addr, token string, closeFn func(), err error) {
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
	mux.HandleFunc("/update-status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(w, r) {
			return
		}
		if cb.UpdateStatus == nil {
			http.NotFound(w, r)
			return
		}
		st := cb.UpdateStatus()
		if st == nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(st)
	})
	mux.HandleFunc("/cli-session", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(w, r) {
			return
		}
		if cb.IssueCLISession == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(cliLocalSessionError{
				Code:  "cli_local_auth_disabled",
				Error: "local CLI auto-auth is disabled (CLI_LOCAL_AUTH=false)",
			})
			return
		}
		res, status, err := cb.IssueCLISession(r.Context())
		if err != nil {
			if status < 400 || status > 599 {
				status = http.StatusInternalServerError
			}
			payload := cliLocalSessionError{Error: err.Error()}
			var apiErr *controlAPIError
			if errors.As(err, &apiErr) {
				payload.Code = apiErr.Code
				payload.Error = apiErr.Message
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(payload)
			return
		}
		if res == nil || strings.TrimSpace(res.AccessToken) == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(cliLocalSessionError{
				Error: "failed to issue CLI session token",
			})
			return
		}
		if status <= 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(res)
	})
	mux.HandleFunc("/cli-web-claim", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Pragma", "no-cache")
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if !checkAuth(w, r) {
			return
		}
		if cb.IssueCLIWebClaim == nil {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(cliLocalSessionError{
				Code:  "cli_local_auth_disabled",
				Error: "local CLI auto-auth is disabled (CLI_LOCAL_AUTH=false)",
			})
			return
		}
		res, status, err := cb.IssueCLIWebClaim(r.Context())
		if err != nil {
			if status < 400 || status > 599 {
				status = http.StatusInternalServerError
			}
			payload := cliLocalSessionError{Error: err.Error()}
			var apiErr *controlAPIError
			if errors.As(err, &apiErr) {
				payload.Code = apiErr.Code
				payload.Error = apiErr.Message
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(payload)
			return
		}
		if res == nil || strings.TrimSpace(res.Token) == "" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusInternalServerError)
			_ = json.NewEncoder(w).Encode(cliLocalSessionError{
				Error: "failed to issue CLI web claim token",
			})
			return
		}
		if status <= 0 {
			status = http.StatusOK
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(res)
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
			if cb.OnShutdown != nil {
				go cb.OnShutdown()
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

// resolvePIDFileForLocalAuth locates go-share.pid for local CLI auto-auth.
// When an explicit configPath is supplied, it reads DB_LOCAL_DIR directly from that file
// without mutating process env (and without being shadowed by a default user config loaded
// earlier for TLS CA discovery).
func resolvePIDFileForLocalAuth(configPath string) string {
	explicit := strings.TrimSpace(configPath)
	if explicit != "" {
		if dir, ok := readEnvValueFromFile(explicit, "DB_LOCAL_DIR"); ok && dir != "" {
			return filepath.Join(dir, "go-share.pid")
		}
	}
	_, _, _, pidFile, _ := resolveDaemonPaths(explicit)
	return pidFile
}

func readEnvValueFromFile(path, wantKey string) (string, bool) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", false
	}
	f, err := os.Open(path)
	if err != nil {
		return "", false
	}
	defer f.Close()

	finfo, err := f.Stat()
	if err != nil || !finfo.Mode().IsRegular() || !os.SameFile(info, finfo) {
		return "", false
	}

	scanner := bufio.NewScanner(io.LimitReader(f, 64<<10))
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
		if key != wantKey {
			continue
		}
		val := strings.TrimSpace(line[idx+1:])
		if len(val) >= 2 && ((val[0] == '"' && val[len(val)-1] == '"') || (val[0] == '\'' && val[len(val)-1] == '\'')) {
			val = val[1 : len(val)-1]
		}
		return strings.TrimSpace(val), true
	}
	return "", false
}

func buildDetachedServeArgs(cfgFile, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool, logFile string) []string {
	return buildDetachedServeArgsWithOptions(cfgFile, dataDir, autoInit, autoInitExplicit, insecureHTTP, logFile, "", true, false)
}

func buildDetachedServeArgsWithWAN(cfgFile, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool, logFile, wanMode string) []string {
	return buildDetachedServeArgsWithOptions(cfgFile, dataDir, autoInit, autoInitExplicit, insecureHTTP, logFile, wanMode, true, false)
}

func buildDetachedServeArgsWithOptions(cfgFile, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool, logFile, wanMode string, clipSync, clipSyncExplicit bool) []string {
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
	if clipSyncExplicit {
		if clipSync {
			childArgs = append(childArgs, "--clip-sync=true")
		} else {
			childArgs = append(childArgs, "--clip-sync=false")
		}
	}
	return childArgs
}

func spawnDetachedServe(configPath, dataDir string, autoInit, autoInitExplicit, insecureHTTP bool, logFileOverride, wanMode string, clipSync, clipSyncExplicit, noQR, noBanner, quiet bool, out, errOut io.Writer) error {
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
	childArgs := buildDetachedServeArgsWithOptions(cfgFile, dataDir, autoInit, autoInitExplicit, insecureHTTP, logFile, wanMode, clipSync, clipSyncExplicit)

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
	ui := termui.New(out)
	var spin *termui.Spinner
	if !quiet {
		spinMsg := "Starting Go-Share…"
		if !ui.Caps.Unicode {
			spinMsg = "Starting Go-Share..."
		}
		spin = termui.NewSpinner(ui, spinMsg)
		spin.Start()
		defer spin.Stop()
	}

	deadline := time.Now().Add(8 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case exitErr := <-waitCh:
			spin.Stop()
			dumpRecentLogTail(logFile, 20, errOut)
			if exitErr != nil {
				return fmt.Errorf("detached server exited prematurely (pid=%d): %w", childPID, exitErr)
			}
			return fmt.Errorf("detached server exited unexpectedly (pid=%d)", childPID)
		default:
		}
		if st, err := readDaemonState(pidFile); err == nil && st.PID == childPID && pingDaemonControl(*st, 500*time.Millisecond) {
			spin.Stop()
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
						WANMode:      cfg.EffectiveWANMode(),
						Detached:     true,
						PID:          st.PID,
						LogFile:      st.LogFile,
					}
					if strings.HasPrefix(strings.ToLower(st.URL), "https://") {
						details.TrustURL = deriveTrustURL(st.URL, cfg.HTTPRedirectAddr)
					}
				}
				details.Detached = true
				if title, qrURL, pErr := pickQRTargetURL(details, false, false); pErr == nil {
					printBrandBanner(out, noBanner, false)
					check := "✓"
					if !ui.Caps.Unicode {
						check = "OK"
					}
					fmt.Fprintf(out, "\n  %s %s\n", ui.Signal(check), ui.Bold("Go-Share is running in the background"))
					style, _ := resolveQRStyle("", false, out)
					useColor := shouldUseColor(out) && style != qr.TerminalASCII
					_ = renderConnectionCard(out, title, qrURL, details, style, useColor)
					return nil
				}
			}

			printBrandBanner(out, noBanner || quiet, false)
			if ui.Caps.IsTTY {
				check := "✓"
				if !ui.Caps.Unicode {
					check = "OK"
				}
				fmt.Fprintf(out, "\n  %s %s\n", ui.Signal(check), ui.Bold("Go-Share is running in the background"))
				rows := []termui.KVRow{}
				if st.URL != "" {
					rows = append(rows, termui.KVRow{Key: "Open", Value: st.URL, Bold: true})
				}
				rows = append(rows,
					termui.KVRow{Key: "Show QR", Value: "go-share qr"},
					termui.KVRow{Key: "Status", Value: "go-share status"},
					termui.KVRow{Key: "Stop", Value: "go-share stop"},
					termui.KVRow{Key: "Logs", Value: "go-share logs -f", Tone: termui.TokenZinc},
				)
				ui.KV(rows)
			} else {
				fmt.Fprintf(out, "Go-Share started in background:\n")
				rows := []termui.KVRow{
					{Key: "PID", Value: fmt.Sprintf("%d", st.PID)},
				}
				if st.URL != "" {
					rows = append(rows, termui.KVRow{Key: "Portal", Value: st.URL, Bold: true})
				}
				if st.LogFile != "" {
					rows = append(rows, termui.KVRow{Key: "Log File", Value: st.LogFile})
				}
				rows = append(rows,
					termui.KVRow{Key: "Live Log", Value: "go-share logs -f"},
					termui.KVRow{Key: "QR Code", Value: "go-share qr"},
					termui.KVRow{Key: "Stop", Value: "go-share stop"},
				)
				ui.KV(rows)
			}
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}

	spin.Stop()
	if !processAlive(childPID) {
		dumpRecentLogTail(logFile, 20, errOut)
		return fmt.Errorf("detached server failed to stay running (pid=%d)", childPID)
	}
	fmt.Fprintf(out, "  %s Go-Share background process launched (pid=%d)\n", ui.BrandMark(), childPID)
	ui.Hint("inspect startup with `go-share logs -f`")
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
	ui := termui.New(w)
	ruleW := ui.Caps.Width - 4
	if ruleW > 68 {
		ruleW = 68
	}
	if ruleW < 24 {
		ruleW = 24
	}
	fmt.Fprintf(w, "\n  %s\n", ui.Muted(fmt.Sprintf("Last %d lines of %s", len(tail), logFile)))
	fmt.Fprintf(w, "  %s\n", ui.Rule(ruleW))
	for _, line := range tail {
		if e, ok := logging.ParseEntry(line); ok {
			fmt.Fprintf(w, "  %s\n", logging.FormatPrettyWithProfile(e, ui.Caps.Profile))
		} else {
			fmt.Fprintf(w, "  %s\n", termui.Sanitize(line))
		}
	}
	fmt.Fprintf(w, "  %s\n", ui.Rule(ruleW))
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
			return fmt.Errorf("Go-Share isn't running in the background right now.\nhint: start it with `go-share` or `go-share start`")
		}
		return err
	}
	ui := termui.New(out)
	if !processAlive(st.PID) {
		_ = os.Remove(pidFile)
		if ui.Caps.IsTTY {
			fmt.Fprintf(out, "  %s Removed stale PID file %s\n", ui.Muted("·"), ui.Muted(fmt.Sprintf("(pid=%d was not running)", st.PID)))
		} else {
			fmt.Fprintf(out, "Removed stale PID file (pid=%d was not running).\n", st.PID)
		}
		return nil
	}

	spinMsg := fmt.Sprintf("Stopping Go-Share (pid=%d)…", st.PID)
	if !ui.Caps.Unicode {
		spinMsg = fmt.Sprintf("Stopping Go-Share (pid=%d)...", st.PID)
	}
	spin := termui.NewSpinner(ui, spinMsg)
	spin.Start()
	defer spin.Stop()

	// 1. Prefer authenticated loopback control shutdown for clean WAL/mDNS/SSE drain on Windows & Unix.
	shutdownErr := requestDaemonShutdown(*st, 2*time.Second)
	if shutdownErr != nil {
		// 2. Fallback to SIGTERM on Unix if control socket wasn't reachable.
		if sigErr := signalGracefulOS(st.PID); sigErr != nil && !force {
			spin.Stop()
			return fmt.Errorf("graceful stop failed for pid %d (%v; pass --force to terminate): %w", st.PID, sigErr, shutdownErr)
		}
	}

	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if !processAlive(st.PID) {
			spin.Stop()
			_ = os.Remove(pidFile)
			if ui.Caps.IsTTY {
				fmt.Fprintf(out, "  %s Stopped go-share server cleanly %s\n", ui.Signal("✓"), ui.Muted(fmt.Sprintf("(pid=%d)", st.PID)))
			} else {
				fmt.Fprintf(out, "Stopped go-share server cleanly (pid=%d).\n", st.PID)
			}
			return nil
		}
		time.Sleep(120 * time.Millisecond)
	}

	spin.Stop()
	if force {
		if proc, err := os.FindProcess(st.PID); err == nil {
			_ = proc.Kill()
		}
		time.Sleep(200 * time.Millisecond)
		_ = os.Remove(pidFile)
		if ui.Caps.IsTTY {
			fmt.Fprintf(out, "  %s Force-stopped go-share server %s\n", ui.Warn("!"), ui.Muted(fmt.Sprintf("(pid=%d)", st.PID)))
		} else {
			fmt.Fprintf(out, "Force-stopped go-share server (pid=%d).\n", st.PID)
		}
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

func fetchDaemonControlUpdateStatus(st daemonState, timeout time.Duration) (*updater.StatusSnapshot, error) {
	if st.ControlAddr == "" || st.ControlToken == "" {
		return nil, errors.New("pid file lacks loopback control metadata")
	}
	if timeout <= 0 {
		timeout = 500 * time.Millisecond
	}
	client := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+st.ControlAddr+"/update-status", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set(controlTokenHeader, st.ControlToken)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("control update-status returned HTTP %d", resp.StatusCode)
	}
	var snap updater.StatusSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

type updateRestartConfig struct {
	OldPID        int
	ExePath       string
	BackupPath    string
	PIDFile       string
	HealthURL     string
	CAFile        string
	ControlAddr   string
	ControlToken  string
	ServeArgs     []string
	InitialDelay  time.Duration
	StopTimeout   time.Duration
	HealthTimeout time.Duration
}

func stripEnvKey(env []string, key string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env))
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			continue
		}
		out = append(out, entry)
	}
	return out
}

// spawnUpdateRestartHelper spawns the detached internal `go-share __update-restart` supervisor
// so the running server can finish flushing its HTTP 202 response before shutting down, releasing
// its listening port, launching the swapped binary, and automatically rolling back on health failure.
// Sensitive control tokens are passed strictly via GOSHARE_UPDATE_CONTROL_TOKEN env (never argv).
func spawnUpdateRestartHelper(cfg updateRestartConfig) error {
	exe := strings.TrimSpace(cfg.ExePath)
	if exe == "" {
		var err error
		exe, err = os.Executable()
		if err != nil {
			return fmt.Errorf("resolve executable for update restart helper: %w", err)
		}
	}

	args := []string{
		"__update-restart",
		"--old-pid", strconv.Itoa(cfg.OldPID),
		"--exe", exe,
	}
	if strings.TrimSpace(cfg.BackupPath) != "" {
		args = append(args, "--backup", cfg.BackupPath)
	}
	if strings.TrimSpace(cfg.PIDFile) != "" {
		args = append(args, "--pid-file", cfg.PIDFile)
	}
	if strings.TrimSpace(cfg.HealthURL) != "" {
		args = append(args, "--health-url", cfg.HealthURL)
	}
	if strings.TrimSpace(cfg.CAFile) != "" {
		args = append(args, "--ca-file", cfg.CAFile)
	}
	if strings.TrimSpace(cfg.ControlAddr) != "" {
		args = append(args, "--control-addr", cfg.ControlAddr)
	}
	if cfg.InitialDelay > 0 {
		args = append(args, "--initial-delay", cfg.InitialDelay.String())
	}
	if cfg.StopTimeout > 0 {
		args = append(args, "--stop-timeout", cfg.StopTimeout.String())
	}
	if cfg.HealthTimeout > 0 {
		args = append(args, "--health-timeout", cfg.HealthTimeout.String())
	}
	if len(cfg.ServeArgs) > 0 {
		args = append(args, "--")
		args = append(args, cfg.ServeArgs...)
	}

	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()

	env := stripEnvKey(os.Environ(), envUpdateControlToken)
	if strings.TrimSpace(cfg.ControlToken) != "" {
		env = append(env, envUpdateControlToken+"="+cfg.ControlToken)
	}

	cmd := exec.Command(exe, args...)
	cmd.Env = env
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = detachSysProcAttr()

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("spawn __update-restart helper: %w", err)
	}
	return nil
}

func runUpdateRestartHelper(args []string, _ io.Writer, errOut io.Writer) error {
	fs := flag.NewFlagSet("__update-restart", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var cfg updateRestartConfig
	fs.IntVar(&cfg.OldPID, "old-pid", 0, "PID of the outgoing go-share server")
	fs.StringVar(&cfg.ExePath, "exe", "", "Path to the swapped go-share executable")
	fs.StringVar(&cfg.BackupPath, "backup", "", "Path to the previous executable backup for automatic rollback")
	fs.StringVar(&cfg.PIDFile, "pid-file", "", "Path to go-share.pid for refreshed control health checks")
	fs.StringVar(&cfg.HealthURL, "health-url", "", "Local /healthz URL to verify the restarted server")
	fs.StringVar(&cfg.CAFile, "ca-file", "", "Optional CA certificate PEM file for HTTPS health checks")
	fs.StringVar(&cfg.ControlAddr, "control-addr", "", "Outgoing server loopback control address")
	fs.DurationVar(&cfg.InitialDelay, "initial-delay", 300*time.Millisecond, "Delay before requesting outgoing server shutdown")
	fs.DurationVar(&cfg.StopTimeout, "stop-timeout", 15*time.Second, "Maximum wait for outgoing server to release its port")
	fs.DurationVar(&cfg.HealthTimeout, "health-timeout", 15*time.Second, "Maximum wait for restarted server to pass health verification")
	if err := fs.Parse(args); err != nil {
		return err
	}
	cfg.ControlToken = strings.TrimSpace(os.Getenv(envUpdateControlToken))
	cfg.ServeArgs = fs.Args()

	return executeUpdateRestart(context.Background(), cfg)
}

func executeUpdateRestart(ctx context.Context, cfg updateRestartConfig) error {
	if strings.TrimSpace(cfg.ExePath) == "" {
		return errors.New("update restart helper requires --exe")
	}
	if cfg.InitialDelay <= 0 {
		cfg.InitialDelay = 300 * time.Millisecond
	}
	if cfg.StopTimeout <= 0 {
		cfg.StopTimeout = 15 * time.Second
	}
	if cfg.HealthTimeout <= 0 {
		cfg.HealthTimeout = 15 * time.Second
	}

	// 1. Give the parent HTTP server time to flush its 202 Accepted response.
	select {
	case <-time.After(cfg.InitialDelay):
	case <-ctx.Done():
		return ctx.Err()
	}

	// 2. Gracefully shut down the outgoing server so its listening port is released cleanly.
	if cfg.OldPID > 0 && processAlive(cfg.OldPID) {
		stoppedByCtrl := false
		if cfg.ControlAddr != "" && cfg.ControlToken != "" {
			if err := requestDaemonShutdown(daemonState{
				PID:          cfg.OldPID,
				ControlAddr:  cfg.ControlAddr,
				ControlToken: cfg.ControlToken,
			}, 2*time.Second); err == nil {
				stoppedByCtrl = true
			}
		}
		if !stoppedByCtrl {
			_ = signalGracefulOS(cfg.OldPID)
		}

		stopDeadline := time.Now().Add(cfg.StopTimeout)
		for time.Now().Before(stopDeadline) && processAlive(cfg.OldPID) {
			select {
			case <-time.After(100 * time.Millisecond):
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		if processAlive(cfg.OldPID) {
			if proc, err := os.FindProcess(cfg.OldPID); err == nil {
				_ = proc.Kill()
			}
			killDeadline := time.Now().Add(2 * time.Second)
			for time.Now().Before(killDeadline) && processAlive(cfg.OldPID) {
				time.Sleep(100 * time.Millisecond)
			}
		}
	}

	// 3. Launch the newly swapped binary with preserved serve arguments (strip old control token).
	childEnv := append(stripEnvKey(os.Environ(), envUpdateControlToken), envDetachedChild+"=1")
	cmd, waitCh, startErr := startDetachedBinary(cfg.ExePath, cfg.ServeArgs, childEnv)
	if startErr != nil {
		return rollbackAndRelaunch(cfg, childEnv, fmt.Sprintf("launch updated binary: %v", startErr))
	}

	// 4. Verify the new process stays alive and becomes healthy within HealthTimeout.
	var caPEM []byte
	if strings.TrimSpace(cfg.CAFile) != "" {
		caPEM, _ = os.ReadFile(cfg.CAFile)
	}

	healthDeadline := time.Now().Add(cfg.HealthTimeout)
	for time.Now().Before(healthDeadline) {
		select {
		case exitErr := <-waitCh:
			reason := "updated binary exited before becoming healthy"
			if exitErr != nil {
				reason = fmt.Sprintf("updated binary exited with error: %v", exitErr)
			}
			return rollbackAndRelaunch(cfg, childEnv, reason)
		case <-ctx.Done():
			return ctx.Err()
		default:
		}

		healthy := false
		if strings.TrimSpace(cfg.HealthURL) != "" {
			healthy = probeRestartHealthURL(ctx, cfg.HealthURL, caPEM, 1*time.Second)
		} else if strings.TrimSpace(cfg.PIDFile) != "" {
			if st, err := readDaemonState(cfg.PIDFile); err == nil && st.PID == cmd.Process.Pid && pingDaemonControl(*st, 500*time.Millisecond) {
				healthy = true
			}
		}
		if healthy {
			// Confirm child did not exit immediately after health probe.
			select {
			case exitErr := <-waitCh:
				reason := "updated binary exited immediately after health check"
				if exitErr != nil {
					reason = fmt.Sprintf("updated binary exited after health check: %v", exitErr)
				}
				return rollbackAndRelaunch(cfg, childEnv, reason)
			default:
				return nil
			}
		}

		select {
		case <-time.After(150 * time.Millisecond):
		case <-ctx.Done():
			return ctx.Err()
		}
	}

	// 5. Health check timed out: kill broken child, restore <exe>.prev, and relaunch previous binary.
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
		select {
		case <-waitCh:
		case <-time.After(2 * time.Second):
		}
	}
	return rollbackAndRelaunch(cfg, childEnv, fmt.Sprintf("health check did not pass within %s", cfg.HealthTimeout))
}

func startDetachedBinary(exePath string, serveArgs, env []string) (*exec.Cmd, <-chan error, error) {
	devNull, err := os.OpenFile(os.DevNull, os.O_RDWR, 0)
	if err != nil {
		return nil, nil, fmt.Errorf("open %s: %w", os.DevNull, err)
	}
	defer devNull.Close()

	cmd := exec.Command(exePath, serveArgs...)
	cmd.Env = env
	cmd.Stdin = devNull
	cmd.Stdout = devNull
	cmd.Stderr = devNull
	cmd.SysProcAttr = detachSysProcAttr()

	if err := cmd.Start(); err != nil {
		return nil, nil, err
	}
	waitCh := make(chan error, 1)
	go func() {
		waitCh <- cmd.Wait()
	}()
	return cmd, waitCh, nil
}

func rollbackAndRelaunch(cfg updateRestartConfig, childEnv []string, reason string) error {
	rbErr := updater.RollbackExecutable(cfg.ExePath)
	if rbErr != nil && strings.TrimSpace(cfg.BackupPath) != "" && cfg.BackupPath != cfg.ExePath+".prev" {
		if raw, rErr := os.ReadFile(cfg.BackupPath); rErr == nil {
			if wErr := os.WriteFile(cfg.ExePath, raw, 0o755); wErr == nil {
				rbErr = nil
			}
		}
	}
	if rbErr != nil {
		return fmt.Errorf("update restart failed (%s) and rollback failed: %w", reason, rbErr)
	}

	if _, _, relaunchErr := startDetachedBinary(cfg.ExePath, cfg.ServeArgs, childEnv); relaunchErr != nil {
		return fmt.Errorf("update restart failed (%s); binary rolled back but relaunch failed: %w", reason, relaunchErr)
	}
	return fmt.Errorf("update restart failed (%s); automatically rolled back and relaunched previous binary", reason)
}

func probeRestartHealthURL(ctx context.Context, healthURL string, caPEM []byte, timeout time.Duration) bool {
	if timeout <= 0 {
		timeout = time.Second
	}
	tr := &http.Transport{Proxy: nil}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(healthURL)), "https://") {
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if len(caPEM) > 0 {
			pool.AppendCertsFromPEM(caPEM)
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
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, healthURL, nil)
	if err != nil {
		return false
	}
	resp, err := client.Do(req)
	if err != nil {
		return false
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
