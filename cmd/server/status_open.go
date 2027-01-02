package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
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
	"strings"
	"time"

	"go-share/internal/cli"
	"go-share/internal/config"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/qr"
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
	"go-share/internal/updater"
)

type setupStatusResponse struct {
	NeedsSetup       bool   `json:"needs_setup"`
	RegistrationOpen bool   `json:"registration_open"`
	QuickMode        bool   `json:"quick_mode"`
	TLSMode          string `json:"tls_mode"`
	WANMode          string `json:"wan_mode"`
	TrustURL         string `json:"trust_url"`
	QuickDropURL     string `json:"quick_drop_url"`
}

func runStatus(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
		ifaceName  string
		timeout    time.Duration
		showQR     bool
		wantTrust  bool
		wantMDNS   bool
		styleStr   string
		noColor    bool
		verbose    bool
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.StringVar(&ifaceName, "interface", "", "Pin QR and /trust URL to a specific local network interface (e.g. en0, eth0, utun0)")
	fs.DurationVar(&timeout, "timeout", 3*time.Second, "HTTP probe timeout")
	fs.BoolVar(&showQR, "qr", false, "Render the scannable terminal QR code and connection card")
	fs.BoolVar(&wantTrust, "trust", false, "With --qr, encode the HTTP /trust CA onboarding URL")
	fs.BoolVar(&wantMDNS, "mdns", false, "With --qr, encode the .local mDNS URL")
	fs.StringVar(&styleStr, "style", "", "With --qr, rendering style: compact, large, invert, or ascii (default: compact)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.BoolVar(&verbose, "verbose", false, "With --qr, include full CA fingerprint and file paths")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(ifaceName) != "" && wantMDNS {
		return errors.New("cannot combine --interface and --mdns")
	}

	var style qr.TerminalStyle
	if showQR {
		var sErr error
		style, sErr = resolveQRStyle(styleStr, noColor, out)
		if sErr != nil {
			return sErr
		}
	}

	ui := termui.NewWithOptions(out, noColor)
	sep := " · "
	if !ui.Caps.Unicode {
		sep = " - "
	}
	ruleW := ui.Caps.Width - 4
	if ruleW > 68 {
		ruleW = 68
	}
	if ruleW < 24 {
		ruleW = 24
	}

	details, err := inspectRunningNode(baseURL, configPath, timeout)
	if err != nil {
		if ui.Caps.IsTTY {
			fmt.Fprintf(out, "\n  %s %s%s%s   %s\n", ui.BrandMark(), ui.Bold("Go-Share"), ui.Muted(sep), ui.Bold("Status"), ui.BadgeMuted("OFFLINE"))
			fmt.Fprintf(out, "  %s\n", ui.Rule(ruleW))
			rows := []termui.KVRow{
				{Key: "Target", Value: details.TargetURL},
			}
			if details.ConfigPath != "" {
				rows = append(rows, termui.KVRow{Key: "Config", Value: details.ConfigPath})
			}
			ui.KV(rows)
			fmt.Fprintln(out)
		} else {
			fmt.Fprintf(out, "Go-Share Status: OFFLINE (%s)\n", termui.Sanitize(details.TargetURL))
			if details.ConfigPath != "" {
				fmt.Fprintf(out, "Config:          %s\n", termui.Sanitize(details.ConfigPath))
			}
		}
		ui.Hint("start the server with `go-share start` or `go-share serve`")
		return fmt.Errorf("server unreachable at %s: %w", details.TargetURL, err)
	}
	if strings.TrimSpace(ifaceName) != "" {
		eps, dErr := lan.DiscoverEndpoints()
		if dErr != nil {
			return fmt.Errorf("discover network interfaces: %w", dErr)
		}
		if err := applyInterfaceOverride(&details, ifaceName, eps); err != nil {
			return err
		}
	}

	info := details.Info
	if ui.Caps.IsTTY {
		fmt.Fprintf(out, "\n  %s %s%s%s   %s\n", ui.BrandMark(), ui.Bold("Go-Share"), ui.Muted(sep), ui.Bold("Status"), ui.BadgeSignal("RUNNING"))
		fmt.Fprintf(out, "  %s\n", ui.Rule(ruleW))
	} else {
		fmt.Fprintf(out, "Go-Share Status: RUNNING\n")
	}

	nodeLine := fmt.Sprintf("%s (%s/%s)", info.Name, info.OS, info.Arch)
	if info.Version != "" {
		nodeLine += sep + info.Version
	}
	rows := []termui.KVRow{
		{Key: "Node", Value: nodeLine, Bold: true},
		{Key: "Node ID", Value: info.NodeID},
	}

	shownURLs := make(map[string]bool)
	if details.PortalURL != "" {
		rows = append(rows, termui.KVRow{Key: "Portal", Value: details.PortalURL, Bold: true})
		shownURLs[details.PortalURL] = true
	}
	if details.MDNSURL != "" && !shownURLs[details.MDNSURL] {
		rows = append(rows, termui.KVRow{Key: "mDNS", Value: details.MDNSURL})
		shownURLs[details.MDNSURL] = true
	}
	if details.LocalURL != "" && !shownURLs[details.LocalURL] {
		rows = append(rows, termui.KVRow{Key: "Local", Value: details.LocalURL})
		shownURLs[details.LocalURL] = true
	}
	for _, rawURL := range info.URLs {
		u := strings.TrimSpace(rawURL)
		if u != "" && !shownURLs[u] {
			rows = append(rows, termui.KVRow{Key: "URL", Value: u})
			shownURLs[u] = true
		}
	}
	if len(shownURLs) == 0 {
		rows = append(rows, termui.KVRow{Key: "Endpoint", Value: details.TargetURL})
	}
	if details.TrustURL != "" {
		rows = append(rows, termui.KVRow{Key: "Trust / CA", Value: details.TrustURL})
	}
	if details.TLSMode != "" || details.PQCProfile != "" {
		tlsMode := strings.ToLower(strings.TrimSpace(details.TLSMode))
		var tlsSummary string
		if tlsMode == "off" {
			tlsSummary = "Plain HTTP (TLS off)"
		} else {
			if tlsMode == "" {
				tlsMode = "auto"
			}
			tlsSummary = tlsMode
			if details.PQCProfile != "" {
				tlsSummary = fmt.Sprintf("%s%s%s PQC", tlsSummary, sep, details.PQCProfile)
			}
		}
		rows = append(rows, termui.KVRow{Key: "TLS / PQC", Value: tlsSummary})
	}
	if details.CASHA256 != "" {
		rows = append(rows, termui.KVRow{Key: "CA SHA-256", Value: tlsutil.FormatShortFingerprint(details.CASHA256)})
	}
	if details.ConfigPath != "" {
		rows = append(rows, termui.KVRow{Key: "Config", Value: details.ConfigPath})
	}
	if details.PID > 0 {
		rows = append(rows, termui.KVRow{Key: "PID", Value: fmt.Sprintf("%d", details.PID)})
	}
	if details.LogFile != "" {
		rows = append(rows, termui.KVRow{Key: "Log File", Value: details.LogFile})
	}
	if updRow, ok := buildStatusUpdateRow(baseURL, details, configPath, info.Version, timeout); ok {
		rows = append(rows, updRow)
	}
	ui.KV(rows)

	if ui.Caps.IsTTY {
		needsSetup := false
		probeTimeout := timeout
		if probeTimeout <= 0 || probeTimeout > 500*time.Millisecond {
			probeTimeout = 500 * time.Millisecond
		}
		var caPEM []byte
		if details.ConfigPath != "" {
			if cfg, cErr := config.Load(details.ConfigPath); cErr == nil && cfg.TLSCertsDir != "" {
				caPEM, _ = os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt"))
			}
		}
		ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
		st, stErr := fetchSetupStatus(ctx, details.TargetURL, caPEM, probeTimeout)
		cancel()
		if stErr == nil && st != nil && st.NeedsSetup {
			needsSetup = true
		}
		caUntrusted := strings.EqualFold(strings.TrimSpace(details.TLSMode), string(tlsutil.ModeAuto)) && !details.CATrusted
		fmt.Fprintln(out)
		if needsSetup || caUntrusted {
			ui.Hint("run `go-share open` to open in browser, or `go-share setup` for guided first-time setup")
		} else {
			ui.Hint("run `go-share open` to open in browser, or `go-share qr` to connect your phone")
		}
	}

	if showQR {
		title, qrURL, qrErr := pickQRTargetURL(details, wantTrust, wantMDNS)
		if qrErr != nil {
			return qrErr
		}
		useColor := !noColor && shouldUseColor(out) && style != qr.TerminalASCII
		return renderConnectionCardWithVerbose(out, title, qrURL, details, style, useColor, verbose)
	}
	return nil
}

var openBrowserFn = openBrowser

func runOpen(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
		noLogin    bool
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.BoolVar(&noLogin, "no-login", false, "Open the portal without automatic local browser sign-in")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		return fmt.Errorf("unexpected argument %q (pass --url <url>)", termui.Sanitize(fs.Arg(0)))
	}

	targetURL, _ := resolveLocalServerURL(baseURL, configPath)
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		return errors.New("url must start with http:// or https://")
	}

	launchURL := targetURL
	autoSignedIn := false
	if !noLogin && isLoopbackServerURL(targetURL) {
		if tok, err := tryLocalDaemonWebClaim(context.Background(), targetURL, configPath); err == nil && tok != "" {
			if parsed, pErr := url.Parse(targetURL); pErr == nil {
				if parsed.Path == "" {
					parsed.Path = "/"
				}
				parsed.Fragment = ""
				parsed.RawFragment = ""
				launchURL = parsed.String() + "#src=cli&t=" + url.QueryEscape(tok)
				autoSignedIn = true
			}
		}
	}

	ui := termui.New(out)
	if autoSignedIn {
		fmt.Fprintf(out, "  %s Opening %s %s\n", ui.BrandMark(), ui.Bold(termui.Sanitize(targetURL)), ui.Muted("(signed in automatically)"))
	} else {
		fmt.Fprintf(out, "  %s Opening %s\n", ui.BrandMark(), ui.Bold(termui.Sanitize(targetURL)))
	}
	return openBrowserFn(launchURL)
}

// tryLocalDaemonWebClaim requests a single-use, 30-second, loopback-only web sign-in claim
// token from the local daemon's 0600 loopback control socket (POST /cli-web-claim) when
// serverURL targets the same local loopback host and listening port as the running daemon.
func tryLocalDaemonWebClaim(ctx context.Context, serverURL, configPath string) (string, error) {
	if !isLoopbackServerURL(serverURL) {
		return "", errLocalAuthNotLoopback
	}
	targetPort, ok := extractEffectiveURLPort(serverURL)
	if !ok {
		return "", errLocalAuthPortMismatch
	}
	pidFile := resolvePIDFileForLocalAuth(configPath)
	st, err := readDaemonStateSecure(pidFile)
	if err != nil {
		return "", err
	}
	if st.PID <= 0 || !processAlive(st.PID) {
		return "", fmt.Errorf("local daemon pid %d is not running", st.PID)
	}
	daemonPort, ok := daemonStateListenPort(st)
	if !ok || daemonPort != targetPort {
		return "", errLocalAuthPortMismatch
	}

	ctrlHost, ctrlPort, err := net.SplitHostPort(strings.TrimSpace(st.ControlAddr))
	if err != nil {
		return "", fmt.Errorf("invalid control_addr %q: %w", st.ControlAddr, err)
	}
	ctrlIP, err := netip.ParseAddr(ctrlHost)
	if err != nil || !ctrlIP.Unmap().IsLoopback() {
		return "", fmt.Errorf("non-loopback control_addr %q", st.ControlAddr)
	}
	endpoint := fmt.Sprintf("http://%s/cli-web-claim", net.JoinHostPort(ctrlIP.Unmap().String(), ctrlPort))

	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(controlTokenHeader, st.ControlToken)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var parsed cliWebClaimResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", fmt.Errorf("decode cli-web-claim response: %w", err)
		}
		tok := strings.TrimSpace(parsed.Token)
		if tok == "" {
			return "", errors.New("cli-web-claim response missing token")
		}
		return tok, nil
	case http.StatusConflict:
		var apiErr cliLocalSessionError
		_ = json.Unmarshal(body, &apiErr)
		if apiErr.Code == "" || apiErr.Code == "setup_required" {
			return "", errLocalSetupRequired
		}
		return "", fmt.Errorf("local daemon cli-web-claim conflict (%s): %s", apiErr.Code, apiErr.Error)
	case http.StatusForbidden:
		return "", errLocalAuthDisabled
	default:
		return "", fmt.Errorf("local daemon cli-web-claim returned HTTP %d", resp.StatusCode)
	}
}

func resolveLocalServerURL(explicitURL, configPath string) (string, string) {
	if u := strings.TrimRight(strings.TrimSpace(explicitURL), "/"); u != "" {
		return u, ""
	}
	resolvedCfg := resolveExistingConfigPath(configPath)
	scheme := "http"
	host := "127.0.0.1"
	port := "8080"
	if resolvedCfg != "" {
		if cfg, err := config.Load(resolvedCfg); err == nil {
			if cfg.TLSMode == "auto" || cfg.TLSMode == "custom" {
				scheme = "https"
			}
			if p, ok := parsePortUint16(cfg.HTTPAddr); ok {
				port = fmt.Sprintf("%d", p)
			}
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.BindMode)), "interface:") {
				if eps, err := lan.DiscoverEndpoints(); err == nil {
					if bound, err := lan.ResolveBindAddr(cfg.HTTPAddr, cfg.BindMode, eps); err == nil {
						if h, p, err := net.SplitHostPort(bound); err == nil && h != "" {
							host = h
							if p != "" {
								port = p
							}
						}
					}
				}
			}
		}
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)), resolvedCfg
}

func newLocalProbeHTTPClient(caPEM []byte, timeout time.Duration) *http.Client {
	tr := &http.Transport{
		Proxy: nil, // Bypass system HTTP proxies for direct localhost/LAN probe.
	}
	if len(caPEM) > 0 {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caPEM) {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
			}
		}
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: cliCheckRedirect,
	}
}

func fetchNodeSelf(ctx context.Context, baseURL string, caPEM []byte, timeout time.Duration) (*mesh.NodeInfo, error) {
	client := newLocalProbeHTTPClient(caPEM, timeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/mesh/self", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	var info mesh.NodeInfo
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info); err != nil {
		return nil, err
	}
	return &info, nil
}

func fetchSetupStatus(ctx context.Context, baseURL string, caPEM []byte, timeout time.Duration) (*setupStatusResponse, error) {
	client := newLocalProbeHTTPClient(caPEM, timeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/auth/setup-status", nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	var st setupStatusResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}

func probeLocalServerHealth(ctx context.Context, baseURL string, caPEM []byte, timeout time.Duration) bool {
	client := newLocalProbeHTTPClient(caPEM, timeout)
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		return false
	}
	for _, endpoint := range []string{"/healthz", "/api/v1/health"} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+endpoint, nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			return false
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			return true
		}
		if resp.StatusCode != http.StatusNotFound {
			return false
		}
	}
	return false
}

func buildStatusUpdateRow(baseURL string, details nodeRuntimeDetails, configPath, fallbackVersion string, timeout time.Duration) (termui.KVRow, bool) {
	probeTimeout := timeout
	if probeTimeout <= 0 || probeTimeout > 500*time.Millisecond {
		probeTimeout = 500 * time.Millisecond
	}

	var snap *updater.StatusSnapshot

	// 1. Prefer authenticated local loopback control socket only when inspecting the local daemon
	// (either no explicit --url was provided, or --url matches the local daemon's recorded URL).
	if details.PID > 0 {
		_, _, _, pidFile, _ := resolveDaemonPaths(configPath)
		if st, err := readDaemonState(pidFile); err == nil && st.PID == details.PID && st.ControlAddr != "" && st.ControlToken != "" {
			useLocalControl := strings.TrimSpace(baseURL) == "" ||
				(strings.TrimSpace(st.URL) != "" && strings.EqualFold(strings.TrimRight(strings.TrimSpace(st.URL), "/"), strings.TrimRight(strings.TrimSpace(details.TargetURL), "/")))
			if useLocalControl {
				if s, sErr := fetchDaemonControlUpdateStatus(*st, probeTimeout); sErr == nil && s != nil {
					snap = s
				}
			}
		}
	}

	// 2. Fallback: query /api/v1/system/update if the CLI has a saved token or GOSHARE_TOKEN.
	if snap == nil && strings.TrimSpace(details.TargetURL) != "" {
		tok := strings.TrimSpace(os.Getenv("GOSHARE_TOKEN"))
		if tok == "" {
			if store, err := cli.LoadStore(); err == nil {
				if entry, ok := store.Get(details.TargetURL); ok {
					tok = strings.TrimSpace(entry.AccessToken)
				}
			}
		}
		if tok != "" {
			var caPEM []byte
			if details.ConfigPath != "" {
				if cfg, cErr := config.Load(details.ConfigPath); cErr == nil && cfg.TLSCertsDir != "" {
					caPEM, _ = os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt"))
				}
			}
			ctx, cancel := context.WithTimeout(context.Background(), probeTimeout)
			s, sErr := fetchUpdateStatusAPI(ctx, details.TargetURL, tok, caPEM, probeTimeout)
			cancel()
			if sErr == nil && s != nil {
				snap = s
			}
		}
	}

	if snap == nil || !snap.UpdateAvailable || strings.TrimSpace(snap.LatestVersion) == "" {
		return termui.KVRow{}, false
	}

	cur := updater.NormalizeVersion(snap.CurrentVersion)
	if cur == "" {
		cur = updater.NormalizeVersion(fallbackVersion)
	}
	if cur == "" {
		cur = "current"
	}
	lat := updater.NormalizeVersion(snap.LatestVersion)
	return termui.KVRow{
		Key:   "Update",
		Value: fmt.Sprintf("%s -> %s  run go-share update", cur, lat),
		Tone:  termui.TokenSignal,
		Bold:  true,
	}, true
}

func fetchUpdateStatusAPI(ctx context.Context, baseURL, token string, caPEM []byte, timeout time.Duration) (*updater.StatusSnapshot, error) {
	client := newLocalProbeHTTPClient(caPEM, timeout)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/system/update", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected HTTP %d", resp.StatusCode)
	}
	var snap updater.StatusSnapshot
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&snap); err != nil {
		return nil, err
	}
	return &snap, nil
}

func openBrowser(targetURL string) error {
	clean := strings.TrimSpace(targetURL)
	if strings.ContainsAny(clean, " \t\r\n") {
		return errors.New("refusing to open URL containing whitespace or control characters")
	}
	parsed, err := url.Parse(clean)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return errors.New("refusing to open non-HTTP(S) URL")
	}
	safeURL := parsed.String()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", safeURL)
	case "darwin":
		cmd = exec.Command("open", safeURL)
	default:
		cmd = exec.Command("xdg-open", safeURL)
	}
	return cmd.Start()
}
