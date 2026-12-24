package main

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go-share/internal/bootstrap"
	"go-share/internal/config"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/qr"
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
)

type nodeRuntimeDetails struct {
	Info             *mesh.NodeInfo
	TargetURL        string
	PublicBaseURL    string
	ConfigPath       string
	TLSMode          string
	PQCProfile       string
	CASHA256         string
	CATrusted        bool
	RedirectAddr     string
	PortalURL        string
	MDNSURL          string
	LocalURL         string
	TrustURL         string
	QuickURL         string
	QuickPIN         string
	QuickVerifyCode  string
	QuickExpiresAt   time.Time
	QuickStagedCount int
	WANMode          string
	CompatLocalSend  bool
	Detached         bool
	PID              int
	LogFile          string
}

func runQR(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("qr", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
		ifaceName  string
		wantTrust  bool
		wantMDNS   bool
		wantPortal bool
		styleStr   string
		noColor    bool
		noBanner   bool
		verbose    bool
		timeout    time.Duration
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.StringVar(&ifaceName, "interface", "", "Pin QR and /trust URL to a specific local network interface (e.g. en0, eth0, utun0)")
	fs.BoolVar(&wantTrust, "trust", false, "Encode the HTTP /trust CA onboarding URL for new devices")
	fs.BoolVar(&wantMDNS, "mdns", false, "Encode the .local mDNS URL instead of the direct LAN IP")
	fs.BoolVar(&wantPortal, "portal", false, "Encode the raw HTTPS portal URL directly (skip smart /trust auto-probe)")
	fs.StringVar(&styleStr, "style", "", "Terminal QR rendering style: compact, large, invert, or ascii (default: large on macOS Terminal.app, compact otherwise)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors (falls back to ASCII QR unless --style is set)")
	fs.BoolVar(&noBanner, "no-banner", false, "Suppress the ASCII brand banner above the QR card")
	fs.BoolVar(&verbose, "verbose", false, "Show technical TLS, PQC, mDNS, Node ID, and log details")
	fs.DurationVar(&timeout, "timeout", 3*time.Second, "HTTP probe timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(ifaceName) != "" && wantMDNS {
		return errors.New("cannot combine --interface and --mdns")
	}

	style, err := resolveQRStyle(styleStr, noColor, out)
	if err != nil {
		return err
	}

	details, err := inspectRunningNode(baseURL, configPath, timeout)
	if err != nil {
		return fmt.Errorf("could not reach running go-share server (%v); start it with `go-share start` or `go-share serve`", err)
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

	title, qrURL, err := pickQRTargetURLWithOptions(details, wantTrust, wantMDNS, wantPortal)
	if err != nil {
		return err
	}

	useColor := !noColor && shouldUseColor(out) && style != qr.TerminalASCII
	printBrandBanner(out, noBanner, noColor)
	return renderConnectionCardWithVerbose(out, title, qrURL, details, style, useColor, verbose)
}

func resolveQRStyle(styleStr string, noColor bool, out io.Writer) (qr.TerminalStyle, error) {
	explicit := strings.TrimSpace(styleStr)
	if explicit == "" {
		if noColor || os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
			return qr.TerminalASCII, nil
		}
		if isAppleTerminal() {
			return qr.TerminalLarge, nil
		}
		return qr.TerminalCompact, nil
	}
	return qr.ParseTerminalStyle(explicit)
}

func inspectRunningNode(baseURL, configPath string, timeout time.Duration) (nodeRuntimeDetails, error) {
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	targetURL, cfgUsed := resolveLocalServerURL(baseURL, configPath)
	details := nodeRuntimeDetails{
		TargetURL:  targetURL,
		ConfigPath: cfgUsed,
	}

	var caPEM []byte
	if cfgUsed != "" {
		if cfg, err := config.Load(cfgUsed); err == nil {
			details.PublicBaseURL = strings.TrimRight(strings.TrimSpace(cfg.PublicBaseURL), "/")
			details.TLSMode = string(cfg.TLSMode)
			details.PQCProfile = string(cfg.PQCProfile)
			details.RedirectAddr = cfg.HTTPRedirectAddr
			if cfg.TLSCertsDir != "" {
				caPEM, _ = os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt"))
				details.CASHA256 = loadCAFingerprintSHA256(caPEM)
				if cfg.TLSMode == tlsutil.ModeAuto {
					details.CATrusted = bootstrap.IsLocalCATrusted(cfg.TLSCertsDir)
				}
			}
		}
	}

	_, _, _, pidFile, cfgLogFile := resolveDaemonPaths(configPath)
	if st, pErr := readDaemonState(pidFile); pErr == nil && processAlive(st.PID) {
		details.PID = st.PID
		if st.LogFile != "" {
			details.LogFile = st.LogFile
		}
	}
	if details.LogFile == "" {
		details.LogFile = cfgLogFile
	}

	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	info, err := fetchNodeSelf(ctx, targetURL, caPEM, timeout)
	if err != nil {
		return details, err
	}
	details.Info = info
	populateDerivedURLs(&details, info.URLs)
	return details, nil
}

func populateDerivedURLs(details *nodeRuntimeDetails, urls []string) {
	pinnedPublic := strings.TrimRight(strings.TrimSpace(details.PublicBaseURL), "/")
	if pinnedPublic != "" {
		details.PortalURL = pinnedPublic
	}
	for _, raw := range urls {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		host := ""
		if err == nil {
			host = strings.ToLower(parsed.Hostname())
		}
		isLoopback := host == "127.0.0.1" || host == "localhost" || host == "::1"
		isMDNS := strings.HasSuffix(host, ".local")
		if isLoopback {
			if details.LocalURL == "" {
				details.LocalURL = u
			}
			continue
		}
		if isMDNS {
			if details.MDNSURL == "" {
				details.MDNSURL = u
			}
			if pinnedPublic == "" && details.PortalURL == "" {
				details.PortalURL = u
			}
			continue
		}
		if pinnedPublic == "" && (details.PortalURL == "" || strings.HasSuffix(strings.ToLower(details.PortalURL), ".local") || strings.Contains(strings.ToLower(details.PortalURL), ".local:")) {
			details.PortalURL = u
		}
	}
	if details.PortalURL == "" {
		if len(urls) > 0 {
			details.PortalURL = urls[0]
		} else {
			details.PortalURL = details.TargetURL
		}
	}
	if details.TrustURL == "" && strings.HasPrefix(strings.ToLower(details.PortalURL), "https://") {
		details.TrustURL = deriveTrustURL(details.PortalURL, details.RedirectAddr)
	}
}

func applyInterfaceOverride(details *nodeRuntimeDetails, ifaceName string, endpoints []lan.Endpoint) error {
	target := strings.TrimSpace(ifaceName)
	if target == "" {
		return nil
	}
	var chosen *lan.Endpoint
	seenIfaces := make(map[string]struct{}, len(endpoints))
	avail := make([]string, 0, len(endpoints))
	for i := range endpoints {
		ep := endpoints[i]
		if _, ok := seenIfaces[ep.InterfaceName]; !ok {
			seenIfaces[ep.InterfaceName] = struct{}{}
			avail = append(avail, ep.InterfaceName)
		}
		if strings.EqualFold(ep.InterfaceName, target) {
			if chosen == nil || (!chosen.Addr.Is4() && ep.Addr.Is4()) {
				c := ep
				chosen = &c
			}
		}
	}
	if chosen == nil {
		if len(avail) == 0 {
			return fmt.Errorf("interface %q not found among active network interfaces", target)
		}
		return fmt.Errorf("interface %q not found (active interfaces: %s)", target, strings.Join(avail, ", "))
	}

	baseRef := details.PortalURL
	if baseRef == "" {
		baseRef = details.TargetURL
	}
	parsed, err := url.Parse(strings.TrimSpace(baseRef))
	if err != nil || parsed.Scheme == "" {
		return fmt.Errorf("cannot derive scheme/port from server URL %q", baseRef)
	}
	host := chosen.Addr.String()
	var hostPort string
	if p := parsed.Port(); p != "" {
		hostPort = net.JoinHostPort(host, p)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	} else {
		hostPort = host
	}

	details.PortalURL = fmt.Sprintf("%s://%s", parsed.Scheme, hostPort)
	if strings.EqualFold(parsed.Scheme, "https") {
		details.TrustURL = deriveTrustURL(details.PortalURL, details.RedirectAddr)
	} else {
		details.TrustURL = ""
	}
	return nil
}

func deriveTrustURL(portalURL, redirectAddr string) string {
	u, err := url.Parse(strings.TrimSpace(portalURL))
	if err != nil || u.Hostname() == "" {
		return ""
	}
	redirectAddr = strings.TrimSpace(redirectAddr)
	if redirectAddr == "" {
		return ""
	}
	port, ok := parsePortUint16(redirectAddr)
	if !ok || port == 0 {
		return ""
	}
	host := u.Hostname()
	if port == 80 {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("http://[%s]/trust", host)
		}
		return fmt.Sprintf("http://%s/trust", host)
	}
	return fmt.Sprintf("http://%s/trust", net.JoinHostPort(host, fmt.Sprintf("%d", port)))
}

func loadCAFingerprintSHA256(caPEM []byte) string {
	if len(caPEM) == 0 {
		return ""
	}
	block, _ := pem.Decode(caPEM)
	if block == nil {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

func pickQRTargetURL(details nodeRuntimeDetails, wantTrust, wantMDNS bool) (string, string, error) {
	return pickQRTargetURLWithOptions(details, wantTrust, wantMDNS, false)
}

func pickQRTargetURLWithOptions(details nodeRuntimeDetails, wantTrust, wantMDNS, wantPortal bool) (string, string, error) {
	if wantTrust {
		if details.TrustURL == "" {
			return "", "", errors.New("HTTP /trust onboarding URL is unavailable (HTTPS auto TLS redirect listener is not configured)")
		}
		return "Go-Share CA Trust Onboarding", details.TrustURL, nil
	}
	if wantMDNS {
		if details.MDNSURL == "" {
			return "", "", errors.New("mDNS .local URL is not advertised by this node")
		}
		return "Go-Share LAN Portal (mDNS)", details.MDNSURL, nil
	}
	if wantPortal {
		if details.PortalURL == "" {
			return "", "", errors.New("no reachable portal URL found")
		}
		return "Go-Share LAN Portal", details.PortalURL, nil
	}
	if details.QuickURL != "" {
		return "Go-Share Instant Drop", details.QuickURL, nil
	}
	if strings.EqualFold(strings.TrimSpace(details.TLSMode), string(tlsutil.ModeAuto)) && details.TrustURL != "" {
		return "Go-Share Smart Connect", details.TrustURL + "?next=portal", nil
	}
	if details.PortalURL == "" {
		return "", "", errors.New("no reachable portal URL found")
	}
	return "Go-Share LAN Portal", details.PortalURL, nil
}

func deriveQuickDropURL(portalURL, redirectAddr, nonce string) string {
	nonce = strings.TrimSpace(nonce)
	if nonce == "" {
		return ""
	}
	if trustURL := deriveTrustURL(portalURL, redirectAddr); trustURL != "" {
		return strings.TrimSuffix(trustURL, "/trust") + "/quick?s=" + nonce
	}
	base := strings.TrimRight(strings.TrimSpace(portalURL), "/")
	if base == "" {
		return ""
	}
	return base + "/quick?s=" + nonce
}

func renderConnectionCard(out io.Writer, title, qrURL string, details nodeRuntimeDetails, style qr.TerminalStyle, useColor bool) error {
	return renderConnectionCardWithVerbose(out, title, qrURL, details, style, useColor, false)
}

func renderConnectionCardWithVerbose(out io.Writer, title, qrURL string, details nodeRuntimeDetails, style qr.TerminalStyle, useColor, verbose bool) error {
	sym, err := qr.Encode(qrURL, qr.Low)
	if err != nil {
		return fmt.Errorf("encode QR for %q: %w", qrURL, err)
	}
	qrLines, qrWidth := sym.RenderTerminalLines(qr.TerminalOptions{
		Style:     style,
		QuietZone: 2,
	})

	caps := termui.Detect(out)
	if !useColor {
		caps.Profile = termui.ProfileNone
	} else if caps.Profile == termui.ProfileNone {
		caps.Profile = termui.Profile256
	}
	ui := termui.NewWithCaps(out, caps)

	infoLines := buildConnectionInfoLinesWithVerbose(ui, title, qrURL, details, verbose)

	// Side-by-side layout for compact/invert QR styles when the viewport fits both
	// the QR matrix and the widest info line; auto-stacks otherwise or for large/ascii styles.
	allowSideBySide := style == qr.TerminalCompact || style == qr.TerminalInvert
	ui.SideBySideQR(qrLines, qrWidth, infoLines, allowSideBySide)
	return nil
}

func buildConnectionInfoLines(ui *termui.Renderer, title, qrURL string, d nodeRuntimeDetails) []string {
	return buildConnectionInfoLinesWithVerbose(ui, title, qrURL, d, false)
}

func buildConnectionInfoLinesWithVerbose(ui *termui.Renderer, title, qrURL string, d nodeRuntimeDetails, verbose bool) []string {
	label := func(k, v string) string {
		return fmt.Sprintf("%s  %s", ui.Muted(fmt.Sprintf("%-10s", k)), v)
	}
	sep := " · "
	if !ui.Caps.Unicode {
		sep = " - "
	}

	cleanTitle := termui.Sanitize(title)
	cleanQRURL := termui.Sanitize(qrURL)
	cleanPortal := termui.Sanitize(d.PortalURL)
	cleanMDNS := termui.Sanitize(d.MDNSURL)
	cleanLocal := termui.Sanitize(d.LocalURL)
	cleanTrust := termui.Sanitize(d.TrustURL)
	cleanName := ""
	cleanNodeID := ""
	if d.Info != nil {
		cleanName = termui.Sanitize(d.Info.Name)
		cleanNodeID = termui.Sanitize(d.Info.NodeID)
	}

	if d.QuickPIN != "" {
		subtitle := "Share with anyone on this Wi-Fi — no account or setup needed"
		if !ui.Caps.Unicode {
			subtitle = "Share with anyone on this Wi-Fi - no account or setup needed"
		}
		lines := []string{
			ui.Bold(cleanTitle),
			ui.Muted(subtitle),
			ui.Rule(41),
		}
		pinDisplay := termui.Sanitize(d.QuickPIN)
		if len(pinDisplay) == 6 {
			pinDisplay = pinDisplay[:3] + " " + pinDisplay[3:]
		}
		var plate string
		if cleanVerify := termui.Sanitize(d.QuickVerifyCode); cleanVerify != "" {
			plate = fmt.Sprintf(" %s  %s      %s  %s ",
				ui.Muted("PIN"),
				ui.SignalBold(pinDisplay),
				ui.Muted("VERIFY"),
				ui.Bold(cleanVerify),
			)
		} else {
			plate = fmt.Sprintf(" %s  %s ", ui.Muted("PIN"), ui.SignalBold(pinDisplay))
		}
		lines = append(lines, ui.Box([]string{plate})...)
		lines = append(lines, label("Open", ui.Bold(cleanQRURL)))
		if !d.QuickExpiresAt.IsZero() {
			expStr := d.QuickExpiresAt.Local().Format("15:04:05")
			if rem := time.Until(d.QuickExpiresAt); rem > 0 {
				expStr = fmt.Sprintf("%s (%s remaining)", expStr, termui.FormatDuration(rem.Round(time.Second)))
			}
			lines = append(lines, label("Expires", expStr))
		}
		if d.QuickStagedCount > 0 {
			lines = append(lines, label("Ready", fmt.Sprintf("%d file(s) to download", d.QuickStagedCount)))
		}
		if cleanName != "" {
			lines = append(lines, label("Device", cleanName))
		}
		lines = append(lines,
			label("Privacy", "This Wi-Fi only"+sep+"Temporary link"),
			label("Actions", ui.Muted("Ctrl+C to end this Instant Drop")),
		)
		if verbose {
			lines = appendVerboseConnectionLines(lines, ui, label, sep, cleanPortal, cleanMDNS, cleanLocal, cleanTrust, cleanName, cleanNodeID, d)
		}
		return lines
	}

	header := cleanTitle
	if cleanTitle != "Go-Share LAN Portal (mDNS)" && cleanTitle != "Go-Share CA Trust Onboarding" {
		if cleanName != "" {
			header = "Go-Share is ready on " + cleanName
		} else if cleanTitle == "" || cleanTitle == "Go-Share Smart Connect" || cleanTitle == "Go-Share LAN Portal" {
			header = "Go-Share is ready"
		}
	}

	step1URL := cleanPortal
	if step1URL == "" {
		step1URL = cleanQRURL
	}

	lines := []string{
		ui.Bold(header),
		ui.Muted("Two quick steps to start sharing files privately."),
		ui.Rule(46),
		"",
		ui.Bold("Step 1" + sep + "Computer"),
		"  " + ui.Bold(step1URL),
	}
	if cleanMDNS != "" && cleanMDNS != step1URL {
		inlineAlt := "or run: go-share open  (alt: " + cleanMDNS + ")"
		// SideBySideQR adds 2-col left padding; keep total rendered width <= 78 cols.
		if 2+2+termui.VisibleWidth(inlineAlt) <= 78 {
			lines = append(lines, "  "+ui.Muted(inlineAlt))
		} else {
			lines = append(lines,
				"  "+ui.Muted("or run: go-share open"),
				"  "+ui.Muted("alt: "+cleanMDNS),
			)
		}
	} else {
		lines = append(lines, "  "+ui.Muted("or run: go-share open"))
	}

	lines = append(lines,
		"",
		ui.Bold("Step 2"+sep+"Phone"),
		"  Scan this QR code with your phone camera",
		"  "+ui.Bold(cleanQRURL),
		"",
		label("Privacy", formatConsumerPrivacySummary(ui, sep, step1URL, d)),
	)

	actions := "go-share status" + sep + "go-share send <file>" + sep + "Ctrl+C to stop"
	if d.Detached || d.PID > 0 {
		actions = "go-share open" + sep + "go-share send <file>" + sep + "go-share stop"
	}
	lines = append(lines, label("Actions", ui.Muted(actions)))
	if !verbose {
		lines = append(lines, label("New here?", ui.Muted("go-share guide"+sep+"Details: go-share qr --verbose")))
	} else {
		lines = appendVerboseConnectionLines(lines, ui, label, sep, cleanPortal, cleanMDNS, cleanLocal, cleanTrust, cleanName, cleanNodeID, d)
	}
	return lines
}

func formatConsumerPrivacySummary(ui *termui.Renderer, sep, primaryURL string, d nodeRuntimeDetails) string {
	tlsMode := strings.ToLower(strings.TrimSpace(d.TLSMode))
	isPlainHTTP := tlsMode == "off" || (tlsMode == "" && strings.HasPrefix(strings.ToLower(primaryURL), "http://"))

	wanMode := strings.ToLower(strings.TrimSpace(d.WANMode))
	scope := "Private Wi-Fi only"
	if wanMode != "" && wanMode != "off" {
		scope = "Remote access (" + termui.Sanitize(d.WANMode) + ")"
	}

	if isPlainHTTP {
		summary := scope + sep + "Unencrypted HTTP"
		if d.CompatLocalSend {
			summary += sep + "LocalSend enabled"
		}
		return summary + "  " + ui.BadgeWarn("[LOCAL HTTP]")
	}

	summary := scope + sep + "Encrypted"
	if wanMode != "" && wanMode != "off" {
		summary = "Encrypted" + sep + scope
	}
	if d.CompatLocalSend {
		summary += sep + "LocalSend enabled"
	}
	// Never claim [VERIFIED] unless local OS trust is actually verified or custom CA is configured.
	if d.CATrusted || tlsMode == "custom" {
		summary += "  " + ui.BadgeSignal("[VERIFIED]")
	}
	return summary
}

func appendVerboseConnectionLines(
	lines []string,
	ui *termui.Renderer,
	label func(k, v string) string,
	sep string,
	cleanPortal, cleanMDNS, cleanLocal, cleanTrust, cleanName, cleanNodeID string,
	d nodeRuntimeDetails,
) []string {
	lines = append(lines, "", ui.Rule(46), ui.Bold("Technical Details"))
	if cleanPortal != "" {
		lines = append(lines, label("Portal", cleanPortal))
	}
	if cleanMDNS != "" {
		lines = append(lines, label("mDNS", cleanMDNS))
	}
	if cleanLocal != "" {
		lines = append(lines, label("Local", cleanLocal))
	}
	if cleanTrust != "" {
		lines = append(lines, label("Trust CA", cleanTrust))
	}
	if d.TLSMode != "" || d.PQCProfile != "" {
		tlsMode := strings.ToLower(strings.TrimSpace(termui.Sanitize(d.TLSMode)))
		if tlsMode == "off" {
			lines = append(lines, label("Security", "Plain HTTP (TLS off)  "+ui.BadgeWarn("[LOCAL HTTP]")))
		} else {
			if tlsMode == "" {
				tlsMode = "auto"
			}
			tlsDesc := "TLS 1.3" + sep + tlsMode
			if cleanPQC := termui.Sanitize(d.PQCProfile); cleanPQC != "" {
				tlsDesc += sep + cleanPQC
			}
			if d.CATrusted || tlsMode == "custom" {
				tlsDesc += "  " + ui.BadgeSignal("[VERIFIED]")
			}
			lines = append(lines, label("Security", tlsDesc))
		}
	}
	if d.CASHA256 != "" {
		lines = append(lines, label("CA SHA256", termui.Sanitize(tlsutil.FormatShortFingerprint(d.CASHA256))))
	}
	if cleanName != "" {
		nodeVal := cleanName
		if cleanNodeID != "" {
			nodeVal = fmt.Sprintf("%s (%s)", cleanName, cleanNodeID)
		}
		lines = append(lines, label("Node", nodeVal))
	}
	if d.WANMode != "" || d.CompatLocalSend {
		var modeParts []string
		switch strings.ToLower(strings.TrimSpace(d.WANMode)) {
		case "", "off":
			modeParts = append(modeParts, "Pure LAN (--wan=off)")
		default:
			modeParts = append(modeParts, fmt.Sprintf("WAN (%s)", termui.Sanitize(d.WANMode)))
		}
		if d.CompatLocalSend {
			modeParts = append(modeParts, "LocalSend bridge")
		}
		lines = append(lines, label("Mode", strings.Join(modeParts, sep)))
	}
	if d.LogFile != "" {
		logVal := "go-share logs -f"
		if d.PID > 0 {
			logVal = fmt.Sprintf("go-share logs -f  (pid %d)", d.PID)
		}
		lines = append(lines, label("Logs", logVal))
	} else if d.PID > 0 {
		lines = append(lines, label("PID", fmt.Sprintf("%d", d.PID)))
	}
	if cleanCfg := termui.Sanitize(d.ConfigPath); cleanCfg != "" {
		lines = append(lines, label("Config", cleanCfg))
	}
	return lines
}
