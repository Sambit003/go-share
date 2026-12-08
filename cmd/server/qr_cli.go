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

	"go-share/internal/config"
	"go-share/internal/mesh"
	"go-share/internal/qr"
)

type nodeRuntimeDetails struct {
	Info         *mesh.NodeInfo
	TargetURL    string
	ConfigPath   string
	TLSMode      string
	PQCProfile   string
	CASHA256     string
	RedirectAddr string
	PortalURL    string
	MDNSURL      string
	LocalURL     string
	TrustURL     string
	PID          int
	LogFile      string
}

func runQR(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("qr", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
		wantTrust  bool
		wantMDNS   bool
		styleStr   string
		noColor    bool
		noBanner   bool
		timeout    time.Duration
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.BoolVar(&wantTrust, "trust", false, "Encode the HTTP /trust CA onboarding URL for new devices")
	fs.BoolVar(&wantMDNS, "mdns", false, "Encode the .local mDNS URL instead of the direct LAN IP")
	fs.StringVar(&styleStr, "style", "", "Terminal QR rendering style: compact, large, invert, or ascii (default: compact)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors (falls back to ASCII QR unless --style is set)")
	fs.BoolVar(&noBanner, "no-banner", false, "Suppress the ASCII brand banner above the QR card")
	fs.DurationVar(&timeout, "timeout", 3*time.Second, "HTTP probe timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	style, err := resolveQRStyle(styleStr, noColor, out)
	if err != nil {
		return err
	}

	details, err := inspectRunningNode(baseURL, configPath, timeout)
	if err != nil {
		return fmt.Errorf("could not reach running go-share server (%v); start it with `go-share start` or `go-share serve`", err)
	}

	title, qrURL, err := pickQRTargetURL(details, wantTrust, wantMDNS)
	if err != nil {
		return err
	}

	useColor := !noColor && shouldUseColor(out) && style != qr.TerminalASCII
	printBrandBanner(out, noBanner, noColor)
	return renderConnectionCard(out, title, qrURL, details, style, useColor)
}

func resolveQRStyle(styleStr string, noColor bool, out io.Writer) (qr.TerminalStyle, error) {
	explicit := strings.TrimSpace(styleStr)
	if explicit == "" {
		if noColor || os.Getenv("NO_COLOR") != "" || strings.EqualFold(os.Getenv("TERM"), "dumb") {
			return qr.TerminalASCII, nil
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
			details.TLSMode = string(cfg.TLSMode)
			details.PQCProfile = string(cfg.PQCProfile)
			details.RedirectAddr = cfg.HTTPRedirectAddr
			if cfg.TLSCertsDir != "" {
				caPEM, _ = os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt"))
				details.CASHA256 = loadCAFingerprintSHA256(caPEM)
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
	for _, raw := range urls {
		u := strings.TrimSpace(raw)
		if u == "" {
			continue
		}
		lower := strings.ToLower(u)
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
			if details.PortalURL == "" {
				details.PortalURL = u
			}
			continue
		}
		if details.PortalURL == "" || strings.HasSuffix(strings.ToLower(details.PortalURL), ".local") || strings.Contains(strings.ToLower(details.PortalURL), ".local:") {
			details.PortalURL = u
		}
		_ = lower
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
	if details.PortalURL == "" {
		return "", "", errors.New("no reachable portal URL found")
	}
	return "Go-Share LAN Portal", details.PortalURL, nil
}

func renderConnectionCard(out io.Writer, title, qrURL string, details nodeRuntimeDetails, style qr.TerminalStyle, useColor bool) error {
	sym, err := qr.Encode(qrURL, qr.Low)
	if err != nil {
		return fmt.Errorf("encode QR for %q: %w", qrURL, err)
	}
	qrLines, qrWidth := sym.RenderTerminalLines(qr.TerminalOptions{
		Style:     style,
		QuietZone: 2,
	})

	infoLines := buildConnectionInfoLines(title, qrURL, details, useColor)

	// Prefix every rendered line with two unstyled spaces so column 0 always keeps
	// the default terminal background. Otherwise terminals like Windows Terminal
	// extend column-0 background colors into the left viewport padding on full rows
	// but not on the trailing half-block row (creating an asymmetric notch).
	const leftPad = "  "

	// Side-by-side layout for compact/invert QR styles; stacked for wide large/ascii modes.
	sideBySide := style == qr.TerminalCompact || style == qr.TerminalInvert
	if !sideBySide {
		fmt.Fprintln(out)
		for _, line := range infoLines {
			if line == "" {
				fmt.Fprintln(out)
			} else {
				fmt.Fprintf(out, "%s%s\n", leftPad, line)
			}
		}
		fmt.Fprintln(out)
		for _, ql := range qrLines {
			fmt.Fprintf(out, "%s%s\n", leftPad, ql)
		}
		fmt.Fprintln(out)
		return nil
	}

	fmt.Fprintln(out)
	const gutter = "   "
	totalRows := len(qrLines)
	if len(infoLines) > totalRows {
		totalRows = len(infoLines)
	}
	infoOffset := 0
	if len(qrLines) > len(infoLines) {
		infoOffset = (len(qrLines) - len(infoLines)) / 2
	}
	blankLeft := strings.Repeat(" ", qrWidth)

	for row := 0; row < totalRows; row++ {
		left := blankLeft
		if row < len(qrLines) {
			left = qrLines[row]
		}
		infoIdx := row - infoOffset
		if infoIdx >= 0 && infoIdx < len(infoLines) {
			fmt.Fprintf(out, "%s%s%s%s\n", leftPad, left, gutter, infoLines[infoIdx])
		} else {
			fmt.Fprintf(out, "%s%s\n", leftPad, left)
		}
	}
	fmt.Fprintln(out)
	return nil
}

func buildConnectionInfoLines(title, qrURL string, d nodeRuntimeDetails, useColor bool) []string {
	bold := func(s string) string {
		if !useColor {
			return s
		}
		return "\x1b[1m" + s + "\x1b[0m"
	}
	cyan := func(s string) string {
		if !useColor {
			return s
		}
		return "\x1b[1;36m" + s + "\x1b[0m"
	}
	dim := func(s string) string {
		if !useColor {
			return s
		}
		return "\x1b[2m" + s + "\x1b[0m"
	}
	label := func(k, v string) string {
		return fmt.Sprintf("%s %s", dim(fmt.Sprintf("%-10s", k+":")), v)
	}

	lines := []string{
		bold(title),
		dim("Scan with your phone camera to connect"),
		"",
		label("QR URL", cyan(qrURL)),
	}
	if d.PortalURL != "" && d.PortalURL != qrURL {
		lines = append(lines, label("Portal", d.PortalURL))
	}
	if d.MDNSURL != "" && d.MDNSURL != qrURL {
		lines = append(lines, label("mDNS", d.MDNSURL))
	}
	if d.LocalURL != "" && d.LocalURL != qrURL {
		lines = append(lines, label("Local", d.LocalURL))
	}
	if d.TrustURL != "" && d.TrustURL != qrURL {
		lines = append(lines, label("Trust CA", d.TrustURL))
	}
	if d.TLSMode != "" || d.PQCProfile != "" {
		tlsDesc := d.TLSMode
		if tlsDesc == "" {
			tlsDesc = "auto"
		}
		if d.PQCProfile != "" {
			tlsDesc = fmt.Sprintf("TLS 1.3 (%s · %s)", tlsDesc, d.PQCProfile)
		}
		lines = append(lines, label("Security", tlsDesc))
	}
	if d.CASHA256 != "" {
		shortFP := d.CASHA256
		if len(shortFP) > 24 {
			shortFP = shortFP[:24] + "..."
		}
		lines = append(lines, label("CA SHA256", shortFP))
	}
	if d.Info != nil && d.Info.Name != "" {
		nodeVal := d.Info.Name
		if d.Info.NodeID != "" {
			nodeVal = fmt.Sprintf("%s (%s)", d.Info.Name, d.Info.NodeID)
		}
		lines = append(lines, label("Node", nodeVal))
	}
	if d.PID > 0 {
		lines = append(lines, label("PID", fmt.Sprintf("%d", d.PID)))
	}
	if d.LogFile != "" {
		lines = append(lines, label("Logs", "go-share logs -f"))
	}
	return lines
}
