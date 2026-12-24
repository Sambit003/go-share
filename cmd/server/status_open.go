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
	"net/url"
	"os/exec"
	"runtime"
	"strings"
	"time"

	"go-share/internal/config"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/qr"
)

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

	details, err := inspectRunningNode(baseURL, configPath, timeout)
	if err != nil {
		fmt.Fprintf(out, "Go-Share Status: OFFLINE (%s)\n", details.TargetURL)
		if details.ConfigPath != "" {
			fmt.Fprintf(out, "Config:          %s\n", details.ConfigPath)
		}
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
	fmt.Fprintf(out, "Go-Share Status: RUNNING\n")
	fmt.Fprintf(out, "Node:            %s (%s/%s)\n", info.Name, info.OS, info.Arch)
	fmt.Fprintf(out, "Version:         %s\n", info.Version)
	fmt.Fprintf(out, "Node ID:         %s\n", info.NodeID)
	if info.Hostname != "" {
		fmt.Fprintf(out, "mDNS Hostname:   %s\n", info.Hostname)
	}
	if len(info.URLs) > 0 {
		fmt.Fprintf(out, "Reachable URLs:  %s\n", strings.Join(info.URLs, ", "))
	} else {
		fmt.Fprintf(out, "Endpoint:        %s\n", details.TargetURL)
	}
	if details.TrustURL != "" {
		fmt.Fprintf(out, "Trust / CA URL:  %s\n", details.TrustURL)
	}
	if details.TLSMode != "" || details.PQCProfile != "" {
		tlsSummary := details.TLSMode
		if tlsSummary == "" {
			tlsSummary = "auto"
		}
		if details.PQCProfile != "" {
			tlsSummary = fmt.Sprintf("%s (PQC: %s)", tlsSummary, details.PQCProfile)
		}
		fmt.Fprintf(out, "TLS / PQC:       %s\n", tlsSummary)
	}
	if details.CASHA256 != "" {
		fmt.Fprintf(out, "CA SHA-256:      %s\n", details.CASHA256)
	}
	if details.ConfigPath != "" {
		fmt.Fprintf(out, "Config:          %s\n", details.ConfigPath)
	}
	if details.PID > 0 {
		fmt.Fprintf(out, "PID:             %d\n", details.PID)
	}
	if details.LogFile != "" {
		fmt.Fprintf(out, "Log File:        %s\n", details.LogFile)
	}

	if showQR {
		title, qrURL, qrErr := pickQRTargetURL(details, wantTrust, wantMDNS)
		if qrErr != nil {
			return qrErr
		}
		useColor := !noColor && shouldUseColor(out) && style != qr.TerminalASCII
		return renderConnectionCard(out, title, qrURL, details, style, useColor)
	}
	return nil
}

func runOpen(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("open", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}

	targetURL, _ := resolveLocalServerURL(baseURL, configPath)
	if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
		return errors.New("url must start with http:// or https://")
	}
	fmt.Fprintf(out, "Opening %s ...\n", targetURL)
	return openBrowser(targetURL)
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

func fetchNodeSelf(ctx context.Context, baseURL string, caPEM []byte, timeout time.Duration) (*mesh.NodeInfo, error) {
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
	client := &http.Client{
		Timeout:   timeout,
		Transport: tr,
	}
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
