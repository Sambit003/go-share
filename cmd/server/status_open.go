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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go-share/internal/config"
	"go-share/internal/mesh"
)

func runStatus(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("status", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
		timeout    time.Duration
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.DurationVar(&timeout, "timeout", 3*time.Second, "HTTP probe timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	targetURL, cfgUsed := resolveLocalServerURL(baseURL, configPath)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	var caPEM []byte
	if cfgUsed != "" {
		if cfg, err := config.Load(cfgUsed); err == nil && cfg.TLSCertsDir != "" {
			caPEM, _ = os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt"))
		}
	}

	info, err := fetchNodeSelf(ctx, targetURL, caPEM, timeout)
	if err != nil {
		fmt.Fprintf(out, "Go-Share Status: OFFLINE (%s)\n", targetURL)
		if cfgUsed != "" {
			fmt.Fprintf(out, "Config:          %s\n", cfgUsed)
		}
		return fmt.Errorf("server unreachable at %s: %w", targetURL, err)
	}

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
		fmt.Fprintf(out, "Endpoint:        %s\n", targetURL)
	}
	if cfgUsed != "" {
		fmt.Fprintf(out, "Config:          %s\n", cfgUsed)
	}
	_, _, _, pidFile, cfgLogFile := resolveDaemonPaths(configPath)
	if st, pErr := readDaemonState(pidFile); pErr == nil && processAlive(st.PID) {
		fmt.Fprintf(out, "PID:             %d\n", st.PID)
		if st.LogFile != "" {
			fmt.Fprintf(out, "Log File:        %s\n", st.LogFile)
		}
	} else if cfgLogFile != "" {
		fmt.Fprintf(out, "Log File:        %s\n", cfgLogFile)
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
	port := "8080"
	if resolvedCfg != "" {
		if cfg, err := config.Load(resolvedCfg); err == nil {
			if cfg.TLSMode == "auto" || cfg.TLSMode == "custom" {
				scheme = "https"
			}
			if p, ok := parsePortUint16(cfg.HTTPAddr); ok {
				port = fmt.Sprintf("%d", p)
			}
		}
	}
	return fmt.Sprintf("%s://127.0.0.1:%s", scheme, port), resolvedCfg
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
