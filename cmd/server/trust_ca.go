package main

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go-share/internal/bootstrap"
	"go-share/internal/config"
	"go-share/internal/tlsutil"
)

// newHTTPRedirectHandler serves plain-HTTP /trust onboarding and /ca.crt downloads without
// triggering a browser TLS warning, while permanently redirecting all other traffic to HTTPS.
func newHTTPRedirectHandler(httpsPort, nodeName string, caCertPEM []byte, certInfo *tlsutil.CertInfo) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","redirect_to_https":true}`))
			return
		case "/ca.crt":
			if len(caCertPEM) == 0 {
				http.Error(w, "Local Root CA is only available in TLS_MODE=auto", http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.Header().Set("Content-Disposition", `attachment; filename="go-share-ca.crt"`)
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(caCertPEM)
			return
		case "/trust":
			host := sanitizeRedirectHost(r.Host)
			httpsURL := buildHTTPSURL(host, httpsPort, "/")
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("X-Frame-Options", "DENY")
			w.Header().Set("Referrer-Policy", "no-referrer")
			w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, renderTrustOnboardingHTML(nodeName, httpsURL, certInfo))
			return
		}

		host := sanitizeRedirectHost(r.Host)
		target := buildHTTPSURL(host, httpsPort, sanitizeRedirectRequestURI(r.URL.RequestURI()))
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

func stripPort(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(h, "[]")
	}
	return strings.Trim(hostport, "[]")
}

// sanitizeRedirectHost validates an untrusted HTTP Host header into a clean hostname or IP literal,
// falling back to "localhost" to block Host-header open redirects and link injection on /trust.
func sanitizeRedirectHost(rawHostPort string) string {
	h := strings.TrimSpace(stripPort(strings.TrimSpace(rawHostPort)))
	if h == "" || len(h) > 253 {
		return "localhost"
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.String()
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '.' {
			return "localhost"
		}
	}
	if strings.HasPrefix(h, ".") || strings.HasPrefix(h, "-") {
		return "localhost"
	}
	return h
}

func sanitizeRedirectRequestURI(reqURI string) string {
	if reqURI == "" || reqURI[0] != '/' {
		return "/"
	}
	// Collapse leading "//evil.com" protocol-relative paths to "/"
	trimmed := strings.TrimLeft(reqURI, "/")
	if strings.ContainsAny(reqURI, "\r\n\\") {
		return "/"
	}
	return "/" + trimmed
}

func buildHTTPSURL(host, httpsPort, reqURI string) string {
	targetHost := host
	if httpsPort != "" && httpsPort != "443" {
		targetHost = net.JoinHostPort(host, httpsPort)
	} else if strings.Contains(host, ":") {
		targetHost = "[" + host + "]"
	}
	if reqURI == "" {
		reqURI = "/"
	}
	return "https://" + targetHost + reqURI
}

func renderTrustOnboardingHTML(nodeName, httpsURL string, info *tlsutil.CertInfo) string {
	if strings.TrimSpace(nodeName) == "" {
		nodeName = "Go-Share"
	}
	sha256FP := "auto-managed"
	sha384FP := ""
	if info != nil {
		if info.CAFingerprintSHA256 != "" {
			sha256FP = info.CAFingerprintSHA256
		}
		sha384FP = info.CAFingerprintSHA384
	}
	escName := html.EscapeString(nodeName)
	escHTTPS := html.EscapeString(httpsURL)
	escSHA256 := html.EscapeString(sha256FP)
	escSHA384 := html.EscapeString(sha384FP)

	var sha384Row string
	if escSHA384 != "" {
		sha384Row = fmt.Sprintf(`<div class="row"><span>CA SHA-384</span><code>%s…%s</code></div>`, escSHA384[:min(16, len(escSHA384))], escSHA384[max(0, len(escSHA384)-12):])
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Trust %s — Go-Share HTTPS</title>
<style>
  :root{color-scheme:light dark;--bg:#fcfcfc;--fg:#09090b;--card:#fff;--muted:#71717a;--bd:#e4e4e7;--btn-bg:#09090b;--btn-fg:#fafafa}
  @media(prefers-color-scheme:dark){:root{--bg:#09090b;--fg:#fafafa;--card:#101012;--muted:#a1a1aa;--bd:#27272a;--btn-bg:#fafafa;--btn-fg:#09090b}}
  *{box-sizing:border-box}
  body{margin:0;min-height:100svh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:14px/1.55 system-ui,-apple-system,sans-serif;padding:24px}
  .wrap{width:100%%;max-width:440px}
  .brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px;margin-bottom:20px;letter-spacing:-.02em}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:24px}
  h1{margin:0 0 6px;font-size:20px;letter-spacing:-.03em}
  p{margin:0 0 16px;color:var(--muted);font-size:13px}
  .btn{display:flex;align-items:center;justify-content:center;width:100%%;padding:11px 16px;border-radius:8px;text-decoration:none;font-weight:500;font-size:14px;margin-bottom:10px}
  .primary{background:var(--btn-bg);color:var(--btn-fg)}
  .outline{border:1px solid var(--bd);color:var(--fg);background:transparent}
  .meta{border-top:1px solid var(--bd);border-bottom:1px solid var(--bd);margin:18px 0;padding:10px 0;font-size:12px}
  .row{display:flex;justify-content:space-between;gap:12px;padding:4px 0}
  .row span{color:var(--muted)}
  code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;word-break:break-all}
  ol{margin:12px 0 0;padding-left:18px;color:var(--muted);font-size:12px}
  li{margin:6px 0}
  strong{color:var(--fg)}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">
    <svg width="24" height="24" viewBox="0 0 32 32" fill="none"><rect width="32" height="32" rx="8" fill="currentColor"/><path d="M11.5 11.5H20.5V20.5" stroke="var(--bg)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M20.5 11.5L11.5 20.5" stroke="var(--bg)" stroke-width="2.5" stroke-linecap="round"/><circle cx="11.5" cy="20.5" r="2" fill="var(--bg)"/></svg>
    <span>Go-Share</span>
  </div>
  <div class="card">
    <h1>Trust %s on HTTPS</h1>
    <p>Install this node's local Root CA once for padlock-trusted Hybrid Post-Quantum TLS 1.3 (and camera QR / clipboard APIs on mobile).</p>
    <a class="btn primary" href="/ca.crt">1. Download Root CA (go-share-ca.crt)</a>
    <a class="btn outline" href="%s">2. Open HTTPS Portal &rarr;</a>
    <div class="meta">
      <div class="row"><span>CA SHA-256</span><code>%s</code></div>
      %s
    </div>
    <ol>
      <li><strong>iPhone / iPad:</strong> Tap Download &rarr; Settings &rarr; Profile Downloaded &rarr; Install &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; enable full trust.</li>
      <li><strong>Android:</strong> Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate.</li>
      <li><strong>Windows / Linux / macOS:</strong> Run <code>go-share trust-ca</code> in a terminal.</li>
    </ol>
  </div>
</div>
</body>
</html>`, escName, escName, escHTTPS, escSHA256, sha384Row)
}

func runTLS(args []string, out, errOut io.Writer) error {
	if len(args) == 0 || args[0] != "enable" {
		fmt.Fprintln(errOut, "Usage: go-share tls enable [--config PATH] [--https-addr :8443] [--redirect-addr :8080]")
		return errors.New("expected subcommand `enable`")
	}
	fs := flag.NewFlagSet("tls enable", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		configPath   string
		httpsAddr    string
		redirectAddr string
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&httpsAddr, "https-addr", ":8443", "HTTPS listen address")
	fs.StringVar(&redirectAddr, "redirect-addr", ":8080", "Plain HTTP redirect & /trust onboarding address")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	resolved := resolveExistingConfigPath(configPath)
	if resolved == "" {
		return errors.New("no configuration file found; run `go-share init` first or pass --config")
	}
	certsDir, err := bootstrap.UpgradeConfigToHTTPS(resolved, httpsAddr, redirectAddr)
	if err != nil {
		return err
	}

	// Ensure Root CA exists immediately so the user can run `go-share trust-ca` right away.
	if _, err := tlsutil.NewManager(tlsutil.ManagerOptions{CertsDir: certsDir}); err != nil {
		return fmt.Errorf("provision local Root CA: %w", err)
	}

	fmt.Fprintf(out, "Enabled enforced HTTPS-first LAN TLS in %s:\n", resolved)
	fmt.Fprintf(out, "  TLS_MODE:           auto (Hybrid PQC TLS 1.3)\n")
	fmt.Fprintf(out, "  HTTP_ADDR:          %s (HTTPS)\n", httpsAddr)
	fmt.Fprintf(out, "  HTTP_REDIRECT_ADDR: %s (redirects to HTTPS; serves /trust & /ca.crt)\n", redirectAddr)
	fmt.Fprintf(out, "  TLS_CERTS_DIR:      %s\n", certsDir)
	fmt.Fprintf(out, "\nNext steps:\n")
	fmt.Fprintf(out, "  1. Trust the Root CA locally:  go-share trust-ca --config %q\n", resolved)
	fmt.Fprintf(out, "  2. Restart Go-Share:           go-share serve\n")
	return nil
}

func runTrustCA(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("trust-ca", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		configPath string
		caPath     string
		remoteURL  string
		printOnly  bool
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&caPath, "ca", "", "Explicit path to a ca.crt PEM file")
	fs.StringVar(&remoteURL, "url", "", "Download Root CA from a remote node's /ca.crt URL (e.g. http://192.168.0.105:8080/ca.crt)")
	fs.BoolVar(&printOnly, "print-only", false, "Only print CA fingerprint and OS install command without modifying trust store")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var certPEM []byte
	var err error
	tempFile := ""

	switch {
	case strings.TrimSpace(caPath) != "":
		certPEM, err = os.ReadFile(caPath)
		if err != nil {
			return fmt.Errorf("read CA certificate %s: %w", caPath, err)
		}
	case strings.TrimSpace(remoteURL) != "":
		target := strings.TrimRight(strings.TrimSpace(remoteURL), "/")
		if !strings.HasSuffix(target, "/ca.crt") {
			target += "/ca.crt"
		}
		certPEM, err = fetchRemoteCA(target)
		if err != nil {
			return err
		}
		f, fErr := os.CreateTemp("", "go-share-ca-*.crt")
		if fErr != nil {
			return fErr
		}
		tempFile = f.Name()
		defer os.Remove(tempFile)
		if _, err := f.Write(certPEM); err != nil {
			_ = f.Close()
			return err
		}
		_ = f.Close()
		caPath = tempFile
	default:
		resolvedCfg := resolveExistingConfigPath(configPath)
		certsDir := "./data/certs"
		if resolvedCfg != "" {
			if cfg, lErr := config.Load(resolvedCfg); lErr == nil && cfg.TLSCertsDir != "" {
				certsDir = cfg.TLSCertsDir
			}
		}
		caPath = filepath.Join(certsDir, "ca.crt")
		if _, statErr := os.Stat(caPath); errors.Is(statErr, os.ErrNotExist) {
			if _, mErr := tlsutil.NewManager(tlsutil.ManagerOptions{CertsDir: certsDir}); mErr != nil {
				return fmt.Errorf("generate local Root CA in %s: %w", certsDir, mErr)
			}
		}
		certPEM, err = os.ReadFile(caPath)
		if err != nil {
			return fmt.Errorf("read local Root CA %s: %w", caPath, err)
		}
	}

	block, _ := pem.Decode(certPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("invalid PEM certificate data")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return fmt.Errorf("parse X.509 certificate: %w", err)
	}
	sum256 := sha256.Sum256(cert.Raw)
	sum384 := sha512.Sum384(cert.Raw)
	fp256 := hex.EncodeToString(sum256[:])
	fp384 := hex.EncodeToString(sum384[:])

	fmt.Fprintf(out, "Go-Share Local Root CA\n")
	fmt.Fprintf(out, "  Subject:    %s\n", cert.Subject.CommonName)
	fmt.Fprintf(out, "  Expires:    %s\n", cert.NotAfter.UTC().Format(time.RFC3339))
	fmt.Fprintf(out, "  SHA-256:    %s\n", fp256)
	fmt.Fprintf(out, "  SHA-384:    %s\n", fp384)
	fmt.Fprintf(out, "  Cert Path:  %s\n", caPath)

	if printOnly {
		return nil
	}

	switch runtime.GOOS {
	case "windows":
		cmd := exec.Command("certutil", "-addstore", "-user", "Root", caPath)
		cmd.Stdout = out
		cmd.Stderr = errOut
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("certutil install failed: %w", err)
		}
		fmt.Fprintln(out, "\nInstalled Go-Share Root CA into Windows Current User Trusted Root store (restart browser to apply).")
		return nil
	case "darwin":
		cmd := exec.Command("sudo", "security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", caPath)
		cmd.Stdout = out
		cmd.Stderr = errOut
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("macOS keychain install failed: %w", err)
		}
		fmt.Fprintln(out, "\nInstalled Go-Share Root CA into macOS System Keychain.")
		return nil
	default:
		dst := fmt.Sprintf("/usr/local/share/ca-certificates/go-share-%s.crt", fp256[:12])
		cpCmd := exec.Command("sudo", "cp", "--", caPath, dst)
		cpCmd.Stdout = out
		cpCmd.Stderr = errOut
		if err := cpCmd.Run(); err != nil {
			return fmt.Errorf("linux CA copy failed (manual command: sudo cp -- %q %q && sudo update-ca-certificates): %w", caPath, dst, err)
		}
		updCmd := exec.Command("sudo", "update-ca-certificates")
		updCmd.Stdout = out
		updCmd.Stderr = errOut
		if err := updCmd.Run(); err != nil {
			return fmt.Errorf("linux update-ca-certificates failed: %w", err)
		}
		fmt.Fprintf(out, "\nInstalled Go-Share Root CA into %s and updated system certificates.\n", dst)
		return nil
	}
}

func fetchRemoteCA(targetURL string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	client := &http.Client{
		Timeout:   5 * time.Second,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, targetURL, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", targetURL, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: HTTP %d", targetURL, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 128<<10))
}
