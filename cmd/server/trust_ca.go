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
	"go-share/internal/crypto"
	"go-share/internal/tlsutil"
)

// newHTTPRedirectHandler serves plain-HTTP /trust onboarding and /ca.crt downloads without
// triggering a browser TLS warning, while permanently redirecting all other traffic to HTTPS.
func newHTTPRedirectHandler(httpsPort, nodeName string, caCertPEM []byte, certInfo *tlsutil.CertInfo) http.Handler {
	return newDynamicHTTPRedirectHandler(httpsPort, nodeName, func() ([]byte, *tlsutil.CertInfo) {
		return caCertPEM, certInfo
	}, nil)
}

// newDynamicHTTPRedirectHandler dynamically reads the active Mesh Root CA and CertInfo on every
// request so hot-swapping credentials (mesh join / root rotation) updates /trust & /ca.crt live.
func newDynamicHTTPRedirectHandler(httpsPort, nodeName string, getCA func() ([]byte, *tlsutil.CertInfo), onExported func()) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caPEM, certInfo := getCA()
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","redirect_to_https":true}`))
			return
		case "/ca.crt":
			if onExported != nil && len(caPEM) > 0 {
				onExported()
			}
			tlsutil.WriteCACertResponse(w, caPEM)
			return
		case "/ca.mobileconfig":
			if onExported != nil && len(caPEM) > 0 {
				onExported()
			}
			tlsutil.WriteMobileConfigResponse(w, nodeName, caPEM, certInfo)
			return
		case "/trust":
			host := sanitizeRedirectHost(r.Host)
			httpsURL := buildHTTPSURL(host, httpsPort, "/")
			tlsutil.WriteTrustOnboardingResponse(w, nodeName, httpsURL, certInfo)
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
	return tlsutil.RenderTrustOnboardingHTML(nodeName, httpsURL, info)
}

func runTLS(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "Usage: go-share tls <enable|rotate-root> [--config PATH] ...")
		return errors.New("expected subcommand `enable` or `rotate-root`")
	}
	switch args[0] {
	case "enable":
		return runTLSEnable(args[1:], out, errOut)
	case "rotate-root":
		return runTLSRotateRoot(args[1:], out, errOut)
	default:
		fmt.Fprintln(errOut, "Usage: go-share tls <enable|rotate-root> [--config PATH] ...")
		return fmt.Errorf("unknown tls subcommand %q (expected `enable` or `rotate-root`)", args[0])
	}
}

func runTLSRotateRoot(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("tls rotate-root", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var configPath string
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resolved := resolveExistingConfigPath(configPath)
	certsDir := "./data/certs"
	allowCGNAT := false
	nodeID := ""
	if resolved != "" {
		if cfg, err := config.Load(resolved); err == nil {
			if cfg.TLSCertsDir != "" {
				certsDir = cfg.TLSCertsDir
			}
			allowCGNAT = cfg.TLSAllowCGNAT
			if cfg.SigningKeyPath != "" {
				if signer, sErr := crypto.LoadOrCreateMLDSASigner(cfg.SigningKeyPath, crypto.SignMLDSA87); sErr == nil {
					nodeID = signer.KeyID()
				}
			}
		}
	}
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   certsDir,
		NodeID:     nodeID,
		AllowCGNAT: allowCGNAT,
	})
	if err != nil {
		return fmt.Errorf("load TLS manager in %s: %w", certsDir, err)
	}
	res, err := mgr.RotateRootCA("", tlsutil.DefaultCrossCertValidFor)
	if err != nil {
		return fmt.Errorf("rotate Root CA: %w", err)
	}
	fmt.Fprintf(out, "Rotated Go-Share Mesh Root CA in %s:\n", certsDir)
	fmt.Fprintf(out, "  Old SHA-256:    %s\n", res.OldFingerprintSHA256)
	fmt.Fprintf(out, "  New SHA-256:    %s\n", res.NewFingerprintSHA256)
	fmt.Fprintf(out, "  Verify (OS):    %s\n", res.NewFingerprintShort)
	if res.HasTransitionCross {
		fmt.Fprintln(out, "  Transition:     90-day CrossCert(CA_next by old_CA) active — existing phones remain trusted with zero downtime.")
	} else if res.UpgradedFromV1 {
		fmt.Fprintln(out, "  Upgrade:        Migrated legacy v1 Root CA to v2 3-tier Name-Constrained Mesh PKI.")
		fmt.Fprintln(out, "\nNext steps:")
		fmt.Fprintln(out, "  1. Trust the new v2 Root CA locally:  go-share trust-ca")
		fmt.Fprintln(out, "  2. Restart your browser and server:   go-share restart")
		fmt.Fprintln(out, "  3. Trust /ca.crt once on phones via:  http://<lan-ip>:8080/trust")
		return nil
	}
	fmt.Fprintln(out, "\nNext step: restart Go-Share (`go-share restart`) if running in background, or call POST /api/v1/mesh/pki/rotate-root for live zero-downtime rotation.")
	return nil
}

func runTLSEnable(args []string, out, errOut io.Writer) error {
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
	if err := fs.Parse(args); err != nil {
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
		configPath  string
		caPath      string
		remoteURL   string
		systemStore bool
		printOnly   bool
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&caPath, "ca", "", "Explicit path to a ca.crt PEM file")
	fs.StringVar(&remoteURL, "url", "", "Download Root CA from a remote node's /ca.crt URL (e.g. http://192.168.0.105:8080/ca.crt)")
	fs.BoolVar(&systemStore, "system", false, "On macOS, install machine-wide into /Library/Keychains/System.keychain (requires sudo) instead of user login.keychain-db")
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
	fmt.Fprintf(out, "  Verify (OS): %s\n", tlsutil.FormatShortFingerprint(fp256))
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
		if macOSCertAlreadyTrusted(fp256, systemStore, runMacOSSecurityCmd) {
			fmt.Fprintln(out, "\n✓ Root CA already trusted")
			printFirefoxEnterpriseRootsNote(out)
			return nil
		}
		homeDir, hErr := os.UserHomeDir()
		if hErr != nil && !systemStore {
			return fmt.Errorf("resolve user home directory for macOS login keychain: %w", hErr)
		}
		cmdName, cmdArgs, targetDesc := macOSTrustCommand(caPath, homeDir, systemStore)
		cmd := exec.Command(cmdName, cmdArgs...)
		cmd.Stdout = out
		cmd.Stderr = errOut
		if err := cmd.Run(); err != nil {
			return fmt.Errorf("macOS keychain install failed: %w", err)
		}
		fmt.Fprintf(out, "\nInstalled Go-Share Root CA into %s.\n", targetDesc)
		printFirefoxEnterpriseRootsNote(out)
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
	printFirefoxEnterpriseRootsNote(out)
	return nil
	}
}

func runMacOSSecurityCmd(args ...string) ([]byte, error) {
	return exec.Command("security", args...).CombinedOutput()
}

func macOSCertAlreadyTrusted(fp256 string, systemStore bool, runSecurity func(args ...string) ([]byte, error)) bool {
	want := strings.ToUpper(strings.TrimSpace(fp256))
	if want == "" || runSecurity == nil {
		return false
	}
	args := []string{"find-certificate", "-a", "-Z"}
	if systemStore {
		args = append(args, "/Library/Keychains/System.keychain")
	}
	out, err := runSecurity(args...)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(out), "\n") {
		trimmed := strings.TrimSpace(line)
		const prefix = "SHA-256 hash:"
		if strings.HasPrefix(trimmed, prefix) {
			got := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(trimmed, prefix)))
			if got == want {
				return true
			}
		}
	}
	return false
}

func macOSTrustCommand(caPath, homeDir string, systemStore bool) (cmdName string, cmdArgs []string, targetDesc string) {
	if systemStore {
		return "sudo",
			[]string{"security", "add-trusted-cert", "-d", "-r", "trustRoot", "-k", "/Library/Keychains/System.keychain", caPath},
			"macOS System Keychain (/Library/Keychains/System.keychain)"
	}
	loginKeychain := filepath.Join(homeDir, "Library", "Keychains", "login.keychain-db")
	return "security",
		[]string{"add-trusted-cert", "-r", "trustRoot", "-k", loginKeychain, caPath},
		fmt.Sprintf("macOS login keychain (%s; no sudo required)", loginKeychain)
}

func printFirefoxEnterpriseRootsNote(w io.Writer) {
	fmt.Fprintln(w, "Note for Firefox users: open about:config and set security.enterprise_roots.enabled = true so Firefox trusts your OS Root CA store.")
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
