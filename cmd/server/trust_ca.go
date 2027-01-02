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
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
)

// httpRedirectOptions configures the plain-HTTP listener used alongside HTTPS for
// /trust onboarding, /ca.* downloads, and optional --quick Zero-CA Quick Drop routes.
type httpRedirectOptions struct {
	HTTPSPort     string
	NodeName      string
	GetCA         func() ([]byte, *tlsutil.CertInfo)
	GetMDNSURL    func() string
	OnExported    func()
	QuickActive   func() bool
	QuickDropPath func() string
	QuickHandler  http.Handler
}

// isQuickPlainHTTPPath reports whether path must be served directly over plain HTTP
// without a 308 redirect to HTTPS when --quick mode is active.
func isQuickPlainHTTPPath(p string) bool {
	if p == "/quick" || p == "/quick.txt" || p == "/logo.svg" || p == "/icon.svg" || p == "/manifest.webmanifest" {
		return true
	}
	return strings.HasPrefix(p, "/api/v1/quick/") || strings.HasPrefix(p, "/_next/")
}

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
	return newHTTPRedirectHandlerWithOptions(httpRedirectOptions{
		HTTPSPort:  httpsPort,
		NodeName:   nodeName,
		GetCA:      getCA,
		OnExported: onExported,
	})
}

func newHTTPRedirectHandlerWithOptions(opts httpRedirectOptions) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		quickActive := opts.QuickActive != nil && opts.QuickActive()
		if quickActive && opts.QuickHandler != nil && isQuickPlainHTTPPath(r.URL.Path) {
			opts.QuickHandler.ServeHTTP(w, r)
			return
		}

		var (
			caPEM    []byte
			certInfo *tlsutil.CertInfo
		)
		if opts.GetCA != nil {
			caPEM, certInfo = opts.GetCA()
		}
		switch r.URL.Path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok","redirect_to_https":true}`))
			return
		case "/ca.crt":
			if opts.OnExported != nil && len(caPEM) > 0 {
				opts.OnExported()
			}
			tlsutil.WriteCACertResponse(w, caPEM)
			return
		case "/ca.der":
			if opts.OnExported != nil && len(caPEM) > 0 {
				opts.OnExported()
			}
			tlsutil.WriteCADERResponse(w, caPEM)
			return
		case "/ca.mobileconfig":
			if opts.OnExported != nil && len(caPEM) > 0 {
				opts.OnExported()
			}
			tlsutil.WriteMobileConfigResponse(w, opts.NodeName, caPEM, certInfo)
			return
		case "/trust":
			host := sanitizeRedirectHost(r.Host)
			httpsURL := buildHTTPSURL(host, opts.HTTPSPort, "/")
			trustURL := buildHTTPURL(r.Host, host, "/trust")
			quickDropURL := ""
			if quickActive && opts.QuickDropPath != nil {
				quickDropURL = opts.QuickDropPath()
			}
			mdnsURL := ""
			if opts.GetMDNSURL != nil {
				mdnsURL = opts.GetMDNSURL()
			}
			tlsutil.WriteTrustOnboardingResponseWithOptions(w, r, tlsutil.TrustOnboardingOptions{
				NodeName:     opts.NodeName,
				HTTPSURL:     httpsURL,
				MDNSURL:      mdnsURL,
				TrustURL:     trustURL,
				QuickDropURL: quickDropURL,
				UserAgent:    r.UserAgent(),
				Next:         r.URL.Query().Get("next"),
				CertInfo:     certInfo,
			})
			return
		}

		host := sanitizeRedirectHost(r.Host)
		target := buildHTTPSURL(host, opts.HTTPSPort, sanitizeRedirectRequestURI(r.URL.RequestURI()))
		http.Redirect(w, r, target, http.StatusPermanentRedirect)
	})
}

func buildHTTPURL(rawHostPort, sanitizedHost, path string) string {
	targetHost := sanitizedHost
	if _, port, err := net.SplitHostPort(strings.TrimSpace(rawHostPort)); err == nil && port != "" && port != "80" {
		targetHost = net.JoinHostPort(sanitizedHost, port)
	} else if strings.Contains(sanitizedHost, ":") {
		targetHost = "[" + sanitizedHost + "]"
	}
	if path == "" {
		path = "/"
	}
	return "http://" + targetHost + path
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
		printTLSUsage(errOut)
		return errors.New("expected subcommand `enable` or `rotate-root`")
	}
	switch args[0] {
	case "enable":
		return runTLSEnable(args[1:], out, errOut)
	case "rotate-root":
		return runTLSRotateRoot(args[1:], out, errOut)
	case "help", "-h", "--help":
		printTLSUsage(out)
		return nil
	default:
		printTLSUsage(errOut)
		return fmt.Errorf("unknown tls subcommand %q (expected `enable` or `rotate-root`)", args[0])
	}
}

func printTLSUsage(w io.Writer) {
	ui := termui.New(w)
	ui.Header("HTTPS & Security", "Manage private HTTPS and renew your local security key")
	fmt.Fprintln(w)
	ui.KV([]termui.KVRow{
		{Key: "go-share tls enable", Value: "Turn on private HTTPS for this device [--config PATH] [--https-addr :8443]"},
		{Key: "go-share tls rotate-root", Value: "Renew this device's security key with zero downtime [--config PATH] [--overlay] [--verbose]"},
	})
}

func runTLSRotateRoot(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("tls rotate-root", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		configPath string
		overlay    bool
		verbose    bool
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.BoolVar(&overlay, "overlay", false, "Allow remote overlay network addresses in the renewed security certificate")
	fs.BoolVar(&verbose, "verbose", false, "Show technical certificate fingerprints and PKI details")
	if err := fs.Parse(args); err != nil {
		return err
	}
	resolved := resolveExistingConfigPath(configPath)
	certsDir := "./data/certs"
	allowCGNAT := false
	allowOverlay := overlay
	var overlayDomains []string
	nodeID := ""
	if resolved != "" {
		if cfg, err := config.Load(resolved); err == nil {
			if cfg.TLSCertsDir != "" {
				certsDir = cfg.TLSCertsDir
			}
			allowCGNAT = cfg.TLSAllowCGNAT
			if cfg.EffectiveOverlayEnabled() {
				allowOverlay = true
			}
			overlayDomains = cfg.TLSOverlayDomains
			if cfg.SigningKeyPath != "" {
				if signer, sErr := crypto.LoadOrCreateMLDSASigner(cfg.SigningKeyPath, crypto.SignMLDSA87); sErr == nil {
					nodeID = signer.KeyID()
				}
			}
		}
	}
	if allowOverlay {
		allowCGNAT = true
	}
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:       certsDir,
		NodeID:         nodeID,
		AllowCGNAT:     allowCGNAT,
		AllowOverlay:   allowOverlay,
		OverlayDomains: overlayDomains,
	})
	if err != nil {
		return fmt.Errorf("load TLS manager in %s: %w", certsDir, err)
	}
	res, err := mgr.RotateRootCA("", tlsutil.DefaultCrossCertValidFor)
	if err != nil {
		return fmt.Errorf("rotate Root CA: %w", err)
	}
	ui := termui.New(out)
	if verbose {
		ui.Header("Root CA Rotated", certsDir)
		fmt.Fprintf(out, "  %s Rotated Go-Share Mesh Root CA\n\n", ui.SignalBold("✓"))
	} else {
		ui.Header("Security Key Renewed", certsDir)
		fmt.Fprintf(out, "  %s Security key renewed\n\n", ui.SignalBold("✓"))
	}

	var rows []termui.KVRow
	if verbose {
		rows = append(rows,
			termui.KVRow{Key: "Old SHA-256:", Value: res.OldFingerprintSHA256, Tone: termui.TokenZinc},
			termui.KVRow{Key: "New SHA-256:", Value: res.NewFingerprintSHA256},
			termui.KVRow{Key: "Verify (OS):", Value: res.NewFingerprintShort, Bold: true},
		)
	} else {
		rows = append(rows, termui.KVRow{Key: "Safety code:", Value: res.NewFingerprintShort, Bold: true})
	}
	if allowOverlay {
		overlayVal := "enabled (remote overlay addresses allowed)"
		if verbose {
			overlayVal = "enabled (100.64.0.0/10 + .internal/.ts.net Name Constraints)"
		}
		rows = append(rows, termui.KVRow{
			Key:   "WAN Overlay:",
			Value: overlayVal,
			Tone:  termui.TokenSignal,
		})
	}
	if res.HasTransitionCross {
		transVal := "Existing phones stay connected automatically for 90 days."
		if verbose {
			transVal = "90-day CrossCert(CA_next by old_CA) active — existing phones remain trusted with zero downtime."
		}
		rows = append(rows, termui.KVRow{
			Key:   "Transition:",
			Value: transVal,
			Tone:  termui.TokenSignal,
		})
	} else if res.UpgradedFromV1 {
		upVal := "Upgraded to the latest local security certificate format."
		if verbose {
			upVal = "Migrated legacy v1 Root CA to v2 3-tier Name-Constrained Mesh PKI."
		}
		rows = append(rows, termui.KVRow{
			Key:   "Upgrade:",
			Value: upVal,
			Tone:  termui.TokenAmber,
		})
	}
	ui.KV(rows)

	if !res.HasTransitionCross && res.UpgradedFromV1 {
		fmt.Fprintf(out, "\n  %s\n", ui.Bold("Next steps"))
		fmt.Fprintf(out, "  %s Trust the new certificate locally: %s\n", ui.Muted("1."), ui.Bold("go-share trust-ca"))
		fmt.Fprintf(out, "  %s Restart your browser and server:   %s\n", ui.Muted("2."), ui.Bold("go-share restart"))
		fmt.Fprintf(out, "  %s Re-trust once on phones via:       %s\n", ui.Muted("3."), ui.Muted("http://<lan-ip>:8080/trust"))
		return nil
	}
	fmt.Fprintln(out)
	if verbose {
		ui.Hint("restart Go-Share (`go-share restart`) if running in background, or call POST /api/v1/mesh/pki/rotate-root for live zero-downtime rotation.")
	} else {
		ui.Hint("run `go-share restart` if Go-Share is running in the background (add --verbose for full certificate details).")
	}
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

	ui := termui.New(out)
	ui.Header("TLS Enabled", resolved)
	fmt.Fprintf(out, "  %s Enabled enforced HTTPS-first LAN TLS\n\n", ui.SignalBold("✓"))
	ui.KV([]termui.KVRow{
		{Key: "TLS_MODE", Value: "auto (Hybrid PQC TLS 1.3)", Tone: termui.TokenSignal},
		{Key: "HTTP_ADDR", Value: fmt.Sprintf("%s (HTTPS)", httpsAddr), Bold: true},
		{Key: "HTTP_REDIRECT_ADDR", Value: fmt.Sprintf("%s (redirects to HTTPS; serves /trust & /ca.crt)", redirectAddr)},
		{Key: "TLS_CERTS_DIR", Value: certsDir, Tone: termui.TokenZinc},
	})
	fmt.Fprintf(out, "\n  %s\n", ui.Bold("Next steps"))
	fmt.Fprintf(out, "  %s Trust the Root CA locally:  %s\n", ui.Muted("1."), ui.Bold(fmt.Sprintf("go-share trust-ca --config %q", resolved)))
	fmt.Fprintf(out, "  %s Restart Go-Share:           %s\n", ui.Muted("2."), ui.Bold("go-share serve"))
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
		verbose     bool
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&caPath, "ca", "", "Explicit path to a ca.crt PEM file")
	fs.StringVar(&remoteURL, "url", "", "Download Root CA from a remote node's /ca.crt URL (e.g. http://192.168.0.105:8080/ca.crt)")
	fs.BoolVar(&systemStore, "system", false, "On macOS, install machine-wide into /Library/Keychains/System.keychain (requires sudo) instead of user login.keychain-db")
	fs.BoolVar(&printOnly, "print-only", false, "Only print CA fingerprint and OS install command without modifying trust store")
	fs.BoolVar(&verbose, "verbose", false, "Show full SHA-256 / SHA-384 hashes and certificate path")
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
		tempFile, err = writeTempCAFile(certPEM)
		if err != nil {
			return err
		}
		defer os.Remove(tempFile)
		caPath = tempFile
	default:
		resolvedCfg := resolveExistingConfigPath(configPath)
		certsDir := "./data/certs"
		usedLocalProbe := false

		if resolvedCfg != "" {
			cfg, lErr := config.Load(resolvedCfg)
			if lErr != nil {
				if isPermissionError(lErr) {
					if probed, pErr := fetchRemoteCA(localCAProbeURL); pErr == nil {
						tempFile, err = writeTempCAFile(probed)
						if err != nil {
							return err
						}
						defer os.Remove(tempFile)
						certPEM = probed
						caPath = tempFile
						usedLocalProbe = true
					} else {
						return fmt.Errorf("cannot read configuration %s (%w); start go-share or pass --url %s / --ca PATH", resolvedCfg, lErr, localCAProbeURL)
					}
				} else {
					return fmt.Errorf("load configuration %s: %w", resolvedCfg, lErr)
				}
			} else if cfg.TLSCertsDir != "" {
				certsDir = cfg.TLSCertsDir
			}
		} else if strings.TrimSpace(configPath) == "" {
			if unreadableSys := findUnreadableSystemServiceConfig(runtime.GOOS); unreadableSys != "" {
				if probed, pErr := fetchRemoteCA(localCAProbeURL); pErr == nil {
					tempFile, err = writeTempCAFile(probed)
					if err != nil {
						return err
					}
					defer os.Remove(tempFile)
					certPEM = probed
					caPath = tempFile
					usedLocalProbe = true
				} else {
					return fmt.Errorf("system service configuration %s exists but is unreadable (permission denied) and probing %s failed (%w); run with sudo or pass --url / --ca", unreadableSys, localCAProbeURL, pErr)
				}
			}
		}

		if !usedLocalProbe {
			caPath = filepath.Join(certsDir, "ca.crt")
			if _, statErr := os.Stat(caPath); statErr != nil {
				if isPermissionError(statErr) {
					if probed, pErr := fetchRemoteCA(localCAProbeURL); pErr == nil {
						tempFile, err = writeTempCAFile(probed)
						if err != nil {
							return err
						}
						defer os.Remove(tempFile)
						certPEM = probed
						caPath = tempFile
						usedLocalProbe = true
					} else {
						return fmt.Errorf("cannot access local Root CA %s (%w); pass --url %s or run with sufficient permissions", caPath, statErr, localCAProbeURL)
					}
				} else if errors.Is(statErr, os.ErrNotExist) {
					if _, mErr := tlsutil.NewManager(tlsutil.ManagerOptions{CertsDir: certsDir}); mErr != nil {
						return fmt.Errorf("generate local Root CA in %s: %w", certsDir, mErr)
					}
				}
			}
			if !usedLocalProbe {
				certPEM, err = os.ReadFile(caPath)
				if err != nil {
					if isPermissionError(err) {
						if probed, pErr := fetchRemoteCA(localCAProbeURL); pErr == nil {
							tempFile, err = writeTempCAFile(probed)
							if err != nil {
								return err
							}
							defer os.Remove(tempFile)
							certPEM = probed
							caPath = tempFile
						} else {
							return fmt.Errorf("read local Root CA %s (%w); pass --url %s or run with sufficient permissions", caPath, err, localCAProbeURL)
						}
					} else {
						return fmt.Errorf("read local Root CA %s: %w", caPath, err)
					}
				}
			}
		}
	}

	// Normalize caPath to an absolute path before invoking external trust-store binaries
	// (`security`, `certutil`, `cp`) so relative or leading-dash paths cannot be parsed as flags.
	absCAPath, err := filepath.Abs(caPath)
	if err != nil {
		return fmt.Errorf("resolve CA certificate path %s: %w", caPath, err)
	}
	caPath = absCAPath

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

	ui := termui.New(out)
	ui.Header("Browser Trust", "Installs Go-Share's private certificate so browsers open without warnings.")
	fmt.Fprintln(out)
	trustRows := []termui.KVRow{
		{Key: "Device", Value: cert.Subject.CommonName, Bold: true},
		{Key: "Expires", Value: cert.NotAfter.UTC().Format("2006-01-02")},
		{Key: "Check code", Value: tlsutil.FormatShortFingerprint(fp256), Bold: true},
	}
	if verbose || printOnly {
		trustRows = append(trustRows, termui.KVRow{Key: "SHA-256", Value: fp256})
	}
	if verbose {
		trustRows = append(trustRows,
			termui.KVRow{Key: "SHA-384", Value: fp384, Tone: termui.TokenZinc},
			termui.KVRow{Key: "Cert Path", Value: caPath, Tone: termui.TokenZinc},
		)
	}
	ui.KV(trustRows)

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
		fmt.Fprintf(out, "\n  %s Done! Your browser will now trust Go-Share privately.\n", ui.SignalBold("✓"))
		ui.Hint("restart your browser if it's already open.")
		return nil
	case "darwin":
		if macOSCertAlreadyTrusted(caPath, fp256, cert.Subject.CommonName, systemStore, runMacOSSecurityCmd) {
			fmt.Fprintf(out, "\n  %s\n", ui.SignalBold("✓ Root CA already trusted — your browser is all set."))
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
		fmt.Fprintf(out, "\n  %s Done! Trusted in %s.\n", ui.SignalBold("✓"), targetDesc)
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
		fmt.Fprintf(out, "\n  %s Done! Trusted by this computer (%s).\n", ui.SignalBold("✓"), dst)
		printFirefoxEnterpriseRootsNote(out)
		return nil
	}
}

var localCAProbeURL = "http://127.0.0.1:8080/ca.crt"

func writeTempCAFile(certPEM []byte) (string, error) {
	f, err := os.CreateTemp("", "go-share-ca-*.crt")
	if err != nil {
		return "", err
	}
	name := f.Name()
	if _, err := f.Write(certPEM); err != nil {
		_ = f.Close()
		_ = os.Remove(name)
		return "", err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(name)
		return "", err
	}
	return name, nil
}

func isPermissionError(err error) bool {
	return err != nil && (errors.Is(err, os.ErrPermission) || os.IsPermission(err))
}

func runMacOSSecurityCmd(args ...string) ([]byte, error) {
	return exec.Command("security", args...).CombinedOutput()
}

func macOSCertAlreadyTrusted(caPath, fp256, certCN string, systemStore bool, runSecurity func(args ...string) ([]byte, error)) bool {
	want := strings.ToUpper(strings.TrimSpace(fp256))
	if strings.TrimSpace(caPath) == "" || want == "" || runSecurity == nil {
		return false
	}
	absPath, err := filepath.Abs(caPath)
	if err != nil {
		return false
	}
	// Verify actual trust evaluation (not mere keychain presence, which false-positives
	// on imported-but-untrusted or revoked certificates).
	if _, err := runSecurity("verify-cert", "-c", absPath); err != nil {
		return false
	}
	if !systemStore {
		return true
	}
	// For --system, also verify the cert is present in System.keychain AND trusted in
	// the macOS admin trust domain (`security dump-trust-settings -d`).
	sysOut, err := runSecurity("find-certificate", "-a", "-Z", "/Library/Keychains/System.keychain")
	if err != nil || !macOSKeychainOutputHasHash(string(sysOut), want) {
		return false
	}
	adminOut, err := runSecurity("dump-trust-settings", "-d")
	if err != nil {
		return false
	}
	return macOSAdminTrustSettingsAllows(string(adminOut), certCN)
}

func macOSKeychainOutputHasHash(out, wantUpperFP256 string) bool {
	for _, line := range strings.Split(out, "\n") {
		trimmed := strings.TrimSpace(line)
		const prefix = "SHA-256 hash:"
		if strings.HasPrefix(trimmed, prefix) {
			got := strings.ToUpper(strings.TrimSpace(strings.TrimPrefix(trimmed, prefix)))
			if got == wantUpperFP256 {
				return true
			}
		}
	}
	return false
}

func macOSAdminTrustSettingsAllows(out, certCN string) bool {
	lines := strings.Split(out, "\n")
	wantCN := strings.TrimSpace(certCN)
	inTarget := false
	foundTarget := false
	for _, raw := range lines {
		trimmed := strings.TrimSpace(raw)
		if strings.HasPrefix(trimmed, "Cert ") && strings.Contains(trimmed, ":") {
			parts := strings.SplitN(trimmed, ":", 2)
			name := strings.TrimSpace(parts[1])
			if wantCN == "" || strings.EqualFold(name, wantCN) {
				inTarget = true
				foundTarget = true
			} else {
				inTarget = false
			}
			continue
		}
		if inTarget {
			lower := strings.ToLower(trimmed)
			if strings.Contains(lower, "deny") || strings.Contains(lower, "never trust") {
				return false
			}
		}
	}
	return foundTarget
}

func macOSTrustCommand(caPath, homeDir string, systemStore bool) (cmdName string, cmdArgs []string, targetDesc string) {
	if abs, err := filepath.Abs(caPath); err == nil {
		caPath = abs
	}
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
	termui.New(w).Hint("Using Firefox? Open about:config and turn on security.enterprise_roots.enabled so Firefox uses your system trust list.")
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
