package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
)

func startTLSServer(t *testing.T, tlsCfg *tls.Config, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := &http.Server{Handler: h, TLSConfig: tlsCfg}
	errCh := make(chan error, 1)
	go func() {
		if err := srv.ServeTLS(ln, "", ""); err != nil && err != http.ErrServerClosed {
			errCh <- err
		}
	}()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
		select {
		case err := <-errCh:
			t.Errorf("ServeTLS failed: %v", err)
		default:
		}
	})
	return "https://" + ln.Addr().String()
}

func TestManagerHybridPQCTLS13AndCAPersistence(t *testing.T) {
	certsDir := t.TempDir()
	mgr, err := NewManager(ManagerOptions{
		CertsDir:   certsDir,
		Hostnames:  []string{"localhost", "goshare.local"},
		IPs:        []netip.Addr{netip.MustParseAddr("192.168.1.42")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	// Verify private key permissions on POSIX
	if runtime.GOOS != "windows" {
		for _, name := range []string{"ca.key", "server.key"} {
			fi, err := os.Stat(filepath.Join(certsDir, name))
			if err != nil {
				t.Fatalf("stat %s: %v", name, err)
			}
			if fi.Mode().Perm() != 0o600 {
				t.Fatalf("expected 0600 on %s, got %04o", name, fi.Mode().Perm())
			}
		}
	}

	caPEM := mgr.CACertPEM()
	if !strings.Contains(string(caPEM), "BEGIN CERTIFICATE") {
		t.Fatal("expected valid PEM in CACertPEM()")
	}
	info := mgr.Info()
	if len(info.CAFingerprintSHA256) != 64 || len(info.CAFingerprintSHA384) != 96 {
		t.Fatalf("unexpected fingerprint lengths: sha256=%d sha384=%d", len(info.CAFingerprintSHA256), len(info.CAFingerprintSHA384))
	}

	// Spin up real HTTPS server with Manager.TLSConfig() and verify X25519MLKEM768 negotiation!
	srvURL := startTLSServer(t, mgr.TLSConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("pqc-ok"))
	}))

	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		t.Fatal("failed to load Root CA PEM into x509.CertPool")
	}

	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS13,
			},
		},
	}

	resp, err := client.Get(srvURL)
	if err != nil {
		t.Fatalf("verified HTTPS request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "pqc-ok" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, body)
	}
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 {
		t.Fatalf("expected TLS 1.3 connection, got %+v", resp.TLS)
	}
	if resp.TLS.CurveID != tls.X25519MLKEM768 {
		t.Fatalf("expected hybrid PQC CurveID X25519MLKEM768, got %s (%d)", resp.TLS.CurveID, resp.TLS.CurveID)
	}

	// Re-opening Manager on same directory MUST reuse existing Root CA & leaf cert
	mgr2, err := NewManager(ManagerOptions{
		CertsDir:   certsDir,
		Hostnames:  []string{"localhost", "goshare.local"},
		IPs:        []netip.Addr{netip.MustParseAddr("192.168.1.42")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("NewManager reopen: %v", err)
	}
	if mgr2.Info().CAFingerprintSHA256 != info.CAFingerprintSHA256 {
		t.Fatal("expected Root CA to be reused across restarts")
	}

	// Adding a new DHCP LAN IP triggers seamless leaf re-issuance without rotating Root CA
	reissued, err := mgr2.RefreshSANs([]string{"localhost", "goshare.local"}, []netip.Addr{netip.MustParseAddr("10.0.0.77")})
	if err != nil {
		t.Fatalf("RefreshSANs: %v", err)
	}
	if !reissued {
		t.Fatal("expected leaf certificate to be reissued when new LAN IP appears")
	}
	if mgr2.Info().CAFingerprintSHA256 != info.CAFingerprintSHA256 {
		t.Fatal("Root CA must remain unchanged when leaf SANs rotate")
	}

	// Removing stale IPs (e.g. a previously-included bridge/tailnet IP after upgrade) MUST prune them from the leaf SANs.
	reissuedPrune, err := mgr2.RefreshSANs([]string{"localhost", "goshare.local"}, []netip.Addr{
		netip.MustParseAddr("10.0.0.77"),
		netip.MustParseAddr("192.168.64.1"),
		netip.MustParseAddr("fd7a:115c:a1e0::42"),
	})
	if err != nil || !reissuedPrune {
		t.Fatalf("expected reissue when adding bridge/tailnet IPs: reissued=%v err=%v", reissuedPrune, err)
	}
	reissuedClean, err := mgr2.RefreshSANs([]string{"localhost", "goshare.local"}, []netip.Addr{netip.MustParseAddr("10.0.0.77")})
	if err != nil || !reissuedClean {
		t.Fatalf("expected leaf reissue to prune removed SAN IPs: reissued=%v err=%v", reissuedClean, err)
	}
	for _, sanIP := range mgr2.Info().SANIPs {
		if sanIP == "192.168.64.1" || sanIP == "fd7a:115c:a1e0::42" {
			t.Fatalf("stale SAN IP %q was not pruned: %v", sanIP, mgr2.Info().SANIPs)
		}
	}
	if mgr2.Info().CAFingerprintSHA256 != info.CAFingerprintSHA256 {
		t.Fatal("Root CA must remain unchanged when pruning stale leaf SANs")
	}
}

func TestManagerCNSA2StrictMLKEM1024AndAutoRenewal(t *testing.T) {
	certsDir := t.TempDir()
	baseNow := time.Now().UTC()
	curTime := baseNow

	mgr, err := NewManager(ManagerOptions{
		CertsDir:     certsDir,
		Hostnames:    []string{"localhost"},
		PQCProfile:   crypto.ProfileCNSA2,
		LeafValidFor: 60 * 24 * time.Hour,
		RenewBefore:  30 * 24 * time.Hour,
		Now:          func() time.Time { return curTime },
	})
	if err != nil {
		t.Fatalf("NewManager CNSA2: %v", err)
	}

	srvURL := startTLSServer(t, mgr.TLSConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(mgr.CACertPEM())

	// Client advertising SecP384r1MLKEM1024 succeeds and negotiates SecP384r1MLKEM1024
	cnsaClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
			},
		},
	}
	resp, err := cnsaClient.Get(srvURL)
	if err != nil {
		t.Fatalf("CNSA 2.0 HTTPS handshake failed: %v", err)
	}
	_ = resp.Body.Close()
	if resp.TLS.CurveID != tls.SecP384r1MLKEM1024 {
		t.Fatalf("expected SecP384r1MLKEM1024 in cnsa2 mode, got %s", resp.TLS.CurveID)
	}

	// Classical-only client MUST be rejected by strict CNSA 2.0 server
	classicalClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:          pool,
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
			},
		},
	}
	if _, err := classicalClient.Get(srvURL); err == nil {
		t.Fatal("expected strict cnsa2 server to reject classical-only TLS client")
	}

	// Advance clock into renewal window (35 days elapsed on 60-day leaf with 30-day renew window)
	oldNotAfter := mgr.Info().NotAfter
	curTime = baseNow.Add(35 * 24 * time.Hour)
	reissued, err := mgr.RefreshSANs([]string{"localhost"}, nil)
	if err != nil {
		t.Fatalf("RefreshSANs renewal: %v", err)
	}
	if !reissued || !mgr.Info().NotAfter.After(oldNotAfter) {
		t.Fatalf("expected leaf renewal near expiry: reissued=%v old=%v new=%v", reissued, oldNotAfter, mgr.Info().NotAfter)
	}
}

func TestFinding11_WriteAtomicUsesRandomOExclTempAndIgnoresPredictableTmpSymlink(t *testing.T) {
	dir := t.TempDir()
	canary := filepath.Join(dir, "canary.key")
	if err := os.WriteFile(canary, []byte("DO-NOT-CLOBBER"), 0o600); err != nil {
		t.Fatalf("write canary: %v", err)
	}

	dst := filepath.Join(dir, "ca.key")
	predictableTmp := dst + ".tmp"
	if err := os.Symlink(canary, predictableTmp); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("symlink predictable .tmp: %v", err)
	}

	secret := []byte("PRIVATE-CA-KEY-MATERIAL")
	if err := writeAtomic(dst, secret, 0o600); err != nil {
		t.Fatalf("writeAtomic: %v", err)
	}

	gotCanary, err := os.ReadFile(canary)
	if err != nil || string(gotCanary) != "DO-NOT-CLOBBER" {
		t.Fatalf("canary was modified via predictable .tmp symlink: err=%v data=%q", err, gotCanary)
	}
	gotDst, err := os.ReadFile(dst)
	if err != nil || string(gotDst) != string(secret) {
		t.Fatalf("dst mismatch: err=%v data=%q", err, gotDst)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(dst)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on dst, got err=%v mode=%v", err, fi.Mode())
		}
	}
	_ = os.Remove(predictableTmp)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover atomic temp file %s", e.Name())
		}
	}
}
