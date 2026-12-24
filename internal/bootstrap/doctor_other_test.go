//go:build !darwin

package bootstrap

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go-share/internal/tlsutil"
)

func TestCheckUnixCATrustWithoutDNSNameAndUncompiledAnchorWarn(t *testing.T) {
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{CertsDir: t.TempDir()})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	block, _ := pem.Decode(mgr.CACertPEM())
	if block == nil {
		t.Fatal("failed to decode generated CA PEM")
	}
	caCert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatalf("ParseCertificate: %v", err)
	}
	sum := sha256.Sum256(caCert.Raw)
	fp := hex.EncodeToString(sum[:])

	// 1. Compiled in system CertPool -> trusted even though Root CA has zero DNS SANs.
	trustedPool := x509.NewCertPool()
	trustedPool.AddCert(caCert)
	trusted, detail, _ := checkUnixCATrust(caCert, fp, trustedPool, nil)
	if !trusted || detail != "system CA bundle" {
		t.Fatalf("expected Root CA in CertPool to verify cleanly without DNSName, got trusted=%v detail=%q", trusted, detail)
	}

	// 2. Present ONLY in uncompiled anchor dir -> untrusted (StatusWarn) with update-ca-certificates hint.
	anchorDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(anchorDir, "go-share.crt"), mgr.CACertPEM(), 0o644); err != nil {
		t.Fatal(err)
	}
	emptyPool := x509.NewCertPool()
	trusted, detail, remediation := checkUnixCATrust(caCert, fp, emptyPool, []string{anchorDir})
	if trusted {
		t.Fatalf("expected uncompiled anchor-dir-only cert to NOT report trusted (must be WARN), detail=%q", detail)
	}
	if !strings.Contains(remediation, "sudo update-ca-certificates") {
		t.Fatalf("expected remediation mentioning 'sudo update-ca-certificates', got %q", remediation)
	}
}
