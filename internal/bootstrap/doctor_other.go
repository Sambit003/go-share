//go:build !darwin

package bootstrap

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

var linuxCAAnchorDirs = []string{
	"/usr/local/share/ca-certificates",
	"/etc/pki/ca-trust/source/anchors",
}

func isLocalCATrustedByOS(_ string, cert *x509.Certificate, fp256 string) (bool, string, string) {
	if runtime.GOOS == "windows" {
		for _, args := range [][]string{{"-user", "-store", "Root"}, {"-store", "Root"}} {
			if out, err := exec.Command("certutil", args...).CombinedOutput(); err == nil {
				norm := strings.ToLower(strings.ReplaceAll(string(out), " ", ""))
				if strings.Contains(norm, strings.ToLower(fp256)) {
					return true, "Windows Trusted Root store", ""
				}
			}
		}
		return false, "not found in Windows Root store", ""
	}

	return checkUnixCATrust(cert, fp256, nil, linuxCAAnchorDirs)
}

func checkUnixCATrust(cert *x509.Certificate, fp256 string, roots *x509.CertPool, anchorDirs []string) (bool, string, string) {
	// Linux / BSD: verify Root CA against the compiled system CA bundle without
	// DNSName (Root CAs do not carry DNS SANs like "localhost").
	if cert != nil {
		if _, err := cert.Verify(x509.VerifyOptions{
			Roots:     roots,
			KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
		}); err == nil {
			return true, "system CA bundle", ""
		}
	}
	for _, dir := range anchorDirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			raw, rErr := os.ReadFile(filepath.Join(dir, entry.Name()))
			if rErr != nil {
				continue
			}
			block, _ := pem.Decode(raw)
			if block == nil || block.Type != "CERTIFICATE" {
				continue
			}
			sum := sha256.Sum256(block.Bytes)
			if strings.EqualFold(hex.EncodeToString(sum[:]), fp256) {
				return false, "found in " + dir + " but not compiled into system CA bundle", "run sudo update-ca-certificates"
			}
		}
	}
	return false, "not found in system trust store", ""
}

func checkPlatformFirewall(_ func(name string, status DoctorStatus, msg string)) {
	// macOS Application Firewall check is only applicable on darwin.
}
