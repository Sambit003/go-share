package bootstrap

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go-share/internal/config"
	"go-share/internal/discovery/mdns"
	"go-share/internal/tlsutil"
)

// mdnsBrowseFn is injectable for fast deterministic unit tests.
var mdnsBrowseFn = func(ctx context.Context, serviceType string, timeout time.Duration) ([]mdns.DiscoveredPeer, error) {
	return mdns.Browse(ctx, serviceType, timeout)
}

func addDoctorPlatformChecks(cfg config.Config, add func(name string, status DoctorStatus, msg string)) {
	checkCATrust(cfg, add)
	checkPlatformFirewall(add)
	checkMDNSAdvertise(cfg, add)
}

// IsLocalCATrusted reports whether the local Root CA at certsDir/ca.crt is
// currently verified as trusted by the host operating system's trust store.
func IsLocalCATrusted(certsDir string) bool {
	if strings.TrimSpace(certsDir) == "" {
		return false
	}
	caPath := filepath.Join(certsDir, "ca.crt")
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		return false
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	sum := sha256.Sum256(cert.Raw)
	fp256 := hex.EncodeToString(sum[:])
	trusted, _, _ := isLocalCATrustedByOS(caPath, cert, fp256)
	return trusted
}

func checkCATrust(cfg config.Config, add func(name string, status DoctorStatus, msg string)) {
	if cfg.TLSMode != tlsutil.ModeAuto {
		return
	}
	caPath := filepath.Join(cfg.TLSCertsDir, "ca.crt")
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			add("ca_trust", StatusWarn, fmt.Sprintf("No local trust certificate yet (%s) — start Go-Share once or run `go-share trust-ca`", caPath))
			return
		}
		add("ca_trust", StatusWarn, fmt.Sprintf("Could not read local trust certificate %s: %v", caPath, err))
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		add("ca_trust", StatusWarn, fmt.Sprintf("Invalid certificate file at %s", caPath))
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		add("ca_trust", StatusWarn, fmt.Sprintf("Could not parse local trust certificate %s: %v", caPath, err))
		return
	}
	sum := sha256.Sum256(cert.Raw)
	fp256 := hex.EncodeToString(sum[:])

	trusted, detail, remediation := isLocalCATrustedByOS(caPath, cert, fp256)
	if trusted {
		add("ca_trust", StatusOK, fmt.Sprintf("Trusted by this computer — no browser warnings (%s, sha256:%s)", detail, fp256[:12]))
		return
	}
	if remediation == "" {
		remediation = "run `go-share trust-ca`"
	}
	msg := fmt.Sprintf("Your browser will show a warning until you trust Go-Share once — %s (sha256:%s)", remediation, fp256[:12])
	if detail != "" && strings.Contains(detail, "not compiled") {
		msg = fmt.Sprintf("Certificate saved, just needs activation (%s) — %s (sha256:%s)", detail, remediation, fp256[:12])
	}
	add("ca_trust", StatusWarn, msg)
}

func isLoopbackHTTPAddr(httpAddr string) bool {
	host := strings.TrimSpace(httpAddr)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(host), "[]"), "."))
	if host == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

func checkMDNSAdvertise(cfg config.Config, add func(name string, status DoctorStatus, msg string)) {
	if !cfg.MDNSEnabled {
		add("mdns_advertise", StatusOK, "Turned off in settings (devices can still connect by IP)")
		return
	}
	if strings.EqualFold(strings.TrimSpace(cfg.BindMode), "loopback") || isLoopbackHTTPAddr(cfg.HTTPAddr) {
		add("mdns_advertise", StatusOK, "This computer only (local-only mode)")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	peers, err := mdnsBrowseFn(ctx, mdns.DefaultServiceType, 500*time.Millisecond)
	if err != nil {
		hint := "check that your Wi-Fi allows local network discovery (UDP 5353)"
		if runtime.GOOS == "darwin" {
			hint = "check System Settings -> Privacy & Security -> Local Network and macOS Firewall"
		}
		add("mdns_advertise", StatusWarn, fmt.Sprintf("Nearby device lookup didn't respond (%v); %s", err, hint))
		return
	}

	if matched, ok := findSelfMDNSPeer(peers, cfg.MDNSHostname, cfg.NodeName); ok {
		add("mdns_advertise", StatusOK, fmt.Sprintf("Visible to nearby devices on your Wi-Fi as %q (%v)", matched.InstanceName, matched.Addrs))
		return
	}

	hint := "start Go-Share with `go-share`, or check that your Wi-Fi allows local network discovery"
	if runtime.GOOS == "darwin" {
		hint = "start Go-Share with `go-share`; on macOS Sequoia+, check System Settings -> Privacy & Security -> Local Network and Firewall"
	}
	add("mdns_advertise", StatusWarn, fmt.Sprintf("Not spotted on your Wi-Fi yet (%s)", hint))
}

func findSelfMDNSPeer(peers []mdns.DiscoveredPeer, mdnsHostname, nodeName string) (mdns.DiscoveredPeer, bool) {
	wantHost := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(mdnsHostname), "."), ".local"))
	wantName := strings.ToLower(strings.TrimSpace(nodeName))
	for _, p := range peers {
		if !hasNonLoopbackAddr(p.Addrs) {
			continue
		}
		pHost := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(strings.TrimSpace(p.Hostname), "."), ".local"))
		pNodeName := strings.ToLower(strings.TrimSpace(p.TXT["node_name"]))
		if (wantHost != "" && pHost == wantHost) || (wantName != "" && pNodeName == wantName) {
			return p, true
		}
	}
	return mdns.DiscoveredPeer{}, false
}

func hasNonLoopbackAddr(addrs []netip.Addr) bool {
	for _, addr := range addrs {
		addr = addr.Unmap()
		if addr.IsValid() && !addr.IsLoopback() && !addr.IsUnspecified() {
			return true
		}
	}
	return false
}

// parseMacOSSecurityHashes reports whether `security find-certificate -a -Z` output
// contains the given SHA-256 hex fingerprint (case-insensitive).
func parseMacOSSecurityHashes(output, fp256 string) bool {
	want := strings.ToUpper(strings.TrimSpace(fp256))
	if want == "" {
		return false
	}
	for _, line := range strings.Split(output, "\n") {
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

// verifyMacOSCATrust checks actual macOS trust evaluation via `security verify-cert -c <absPath>`
// rather than mere presence in a keychain (which false-positives on untrusted/revoked certs).
func verifyMacOSCATrust(caPath string, runSecurity func(args ...string) ([]byte, error)) (bool, string) {
	if strings.TrimSpace(caPath) == "" || runSecurity == nil {
		return false, "not verified in macOS Keychain"
	}
	absPath, err := filepath.Abs(caPath)
	if err != nil {
		return false, "could not resolve CA certificate path"
	}
	if _, err := runSecurity("verify-cert", "-c", absPath); err != nil {
		return false, "not trusted in macOS Keychain"
	}
	return true, "macOS Keychain (verified)"
}

// evaluateSocketFilterFW parses output from `socketfilterfw --getglobalstate` and
// `socketfilterfw --getappblocked <exe>` into a DoctorCheck status and message.
func evaluateSocketFilterFW(exePath, globalStateOut, appBlockedOut string, globalErr, appErr error) (DoctorStatus, string) {
	if globalErr != nil {
		return StatusWarn, fmt.Sprintf("Could not check macOS Firewall state: %v", globalErr)
	}
	lowerGlobal := strings.ToLower(globalStateOut)
	if strings.Contains(lowerGlobal, "disabled") || strings.Contains(lowerGlobal, "state = 0") {
		return StatusOK, "macOS Firewall is off (devices can connect freely)"
	}
	if appErr != nil {
		return StatusWarn, fmt.Sprintf("macOS Firewall is on (could not inspect app rule: %v) — allow it with: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add %q && sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp %q", appErr, exePath, exePath)
	}
	lowerApp := strings.ToLower(appBlockedOut)
	if strings.Contains(lowerApp, "is permitted") || (strings.Contains(lowerApp, "permitted") && !strings.Contains(lowerApp, "blocked")) {
		return StatusOK, fmt.Sprintf("macOS Firewall allows Go-Share (%s)", exePath)
	}
	return StatusWarn, fmt.Sprintf("macOS Firewall may block phones from connecting — allow it with: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add %q && sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp %q", exePath, exePath)
}
