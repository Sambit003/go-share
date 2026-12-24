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

func checkCATrust(cfg config.Config, add func(name string, status DoctorStatus, msg string)) {
	if cfg.TLSMode != tlsutil.ModeAuto {
		return
	}
	caPath := filepath.Join(cfg.TLSCertsDir, "ca.crt")
	pemBytes, err := os.ReadFile(caPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			add("ca_trust", StatusWarn, fmt.Sprintf("local Root CA not generated yet (%s); start go-share or run `go-share trust-ca`", caPath))
			return
		}
		add("ca_trust", StatusWarn, fmt.Sprintf("could not read local Root CA %s: %v", caPath, err))
		return
	}
	block, _ := pem.Decode(pemBytes)
	if block == nil || block.Type != "CERTIFICATE" {
		add("ca_trust", StatusWarn, fmt.Sprintf("invalid PEM certificate at %s", caPath))
		return
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		add("ca_trust", StatusWarn, fmt.Sprintf("parse local Root CA %s: %v", caPath, err))
		return
	}
	sum := sha256.Sum256(cert.Raw)
	fp256 := hex.EncodeToString(sum[:])

	trusted, detail, remediation := isLocalCATrustedByOS(caPath, cert, fp256)
	if trusted {
		add("ca_trust", StatusOK, fmt.Sprintf("local Root CA trusted by OS (%s, sha256:%s)", detail, fp256[:12]))
		return
	}
	if remediation == "" {
		remediation = "run `go-share trust-ca`"
	}
	msg := fmt.Sprintf("local Root CA is not trusted in OS store (sha256:%s); %s", fp256[:12], remediation)
	if detail != "" {
		msg = fmt.Sprintf("local Root CA is not trusted (%s, sha256:%s); %s", detail, fp256[:12], remediation)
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
		add("mdns_advertise", StatusOK, "mDNS disabled by configuration (MDNS_ENABLED=false)")
		return
	}
	if strings.EqualFold(strings.TrimSpace(cfg.BindMode), "loopback") || isLoopbackHTTPAddr(cfg.HTTPAddr) {
		add("mdns_advertise", StatusOK, "mDNS skipped because server is bound to loopback")
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), 700*time.Millisecond)
	defer cancel()
	peers, err := mdnsBrowseFn(ctx, mdns.DefaultServiceType, 500*time.Millisecond)
	if err != nil {
		hint := "ensure UDP 5353 multicast is permitted on your LAN interface"
		if runtime.GOOS == "darwin" {
			hint = "check System Settings -> Privacy & Security -> Local Network and macOS Firewall"
		}
		add("mdns_advertise", StatusWarn, fmt.Sprintf("mDNS probe failed (%v); %s", err, hint))
		return
	}

	if matched, ok := findSelfMDNSPeer(peers, cfg.MDNSHostname, cfg.NodeName); ok {
		add("mdns_advertise", StatusOK, fmt.Sprintf("discovered local _goshare._tcp instance %q (%v)", matched.InstanceName, matched.Addrs))
		return
	}

	hint := "start `go-share serve` if not running, or verify UDP 5353 multicast is open on your LAN interface"
	if runtime.GOOS == "darwin" {
		hint = "start `go-share serve` if not running; on macOS Sequoia+, check System Settings -> Privacy & Security -> Local Network and Firewall"
	}
	add("mdns_advertise", StatusWarn, fmt.Sprintf("local node %q was not discovered via _goshare._tcp within 500ms (%s)", cfg.MDNSHostname, hint))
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
		return StatusWarn, fmt.Sprintf("could not query macOS Application Firewall state: %v", globalErr)
	}
	lowerGlobal := strings.ToLower(globalStateOut)
	if strings.Contains(lowerGlobal, "disabled") || strings.Contains(lowerGlobal, "state = 0") {
		return StatusOK, "macOS Application Firewall is disabled"
	}
	if appErr != nil {
		return StatusWarn, fmt.Sprintf("macOS Application Firewall is enabled (could not inspect app state: %v); ensure allowed with: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add %q && sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp %q", appErr, exePath, exePath)
	}
	lowerApp := strings.ToLower(appBlockedOut)
	if strings.Contains(lowerApp, "is permitted") || (strings.Contains(lowerApp, "permitted") && !strings.Contains(lowerApp, "blocked")) {
		return StatusOK, fmt.Sprintf("macOS Application Firewall permits incoming connections for %s", exePath)
	}
	return StatusWarn, fmt.Sprintf("macOS Application Firewall may block incoming connections for %s; allow with: sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add %q && sudo /usr/libexec/ApplicationFirewall/socketfilterfw --unblockapp %q", exePath, exePath, exePath)
}
