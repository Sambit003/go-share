package tlsutil

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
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
	"strings"
	"time"
)

const (
	// DefaultRootCAValidFor is the 10-year lifetime of a Mesh Root CA (CA1 / CA2).
	DefaultRootCAValidFor = 10 * 365 * 24 * time.Hour

	// DefaultSubCAValidFor is the rolling 30-day lifetime of a per-node Name-Constrained Sub-CA.
	DefaultSubCAValidFor = 30 * 24 * time.Hour

	// DefaultSubCARenewBefore triggers silent Sub-CA renewal when <= 15 days remain.
	DefaultSubCARenewBefore = 15 * 24 * time.Hour

	// DefaultCrossCertValidFor is the rolling 90-day lifetime of a Standby/Bridge CrossCert.
	DefaultCrossCertValidFor = 90 * 24 * time.Hour

	// DefaultCrossCertRenewBefore triggers CrossCert refresh when <= 30 days remain.
	DefaultCrossCertRenewBefore = 30 * 24 * time.Hour

	// DefaultLeafValidFor is the 30-day lifetime of an auto-regenerated TLS server leaf cert.
	DefaultLeafValidFor = 30 * 24 * time.Hour

	// DefaultLeafRenewBefore triggers leaf renewal when <= 7 days remain.
	DefaultLeafRenewBefore = 7 * 24 * time.Hour

	// ClockSkewBackdate backdates NotBefore by 48 hours to absorb RTC drift on laptops/SBCs.
	ClockSkewBackdate = 48 * time.Hour

	// MaxSubCAValidFor clamps externally requested Sub-CA TTLs to 30 days.
	MaxSubCAValidFor = 30 * 24 * time.Hour

	// MaxCrossCertValidFor clamps externally requested CrossCert TTLs to 90 days.
	MaxCrossCertValidFor = 90 * 24 * time.Hour
)

// LANPermittedDNSDomains returns the RFC 5280 PermittedDNSDomains allowlist for LAN Name Constraints.
// In Go's crypto/x509, "local" permits "local" and "*.local"; "localhost" permits "localhost" and "*.localhost".
func LANPermittedDNSDomains() []string {
	return []string{"local", "localhost"}
}

// allowedOverlayBaseSuffixes enumerates private / special-use / overlay DNS roots that may be
// permitted under --wan=overlay. Arbitrary public ICANN TLDs (e.g., .com, .org, .net, .io)
// are strictly excluded so overlay Name Constraints can never sign public internet domains.
var allowedOverlayBaseSuffixes = []string{
	"local",
	"localhost",
	"internal", // RFC 9476 private-use TLD
	"ts.net",   // Tailscale MagicDNS
	"home.arpa",
	"lan",
	"localdomain",
	"home",
	"corp",
	"intranet",
	"private",
	"tailnet",
	"headscale",
	"netbird",
	"selfhosted",
	"mesh",
	"wg",
}

func isAllowedOverlaySuffix(suffix string) bool {
	if !isValidRFC1035DNSName(suffix) {
		return false
	}
	for _, base := range allowedOverlayBaseSuffixes {
		if suffix == base || strings.HasSuffix(suffix, "."+base) {
			return true
		}
	}
	return false
}

// OverlayPermittedDNSDomains returns the RFC 5280 PermittedDNSDomains allowlist for --wan=overlay
// mode: ["local", "localhost", "internal", "ts.net"] plus any validated non-public extra overlay
// suffixes. Arbitrary public domains such as "example.com" or "evil.com" are always rejected.
func OverlayPermittedDNSDomains(extra []string) []string {
	out := []string{"local", "localhost", "internal", "ts.net"}
	seen := map[string]struct{}{
		"local":     {},
		"localhost": {},
		"internal":  {},
		"ts.net":    {},
	}
	for _, raw := range extra {
		s := strings.ToLower(strings.Trim(strings.TrimSpace(raw), "."))
		if s == "" || !isAllowedOverlaySuffix(s) {
			continue
		}
		if _, ok := seen[s]; !ok {
			seen[s] = struct{}{}
			out = append(out, s)
		}
	}
	return out
}

// IsPermittedOverlayDNS reports whether name is a valid RFC 1035 LDH hostname permitted under
// --wan=overlay DNS Name Constraints (OverlayPermittedDNSDomains(extra)). Arbitrary public
// domains like "example.com" or "evil.com" always return false, even if passed in extra.
func IsPermittedOverlayDNS(name string, extra []string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
	if !isValidRFC1035DNSName(h) {
		return false
	}
	for _, d := range OverlayPermittedDNSDomains(extra) {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

// certCoversCGNAT reports whether cert's PermittedIPRanges cover the full 100.64.0.0/10 block.
func certCoversCGNAT(cert *x509.Certificate) bool {
	if cert == nil || len(cert.PermittedIPRanges) == 0 {
		return true
	}
	first := net.IPv4(100, 64, 0, 0)
	last := net.IPv4(100, 127, 255, 255)
	for _, ipNet := range cert.PermittedIPRanges {
		if ipNet != nil && ipNet.Contains(first) && ipNet.Contains(last) {
			return true
		}
	}
	return false
}

// certLacksOverlayConstraints reports whether a Name-Constrained CA certificate is missing
// RFC 6598 CGNAT (100.64.0.0/10) or any required overlay DNS suffix (.internal, .ts.net, or extra).
func certLacksOverlayConstraints(cert *x509.Certificate, extra []string) bool {
	if cert == nil {
		return false
	}
	if len(cert.PermittedIPRanges) > 0 && !certCoversCGNAT(cert) {
		return true
	}
	if len(cert.PermittedDNSDomains) > 0 {
		for _, want := range OverlayPermittedDNSDomains(extra) {
			covered := false
			for _, constraint := range cert.PermittedDNSDomains {
				c := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(constraint), "."))
				if c == "" {
					continue
				}
				if want == c || strings.HasSuffix(want, "."+c) {
					covered = true
					break
				}
			}
			if !covered {
				return true
			}
		}
	}
	return false
}

// LANPermittedIPRanges returns the RFC 5280 PermittedIPRanges allowlist for LAN Name Constraints.
// RFC 6598 ISP CGNAT (100.64.0.0/10) is excluded by default to prevent shared cellular/hostel NAT
// exposure, and is included only when allowCGNAT is explicitly opted in (e.g. Tailscale VPNs).
func LANPermittedIPRanges(allowCGNAT bool) []*net.IPNet {
	cidrs := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"169.254.0.0/16",
		"127.0.0.0/8",
		"::1/128",
		"fc00::/7",
		"fe80::/10",
	}
	if allowCGNAT {
		cidrs = append(cidrs, "100.64.0.0/10")
	}
	out := make([]*net.IPNet, 0, len(cidrs))
	for _, raw := range cidrs {
		_, ipNet, err := net.ParseCIDR(raw)
		if err == nil {
			out = append(out, ipNet)
		}
	}
	return out
}

// IsPermittedLANDNS reports whether host is a valid RFC 1035 LDH hostname satisfying the LAN
// DNS Name Constraints ("local", "*.local", "localhost", "*.localhost"). Rejecting underscores
// and non-LDH characters prevents BoringSSL/Chrome and Apple SecTrust from rejecting leaf SANs.
func IsPermittedLANDNS(host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !isValidRFC1035DNSName(h) {
		return false
	}
	if h == "localhost" || strings.HasSuffix(h, ".localhost") {
		return true
	}
	if h == "local" || strings.HasSuffix(h, ".local") {
		return true
	}
	return false
}

// isValidRFC1035DNSName verifies each label obeys RFC 1035/1123 LDH rules ([a-z0-9-], no underscores).
func isValidRFC1035DNSName(host string) bool {
	if len(host) == 0 || len(host) > 253 {
		return false
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-') {
				return false
			}
		}
	}
	return true
}

// IsPermittedLANIP reports whether addr falls inside LANPermittedIPRanges(allowCGNAT).
func IsPermittedLANIP(addr netip.Addr, allowCGNAT bool) bool {
	if !addr.IsValid() {
		return false
	}
	a := addr.Unmap()
	ip := net.IP(a.AsSlice())
	for _, r := range LANPermittedIPRanges(allowCGNAT) {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}

// isHostPermittedByCA checks whether host is a valid LDH DNS name satisfying ca's PermittedDNSDomains.
func isHostPermittedByCA(ca *x509.Certificate, host string) bool {
	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if !isValidRFC1035DNSName(h) {
		return false
	}
	if ca == nil || len(ca.PermittedDNSDomains) == 0 {
		return true
	}
	for _, constraint := range ca.PermittedDNSDomains {
		c := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(constraint), "."))
		if c == "" {
			continue
		}
		if h == c || strings.HasSuffix(h, "."+c) {
			return true
		}
	}
	return false
}

// isIPPermittedByCA checks whether addr satisfies ca's PermittedIPRanges (if any are set).
func isIPPermittedByCA(ca *x509.Certificate, addr netip.Addr) bool {
	if ca == nil || len(ca.PermittedIPRanges) == 0 {
		return true
	}
	if !addr.IsValid() {
		return false
	}
	ip := net.IP(addr.Unmap().AsSlice())
	for _, ipNet := range ca.PermittedIPRanges {
		if ipNet != nil && ipNet.Contains(ip) {
			return true
		}
	}
	return false
}

// ComputeSubjectKeyID derives a deterministic 160-bit (20-byte) Subject Key Identifier
// from the leftmost 160 bits of SHA-256(SubjectPublicKeyInfo DER) per RFC 7093.
func ComputeSubjectKeyID(pub crypto.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("marshal public key for SKI: %w", err)
	}
	sum := sha256.Sum256(spki)
	ski := make([]byte, 20)
	copy(ski, sum[:20])
	return ski, nil
}

// FormatShortFingerprint formats a hex SHA-256 certificate fingerprint into a 64-bit
// human-verifiable prefix + suffix string ("XXXX XXXX … XXXX XXXX") so users can compare
// both ends against the OS-computed SHA-256 shown in iOS Settings or Android's cert installer.
func FormatShortFingerprint(sha256Hex string) string {
	clean := strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(sha256Hex, ":", "")))
	if len(clean) < 16 {
		return clean
	}
	p := clean[:8]
	s := clean[len(clean)-8:]
	return fmt.Sprintf("%s %s … %s %s", p[:4], p[4:8], s[:4], s[4:8])
}

// IsLegacyV1Root reports whether a Root CA certificate was created under the legacy v1
// flat hierarchy (MaxPathLenZero == true or MaxPathLen == 0), which cannot sign Sub-CAs.
func IsLegacyV1Root(cert *x509.Certificate) bool {
	if cert == nil || !cert.IsCA {
		return false
	}
	return cert.MaxPathLenZero || cert.MaxPathLen == 0
}

// IsSelfSignedCA reports whether cert is a self-signed CA certificate whose signature
// verifies against its own public key.
func IsSelfSignedCA(cert *x509.Certificate) bool {
	if cert == nil || !cert.IsCA || !cert.BasicConstraintsValid {
		return false
	}
	if !bytes.Equal(cert.RawIssuer, cert.RawSubject) {
		return false
	}
	return cert.CheckSignatureFrom(cert) == nil
}

// ReadActiveRootCAPEM reads the active Mesh Root CA PEM from a certs directory (ca.crt).
func ReadActiveRootCAPEM(certsDir string) ([]byte, error) {
	if strings.TrimSpace(certsDir) == "" {
		return nil, errors.New("certs directory is empty")
	}
	return os.ReadFile(filepath.Join(certsDir, "ca.crt"))
}

// randomHexID returns n random bytes encoded as lowercase hex.
func randomHexID(n int) (string, error) {
	buf := make([]byte, n)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate random ID: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// sanitizeSubjectID normalizes a mesh or node identifier for X.509 Subject CommonName uniqueness.
func sanitizeSubjectID(raw string) string {
	var sb strings.Builder
	for _, r := range strings.TrimSpace(raw) {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			sb.WriteRune(r)
		}
		if sb.Len() >= 32 {
			break
		}
	}
	return sb.String()
}

// validateAllowedSubCAPublicKey enforces ECDSA P-384 (or P-256 minimum) for Sub-CA and CrossCert keys.
func validateAllowedSubCAPublicKey(pub crypto.PublicKey) (*ecdsa.PublicKey, error) {
	ecPub, ok := pub.(*ecdsa.PublicKey)
	if !ok || ecPub == nil {
		return nil, errors.New("CSR public key must be ECDSA (P-384 recommended)")
	}
	switch ecPub.Curve {
	case elliptic.P384(), elliptic.P256():
		return ecPub, nil
	default:
		return nil, fmt.Errorf("unsupported ECDSA curve %v (expected P-384 or P-256)", ecPub.Curve)
	}
}

// publicKeysEqual compares two ECDSA public keys securely via PKIX SPKI DER equality.
func publicKeysEqual(a, b crypto.PublicKey) bool {
	da, err1 := x509.MarshalPKIXPublicKey(a)
	db, err2 := x509.MarshalPKIXPublicKey(b)
	if err1 != nil || err2 != nil {
		return false
	}
	return bytes.Equal(da, db)
}

// parseSingleCertPEM parses exactly one X.509 certificate PEM block and rejects trailing garbage.
func parseSingleCertPEM(raw []byte) (*x509.Certificate, []byte, error) {
	trimmed := bytes.TrimSpace(raw)
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, nil, errors.New("invalid X.509 certificate PEM")
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, nil, errors.New("unexpected trailing data after certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, fmt.Errorf("parse X.509 certificate: %w", err)
	}
	canonical := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	return cert, canonical, nil
}
