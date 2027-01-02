package mesh

import (
	"crypto/rand"
	"crypto/sha512"
	"encoding/hex"
	"os"
	"runtime"
	"strings"
	"time"

	"go-share/internal/buildinfo"
	"go-share/internal/crypto"
)

// NodeInfo describes a Go-Share node participating on the local network.
type NodeInfo struct {
	NodeID        string         `json:"node_id"`
	Name          string         `json:"name"`
	CustomName    string         `json:"custom_name,omitempty"`
	Hostname      string         `json:"hostname"`
	OS            string         `json:"os"`
	Arch          string         `json:"arch"`
	Version       string         `json:"version"`
	URLs          []string       `json:"urls"`
	TLS           bool           `json:"tls"`
	SigningKeyFP  string         `json:"signing_key_fp"`
	BootNonce     string         `json:"boot_nonce,omitempty"`
	Paired        bool           `json:"paired"`
	Online        bool           `json:"online"`
	LastSeenAt    time.Time      `json:"last_seen_at"`
	CAAttestation *CAAttestation `json:"ca_attestation,omitempty"`
}

// SanitizeDNSLabel converts an arbitrary host string into a valid RFC 1035/6762 DNS label
// (lowercase ASCII alphanumerics + interior hyphens, max 63 characters).
func SanitizeDNSLabel(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".local")
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}

	var sb strings.Builder
	prevDash := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			sb.WriteByte(c)
			prevDash = false
		} else if !prevDash && sb.Len() > 0 {
			sb.WriteByte('-')
			prevDash = true
		}
	}
	out := strings.Trim(sb.String(), "-")
	if len(out) > 63 {
		out = strings.TrimRight(out[:63], "-")
	}
	return out
}

// DefaultMDNSHostname returns a collision-free per-host mDNS hostname label
// ("goshare-<sanitized-os-hostname>") so multiple Go-Share nodes on the same LAN
// do not collide on "goshare.local".
func DefaultMDNSHostname() string {
	host, err := os.Hostname()
	if err != nil {
		return "goshare"
	}
	return MDNSHostnameForHost(host)
}

// MDNSHostnameForHost builds a deterministic, RFC 6762-safe hostname label from host.
func MDNSHostnameForHost(host string) string {
	label := SanitizeDNSLabel(host)
	if label == "" || label == "localhost" {
		return "goshare"
	}
	if strings.HasPrefix(label, "goshare-") || label == "goshare" {
		return label
	}
	const prefix = "goshare-"
	maxSuffix := 63 - len(prefix)
	if len(label) > maxSuffix {
		label = strings.TrimRight(label[:maxSuffix], "-")
	}
	if label == "" {
		return "goshare"
	}
	return prefix + label
}

func nodeNameFromHost(host string) string {
	trimmed := strings.TrimSpace(host)
	trimmed = strings.TrimSuffix(trimmed, ".")
	if len(trimmed) >= len(".local") && strings.EqualFold(trimmed[len(trimmed)-len(".local"):], ".local") {
		trimmed = strings.TrimSpace(trimmed[:len(trimmed)-len(".local")])
	}
	if trimmed != "" && !strings.EqualFold(trimmed, "localhost") {
		return trimmed
	}
	return "Go-Share"
}

// DefaultNodeName returns a human-friendly node display name derived from os.Hostname(),
// stripping any trailing ".local" suffix commonly appended on macOS.
func DefaultNodeName() string {
	if host, err := os.Hostname(); err == nil {
		return nodeNameFromHost(host)
	}
	return "Go-Share"
}

// BuildLocalNodeInfo constructs the local node's self-description from its persistent ML-DSA-87 signer.
func BuildLocalNodeInfo(signer crypto.Signer, nodeName, mdnsHostname string, urls []string, tlsEnabled bool) NodeInfo {
	name := strings.TrimSpace(nodeName)
	if name == "" {
		name = DefaultNodeName()
	}
	host := SanitizeDNSLabel(mdnsHostname)
	if host == "" {
		host = DefaultMDNSHostname()
	}

	var nodeID, fp string
	if signer != nil {
		nodeID = signer.KeyID()
		sum := sha512.Sum384(signer.PublicKeyBytes())
		fp = hex.EncodeToString(sum[:])
	}

	copiedURLs := make([]string, len(urls))
	copy(copiedURLs, urls)

	var nonceBuf [16]byte
	_, _ = rand.Read(nonceBuf[:])

	return NodeInfo{
		NodeID:       nodeID,
		Name:         name,
		Hostname:     host + ".local",
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Version:      buildinfo.Version,
		URLs:         copiedURLs,
		TLS:          tlsEnabled,
		SigningKeyFP: fp,
		BootNonce:    hex.EncodeToString(nonceBuf[:]),
		Paired:       false,
		Online:       true,
		LastSeenAt:   time.Now().UTC(),
	}
}
