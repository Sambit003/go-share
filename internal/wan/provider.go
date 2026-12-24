package wan

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
)

// ErrTSNetNotBuilt is returned when embedded tsnet / Tailscale Funnel functionality is
// requested on a default zero-dependency binary built without `-tags tsnet`.
var ErrTSNetNotBuilt = errors.New("embedded tsnet transport is not included in this build; compile with `make build-wan` (`-tags tsnet`) or download the `go-share-wan` release binary")

// OverlayConfig configures an embedded Tailscale / Headscale overlay provider.
type OverlayConfig struct {
	// ControlURL optionally points to a self-hosted Headscale coordination server.
	// When empty, Tailscale's default coordination plane is used.
	ControlURL string
	// AuthKey optionally authenticates headlessly without interactive browser login.
	AuthKey string
	// Hostname is the node hostname registered on the tailnet.
	Hostname string
	// StateDir is the persistent state directory (created with 0700 permissions).
	StateDir string
	// Logger receives structured lifecycle logs.
	Logger *slog.Logger
	// OnAuthURL is invoked once when an interactive login URL is generated (no TS_AUTHKEY).
	OnAuthURL func(authURL string)
}

// OverlayInfo describes the active overlay identity returned by OverlayProvider.Start.
type OverlayInfo struct {
	Provider   string       `json:"provider"`
	Hostname   string       `json:"hostname"`
	FQDN       string       `json:"fqdn,omitempty"`
	TailnetIPs []netip.Addr `json:"tailnet_ips,omitempty"`
	PublicURL  string       `json:"public_url,omitempty"`
	AuthURL    string       `json:"auth_url,omitempty"`
	ControlURL string       `json:"control_url,omitempty"`
}

// OverlayStatus reports live operational telemetry for an OverlayProvider.
type OverlayStatus struct {
	Provider   string   `json:"provider"`
	Running    bool     `json:"running"`
	Connected  bool     `json:"connected"`
	Hostname   string   `json:"hostname,omitempty"`
	FQDN       string   `json:"fqdn,omitempty"`
	TailnetIPs []string `json:"tailnet_ips,omitempty"`
	PublicURL  string   `json:"public_url,omitempty"`
	AuthURL    string   `json:"auth_url,omitempty"`
	ControlURL string   `json:"control_url,omitempty"`
	LastError  string   `json:"last_error,omitempty"`
}

// OverlayProvider abstracts an embedded zero-daemon overlay network transport
// such as Tailscale/Headscale tsnet (`-tags tsnet`).
type OverlayProvider interface {
	Start(ctx context.Context) (OverlayInfo, error)
	ListenTLS(network, addr string) (net.Listener, error)
	AuthURL() string
	Status() OverlayStatus
	Close() error
}

// EnsureStateDir validates and creates dir with strict 0700 permissions.
func EnsureStateDir(dir string) (string, error) {
	trimmed := strings.TrimSpace(dir)
	if trimmed == "" {
		return "", errors.New("tsnet state directory must not be empty")
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve tsnet state directory: %w", err)
	}
	if err := os.MkdirAll(abs, 0o700); err != nil {
		return "", fmt.Errorf("create tsnet state directory %s: %w", abs, err)
	}
	_ = os.Chmod(abs, 0o700)
	return abs, nil
}

// SanitizeHostname normalizes a hostname into a valid RFC 1123 DNS label for Tailscale/Headscale.
func SanitizeHostname(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	s = strings.TrimSuffix(s, ".local")
	if idx := strings.IndexByte(s, '.'); idx > 0 {
		s = s[:idx]
	}
	var b strings.Builder
	b.Grow(len(s))
	lastDash := false
	for i := 0; i < len(s) && b.Len() < 63; i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if isAlphaNum {
			b.WriteByte(c)
			lastDash = false
		} else if !lastDash && b.Len() > 0 {
			b.WriteByte('-')
			lastDash = true
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "go-share"
	}
	return out
}
