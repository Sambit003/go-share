package localsend

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/repository"
	"go-share/internal/service"
)

const (
	// ProtocolVersion is the LocalSend REST & discovery protocol version implemented.
	ProtocolVersion = "2.1"

	// DefaultPort is the standard LocalSend TCP/HTTPS & UDP multicast port.
	DefaultPort = 53317

	// DefaultMulticastAddr is the LocalSend IPv4 multicast discovery group.
	DefaultMulticastAddr = "224.0.0.167"

	// DefaultDeviceModel is advertised in LocalSend discovery announcements.
	DefaultDeviceModel = "Go-Share Vault"

	// DefaultDeviceType is advertised in LocalSend discovery announcements.
	DefaultDeviceType = "server"

	// DefaultTargetFolder is the default Vault folder where LocalSend files are stored.
	DefaultTargetFolder = "LocalSend Inbox"

	// MaxFilesPerSession caps the number of files a single LocalSend prepare-upload may request.
	MaxFilesPerSession = 500

	// ApprovalTimeout is the maximum time prepare-upload waits for an admin accept/decline decision.
	ApprovalTimeout = 60 * time.Second

	// SessionTTL is the maximum lifetime of an accepted upload session.
	SessionTTL = 30 * time.Minute

	// PeerTTL is how long a discovered LocalSend peer remains listed without a fresh announcement.
	PeerTTL = 90 * time.Second

	// UploadIdleReadTimeout is the rolling per-read inactivity timeout applied to /upload bodies.
	UploadIdleReadTimeout = 2 * time.Minute

	// UploadSizeOverheadBytes is the small tolerance above declared file size for MaxBytesReader.
	UploadSizeOverheadBytes int64 = 4 << 10

	// pinFailureLimitPerMin caps failed PIN attempts per client IP per minute.
	pinFailureLimitPerMin = 10

	// pinFailureWindow is the rolling window for PIN failure rate limiting.
	pinFailureWindow = time.Minute

	// maxDiscoveredPeers bounds the in-memory peer table against LAN flood DoS.
	maxDiscoveredPeers = 256

	// MaxActiveSessions caps the total concurrent pending + accepted LocalSend sessions globally.
	MaxActiveSessions = 32

	// MaxPendingSessionsPerIP caps concurrent ask-first pending approval waits per sender IP.
	MaxPendingSessionsPerIP = 2

	// MaxActiveSessionsPerIP caps total concurrent pending + accepted sessions per sender IP.
	MaxActiveSessionsPerIP = 8

	// prepareUploadRateLimitPerMin caps prepare-upload session creations per sender IP per minute.
	prepareUploadRateLimitPerMin = 20

	// prepareUploadRateWindow is the rolling window for per-IP prepare-upload rate limiting.
	prepareUploadRateWindow = time.Minute
)

var (
	ErrSessionNotFound        = errors.New("localsend session not found")
	ErrSessionAlreadyResolved = errors.New("localsend session already resolved")
	ErrPeerNotFound           = errors.New("localsend peer not found")
	ErrPINRequired            = errors.New("localsend peer requires a valid PIN")
	ErrPeerDeclined           = errors.New("localsend peer declined the transfer")
	ErrFingerprintMismatch    = errors.New("localsend peer TLS certificate fingerprint mismatch")
	ErrNonLANPeer             = errors.New("localsend peer address is outside pure-LAN private CIDRs")
	ErrBridgeNotRunning       = errors.New("localsend bridge is not running")
)

// Announcement is the LocalSend v2.1 device descriptor exchanged over UDP multicast,
// GET /api/localsend/v2/info, POST /api/localsend/v2/register, and prepare-upload.
type Announcement struct {
	Alias       string `json:"alias"`
	Version     string `json:"version"`
	DeviceModel string `json:"deviceModel,omitempty"`
	DeviceType  string `json:"deviceType,omitempty"`
	Fingerprint string `json:"fingerprint"`
	Port        int    `json:"port"`
	Protocol    string `json:"protocol"`
	Download    bool   `json:"download"`
	Announce    bool   `json:"announce,omitempty"`
}

// FileMetadata describes a single file offered in a LocalSend v2.1 prepare-upload request.
type FileMetadata struct {
	ID       string `json:"id"`
	FileName string `json:"fileName"`
	Size     int64  `json:"size"`
	FileType string `json:"fileType"`
	SHA256   string `json:"sha256,omitempty"`
	Preview  string `json:"preview,omitempty"`
}

// PrepareUploadRequest is the JSON payload sent to POST /api/localsend/v2/prepare-upload.
type PrepareUploadRequest struct {
	Info  Announcement            `json:"info"`
	Files map[string]FileMetadata `json:"files"`
}

// PrepareUploadResponse is returned on 200 OK from POST /api/localsend/v2/prepare-upload.
type PrepareUploadResponse struct {
	SessionID string            `json:"sessionId"`
	Files     map[string]string `json:"files"`
}

// DiscoveredPeer represents a nearby LocalSend v2.x peer observed on the local LAN.
type DiscoveredPeer struct {
	ID          string    `json:"id"`
	Alias       string    `json:"alias"`
	Version     string    `json:"version"`
	DeviceModel string    `json:"device_model,omitempty"`
	DeviceType  string    `json:"device_type,omitempty"`
	Fingerprint string    `json:"fingerprint"`
	IP          string    `json:"ip"`
	Port        int       `json:"port"`
	Protocol    string    `json:"protocol"`
	Download    bool      `json:"download"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// URL returns the peer's base HTTPS URL.
func (p DiscoveredPeer) URL() string {
	port := p.Port
	if port <= 0 {
		port = DefaultPort
	}
	return fmt.Sprintf("https://%s", net.JoinHostPort(p.IP, strconv.Itoa(port)))
}

// Status is the admin-facing runtime status snapshot for GET/PATCH /api/v1/system/compat/localsend.
type Status struct {
	Enabled         bool   `json:"enabled"`
	Running         bool   `json:"running"`
	Alias           string `json:"alias"`
	Port            int    `json:"port"`
	Fingerprint     string `json:"fingerprint"`
	PINEnabled      bool   `json:"pin_enabled"`
	AutoAccept      bool   `json:"auto_accept"`
	TargetFolder    string `json:"target_folder"`
	DiscoveredCount int    `json:"discovered_count"`
	LastError       string `json:"last_error,omitempty"`
}

// ConfigUpdate carries optional live runtime configuration updates from PATCH /api/v1/system/compat/localsend.
type ConfigUpdate struct {
	Enabled      *bool   `json:"enabled,omitempty"`
	Alias        *string `json:"alias,omitempty"`
	PIN          *string `json:"pin,omitempty"`
	ClearPIN     bool    `json:"clear_pin,omitempty"`
	AutoAccept   *bool   `json:"auto_accept,omitempty"`
	TargetFolder *string `json:"target_folder,omitempty"`
}

// BridgeConfig configures the LocalSend v2.1 compatibility bridge.
type BridgeConfig struct {
	Enabled         bool
	Port            int
	BindAddr        string        // optional explicit TCP bind address (primarily for tests)
	MulticastAddr   string        // default 224.0.0.167
	DisableUDP      bool          // disables UDP multicast sockets (useful in isolated tests)
	Alias           string        // default "Go-Share"
	PIN             string        // optional PIN required on prepare-upload
	AutoAccept      bool          // default false (ask-first via SSE)
	TargetFolder    string        // default "LocalSend Inbox"
	MaxUploadBytes  int64         // per-file upper bound (0 = unlimited)
	ApprovalTimeout time.Duration // default 60s
	IdleReadTimeout time.Duration // default 2m
}

// BridgeDeps wires Go-Share core services into the LocalSend bridge.
type BridgeDeps struct {
	FileService *service.FileService
	UserRepo    repository.UserRepository
	EventBroker *events.Broker
	AuditLog    *audit.Logger
	Logger      *slog.Logger
}

// SanitizeFileName strips directory prefixes, path traversal, and control characters from a LocalSend filename.
func SanitizeFileName(raw string) string {
	return domain.SanitizeFilename(raw)
}

// NormalizeFingerprint canonicalizes a SHA-256 hex certificate fingerprint (lowercase, no colons/spaces).
func NormalizeFingerprint(fp string) string {
	s := strings.ToLower(strings.TrimSpace(fp))
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	return s
}

// isValidSHA256Hex reports whether s is a canonical 64-character lowercase hex SHA-256 digest.
func isValidSHA256Hex(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return false
		}
	}
	return true
}

// IsPureLANAddr reports whether addr belongs strictly to pure-LAN private prefixes
// (RFC 1918, RFC 4193 ULA, loopback, link-local) — always excluding CGNAT (100.64.0.0/10)
// and all public internet addresses even when --wan=overlay is active on the main server.
func IsPureLANAddr(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	return lan.ContainsAddr(lan.DefaultPrivateCIDRs(), addr.Unmap())
}

// constantTimeSecretEqual compares two strings in constant time without leaking length.
func constantTimeSecretEqual(a, b string) bool {
	ha := sha256.Sum256([]byte(a))
	hb := sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

func parseDirectPeerAddr(remoteAddr string) (netip.Addr, bool) {
	raw := strings.TrimSpace(remoteAddr)
	if raw == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	if idx := strings.IndexByte(raw, '%'); idx >= 0 {
		raw = raw[:idx]
	}
	addr, err := netip.ParseAddr(raw)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}
