package clipbridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

// ErrConcealed indicates the OS clipboard currently holds a password-manager or concealed secret
// that must NOT be auto-synced over the LAN.
var ErrConcealed = errors.New("clipboard item marked concealed by password manager")

// ErrEmpty indicates the OS clipboard has no supported text or image content.
var ErrEmpty = errors.New("clipboard is empty")

// ErrUnbound indicates the in-process clipboard bridge does not yet have a bound Go-Share owner
// (e.g., before first-admin signup), so observed clipboard changes should reseed dedup state
// without recording outbound sync telemetry or errors.
var ErrUnbound = errors.New("clipboard bridge has no bound owner")

// ErrWatchUnsupported indicates an adapter does not support event-driven change notifications
// and should use adaptive polling instead.
var ErrWatchUnsupported = errors.New("event-driven clipboard watch is not supported")

// CanonicalText normalizes CRLF and lone CR line endings to LF so Windows, macOS, and Linux
// produce identical dedup hashes without echo loops.
func CanonicalText(s string) string {
	if !strings.ContainsRune(s, '\r') {
		return s
	}
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r\n", "\n"), "\r", "\n")
}

// Payload holds a normalized text or raster-image clipboard snapshot.
type Payload struct {
	Kind     string // "text" | "image"
	MimeType string
	Text     string
	Data     []byte // populated for Kind == "image"
	SHA256   string
	Origin   string // optional remote device/node label for telemetry
}

// ComputeHash fills Payload.SHA256 from canonicalized Text or raw image Data and returns it.
func (p *Payload) ComputeHash() string {
	if p.SHA256 != "" {
		return p.SHA256
	}
	var sum [32]byte
	if p.Kind == "image" {
		sum = sha256.Sum256(p.Data)
	} else {
		sum = sha256.Sum256([]byte(CanonicalText(p.Text)))
	}
	p.SHA256 = hex.EncodeToString(sum[:])
	return p.SHA256
}

// Adapter abstracts native OS clipboard reading/writing across Windows, macOS, and Linux.
type Adapter interface {
	Name() string
	// SequenceNumber returns a monotonically changing OS counter if supported without locking the clipboard.
	SequenceNumber() (uint32, bool)
	Read(ctx context.Context) (*Payload, error)
	Write(ctx context.Context, p Payload) error
}

// AvailabilityChecker is an optional interface adapters may implement to report truthful OS support
// (e.g., returning false on headless Linux with no wl-clipboard/xclip/xsel).
type AvailabilityChecker interface {
	Available() bool
}

// SafetyReporter is an optional interface adapters may implement to report password-manager safety
// and actionable host setup warnings (e.g., xsel limitations or missing clipboard tools).
type SafetyReporter interface {
	SafetyStatus() (passwordSafe bool, warning string, reason string)
}

// Watcher is an optional interface adapters may implement to provide push-based change wakeups
// (e.g., Wayland wl-paste --watch).
type Watcher interface {
	Watch(ctx context.Context, onChange func()) error
}

// Status reports live telemetry for the OS clipboard bridge.
type Status struct {
	Available        bool       `json:"available"`
	Running          bool       `json:"running"`
	Paused           bool       `json:"paused"`
	Enabled          bool       `json:"enabled"`
	Bound            bool       `json:"bound"`
	DefaultOn        bool       `json:"default_on"`
	Adapter          string     `json:"adapter"`
	OwnerID          string     `json:"owner_id,omitempty"`
	SyncedOut        int64      `json:"synced_out"`
	SyncedIn         int64      `json:"synced_in"`
	PushedCount      int64      `json:"pushed_count"`
	AppliedCount     int64      `json:"applied_count"`
	SkippedConcealed int64      `json:"skipped_concealed"`
	LastSyncAt       *time.Time `json:"last_sync_at,omitempty"`
	LastSyncedAt     *time.Time `json:"last_synced_at,omitempty"`
	LastDirection    string     `json:"last_direction,omitempty"`
	LastPeer         string     `json:"last_peer,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
	PasswordSafe     *bool      `json:"password_safe,omitempty"`
	Warning          string     `json:"warning,omitempty"`
	StateReason      string     `json:"state_reason,omitempty"`
}
