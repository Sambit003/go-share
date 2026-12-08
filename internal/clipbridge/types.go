package clipbridge

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"time"
)

// ErrConcealed indicates the OS clipboard currently holds a password-manager or concealed secret
// that must NOT be auto-synced over the LAN.
var ErrConcealed = errors.New("clipboard item marked concealed by password manager")

// ErrEmpty indicates the OS clipboard has no supported text or image content.
var ErrEmpty = errors.New("clipboard is empty")

// Payload holds a normalized text or raster-image clipboard snapshot.
type Payload struct {
	Kind     string // "text" | "image"
	MimeType string
	Text     string
	Data     []byte // populated for Kind == "image"
	SHA256   string
}

// ComputeHash fills Payload.SHA256 from Text or Data and returns it.
func (p *Payload) ComputeHash() string {
	if p.SHA256 != "" {
		return p.SHA256
	}
	var sum [32]byte
	if p.Kind == "image" {
		sum = sha256.Sum256(p.Data)
	} else {
		sum = sha256.Sum256([]byte(p.Text))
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

// Status reports live telemetry for the OS clipboard bridge.
type Status struct {
	Available        bool       `json:"available"`
	Running          bool       `json:"running"`
	Paused           bool       `json:"paused"`
	Adapter          string     `json:"adapter"`
	OwnerID          string     `json:"owner_id,omitempty"`
	SyncedOut        int64      `json:"synced_out"`
	SyncedIn         int64      `json:"synced_in"`
	SkippedConcealed int64      `json:"skipped_concealed"`
	LastSyncAt       *time.Time `json:"last_sync_at,omitempty"`
	LastError        string     `json:"last_error,omitempty"`
}
