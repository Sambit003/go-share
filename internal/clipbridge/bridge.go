package clipbridge

import (
	"context"
	"encoding/base64"
	"errors"
	"io"
	"sync"
	"time"
)

func encodeBase64(b []byte) string {
	return base64.StdEncoding.EncodeToString(b)
}

func stdBase64Decode(s string) ([]byte, error) {
	return base64.StdEncoding.DecodeString(s)
}

const recentHashRingSize = 16

// Bridge synchronizes the local OS clipboard bidirectionally with Go-Share's RAM clipboard store
// (either in-process inside `go-share serve` or remotely via `go-share clip sync`) without echo loops.
type Bridge struct {
	adapter  Adapter
	interval time.Duration
	onLocal  func(ctx context.Context, p Payload) error

	mu               sync.Mutex
	running          bool
	paused           bool
	ownerID          string
	lastSeq          uint32
	hasSeq           bool
	recentHashes     []string
	lastHash         string
	lastConcealedSeq uint32
	syncedOut        int64
	syncedIn         int64
	skippedConcealed int64
	lastSyncAt       *time.Time
	lastError        string
}

// NewBridge constructs a native OS clipboard bridge.
func NewBridge(adapter Adapter, interval time.Duration, onLocal func(ctx context.Context, p Payload) error) *Bridge {
	if adapter == nil {
		adapter = DefaultAdapter()
	}
	if interval <= 0 {
		if _, fast := adapter.SequenceNumber(); fast {
			interval = 150 * time.Millisecond
		} else {
			interval = 600 * time.Millisecond
		}
	}
	return &Bridge{
		adapter:  adapter,
		interval: interval,
		onLocal:  onLocal,
	}
}

// SetOnLocal attaches or replaces the callback invoked when the local OS clipboard changes.
func (b *Bridge) SetOnLocal(fn func(ctx context.Context, p Payload) error) {
	b.mu.Lock()
	b.onLocal = fn
	b.mu.Unlock()
}

// SetOwner sets or updates the active Go-Share owner user ID synced by an in-process bridge.
func (b *Bridge) SetOwner(ownerID string) {
	b.mu.Lock()
	b.ownerID = ownerID
	b.mu.Unlock()
}

// OwnerID returns the currently bound owner user ID.
func (b *Bridge) OwnerID() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ownerID
}

// SetPaused pauses or resumes automatic OS clipboard synchronization at runtime.
func (b *Bridge) SetPaused(paused bool) {
	b.mu.Lock()
	b.paused = paused
	if !paused {
		if seq, ok := b.adapter.SequenceNumber(); ok {
			b.lastSeq = seq
			b.hasSeq = true
		}
	}
	b.mu.Unlock()
}

// Status returns a snapshot of the bridge's live status and counters.
func (b *Bridge) Status() Status {
	b.mu.Lock()
	defer b.mu.Unlock()
	var ts *time.Time
	if b.lastSyncAt != nil {
		cp := *b.lastSyncAt
		ts = &cp
	}
	return Status{
		Available:        b.adapter != nil,
		Running:          b.running,
		Paused:           b.paused,
		Adapter:          b.adapter.Name(),
		OwnerID:          b.ownerID,
		SyncedOut:        b.syncedOut,
		SyncedIn:         b.syncedIn,
		SkippedConcealed: b.skippedConcealed,
		LastSyncAt:       ts,
		LastError:        b.lastError,
	}
}

func (b *Bridge) recordHashLocked(h string) {
	if h == "" {
		return
	}
	b.lastHash = h
	for _, existing := range b.recentHashes {
		if existing == h {
			return
		}
	}
	b.recentHashes = append(b.recentHashes, h)
	if len(b.recentHashes) > recentHashRingSize {
		b.recentHashes = b.recentHashes[len(b.recentHashes)-recentHashRingSize:]
	}
}

func (b *Bridge) seenHashLocked(h string) bool {
	if h == "" {
		return false
	}
	if b.lastHash == h {
		return true
	}
	for _, existing := range b.recentHashes {
		if existing == h {
			return true
		}
	}
	return false
}

// ApplyRemote writes a remote clipboard update into the local OS clipboard without triggering an echo loop.
func (b *Bridge) ApplyRemote(ctx context.Context, p Payload) (bool, error) {
	h := p.ComputeHash()
	b.mu.Lock()
	if b.paused {
		b.mu.Unlock()
		return false, nil
	}
	if b.seenHashLocked(h) {
		b.mu.Unlock()
		return false, nil
	}
	b.recordHashLocked(h)
	b.mu.Unlock()

	if err := b.adapter.Write(ctx, p); err != nil {
		b.mu.Lock()
		b.lastError = err.Error()
		b.mu.Unlock()
		return false, err
	}

	b.mu.Lock()
	if seq, ok := b.adapter.SequenceNumber(); ok {
		b.lastSeq = seq
		b.hasSeq = true
	}
	b.syncedIn++
	now := time.Now().UTC()
	b.lastSyncAt = &now
	b.lastError = ""
	b.mu.Unlock()
	return true, nil
}

// Run starts watching the local OS clipboard until ctx is cancelled.
func (b *Bridge) Run(ctx context.Context) error {
	b.mu.Lock()
	b.running = true
	if seq, ok := b.adapter.SequenceNumber(); ok {
		b.lastSeq = seq
		b.hasSeq = true
	}
	b.mu.Unlock()
	defer func() {
		if closer, ok := b.adapter.(io.Closer); ok {
			_ = closer.Close()
		}
		b.mu.Lock()
		b.running = false
		b.mu.Unlock()
	}()

	// Seed initial clipboard hash so pre-existing clipboard contents aren't unexpectedly broadcast on boot.
	if initial, err := b.adapter.Read(ctx); err == nil && initial != nil {
		b.mu.Lock()
		b.recordHashLocked(initial.ComputeHash())
		b.mu.Unlock()
	}

	ticker := time.NewTicker(b.interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			b.pollOnce(ctx)
		}
	}
}

func (b *Bridge) pollOnce(ctx context.Context) {
	b.mu.Lock()
	if b.paused {
		b.mu.Unlock()
		return
	}
	if seq, ok := b.adapter.SequenceNumber(); ok {
		if b.hasSeq && seq == b.lastSeq {
			b.mu.Unlock()
			return
		}
		b.lastSeq = seq
		b.hasSeq = true
	}
	b.mu.Unlock()

	payload, err := b.adapter.Read(ctx)
	if err != nil {
		if errors.Is(err, ErrConcealed) {
			b.mu.Lock()
			if seq, ok := b.adapter.SequenceNumber(); !ok || seq != b.lastConcealedSeq {
				b.skippedConcealed++
				b.lastConcealedSeq = seq
			}
			b.mu.Unlock()
		}
		return
	}
	if payload == nil {
		return
	}
	h := payload.ComputeHash()

	b.mu.Lock()
	if b.seenHashLocked(h) {
		b.mu.Unlock()
		return
	}
	b.recordHashLocked(h)
	cb := b.onLocal
	b.mu.Unlock()

	if cb != nil {
		if err := cb(ctx, *payload); err != nil {
			b.mu.Lock()
			b.lastError = err.Error()
			b.mu.Unlock()
			return
		}
	}

	b.mu.Lock()
	b.syncedOut++
	now := time.Now().UTC()
	b.lastSyncAt = &now
	b.lastError = ""
	b.mu.Unlock()
}
