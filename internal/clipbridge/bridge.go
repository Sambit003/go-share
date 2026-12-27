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

const (
	defaultFastActiveInterval = 150 * time.Millisecond
	defaultFastIdleInterval   = 350 * time.Millisecond
	defaultSlowActiveInterval = 350 * time.Millisecond
	defaultSlowIdleInterval   = 1100 * time.Millisecond
	defaultIdleTicksThreshold = 15
)

// Bridge synchronizes the local OS clipboard bidirectionally with Go-Share's RAM clipboard store
// (either in-process inside `go-share serve` or remotely via `go-share clip sync`) without echo loops.
type Bridge struct {
	adapter        Adapter
	activeInterval time.Duration
	idleInterval   time.Duration
	onLocal        func(ctx context.Context, p Payload) error
	onStatusChange func(Status)
	prefStore      *PrefStore
	wakeCh         chan struct{}

	// ioMu serializes OS clipboard Read/Write operations so pollOnce can never race with
	// ApplyRemote mid-write and echo back half-written or OS-re-encoded PNG/DIB/TIFF bytes.
	// Lock order invariant: ALWAYS acquire ioMu before mu, never mu before ioMu.
	ioMu sync.Mutex

	mu                sync.Mutex
	running           bool
	paused            bool
	ownerID           string
	lastSeq           uint32
	hasSeq            bool
	lastObservedHash  string
	needsReseed       bool
	writeGen          uint64
	lastConcealedSeq  uint32
	hasConcealedSeq   bool
	lastReadConcealed bool
	syncedOut         int64
	syncedIn          int64
	skippedConcealed  int64
	lastSyncAt        *time.Time
	lastDirection     string
	lastPeer          string
	lastError         string
}

// NewBridge constructs a native OS clipboard bridge.
func NewBridge(adapter Adapter, interval time.Duration, onLocal func(ctx context.Context, p Payload) error) *Bridge {
	if adapter == nil {
		adapter = DefaultAdapter()
	}
	var active, idle time.Duration
	if interval > 0 {
		active = interval
		idle = interval
	} else if _, fast := adapter.SequenceNumber(); fast {
		active = defaultFastActiveInterval
		idle = defaultFastIdleInterval
	} else {
		active = defaultSlowActiveInterval
		idle = defaultSlowIdleInterval
	}
	return &Bridge{
		adapter:        adapter,
		activeInterval: active,
		idleInterval:   idle,
		onLocal:        onLocal,
		wakeCh:         make(chan struct{}, 1),
	}
}

// SetOnLocal attaches or replaces the callback invoked when the local OS clipboard changes.
func (b *Bridge) SetOnLocal(fn func(ctx context.Context, p Payload) error) {
	b.mu.Lock()
	b.onLocal = fn
	b.mu.Unlock()
}

// SetOnStatusChange attaches a listener invoked whenever bridge sync telemetry or pause state changes.
func (b *Bridge) SetOnStatusChange(fn func(Status)) {
	b.mu.Lock()
	b.onStatusChange = fn
	b.mu.Unlock()
}

// SetPrefStore attaches an optional atomic preference store for persisting WebUI pause/resume state.
func (b *Bridge) SetPrefStore(store *PrefStore) {
	b.mu.Lock()
	b.prefStore = store
	b.mu.Unlock()
}

// PersistPref saves the administrator's explicit pause/resume toggle if a PrefStore is configured.
func (b *Bridge) PersistPref(enabled bool, ownerID string) error {
	b.mu.Lock()
	store := b.prefStore
	b.mu.Unlock()
	if store == nil {
		return nil
	}
	return store.Save(SyncPref{
		Enabled:   enabled,
		OwnerID:   ownerID,
		UpdatedAt: time.Now().UTC(),
	})
}

// SetOwner sets or updates the active Go-Share owner user ID synced by an in-process bridge.
// Binding or switching to a non-empty owner while unpaused marks the bridge for a clean reseed
// so pre-signup or previous-owner clipboard contents are never broadcast retroactively.
func (b *Bridge) SetOwner(ownerID string) {
	b.mu.Lock()
	changed := b.ownerID != ownerID
	var shouldWake bool
	if changed {
		b.ownerID = ownerID
		if ownerID != "" && !b.paused {
			b.needsReseed = true
			b.writeGen++
			shouldWake = b.running
		}
	}
	b.mu.Unlock()

	if shouldWake {
		b.wake()
	}
	if changed {
		b.notifyStatusChange()
	}
}

// OwnerID returns the currently bound owner user ID.
func (b *Bridge) OwnerID() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ownerID
}

func (b *Bridge) wake() {
	select {
	case b.wakeCh <- struct{}{}:
	default:
	}
}

func (b *Bridge) notifyStatusChange() {
	b.mu.Lock()
	cb := b.onStatusChange
	b.mu.Unlock()
	if cb != nil {
		cb(b.Status())
	}
}

// SetPaused pauses or resumes automatic OS clipboard synchronization at runtime.
// Resuming marks the bridge for a clean reseed so items copied while paused are never broadcast
// retroactively on macOS, Windows, or Linux.
func (b *Bridge) SetPaused(paused bool) {
	b.mu.Lock()
	wasPaused := b.paused
	b.paused = paused
	if !paused && wasPaused {
		b.needsReseed = true
		b.writeGen++
	} else if paused && !wasPaused {
		b.writeGen++
	}
	changed := wasPaused != paused
	b.mu.Unlock()

	if !paused && wasPaused {
		b.wake()
	}
	if changed {
		b.notifyStatusChange()
	}
}

// Status returns a snapshot of the bridge's live status and counters.
func (b *Bridge) Status() Status {
	available := b.adapter != nil
	adapterName := ""
	var (
		passwordSafe *bool
		warning      string
		stateReason  string
	)
	if b.adapter != nil {
		adapterName = b.adapter.Name()
		if checker, ok := b.adapter.(AvailabilityChecker); ok {
			available = checker.Available()
		}
		if reporter, ok := b.adapter.(SafetyReporter); ok {
			safe, warn, reason := reporter.SafetyStatus()
			passwordSafe = &safe
			warning = warn
			stateReason = reason
		}
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	var ts, tsCopy *time.Time
	if b.lastSyncAt != nil {
		cp1 := *b.lastSyncAt
		cp2 := *b.lastSyncAt
		ts = &cp1
		tsCopy = &cp2
	}
	return Status{
		Available:        available,
		Running:          b.running,
		Paused:           b.paused,
		Enabled:          !b.paused,
		Bound:            b.ownerID != "",
		DefaultOn:        true,
		Adapter:          adapterName,
		OwnerID:          b.ownerID,
		SyncedOut:        b.syncedOut,
		SyncedIn:         b.syncedIn,
		PushedCount:      b.syncedOut,
		AppliedCount:     b.syncedIn,
		SkippedConcealed: b.skippedConcealed,
		LastSyncAt:       ts,
		LastSyncedAt:     tsCopy,
		LastDirection:    b.lastDirection,
		LastPeer:         b.lastPeer,
		LastError:        b.lastError,
		PasswordSafe:     passwordSafe,
		Warning:          warning,
		StateReason:      stateReason,
	}
}

// ApplyRemote writes a remote clipboard update into the local OS clipboard without triggering an echo loop.
// Hashes are recorded strictly AFTER Write succeeds so transient OS clipboard errors never poison dedup state.
func (b *Bridge) ApplyRemote(ctx context.Context, p Payload) (bool, error) {
	h := p.ComputeHash()

	b.ioMu.Lock()
	defer b.ioMu.Unlock()

	b.mu.Lock()
	if b.paused || (h != "" && b.lastObservedHash == h) {
		b.mu.Unlock()
		return false, nil
	}
	b.mu.Unlock()

	if err := b.adapter.Write(ctx, p); err != nil {
		b.mu.Lock()
		prevErr := b.lastError
		b.lastError = err.Error()
		b.mu.Unlock()
		if prevErr != err.Error() {
			b.notifyStatusChange()
		}
		return false, err
	}

	seq, hasSeq := b.adapter.SequenceNumber()
	now := time.Now().UTC()

	b.mu.Lock()
	b.lastObservedHash = h
	b.lastReadConcealed = false
	b.needsReseed = false
	b.writeGen++
	if hasSeq {
		b.lastSeq = seq
		b.hasSeq = true
	}
	b.syncedIn++
	b.lastSyncAt = &now
	b.lastDirection = "applied"
	b.lastPeer = p.Origin
	b.lastError = ""
	b.mu.Unlock()

	b.notifyStatusChange()
	return true, nil
}

// Run starts watching the local OS clipboard until ctx is cancelled.
func (b *Bridge) Run(ctx context.Context) error {
	b.mu.Lock()
	b.running = true
	pausedAtStart := b.paused
	if pausedAtStart {
		// Stay 0% CPU while paused; reseed lazily on first resume.
		b.needsReseed = true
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

	// Seed initial clipboard hash when starting unpaused so pre-existing clipboard contents
	// aren't unexpectedly broadcast on boot.
	if !pausedAtStart {
		b.seedInitial(ctx)
	}

	// Optional push-based change watcher (e.g. Wayland wl-paste --watch) for near-instant wakeups.
	if watcher, ok := b.adapter.(Watcher); ok {
		go func() {
			_ = watcher.Watch(ctx, b.wake)
		}()
	}

	curInterval := b.activeInterval
	timer := time.NewTimer(curInterval)
	defer timer.Stop()

	idleTicks := 0

	resetTimer := func(d time.Duration) {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(d)
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-b.wakeCh:
			idleTicks = 0
			curInterval = b.activeInterval
			b.pollOnce(ctx)
			resetTimer(curInterval)
		case <-timer.C:
			active := b.pollOnce(ctx)
			if active {
				idleTicks = 0
				curInterval = b.activeInterval
			} else {
				idleTicks++
				if idleTicks >= defaultIdleTicksThreshold && curInterval != b.idleInterval {
					curInterval = b.idleInterval
				}
			}
			timer.Reset(curInterval)
		}
	}
}

func (b *Bridge) seedInitial(ctx context.Context) {
	b.ioMu.Lock()
	defer b.ioMu.Unlock()

	seq, hasSeq := b.adapter.SequenceNumber()
	initial, err := b.adapter.Read(ctx)

	b.mu.Lock()
	if hasSeq {
		b.lastSeq = seq
		b.hasSeq = true
	}
	b.needsReseed = false
	if err == nil && initial != nil {
		b.lastObservedHash = initial.ComputeHash()
		b.lastReadConcealed = false
	} else if errors.Is(err, ErrConcealed) {
		b.lastReadConcealed = true
		if hasSeq {
			b.lastConcealedSeq = seq
			b.hasConcealedSeq = true
		}
	}
	b.mu.Unlock()
}

func (b *Bridge) pollOnce(ctx context.Context) bool {
	b.mu.Lock()
	if b.paused {
		b.mu.Unlock()
		return false
	}
	b.mu.Unlock()

	// Do not contend or read mid-write while ApplyRemote holds ioMu.
	if !b.ioMu.TryLock() {
		return false
	}

	b.mu.Lock()
	if b.paused {
		b.mu.Unlock()
		b.ioMu.Unlock()
		return false
	}
	reseed := b.needsReseed
	prevSeq := b.lastSeq
	prevHasSeq := b.hasSeq
	b.mu.Unlock()

	seq, hasSeq := b.adapter.SequenceNumber()
	if !reseed && hasSeq && prevHasSeq && seq == prevSeq {
		b.ioMu.Unlock()
		return false
	}

	payload, err := b.adapter.Read(ctx)
	if err != nil {
		notify := false
		b.mu.Lock()
		if hasSeq {
			b.lastSeq = seq
			b.hasSeq = true
		}
		b.needsReseed = false
		switch {
		case errors.Is(err, ErrConcealed):
			if !reseed {
				if hasSeq {
					if !b.hasConcealedSeq || seq != b.lastConcealedSeq {
						b.skippedConcealed++
						b.lastConcealedSeq = seq
						b.hasConcealedSeq = true
						notify = true
					}
				} else if !b.lastReadConcealed {
					b.skippedConcealed++
					notify = true
				}
			} else if hasSeq {
				b.lastConcealedSeq = seq
				b.hasConcealedSeq = true
			}
			b.lastReadConcealed = true
			if b.lastError != "" {
				b.lastError = ""
				notify = true
			}
		case errors.Is(err, ErrEmpty):
			b.lastReadConcealed = false
			if b.lastError != "" {
				b.lastError = ""
				notify = true
			}
		default:
			if b.lastError != err.Error() {
				b.lastError = err.Error()
				notify = true
			}
		}
		b.mu.Unlock()
		b.ioMu.Unlock()
		if notify {
			b.notifyStatusChange()
		}
		return false
	}

	if payload == nil {
		b.mu.Lock()
		b.needsReseed = false
		b.mu.Unlock()
		b.ioMu.Unlock()
		return false
	}

	h := payload.ComputeHash()

	b.mu.Lock()
	b.lastReadConcealed = false
	if reseed {
		b.lastObservedHash = h
		if hasSeq {
			b.lastSeq = seq
			b.hasSeq = true
		}
		b.needsReseed = false
		hadErr := b.lastError != ""
		b.lastError = ""
		b.mu.Unlock()
		b.ioMu.Unlock()
		if hadErr {
			b.notifyStatusChange()
		}
		return false
	}
	if hasSeq {
		b.lastSeq = seq
		b.hasSeq = true
	}
	if b.lastObservedHash == h {
		hadErr := b.lastError != ""
		b.lastError = ""
		b.mu.Unlock()
		b.ioMu.Unlock()
		if hadErr {
			b.notifyStatusChange()
		}
		return false
	}
	gen := b.writeGen
	cb := b.onLocal
	b.mu.Unlock()
	b.ioMu.Unlock()

	if cb != nil {
		if err := cb(ctx, *payload); err != nil {
			if errors.Is(err, ErrUnbound) {
				b.mu.Lock()
				if b.writeGen == gen {
					b.lastObservedHash = h
				}
				hadErr := b.lastError != ""
				b.lastError = ""
				b.mu.Unlock()
				if hadErr {
					b.notifyStatusChange()
				}
				return false
			}
			b.mu.Lock()
			prevErr := b.lastError
			b.lastError = err.Error()
			// Never poison lastObservedHash or advance lastSeq on failed push so next poll retries.
			if b.writeGen == gen {
				b.lastSeq = prevSeq
				b.hasSeq = prevHasSeq
			}
			b.mu.Unlock()
			if prevErr != err.Error() {
				b.notifyStatusChange()
			}
			return false
		}
	}

	now := time.Now().UTC()
	b.mu.Lock()
	if b.writeGen == gen {
		b.lastObservedHash = h
	}
	b.syncedOut++
	b.lastSyncAt = &now
	b.lastDirection = "pushed"
	b.lastPeer = ""
	b.lastError = ""
	b.mu.Unlock()

	b.notifyStatusChange()
	return true
}
