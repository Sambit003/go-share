package events

import (
	"errors"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	DefaultMaxSubscribersPerUser = 32
	DefaultMaxTotalSubscribers   = 512
)

// ErrSubscriberLimitReached indicates a user or the node reached its concurrent SSE stream cap.
var ErrSubscriberLimitReached = errors.New("maximum number of SSE subscribers reached")

const (
	TypeFileCreated          = "file.created"
	TypeFileUpdated          = "file.updated"
	TypeFileDeleted          = "file.deleted"
	TypeDropReceived         = "drop.received"
	TypeDropUploading        = "drop.uploading"
	TypeMeshPeerOnline       = "mesh.peer_online"
	TypeMeshPeerOffline      = "mesh.peer_offline"
	TypeMeshPeerUpdated      = "mesh.peer_updated"
	TypeMeshTransferProgress = "mesh.transfer_progress"
	TypeMeshBeam             = "mesh.beam"
	TypeClipboardUpdated     = "clipboard.updated"
	TypeDeviceConnected       = "device.connected"
	TypeDeviceDisconnected    = "device.disconnected"
	TypeDeviceUpdated         = "device.updated"
	TypeDeviceFileOffer       = "device.file_offer"
	TypeLocalSendIncoming     = "localsend.incoming"
	TypeLocalSendCompleted    = "localsend.completed"
	TypeLocalSendPeersUpdated = "localsend.peers_updated"
	TypeUpdateAvailable       = "update.available"
	TypeUpdateProgress        = "update.progress"
	TypeUpdateCompleted       = "update.completed"
	TypeUpdateFailed          = "update.failed"
)

// Event represents a real-time notification pushed to connected SSE clients.
type Event struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	UserID    string    `json:"-"` // empty broadcasts to all connected users
	DeviceID  string    `json:"-"` // non-empty restricts delivery strictly to matching device streams
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data,omitempty"`
}

type subscriber struct {
	userID   string
	deviceID string
	ch       chan Event
}

// Broker is a concurrency-safe in-memory pub/sub hub for Server-Sent Events (SSE).
type Broker struct {
	mu         sync.RWMutex
	subs       map[uint64]*subscriber
	seq        uint64
	maxPerUser int
	maxTotal   int
	closed     bool
	now        func() time.Time
}

// NewBroker constructs an empty SSE Broker with bounded per-user and global subscriber caps.
func NewBroker() *Broker {
	return &Broker{
		subs:       make(map[uint64]*subscriber),
		maxPerUser: DefaultMaxSubscribersPerUser,
		maxTotal:   DefaultMaxTotalSubscribers,
		now:        time.Now,
	}
}

// SetLimits overrides the per-user and global concurrent SSE subscriber caps (<=0 disables a cap).
func (b *Broker) SetLimits(maxPerUser, maxTotal int) {
	b.mu.Lock()
	b.maxPerUser = maxPerUser
	b.maxTotal = maxTotal
	b.mu.Unlock()
}

// Subscribe registers a listener for events visible to userID.
// Calling the returned unsubscribe function removes the listener and closes its channel.
func (b *Broker) Subscribe(userID string) (<-chan Event, func()) {
	return b.SubscribeDevice(userID, "")
}

// SubscribeDevice registers a listener for events visible to userID bound to a specific deviceID.
// Events published with a non-empty DeviceID are delivered strictly to subscribers whose deviceID matches.
// If the broker is closed or subscriber limits are exceeded, a closed channel is returned.
func (b *Broker) SubscribeDevice(userID, deviceID string) (<-chan Event, func()) {
	ch, cancel, err := b.TrySubscribeDevice(userID, deviceID)
	if err != nil {
		closedCh := make(chan Event)
		close(closedCh)
		return closedCh, func() {}
	}
	return ch, cancel
}

// TrySubscribeDevice registers a listener for (userID, deviceID), enforcing per-user and global
// concurrent SSE subscriber caps and returning ErrSubscriberLimitReached when exceeded.
func (b *Broker) TrySubscribeDevice(userID, deviceID string) (<-chan Event, func(), error) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		return nil, nil, errors.New("event broker closed")
	}
	if b.maxTotal > 0 && len(b.subs) >= b.maxTotal {
		b.mu.Unlock()
		return nil, nil, ErrSubscriberLimitReached
	}
	if userID != "" && b.maxPerUser > 0 {
		userCount := 0
		for _, existing := range b.subs {
			if existing.userID == userID {
				userCount++
			}
		}
		if userCount >= b.maxPerUser {
			b.mu.Unlock()
			return nil, nil, ErrSubscriberLimitReached
		}
	}
	b.seq++
	id := b.seq
	sub := &subscriber{
		userID:   userID,
		deviceID: strings.TrimSpace(deviceID),
		ch:       make(chan Event, 32),
	}
	b.subs[id] = sub
	b.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			b.mu.Lock()
			if s, ok := b.subs[id]; ok {
				delete(b.subs, id)
				close(s.ch)
			}
			b.mu.Unlock()
		})
	}
	return sub.ch, cancel, nil
}

// UserSubscriberCount returns the number of active connected SSE listeners for userID.
func (b *Broker) UserSubscriberCount(userID string) int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	n := 0
	for _, s := range b.subs {
		if s.userID == userID {
			n++
		}
	}
	return n
}

// SubscriberCount returns the number of active connected SSE listeners.
func (b *Broker) SubscriberCount() int {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return len(b.subs)
}

// Close terminates all active SSE subscriptions so long-lived HTTP event streams drain
// immediately during graceful server shutdown. Safe to call multiple times.
func (b *Broker) Close() {
	if b == nil {
		return
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return
	}
	b.closed = true
	for id, sub := range b.subs {
		delete(b.subs, id)
		close(sub.ch)
	}
}

// PublishToDevice delivers an event strictly to active SSE streams belonging to (userID, targetDeviceID).
// Non-target tabs and devices never receive the event payload.
func (b *Broker) PublishToDevice(userID, targetDeviceID string, ev Event) {
	ev.UserID = userID
	ev.DeviceID = strings.TrimSpace(targetDeviceID)
	b.Publish(ev)
}

// Publish delivers an event to all matching subscribers without ever blocking slow consumers.
func (b *Broker) Publish(ev Event) {
	if b == nil {
		return
	}
	if ev.ID == "" {
		if id, err := domain.NewUUID(); err == nil {
			ev.ID = id
		}
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = b.now().UTC()
	}
	targetDeviceID := strings.TrimSpace(ev.DeviceID)

	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return
	}
	for _, sub := range b.subs {
		if ev.UserID != "" && sub.userID != "" && ev.UserID != sub.userID {
			continue
		}
		if targetDeviceID != "" && sub.deviceID != targetDeviceID {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop for slow consumer to keep publisher latency bounded.
		}
	}
}
