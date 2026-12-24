package events

import (
	"sync"
	"time"

	"go-share/internal/domain"
)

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
	TypeDeviceConnected      = "device.connected"
	TypeDeviceDisconnected   = "device.disconnected"
	TypeDeviceUpdated        = "device.updated"
	TypeDeviceFileOffer      = "device.file_offer"
)

// Event represents a real-time notification pushed to connected SSE clients.
type Event struct {
	ID        string    `json:"id"`
	Type      string    `json:"type"`
	UserID    string    `json:"-"` // empty broadcasts to all connected users
	Timestamp time.Time `json:"timestamp"`
	Data      any       `json:"data,omitempty"`
}

type subscriber struct {
	userID string
	ch     chan Event
}

// Broker is a concurrency-safe in-memory pub/sub hub for Server-Sent Events (SSE).
type Broker struct {
	mu     sync.RWMutex
	subs   map[uint64]*subscriber
	seq    uint64
	closed bool
	now    func() time.Time
}

// NewBroker constructs an empty SSE Broker.
func NewBroker() *Broker {
	return &Broker{
		subs: make(map[uint64]*subscriber),
		now:  time.Now,
	}
}

// Subscribe registers a listener for events visible to userID.
// Calling the returned unsubscribe function removes the listener and closes its channel.
func (b *Broker) Subscribe(userID string) (<-chan Event, func()) {
	b.mu.Lock()
	if b.closed {
		b.mu.Unlock()
		ch := make(chan Event)
		close(ch)
		return ch, func() {}
	}
	b.seq++
	id := b.seq
	sub := &subscriber{
		userID: userID,
		ch:     make(chan Event, 32),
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
	return sub.ch, cancel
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

	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.closed {
		return
	}
	for _, sub := range b.subs {
		if ev.UserID != "" && sub.userID != "" && ev.UserID != sub.userID {
			continue
		}
		select {
		case sub.ch <- ev:
		default:
			// Drop for slow consumer to keep publisher latency bounded.
		}
	}
}
