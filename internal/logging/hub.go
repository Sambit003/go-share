package logging

import (
	"bytes"
	"errors"
	"sync"
	"time"
)

const (
	DefaultRingCapacity = 1000
	MaxHubSubscribers   = 32
)

// ErrSubscriberLimitReached is returned when too many concurrent live log streams are attached.
var ErrSubscriberLimitReached = errors.New("maximum number of concurrent live log streams reached")

// Entry represents a single structured log line emitted by the server.
type Entry struct {
	Seq     uint64         `json:"seq"`
	Time    time.Time      `json:"time"`
	Level   string         `json:"level"`
	Message string         `json:"msg"`
	Attrs   map[string]any `json:"attrs,omitempty"`
	RawJSON string         `json:"raw_json,omitempty"`
}

type hubSub struct {
	ch     chan Entry
	filter Filter
}

// Hub maintains a bounded in-memory ring buffer of recent structured log entries and fans out
// live log records to SSE subscribers without ever blocking slog callers.
type Hub struct {
	mu      sync.RWMutex
	ring    []Entry
	cap     int
	head    int
	count   int
	seq     uint64
	subs    map[uint64]*hubSub
	subSeq  uint64
	closed  bool
}

// NewHub constructs an in-memory live log hub retaining up to capacity recent entries.
func NewHub(capacity int) *Hub {
	if capacity <= 0 {
		capacity = DefaultRingCapacity
	}
	return &Hub{
		ring: make([]Entry, capacity),
		cap:  capacity,
		subs: make(map[uint64]*hubSub),
	}
}

// PublishLine parses a JSONL slog line, appends it to the ring buffer, and broadcasts it to live subscribers.
func (h *Hub) PublishLine(rawLine string) {
	if h == nil {
		return
	}
	entry, ok := ParseEntry(rawLine)
	if !ok {
		return
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		return
	}
	h.seq++
	entry.Seq = h.seq
	h.ring[h.head] = entry
	h.head = (h.head + 1) % h.cap
	if h.count < h.cap {
		h.count++
	}
	for _, sub := range h.subs {
		if !sub.filter.Matches(entry) {
			continue
		}
		select {
		case sub.ch <- entry:
		default:
			// Drop for slow consumer so server logging never blocks.
		}
	}
	h.mu.Unlock()
}

// Snapshot returns up to tail recent buffered entries matching filter in chronological order.
func (h *Hub) Snapshot(tail int, filter Filter) []Entry {
	if h == nil {
		return nil
	}
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.snapshotLocked(tail, filter)
}

func (h *Hub) snapshotLocked(tail int, filter Filter) []Entry {
	if h.count == 0 {
		return nil
	}
	start := (h.head - h.count + h.cap) % h.cap
	matched := make([]Entry, 0, h.count)
	for i := 0; i < h.count; i++ {
		e := h.ring[(start+i)%h.cap]
		if filter.Matches(e) {
			matched = append(matched, e)
		}
	}
	if tail > 0 && len(matched) > tail {
		matched = matched[len(matched)-tail:]
	}
	return matched
}

// Subscribe atomically returns up to tail historical matching entries plus a live channel for subsequent entries.
func (h *Hub) Subscribe(tail int, filter Filter) ([]Entry, <-chan Entry, func(), error) {
	if h == nil {
		ch := make(chan Entry)
		close(ch)
		return nil, ch, func() {}, nil
	}

	h.mu.Lock()
	if h.closed {
		h.mu.Unlock()
		ch := make(chan Entry)
		close(ch)
		return nil, ch, func() {}, nil
	}
	if len(h.subs) >= MaxHubSubscribers {
		h.mu.Unlock()
		return nil, nil, nil, ErrSubscriberLimitReached
	}

	history := h.snapshotLocked(tail, filter)
	h.subSeq++
	id := h.subSeq
	sub := &hubSub{
		ch:     make(chan Entry, 128),
		filter: filter,
	}
	h.subs[id] = sub
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if s, ok := h.subs[id]; ok {
				delete(h.subs, id)
				close(s.ch)
			}
			h.mu.Unlock()
		})
	}
	return history, sub.ch, cancel, nil
}

// Close terminates all active live log subscriptions so HTTP SSE streams drain immediately on shutdown.
func (h *Hub) Close() {
	if h == nil {
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		return
	}
	h.closed = true
	for id, sub := range h.subs {
		delete(h.subs, id)
		close(sub.ch)
	}
}

// hubLineWriter adapts an io.Writer (fed by slog.NewJSONHandler) to Hub.PublishLine.
type hubLineWriter struct {
	mu  sync.Mutex
	hub *Hub
	buf bytes.Buffer
}

func (w *hubLineWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	_, _ = w.buf.Write(p)
	for {
		data := w.buf.Bytes()
		idx := bytes.IndexByte(data, '\n')
		if idx < 0 {
			break
		}
		line := string(data[:idx])
		w.buf.Next(idx + 1)
		w.hub.PublishLine(line)
	}
	return len(p), nil
}
