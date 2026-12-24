package presence

import (
	"context"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DefaultDisconnectGrace keeps a device present briefly across page reloads or brief
// mobile background transitions so laptop UIs never flap on SSE reconnects.
const DefaultDisconnectGrace = 5 * time.Second

// Device represents a live connected browser/mobile/CLI client session for a user.
type Device struct {
	DeviceID    string    `json:"device_id"`
	UserID      string    `json:"user_id"`
	DeviceName  string    `json:"device_name"`
	Platform    string    `json:"platform"`
	IP          string    `json:"ip,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	ConnectedAt time.Time `json:"connected_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	TabCount    int       `json:"tab_count"`
}

type deviceKey struct {
	userID   string
	deviceID string
}

type trackedDevice struct {
	dev        Device
	conns      map[uint64]context.CancelFunc
	graceTimer *time.Timer
	graceGen   uint64
}

// Registry is a concurrency-safe in-memory registry of live connected client devices
// keyed by (userID, deviceID) with multi-tab ref-counting and disconnect grace timers.
type Registry struct {
	mu           sync.Mutex
	devices      map[deviceKey]*trackedDevice
	nextConnID   uint64
	gracePeriod  time.Duration
	now          func() time.Time
	onConnect    func(userID string, dev Device)
	onDisconnect func(userID string, dev Device)
	onUpdate     func(userID string, dev Device)
	closed       bool
}

// NewRegistry creates a connected-device presence registry. If gracePeriod <= 0,
// DefaultDisconnectGrace (5s) is used.
func NewRegistry(gracePeriod time.Duration) *Registry {
	if gracePeriod <= 0 {
		gracePeriod = DefaultDisconnectGrace
	}
	return &Registry{
		devices:     make(map[deviceKey]*trackedDevice),
		gracePeriod: gracePeriod,
		now:         time.Now,
	}
}

// SetClock overrides the time source (intended for deterministic tests).
func (r *Registry) SetClock(fn func() time.Time) {
	if fn != nil {
		r.mu.Lock()
		r.now = fn
		r.mu.Unlock()
	}
}

// SetOnConnect registers a callback fired when a device connects for the first time
// (or reconnects after its disconnect grace timer has already evicted it).
func (r *Registry) SetOnConnect(fn func(userID string, dev Device)) {
	r.mu.Lock()
	r.onConnect = fn
	r.mu.Unlock()
}

// SetOnDisconnect registers a callback fired when a device is evicted after its
// disconnect grace timer elapses or immediately upon ForceDisconnect.
func (r *Registry) SetOnDisconnect(fn func(userID string, dev Device)) {
	r.mu.Lock()
	r.onDisconnect = fn
	r.mu.Unlock()
}

// SetOnUpdate registers a callback fired when a connected device's metadata updates.
func (r *Registry) SetOnUpdate(fn func(userID string, dev Device)) {
	r.mu.Lock()
	r.onUpdate = fn
	r.mu.Unlock()
}

// Connect registers an active SSE tab/connection for (userID, deviceID).
// It ref-counts multiple tabs per deviceID and cancels any pending disconnect grace timer
// so page reloads never cause presence flapping.
func (r *Registry) Connect(
	userID, deviceID, name, platform, ip, ua string,
	cancelFn context.CancelFunc,
) (connID uint64, dev Device, firstConnect bool) {
	parsedName, parsedPlatform := ParseDeviceLabel(ua)
	cleanName := strings.TrimSpace(name)
	if cleanName == "" {
		cleanName = parsedName
	}
	cleanPlatform := strings.TrimSpace(strings.ToLower(platform))
	if cleanPlatform == "" {
		cleanPlatform = parsedPlatform
	}
	cleanIP := strings.TrimSpace(ip)
	cleanUA := strings.TrimSpace(ua)

	var (
		cbConnect func(string, Device)
		cbUpdate  func(string, Device)
		updated   bool
	)

	r.mu.Lock()
	r.nextConnID++
	connID = r.nextConnID

	cleanDeviceID := strings.TrimSpace(deviceID)
	if cleanDeviceID == "" {
		cleanDeviceID = "ephemeral-" + strconv.FormatUint(connID, 10)
	}
	now := r.now().UTC()
	key := deviceKey{userID: userID, deviceID: cleanDeviceID}

	if r.closed {
		r.mu.Unlock()
		if cancelFn != nil {
			cancelFn()
		}
		return connID, Device{
			DeviceID:    cleanDeviceID,
			UserID:      userID,
			DeviceName:  cleanName,
			Platform:    cleanPlatform,
			IP:          cleanIP,
			UserAgent:   cleanUA,
			ConnectedAt: now,
			LastSeenAt:  now,
		}, false
	}

	existing, ok := r.devices[key]
	if !ok {
		tracked := &trackedDevice{
			dev: Device{
				DeviceID:    cleanDeviceID,
				UserID:      userID,
				DeviceName:  cleanName,
				Platform:    cleanPlatform,
				IP:          cleanIP,
				UserAgent:   cleanUA,
				ConnectedAt: now,
				LastSeenAt:  now,
				TabCount:    1,
			},
			conns: map[uint64]context.CancelFunc{
				connID: cancelFn,
			},
		}
		r.devices[key] = tracked
		dev = tracked.dev
		firstConnect = true
		cbConnect = r.onConnect
	} else {
		if existing.graceTimer != nil {
			existing.graceTimer.Stop()
			existing.graceTimer = nil
			existing.graceGen++
		}
		existing.conns[connID] = cancelFn
		if cleanName != "" && cleanName != existing.dev.DeviceName {
			existing.dev.DeviceName = cleanName
			updated = true
		}
		if cleanPlatform != "" && cleanPlatform != existing.dev.Platform {
			existing.dev.Platform = cleanPlatform
			updated = true
		}
		if cleanIP != "" && cleanIP != existing.dev.IP {
			existing.dev.IP = cleanIP
			updated = true
		}
		if cleanUA != "" {
			existing.dev.UserAgent = cleanUA
		}
		existing.dev.LastSeenAt = now
		existing.dev.TabCount = len(existing.conns)
		dev = existing.dev
		if updated {
			cbUpdate = r.onUpdate
		}
	}
	r.mu.Unlock()

	if firstConnect && cbConnect != nil {
		cbConnect(userID, dev)
	} else if updated && cbUpdate != nil {
		cbUpdate(userID, dev)
	}
	return connID, dev, firstConnect
}

// Disconnect releases a previously connected tab/stream connID. When a device's active tab
// count drops to zero, a disconnect grace timer starts; if no tab reconnects before the
// grace period expires, the device is evicted and onDisconnect is invoked.
func (r *Registry) Disconnect(userID, deviceID string, connID uint64) {
	key := deviceKey{userID: userID, deviceID: strings.TrimSpace(deviceID)}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.closed {
		return
	}
	tracked, ok := r.devices[key]
	if !ok {
		return
	}
	if connID != 0 {
		if _, exists := tracked.conns[connID]; !exists {
			return
		}
		delete(tracked.conns, connID)
	} else {
		for id := range tracked.conns {
			delete(tracked.conns, id)
			break
		}
	}
	tracked.dev.TabCount = len(tracked.conns)
	tracked.dev.LastSeenAt = r.now().UTC()

	if len(tracked.conns) == 0 {
		if tracked.graceTimer != nil {
			tracked.graceTimer.Stop()
		}
		tracked.graceGen++
		gen := tracked.graceGen
		tracked.graceTimer = time.AfterFunc(r.gracePeriod, func() {
			r.finishGraceDisconnect(key, tracked, gen)
		})
	}
}

func (r *Registry) finishGraceDisconnect(key deviceKey, target *trackedDevice, gen uint64) {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	cur, ok := r.devices[key]
	if !ok || cur != target || cur.graceGen != gen || len(cur.conns) > 0 {
		r.mu.Unlock()
		return
	}
	delete(r.devices, key)
	dev := cur.dev
	dev.TabCount = 0
	cb := r.onDisconnect
	r.mu.Unlock()

	if cb != nil {
		cb(key.userID, dev)
	}
}

// List returns all currently tracked devices for userID (including devices within their
// brief reload grace window) sorted deterministically by ConnectedAt then DeviceID.
func (r *Registry) List(userID string) []Device {
	r.mu.Lock()
	out := make([]Device, 0)
	for k, tracked := range r.devices {
		if k.userID == userID {
			out = append(out, tracked.dev)
		}
	}
	r.mu.Unlock()

	sort.Slice(out, func(i, j int) bool {
		if !out[i].ConnectedAt.Equal(out[j].ConnectedAt) {
			return out[i].ConnectedAt.Before(out[j].ConnectedAt)
		}
		return out[i].DeviceID < out[j].DeviceID
	})
	return out
}

// Get returns a snapshot of a specific connected device owned by userID.
func (r *Registry) Get(userID, deviceID string) (Device, bool) {
	key := deviceKey{userID: userID, deviceID: strings.TrimSpace(deviceID)}
	r.mu.Lock()
	defer r.mu.Unlock()
	tracked, ok := r.devices[key]
	if !ok {
		return Device{}, false
	}
	return tracked.dev, true
}

// ForceDisconnect immediately cancels all active SSE contexts for (userID, deviceID),
// removes the device without waiting for the grace timer, and fires onDisconnect.
func (r *Registry) ForceDisconnect(userID, deviceID string) bool {
	key := deviceKey{userID: userID, deviceID: strings.TrimSpace(deviceID)}

	r.mu.Lock()
	tracked, ok := r.devices[key]
	if !ok {
		r.mu.Unlock()
		return false
	}
	if tracked.graceTimer != nil {
		tracked.graceTimer.Stop()
		tracked.graceTimer = nil
	}
	tracked.graceGen++
	cancels := make([]context.CancelFunc, 0, len(tracked.conns))
	for _, fn := range tracked.conns {
		if fn != nil {
			cancels = append(cancels, fn)
		}
	}
	dev := tracked.dev
	dev.TabCount = 0
	cb := r.onDisconnect
	delete(r.devices, key)
	r.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
	if cb != nil {
		cb(userID, dev)
	}
	return true
}

// Close stops all pending grace timers and cancels all active SSE contexts cleanly.
func (r *Registry) Close() {
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	r.closed = true
	var cancels []context.CancelFunc
	for _, tracked := range r.devices {
		if tracked.graceTimer != nil {
			tracked.graceTimer.Stop()
			tracked.graceTimer = nil
		}
		tracked.graceGen++
		for _, fn := range tracked.conns {
			if fn != nil {
				cancels = append(cancels, fn)
			}
		}
	}
	r.devices = make(map[deviceKey]*trackedDevice)
	r.mu.Unlock()

	for _, cancel := range cancels {
		cancel()
	}
}

// ParseDeviceLabel extracts a concise human-readable device label and normalized platform
// from an HTTP User-Agent string (e.g., "iPhone · Safari", "Android · Chrome", "macOS · Safari").
func ParseDeviceLabel(ua string) (name, platform string) {
	trimmed := strings.TrimSpace(ua)
	if trimmed == "" {
		return "Unknown Device", "unknown"
	}
	low := strings.ToLower(trimmed)

	var device string
	switch {
	case strings.Contains(low, "iphone"):
		device = "iPhone"
		platform = "ios"
	case strings.Contains(low, "ipad"):
		device = "iPad"
		platform = "ios"
	case strings.Contains(low, "android"):
		device = "Android"
		platform = "android"
	case strings.Contains(low, "cros"):
		device = "ChromeOS"
		platform = "chromeos"
	case strings.Contains(low, "windows"):
		device = "Windows"
		platform = "windows"
	case strings.Contains(low, "macintosh") || strings.Contains(low, "mac os x"):
		device = "macOS"
		platform = "macos"
	case strings.Contains(low, "linux") || strings.Contains(low, "x11"):
		device = "Linux"
		platform = "linux"
	case strings.Contains(low, "go-share") || strings.Contains(low, "curl/") || strings.Contains(low, "go-http-client"):
		return "Go-Share CLI", "cli"
	default:
		device = "Device"
		platform = "unknown"
	}

	var browser string
	switch {
	case strings.Contains(low, "crios/"):
		browser = "Chrome"
	case strings.Contains(low, "fxios/"):
		browser = "Firefox"
	case strings.Contains(low, "edgios/") || strings.Contains(low, "edga/") || strings.Contains(low, "edg/"):
		browser = "Edge"
	case strings.Contains(low, "opr/") || strings.Contains(low, "opera"):
		browser = "Opera"
	case strings.Contains(low, "firefox/"):
		browser = "Firefox"
	case strings.Contains(low, "chrome/") || strings.Contains(low, "chromium/"):
		browser = "Chrome"
	case strings.Contains(low, "safari/"):
		browser = "Safari"
	}

	if browser != "" {
		return fmt.Sprintf("%s · %s", device, browser), platform
	}
	return device, platform
}
