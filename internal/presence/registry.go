package presence

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

// DefaultDisconnectGrace keeps a device present briefly across page reloads or brief
// mobile background transitions so laptop UIs never flap on SSE reconnects.
const (
	DefaultDisconnectGrace  = 5 * time.Second
	maxDeviceLabelRunes     = 64
	maxDevicePlatformRunes  = 32
	maxDeviceHints          = 8192
	maxDeviceNameStoreBytes = 64 << 10
	maxPersistedDeviceNames = 256
)

// Device represents a live connected browser/mobile/CLI client session for a user.
type Device struct {
	DeviceID    string    `json:"device_id"`
	UserID      string    `json:"user_id"`
	DeviceName  string    `json:"device_name"`
	DeviceModel string    `json:"device_model,omitempty"`
	Platform    string    `json:"platform"`
	IP          string    `json:"ip,omitempty"`
	UserAgent   string    `json:"user_agent,omitempty"`
	ConnectedAt time.Time `json:"connected_at"`
	LastSeenAt  time.Time `json:"last_seen_at"`
	TabCount    int       `json:"tab_count"`
}

// DeviceSession is an alias for Device.
type DeviceSession = Device

// ConnectInput captures metadata for registering a live client device stream.
type ConnectInput struct {
	UserID      string
	DeviceID    string
	DeviceName  string
	DeviceModel string
	Platform    string
	IP          string
	UserAgent   string
	CancelFn    context.CancelFunc
}

type deviceKey struct {
	userID   string
	deviceID string
}

type deviceHint struct {
	deviceName    string
	deviceModel   string
	platform      string
	customRenamed bool
	updatedAt     time.Time
}

type trackedDevice struct {
	dev           Device
	conns         map[uint64]context.CancelFunc
	graceTimer    *time.Timer
	graceGen      uint64
	customRenamed bool
}

// Registry is a concurrency-safe in-memory registry of live connected client devices
// keyed by (userID, deviceID) with multi-tab ref-counting and disconnect grace timers.
type Registry struct {
	storeMu       sync.Mutex
	mu            sync.Mutex
	devices       map[deviceKey]*trackedDevice
	hints         map[deviceKey]deviceHint
	nameStorePath string
	nextConnID    uint64
	gracePeriod   time.Duration
	now           func() time.Time
	onConnect     func(userID string, dev Device)
	onDisconnect  func(userID string, dev Device)
	onUpdate      func(userID string, dev Device)
	closed        bool
}

type persistedDeviceName struct {
	UserID     string    `json:"user_id"`
	DeviceID   string    `json:"device_id"`
	DeviceName string    `json:"device_name"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type persistedDeviceNamesFile struct {
	Entries []persistedDeviceName `json:"entries"`
}

// NewRegistry creates a connected-device presence registry. If gracePeriod <= 0,
// DefaultDisconnectGrace (5s) is used.
func NewRegistry(gracePeriod time.Duration) *Registry {
	if gracePeriod <= 0 {
		gracePeriod = DefaultDisconnectGrace
	}
	return &Registry{
		devices:     make(map[deviceKey]*trackedDevice),
		hints:       make(map[deviceKey]deviceHint),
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

// SetNameStorePath configures durable persistence for custom-renamed connected devices
// (e.g. "<stateDir>/device-names.json"). If the file exists, its sanitized entries are
// loaded into r.hints with customRenamed=true so custom names survive server restarts
// and immediately apply on reconnect. Refuses symlinks, non-regular files, and files > 64 KiB.
func (r *Registry) SetNameStorePath(path string) error {
	cleanPath := strings.TrimSpace(path)
	r.storeMu.Lock()
	defer r.storeMu.Unlock()

	if cleanPath == "" {
		r.mu.Lock()
		r.nameStorePath = ""
		r.mu.Unlock()
		return nil
	}

	entries, err := loadDeviceNameStore(cleanPath)
	if err != nil {
		return err
	}

	r.mu.Lock()
	defer r.mu.Unlock()
	r.nameStorePath = cleanPath
	now := r.now().UTC()
	for i, entry := range entries {
		if i >= maxPersistedDeviceNames {
			break
		}
		uid := strings.TrimSpace(entry.UserID)
		did := strings.TrimSpace(entry.DeviceID)
		cleanName := SanitizeDeviceLabel(entry.DeviceName)
		if uid == "" || did == "" || cleanName == "" {
			continue
		}
		ts := entry.UpdatedAt.UTC()
		if ts.IsZero() {
			ts = now
		}
		key := deviceKey{userID: uid, deviceID: did}
		existingHint := r.hints[key]
		existingHint.deviceName = cleanName
		existingHint.customRenamed = true
		existingHint.updatedAt = ts
		r.setHintLocked(key, existingHint)
		if tracked, ok := r.devices[key]; ok {
			tracked.dev.DeviceName = cleanName
			tracked.customRenamed = true
		}
	}
	return nil
}

func loadDeviceNameStore(path string) ([]persistedDeviceName, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular device name store %s", path)
	}
	if fi.Size() > maxDeviceNameStoreBytes {
		return nil, fmt.Errorf("device name store %s exceeds maximum size (%d bytes)", path, maxDeviceNameStoreBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	defer f.Close()

	openFI, statErr := f.Stat()
	if statErr != nil {
		return nil, statErr
	}
	if !openFI.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to read non-regular device name store %s", path)
	}
	if openFI.Size() > maxDeviceNameStoreBytes {
		return nil, fmt.Errorf("device name store %s exceeds maximum size (%d bytes)", path, maxDeviceNameStoreBytes)
	}

	raw, err := io.ReadAll(io.LimitReader(f, maxDeviceNameStoreBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maxDeviceNameStoreBytes {
		return nil, fmt.Errorf("device name store %s exceeds maximum size (%d bytes)", path, maxDeviceNameStoreBytes)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}

	var parsed persistedDeviceNamesFile
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, fmt.Errorf("parse device name store: %w", err)
	}
	return parsed.Entries, nil
}

func writeDeviceNameStore(path string, entries []persistedDeviceName) error {
	if fi, err := os.Lstat(path); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular()) {
		return fmt.Errorf("refusing to overwrite non-regular device name store %s", path)
	}

	sort.Slice(entries, func(i, j int) bool {
		if !entries[i].UpdatedAt.Equal(entries[j].UpdatedAt) {
			return entries[i].UpdatedAt.After(entries[j].UpdatedAt)
		}
		if entries[i].UserID != entries[j].UserID {
			return entries[i].UserID < entries[j].UserID
		}
		return entries[i].DeviceID < entries[j].DeviceID
	})
	if len(entries) > maxPersistedDeviceNames {
		entries = entries[:maxPersistedDeviceNames]
	}

	var raw []byte
	for {
		var err error
		raw, err = json.MarshalIndent(persistedDeviceNamesFile{Entries: entries}, "", "  ")
		if err != nil {
			return err
		}
		raw = append(raw, '\n')
		if int64(len(raw)) <= maxDeviceNameStoreBytes || len(entries) == 0 {
			break
		}
		entries = entries[:len(entries)-1]
	}
	if int64(len(raw)) > maxDeviceNameStoreBytes {
		return fmt.Errorf("device name store exceeds maximum size (%d bytes)", maxDeviceNameStoreBytes)
	}

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create device name store directory: %w", err)
	}
	f, err := os.CreateTemp(dir, ".device-names-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp device name store: %w", err)
	}
	tmpPath := f.Name()
	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("chmod temp device name store: %w", err)
		}
	}
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("write temp device name store: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync temp device name store: %w", err)
	}
	closed = true
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp device name store: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("commit device name store: %w", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, 0o600)
	}
	cleanup = false
	return nil
}

func (r *Registry) persistDeviceNames() error {
	r.storeMu.Lock()
	defer r.storeMu.Unlock()

	r.mu.Lock()
	path := r.nameStorePath
	if path == "" {
		r.mu.Unlock()
		return nil
	}
	entries := make([]persistedDeviceName, 0)
	for k, h := range r.hints {
		if !h.customRenamed || h.deviceName == "" || k.userID == "" || k.deviceID == "" {
			continue
		}
		entries = append(entries, persistedDeviceName{
			UserID:     k.userID,
			DeviceID:   k.deviceID,
			DeviceName: h.deviceName,
			UpdatedAt:  h.updatedAt.UTC(),
		})
	}
	r.mu.Unlock()

	return writeDeviceNameStore(path, entries)
}

// Connect registers an active SSE tab/connection for (userID, deviceID).
// It ref-counts multiple tabs per deviceID and cancels any pending disconnect grace timer
// so page reloads never cause presence flapping.
func (r *Registry) Connect(
	userID, deviceID, name, platform, ip, ua string,
	cancelFn context.CancelFunc,
) (connID uint64, dev Device, firstConnect bool) {
	return r.ConnectWithInput(ConnectInput{
		UserID:     userID,
		DeviceID:   deviceID,
		DeviceName: name,
		Platform:   platform,
		IP:         ip,
		UserAgent:  ua,
		CancelFn:   cancelFn,
	})
}

// ConnectWithInput registers an active SSE tab/connection with full device metadata
// including optional hardware DeviceModel.
func (r *Registry) ConnectWithInput(in ConnectInput) (connID uint64, dev Device, firstConnect bool) {
	parsedName, parsedPlatform := ParseDeviceLabel(in.UserAgent)
	cleanModel := ParseClientHintModel(in.DeviceModel)
	if cleanModel == "" && in.UserAgent != "" {
		cleanModel = ExtractUADeviceModel(in.UserAgent)
	}
	rawName := SanitizeDeviceLabel(in.DeviceName)
	cleanPlatform := sanitizePlatform(in.Platform)
	if cleanPlatform == "" {
		cleanPlatform = parsedPlatform
	}
	cleanIP := strings.TrimSpace(in.IP)
	cleanUA := strings.TrimSpace(in.UserAgent)

	var (
		cbConnect func(string, Device)
		cbUpdate  func(string, Device)
		updated   bool
	)

	r.mu.Lock()
	r.nextConnID++
	connID = r.nextConnID

	cleanDeviceID := strings.TrimSpace(in.DeviceID)
	if cleanDeviceID == "" {
		cleanDeviceID = "ephemeral-" + strconv.FormatUint(connID, 10)
	}
	now := r.now().UTC()
	key := deviceKey{userID: in.UserID, deviceID: cleanDeviceID}

	hint, hasHint := r.hints[key]
	if cleanModel == "" && hasHint && hint.deviceModel != "" {
		cleanModel = hint.deviceModel
	}
	if cleanPlatform == "unknown" && hasHint && hint.platform != "" {
		cleanPlatform = hint.platform
	}

	resolvedName := rawName
	if hasHint && hint.customRenamed && hint.deviceName != "" {
		resolvedName = hint.deviceName
	} else if (resolvedName == "" || IsGenericDeviceName(resolvedName)) && hasHint && hint.deviceName != "" && !IsGenericDeviceName(hint.deviceName) {
		resolvedName = hint.deviceName
	}
	if resolvedName == "" {
		if cleanModel != "" {
			resolvedName = cleanModel
		} else {
			resolvedName = parsedName
		}
	} else if IsGenericDeviceName(resolvedName) && cleanModel != "" {
		resolvedName = cleanModel
	}

	if r.closed {
		r.mu.Unlock()
		if in.CancelFn != nil {
			in.CancelFn()
		}
		return connID, Device{
			DeviceID:    cleanDeviceID,
			UserID:      in.UserID,
			DeviceName:  resolvedName,
			DeviceModel: cleanModel,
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
				UserID:      in.UserID,
				DeviceName:  resolvedName,
				DeviceModel: cleanModel,
				Platform:    cleanPlatform,
				IP:          cleanIP,
				UserAgent:   cleanUA,
				ConnectedAt: now,
				LastSeenAt:  now,
				TabCount:    1,
			},
			conns: map[uint64]context.CancelFunc{
				connID: in.CancelFn,
			},
			customRenamed: hasHint && hint.customRenamed,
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
		existing.conns[connID] = in.CancelFn

		if cleanModel != "" && cleanModel != existing.dev.DeviceModel {
			existing.dev.DeviceModel = cleanModel
			updated = true
		}

		// Update display name carefully: upgrade generic labels to real models/custom names,
		// and never overwrite an explicit Rename or custom name on tab reconnect.
		if existing.customRenamed {
			// Preserve explicit custom name across additional tabs and reconnects.
		} else if IsGenericDeviceName(existing.dev.DeviceName) {
			if resolvedName != "" && resolvedName != existing.dev.DeviceName {
				existing.dev.DeviceName = resolvedName
				updated = true
			}
		} else if resolvedName != "" && !IsGenericDeviceName(resolvedName) && resolvedName != existing.dev.DeviceName {
			existing.dev.DeviceName = resolvedName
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
		cbConnect(in.UserID, dev)
	} else if updated && cbUpdate != nil {
		cbUpdate(in.UserID, dev)
	}
	return connID, dev, firstConnect
}

// RememberHint stores resolved device metadata (e.g. captured during mobile-claim)
// so a subsequent SSE stream connection for (userID, deviceID) inherits the hardware model
// even if the EventSource request omits Client Hints. If the device is already connected,
// it updates the live session and emits onUpdate.
func (r *Registry) RememberHint(userID, deviceID, name, model, platform string) {
	uid := strings.TrimSpace(userID)
	did := strings.TrimSpace(deviceID)
	if uid == "" || did == "" {
		return
	}
	cleanModel := ParseClientHintModel(model)
	cleanName := SanitizeDeviceLabel(name)
	if cleanName != "" && IsGenericDeviceName(cleanName) && cleanModel != "" {
		cleanName = cleanModel
	}
	cleanPlatform := sanitizePlatform(platform)
	if cleanName == "" && cleanModel == "" && cleanPlatform == "" {
		return
	}

	key := deviceKey{userID: uid, deviceID: did}
	var (
		cbUpdate func(string, Device)
		dev      Device
		updated  bool
	)

	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return
	}
	now := r.now().UTC()
	existingHint := r.hints[key]
	merged := existingHint
	merged.updatedAt = now
	if cleanModel != "" {
		merged.deviceModel = cleanModel
	}
	if cleanPlatform != "" {
		merged.platform = cleanPlatform
	}
	if cleanName != "" {
		if !existingHint.customRenamed {
			if merged.deviceName == "" || IsGenericDeviceName(merged.deviceName) || !IsGenericDeviceName(cleanName) {
				merged.deviceName = cleanName
			}
		}
	}
	r.setHintLocked(key, merged)

	if tracked, ok := r.devices[key]; ok {
		if cleanModel != "" && cleanModel != tracked.dev.DeviceModel {
			tracked.dev.DeviceModel = cleanModel
			updated = true
		}
		if !tracked.customRenamed && cleanName != "" && !IsGenericDeviceName(cleanName) && IsGenericDeviceName(tracked.dev.DeviceName) {
			tracked.dev.DeviceName = cleanName
			updated = true
		}
		if cleanPlatform != "" && tracked.dev.Platform == "unknown" {
			tracked.dev.Platform = cleanPlatform
			updated = true
		}
		if updated {
			tracked.dev.LastSeenAt = now
			dev = tracked.dev
			cbUpdate = r.onUpdate
		}
	}
	r.mu.Unlock()

	if updated && cbUpdate != nil {
		cbUpdate(uid, dev)
	}
}

func (r *Registry) setHintLocked(key deviceKey, hint deviceHint) {
	if r.hints == nil {
		r.hints = make(map[deviceKey]deviceHint)
	}
	if _, exists := r.hints[key]; !exists && len(r.hints) >= maxDeviceHints {
		var oldestKey deviceKey
		var oldestAt time.Time
		first := true
		for k, v := range r.hints {
			if first || v.updatedAt.Before(oldestAt) {
				oldestKey = k
				oldestAt = v.updatedAt
				first = false
			}
		}
		if !first {
			delete(r.hints, oldestKey)
		}
	}
	r.hints[key] = hint
}

// Rename updates the display name of an active device strictly owned by userID,
// preserves the custom name across reconnects, and invokes onUpdate.
func (r *Registry) Rename(userID, deviceID, name string) (*DeviceSession, bool) {
	uid := strings.TrimSpace(userID)
	did := strings.TrimSpace(deviceID)
	cleanName := SanitizeDeviceLabel(name)
	if uid == "" || did == "" || cleanName == "" {
		return nil, false
	}

	key := deviceKey{userID: uid, deviceID: did}
	r.mu.Lock()
	if r.closed {
		r.mu.Unlock()
		return nil, false
	}
	tracked, ok := r.devices[key]
	if !ok {
		r.mu.Unlock()
		return nil, false
	}
	now := r.now().UTC()
	tracked.dev.DeviceName = cleanName
	tracked.dev.LastSeenAt = now
	tracked.customRenamed = true
	r.setHintLocked(key, deviceHint{
		deviceName:    cleanName,
		deviceModel:   tracked.dev.DeviceModel,
		platform:      tracked.dev.Platform,
		customRenamed: true,
		updatedAt:     now,
	})
	dev := tracked.dev
	cb := r.onUpdate
	r.mu.Unlock()

	_ = r.persistDeviceNames()

	if cb != nil {
		cb(uid, dev)
	}
	return &dev, true
}

// IsOwnedByOther reports whether deviceID is currently active under a different userID.
func (r *Registry) IsOwnedByOther(userID, deviceID string) bool {
	uid := strings.TrimSpace(userID)
	did := strings.TrimSpace(deviceID)
	if did == "" {
		return false
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for k := range r.devices {
		if k.deviceID == did && k.userID != uid {
			return true
		}
	}
	return false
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
	hadCustomHint := r.hints[key].customRenamed
	delete(r.devices, key)
	delete(r.hints, key)
	r.mu.Unlock()

	if hadCustomHint {
		_ = r.persistDeviceNames()
	}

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
	r.hints = make(map[deviceKey]deviceHint)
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

func isDisallowedControlRune(r rune) bool {
	if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
		return true
	}
	switch {
	case r >= 0x202A && r <= 0x202E,
		r >= 0x2066 && r <= 0x2069,
		r == 0x200E, r == 0x200F, r == 0xFEFF:
		return true
	}
	return false
}

func isHTMLMetaRune(r rune) bool {
	switch r {
	case '<', '>', '&', '"', '\'', '`':
		return true
	default:
		return false
	}
}

func isPlaceholderDeviceModel(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "k", "unknown", "generic", "android", "linux", "mobile", "tablet", "device", "browser":
		return true
	default:
		return false
	}
}

func sanitizePlatform(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var out []rune
	for _, r := range s {
		if isDisallowedControlRune(r) || isHTMLMetaRune(r) {
			continue
		}
		out = append(out, r)
		if len(out) >= maxDevicePlatformRunes {
			break
		}
	}
	return strings.TrimSpace(string(out))
}

// ParseClientHintModel strictly parses an RFC 8941 Structured Field String from
// Sec-CH-UA-Model (or a client-supplied device_model value). It strips surrounding
// quotes and valid RFC 8941 escapes, trims whitespace, rejects Chrome's reduced-UA
// "K" placeholder as well as control/HTML characters, and caps length to 64 runes.
func ParseClientHintModel(header string) string {
	s := strings.TrimSpace(header)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if len(s) < 2 || !strings.HasSuffix(s, `"`) {
			return ""
		}
		inner := s[1 : len(s)-1]
		var b strings.Builder
		b.Grow(len(inner))
		for i := 0; i < len(inner); i++ {
			if inner[i] == '\\' {
				if i+1 >= len(inner) {
					return ""
				}
				next := inner[i+1]
				if next != '\\' && next != '"' {
					return ""
				}
				b.WriteByte(next)
				i++
				continue
			}
			if inner[i] == '"' {
				return ""
			}
			b.WriteByte(inner[i])
		}
		s = b.String()
	}
	if !utf8.ValidString(s) {
		return ""
	}
	var out []rune
	prevSpace := false
	for _, r := range s {
		if isDisallowedControlRune(r) || isHTMLMetaRune(r) {
			return ""
		}
		if unicode.IsSpace(r) {
			if r != ' ' {
				return ""
			}
			if len(out) == 0 || prevSpace {
				continue
			}
			out = append(out, ' ')
			prevSpace = true
			continue
		}
		prevSpace = false
		out = append(out, r)
	}
	clean := strings.TrimSpace(string(out))
	if clean == "" {
		return ""
	}
	runes := []rune(clean)
	if len(runes) > maxDeviceLabelRunes {
		clean = strings.TrimSpace(string(runes[:maxDeviceLabelRunes]))
	}
	if clean == "" || isPlaceholderDeviceModel(clean) {
		return ""
	}
	return clean
}

// SanitizeDeviceLabel cleans a device display name by stripping control characters,
// bidi overrides, and HTML angle brackets, collapsing whitespace, and capping length to 64 runes.
func SanitizeDeviceLabel(raw string) string {
	if !utf8.ValidString(raw) {
		raw = strings.ToValidUTF8(raw, "")
	}
	var out []rune
	prevSpace := false
	for _, r := range raw {
		if isDisallowedControlRune(r) || r == '<' || r == '>' {
			continue
		}
		if unicode.IsSpace(r) {
			if len(out) == 0 || prevSpace {
				continue
			}
			out = append(out, ' ')
			prevSpace = true
			continue
		}
		prevSpace = false
		out = append(out, r)
	}
	clean := strings.TrimSpace(string(out))
	if clean == "" {
		return ""
	}
	runes := []rune(clean)
	if len(runes) > maxDeviceLabelRunes {
		clean = strings.TrimSpace(string(runes[:maxDeviceLabelRunes]))
	}
	return clean
}

// IsGenericDeviceName reports whether name is a generic auto-derived placeholder label
// (such as "", "Android · Chrome", "Android · Browser", "Android", "Browser", "Mobile Device")
// that should automatically upgrade to a detected hardware model.
func IsGenericDeviceName(name string) bool {
	low := strings.ToLower(strings.TrimSpace(name))
	switch low {
	case "", "android", "android phone", "android tablet", "android device",
		"browser", "web browser", "mobile browser", "mobile", "mobile device",
		"phone", "smartphone", "tablet", "device", "unknown", "unknown device",
		"connected device", "chrome", "firefox", "safari", "edge", "opera", "brave", "samsung internet":
		return true
	}
	for _, prefix := range []string{
		"android · ", "android - ",
		"device · ", "device - ",
		"mobile · ", "mobile - ",
	} {
		if strings.HasPrefix(low, prefix) {
			return true
		}
	}
	return false
}

// ExtractUADeviceModel extracts a legacy Android hardware model token from a User-Agent string
// (e.g. "(Linux; Android 14; RMX3851 Build/...)" -> "RMX3851"), strictly skipping Chrome's
// reduced-UA "K" placeholder and generic tokens like "Mobile" or locale tags.
func ExtractUADeviceModel(ua string) string {
	openIdx := strings.IndexByte(ua, '(')
	if openIdx < 0 {
		return ""
	}
	closeIdx := strings.IndexByte(ua[openIdx+1:], ')')
	if closeIdx <= 0 {
		return ""
	}
	comment := ua[openIdx+1 : openIdx+1+closeIdx]
	parts := strings.Split(comment, ";")
	androidIdx := -1
	for i, p := range parts {
		if strings.Contains(strings.ToLower(strings.TrimSpace(p)), "android") {
			androidIdx = i
			break
		}
	}
	if androidIdx < 0 {
		return ""
	}
	for i := androidIdx + 1; i < len(parts); i++ {
		cand := strings.TrimSpace(parts[i])
		if cand == "" {
			continue
		}
		low := strings.ToLower(cand)
		if low == "u" || low == "wv" || low == "mobile" || low == "tablet" || low == "tv" ||
			strings.HasPrefix(low, "rv:") || isUALocaleToken(cand) {
			continue
		}
		if bIdx := strings.Index(low, " build/"); bIdx > 0 {
			cand = strings.TrimSpace(cand[:bIdx])
		}
		if model := ParseClientHintModel(cand); model != "" {
			return model
		}
	}
	return ""
}

func isUALocaleToken(s string) bool {
	if len(s) == 2 {
		return isASCIILetter(s[0]) && isASCIILetter(s[1])
	}
	if len(s) == 5 && (s[2] == '-' || s[2] == '_') {
		return isASCIILetter(s[0]) && isASCIILetter(s[1]) && isASCIILetter(s[3]) && isASCIILetter(s[4])
	}
	return false
}

func isASCIILetter(b byte) bool {
	return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z')
}
