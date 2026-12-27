package clipbridge

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

// SyncPrefFilename is persisted inside the node's state directory to preserve explicit
// WebUI pause/resume preferences across restarts while allowing fresh installs to default ON.
const (
	SyncPrefFilename = "clipboard-sync-pref.json"
	maxSyncPrefBytes = 64 << 10 // 64 KiB cap matching loadOnboardingState
)

// SyncPref captures the administrator's persisted auto-sync preference.
type SyncPref struct {
	Enabled   bool      `json:"enabled"`
	OwnerID   string    `json:"owner_id,omitempty"`
	UpdatedAt time.Time `json:"updated_at"`
}

// PrefStore persists SyncPref atomically with 0600 permissions and symlink protection.
type PrefStore struct {
	mu       sync.Mutex
	filePath string
}

// NewPrefStore constructs a PrefStore backed by filePath (empty path disables persistence).
func NewPrefStore(filePath string) *PrefStore {
	return &PrefStore{filePath: strings.TrimSpace(filePath)}
}

// Path returns the configured persistence file path.
func (s *PrefStore) Path() string {
	if s == nil {
		return ""
	}
	return s.filePath
}

// Load reads the persisted SyncPref if present. Returns (pref, true, nil) when found,
// (zero, false, nil) when absent or disabled, or an error on symlink/corruption/IO failure.
func (s *PrefStore) Load() (SyncPref, bool, error) {
	if s == nil || s.filePath == "" {
		return SyncPref{}, false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	fi, err := os.Lstat(s.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SyncPref{}, false, nil
		}
		return SyncPref{}, false, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return SyncPref{}, false, fmt.Errorf("refusing to read non-regular clipboard sync pref %s", s.filePath)
	}
	if fi.Size() > maxSyncPrefBytes {
		return SyncPref{}, false, fmt.Errorf("clipboard sync pref %s exceeds maximum size (%d bytes)", s.filePath, maxSyncPrefBytes)
	}
	f, err := os.Open(s.filePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return SyncPref{}, false, nil
		}
		return SyncPref{}, false, err
	}
	defer f.Close()
	if openFI, statErr := f.Stat(); statErr != nil {
		return SyncPref{}, false, statErr
	} else if !openFI.Mode().IsRegular() {
		return SyncPref{}, false, fmt.Errorf("refusing to read non-regular clipboard sync pref %s", s.filePath)
	} else if openFI.Size() > maxSyncPrefBytes {
		return SyncPref{}, false, fmt.Errorf("clipboard sync pref %s exceeds maximum size (%d bytes)", s.filePath, maxSyncPrefBytes)
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxSyncPrefBytes+1))
	if err != nil {
		return SyncPref{}, false, err
	}
	if int64(len(raw)) > maxSyncPrefBytes {
		return SyncPref{}, false, fmt.Errorf("clipboard sync pref %s exceeds maximum size (%d bytes)", s.filePath, maxSyncPrefBytes)
	}
	var pref SyncPref
	if err := json.Unmarshal(raw, &pref); err != nil {
		return SyncPref{}, false, fmt.Errorf("parse clipboard sync pref: %w", err)
	}
	return pref, true, nil
}

// Save atomically persists pref using an unpredictable 0600 O_EXCL temp file, fsync, and rename.
func (s *PrefStore) Save(pref SyncPref) error {
	if s == nil || s.filePath == "" {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	if fi, err := os.Lstat(s.filePath); err == nil && (fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular()) {
		return fmt.Errorf("refusing to overwrite non-regular clipboard sync pref %s", s.filePath)
	}

	if pref.UpdatedAt.IsZero() {
		pref.UpdatedAt = time.Now().UTC()
	}
	raw, err := json.MarshalIndent(pref, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	dir := filepath.Dir(s.filePath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create clipboard pref directory: %w", err)
	}

	// os.CreateTemp uses O_RDWR|O_CREATE|O_EXCL with 0600 permissions and a random suffix,
	// preventing predictable-filename symlink clobbering.
	f, err := os.CreateTemp(dir, ".clipboard-sync-pref-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp clipboard pref: %w", err)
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
			return fmt.Errorf("chmod temp clipboard pref: %w", err)
		}
	}
	if _, err := f.Write(raw); err != nil {
		return fmt.Errorf("write temp clipboard pref: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync temp clipboard pref: %w", err)
	}
	closed = true
	if err := f.Close(); err != nil {
		return fmt.Errorf("close temp clipboard pref: %w", err)
	}
	if err := os.Rename(tmpPath, s.filePath); err != nil {
		return fmt.Errorf("commit clipboard pref: %w", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(s.filePath, 0o600)
	}
	cleanup = false
	return nil
}
