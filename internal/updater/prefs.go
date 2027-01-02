package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// PrefsFileName is stored inside the node state directory so WebUI/CLI update toggles persist across restarts.
	PrefsFileName = "update-prefs.json"
	// MaxPrefsFileSize caps persisted preference file size to prevent memory exhaustion on tampered files.
	MaxPrefsFileSize = 64 << 10 // 64 KiB
)

// Prefs holds persisted user-configurable updater settings.
type Prefs struct {
	Mode            string    `json:"mode,omitempty"`
	IntervalSeconds int       `json:"interval_seconds,omitempty"`
	AllowMesh       *bool     `json:"allow_mesh,omitempty"`
	UpdatedAt       time.Time `json:"updated_at,omitempty"`
}

// LoadPrefs reads and validates <stateDir>/update-prefs.json if present.
// Returns (nil, nil) when stateDir is empty or the file does not exist.
// Refuses symlinks, non-regular files, and files exceeding 64 KiB.
func LoadPrefs(stateDir string) (*Prefs, error) {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return nil, nil
	}
	p := filepath.Join(dir, PrefsFileName)
	raw, err := readRegularBoundedFile(p, MaxPrefsFileSize)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("load %s: %w", PrefsFileName, err)
	}
	var prefs Prefs
	if err := json.Unmarshal(raw, &prefs); err != nil {
		return nil, fmt.Errorf("parse %s: %w", PrefsFileName, err)
	}
	prefs.Mode = strings.ToLower(strings.TrimSpace(prefs.Mode))
	if prefs.Mode != "" && !IsValidMode(prefs.Mode) {
		return nil, fmt.Errorf("invalid mode %q in %s", prefs.Mode, PrefsFileName)
	}
	if prefs.IntervalSeconds < 0 {
		return nil, fmt.Errorf("invalid interval_seconds %d in %s", prefs.IntervalSeconds, PrefsFileName)
	}
	return &prefs, nil
}

// SavePrefs atomically writes <stateDir>/update-prefs.json with 0600 permissions.
// Refuses to overwrite symlinks or non-regular files, and enforces the 64 KiB cap.
func SavePrefs(stateDir string, prefs Prefs) error {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return errors.New("state directory is required to persist update preferences")
	}
	prefs.Mode = strings.ToLower(strings.TrimSpace(prefs.Mode))
	if prefs.Mode != "" && !IsValidMode(prefs.Mode) {
		return fmt.Errorf("%w: unsupported mode %q", ErrInvalidConfig, prefs.Mode)
	}
	if prefs.IntervalSeconds < 0 {
		return fmt.Errorf("%w: interval_seconds must be non-negative", ErrInvalidConfig)
	}
	if prefs.UpdatedAt.IsZero() {
		prefs.UpdatedAt = time.Now().UTC()
	}
	encoded, err := json.MarshalIndent(prefs, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", PrefsFileName, err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > MaxPrefsFileSize {
		return fmt.Errorf("%s exceeds %d byte cap", PrefsFileName, MaxPrefsFileSize)
	}
	return atomicWriteSecureFile(filepath.Join(dir, PrefsFileName), encoded, 0o600)
}

func readRegularBoundedFile(path string, maxBytes int64) ([]byte, error) {
	lfi, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing symlink or non-regular file %s", filepath.Base(path))
	}
	if lfi.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", filepath.Base(path), maxBytes)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing non-regular file %s", filepath.Base(path))
	}
	if fi.Size() > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", filepath.Base(path), maxBytes)
	}
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("file %s exceeds %d byte limit", filepath.Base(path), maxBytes)
	}
	return data, nil
}

func atomicWriteSecureFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create state directory: %w", err)
	}
	if lfi, err := os.Lstat(path); err == nil {
		if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
			return fmt.Errorf("refusing to overwrite symlink or non-regular file %s", filepath.Base(path))
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}

	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+"-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary file: %w", err)
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmp.Chmod(perm); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temporary file: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary file: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("atomically replace %s: %w", filepath.Base(path), err)
	}
	cleanup = false
	return nil
}
