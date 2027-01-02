package updater

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// RollbackFileName tracks a recently swapped binary until the restarted process confirms healthy startup.
	RollbackFileName = "update-rollback.json"
	maxRollbackBytes = 64 << 10
)

// RollbackRecord is persisted in <stateDir>/update-rollback.json (0600) immediately after an atomic swap.
type RollbackRecord struct {
	ExePath         string    `json:"exe_path,omitempty"`
	PreviousPath    string    `json:"previous_path"`
	PreviousVersion string    `json:"previous_version"`
	TargetVersion   string    `json:"target_version"`
	SwappedAt       time.Time `json:"swapped_at"`
}

// WriteRollbackRecord atomically persists update-rollback.json with 0600 permissions.
func WriteRollbackRecord(stateDir string, rec RollbackRecord) error {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return nil
	}
	if rec.SwappedAt.IsZero() {
		rec.SwappedAt = time.Now().UTC()
	}
	encoded, err := json.MarshalIndent(rec, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal %s: %w", RollbackFileName, err)
	}
	encoded = append(encoded, '\n')
	if len(encoded) > maxRollbackBytes {
		return fmt.Errorf("%s exceeds %d byte cap", RollbackFileName, maxRollbackBytes)
	}
	return atomicWriteSecureFile(filepath.Join(dir, RollbackFileName), encoded, 0o600)
}

// LoadRollbackRecord reads <stateDir>/update-rollback.json if present.
// Returns (nil, nil) if stateDir is empty or no rollback record exists.
func LoadRollbackRecord(stateDir string) (*RollbackRecord, error) {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return nil, nil
	}
	p := filepath.Join(dir, RollbackFileName)
	raw, err := readRegularBoundedFile(p, maxRollbackBytes)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("load %s: %w", RollbackFileName, err)
	}
	var rec RollbackRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("parse %s: %w", RollbackFileName, err)
	}
	return &rec, nil
}

// ConfirmHealthyStart clears pending update-rollback.json once the restarted process reports currentVersion == target_version.
// Returns (true, nil) if a pending rollback record was confirmed and cleared.
func ConfirmHealthyStart(stateDir, currentVersion string) (bool, error) {
	dir := strings.TrimSpace(stateDir)
	if dir == "" {
		return false, nil
	}
	rec, err := LoadRollbackRecord(dir)
	if err != nil || rec == nil {
		return false, err
	}
	if !VersionsEqual(currentVersion, rec.TargetVersion) {
		return false, nil
	}
	if err := os.Remove(filepath.Join(dir, RollbackFileName)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("remove %s: %w", RollbackFileName, err)
	}
	return true, nil
}

// AtomicReplaceExecutable creates a <targetPath>.prev backup of the live executable and
// atomically swaps stagedPath into targetPath (supporting Unix atomic rename and Windows .old swap).
func AtomicReplaceExecutable(stagedPath, targetPath, goos string) (string, error) {
	if strings.TrimSpace(stagedPath) == "" || strings.TrimSpace(targetPath) == "" {
		return "", errors.New("staged and target executable paths are required")
	}
	backupPath := targetPath + ".prev"

	if goos == "windows" {
		oldPath := targetPath + ".old"
		_ = os.Remove(oldPath)
		_ = os.Remove(backupPath)
		hadExisting := false
		if _, err := os.Stat(targetPath); err == nil {
			hadExisting = true
			if err := os.Rename(targetPath, oldPath); err != nil {
				return "", fmt.Errorf("move running executable aside: %w", err)
			}
			// Persist <exe>.prev copy for RollbackExecutable.
			if err := copyFileAtomic(oldPath, backupPath, 0o755); err != nil {
				_ = os.Rename(oldPath, targetPath)
				return "", fmt.Errorf("create executable backup %s: %w", backupPath, err)
			}
		}
		if err := os.Rename(stagedPath, targetPath); err != nil {
			if hadExisting {
				_ = os.Rename(oldPath, targetPath)
			}
			return "", fmt.Errorf("install updated executable: %w", err)
		}
		_ = os.Remove(oldPath)
		return backupPath, nil
	}

	// Unix: copy current live binary to <exe>.prev atomically first so targetPath is never absent,
	// then atomically rename stagedPath over targetPath.
	if fi, err := os.Stat(targetPath); err == nil {
		mode := fi.Mode().Perm()
		if mode == 0 {
			mode = 0o755
		}
		if err := copyFileAtomic(targetPath, backupPath, mode); err != nil {
			return "", fmt.Errorf("create executable backup %s: %w", backupPath, err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", fmt.Errorf("stat target executable %s: %w", targetPath, err)
	}

	if err := os.Rename(stagedPath, targetPath); err != nil {
		return "", fmt.Errorf("replace executable %s: %w", targetPath, err)
	}
	return backupPath, nil
}

// RollbackExecutable restores <exePath>.prev back onto exePath when a restart health check fails.
func RollbackExecutable(exePath string) error {
	return RollbackExecutableForOS(exePath, runtime.GOOS)
}

// RollbackExecutableForOS restores <exePath>.prev back onto exePath using OS-specific replacement semantics.
func RollbackExecutableForOS(exePath, goos string) error {
	if strings.TrimSpace(exePath) == "" {
		return errors.New("executable path is required for rollback")
	}
	backupPath := exePath + ".prev"
	lfi, err := os.Lstat(backupPath)
	if err != nil {
		return fmt.Errorf("locate rollback backup %s: %w", backupPath, err)
	}
	if lfi.Mode()&os.ModeSymlink != 0 || !lfi.Mode().IsRegular() {
		return fmt.Errorf("refusing non-regular rollback backup %s", backupPath)
	}
	mode := lfi.Mode().Perm()
	if mode == 0 {
		mode = 0o755
	}

	if goos == "windows" {
		failedPath := exePath + ".failed"
		_ = os.Remove(failedPath)
		if _, err := os.Stat(exePath); err == nil {
			if err := os.Rename(exePath, failedPath); err != nil {
				return fmt.Errorf("move failed executable aside: %w", err)
			}
		}
		if err := os.Rename(backupPath, exePath); err != nil {
			_ = os.Rename(failedPath, exePath)
			return fmt.Errorf("restore rollback backup: %w", err)
		}
		_ = os.Remove(failedPath)
		return nil
	}

	// Copy backup to a temp file in target dir and atomically rename onto exePath.
	if err := copyFileAtomic(backupPath, exePath, mode); err != nil {
		return fmt.Errorf("restore rollback backup %s: %w", backupPath, err)
	}
	_ = os.Remove(backupPath)
	return nil
}

// ProbeCanSelfUpdate checks whether exePath is a regular file in a writable directory.
func ProbeCanSelfUpdate(exePath string) bool {
	p := strings.TrimSpace(exePath)
	if p == "" {
		return false
	}
	fi, err := os.Stat(p)
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	dir := filepath.Dir(p)
	tmp, err := os.CreateTemp(dir, ".go-share-update-probe-*")
	if err != nil {
		return false
	}
	name := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(name)
	return true
}

func copyFileAtomic(srcPath, dstPath string, mode os.FileMode) error {
	src, err := os.Open(srcPath)
	if err != nil {
		return err
	}
	defer src.Close()

	dir := filepath.Dir(dstPath)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(dstPath)+"-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := io.Copy(tmp, src); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
