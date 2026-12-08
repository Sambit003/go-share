package logging

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
)

const (
	DefaultMaxSizeMB  = 20
	DefaultMaxBackups = 5
)

// RotatingWriter is a concurrency-safe, size-based rotating log file writer using only Go stdlib.
// Log directories are created with 0700 and log files with 0600 permissions.
type RotatingWriter struct {
	mu         sync.Mutex
	path       string
	maxBytes   int64
	maxBackups int
	file       *os.File
	size       int64
	closed     bool
}

// NewRotatingWriter opens (or creates) path for append-only logging and rotates automatically
// once the file exceeds maxSizeMB MiB, keeping up to maxBackups rotated files (.1 .. .N).
func NewRotatingWriter(path string, maxSizeMB, maxBackups int) (*RotatingWriter, error) {
	if path == "" {
		return nil, errors.New("log file path must not be empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve log file path: %w", err)
	}
	if maxSizeMB <= 0 {
		maxSizeMB = DefaultMaxSizeMB
	}
	if maxBackups < 0 {
		maxBackups = 0
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}

	w := &RotatingWriter{
		path:       absPath,
		maxBytes:   int64(maxSizeMB) << 20,
		maxBackups: maxBackups,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

// NewRotatingWriterBytes is a lower-level constructor accepting an exact byte rotation threshold (useful in tests).
func NewRotatingWriterBytes(path string, maxBytes int64, maxBackups int) (*RotatingWriter, error) {
	if path == "" {
		return nil, errors.New("log file path must not be empty")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve log file path: %w", err)
	}
	if maxBytes <= 0 {
		maxBytes = int64(DefaultMaxSizeMB) << 20
	}
	if maxBackups < 0 {
		maxBackups = 0
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("create log directory: %w", err)
	}
	w := &RotatingWriter{
		path:       absPath,
		maxBytes:   maxBytes,
		maxBackups: maxBackups,
	}
	if err := w.openLocked(); err != nil {
		return nil, err
	}
	return w, nil
}

// Path returns the absolute filesystem path of the active log file.
func (w *RotatingWriter) Path() string {
	return w.path
}

// Write appends p to the active log file, rotating beforehand if the write would exceed maxBytes.
func (w *RotatingWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return 0, os.ErrClosed
	}
	if w.file == nil {
		if err := w.openLocked(); err != nil {
			return 0, err
		}
	}
	if w.size > 0 && w.size+int64(len(p)) > w.maxBytes {
		if err := w.rotateLocked(); err != nil {
			return 0, err
		}
	}
	n, err := w.file.Write(p)
	w.size += int64(n)
	return n, err
}

// Close flushes and closes the underlying log file. Safe to call multiple times.
func (w *RotatingWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return nil
	}
	w.closed = true
	if w.file != nil {
		err := w.file.Close()
		w.file = nil
		return err
	}
	return nil
}

func (w *RotatingWriter) openLocked() error {
	f, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("open log file %s: %w", w.path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("stat log file %s: %w", w.path, err)
	}
	w.file = f
	w.size = info.Size()
	return nil
}

func (w *RotatingWriter) rotateLocked() error {
	if w.file != nil {
		_ = w.file.Sync()
		_ = w.file.Close()
		w.file = nil
	}

	if w.maxBackups == 0 {
		_ = os.Remove(w.path)
		return w.openLocked()
	}

	// Shift backups downward: .(N-1) -> .N ... .1 -> .2, then active -> .1.
	// Remove destination before os.Rename so Windows moves succeed atomically.
	oldest := w.backupPath(w.maxBackups)
	_ = os.Remove(oldest)

	for i := w.maxBackups - 1; i >= 1; i-- {
		src := w.backupPath(i)
		dst := w.backupPath(i + 1)
		if _, err := os.Stat(src); err == nil {
			_ = os.Remove(dst)
			_ = os.Rename(src, dst)
		}
	}

	firstBackup := w.backupPath(1)
	_ = os.Remove(firstBackup)
	if err := os.Rename(w.path, firstBackup); err != nil && !errors.Is(err, os.ErrNotExist) {
		// If another process momentarily holds a handle on Windows, truncate in place rather than failing logs.
		if truncErr := os.Truncate(w.path, 0); truncErr != nil {
			return fmt.Errorf("rotate log file %s: %w", w.path, err)
		}
	}
	return w.openLocked()
}

func (w *RotatingWriter) backupPath(idx int) string {
	return w.path + "." + strconv.Itoa(idx)
}
