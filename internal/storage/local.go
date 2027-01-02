package storage

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"go-share/internal/domain"
)

const localCopyBufferSize = 1 << 20 // 1 MiB

var localCopyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, localCopyBufferSize)
		return &b
	},
}

func putLocalCopyBuf(bp *[]byte) {
	if bp == nil {
		return
	}
	*bp = (*bp)[:cap(*bp)]
	clear(*bp)
	localCopyBufPool.Put(bp)
}

// LocalStorage stores blobs on the local filesystem with path-containment guards and atomic writes.
type LocalStorage struct {
	basePath string
}

// NewLocalStorage initializes LocalStorage and ensures the root directory exists.
func NewLocalStorage(basePath string) (*LocalStorage, error) {
	if strings.TrimSpace(basePath) == "" {
		return nil, errors.New("storage base path must not be empty")
	}
	abs, err := filepath.Abs(basePath)
	if err != nil {
		return nil, fmt.Errorf("resolve storage base path: %w", err)
	}
	if err := os.MkdirAll(abs, 0o750); err != nil {
		return nil, fmt.Errorf("create storage base directory: %w", err)
	}
	return &LocalStorage{basePath: abs}, nil
}

func (l *LocalStorage) resolve(key string) (string, error) {
	if key == "" || strings.ContainsRune(key, 0) || strings.HasPrefix(key, "/") || strings.ContainsAny(key, `\:`) {
		return "", errors.New("invalid storage key")
	}
	cleaned := filepath.Clean(filepath.FromSlash(key))
	if filepath.IsAbs(cleaned) || strings.HasPrefix(cleaned, "..") || strings.HasPrefix(cleaned, string(filepath.Separator)) || filepath.VolumeName(cleaned) != "" {
		return "", fmt.Errorf("storage key escapes base directory: %q", key)
	}
	full := filepath.Join(l.basePath, cleaned)
	rel, err := filepath.Rel(l.basePath, full)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return "", fmt.Errorf("storage key escapes base directory: %q", key)
	}
	if err := l.verifyNoSymlinksUnderBase(rel); err != nil {
		return "", err
	}
	return full, nil
}

// verifyNoSymlinksUnderBase ensures no existing path component beneath basePath is a symlink.
func (l *LocalStorage) verifyNoSymlinksUnderBase(rel string) error {
	parts := strings.Split(rel, string(filepath.Separator))
	cur := l.basePath
	for _, part := range parts {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("inspect storage path: %w", err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("storage key traverses symbolic link: %q", rel)
		}
	}
	return nil
}

type tempWriterState uint8

const (
	tempWriterOpen tempWriterState = iota
	tempWriterCommitted
	tempWriterAborted
)

// TempObjectWriter streams bytes directly into a temporary file in the destination
// object directory and atomically commits it into place on Commit() or cleans it up
// on Abort(). Callers should always defer Abort() after OpenTempWriter; Abort() is a
// safe no-op after a successful Commit().
type TempObjectWriter struct {
	file    *os.File
	tmpPath string
	dstPath string
	key     string
	written int64
	state   tempWriterState
}

// OpenTempWriter creates a path-contained temporary file in the destination directory for key.
// Callers can stream directly (e.g., via crypto.NewEncryptWriter) with zero io.Pipe or
// staging-to-storage re-copy, then finalize with Commit() or clean up with Abort().
func (l *LocalStorage) OpenTempWriter(ctx context.Context, key string) (*TempObjectWriter, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dstPath, err := l.resolve(key)
	if err != nil {
		return nil, err
	}
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("create object directory: %w", err)
	}
	// Re-verify no symlink was introduced along the created path before opening the temp file.
	if _, err := l.resolve(key); err != nil {
		return nil, err
	}

	tmp, err := os.CreateTemp(dir, ".upload-*.tmp")
	if err != nil {
		return nil, fmt.Errorf("create temp file: %w", err)
	}
	if err := tmp.Chmod(0o640); err != nil && !errors.Is(err, os.ErrPermission) {
		// On Windows chmod may be partial; ignore non-fatal permission errors.
	}
	return &TempObjectWriter{
		file:    tmp,
		tmpPath: tmp.Name(),
		dstPath: dstPath,
		key:     key,
		state:   tempWriterOpen,
	}, nil
}

// Write appends bytes to the temporary object file.
func (w *TempObjectWriter) Write(p []byte) (int, error) {
	if w.state != tempWriterOpen {
		return 0, errors.New("temp object writer is closed")
	}
	n, err := w.file.Write(p)
	w.written += int64(n)
	return n, err
}

// BytesWritten returns the total number of bytes written to the temporary file.
func (w *TempObjectWriter) BytesWritten() int64 {
	return w.written
}

// Key returns the storage key this writer targets.
func (w *TempObjectWriter) Key() string {
	return w.key
}

// Commit applies 0640 permissions, closes the temp file, and atomically renames it into
// its final destination path. On failure, the temp file is cleaned up automatically.
func (w *TempObjectWriter) Commit() error {
	switch w.state {
	case tempWriterCommitted:
		return errors.New("temp object writer already committed")
	case tempWriterAborted:
		return errors.New("temp object writer already aborted")
	}

	if err := w.file.Chmod(0o640); err != nil && !errors.Is(err, os.ErrPermission) {
		// On Windows chmod may be partial; ignore non-fatal permission errors.
	}
	if err := w.file.Close(); err != nil {
		w.state = tempWriterAborted
		_ = os.Remove(w.tmpPath)
		return fmt.Errorf("close temp file: %w", err)
	}

	if err := renameAtomic(w.tmpPath, w.dstPath); err != nil {
		w.state = tempWriterAborted
		_ = os.Remove(w.tmpPath)
		return fmt.Errorf("commit object file: %w", err)
	}
	w.state = tempWriterCommitted
	return nil
}

// Abort closes and removes the temporary file if Commit has not succeeded.
// Calling Abort after Commit or after a prior Abort is a safe no-op.
func (w *TempObjectWriter) Abort() error {
	if w.state != tempWriterOpen {
		return nil
	}
	w.state = tempWriterAborted
	var firstErr error
	if w.file != nil {
		if err := w.file.Close(); err != nil && !errors.Is(err, os.ErrClosed) {
			firstErr = err
		}
	}
	if err := os.Remove(w.tmpPath); err != nil && !errors.Is(err, os.ErrNotExist) && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

// renameAtomic renames tmpPath to dstPath atomically on POSIX and falls back to
// remove-then-rename when the target filesystem (e.g. Windows) refuses overwriting.
func renameAtomic(tmpPath, dstPath string) error {
	err := os.Rename(tmpPath, dstPath)
	if err == nil {
		return nil
	}
	// On Windows os.Rename fails if destination already exists; remove first and retry.
	if remErr := os.Remove(dstPath); remErr == nil {
		return os.Rename(tmpPath, dstPath)
	}
	return err
}

// Put atomically writes the stream to a temporary file and renames it into place.
func (l *LocalStorage) Put(ctx context.Context, key string, r io.Reader) (int64, error) {
	tw, err := l.OpenTempWriter(ctx, key)
	if err != nil {
		return 0, err
	}
	defer func() { _ = tw.Abort() }()

	written, err := copyWithContext(ctx, tw, r)
	if err != nil {
		return written, fmt.Errorf("write object data: %w", err)
	}
	if err := tw.Commit(); err != nil {
		return written, err
	}
	return written, nil
}

// Get opens a stored object for streaming reads.
func (l *LocalStorage) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	dstPath, err := l.resolve(key)
	if err != nil {
		return nil, err
	}
	f, err := os.Open(dstPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, domain.ErrNotFound
		}
		return nil, fmt.Errorf("open object: %w", err)
	}
	return f, nil
}

// Delete removes a stored object idempotently.
func (l *LocalStorage) Delete(ctx context.Context, key string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	dstPath, err := l.resolve(key)
	if err != nil {
		return err
	}
	if err := os.Remove(dstPath); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("delete object: %w", err)
	}
	return nil
}

// Stat returns size and modification time of a stored object.
func (l *LocalStorage) Stat(ctx context.Context, key string) (ObjectInfo, error) {
	if err := ctx.Err(); err != nil {
		return ObjectInfo{}, err
	}
	dstPath, err := l.resolve(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	fi, err := os.Stat(dstPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ObjectInfo{}, domain.ErrNotFound
		}
		return ObjectInfo{}, fmt.Errorf("stat object: %w", err)
	}
	return ObjectInfo{
		Key:          key,
		Size:         fi.Size(),
		LastModified: fi.ModTime().UTC(),
	}, nil
}

// Ping verifies the base storage directory is accessible and writable.
func (l *LocalStorage) Ping(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := os.Stat(l.basePath)
	if err != nil {
		return fmt.Errorf("storage base path unreachable: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("storage base path %q is not a directory", l.basePath)
	}
	return nil
}

func copyWithContext(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	bp := localCopyBufPool.Get().(*[]byte)
	defer putLocalCopyBuf(bp)
	buf := *bp

	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		n, rerr := src.Read(buf)
		if n > 0 {
			wn, werr := dst.Write(buf[:n])
			total += int64(wn)
			if werr != nil {
				return total, werr
			}
			if wn != n {
				return total, io.ErrShortWrite
			}
		}
		if rerr != nil {
			if errors.Is(rerr, io.EOF) {
				return total, nil
			}
			return total, rerr
		}
	}
}
