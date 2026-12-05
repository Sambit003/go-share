package localdb

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// ErrLocked is returned when another process or handle already holds the exclusive lock on Dir.
var ErrLocked = errors.New("localdb directory is already locked by another instance")

var (
	activeLocksMu sync.Mutex
	activeLocks   = make(map[string]struct{})
)

type dirLock struct {
	absPath string
	file    *os.File
}

func acquireDirLock(dir string) (*dirLock, error) {
	absDir, err := filepath.Abs(dir)
	if err != nil {
		return nil, fmt.Errorf("resolve lock dir: %w", err)
	}
	lockPath := filepath.Join(absDir, "state.lock")

	activeLocksMu.Lock()
	if _, exists := activeLocks[lockPath]; exists {
		activeLocksMu.Unlock()
		return nil, fmt.Errorf("%w: %s", ErrLocked, lockPath)
	}
	activeLocks[lockPath] = struct{}{}
	activeLocksMu.Unlock()

	releaseInProc := func() {
		activeLocksMu.Lock()
		delete(activeLocks, lockPath)
		activeLocksMu.Unlock()
	}

	f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		releaseInProc()
		return nil, fmt.Errorf("open lock file: %w", err)
	}

	if err := lockFileExclusive(f); err != nil {
		_ = f.Close()
		releaseInProc()
		return nil, fmt.Errorf("%w: %s", ErrLocked, lockPath)
	}

	return &dirLock{absPath: lockPath, file: f}, nil
}

func (l *dirLock) Release() error {
	if l == nil || l.file == nil {
		return nil
	}
	unlockErr := unlockFile(l.file)
	closeErr := l.file.Close()
	l.file = nil

	activeLocksMu.Lock()
	delete(activeLocks, l.absPath)
	activeLocksMu.Unlock()

	if unlockErr != nil {
		return unlockErr
	}
	return closeErr
}
