//go:build windows

package cli

import (
	"fmt"
	"io"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"unsafe"
)

const enableEchoInput uint32 = 0x0004

var (
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32DLL.NewProc("SetConsoleMode")
)

// IsTerminal reports whether r is backed by a Windows console handle.
func IsTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	_, ok = getWindowsConsoleMode(f)
	return ok
}

func getWindowsConsoleMode(f *os.File) (uint32, bool) {
	var mode uint32
	ret, _, _ := procGetConsoleMode.Call(uintptr(syscall.Handle(f.Fd())), uintptr(unsafe.Pointer(&mode)))
	if ret == 0 {
		return 0, false
	}
	return mode, true
}

func setWindowsConsoleMode(f *os.File, mode uint32) error {
	ret, _, err := procSetConsoleMode.Call(uintptr(syscall.Handle(f.Fd())), uintptr(mode))
	if ret == 0 {
		return err
	}
	return nil
}

func readPasswordPlatform(r io.Reader, promptOut io.Writer) (string, error) {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return readLineRaw(r)
	}
	origMode, isConsole := getWindowsConsoleMode(f)
	if !isConsole {
		return readLineRaw(r)
	}

	if err := setWindowsConsoleMode(f, origMode&^enableEchoInput); err != nil {
		return "", fmt.Errorf("disable console echo: %w", err)
	}

	var restoreOnce sync.Once
	restoreEcho := func() {
		restoreOnce.Do(func() {
			_ = setWindowsConsoleMode(f, origMode)
		})
	}
	defer restoreEcho()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt)
	defer signal.Stop(sigCh)

	type readResult struct {
		line string
		err  error
	}
	resCh := make(chan readResult, 1)
	go func() {
		line, err := readLineRaw(f)
		resCh <- readResult{line: line, err: err}
	}()

	select {
	case <-sigCh:
		restoreEcho()
		if promptOut != nil {
			_, _ = fmt.Fprintln(promptOut)
		}
		return "", ErrInterrupted
	case res := <-resCh:
		restoreEcho()
		if promptOut != nil {
			_, _ = fmt.Fprintln(promptOut)
		}
		return res.line, res.err
	}
}
