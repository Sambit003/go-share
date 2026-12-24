//go:build unix

package cli

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
)

// IsTerminal reports whether r is backed by an interactive Unix terminal.
func IsTerminal(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	_, isTTY := probeUnixTTY(f)
	return isTTY
}

func probeUnixTTY(f *os.File) (string, bool) {
	fi, err := f.Stat()
	if err != nil || (fi.Mode()&os.ModeCharDevice) == 0 {
		return "", false
	}
	// `stty -g` succeeds only on real TTY file descriptors (rejecting /dev/null and pipes)
	// and returns the exact saved termios state for lossless restoration.
	cmd := exec.Command("stty", "-g")
	cmd.Stdin = f
	out, err := cmd.Output()
	if err != nil {
		return "", false
	}
	return strings.TrimSpace(string(out)), true
}

func runStty(f *os.File, arg string) error {
	cmd := exec.Command("stty", arg)
	cmd.Stdin = f
	return cmd.Run()
}

func readPasswordPlatform(r io.Reader, promptOut io.Writer) (string, error) {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return readLineRaw(r)
	}
	savedState, isTTY := probeUnixTTY(f)
	if !isTTY {
		return readLineRaw(r)
	}

	if err := runStty(f, "-echo"); err != nil {
		return "", fmt.Errorf("disable terminal echo: %w", err)
	}

	var restoreOnce sync.Once
	restoreEcho := func() {
		restoreOnce.Do(func() {
			if savedState != "" {
				if err := runStty(f, savedState); err == nil {
					return
				}
			}
			_ = runStty(f, "echo")
		})
	}
	defer restoreEcho()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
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
