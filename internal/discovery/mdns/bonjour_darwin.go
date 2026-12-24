//go:build darwin

package mdns

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"syscall"
	"time"
)

var (
	dnsSDBinaryPath    = "/usr/bin/dns-sd"
	bonjourStartupWait = 250 * time.Millisecond
)

type darwinBonjourHandle struct {
	cancel    context.CancelFunc
	waitDone  <-chan struct{}
	closeOnce sync.Once
}

func (h *darwinBonjourHandle) Close() error {
	h.closeOnce.Do(func() {
		h.cancel()
		select {
		case <-h.waitDone:
		case <-time.After(3 * time.Second):
		}
	})
	return nil
}

// startPlatformBonjour registers the service with Apple's system mDNSResponder via
// /usr/bin/dns-sd -R over Mach IPC. Because mDNSResponder is platform-signed, remote
// peers discover the Mac even when macOS Sequoia/Tahoe Local Network Privacy or
// Application Firewall blocks raw UDP 5353 sends from unsigned Go binaries.
func startPlatformBonjour(ctx context.Context, cfg ServiceConfig, onExit func(error)) (bonjourHandle, error) {
	if _, err := os.Stat(dnsSDBinaryPath); err != nil {
		return nil, fmt.Errorf("bonjour dns-sd binary %s unavailable: %w", dnsSDBinaryPath, err)
	}

	bonjCtx, cancel := context.WithCancel(ctx)
	args := buildBonjourArgs(cfg)
	cmd := exec.CommandContext(bonjCtx, dnsSDBinaryPath, args...)
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return cmd.Process.Signal(syscall.SIGTERM)
		}
		return nil
	}
	cmd.WaitDelay = 2 * time.Second

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("dns-sd stdout pipe: %w", err)
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return nil, fmt.Errorf("dns-sd stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("start %s: %w", dnsSDBinaryPath, err)
	}

	readyCh := make(chan struct{})
	var readyOnce sync.Once
	markReady := func() {
		readyOnce.Do(func() { close(readyCh) })
	}

	var stderrMu sync.Mutex
	var stderrBuf bytes.Buffer
	var ioWg sync.WaitGroup
	ioWg.Add(2)
	go func() {
		defer ioWg.Done()
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			line := sc.Text()
			if strings.Contains(line, "Name now registered and active") {
				markReady()
			}
		}
		_, _ = io.Copy(io.Discard, stdout)
	}()
	go func() {
		defer ioWg.Done()
		limited := io.LimitReader(stderr, 4096)
		data, _ := io.ReadAll(limited)
		if len(data) > 0 {
			stderrMu.Lock()
			stderrBuf.Write(data)
			stderrMu.Unlock()
		}
		_, _ = io.Copy(io.Discard, stderr)
	}()

	waitDone := make(chan struct{})
	var (
		waitErrMu sync.Mutex
		waitErr   error
	)
	go func() {
		ioWg.Wait()
		err := cmd.Wait()
		waitErrMu.Lock()
		waitErr = err
		waitErrMu.Unlock()
		close(waitDone)
	}()

	timer := time.NewTimer(bonjourStartupWait)
	defer timer.Stop()

	select {
	case <-waitDone:
		cancel()
		waitErrMu.Lock()
		err := waitErr
		waitErrMu.Unlock()
		stderrMu.Lock()
		errMsg := strings.TrimSpace(stderrBuf.String())
		stderrMu.Unlock()
		if errMsg != "" {
			return nil, fmt.Errorf("dns-sd exited immediately (%v): %s", err, errMsg)
		}
		if err != nil {
			return nil, fmt.Errorf("dns-sd exited immediately: %w", err)
		}
		return nil, fmt.Errorf("dns-sd exited immediately without error")
	case <-readyCh:
	case <-timer.C:
	case <-bonjCtx.Done():
		cancel()
		select {
		case <-waitDone:
		case <-time.After(2 * time.Second):
		}
		return nil, bonjCtx.Err()
	}

	if onExit != nil {
		go func() {
			<-waitDone
			if bonjCtx.Err() != nil {
				return
			}
			waitErrMu.Lock()
			err := waitErr
			waitErrMu.Unlock()
			onExit(err)
		}()
	}

	return &darwinBonjourHandle{
		cancel:   cancel,
		waitDone: waitDone,
	}, nil
}
