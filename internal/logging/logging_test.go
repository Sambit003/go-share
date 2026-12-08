package logging

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestRotatingWriterRotatesAndCapsBackups(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "logs", "server.log")

	rw, err := NewRotatingWriterBytes(logPath, 120, 2)
	if err != nil {
		t.Fatalf("NewRotatingWriterBytes: %v", err)
	}
	defer rw.Close()

	// Write enough lines to force >= 3 rotations while keeping only 2 backups (.1 and .2).
	for i := 0; i < 12; i++ {
		line := fmt.Sprintf(`{"time":"2026-12-08T10:00:%02dZ","level":"INFO","msg":"entry-%02d-padding-padding-padding"}`+"\n", i, i)
		if _, err := rw.Write([]byte(line)); err != nil {
			t.Fatalf("write %d: %v", i, err)
		}
	}
	if err := rw.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}

	if _, err := os.Stat(logPath); err != nil {
		t.Fatalf("expected active log file: %v", err)
	}
	if _, err := os.Stat(logPath + ".1"); err != nil {
		t.Fatalf("expected backup .1: %v", err)
	}
	if _, err := os.Stat(logPath + ".2"); err != nil {
		t.Fatalf("expected backup .2: %v", err)
	}
	if _, err := os.Stat(logPath + ".3"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("expected backup .3 to be pruned, got err=%v", err)
	}
}

func TestHubRingBufferFilteringSubscribeAndLimit(t *testing.T) {
	hub := NewHub(5)
	defer hub.Close()

	for i := 1; i <= 7; i++ {
		lvl := "INFO"
		if i%2 == 0 {
			lvl = "WARN"
		}
		hub.PublishLine(fmt.Sprintf(`{"time":"2026-12-08T10:00:%02dZ","level":%q,"msg":"event-%d","component":"mesh"}`, i, lvl, i))
	}

	// Ring capacity 5 -> retains events 3..7
	snap := hub.Snapshot(10, Filter{MinLevel: slog.LevelDebug})
	if len(snap) != 5 || snap[0].Message != "event-3" || snap[4].Message != "event-7" {
		t.Fatalf("unexpected ring snapshot: %+v", snap)
	}

	// Level + grep filter
	warnSnap := hub.Snapshot(10, Filter{MinLevel: slog.LevelWarn, Grep: "event-6"})
	if len(warnSnap) != 1 || warnSnap[0].Message != "event-6" {
		t.Fatalf("unexpected filtered snapshot: %+v", warnSnap)
	}

	// Live subscription receives history + new matching entry
	hist, ch, cancel, err := hub.Subscribe(2, Filter{MinLevel: slog.LevelWarn})
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer cancel()
	if len(hist) != 2 || hist[0].Message != "event-4" || hist[1].Message != "event-6" {
		t.Fatalf("unexpected subscribe history: %+v", hist)
	}

	hub.PublishLine(`{"time":"2026-12-08T10:01:00Z","level":"INFO","msg":"ignored-info"}`)
	hub.PublishLine(`{"time":"2026-12-08T10:01:01Z","level":"ERROR","msg":"critical-disk"}`)

	select {
	case ev := <-ch:
		if ev.Message != "critical-disk" || ev.Level != "ERROR" {
			t.Fatalf("unexpected live entry: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for live log entry")
	}

	// Cap concurrent subscribers
	cancels := make([]func(), 0, MaxHubSubscribers)
	for i := 0; i < MaxHubSubscribers-1; i++ {
		_, _, c, err := hub.Subscribe(0, Filter{})
		if err != nil {
			t.Fatalf("sub %d failed: %v", i, err)
		}
		cancels = append(cancels, c)
	}
	if _, _, _, err := hub.Subscribe(0, Filter{}); !errors.Is(err, ErrSubscriberLimitReached) {
		t.Fatalf("expected ErrSubscriberLimitReached, got %v", err)
	}
	for _, c := range cancels {
		c()
	}
}

func TestMultiSinkLoggerAndSanitizedPrettyFormat(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "server.log")
	rw, err := NewRotatingWriter(logPath, 1, 1)
	if err != nil {
		t.Fatalf("NewRotatingWriter: %v", err)
	}
	defer rw.Close()

	hub := NewHub(16)
	defer hub.Close()

	var term bytes.Buffer
	logger := NewLogger(BuildLoggerOptions{
		Level:          "debug",
		TerminalFormat: "text",
		TerminalWriter: &term,
		FileWriter:     rw,
		Hub:            hub,
	})

	logger.Warn("tls handshake warning", "remote_ip", "192.168.0.105", "raw", "\x1b[31mred\x1b[0m")

	if !strings.Contains(term.String(), "tls handshake warning") {
		t.Fatalf("expected message in terminal output, got %q", term.String())
	}
	diskRaw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !strings.Contains(string(diskRaw), `"msg":"tls handshake warning"`) {
		t.Fatalf("expected JSONL message on disk, got %q", string(diskRaw))
	}

	snap := hub.Snapshot(5, Filter{MinLevel: slog.LevelDebug})
	if len(snap) != 1 {
		t.Fatalf("expected 1 entry in hub, got %d", len(snap))
	}
	pretty := FormatPretty(snap[0], false)
	if strings.Contains(pretty, "\x1b") {
		t.Fatalf("expected ANSI escape sequences stripped from untrusted attrs, got %q", pretty)
	}
	if !strings.Contains(pretty, "WRN tls handshake warning") || !strings.Contains(pretty, "remote_ip=192.168.0.105") {
		t.Fatalf("unexpected pretty line: %q", pretty)
	}
}
