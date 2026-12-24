package logging

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/termui"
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

func TestFormatPrettyBrandPaletteNoCyanNoGreenOnInfo(t *testing.T) {
	ts := time.Date(2026, 12, 24, 21, 58, 2, 123000000, time.UTC)

	dbgEntry := Entry{Time: ts, Level: "DEBUG", Message: "standby election", Attrs: map[string]any{"peer": "node-b"}}
	infEntry := Entry{Time: ts, Level: "INFO", Message: "server ready", Attrs: map[string]any{"addr": ":8443"}}
	wrnEntry := Entry{Time: ts, Level: "WARN", Message: "reconnect delayed", Attrs: map[string]any{"retry": "3s"}}
	errEntry := Entry{Time: ts, Level: "ERROR", Message: "disk full", Attrs: map[string]any{"free_mb": 0}}

	for _, profile := range []termui.ColorProfile{termui.ProfileTrueColor, termui.Profile256, termui.Profile16} {
		dbg := FormatPrettyWithProfile(dbgEntry, profile)
		inf := FormatPrettyWithProfile(infEntry, profile)
		wrn := FormatPrettyWithProfile(wrnEntry, profile)
		errLine := FormatPrettyWithProfile(errEntry, profile)

		// Strict Brand Book v0.3.3 bans: zero Cyan on DBG, zero Green on INF.
		for _, line := range []string{dbg, inf, wrn, errLine} {
			if strings.Contains(line, "\x1b[36m") || strings.Contains(line, "\x1b[1;36m") {
				t.Fatalf("profile=%s emitted forbidden Cyan ANSI: %q", profile, line)
			}
			if (profile == termui.Profile256 || profile == termui.Profile16) && strings.Contains(line, ";2;") {
				t.Fatalf("profile=%s emitted forbidden 24-bit TrueColor escape: %q", profile, line)
			}
		}
		if strings.Contains(inf, "\x1b[32m") || strings.Contains(inf, "16;185;129") || strings.Contains(inf, "38;5;36m") {
			t.Fatalf("profile=%s INF must stay monochrome (zero Green), got: %q", profile, inf)
		}
		if !strings.Contains(inf, "\x1b[1mINF\x1b[0m") {
			t.Fatalf("profile=%s INF must use light-terminal-safe Bold Default foreground, got: %q", profile, inf)
		}
	}

	// Verify exact Brand tokens in TrueColor & 256-color.
	if got := FormatPrettyWithProfile(wrnEntry, termui.ProfileTrueColor); !strings.Contains(got, "\x1b[1m\x1b[38;2;217;119;6mWRN\x1b[0m") {
		t.Fatalf("expected TrueColor Bold Amber WRN, got %q", got)
	}
	if got := FormatPrettyWithProfile(errEntry, termui.ProfileTrueColor); !strings.Contains(got, "\x1b[1m\x1b[38;2;220;38;38mERR\x1b[0m") {
		t.Fatalf("expected TrueColor Bold Red ERR, got %q", got)
	}
	if got := FormatPretty(dbgEntry, true); !strings.Contains(got, "\x1b[38;5;245mDBG\x1b[0m") || strings.Contains(got, ";2;") {
		t.Fatalf("FormatPretty(dbg, true) should use Apple_Terminal-safe 256-color Zinc DBG, got %q", got)
	}
	if got := FormatPretty(infEntry, false); strings.Contains(got, "\x1b") {
		t.Fatalf("FormatPretty(inf, false) must emit zero ANSI, got %q", got)
	}
}

func TestPrettySlogHandlerGroupsAttrsSanitizationAndRace(t *testing.T) {
	var buf bytes.Buffer
	h := NewPrettySlogHandler(&buf, slog.LevelDebug, termui.ProfileNone)
	logger := slog.New(h).With("component", "mesh").WithGroup("tls")

	logger.Info(
		"handshake \x1b[31mspoof\x1b[0m\x1b]0;title\x07\rok",
		slog.String("peer\x1b[2J", "node-\r\n1\x7f"),
		slog.Group("cert", slog.Int("epoch", 2)),
	)

	got := buf.String()
	if strings.ContainsAny(got, "\x1b\x07\x7f\r") {
		t.Fatalf("PrettySlogHandler leaked escape/control characters: %q", got)
	}
	if strings.Contains(got, "title") {
		t.Fatalf("PrettySlogHandler leaked OSC title payload: %q", got)
	}
	for _, want := range []string{"INF handshake spoof ok", "component=mesh", "tls.peer=node-", "tls.cert.epoch=2"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected %q in PrettySlogHandler output, got %q", want, got)
		}
	}

	// Verify concurrent logging across cloned handlers is race-free.
	var concBuf bytes.Buffer
	base := slog.New(NewPrettySlogHandler(&concBuf, slog.LevelInfo, termui.Profile256))
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			sub := base.With("worker", id)
			for j := 0; j < 20; j++ {
				sub.Info("tick", "seq", j)
			}
		}(i)
	}
	wg.Wait()
	if lines := strings.Count(concBuf.String(), "\n"); lines != 160 {
		t.Fatalf("expected 160 log lines, got %d", lines)
	}
}

func TestNewLoggerJSONFormatUnchangedAndPrettyNonTTYZeroANSI(t *testing.T) {
	var jsonBuf bytes.Buffer
	jsonLogger := NewLogger(BuildLoggerOptions{
		Level:          "info",
		TerminalFormat: "json",
		TerminalWriter: &jsonBuf,
	})
	jsonLogger.Info("json check", "k", "v")
	if !strings.Contains(jsonBuf.String(), `"msg":"json check"`) || !strings.Contains(jsonBuf.String(), `"k":"v"`) {
		t.Fatalf("expected canonical JSONL when TerminalFormat=json, got %q", jsonBuf.String())
	}

	var prettyBuf bytes.Buffer
	prettyLogger := NewLogger(BuildLoggerOptions{
		Level:          "info",
		TerminalFormat: "pretty",
		TerminalWriter: &prettyBuf,
	})
	prettyLogger.Info("pretty check", "addr", ":8443")
	if strings.Contains(prettyBuf.String(), "\x1b") {
		t.Fatalf("non-TTY pretty logger must emit zero ANSI, got %q", prettyBuf.String())
	}
	if !strings.Contains(prettyBuf.String(), "INF pretty check") || !strings.Contains(prettyBuf.String(), "addr=:8443") {
		t.Fatalf("unexpected non-TTY pretty logger output: %q", prettyBuf.String())
	}
}
