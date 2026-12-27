package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/termui"
)

func TestClipboardBridgeSyncsLocalAndRemoteWithoutEchoLoop(t *testing.T) {
	var (
		mu          sync.Mutex
		remoteText  string
		pushCount   int
		sseNotifyCh = make(chan struct{}, 4)
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/clipboard":
			if r.Method == http.MethodPost {
				var in struct {
					Text string `json:"text"`
				}
				_ = json.NewDecoder(r.Body).Decode(&in)
				mu.Lock()
				remoteText = in.Text
				pushCount++
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"1"}`))
				return
			}
			mu.Lock()
			txt := remoteText
			mu.Unlock()
			if txt == "" {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"text": txt})
		case "/api/v1/events":
			flusher := w.(http.Flusher)
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = fmt.Fprint(w, "event: connected\ndata: {}\n\n")
			flusher.Flush()
			for {
				select {
				case <-r.Context().Done():
					return
				case <-sseNotifyCh:
					_, _ = fmt.Fprint(w, "event: clipboard.updated\ndata: {}\n\n")
					flusher.Flush()
				}
			}
		}
	}))
	defer srv.Close()

	var (
		osMu    sync.Mutex
		osClip  = "initial-local"
		osWrite int
	)
	adapter := osClipboardAdapter{
		read: func(context.Context) (string, error) {
			osMu.Lock()
			defer osMu.Unlock()
			return osClip, nil
		},
		write: func(_ context.Context, text string) error {
			osMu.Lock()
			osClip = text
			osWrite++
			osMu.Unlock()
			return nil
		},
	}

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	var out, errOut bytes.Buffer

	done := make(chan error, 1)
	go func() {
		done <- runClipboardBridge(ctx, srv.Client(), srv.URL, "test-jwt", 50*time.Millisecond, 600, adapter, &out, &errOut)
	}()

	// 1. Local OS clipboard change -> pushed once to remote server
	time.Sleep(80 * time.Millisecond)
	osMu.Lock()
	osClip = "copied-on-windows"
	osMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		got := remoteText
		mu.Unlock()
		if got == "copied-on-windows" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	mu.Lock()
	if remoteText != "copied-on-windows" || pushCount != 1 {
		mu.Unlock()
		t.Fatalf("expected 1 push of local clipboard, got remote=%q pushCount=%d", remoteText, pushCount)
	}
	// 2. Simulate remote peer updating clipboard -> SSE triggers local OS write without echoing back!
	remoteText = "copied-on-linux"
	mu.Unlock()
	sseNotifyCh <- struct{}{}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		osMu.Lock()
		got := osClip
		osMu.Unlock()
		if got == "copied-on-linux" {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	time.Sleep(150 * time.Millisecond)

	osMu.Lock()
	finalOS := osClip
	writes := osWrite
	osMu.Unlock()
	mu.Lock()
	finalPushes := pushCount
	mu.Unlock()

	cancel()
	<-done

	if finalOS != "copied-on-linux" || writes != 1 {
		t.Fatalf("expected remote clipboard applied once to OS, got clip=%q writes=%d", finalOS, writes)
	}
	if finalPushes != 1 {
		t.Fatalf("expected zero echo-loop pushes after remote write, got pushCount=%d", finalPushes)
	}
}

func TestClipGetPreservesExactRawStdout(t *testing.T) {
	const rawPayload = "exact-raw-line-1\nline-2-no-trailing-newline"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == "/api/v1/clipboard" {
			_ = json.NewEncoder(w).Encode(map[string]string{"text": rawPayload})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	err := runClip([]string{"get", "--url", srv.URL, "--token", "jwt-raw"}, strings.NewReader(""), &out, &errOut)
	if err != nil {
		t.Fatalf("runClip get: %v (stderr=%s)", err, errOut.String())
	}
	if out.String() != rawPayload {
		t.Fatalf("clip get stdout mutated: got %q, want %q", out.String(), rawPayload)
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("clip get emitted ANSI escape sequences: %q", out.String())
	}
}

func TestClipUsageAndSetUX(t *testing.T) {
	var out, errOut bytes.Buffer
	if err := runClip([]string{"--help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("clip --help: %v", err)
	}
	for _, want := range []string{"Go-Share", "Clipboard", "sync", "get", "set", "hint:"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("clip --help missing %q:\n%s", want, out.String())
		}
	}

	var ttyBuf bytes.Buffer
	ttyUI := termui.NewWithCaps(&ttyBuf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.ProfileTrueColor,
		Width:   100,
	})
	renderClipSetResult(ttyUI, 2048, true)
	if !strings.Contains(ttyBuf.String(), "\x1b[38;2;16;185;129m") {
		t.Fatalf("expected Signal green check in TTY clip set, got %q", ttyBuf.String())
	}
	plain := termui.StripANSI(ttyBuf.String())
	if !strings.Contains(plain, "✓ Updated LAN clipboard") || !strings.Contains(plain, "2.0 KiB") {
		t.Fatalf("unexpected TTY clip set output: %q", plain)
	}
}

func TestBeamWithUISpinnerSuccessAndPartialFailure(t *testing.T) {
	var failedList []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/v1/mesh/beam" {
			time.Sleep(30 * time.Millisecond)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"total_peers": 2,
				"delivered":   []string{"node-a"},
				"failed":      failedList,
			})
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	// 1. Success on TTY: Signal ↗ + summary, zero Cyan.
	failedList = nil
	var okBuf bytes.Buffer
	ttyOK := termui.NewWithCaps(&okBuf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.ProfileTrueColor,
		Width:   100,
	})
	if err := executeBeamWithUI(t.Context(), srv.Client(), srv.URL, "tok", "https://example.com", "", "", "", true, ttyOK); err != nil {
		t.Fatalf("executeBeamWithUI success: %v", err)
	}
	if !strings.Contains(okBuf.String(), "\x1b[38;2;16;185;129m") {
		t.Fatalf("expected Signal #10B981 on beam success, got %q", okBuf.String())
	}
	if !strings.Contains(termui.StripANSI(okBuf.String()), "↗ Beamed to 1/2 paired node(s)") {
		t.Fatalf("unexpected beam success text: %q", termui.StripANSI(okBuf.String()))
	}

	// 2. Partial failure on TTY: Amber #D97706 ↗ + (failed=1).
	failedList = []string{"node-b timeout"}
	var warnBuf bytes.Buffer
	ttyWarn := termui.NewWithCaps(&warnBuf, termui.Caps{
		IsTTY:   true,
		Unicode: true,
		Profile: termui.ProfileTrueColor,
		Width:   100,
	})
	if err := executeBeamWithUI(t.Context(), srv.Client(), srv.URL, "tok", "https://example.com", "", "", "", true, ttyWarn); err != nil {
		t.Fatalf("executeBeamWithUI partial failure: %v", err)
	}
	if !strings.Contains(warnBuf.String(), "\x1b[38;2;217;119;6m") {
		t.Fatalf("expected Amber #D97706 on partial beam failure, got %q", warnBuf.String())
	}
	if !strings.Contains(termui.StripANSI(warnBuf.String()), "(failed=1)") {
		t.Fatalf("missing failed count: %q", termui.StripANSI(warnBuf.String()))
	}

	// 3. Non-TTY: zero ANSI, zero CR.
	var plainBuf bytes.Buffer
	if err := executeBeamWithUI(t.Context(), srv.Client(), srv.URL, "tok", "https://example.com", "", "", "", true, termui.NewPlain(&plainBuf)); err != nil {
		t.Fatalf("executeBeamWithUI plain: %v", err)
	}
	if strings.Contains(plainBuf.String(), "\x1b[") || strings.Contains(plainBuf.String(), "\r") {
		t.Fatalf("non-TTY beam emitted ANSI or CR: %q", plainBuf.String())
	}
}

func TestClipSyncFailedPushDoesNotPoisonHashAndRetries(t *testing.T) {
	var (
		mu         sync.Mutex
		failOnce   = true
		pushedText []string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/clipboard":
			if r.Method == http.MethodPost {
				mu.Lock()
				if failOnce {
					failOnce = false
					mu.Unlock()
					w.WriteHeader(http.StatusInternalServerError)
					return
				}
				var in struct {
					Text string `json:"text"`
				}
				_ = json.NewDecoder(r.Body).Decode(&in)
				pushedText = append(pushedText, in.Text)
				mu.Unlock()
				w.WriteHeader(http.StatusCreated)
				_, _ = w.Write([]byte(`{"id":"1"}`))
				return
			}
			w.WriteHeader(http.StatusNotFound)
		case "/api/v1/events":
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			<-r.Context().Done()
		}
	}))
	defer srv.Close()

	var (
		osMu   sync.Mutex
		osClip = "initial"
		seq    = uint32(1)
		closed bool
	)
	adapter := osClipboardAdapter{
		seqNum: func() (uint32, bool) {
			osMu.Lock()
			defer osMu.Unlock()
			return seq, true
		},
		read: func(context.Context) (string, error) {
			osMu.Lock()
			defer osMu.Unlock()
			return osClip, nil
		},
		write: func(_ context.Context, text string) error {
			osMu.Lock()
			osClip = text
			seq++
			osMu.Unlock()
			return nil
		},
		closeFn: func() error {
			osMu.Lock()
			closed = true
			osMu.Unlock()
			return nil
		},
	}

	ctx, cancel := context.WithCancel(t.Context())
	var out, errOut bytes.Buffer
	done := make(chan error, 1)
	go func() {
		done <- runClipboardBridge(ctx, srv.Client(), srv.URL, "jwt", 30*time.Millisecond, 600, adapter, &out, &errOut)
	}()

	time.Sleep(60 * time.Millisecond)
	osMu.Lock()
	osClip = "must-retry-after-500"
	seq++
	osMu.Unlock()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(pushedText)
		mu.Unlock()
		if n >= 1 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	cancel()
	<-done

	mu.Lock()
	defer mu.Unlock()
	if len(pushedText) != 1 || pushedText[0] != "must-retry-after-500" {
		t.Fatalf("expected failed push to retry and succeed once, got %v", pushedText)
	}
	osMu.Lock()
	wasClosed := closed
	osMu.Unlock()
	if !wasClosed {
		t.Fatal("expected osClipboardAdapter.closeFn called on exit")
	}
}
