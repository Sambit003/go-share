package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"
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
