package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/mesh"
)

func TestTrayControllerEventLoopAndActions(t *testing.T) {
	var (
		mu          sync.Mutex
		pushedClip  string
		openedURL   string
		localClip   = "copied-from-desktop"
		writtenClip string
	)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/mesh/self":
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID: "node-tray-1",
				Name:   "Desktop",
				URLs:   []string{"https://192.168.0.129:8443"},
			})
		case "/api/v1/clipboard":
			var in struct {
				Text   string `json:"text"`
				Gossip bool   `json:"gossip"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			mu.Lock()
			pushedClip = in.Text
			mu.Unlock()
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"clip-1"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	evR, evW := io.Pipe()
	var hostIn, out, errOut bytes.Buffer

	ctrl := newTrayController(trayDeps{
		serverURL:    srv.URL,
		cliOpts:      meshCLIOptions{token: "test-jwt"},
		autoStart:    false,
		pollInterval: 10 * time.Second,
		httpClient:   srv.Client(),
		clipboard: osClipboardAdapter{
			read: func(context.Context) (string, error) {
				return localClip, nil
			},
			write: func(_ context.Context, text string) error {
				mu.Lock()
				writtenClip = text
				mu.Unlock()
				return nil
			},
		},
		openURL: func(u string) error {
			mu.Lock()
			openedURL = u
			mu.Unlock()
			return nil
		},
	}, &hostIn, &out, &errOut)

	done := make(chan error, 1)
	go func() {
		done <- ctrl.Run(t.Context(), evR)
	}()

	_, _ = io.WriteString(evW, "open\npaste_broadcast\ncopy_trust_url\nquit\n")
	_ = evW.Close()

	if err := <-done; err != nil {
		t.Fatalf("tray controller Run error: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if openedURL != srv.URL {
		t.Fatalf("expected openURL=%q, got %q", srv.URL, openedURL)
	}
	if pushedClip != "copied-from-desktop" {
		t.Fatalf("expected clipboard broadcast=%q, got %q", localClip, pushedClip)
	}
	if writtenClip != "http://192.168.0.129:8080/trust" {
		t.Fatalf("expected copied trust URL, got %q", writtenClip)
	}
	hostLog := hostIn.String()
	if !strings.Contains(hostLog, "STATUS|running|") || !strings.Contains(hostLog, "EXIT") {
		t.Fatalf("unexpected tray host protocol log:\n%s", hostLog)
	}
}

func TestTrayAutostartInstallAndUninstall(t *testing.T) {
	for _, goos := range []string{"windows", "linux", "darwin"} {
		dir := t.TempDir()
		p, err := installTrayAutostart(goos, dir, "/usr/local/bin/go-share", "/etc/go-share.env")
		if err != nil {
			t.Fatalf("installTrayAutostart(%s): %v", goos, err)
		}
		raw, err := os.ReadFile(p)
		if err != nil || !strings.Contains(string(raw), "tray") {
			t.Fatalf("unexpected autostart entry for %s: err=%v content=%q", goos, err, raw)
		}
		if _, err := uninstallTrayAutostart(goos, dir); err != nil {
			t.Fatalf("uninstallTrayAutostart(%s): %v", goos, err)
		}
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Fatalf("expected autostart file removed for %s", goos)
		}
	}
}
