package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-share/internal/mesh"
)

func TestRunStatusReportsRunningNode(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mesh/self" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
			NodeID:   "9f15c03fd942b9cb",
			Name:     "TEST-NODE",
			Hostname: "goshare-test.local",
			OS:       "linux",
			Arch:     "amd64",
			Version:  "v0.2.3",
			URLs:     []string{"http://192.168.0.105:8080"},
			Online:   true,
		})
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	if err := runStatus([]string{"--url", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runStatus failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{"RUNNING", "TEST-NODE", "v0.2.3", "9f15c03fd942b9cb", "http://192.168.0.105:8080"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected status output to contain %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("non-TTY status output must contain zero ANSI escapes:\n%s", got)
	}
}

func TestRunStatusOfflinePrintsHintAndPlainStatus(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	deadURL := srv.URL
	srv.Close()

	var out, errOut bytes.Buffer
	err := runStatus([]string{"--url", deadURL, "--timeout", "200ms"}, &out, &errOut)
	if err == nil {
		t.Fatal("expected offline status to return error")
	}
	got := out.String()
	for _, want := range []string{"Go-Share Status: OFFLINE", "hint:", "go-share start"} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected offline status output to contain %q, got:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b[") {
		t.Fatalf("non-TTY offline status must contain zero ANSI escapes:\n%s", got)
	}
}

func TestRunStatusFullAlignedKVTable(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/mesh/self":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID:   "9f15c03fd942b9cb",
				Name:     "WORKSTATION",
				Hostname: "goshare-ws.local",
				OS:       "linux",
				Arch:     "amd64",
				Version:  "v0.3.3",
				URLs: []string{
					"https://192.168.1.50:8443",
					"https://goshare-ws.local:8443",
					"https://127.0.0.1:8443",
				},
				Online: true,
			})
		case "/api/v1/auth/setup-status":
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"needs_setup": true,
				"tls_mode":    "auto",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var out, errOut bytes.Buffer
	if err := runStatus([]string{"--url", srv.URL}, &out, &errOut); err != nil {
		t.Fatalf("runStatus failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"Go-Share Status: RUNNING",
		"Node",
		"WORKSTATION (linux/amd64)",
		"Node ID",
		"9f15c03fd942b9cb",
		"Portal",
		"https://192.168.1.50:8443",
		"mDNS",
		"https://goshare-ws.local:8443",
		"Local",
		"https://127.0.0.1:8443",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("expected full status KV table to contain %q, got:\n%s", want, got)
		}
	}
}
