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
}
