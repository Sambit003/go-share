package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-share/internal/mesh"
	"go-share/internal/tlsutil"
)

func TestRunMeshAdminCLISubcommands(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	var lastAccept mesh.AcceptPairingInput
	var unpairedID string
	rotated := false

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-jwt" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mesh/pki/status":
			subExp := time.Now().UTC().Add(20 * 24 * time.Hour)
			_ = json.NewEncoder(w).Encode(mesh.PKIStatus{
				MeshID:           "mesh1234",
				Epoch:            2,
				Role:             mesh.PKIRoleFounder,
				HierarchyVersion: 2,
				CanSignSubCA:     true,
				CertInfo: &tlsutil.CertInfo{
					CAFingerprintShort: "0C1B 9265 … 108E 6A4F",
					SubCANotAfter:      &subExp,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mesh/peers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"self": mesh.NodeInfo{NodeID: "node-self", Name: "Headless-Pi"},
				"peers": []mesh.NodeInfo{
					{NodeID: "node-b", Name: "Laptop-B", Paired: true, Online: true, URLs: []string{"https://192.168.0.10:8443"}},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/mesh/pair/start":
			_ = json.NewEncoder(w).Encode(mesh.PairingOffer{
				Code:                   "654321",
				NodeID:                 "node-self",
				URL:                    "https://192.168.0.20:8443",
				FingerprintSHA384:      strings.Repeat("a", 96),
				RootCAFingerprintShort: "0C1B 9265 … 108E 6A4F",
				ExpiresAt:              time.Now().UTC().Add(5 * time.Minute),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/mesh/pair/accept":
			_ = json.NewDecoder(r.Body).Decode(&lastAccept)
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{NodeID: "node-c", Name: "Desktop-C"})
		case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/mesh/peers/"):
			unpairedID = strings.TrimPrefix(r.URL.Path, "/api/v1/mesh/peers/")
			w.WriteHeader(http.StatusNoContent)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/mesh/pki/rotate-root":
			rotated = true
			_ = json.NewEncoder(w).Encode(tlsutil.RotateRootResult{
				OldFingerprintSHA256: "oldfp",
				NewFingerprintSHA256: "newfp",
				NewFingerprintShort:  "ABCD 1234 … 5678 EF00",
				HasTransitionCross:   true,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	var out, errOut bytes.Buffer

	// 1. mesh status
	if err := runMesh([]string{"status", "--url", ts.URL, "--token", "test-jwt"}, &out, &errOut); err != nil {
		t.Fatalf("mesh status: %v", err)
	}
	if !strings.Contains(out.String(), "founder (epoch #2 · v2)") || !strings.Contains(out.String(), "0C1B 9265 … 108E 6A4F") {
		t.Fatalf("unexpected mesh status output:\n%s", out.String())
	}

	// 2. mesh peers
	out.Reset()
	if err := runMesh([]string{"peers", "--url", ts.URL, "--token", "test-jwt"}, &out, &errOut); err != nil {
		t.Fatalf("mesh peers: %v", err)
	}
	if !strings.Contains(out.String(), "Laptop-B") || !strings.Contains(out.String(), "online") {
		t.Fatalf("unexpected mesh peers output:\n%s", out.String())
	}

	// 3. mesh pair start
	out.Reset()
	if err := runMesh([]string{"pair", "start", "--no-qr", "--url", ts.URL, "--token", "test-jwt"}, &out, &errOut); err != nil {
		t.Fatalf("mesh pair start: %v", err)
	}
	if !strings.Contains(out.String(), "654 321") || !strings.Contains(out.String(), "0C1B 9265 … 108E 6A4F") {
		t.Fatalf("unexpected mesh pair start output:\n%s", out.String())
	}

	// 4. mesh pair accept with root_ca_fp & pqc_fp pins
	out.Reset()
	if err := runMesh([]string{
		"pair", "accept",
		"--url", ts.URL, "--token", "test-jwt",
		"--peer-url", "https://192.168.0.55:8443",
		"--code", "123456",
		"--root-ca-fp", "0c1b92655017fcff",
		"--pqc-fp", "deadbeef01234567",
	}, &out, &errOut); err != nil {
		t.Fatalf("mesh pair accept: %v", err)
	}
	if lastAccept.ExpectedRootCAFP != "0c1b92655017fcff" || lastAccept.ExpectedFingerprint != "deadbeef01234567" {
		t.Fatalf("expected CA & PQC pins forwarded, got %+v", lastAccept)
	}

	// 5. mesh unpair
	out.Reset()
	if err := runMesh([]string{"unpair", "node-b", "--url", ts.URL, "--token", "test-jwt"}, &out, &errOut); err != nil {
		t.Fatalf("mesh unpair: %v", err)
	}
	if unpairedID != "node-b" {
		t.Fatalf("expected node-b unpaired, got %q", unpairedID)
	}

	// 6. mesh rotate-root
	out.Reset()
	if err := runMesh([]string{"rotate-root", "--url", ts.URL, "--token", "test-jwt"}, &out, &errOut); err != nil {
		t.Fatalf("mesh rotate-root: %v", err)
	}
	if !rotated || !strings.Contains(out.String(), "90-day CrossCert") {
		t.Fatalf("unexpected rotate-root output:\n%s", out.String())
	}
}
