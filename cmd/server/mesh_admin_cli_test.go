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
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/verify-password":
			var in struct {
				Password string `json:"password"`
			}
			_ = json.NewDecoder(r.Body).Decode(&in)
			if in.Password != "test-password" {
				w.WriteHeader(http.StatusUnauthorized)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid credentials"})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"verified": true, "sudo_token": "test-sudo"})
		case strings.TrimSpace(r.Header.Get("X-GoShare-Sudo")) != "test-sudo" &&
			(r.URL.Path == "/api/v1/mesh/pair/start" || r.URL.Path == "/api/v1/mesh/pki/rotate-root" || r.Method == http.MethodDelete):
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "please confirm your password to do this"})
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
	if err := runMesh([]string{"pair", "start", "--no-qr", "--url", ts.URL, "--token", "test-jwt", "--password", "test-password"}, &out, &errOut); err != nil {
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
	if err := runMesh([]string{"unpair", "node-b", "--url", ts.URL, "--token", "test-jwt", "--password", "test-password"}, &out, &errOut); err != nil {
		t.Fatalf("mesh unpair: %v", err)
	}
	if unpairedID != "node-b" {
		t.Fatalf("expected node-b unpaired, got %q", unpairedID)
	}

	// 6. mesh rotate-root needs the password even with a valid token, and the right one
	t.Setenv("GOSHARE_PASSWORD", "")
	for _, extra := range [][]string{nil, {"--password", "wrong"}} {
		args := append([]string{"rotate-root", "--url", ts.URL, "--token", "test-jwt"}, extra...)
		if err := runMesh(args, &out, &errOut); err == nil || rotated {
			t.Fatalf("rotate-root with %v: err=%v rotated=%t, want refusal", extra, err, rotated)
		}
	}
	out.Reset()
	if err := runMesh([]string{"rotate-root", "--url", ts.URL, "--token", "test-jwt", "--password", "test-password"}, &out, &errOut); err != nil {
		t.Fatalf("mesh rotate-root: %v", err)
	}
	if !rotated || !strings.Contains(out.String(), "90-day CrossCert") {
		t.Fatalf("unexpected rotate-root output:\n%s", out.String())
	}
}

func TestMeshAdminCLIJSONContractsCloneAlertAndSanitization(t *testing.T) {
	t.Setenv("FORCE_COLOR", "1")
	t.Setenv("NO_COLOR", "")

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mesh/pki/status":
			subExp := time.Now().UTC().Add(20 * 24 * time.Hour)
			_ = json.NewEncoder(w).Encode(mesh.PKIStatus{
				MeshID:             "mesh-alert",
				Epoch:              3,
				Role:               mesh.PKIRoleFounder,
				HierarchyVersion:   2,
				ClonedNodeDetected: true,
				CertInfo: &tlsutil.CertInfo{
					CAFingerprintShort: "0C1B 9265 … 108E 6A4F",
					SubCANotAfter:      &subExp,
				},
			})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mesh/peers":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"self": mesh.NodeInfo{NodeID: "node-self", Name: "Studio"},
				"peers": []mesh.NodeInfo{
					{NodeID: "node-evil", Name: "Peer\x1b]0;pwned\x07\x1b[31mEvil", Paired: true, Online: false, URLs: []string{"https://192.168.0.22:8443"}},
				},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/verify-password":
			_ = json.NewEncoder(w).Encode(map[string]any{"verified": true, "sudo_token": "sudo-ok"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/mesh/pair/start":
			_ = json.NewEncoder(w).Encode(mesh.PairingOffer{
				Code:                   "654321",
				NodeID:                 "node-self",
				URL:                    "https://192.168.0.20:8443",
				QRPayload:              "goshare://pair?code=654321&u=https://192.168.0.20:8443",
				FingerprintSHA384:      strings.Repeat("b", 96),
				RootCAFingerprintShort: "0C1B 9265 … 108E 6A4F",
				ExpiresAt:              time.Now().UTC().Add(5 * time.Minute),
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/mesh/pki/rotate-root":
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

	// 1. All --json commands MUST remain valid JSON with zero ANSI or banner output even under FORCE_COLOR=1.
	jsonCases := [][]string{
		{"status", "--json", "--url", ts.URL, "--token", "t"},
		{"peers", "--json", "--url", ts.URL, "--token", "t"},
		{"pair", "start", "--json", "--url", ts.URL, "--token", "t", "--password", "pw"},
		{"rotate-root", "--json", "--url", ts.URL, "--token", "t", "--password", "pw"},
	}
	for _, args := range jsonCases {
		var out, errOut bytes.Buffer
		if err := runMesh(args, &out, &errOut); err != nil {
			t.Fatalf("mesh %v failed: %v", args, err)
		}
		raw := out.String()
		if strings.Contains(raw, "\x1b[") {
			t.Fatalf("mesh %v --json emitted ANSI escapes:\n%q", args, raw)
		}
		var parsed any
		if err := json.Unmarshal([]byte(raw), &parsed); err != nil {
			t.Fatalf("mesh %v --json emitted invalid JSON (%v):\n%s", args, err, raw)
		}
	}

	// 2. ClonedNodeDetected renders bold Red security alert box.
	var statusOut, errOut bytes.Buffer
	if err := runMesh([]string{"status", "--url", ts.URL, "--token", "t"}, &statusOut, &errOut); err != nil {
		t.Fatalf("mesh status: %v", err)
	}
	if !strings.Contains(statusOut.String(), "WARNING: DUPLICATE NodeID CLONE DETECTED ON LAN") {
		t.Fatalf("expected clone alert box in status output:\n%s", statusOut.String())
	}

	// 3. Peer names with injected escape sequences are sanitized.
	var peersOut bytes.Buffer
	if err := runMesh([]string{"peers", "--url", ts.URL, "--token", "t"}, &peersOut, &errOut); err != nil {
		t.Fatalf("mesh peers: %v", err)
	}
	if strings.Contains(peersOut.String(), "\x1b]0;") || strings.Contains(peersOut.String(), "pwned") {
		t.Fatalf("unsanitized OSC escape leaked into mesh peers table:\n%q", peersOut.String())
	}
	if !strings.Contains(peersOut.String(), "PeerEvil") || !strings.Contains(peersOut.String(), "offline") {
		t.Fatalf("expected sanitized peer name and offline state:\n%s", peersOut.String())
	}

	// 4. mesh pair start with QR emits framed PIN plate and zero Cyan ANSI.
	var pairOut bytes.Buffer
	if err := runMesh([]string{"pair", "start", "--url", ts.URL, "--token", "t", "--password", "pw"}, &pairOut, &errOut); err != nil {
		t.Fatalf("mesh pair start: %v", err)
	}
	if !strings.Contains(pairOut.String(), "654 321") {
		t.Fatalf("expected formatted PIN in pair start output:\n%s", pairOut.String())
	}
	if strings.Contains(pairOut.String(), "\x1b[1;36m") || strings.Contains(pairOut.String(), "\x1b[36m") {
		t.Fatalf("forbidden cyan ANSI found in pair start output:\n%q", pairOut.String())
	}
}
