package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"go-share/internal/mesh"
	"go-share/internal/presence"
)

type recordedPatch struct {
	Path string
	Body map[string]any
}

type mockDevicesState struct {
	mu           sync.Mutex
	devices      []presence.Device
	self         mesh.NodeInfo
	peers        []mesh.NodeInfo
	defaultNames map[string]string
	meshStatus   int // if non-zero, GET /api/v1/mesh/peers returns this error status
	patches      []recordedPatch
}

func newMockDevicesServer(t *testing.T, state *mockDevicesState) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer test-jwt" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")

		state.mu.Lock()
		defer state.mu.Unlock()

		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices":
			out := make([]presence.Device, len(state.devices))
			copy(out, state.devices)
			_ = json.NewEncoder(w).Encode(map[string]any{"devices": out})

		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mesh/peers":
			if state.meshStatus != 0 {
				w.WriteHeader(state.meshStatus)
				_ = json.NewEncoder(w).Encode(map[string]string{"error": "mesh peer registry is not configured"})
				return
			}
			peers := make([]mesh.NodeInfo, len(state.peers))
			copy(peers, state.peers)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"self":  state.self,
				"peers": peers,
			})

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v1/devices/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/devices/")
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			state.patches = append(state.patches, recordedPatch{Path: r.URL.Path, Body: body})

			newName, _ := body["device_name"].(string)
			for i := range state.devices {
				if state.devices[i].DeviceID == id {
					state.devices[i].DeviceName = strings.TrimSpace(newName)
					_ = json.NewEncoder(w).Encode(state.devices[i])
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "device not found"})

		case r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, "/api/v1/mesh/peers/"):
			id := strings.TrimPrefix(r.URL.Path, "/api/v1/mesh/peers/")
			raw, _ := io.ReadAll(r.Body)
			var body map[string]any
			_ = json.Unmarshal(raw, &body)
			state.patches = append(state.patches, recordedPatch{Path: r.URL.Path, Body: body})

			resetVal, _ := body["reset"].(bool)
			newName, _ := body["name"].(string)
			for i := range state.peers {
				if state.peers[i].NodeID == id {
					if resetVal {
						def := state.defaultNames[id]
						if def == "" {
							def = "Default-Host"
						}
						state.peers[i].Name = def
						state.peers[i].CustomName = ""
					} else {
						state.peers[i].Name = strings.TrimSpace(newName)
						state.peers[i].CustomName = strings.TrimSpace(newName)
					}
					_ = json.NewEncoder(w).Encode(state.peers[i])
					return
				}
			}
			w.WriteHeader(http.StatusNotFound)
			_ = json.NewEncoder(w).Encode(map[string]string{"error": "peer not found"})

		default:
			http.NotFound(w, r)
		}
	}))
}

func TestDevicesListTextAndJSON(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	state := &mockDevicesState{
		self: mesh.NodeInfo{NodeID: "node-self-0001", Name: "Desktop"},
		devices: []presence.Device{
			{
				DeviceID:    "dev-pixel-123456",
				DeviceName:  "Pixel 9",
				DeviceModel: "Pixel 9 Pro",
				Platform:    "android",
			},
			{
				DeviceID:   "dev-safari-654321",
				DeviceName: "iPad · Safari",
				Platform:   "ios",
			},
		},
		peers: []mesh.NodeInfo{
			{
				NodeID:     "node-mac-111111",
				Name:       "Work MacBook",
				CustomName: "Work MacBook",
				OS:         "darwin",
				Arch:       "arm64",
				Paired:     true,
				Online:     true,
			},
			{
				NodeID: "node-nas-222222",
				Name:   "Home NAS",
				OS:     "linux",
				Arch:   "amd64",
				Paired: true,
				Online: false,
			},
			{
				NodeID: "node-unpaired-333333",
				Name:   "Neighbor Laptop",
				OS:     "windows",
				Arch:   "amd64",
				Paired: false,
				Online: true,
			},
		},
	}
	ts := newMockDevicesServer(t, state)
	defer ts.Close()

	// 1. Default `go-share devices` text output
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"devices", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("go-share devices failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"Connected Phones & Browsers",
		"Paired Computers",
		"Pixel 9",
		"Android · Pixel 9 Pro",
		"Connected",
		"dev-pixel-123456",
		"Work MacBook (custom)",
		"macOS/arm64",
		"Online",
		"Home NAS",
		"Offline",
		"run 'go-share devices rename' to rename any device interactively",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in devices output:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Neighbor Laptop") {
		t.Errorf("unpaired peer must not appear under Paired Computers:\n%s", got)
	}

	// 2. `go-share devices list --json` under FORCE_COLOR=1 produces valid ANSI-free JSON
	t.Setenv("NO_COLOR", "")
	t.Setenv("FORCE_COLOR", "1")
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"devices", "list", "--json", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("go-share devices list --json failed: %v", err)
	}
	rawJSON := out.String()
	if strings.Contains(rawJSON, "\x1b[") {
		t.Fatalf("--json output contained ANSI escapes: %q", rawJSON)
	}
	var parsed struct {
		Devices []presence.Device `json:"devices"`
		Peers   []mesh.NodeInfo   `json:"peers"`
		Self    mesh.NodeInfo     `json:"self"`
	}
	if err := json.Unmarshal([]byte(rawJSON), &parsed); err != nil {
		t.Fatalf("invalid JSON from devices list --json: %v\n%s", err, rawJSON)
	}
	if len(parsed.Devices) != 2 || len(parsed.Peers) != 2 {
		t.Fatalf("unexpected JSON counts: devices=%d peers=%d", len(parsed.Devices), len(parsed.Peers))
	}

	// 3. Tolerates non-fatal GET /api/v1/mesh/peers failure (501 mesh_unavailable)
	t.Setenv("NO_COLOR", "1")
	state.mu.Lock()
	state.meshStatus = http.StatusNotImplemented
	state.mu.Unlock()
	out.Reset()
	errOut.Reset()
	if err := runCLI([]string{"devices", "list", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("expected devices list to tolerate mesh 501, got error: %v", err)
	}
	if !strings.Contains(out.String(), "Pixel 9") || !strings.Contains(out.String(), "Paired computer list unavailable") {
		t.Fatalf("unexpected output when mesh unavailable:\n%s", out.String())
	}
}

func TestDevicesRenameInteractiveSession(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	state := &mockDevicesState{
		self: mesh.NodeInfo{NodeID: "node-self-0001", Name: "Desktop"},
		devices: []presence.Device{
			{
				DeviceID:    "dev-pixel-123456",
				DeviceName:  "Pixel 9",
				DeviceModel: "Pixel 9",
				Platform:    "android",
			},
		},
		peers: []mesh.NodeInfo{
			{
				NodeID:     "node-mac-654321",
				Name:       "Work MacBook",
				CustomName: "Work MacBook",
				OS:         "darwin",
				Arch:       "arm64",
				Paired:     true,
				Online:     true,
			},
			{
				NodeID: "node-nas-999999",
				Name:   "Home NAS",
				OS:     "linux",
				Arch:   "amd64",
				Paired: true,
				Online: false,
			},
			{
				NodeID: "node-unpaired-000000",
				Name:   "Unpaired Box",
				Paired: false,
				Online: true,
			},
		},
		defaultNames: map[string]string{
			"node-mac-654321": "MacBook-Pro",
			"node-nas-999999": "Home NAS",
		},
	}
	ts := newMockDevicesServer(t, state)
	defer ts.Close()

	// Interactive script:
	// 1. Enter invalid selection "99" -> re-prompts
	// 2. Select "1" (Pixel 9), try >64-char name -> validation error, re-prompts -> enter "Sambit's Pixel 9 Pro"
	// 3. Select "3" (Home NAS), rename to "Studio NAS"
	// 4. Select "2" (Work MacBook with custom name), enter "reset" -> resets to "MacBook-Pro"
	// 5. Select "1", press Enter to cancel -> returns to picker without PATCH
	// 6. Enter "q" -> quits cleanly
	tooLong := strings.Repeat("a", 65)
	script := strings.Join([]string{
		"99",
		"1",
		tooLong,
		"Sambit's Pixel 9 Pro",
		"3",
		"Studio NAS",
		"2",
		"reset",
		"1",
		"",
		"q",
		"",
	}, "\n")

	var out, errOut bytes.Buffer
	err := runCLI(
		[]string{"devices", "rename", "--url", ts.URL, "--token", "test-jwt"},
		strings.NewReader(script),
		&out,
		&errOut,
	)
	if err != nil {
		t.Fatalf("interactive devices rename failed: %v\nstdout:\n%s\nstderr:\n%s", err, out.String(), errOut.String())
	}

	got := out.String()
	for _, want := range []string{
		"[1] Pixel 9 · Phone · Connected",
		"[2] Work MacBook · Computer · Online (custom)",
		"[3] Home NAS · Computer · Offline",
		`Invalid selection "99"`,
		"device name must be 1-64 characters (got 65)",
		`✓ Renamed "Pixel 9" -> "Sambit's Pixel 9 Pro"`,
		"[1] Sambit's Pixel 9 Pro · Phone · Connected",
		`✓ Renamed "Home NAS" -> "Studio NAS"`,
		"[3] Studio NAS · Computer · Offline (custom)",
		`New name for "Work MacBook" (1-64 chars, "reset" for default, Enter to cancel):`,
		`✓ Reset "Work MacBook" to default name "MacBook-Pro"`,
		"[2] MacBook-Pro · Computer · Online",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("expected %q in interactive output:\n%s", want, got)
		}
	}
	if strings.Contains(got, "Unpaired Box") {
		t.Errorf("unpaired peer leaked into interactive picker:\n%s", got)
	}

	// Verify exact HTTP PATCH sequence and payloads.
	state.mu.Lock()
	defer state.mu.Unlock()
	if len(state.patches) != 3 {
		t.Fatalf("expected exactly 3 PATCH calls, got %d: %+v", len(state.patches), state.patches)
	}
	if state.patches[0].Path != "/api/v1/devices/dev-pixel-123456" || state.patches[0].Body["device_name"] != "Sambit's Pixel 9 Pro" {
		t.Errorf("unexpected PATCH #1: %+v", state.patches[0])
	}
	if state.patches[1].Path != "/api/v1/mesh/peers/node-nas-999999" || state.patches[1].Body["name"] != "Studio NAS" {
		t.Errorf("unexpected PATCH #2: %+v", state.patches[1])
	}
	if state.patches[2].Path != "/api/v1/mesh/peers/node-mac-654321" || state.patches[2].Body["reset"] != true {
		t.Errorf("unexpected PATCH #3: %+v", state.patches[2])
	}
}

func TestDevicesRenameDirectAndMeshRename(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "1")
	state := &mockDevicesState{
		self: mesh.NodeInfo{NodeID: "node-self-0001", Name: "Desktop"},
		devices: []presence.Device{
			{
				DeviceID:   "dev-pixel-123456",
				DeviceName: "Pixel 9",
				Platform:   "android",
			},
		},
		peers: []mesh.NodeInfo{
			{
				NodeID:     "node-mac-654321",
				Name:       "Work MacBook",
				CustomName: "Work MacBook",
				OS:         "darwin",
				Arch:       "arm64",
				Paired:     true,
				Online:     true,
			},
		},
		defaultNames: map[string]string{
			"node-mac-654321": "MacBook-Pro",
		},
	}
	ts := newMockDevicesServer(t, state)
	defer ts.Close()

	// 1. Direct rename by exact ID
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"devices", "rename", "dev-pixel-123456", "Main", "Phone", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("direct rename by exact ID failed: %v", err)
	}
	if !strings.Contains(out.String(), `✓ Renamed "Pixel 9" -> "Main Phone"`) {
		t.Fatalf("unexpected direct rename output:\n%s", out.String())
	}

	// 2. Direct rename by unique >=6 char ID prefix
	out.Reset()
	if err := runCLI([]string{"devices", "rename", "dev-pixel", "Pocket Pixel", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("direct rename by prefix failed: %v", err)
	}
	if !strings.Contains(out.String(), `✓ Renamed "Main Phone" -> "Pocket Pixel"`) {
		t.Fatalf("unexpected prefix rename output:\n%s", out.String())
	}

	// 3. Direct rename by case-insensitive exact current name
	out.Reset()
	if err := runCLI([]string{"devices", "rename", "work macbook", "Studio Mac", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("direct rename by name failed: %v", err)
	}
	if !strings.Contains(out.String(), `✓ Renamed "Work MacBook" -> "Studio Mac"`) {
		t.Fatalf("unexpected name rename output:\n%s", out.String())
	}

	// 4. Direct --reset on paired computer via `go-share mesh rename` with --json
	t.Setenv("NO_COLOR", "")
	t.Setenv("FORCE_COLOR", "1")
	out.Reset()
	if err := runCLI([]string{"mesh", "rename", "--reset", "--json", "Studio Mac", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("mesh rename --reset --json failed: %v", err)
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("mesh rename --json leaked ANSI: %q", out.String())
	}
	var res renameResult
	if err := json.Unmarshal(out.Bytes(), &res); err != nil {
		t.Fatalf("invalid JSON from mesh rename --json: %v\n%s", err, out.String())
	}
	if !res.Reset || res.NewName != "MacBook-Pro" || res.Kind != deviceKindMesh || res.ID != "node-mac-654321" {
		t.Fatalf("unexpected JSON rename result: %+v", res)
	}

	// 5. `go-share mesh rename` interactive picker is scoped strictly to paired computers (excludes phones!)
	t.Setenv("NO_COLOR", "1")
	out.Reset()
	if err := runCLI([]string{"mesh", "rename", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader("1\nOffice Mac\nq\n"), &out, &errOut); err != nil {
		t.Fatalf("interactive mesh rename failed: %v", err)
	}
	if strings.Contains(out.String(), "Pocket Pixel") {
		t.Fatalf("mesh rename picker must not show phones:\n%s", out.String())
	}
	if !strings.Contains(out.String(), `✓ Renamed "MacBook-Pro" -> "Office Mac"`) {
		t.Fatalf("unexpected interactive mesh rename output:\n%s", out.String())
	}

	// 6. `--reset` on a phone fails cleanly without sending PATCH
	beforePatches := len(state.patches)
	out.Reset()
	err := runCLI([]string{"devices", "rename", "--reset", "dev-pixel-123456", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "only supported for paired computers") {
		t.Fatalf("expected --reset rejection on phone, got: %v", err)
	}
	if len(state.patches) != beforePatches {
		t.Fatalf("expected zero PATCH calls on rejected --reset, got %d new", len(state.patches)-beforePatches)
	}
}

func TestDevicesRenameErrorsEOFAndSanitization(t *testing.T) {
	state := &mockDevicesState{
		self: mesh.NodeInfo{NodeID: "node-self-0001", Name: "Desktop"},
		devices: []presence.Device{
			{
				DeviceID:   "dev-shared-111111",
				DeviceName: "My Device",
				Platform:   "ios",
			},
			{
				DeviceID:   "dev-evil-222222",
				DeviceName: "Pixel\x1b]0;pwned\x07\x1b[31m9",
				Platform:   "android",
			},
		},
		peers: []mesh.NodeInfo{
			{
				NodeID: "dev-shared-222222",
				Name:   "My Device",
				OS:     "linux",
				Arch:   "amd64",
				Paired: true,
				Online: true,
			},
			{
				NodeID:     "node-evil-333333",
				Name:       "Mac\x1b]0;title\x07\x1b[36mBook",
				CustomName: "Mac\x1b]0;title\x07\x1b[36mBook",
				OS:         "darwin",
				Arch:       "arm64",
				Paired:     true,
				Online:     true,
			},
		},
	}
	ts := newMockDevicesServer(t, state)
	defer ts.Close()

	// 1. Ambiguous device name fails with disambiguation listing matching IDs
	var out, errOut bytes.Buffer
	err := runCLI([]string{"devices", "rename", "My Device", "Unique Name", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut)
	if err == nil {
		t.Fatal("expected ambiguous device name error, got nil")
	}
	if !strings.Contains(err.Error(), "ambiguous") ||
		!strings.Contains(err.Error(), "dev-shared-111111") ||
		!strings.Contains(err.Error(), "dev-shared-222222") {
		t.Fatalf("expected disambiguation error listing both IDs, got: %v", err)
	}

	// 2. Ambiguous >=6-char ID prefix fails with both IDs
	err = runCLI([]string{"devices", "rename", "dev-shared-", "Unique Name", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "ambiguous") || !strings.Contains(err.Error(), "dev-shared-111111") || !strings.Contains(err.Error(), "dev-shared-222222") {
		t.Fatalf("expected ambiguous prefix error, got: %v", err)
	}

	// 3. Unknown device
	err = runCLI([]string{"devices", "rename", "does-not-exist", "New Name", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "no device matching") {
		t.Fatalf("expected unknown device error, got: %v", err)
	}

	// 4. Invalid >64-char name in direct mode fails without making any PATCH calls
	err = runCLI([]string{"devices", "rename", "dev-evil-222222", strings.Repeat("x", 65), "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "1-64 characters") {
		t.Fatalf("expected >64-char validation error, got: %v", err)
	}
	if len(state.patches) != 0 {
		t.Fatalf("expected 0 PATCH calls for invalid inputs, got %d", len(state.patches))
	}

	// 5. Empty non-TTY EOF exits cleanly without hanging or error
	out.Reset()
	if err := runCLI([]string{"devices", "rename", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("expected clean exit on empty EOF stdin, got: %v", err)
	}
	// EOF mid-prompt after selecting a device also exits cleanly
	out.Reset()
	if err := runCLI([]string{"devices", "rename", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader("1\n"), &out, &errOut); err != nil {
		t.Fatalf("expected clean exit on mid-prompt EOF stdin, got: %v", err)
	}

	// 6. ANSI/OSC sanitization + Apple_Terminal profile safety (zero ;2; TrueColor, zero Cyan ANSI)
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	t.Setenv("FORCE_COLOR", "1")
	t.Setenv("COLORTERM", "truecolor")
	t.Setenv("TERM_PROGRAM", "Apple_Terminal")

	out.Reset()
	if err := runCLI([]string{"devices", "list", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("devices list failed: %v", err)
	}
	listOut := out.String()
	for _, forbidden := range []string{"\x1b]0;", "pwned", ";2;", "\x1b[36m", "\x1b[1;36m", "\x1b[96m"} {
		if strings.Contains(listOut, forbidden) {
			t.Fatalf("forbidden sequence %q leaked in Apple_Terminal devices list:\n%q", forbidden, listOut)
		}
	}
	if !strings.Contains(listOut, "Pixel9") || !strings.Contains(listOut, "MacBook") {
		t.Fatalf("expected sanitized device names in list output:\n%s", listOut)
	}

	// Also verify interactive picker sanitizes malicious names & enforces Apple_Terminal/Brand Book color rules
	out.Reset()
	if err := runCLI([]string{"devices", "rename", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader("q\n"), &out, &errOut); err != nil {
		t.Fatalf("devices rename picker failed: %v", err)
	}
	pickOut := out.String()
	for _, forbidden := range []string{"\x1b]0;", "pwned", ";2;", "\x1b[36m", "\x1b[1;36m", "\x1b[96m"} {
		if strings.Contains(pickOut, forbidden) {
			t.Fatalf("forbidden sequence %q leaked in Apple_Terminal interactive picker:\n%q", forbidden, pickOut)
		}
	}
	if !strings.Contains(pickOut, "Pixel9") || !strings.Contains(pickOut, "MacBook") {
		t.Fatalf("expected sanitized names in picker output:\n%s", pickOut)
	}
}

func TestDevicesRenameEmptyListAndHelp(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	state := &mockDevicesState{
		self:    mesh.NodeInfo{NodeID: "node-self-0001", Name: "Desktop"},
		devices: []presence.Device{},
		peers:   []mesh.NodeInfo{},
	}
	ts := newMockDevicesServer(t, state)
	defer ts.Close()

	// Empty devices list exits cleanly
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"devices", "rename", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("empty devices rename failed: %v", err)
	}
	if !strings.Contains(out.String(), "No connected phones, browsers, or paired computers found.") {
		t.Fatalf("expected friendly empty message, got:\n%s", out.String())
	}

	// Empty mesh peers exits cleanly
	out.Reset()
	if err := runCLI([]string{"mesh", "rename", "--url", ts.URL, "--token", "test-jwt"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("empty mesh rename failed: %v", err)
	}
	if !strings.Contains(out.String(), "No paired computers found.") {
		t.Fatalf("expected friendly empty mesh message, got:\n%s", out.String())
	}

	// Top-level help & mesh help mention the new commands
	out.Reset()
	if err := runCLI([]string{"--help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("top-level help failed: %v", err)
	}
	if !strings.Contains(out.String(), "devices") || !strings.Contains(out.String(), "rename") {
		t.Fatalf("expected devices and mesh rename in top-level help:\n%s", out.String())
	}

	out.Reset()
	if err := runCLI([]string{"mesh", "--help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("mesh help failed: %v", err)
	}
	if !strings.Contains(out.String(), "go-share mesh rename") {
		t.Fatalf("expected mesh rename in mesh help:\n%s", out.String())
	}
}

func TestDevicesRenamePasswordStdinAndListPositionalGuards(t *testing.T) {
	t.Setenv("GOSHARE_PASSWORD", "ambient-wrong-password")
	t.Setenv("GOSHARE_TOKEN", "")
	t.Setenv("GOSHARE_EMAIL", "")

	var loginPassword string
	var patchedName string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/login":
			var body struct {
				Email    string `json:"email"`
				Password string `json:"password"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			loginPassword = body.Password
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"access_token":"stdin-jwt","user":{"email":"admin@lan.local"}}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/devices":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"devices":[{"device_id":"dev-111111","device_name":"Pixel 9","platform":"android"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/mesh/peers":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"self":{"node_id":"self-1","name":"Home"},"peers":[]}`))
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/devices/dev-111111":
			var body struct {
				DeviceName string `json:"device_name"`
			}
			_ = json.NewDecoder(r.Body).Decode(&body)
			patchedName = body.DeviceName
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"device_id":"dev-111111","device_name":"` + body.DeviceName + `","platform":"android"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	// H1: interactive mode rejects --password-stdin and NEVER echoes piped secret to stdout/stderr.
	const secret = "SuperSecret123!"
	for _, argv := range [][]string{
		{"devices", "rename", "--url", ts.URL, "--token", "test-jwt", "--password-stdin"},
		{"devices", "rename", "--url", ts.URL, "--email", "admin@lan.local", "--password-stdin"},
		{"mesh", "rename", "--url", ts.URL, "--password-stdin"},
	} {
		var out, errOut bytes.Buffer
		err := runCLI(argv, strings.NewReader(secret+"\n"), &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "--password-stdin requires positional arguments") {
			t.Fatalf("argv=%v: expected --password-stdin positional error, got err=%v", argv, err)
		}
		if strings.Contains(out.String(), secret) || strings.Contains(errOut.String(), secret) || strings.Contains(err.Error(), secret) {
			t.Fatalf("argv=%v: leaked plaintext password in output!", argv)
		}
	}

	// H1: direct mode requires --email when using --password-stdin without --token.
	{
		var out, errOut bytes.Buffer
		err := runCLI([]string{"devices", "rename", "dev-111111", "Work Phone", "--url", ts.URL, "--password-stdin"}, strings.NewReader(secret+"\n"), &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "--email is required") {
			t.Fatalf("expected --email required error, got %v", err)
		}
	}

	// H1: direct mode with --email --password-stdin overrides ambient GOSHARE_PASSWORD and renames cleanly.
	{
		var out, errOut bytes.Buffer
		err := runCLI([]string{"devices", "rename", "dev-111111", "Work Phone", "--url", ts.URL, "--email", "admin@lan.local", "--password-stdin"}, strings.NewReader(secret+"\n"), &out, &errOut)
		if err != nil {
			t.Fatalf("direct rename with --password-stdin failed: %v", err)
		}
		if loginPassword != secret {
			t.Fatalf("expected stdin password %q, got %q", secret, loginPassword)
		}
		if patchedName != "Work Phone" {
			t.Fatalf("expected patched name 'Work Phone', got %q", patchedName)
		}
	}

	// L1: flags-before-subcommand and unexpected trailing args on `devices list` fail clearly.
	{
		var out, errOut bytes.Buffer
		err := runCLI([]string{"devices", "--url", ts.URL, "--token", "test-jwt", "rename"}, strings.NewReader(""), &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "place subcommand before flags") {
			t.Fatalf("expected subcommand placement hint, got %v", err)
		}
	}
	{
		var out, errOut bytes.Buffer
		err := runCLI([]string{"devices", "list", "--url", ts.URL, "--token", "test-jwt", "unexpected"}, strings.NewReader(""), &out, &errOut)
		if err == nil || !strings.Contains(err.Error(), "unexpected arguments") {
			t.Fatalf("expected unexpected arguments error, got %v", err)
		}
	}
}
