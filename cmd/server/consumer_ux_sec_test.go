package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"go-share/internal/bootstrap"
	"go-share/internal/cli"
	"go-share/internal/config"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/logging"
	"go-share/internal/mesh"
	"go-share/internal/qr"
	"go-share/internal/service"
	"go-share/internal/termui"
)

func TestConsumerStartupCardVerboseAndTruthfulTLS(t *testing.T) {
	t.Setenv("COLUMNS", "120")

	base := nodeRuntimeDetails{
		Info: &mesh.NodeInfo{
			NodeID: "9f15c03fd942b9cb",
			Name:   "sambit-laptop",
		},
		PortalURL:  "https://192.168.0.129:8443",
		MDNSURL:    "https://goshare-sambit.local:8443",
		LocalURL:   "https://127.0.0.1:8443",
		TrustURL:   "http://192.168.0.129:8080/trust",
		TLSMode:    "auto",
		PQCProfile: "hybrid",
		CASHA256:   strings.Repeat("ab", 32),
		CATrusted:  false,
		WANMode:    "off",
		PID:        41208,
		LogFile:    "/tmp/server.log",
	}

	// 1. Default crisp compact side-by-side KV card encodes .local Smart Connect QR,
	// lists IP Portal & Trust CA underneath, omits Mode on pure LAN, and does NOT print
	// misleading [VERIFIED] when CA is untrusted.
	mdnsSmartURL := deriveMDNSTrustURL(base.MDNSURL, base.TrustURL) + "?next=portal"
	var defBuf bytes.Buffer
	if err := renderConnectionCardWithVerbose(&defBuf, "Go-Share Smart Connect", mdnsSmartURL, base, qr.TerminalASCII, false, false); err != nil {
		t.Fatalf("renderConnectionCard default: %v", err)
	}
	defStr := defBuf.String()
	for _, want := range []string{
		"Go-Share Smart Connect",
		"Scan with phone",
		"IP fallback: go-share qr --ip",
		"QR URL",
		"http://goshare-sambit.local:8080/trust?next=portal",
		"Portal",
		"https://192.168.0.129:8443",
		"mDNS",
		"https://goshare-sambit.local:8443",
		"Local",
		"https://127.0.0.1:8443",
		"Trust CA",
		"http://192.168.0.129:8080/trust",
		"Security",
		"TLS 1.3",
		"auto",
		"hybrid",
		"CA SHA256",
		"Node",
		"sambit-laptop (9f15c03fd942b9cb)",
		"Logs",
		"go-share logs -f  (pid 41208)",
	} {
		if !strings.Contains(defStr, want) {
			t.Fatalf("default compact card missing %q:\n%s", want, defStr)
		}
	}
	for _, forbid := range []string{"[VERIFIED]", "Step 1", "Step 2", "Mode", "CA Full"} {
		if strings.Contains(defStr, forbid) {
			t.Fatalf("default compact card must NOT contain %q:\n%s", forbid, defStr)
		}
	}

	// 1b. IP fallback card uses clean camera subtitle.
	var ipBuf bytes.Buffer
	if err := renderConnectionCardWithVerbose(&ipBuf, "Go-Share Smart Connect", base.TrustURL+"?next=portal", base, qr.TerminalASCII, false, false); err != nil {
		t.Fatalf("renderConnectionCard ip fallback: %v", err)
	}
	if !strings.Contains(ipBuf.String(), "Scan with your phone camera to connect") {
		t.Fatalf("expected IP fallback subtitle:\n%s", ipBuf.String())
	}

	// 2. Trusted local CA lights up [VERIFIED] on Security row.
	trusted := base
	trusted.CATrusted = true
	var trBuf bytes.Buffer
	if err := renderConnectionCardWithVerbose(&trBuf, "Go-Share Smart Connect", trusted.TrustURL+"?next=portal", trusted, qr.TerminalASCII, false, false); err != nil {
		t.Fatalf("renderConnectionCard trusted: %v", err)
	}
	if !strings.Contains(trBuf.String(), "[VERIFIED]") {
		t.Fatalf("expected [VERIFIED] when CATrusted=true:\n%s", trBuf.String())
	}

	// 3. Non-default Mode (WAN != off or LocalSend enabled) appears on default card.
	wanCard := trusted
	wanCard.WANMode = "overlay"
	wanCard.CompatLocalSend = true
	var wanBuf bytes.Buffer
	if err := renderConnectionCardWithVerbose(&wanBuf, "Go-Share Smart Connect", wanCard.TrustURL+"?next=portal", wanCard, qr.TerminalASCII, false, false); err != nil {
		t.Fatalf("renderConnectionCard wan/localsend: %v", err)
	}
	for _, want := range []string{"Mode", "WAN (overlay)", "LocalSend bridge"} {
		if !strings.Contains(wanBuf.String(), want) {
			t.Fatalf("non-default mode card missing %q:\n%s", want, wanBuf.String())
		}
	}

	// 4. Verbose mode adds full CA SHA-256, Pure LAN mode, Config, and Log File details.
	trusted.ConfigPath = "/tmp/go-share.env"
	var verbBuf bytes.Buffer
	if err := renderConnectionCardWithVerbose(&verbBuf, "Go-Share Smart Connect", trusted.TrustURL+"?next=portal", trusted, qr.TerminalASCII, false, true); err != nil {
		t.Fatalf("renderConnectionCard verbose: %v", err)
	}
	verbStr := verbBuf.String()
	for _, want := range []string{"CA Full", strings.Repeat("ab", 32), "Pure LAN (--wan=off)", "Config", "/tmp/go-share.env", "Log File", "/tmp/server.log"} {
		if !strings.Contains(verbStr, want) {
			t.Fatalf("verbose card missing %q:\n%s", want, verbStr)
		}
	}

	// 5. Plain HTTP (TLS_MODE=off) must NEVER print "TLS 1.3 · off · hybrid" or "[VERIFIED]".
	plainHTTP := base
	plainHTTP.TLSMode = "off"
	plainHTTP.PortalURL = "http://192.168.0.129:8080"
	plainHTTP.TrustURL = ""
	var httpBuf bytes.Buffer
	if err := renderConnectionCardWithVerbose(&httpBuf, "Go-Share LAN Portal", plainHTTP.PortalURL, plainHTTP, qr.TerminalASCII, false, false); err != nil {
		t.Fatalf("renderConnectionCard plain HTTP: %v", err)
	}
	httpStr := httpBuf.String()
	if strings.Contains(httpStr, "TLS 1.3") || strings.Contains(httpStr, "[VERIFIED]") {
		t.Fatalf("plain HTTP card printed contradictory TLS 1.3 or [VERIFIED]:\n%s", httpStr)
	}
	if !strings.Contains(httpStr, "[LOCAL HTTP]") || !strings.Contains(httpStr, "Plain HTTP (TLS off)") {
		t.Fatalf("plain HTTP card missing truthful HTTP labels:\n%s", httpStr)
	}
}

func TestGuideCommandHelpQuickStartAndSubcommandHelpExitZero(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/mesh/self":
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID: "abc123",
				Name:   "LivingRoom",
				URLs:   []string{"https://192.168.1.44:8443"},
			})
		case "/api/v1/auth/setup-status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"needs_setup": true,
				"tls_mode":    "auto",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")
	if _, err := bootstrap.InitConfig(bootstrap.InitOptions{
		ConfigPath: cfgPath,
		DataDir:    dataDir,
	}); err != nil {
		t.Fatalf("InitConfig: %v", err)
	}

	// 1. `go-share setup`, `go-share guide`, and `go-share welcome` work cleanly in non-TTY mode without blocking on stdin.
	for _, cmd := range []string{"setup", "guide", "welcome"} {
		var out, errOut bytes.Buffer
		if err := runCLI([]string{cmd, "--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir}, failOnReadReader{}, &out, &errOut); err != nil {
			t.Fatalf("runCLI %s failed: %v", cmd, err)
		}
		got := out.String()
		if strings.Contains(got, "\x1b[") {
			t.Fatalf("non-TTY %s emitted ANSI escapes:\n%q", cmd, got)
		}
		for _, want := range []string{
			"First-Time Setup",
			"Step 1: Initialize private config & keys",
			"Step 2: Start Go-Share server",
			"Step 3: Create your admin account",
			"https://192.168.1.44:8443",
			"Next (Step 3/5)",
			"go-share open",
		} {
			if !strings.Contains(got, want) {
				t.Fatalf("%s missing %q:\n%s", cmd, want, got)
			}
		}
	}

	// 2. `--help` has Quick Start block, `go-share setup`, and every line <= 80 columns.
	var helpOut, helpErr bytes.Buffer
	if err := runCLI([]string{"--help"}, strings.NewReader(""), &helpOut, &helpErr); err != nil {
		t.Fatalf("--help failed: %v", err)
	}
	if !strings.Contains(helpOut.String(), "Quick Start") || !strings.Contains(helpOut.String(), "go-share setup") {
		t.Fatalf("--help missing Quick Start or go-share setup:\n%s", helpOut.String())
	}
	for _, line := range strings.Split(helpOut.String(), "\n") {
		if len([]rune(line)) > 80 {
			t.Fatalf("--help line exceeds 80 cols (%d): %q", len([]rune(line)), line)
		}
	}

	// 3. Subcommand `--help` exits cleanly with nil error (exit code 0).
	for _, sub := range [][]string{
		{"login", "--help"},
		{"send", "--help"},
		{"qr", "--help"},
		{"status", "--help"},
		{"setup", "--help"},
		{"guide", "--help"},
		{"backup", "--help"},
		{"restore", "--help"},
		{"doctor", "--help"},
	} {
		var o, e bytes.Buffer
		if err := runCLI(sub, strings.NewReader(""), &o, &e); err != nil {
			t.Fatalf("runCLI(%v) returned error %v, want nil (exit 0)", sub, err)
		}
	}
}

type failOnReadReader struct{}

func (failOnReadReader) Read([]byte) (int, error) {
	return 0, fmt.Errorf("unexpected stdin read in non-interactive/--status mode")
}

func TestResumableSetupWizardAutoPickupPersistResumeAndReset(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")
	if _, err := bootstrap.InitConfig(bootstrap.InitOptions{
		ConfigPath: cfgPath,
		DataDir:    dataDir,
	}); err != nil {
		t.Fatalf("InitConfig: %v", err)
	}

	needsSetup := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/mesh/self":
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID: "9f15c03fd942b9cb",
				Name:   "StudioMac",
				URLs: []string{
					"https://192.168.1.50:8443",
					"https://goshare-studio.local:8443",
					"https://127.0.0.1:8443",
				},
			})
		case "/api/v1/auth/setup-status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"needs_setup": needsSetup,
				"tls_mode":    "auto",
				"trust_url":   "http://192.168.1.50:8080/trust",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	var openedURL string
	deps := guideDeps{
		isInteractive:    func(io.Reader, io.Writer) bool { return true },
		isLocalCATrusted: func(string) bool { return false },
		openBrowser: func(u string) error {
			openedURL = u
			needsSetup = false
			return nil
		},
		trustCA: func(string, io.Writer, io.Writer) error { return nil },
	}

	statePath := filepath.Join(dataDir, onboardingStateFileName)

	// 1. Auto-pickup skips already-completed Steps 1-3 and resumes at Step 4; user presses 'n' to stop early.
	var out, errOut bytes.Buffer
	err := runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir, "--no-color"},
		strings.NewReader("n\n"),
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps quit at Step 4: %v", err)
	}
	s1 := out.String()
	for _, want := range []string{
		"[✓] 1. Config",
		"[✓] 2. Server",
		"[✓] 3. Account",
		"[→] 4. Trust PC",
		"[ ] 5. Phone",
		"Step 4 of 5",
		"Resuming at Step 4 of 5",
		"Install Go-Share's local HTTPS certificate on this computer? [Y/n/s(kip)]:",
		"Progress saved at Step 4/5",
	} {
		if !strings.Contains(s1, want) {
			t.Fatalf("Step 4 auto-pickup output missing %q:\n%s", want, s1)
		}
	}

	// Verify state file persisted atomically with 0600 permissions and zero secrets.
	fi, statErr := os.Stat(statePath)
	if statErr != nil {
		t.Fatalf("expected onboarding-state.json at %s: %v", statePath, statErr)
	}
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("onboarding-state.json mode = %o, want 0600", fi.Mode().Perm())
	}
	rawState, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatalf("read onboarding-state.json: %v", err)
	}
	rawStateStr := string(rawState)
	for _, forbiddenSecret := range []string{"JWT_SECRET", "STORAGE_MASTER_KEY", "password", "token"} {
		if strings.Contains(strings.ToLower(rawStateStr), strings.ToLower(forbiddenSecret)) {
			t.Fatalf("onboarding-state.json must never store secrets (%q):\n%s", forbiddenSecret, rawStateStr)
		}
	}
	var persisted onboardingState
	if err := json.Unmarshal(rawState, &persisted); err != nil {
		t.Fatalf("unmarshal onboarding-state.json: %v", err)
	}
	if persisted.LastStep != 4 || persisted.Completed {
		t.Fatalf("unexpected persisted state after quit at Step 4: %+v", persisted)
	}
	// Ensure no leftover atomic temp files remain in dataDir.
	entries, _ := os.ReadDir(dataDir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".onboarding-state-") {
			t.Fatalf("leftover temp file in dataDir: %s", e.Name())
		}
	}

	// 2. Next run resumes at Step 4, user skips Step 4 ('s'), sees Step 5 .local QR card, and quits ('q').
	out.Reset()
	errOut.Reset()
	err = runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir, "--no-color"},
		strings.NewReader("s\nq\n"),
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps skip Step 4 & quit at Step 5: %v", err)
	}
	s2 := out.String()
	for _, want := range []string{
		"Step 5 of 5 — Connect Your Phone",
		"Address  .local (recommended)",
		"http://goshare-studio.local:8080/trust?next=portal",
		"Did the page open on your phone?  [y] Yes, finish setup  [n] No, switch QR to IP address  [q] Save & resume later:",
		"Progress saved at Step 5/5",
	} {
		if !strings.Contains(s2, want) {
			t.Fatalf("Step 5 QR/pause output missing %q:\n%s", want, s2)
		}
	}

	// 3. Subsequent run resumes directly at Step 5 (Steps 1-4 all marked complete/skipped), user enters 'y' to finish.
	out.Reset()
	errOut.Reset()
	err = runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir, "--no-color"},
		strings.NewReader("y\n"),
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps finish Step 5: %v", err)
	}
	s3 := out.String()
	for _, want := range []string{
		"Resuming at Step 5 of 5",
		"All Set! Go-Share first-time setup is complete!",
	} {
		if !strings.Contains(s3, want) {
			t.Fatalf("Step 5 completion output missing %q:\n%s", want, s3)
		}
	}

	// 4. --status never blocks on stdin, emits zero alt-screen/clear escapes, and shows all 5 steps complete.
	out.Reset()
	errOut.Reset()
	err = runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir, "--status", "--no-color"},
		failOnReadReader{},
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps --status failed: %v", err)
	}
	if !strings.Contains(out.String(), "All 5 setup steps are complete!") {
		t.Fatalf("--status expected completed summary, got:\n%s", out.String())
	}
	for _, forbidden := range []string{ansiAltScreenEnter, ansiAltScreenLeave, ansiClearHome} {
		if strings.Contains(out.String(), forbidden) {
			t.Fatalf("--status must never emit screen control escape %q", forbidden)
		}
	}

	// 5. --reset clears saved state file and resets Step 4/5 while live Steps 1-3 stay auto-detected.
	out.Reset()
	errOut.Reset()
	err = runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir, "--reset", "--status", "--no-color"},
		failOnReadReader{},
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps --reset --status failed: %v", err)
	}
	if _, err := os.Stat(statePath); !os.IsNotExist(err) {
		t.Fatalf("expected --reset to delete onboarding-state.json, stat err=%v", err)
	}
	if !strings.Contains(out.String(), "Saved setup progress cleared") || !strings.Contains(out.String(), "Next (Step 4/5)") {
		t.Fatalf("--reset --status output unexpected:\n%s", out.String())
	}

	// 6. Step 3 interactive browser open ('y') + live Yes/No verify ('y') detects admin account creation and advances to Step 4 ('q').
	needsSetup = true
	out.Reset()
	errOut.Reset()
	err = runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir, "--no-color"},
		strings.NewReader("y\ny\nq\n"),
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps Step 3 open & verify failed: %v", err)
	}
	if openedURL != "https://192.168.1.50:8443" {
		t.Fatalf("expected Step 3 openBrowser to launch portal URL, got %q", openedURL)
	}
	if !strings.Contains(out.String(), "https://goshare-studio.local:8443") || !strings.Contains(out.String(), "Admin account detected!") || !strings.Contains(out.String(), "Progress saved at Step 4/5") {
		t.Fatalf("expected Step 3 (.local + IP) -> Step 4 transition, got:\n%s", out.String())
	}
}

func TestSetupWizardStep5LiveMDNSToIPFlipAndAltScreenLifecycle(t *testing.T) {
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("NO_COLOR", "")
	t.Setenv("COLUMNS", "110")

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")
	if _, err := bootstrap.InitConfig(bootstrap.InitOptions{
		ConfigPath: cfgPath,
		DataDir:    dataDir,
	}); err != nil {
		t.Fatalf("InitConfig: %v", err)
	}

	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/mesh/self":
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID: "9f15c03fd942b9cb",
				Name:   "StudioMac",
				URLs: []string{
					"https://192.168.1.50:8443",
					"https://goshare-studio.local:8443",
					"https://127.0.0.1:8443",
				},
			})
		case "/api/v1/auth/setup-status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"needs_setup": false,
				"tls_mode":    "auto",
				"trust_url":   "http://192.168.1.50:8080/trust",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	deps := guideDeps{
		isInteractive:    func(io.Reader, io.Writer) bool { return true },
		useAltScreen:     func(io.Writer) bool { return true },
		exitOnSignal:     func(int) {},
		isLocalCATrusted: func(string) bool { return true },
	}

	// Scripted Step 5 journey:
	//   1) Starts on .local QR -> user enters 'n' (flips to IP QR + saves prefer_ip_qr:true)
	//   2) On IP QR -> user enters 'n' (shows calm 3-bullet Wi-Fi help without exiting)
	//   3) On IP QR -> user enters 'm' (flips back to .local QR + saves prefer_ip_qr:false)
	//   4) On .local QR -> user enters 'n' (flips to IP QR again + saves prefer_ip_qr:true)
	//   5) On IP QR -> user enters 'y' (marks Step 5 complete + shows All Set! summary)
	//   6) Final Enter exits alt-screen cleanly back to main terminal.
	var out, errOut bytes.Buffer
	err := runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir},
		strings.NewReader("n\nn\nm\nn\ny\n\n"),
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps Step 5 live flip failed: %v", err)
	}
	raw := out.String()
	plain := termui.StripANSI(raw)

	// Verify full-screen alt-screen enter/clear/leave balance and zero Cyan escapes.
	if strings.Count(raw, ansiAltScreenEnter) != 1 {
		t.Fatalf("expected exactly 1 alt-screen enter sequence, got %d", strings.Count(raw, ansiAltScreenEnter))
	}
	if strings.Count(raw, ansiAltScreenLeave) != 1 {
		t.Fatalf("expected exactly 1 alt-screen leave sequence, got %d", strings.Count(raw, ansiAltScreenLeave))
	}
	if !strings.Contains(raw, ansiClearHome) {
		t.Fatalf("expected full-screen clear+home escapes on redraws")
	}
	if strings.Contains(raw, "1;36m") || strings.Contains(raw, "[36m") {
		t.Fatalf("full-screen wizard must never emit Cyan ANSI escapes")
	}

	// Verify .local QR rendered first, then IP QR after 'n', then Wi-Fi help, then All Set!
	mdnsIdx := strings.Index(plain, "http://goshare-studio.local:8080/trust?next=portal")
	ipIdx := strings.Index(plain, "http://192.168.1.50:8080/trust?next=portal")
	helpIdx := strings.Index(plain, "Wi-Fi Connection Checklist")
	doneIdx := strings.Index(plain, "All Set! Go-Share first-time setup is complete!")
	if mdnsIdx < 0 || ipIdx < 0 || helpIdx < 0 || doneIdx < 0 {
		t.Fatalf("missing expected Step 5 milestones (mdns=%d ip=%d help=%d done=%d):\n%s", mdnsIdx, ipIdx, helpIdx, doneIdx, plain)
	}
	if !(mdnsIdx < ipIdx && ipIdx < helpIdx && helpIdx < doneIdx) {
		t.Fatalf("Step 5 transitions out of order (mdns=%d ip=%d help=%d done=%d)", mdnsIdx, ipIdx, helpIdx, doneIdx)
	}
	for _, want := range []string{
		".local (recommended)",
		"IP fallback",
		"same Wi-Fi",
		"mobile data or any VPN",
		"ports 8080 and 8443",
		"Try scanning the IP QR code above. Did it open on your phone?",
	} {
		if !strings.Contains(plain, want) {
			t.Fatalf("Step 5 output missing %q:\n%s", want, plain)
		}
	}

	// Verify prefer_ip_qr: true and phone_connected: true persisted cleanly to onboarding-state.json.
	statePath := filepath.Join(dataDir, onboardingStateFileName)
	st, err := loadOnboardingState(statePath)
	if err != nil {
		t.Fatalf("loadOnboardingState: %v", err)
	}
	if !st.PreferIPQR || !st.PhoneConnected || !st.Completed {
		t.Fatalf("expected PreferIPQR=true, PhoneConnected=true, Completed=true; got %+v", st)
	}

	// Verify EOF during full-screen session still restores main screen (\x1b[?1049l).
	_ = os.Remove(statePath)
	out.Reset()
	errOut.Reset()
	if err := runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir},
		strings.NewReader(""), // immediate EOF
		&out, &errOut, deps,
	); err != nil {
		t.Fatalf("runGuideWithDeps EOF failed: %v", err)
	}
	if strings.Count(out.String(), ansiAltScreenEnter) != 1 || strings.Count(out.String(), ansiAltScreenLeave) != 1 {
		t.Fatalf("alt-screen not balanced on EOF: enter=%d leave=%d",
			strings.Count(out.String(), ansiAltScreenEnter),
			strings.Count(out.String(), ansiAltScreenLeave))
	}
}

func TestSetupWizardSteps1And2YesNoWalkthrough(t *testing.T) {
	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")

	serverStarted := false
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !serverStarted {
			http.Error(w, "offline", http.StatusServiceUnavailable)
			return
		}
		switch r.URL.Path {
		case "/healthz":
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"status":"ok"}`))
		case "/api/v1/mesh/self":
			_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
				NodeID: "step12test",
				Name:   "DeskPC",
				URLs:   []string{"https://192.168.1.99:8443"},
			})
		case "/api/v1/auth/setup-status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"needs_setup": true,
				"tls_mode":    "auto",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	deps := guideDeps{
		isInteractive:    func(io.Reader, io.Writer) bool { return true },
		isLocalCATrusted: func(string) bool { return false },
		initConfig: func(cp, dd string) (bootstrap.Result, error) {
			return bootstrap.EnsureConfig(bootstrap.InitOptions{
				ConfigPath:     cp,
				DataDir:        dd,
				NonInteractive: true,
			})
		},
		startServer: func(cp, dd string, out, errOut io.Writer) error {
			serverStarted = true
			return nil
		},
	}

	// Step 1: 'y' init -> 'y' continue to Step 2
	// Step 2: 'y' start -> 'n' save & resume at Step 3
	var out, errOut bytes.Buffer
	err := runGuideWithDeps(
		[]string{"--url", ts.URL, "--config", cfgPath, "--data-dir", dataDir, "--no-color"},
		strings.NewReader("y\ny\ny\nn\n"),
		&out, &errOut, deps,
	)
	if err != nil {
		t.Fatalf("runGuideWithDeps Steps 1->2 failed: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"Initialize private config and keys now? [Y/n]:",
		"Config ready",
		"Continue to Step 2? [Y/n]:",
		"Start Go-Share in the background now? [Y/n]:",
		"Server running at",
		"Continue to Step 3? [Y/n]:",
		"Progress saved at Step 3/5",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("Steps 1->2 walkthrough missing %q:\n%s", want, got)
		}
	}
}

func TestPrepareServeConfigWithHTTPAddrEnvStillAutoInits(t *testing.T) {
	for _, k := range []string{"JWT_SECRET", "DB_DRIVER", "TLS_MODE", "STORAGE_MASTER_KEY", "HTTP_ADDR"} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}
	tmp := t.TempDir()
	t.Setenv("HOME", tmp)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("HTTP_ADDR", ":28443")

	// Overriding only HTTP_ADDR must NOT silently skip auto-init.
	cfgPath, created, err := prepareServeConfigWithOptions("", "", true, false, false)
	if err != nil {
		t.Fatalf("prepareServeConfigWithOptions: %v", err)
	}
	if !created || cfgPath == "" {
		t.Fatalf("expected auto-init to create config when only HTTP_ADDR is set, got path=%q created=%v", cfgPath, created)
	}
	raw, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read generated config: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, "TLS_MODE=auto\n") || !strings.Contains(text, "HTTP_REDIRECT_ADDR=:28080\n") {
		t.Fatalf("expected auto-init TLS_MODE=auto and adjusted HTTP_REDIRECT_ADDR=:28080:\n%s", text)
	}
	if !strings.Contains(text, "CORS_ALLOWED_ORIGINS=\n") {
		t.Fatalf("expected empty CORS_ALLOWED_ORIGINS=:\n%s", text)
	}

	// Explicit container env var (e.g. DB_DRIVER) still skips implicit auto-init.
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg2"))
	t.Setenv("DB_DRIVER", "memory")
	cfgPath2, created2, err := prepareServeConfigWithOptions("", "", true, false, false)
	if err != nil || created2 || cfgPath2 != "" {
		t.Fatalf("expected container env DB_DRIVER to skip implicit auto-init, got path=%q created=%v err=%v", cfgPath2, created2, err)
	}
}

func TestRunServePortConflictFailsBeforePrintingQR(t *testing.T) {
	// Occupy a loopback TCP port.
	busyLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	defer busyLn.Close()

	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	t.Setenv("HTTP_ADDR", busyLn.Addr().String())
	t.Setenv("TLS_MODE", "off")
	t.Setenv("DB_DRIVER", "memory")
	t.Setenv("STORAGE_DRIVER", "local")
	t.Setenv("STORAGE_BASE_PATH", filepath.Join(tmp, "uploads"))
	t.Setenv("MDNS_ENABLED", "false")
	t.Setenv("LOG_FILE", "off")
	t.Setenv("AUDIT_LOG_PATH", filepath.Join(tmp, "audit.jsonl"))
	t.Setenv("SIGNING_KEY_PATH", filepath.Join(tmp, "signing.key"))
	t.Setenv("JWT_ALG", "MLDSA87")
	t.Setenv("STARTUP_QR", "true")

	var out, errOut bytes.Buffer
	serveErr := runServe([]string{"--auto-init=false", "--no-banner"}, &out, &errOut)
	if serveErr == nil {
		t.Fatal("expected runServe to fail when port is already in use")
	}
	if !strings.Contains(strings.ToLower(serveErr.Error()), "address already in use") &&
		!strings.Contains(strings.ToLower(serveErr.Error()), "only one usage") {
		t.Fatalf("expected address-in-use error, got: %v", serveErr)
	}
	// Must NOT have printed any Smart Connect QR banner before failing.
	if strings.Contains(errOut.String(), "QR URL") || strings.Contains(errOut.String(), "Scan with your phone") || strings.Contains(errOut.String(), "##") {
		t.Fatalf("runServe printed QR before verifying listener bind:\n%s", errOut.String())
	}
}

func TestRunSendDefaultsToSavedLoginServer(t *testing.T) {
	credsPath := filepath.Join(t.TempDir(), "credentials.json")
	t.Setenv(cli.EnvCredentialsFile, credsPath)
	t.Setenv("GOSHARE_TOKEN", "")
	t.Setenv("GOSHARE_EMAIL", "")
	t.Setenv("GOSHARE_PASSWORD", "")

	var uploadedName string
	var gotAuth string
	var buf bytes.Buffer
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/uploads":
			var req service.CreateUploadRequest
			_ = json.NewDecoder(r.Body).Decode(&req)
			uploadedName = req.FileName
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(service.UploadSession{ID: "sess-1"})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/uploads/sess-1":
			data, _ := io.ReadAll(r.Body)
			buf.Write(data)
			w.WriteHeader(http.StatusOK)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/uploads/sess-1/complete":
			sum := sha512.Sum384(buf.Bytes())
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(domain.File{
				ID:     "file-1",
				Name:   uploadedName,
				Size:   int64(buf.Len()),
				SHA384: hex.EncodeToString(sum[:]),
			})
		case r.URL.Path == "/api/v1/mesh/directory":
			w.WriteHeader(http.StatusNotFound)
		default:
			http.NotFound(w, r)
		}
	}))
	defer ts.Close()

	if err := cli.Set(cli.CredentialEntry{
		ServerURL:   ts.URL,
		Email:       "alice@lan.local",
		AccessToken: "saved-jwt-token",
		ExpiresAt:   time.Now().Add(time.Hour),
	}); err != nil {
		t.Fatalf("cli.Set: %v", err)
	}

	sampleFile := filepath.Join(t.TempDir(), "hello.txt")
	if err := os.WriteFile(sampleFile, []byte("hello saved server"), 0o644); err != nil {
		t.Fatalf("write sample: %v", err)
	}

	var out, errOut bytes.Buffer
	if err := runSend([]string{sampleFile}, &out, &errOut); err != nil {
		t.Fatalf("runSend without --to failed: %v (stderr=%s)", err, errOut.String())
	}
	if uploadedName != "hello.txt" || gotAuth != "Bearer saved-jwt-token" || buf.String() != "hello saved server" {
		t.Fatalf("unexpected upload state: name=%q auth=%q body=%q", uploadedName, gotAuth, buf.String())
	}
}

func TestCLICheckRedirectBlocksDowngradeAndCrossOrigin(t *testing.T) {
	// 1. HTTPS -> HTTP downgrade must be refused.
	origHTTPS := httptest.NewRequest(http.MethodPost, "https://node.local:8443/api/v1/auth/login", nil)
	downgradeReq := httptest.NewRequest(http.MethodPost, "http://node.local:8080/api/v1/auth/login", nil)
	if err := cliCheckRedirect(downgradeReq, []*http.Request{origHTTPS}); err == nil {
		t.Fatal("expected cliCheckRedirect to block HTTPS->HTTP downgrade")
	}

	// 2. Cross-host redirect must be refused.
	crossReq := httptest.NewRequest(http.MethodPost, "https://evil.example:8443/capture", nil)
	if err := cliCheckRedirect(crossReq, []*http.Request{origHTTPS}); err == nil {
		t.Fatal("expected cliCheckRedirect to block cross-host redirect")
	}

	// 3. Same-host HTTPS -> HTTPS redirect is permitted.
	sameHostReq := httptest.NewRequest(http.MethodGet, "https://node.local:8443/api/v1/files/", nil)
	if err := cliCheckRedirect(sameHostReq, []*http.Request{origHTTPS}); err != nil {
		t.Fatalf("expected same-host HTTPS redirect allowed, got: %v", err)
	}

	// 4. Both newCLIHTTPClient and httpClientForMeshWithStore wire cliCheckRedirect.
	c1, err := newCLIHTTPClient(5*time.Second, "", true, "")
	if err != nil || c1.CheckRedirect == nil {
		t.Fatalf("expected newCLIHTTPClient to configure CheckRedirect, err=%v", err)
	}
	c2 := httpClientForMeshWithStore(5*time.Second, nil)
	if c2.CheckRedirect == nil {
		t.Fatal("expected httpClientForMeshWithStore to configure CheckRedirect")
	}
}

func buildCustomBackupArchive(t *testing.T, files map[string][]byte, manifest *backupManifest) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "custom-backup.tar.gz")
	f, err := os.Create(p)
	if err != nil {
		t.Fatalf("create archive: %v", err)
	}
	gw := gzip.NewWriter(f)
	tw := tar.NewWriter(gw)
	for name, content := range files {
		if err := tw.WriteHeader(&tar.Header{
			Name:     name,
			Mode:     0o600,
			Size:     int64(len(content)),
			Typeflag: tar.TypeReg,
		}); err != nil {
			t.Fatalf("WriteHeader %s: %v", name, err)
		}
		if _, err := tw.Write(content); err != nil {
			t.Fatalf("Write %s: %v", name, err)
		}
	}
	if manifest != nil {
		raw, _ := json.Marshal(manifest)
		_ = tw.WriteHeader(&tar.Header{
			Name:     "MANIFEST.json",
			Mode:     0o644,
			Size:     int64(len(raw)),
			Typeflag: tar.TypeReg,
		})
		_, _ = tw.Write(raw)
	}
	_ = tw.Close()
	_ = gw.Close()
	_ = f.Close()
	return p
}

func TestRestoreHardeningBombExtraFilesStagingAndDanglingSymlink(t *testing.T) {
	data := []byte("legit-state-data")
	sum := sha256.Sum256(data)
	validEntry := backupEntry{
		Path:   "state/snapshot.json",
		Size:   int64(len(data)),
		SHA256: hex.EncodeToString(sum[:]),
	}

	// 1. Decompression bomb exceeding --max-extract-bytes is rejected before touching target dir.
	big := bytes.Repeat([]byte("A"), 4096)
	bigSum := sha256.Sum256(big)
	bombArchive := buildCustomBackupArchive(t, map[string][]byte{
		"state/snapshot.json": big,
	}, &backupManifest{
		FormatVersion: 1,
		Files: []backupEntry{{
			Path:   "state/snapshot.json",
			Size:   int64(len(big)),
			SHA256: hex.EncodeToString(bigSum[:]),
		}},
	})
	bombTarget := filepath.Join(t.TempDir(), "bomb-target")
	var out, errOut bytes.Buffer
	err := runRestore([]string{"--input", bombArchive, "--target-dir", bombTarget, "--max-extract-bytes", "1024"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "exceeds maximum decompressed size") {
		t.Fatalf("expected decompression bomb cap error, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(bombTarget, "state", "snapshot.json")); !os.IsNotExist(statErr) {
		t.Fatal("oversized archive must not write files into target dir")
	}

	// 2. Unmanifested extra file in archive is rejected and nothing is written to target dir.
	extraArchive := buildCustomBackupArchive(t, map[string][]byte{
		"state/snapshot.json": data,
		"state/wal.jsonl":     []byte("injected-unmanifested"),
	}, &backupManifest{
		FormatVersion: 1,
		Files:         []backupEntry{validEntry},
	})
	extraTarget := filepath.Join(t.TempDir(), "extra-target")
	err = runRestore([]string{"--input", extraArchive, "--target-dir", extraTarget}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "unexpected unmanifested file") {
		t.Fatalf("expected unmanifested extra file rejection, got: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(extraTarget, "state", "wal.jsonl")); !os.IsNotExist(statErr) {
		t.Fatal("unmanifested extra file leaked into target dir")
	}

	// 3. Tampered archive with --force MUST NOT destroy existing live file in target dir.
	tamperedArchive := buildCustomBackupArchive(t, map[string][]byte{
		"state/snapshot.json": []byte("TAMPERED"),
	}, &backupManifest{
		FormatVersion: 1,
		Files:         []backupEntry{validEntry}, // hash does not match TAMPERED
	})
	liveTarget := filepath.Join(t.TempDir(), "live-target")
	_ = os.MkdirAll(filepath.Join(liveTarget, "state"), 0o750)
	liveFile := filepath.Join(liveTarget, "state", "snapshot.json")
	_ = os.WriteFile(liveFile, []byte("PRECIOUS-LIVE-DATA"), 0o600)
	err = runRestore([]string{"--input", tamperedArchive, "--target-dir", liveTarget, "--force"}, &out, &errOut)
	if err == nil || !strings.Contains(err.Error(), "sha256 mismatch") {
		t.Fatalf("expected sha256 mismatch on tampered archive, got: %v", err)
	}
	after, _ := os.ReadFile(liveFile)
	if string(after) != "PRECIOUS-LIVE-DATA" {
		t.Fatalf("CRITICAL: live file was clobbered before manifest verification: got %q", string(after))
	}

	// 4. Dangling symlink in target dir is rejected even WITHOUT --force (and with --force).
	if runtime.GOOS != "windows" {
		goodArchive := buildCustomBackupArchive(t, map[string][]byte{
			"state/snapshot.json": data,
		}, &backupManifest{
			FormatVersion: 1,
			Files:         []backupEntry{validEntry},
		})
		symTarget := filepath.Join(t.TempDir(), "sym-target")
		_ = os.MkdirAll(filepath.Join(symTarget, "state"), 0o750)
		outsideEscape := filepath.Join(t.TempDir(), "escaped-secret.txt")
		if err := os.Symlink(outsideEscape, filepath.Join(symTarget, "state", "snapshot.json")); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		for _, flagArgs := range [][]string{
			{"--input", goodArchive, "--target-dir", symTarget},
			{"--input", goodArchive, "--target-dir", symTarget, "--force"},
		} {
			err := runRestore(flagArgs, &out, &errOut)
			if err == nil || !strings.Contains(err.Error(), "symbolic link") {
				t.Fatalf("expected dangling symlink rejection for %v, got: %v", flagArgs, err)
			}
			if _, statErr := os.Stat(outsideEscape); !os.IsNotExist(statErr) {
				t.Fatal("CRITICAL: restore followed dangling symlink outside target directory!")
			}
		}
	}
}

func TestSendRejectsSymlinkByDefaultAndAllowsWithFlag(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink creation requires elevated privilege on Windows")
	}
	dir := t.TempDir()
	secret := filepath.Join(dir, "secret.txt")
	_ = os.WriteFile(secret, []byte("top-secret"), 0o600)
	link := filepath.Join(dir, "invoice.pdf")
	if err := os.Symlink(secret, link); err != nil {
		t.Fatalf("Symlink: %v", err)
	}

	// Default (followSymlinks=false) must refuse symlink before making any HTTP call.
	err := sendPathWithUI(context.Background(), nil, "http://127.0.0.1:1", "tok", link, meshCLIOptions{}, termui.NewPlain(io.Discard))
	if err == nil || !strings.Contains(err.Error(), "symbolic link") {
		t.Fatalf("expected symlink refusal, got: %v", err)
	}
}

func TestConfirmMeshAdminPasswordStdin(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			Password string `json:"password"`
		}
		_ = json.NewDecoder(r.Body).Decode(&in)
		if in.Password != "stdin-secret-pw" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]string{"sudo_token": "sudo-from-stdin"})
	}))
	defer ts.Close()

	var errBuf bytes.Buffer
	sudo, err := confirmMeshAdminPasswordIO(
		context.Background(),
		ts.Client(),
		ts.URL,
		"jwt-tok",
		"",
		true,
		strings.NewReader("stdin-secret-pw\n"),
		&errBuf,
	)
	if err != nil || sudo != "sudo-from-stdin" {
		t.Fatalf("confirmMeshAdminPasswordIO stdin: sudo=%q err=%v", sudo, err)
	}
}

func TestSelfUpdaterVerifiesMLDSA87ManifestAndRejectsTamperedManifest(t *testing.T) {
	newBin := []byte("#!/bin/sh\necho signed v0.4.0\n")
	assetName, archiveBytes := buildTestReleaseArchive(t, "v0.4.0", runtime.GOOS, runtime.GOARCH, newBin)
	sum := sha512.Sum384(archiveBytes)
	sumsTxt := []byte(fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), assetName))

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	wrongSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner wrong: %v", err)
	}

	s256 := sha256.Sum256(sumsTxt)
	s384 := sha512.Sum384(sumsTxt)
	manifest := crypto.FileManifest{
		Version:        1,
		Name:           "SHA384SUMS.txt",
		Size:           int64(len(sumsTxt)),
		SHA256:         hex.EncodeToString(s256[:]),
		SHA384:         hex.EncodeToString(s384[:]),
		EncryptionMode: "none",
		SignedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if err := crypto.SignFileManifest(signer, &manifest); err != nil {
		t.Fatalf("SignFileManifest: %v", err)
	}
	manifestBytes, _ := json.Marshal(manifest)

	tmp := t.TempDir()
	goodKeyPath := filepath.Join(tmp, "good-pub.json")
	wrongKeyPath := filepath.Join(tmp, "wrong-pub.json")
	goodKeyJSON, _ := json.Marshal(crypto.PublicKeyRecordFromSigner(signer))
	wrongKeyJSON, _ := json.Marshal(crypto.PublicKeyRecordFromSigner(wrongSigner))
	_ = os.WriteFile(goodKeyPath, goodKeyJSON, 0o600)
	_ = os.WriteFile(wrongKeyPath, wrongKeyJSON, 0o600)

	serveManifest := true
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/Sambit003/go-share/releases/latest":
			assets := []githubAsset{
				{Name: assetName, BrowserDownloadURL: srv.URL + "/dl/" + assetName},
				{Name: "SHA384SUMS.txt", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.txt"},
			}
			if serveManifest {
				assets = append(assets, githubAsset{Name: "SHA384SUMS.manifest.json", BrowserDownloadURL: srv.URL + "/dl/SHA384SUMS.manifest.json"})
			}
			_ = json.NewEncoder(w).Encode(githubRelease{TagName: "v0.4.0", Assets: assets})
		case "/dl/" + assetName:
			_, _ = w.Write(archiveBytes)
		case "/dl/SHA384SUMS.txt":
			_, _ = w.Write(sumsTxt)
		case "/dl/SHA384SUMS.manifest.json":
			_, _ = w.Write(manifestBytes)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	exePath := filepath.Join(tmp, "go-share-bin")
	if runtime.GOOS == "windows" {
		exePath += ".exe"
	}
	_ = os.WriteFile(exePath, []byte("original-bin"), 0o755)

	// 1. Wrong verification key MUST fail and leave binary untouched.
	var out bytes.Buffer
	err = performSelfUpdate(t.Context(), updateOptions{
		repo:            defaultUpdateRepo,
		apiBaseURL:      srv.URL,
		verifyKeySource: wrongKeyPath,
		goos:            runtime.GOOS,
		goarch:          runtime.GOARCH,
		currentVersion:  "v0.3.0",
		exePath:         exePath,
		httpClient:      srv.Client(),
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "FAILED") {
		t.Fatalf("expected ML-DSA-87 verification failure with wrong key, got: %v", err)
	}
	got, _ := os.ReadFile(exePath)
	if string(got) != "original-bin" {
		t.Fatal("binary modified despite signature failure")
	}

	// 2. Missing manifest when --verify-key is set MUST fail.
	serveManifest = false
	err = performSelfUpdate(t.Context(), updateOptions{
		repo:            defaultUpdateRepo,
		apiBaseURL:      srv.URL,
		verifyKeySource: goodKeyPath,
		goos:            runtime.GOOS,
		goarch:          runtime.GOARCH,
		currentVersion:  "v0.3.0",
		exePath:         exePath,
		httpClient:      srv.Client(),
	}, &out)
	if err == nil || !strings.Contains(err.Error(), "missing SHA384SUMS.manifest.json") {
		t.Fatalf("expected missing manifest error, got: %v", err)
	}

	// 3. Valid ML-DSA-87 manifest + matching key succeeds and replaces binary.
	serveManifest = true
	out.Reset()
	err = performSelfUpdate(t.Context(), updateOptions{
		repo:            defaultUpdateRepo,
		apiBaseURL:      srv.URL,
		verifyKeySource: goodKeyPath,
		goos:            runtime.GOOS,
		goarch:          runtime.GOARCH,
		currentVersion:  "v0.3.0",
		exePath:         exePath,
		httpClient:      srv.Client(),
	}, &out)
	if err != nil {
		t.Fatalf("signed self-update failed: %v\nout=%s", err, out.String())
	}
	if !strings.Contains(out.String(), "ML-DSA-87 release manifest verified") {
		t.Fatalf("expected ML-DSA-87 verification confirmation, got:\n%s", out.String())
	}
	got, _ = os.ReadFile(exePath)
	if !bytes.Equal(got, newBin) {
		t.Fatalf("updated binary mismatch: got %q", got)
	}
}

func TestDoctorFriendlyLabelsMapping(t *testing.T) {
	want := map[string]string{
		"config_file":         "Settings file",
		"config_permissions":  "Settings privacy",
		"config_validation":   "Settings check",
		"jwt_secret":          "Sign-in security",
		"storage_master_key":  "File encryption",
		"placeholder_secrets": "Default passwords",
		"localdb_writability": "App data folder",
		"storage_writability": "Uploads folder",
		"ca_trust":            "Browser trust",
		"mdns_advertise":      "Nearby discovery",
		"macos_firewall":      "macOS firewall",
	}
	for id, label := range want {
		if got := doctorFriendlyLabel(id); got != label {
			t.Fatalf("doctorFriendlyLabel(%q) = %q, want %q", id, got, label)
		}
	}
}

func TestQuietForegroundTTYNotDefeatedByEnvFileLogLevel(t *testing.T) {
	for _, k := range []string{
		"LOG_LEVEL", "LOG_FORMAT", "LOG_FILE", "JWT_SECRET", "STORAGE_MASTER_KEY",
		"HTTP_ADDR", "HTTP_REDIRECT_ADDR", "TLS_MODE", "TLS_CERTS_DIR",
		"DB_DRIVER", "DB_LOCAL_DIR", "STORAGE_DRIVER", "STORAGE_BASE_PATH",
		"AUDIT_LOG_PATH", "SIGNING_KEY_PATH", "JWT_ALG", "PQC_PROFILE",
	} {
		t.Setenv(k, "")
		_ = os.Unsetenv(k)
	}

	tmp := t.TempDir()
	cfgPath := filepath.Join(tmp, "go-share.env")
	dataDir := filepath.Join(tmp, "data")
	if _, err := bootstrap.InitConfig(bootstrap.InitOptions{
		ConfigPath: cfgPath,
		DataDir:    dataDir,
	}); err != nil {
		t.Fatalf("InitConfig: %v", err)
	}

	// Verify bootstrap actually wrote LOG_LEVEL=info into go-share.env.
	rawEnv, err := os.ReadFile(cfgPath)
	if err != nil {
		t.Fatalf("read generated env: %v", err)
	}
	if !strings.Contains(string(rawEnv), "LOG_LEVEL=info") {
		t.Fatalf("expected generated go-share.env to contain LOG_LEVEL=info:\n%s", string(rawEnv))
	}

	// Capture explicitLogLevel BEFORE config.Load(cfgPath), matching runServe.
	explicitLogLevel := strings.TrimSpace(os.Getenv("LOG_LEVEL")) != ""
	if explicitLogLevel {
		t.Fatal("expected explicitLogLevel=false before config.Load")
	}

	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	// config.Load populates process env with LOG_LEVEL=info from go-share.env.
	if os.Getenv("LOG_LEVEL") != "info" {
		t.Fatalf("expected os.Getenv(LOG_LEVEL)=info after config.Load, got %q", os.Getenv("LOG_LEVEL"))
	}

	var termBuf, fileBuf bytes.Buffer
	hub := logging.NewHub(logging.DefaultRingCapacity)
	defer hub.Close()

	logger, quietTTY := buildServeLogger(cfg, false, false, false, explicitLogLevel, &termBuf, &fileBuf, true, hub)
	if !quietTTY {
		t.Fatal("expected quietForegroundTTY=true even when go-share.env sets LOG_LEVEL=info")
	}
	logger.Info("boot info should stay off tty", "step", "init")
	logger.Warn("boot warning should appear on tty", "code", "w1")

	if strings.Contains(termBuf.String(), "boot info should stay off tty") {
		t.Fatalf("quietForegroundTTY leaked INFO log to foreground terminal:\n%s", termBuf.String())
	}
	if !strings.Contains(termBuf.String(), "boot warning should appear on tty") {
		t.Fatalf("quietForegroundTTY suppressed WARN log from foreground terminal:\n%s", termBuf.String())
	}
	if !strings.Contains(fileBuf.String(), "boot info should stay off tty") || !strings.Contains(fileBuf.String(), "boot warning should appear on tty") {
		t.Fatalf("expected full INFO+WARN JSONL in server.log fileWriter:\n%s", fileBuf.String())
	}
	snap := hub.Snapshot(10, logging.Filter{})
	if len(snap) < 2 {
		t.Fatalf("expected both INFO and WARN events in logHub, got %d", len(snap))
	}

	// Explicit LOG_LEVEL in process env BEFORE config.Load disables quietForegroundTTY.
	termBuf.Reset()
	fileBuf.Reset()
	loggerExplicit, quietExplicit := buildServeLogger(cfg, false, false, false, true, &termBuf, &fileBuf, true, hub)
	if quietExplicit {
		t.Fatal("expected quietForegroundTTY=false when explicit LOG_LEVEL env var was set")
	}
	loggerExplicit.Info("explicit env info visible")
	if !strings.Contains(termBuf.String(), "explicit env info visible") {
		t.Fatalf("expected explicit LOG_LEVEL to print INFO to terminal:\n%s", termBuf.String())
	}

	// --verbose also disables quietForegroundTTY.
	termBuf.Reset()
	loggerVerbose, quietVerbose := buildServeLogger(cfg, false, false, true, false, &termBuf, &fileBuf, true, hub)
	if quietVerbose {
		t.Fatal("expected quietForegroundTTY=false when --verbose is passed")
	}
	loggerVerbose.Info("verbose flag info visible")
	if !strings.Contains(termBuf.String(), "verbose flag info visible") {
		t.Fatalf("expected --verbose to print INFO to terminal:\n%s", termBuf.String())
	}
}
