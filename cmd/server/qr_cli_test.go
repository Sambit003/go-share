package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go-share/internal/mesh"
	"go-share/internal/qr"
)

func TestDeriveTrustURLAndURLSelection(t *testing.T) {
	if got := deriveTrustURL("https://192.168.0.129:8443", ":8080"); got != "http://192.168.0.129:8080/trust" {
		t.Fatalf("unexpected trust URL: %q", got)
	}
	if got := deriveTrustURL("https://192.168.0.129:8443", ":80"); got != "http://192.168.0.129/trust" {
		t.Fatalf("unexpected port-80 trust URL: %q", got)
	}
	if got := deriveTrustURL("https://[fd00::1]:8443", ":8080"); got != "http://[fd00::1]:8080/trust" {
		t.Fatalf("unexpected ipv6 trust URL: %q", got)
	}
	if got := deriveTrustURL("https://192.168.0.129:8443", ""); got != "" {
		t.Fatalf("expected empty trust URL without redirect addr, got %q", got)
	}

	details := nodeRuntimeDetails{
		RedirectAddr: ":8080",
	}
	populateDerivedURLs(&details, []string{
		"https://goshare-box.local:8443",
		"https://192.168.0.129:8443",
		"https://127.0.0.1:8443",
	})
	if details.PortalURL != "https://192.168.0.129:8443" {
		t.Fatalf("expected direct LAN IP portal priority, got %q", details.PortalURL)
	}
	if details.MDNSURL != "https://goshare-box.local:8443" {
		t.Fatalf("expected mDNS URL, got %q", details.MDNSURL)
	}
	if details.LocalURL != "https://127.0.0.1:8443" {
		t.Fatalf("expected Local URL, got %q", details.LocalURL)
	}
	if details.TrustURL != "http://192.168.0.129:8080/trust" {
		t.Fatalf("expected Trust URL, got %q", details.TrustURL)
	}

	title, target, err := pickQRTargetURL(details, false, false)
	if err != nil || title != "Go-Share LAN Portal" || target != "https://192.168.0.129:8443" {
		t.Fatalf("default QR target mismatch: title=%q target=%q err=%v", title, target, err)
	}
	title, target, err = pickQRTargetURL(details, true, false)
	if err != nil || title != "Go-Share CA Trust Onboarding" || target != "http://192.168.0.129:8080/trust" {
		t.Fatalf("--trust QR target mismatch: title=%q target=%q err=%v", title, target, err)
	}
	title, target, err = pickQRTargetURL(details, false, true)
	if err != nil || title != "Go-Share LAN Portal (mDNS)" || target != "https://goshare-box.local:8443" {
		t.Fatalf("--mdns QR target mismatch: title=%q target=%q err=%v", title, target, err)
	}
}

func TestRunQRAndStatusWithQRFlag(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mesh/self" {
			http.NotFound(w, r)
			return
		}
		_ = json.NewEncoder(w).Encode(mesh.NodeInfo{
			NodeID:   "9f15c03fd942b9cb",
			Name:     "sambit-laptop",
			Hostname: "goshare-sambit.local",
			Version:  "dev-test",
			OS:       "windows",
			Arch:     "amd64",
			URLs: []string{
				"https://192.168.0.129:8443",
				"https://goshare-sambit.local:8443",
				"https://127.0.0.1:8443",
			},
		})
	}))
	defer ts.Close()

	// 1. Test `go-share qr --url ... --style compact`
	var out, errOut bytes.Buffer
	if err := runQR([]string{"--url", ts.URL, "--style", "compact"}, &out, &errOut); err != nil {
		t.Fatalf("runQR compact failed: %v", err)
	}
	got := out.String()
	if !strings.Contains(got, "\x1b[38;2;0;0;0;48;2;255;255;255m") {
		t.Fatalf("expected TrueColor ANSI QR in output, got:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") {
		if strings.HasPrefix(line, "\x1b[") {
			t.Fatalf("QR line must start with unstyled left padding to prevent terminal margin bleed: %q", line)
		}
	}
	if !strings.Contains(got, "https://192.168.0.129:8443") || !strings.Contains(got, "https://goshare-sambit.local:8443") {
		t.Fatalf("expected portal and mDNS URLs in connection card, got:\n%s", got)
	}

	// 2. Test `go-share qr --url ... --mdns --no-color` (plain ASCII fallback, zero ANSI escapes)
	out.Reset()
	errOut.Reset()
	if err := runQR([]string{"--url", ts.URL, "--mdns", "--no-color"}, &out, &errOut); err != nil {
		t.Fatalf("runQR --mdns --no-color failed: %v", err)
	}
	asciiGot := out.String()
	if strings.Contains(asciiGot, "\x1b[") {
		t.Fatalf("expected no ANSI escapes with --no-color, got:\n%s", asciiGot)
	}
	if !strings.Contains(asciiGot, "##") || !strings.Contains(asciiGot, "Go-Share LAN Portal (mDNS)") {
		t.Fatalf("expected ASCII QR and mDNS title, got:\n%s", asciiGot)
	}

	// 3. Test `go-share status --url ... --qr --style invert`
	out.Reset()
	errOut.Reset()
	if err := runStatus([]string{"--url", ts.URL, "--qr", "--style", "invert"}, &out, &errOut); err != nil {
		t.Fatalf("runStatus --qr failed: %v", err)
	}
	statusGot := out.String()
	if !strings.Contains(statusGot, "Go-Share Status: RUNNING") || !strings.Contains(statusGot, "\x1b[38;2;255;255;255;48;2;0;0;0m") {
		t.Fatalf("expected status + inverted TrueColor QR, got:\n%s", statusGot)
	}

	// 4. Verify renderConnectionCard large style produces stacked layout
	out.Reset()
	err := renderConnectionCard(&out, "Go-Share LAN Portal", "https://192.168.0.129:8443", nodeRuntimeDetails{
		PortalURL:  "https://192.168.0.129:8443",
		TLSMode:    "auto",
		PQCProfile: "hybrid",
	}, qr.TerminalLarge, false)
	if err != nil {
		t.Fatalf("renderConnectionCard large: %v", err)
	}
	if !strings.Contains(out.String(), "\x1b[48;2;0;0;0m") {
		t.Fatalf("expected large TrueColor QR output")
	}
}

func TestRenderBrandBanner(t *testing.T) {
	colored := renderBrandBanner("v1.2.3", true)
	if !strings.Contains(colored, "\x1b[38;2;255;255;255;48;2;0;0;0m") {
		t.Fatalf("expected TrueColor monochrome tile cutout in colored banner, got:\n%s", colored)
	}
	if !strings.Contains(colored, "Zero-cloud encrypted LAN file mesh · v1.2.3") {
		t.Fatalf("expected subtitle with version in colored banner, got:\n%s", colored)
	}
	for _, line := range strings.Split(colored, "\n") {
		if strings.HasPrefix(line, "\x1b[") {
			t.Fatalf("banner line must start with unstyled 2-space padding: %q", line)
		}
	}

	plain := renderBrandBanner("v1.2.3", false)
	if strings.Contains(plain, "\x1b[") {
		t.Fatalf("expected zero ANSI escapes in plain ASCII banner, got:\n%s", plain)
	}
	if !strings.Contains(plain, "v1.2.3") || !strings.Contains(plain, ".------.") {
		t.Fatalf("expected ASCII brand box and version, got:\n%s", plain)
	}

	// Non-TTY buffers must suppress the banner automatically for clean scripting.
	var nonTTY bytes.Buffer
	printBrandBanner(&nonTTY, false, false)
	if nonTTY.Len() != 0 {
		t.Fatalf("expected printBrandBanner to stay silent on non-TTY writer, got %q", nonTTY.String())
	}
}
