package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/qr"
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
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

	if got := deriveMDNSTrustURL("https://goshare-box.local:8443", "http://192.168.0.129:8080/trust"); got != "http://goshare-box.local:8080/trust" {
		t.Fatalf("unexpected mDNS trust URL: %q", got)
	}
	if got := deriveMDNSTrustURL("https://goshare-box.local:8443", "http://192.168.0.129/trust"); got != "http://goshare-box.local/trust" {
		t.Fatalf("unexpected port-80 mDNS trust URL: %q", got)
	}
	if got := deriveMDNSTrustURL("https://goshare-box.local.:8443", "http://192.168.0.129:28080/trust"); got != "http://goshare-box.local:28080/trust" {
		t.Fatalf("unexpected custom-port mDNS trust URL: %q", got)
	}
	for _, bad := range []struct {
		mdns  string
		trust string
	}{
		{"https://evil.example.com:8443", "http://192.168.0.129:8080/trust"},
		{"https://.local:8443", "http://192.168.0.129:8080/trust"},
		{"https://user@goshare-box.local:8443", "http://192.168.0.129:8080/trust"},
		{"https://goshare-box.local:8443", "https://192.168.0.129:8443/trust"},
		{"", "http://192.168.0.129:8080/trust"},
		{"https://goshare-box.local:8443", ""},
	} {
		if got := deriveMDNSTrustURL(bad.mdns, bad.trust); got != "" {
			t.Fatalf("deriveMDNSTrustURL(%q, %q) = %q, want empty", bad.mdns, bad.trust, got)
		}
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

	// Non-auto default prefers .local when mDNS is available, with --ip fallback to direct IP.
	title, target, err := pickQRTargetURL(details, false, false)
	if err != nil || title != "Go-Share LAN Portal" || target != "https://goshare-box.local:8443" {
		t.Fatalf("default .local QR target mismatch: title=%q target=%q err=%v", title, target, err)
	}
	title, target, err = pickQRTargetURLWithMode(details, false, false, false, true)
	if err != nil || title != "Go-Share LAN Portal" || target != "https://192.168.0.129:8443" {
		t.Fatalf("--ip QR target mismatch: title=%q target=%q err=%v", title, target, err)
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
	t.Setenv("TERM_PROGRAM", "")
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
	if !strings.Contains(got, "\x1b[38;5;16;48;5;231m") {
		t.Fatalf("expected 256-color ANSI QR in output, got:\n%s", got)
	}
	if strings.Contains(got, ";2;") {
		t.Fatalf("QR output must not emit 24-bit TrueColor sequences:\n%s", got)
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

	// 2b. Test `go-share qr --url ... --ip --no-color` encodes direct IP fallback
	out.Reset()
	errOut.Reset()
	if err := runQR([]string{"--url", ts.URL, "--ip", "--no-color"}, &out, &errOut); err != nil {
		t.Fatalf("runQR --ip --no-color failed: %v", err)
	}
	ipGot := out.String()
	if !strings.Contains(ipGot, "QR URL      https://192.168.0.129:8443") {
		t.Fatalf("expected --ip to encode direct LAN IP in QR URL, got:\n%s", ipGot)
	}
	if !strings.Contains(ipGot, "Scan with your phone camera to connect") {
		t.Fatalf("expected IP fallback subtitle on --ip card, got:\n%s", ipGot)
	}
	if err := runQR([]string{"--ip", "--mdns"}, &out, &errOut); err == nil {
		t.Fatal("expected runQR to reject conflicting --ip and --mdns")
	}

	// 3. Test `go-share status --url ... --qr --style invert`
	out.Reset()
	errOut.Reset()
	if err := runStatus([]string{"--url", ts.URL, "--qr", "--style", "invert"}, &out, &errOut); err != nil {
		t.Fatalf("runStatus --qr failed: %v", err)
	}
	statusGot := out.String()
	if !strings.Contains(statusGot, "Go-Share Status: RUNNING") || !strings.Contains(statusGot, "\x1b[38;5;231;48;5;16m") {
		t.Fatalf("expected status + inverted 256-color QR, got:\n%s", statusGot)
	}

	// 4. Verify renderConnectionCard large style produces stacked layout with 256-color background cells
	out.Reset()
	err := renderConnectionCard(&out, "Go-Share LAN Portal", "https://192.168.0.129:8443", nodeRuntimeDetails{
		PortalURL:  "https://192.168.0.129:8443",
		TLSMode:    "auto",
		PQCProfile: "hybrid",
	}, qr.TerminalLarge, false)
	if err != nil {
		t.Fatalf("renderConnectionCard large: %v", err)
	}
	if !strings.Contains(out.String(), "\x1b[48;5;16m") || !strings.Contains(out.String(), "\x1b[48;5;231m") {
		t.Fatalf("expected large 256-color QR output")
	}
	if strings.Contains(out.String(), ";2;") {
		t.Fatalf("large QR output must not contain TrueColor sequences")
	}
}

func TestResolveQRStyleAppleTerminalAndSupportsTrueColor(t *testing.T) {
	t.Run("Apple_Terminal auto-selects large style", func(t *testing.T) {
		t.Setenv("NO_COLOR", "")
		t.Setenv("TERM", "xterm-256color")
		t.Setenv("TERM_PROGRAM", "Apple_Terminal")

		got, err := resolveQRStyle("", false, nil)
		if err != nil || got != qr.TerminalLarge {
			t.Fatalf("resolveQRStyle(\"\", false) on Apple_Terminal = (%q, %v), want (%q, nil)", got, err, qr.TerminalLarge)
		}

		// Explicit styles still override Apple_Terminal default.
		for _, tc := range []struct {
			flag string
			want qr.TerminalStyle
		}{
			{"compact", qr.TerminalCompact},
			{"large", qr.TerminalLarge},
			{"invert", qr.TerminalInvert},
			{"ascii", qr.TerminalASCII},
		} {
			got, err := resolveQRStyle(tc.flag, false, nil)
			if err != nil || got != tc.want {
				t.Fatalf("resolveQRStyle(%q) on Apple_Terminal = (%q, %v), want (%q, nil)", tc.flag, got, err, tc.want)
			}
		}

		// --no-color still resolves to ASCII.
		got, err = resolveQRStyle("", true, nil)
		if err != nil || got != qr.TerminalASCII {
			t.Fatalf("resolveQRStyle(\"\", noColor=true) on Apple_Terminal = (%q, %v), want (%q, nil)", got, err, qr.TerminalASCII)
		}
	})

	t.Run("Other terminals default to compact style", func(t *testing.T) {
		t.Setenv("NO_COLOR", "")
		t.Setenv("TERM", "xterm-256color")
		t.Setenv("TERM_PROGRAM", "iTerm.app")

		got, err := resolveQRStyle("", false, nil)
		if err != nil || got != qr.TerminalCompact {
			t.Fatalf("resolveQRStyle(\"\", false) on iTerm.app = (%q, %v), want (%q, nil)", got, err, qr.TerminalCompact)
		}
	})

	t.Run("supportsTrueColor matrix", func(t *testing.T) {
		cases := []struct {
			name        string
			colorterm   string
			termProgram string
			want        bool
		}{
			{"truecolor-generic", "truecolor", "", true},
			{"24bit-iterm", "24bit", "iTerm.app", true},
			{"truecolor-uppercase", "TRUECOLOR", "ghostty", true},
			{"apple-terminal-blocks-truecolor", "truecolor", "Apple_Terminal", false},
			{"apple-terminal-blocks-24bit", "24bit", "Apple_Terminal", false},
			{"unset-colorterm", "", "iTerm.app", false},
			{"other-colorterm", "256color", "", false},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				t.Setenv("COLORTERM", tc.colorterm)
				t.Setenv("TERM_PROGRAM", tc.termProgram)
				if got := supportsTrueColor(); got != tc.want {
					t.Fatalf("supportsTrueColor() with COLORTERM=%q TERM_PROGRAM=%q = %v, want %v", tc.colorterm, tc.termProgram, got, tc.want)
				}
			})
		}
	})
}

func TestRenderBrandBanner(t *testing.T) {
	t.Run("TrueColor Brand Book v0.3.3 Obsidian and Signal tile", func(t *testing.T) {
		t.Setenv("COLORTERM", "truecolor")
		t.Setenv("TERM_PROGRAM", "iTerm.app")
		colored := renderBrandBanner("v1.2.3", true)
		// Obsidian #09090B ground + Porcelain #FAFAFA arrow + Signal #10B981 origin dot.
		if !strings.Contains(colored, "38;2;250;250;250;48;2;9;9;11m") {
			t.Fatalf("expected TrueColor Obsidian/Porcelain tile cutout in colored banner, got:\n%s", colored)
		}
		if !strings.Contains(colored, "38;2;16;185;129") {
			t.Fatalf("expected TrueColor Signal #10B981 origin dot in colored banner, got:\n%s", colored)
		}
		if !strings.Contains(colored, "38;2;138;143;152m") {
			t.Fatalf("expected Zinc #8A8F98 subtitle styling in colored banner, got:\n%s", colored)
		}
		if !strings.Contains(colored, "Zero-cloud encrypted LAN file mesh · v1.2.3") {
			t.Fatalf("expected subtitle with version in colored banner, got:\n%s", colored)
		}
		for _, line := range strings.Split(colored, "\n") {
			if strings.HasPrefix(line, "\x1b[") {
				t.Fatalf("banner line must start with unstyled 2-space padding: %q", line)
			}
		}
	})

	t.Run("Apple_Terminal 256-color fallback", func(t *testing.T) {
		t.Setenv("COLORTERM", "truecolor")
		t.Setenv("TERM_PROGRAM", "Apple_Terminal")
		colored := renderBrandBanner("v1.2.3", true)
		if strings.Contains(colored, ";2;") {
			t.Fatalf("Apple_Terminal banner must not emit 24-bit TrueColor (;2;) escapes, got:\n%s", colored)
		}
		if !strings.Contains(colored, "38;5;255;48;5;16m") {
			t.Fatalf("expected 256-color Obsidian/Porcelain tile cutout on Apple_Terminal, got:\n%s", colored)
		}
		if !strings.Contains(colored, "38;5;36") {
			t.Fatalf("expected 256-color Signal origin dot (38;5;36) on Apple_Terminal, got:\n%s", colored)
		}
		for _, line := range strings.Split(colored, "\n") {
			if strings.HasPrefix(line, "\x1b[") {
				t.Fatalf("Apple_Terminal banner line must start with unstyled 2-space padding: %q", line)
			}
		}
	})

	t.Run("Compact fallback on narrow terminal (< 62 cols)", func(t *testing.T) {
		compact := renderBrandBannerForWidth("v1.2.3", true, false, 50)
		if strings.Contains(compact, ";2;") {
			t.Fatalf("256-color compact banner must not contain ;2; escapes: %q", compact)
		}
		if !strings.Contains(compact, "GO-SHARE") || !strings.Contains(compact, "v1.2.3") {
			t.Fatalf("expected compact banner to include GO-SHARE and version, got:\n%s", compact)
		}
		nonEmpty := 0
		for _, line := range strings.Split(compact, "\n") {
			if line == "" {
				continue
			}
			nonEmpty++
			if !strings.HasPrefix(line, "  ") || strings.HasPrefix(line, "\x1b[") {
				t.Fatalf("compact banner line must start with 2 unstyled spaces: %q", line)
			}
		}
		if nonEmpty != 2 {
			t.Fatalf("expected 2 non-empty lines in compact banner, got %d:\n%s", nonEmpty, compact)
		}
	})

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

func TestRenderConnectionCardNoCyanAndNarrowAutoStack(t *testing.T) {
	details := nodeRuntimeDetails{
		PortalURL:        "https://192.168.0.129:8443",
		TLSMode:          "auto",
		PQCProfile:       "hybrid",
		QuickURL:         "http://192.168.0.129:8080/quick?s=abc123",
		QuickPIN:         "482910",
		QuickVerifyCode:  "A1B2-C3D4",
		QuickStagedCount: 2,
		WANMode:          "off",
	}

	// Colored quick card must contain zero Cyan and frame PIN + VERIFY with Signal.
	t.Setenv("COLUMNS", "120")
	var wide bytes.Buffer
	if err := renderConnectionCard(&wide, "Go-Share Quick Drop (Zero-CA)", details.QuickURL, details, qr.TerminalCompact, true); err != nil {
		t.Fatalf("renderConnectionCard wide: %v", err)
	}
	wideStr := wide.String()
	if strings.Contains(wideStr, "1;36m") || strings.Contains(wideStr, "[36m") {
		t.Fatalf("connection card must not emit Cyan ANSI escapes:\n%s", wideStr)
	}
	for _, want := range []string{"482 910", "A1B2-C3D4", "2 file(s)", "PIN", "VERIFY"} {
		if !strings.Contains(wideStr, want) {
			t.Fatalf("wide quick card missing %q:\n%s", want, wideStr)
		}
	}
	for _, line := range strings.Split(wideStr, "\n") {
		if strings.HasPrefix(line, "\x1b[") {
			t.Fatalf("connection card line must start with unstyled 2-space pad: %q", line)
		}
	}

	// Narrow terminal (< qrWidth + 40) auto-stacks info block above QR code.
	t.Setenv("COLUMNS", "50")
	var narrow bytes.Buffer
	if err := renderConnectionCard(&narrow, "Go-Share Quick Drop (Zero-CA)", details.QuickURL, details, qr.TerminalCompact, false); err != nil {
		t.Fatalf("renderConnectionCard narrow: %v", err)
	}
	narrowStr := narrow.String()
	titleIdx := strings.Index(narrowStr, "Go-Share Quick Drop (Zero-CA)")
	qrIdx := strings.Index(narrowStr, "\x1b[38;5;16;48;5;231m")
	if titleIdx < 0 || qrIdx < 0 || titleIdx > qrIdx {
		t.Fatalf("expected narrow terminal to stack info block above QR (titleIdx=%d, qrIdx=%d):\n%s", titleIdx, qrIdx, narrowStr)
	}
}

func TestPublicBaseURLAndInterfaceOverride(t *testing.T) {
	// 1. Explicitly configured PUBLIC_BASE_URL (even a .local mDNS hostname) must be honored by QR/trust derivation.
	details := nodeRuntimeDetails{
		PublicBaseURL: "https://goshare-mac.local:8443",
		RedirectAddr:  ":8080",
	}
	populateDerivedURLs(&details, []string{
		"https://goshare-mac.local:8443",
		"https://10.171.5.20:8443",
		"https://127.0.0.1:8443",
	})
	if details.PortalURL != "https://goshare-mac.local:8443" {
		t.Fatalf("expected pinned PUBLIC_BASE_URL to win over LAN IP, got %q", details.PortalURL)
	}
	if details.TrustURL != "http://goshare-mac.local:8080/trust" {
		t.Fatalf("expected TrustURL derived from pinned PUBLIC_BASE_URL, got %q", details.TrustURL)
	}

	// 2. --interface override selects the pinned interface IP (preferring IPv4) and updates TrustURL.
	eps := []lan.Endpoint{
		{InterfaceName: "en0", Addr: netip.MustParseAddr("10.171.5.20"), Class: lan.ClassLAN, DefaultRoute: true},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("fd7a:115c:a1e0::42"), Class: lan.ClassVPN},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("100.92.1.5"), Class: lan.ClassVPN},
	}
	if err := applyInterfaceOverride(&details, "utun0", eps); err != nil {
		t.Fatalf("applyInterfaceOverride(utun0): %v", err)
	}
	if details.PortalURL != "https://100.92.1.5:8443" {
		t.Fatalf("expected utun0 IPv4 PortalURL, got %q", details.PortalURL)
	}
	if details.TrustURL != "http://100.92.1.5:8080/trust" {
		t.Fatalf("expected utun0 TrustURL, got %q", details.TrustURL)
	}
	if err := applyInterfaceOverride(&details, "missing9", eps); err == nil || !strings.Contains(err.Error(), "en0") {
		t.Fatalf("expected descriptive error listing available interfaces, got %v", err)
	}

	// 3. Reject conflicting --interface and --mdns flags on both qr and status.
	var out, errOut bytes.Buffer
	if err := runQR([]string{"--interface", "en0", "--mdns"}, &out, &errOut); err == nil {
		t.Fatal("expected runQR to reject --interface combined with --mdns")
	}
	if err := runStatus([]string{"--interface", "en0", "--mdns"}, &out, &errOut); err == nil {
		t.Fatal("expected runStatus to reject --interface combined with --mdns")
	}
}

func TestSelectTLSAndMDNSIPsExcludesBridgeAndTailnetByDefault(t *testing.T) {
	eps := []lan.Endpoint{
		{InterfaceName: "bridge100", Addr: netip.MustParseAddr("192.168.64.1"), Class: lan.ClassifyInterface("bridge100", netip.MustParseAddr("192.168.64.1"))},
		{InterfaceName: "vmenet0", Addr: netip.MustParseAddr("192.168.64.2"), Class: lan.ClassifyInterface("vmenet0", netip.MustParseAddr("192.168.64.2"))},
		{InterfaceName: "en0", Addr: netip.MustParseAddr("10.171.5.20"), Class: lan.ClassifyInterface("en0", netip.MustParseAddr("10.171.5.20")), DefaultRoute: true},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("100.92.1.5"), Class: lan.ClassifyInterface("utun0", netip.MustParseAddr("100.92.1.5"))},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("fd7a:115c:a1e0::42"), Class: lan.ClassifyInterface("utun0", netip.MustParseAddr("fd7a:115c:a1e0::42"))},
		{InterfaceName: "lo0", Addr: netip.MustParseAddr("127.0.0.1"), Class: lan.ClassLoopback},
	}

	// Default (TLS_ALLOW_CGNAT=false): only en0 + loopback in TLS SANs, only en0 in mDNS.
	tlsIPs := selectTLSIPs(eps, ":8443", "", lan.AdvertiseOptions{})
	if !slices.Contains(tlsIPs, netip.MustParseAddr("10.171.5.20")) || !slices.Contains(tlsIPs, netip.MustParseAddr("127.0.0.1")) {
		t.Fatalf("expected en0 and loopback in TLS IPs, got %v", tlsIPs)
	}
	for _, excluded := range []string{"192.168.64.1", "192.168.64.2", "100.92.1.5", "fd7a:115c:a1e0::42"} {
		if slices.Contains(tlsIPs, netip.MustParseAddr(excluded)) {
			t.Fatalf("unexpected non-LAN IP %s in default TLS IPs: %v", excluded, tlsIPs)
		}
	}

	mdnsIPs := selectMDNSIPs(eps, ":8443", lan.AdvertiseOptions{})
	if len(mdnsIPs) != 1 || mdnsIPs[0] != netip.MustParseAddr("10.171.5.20") {
		t.Fatalf("expected only en0 in mDNS IPs, got %v", mdnsIPs)
	}

	// With TLS_ALLOW_CGNAT=true: utun0 IPv4+IPv6 added to TLS SANs, bridge100 still excluded, mDNS stays physical LAN only.
	cgnatTLS := selectTLSIPs(eps, ":8443", "", lan.AdvertiseOptions{IncludeVPN: true})
	if !slices.Contains(cgnatTLS, netip.MustParseAddr("100.92.1.5")) || !slices.Contains(cgnatTLS, netip.MustParseAddr("fd7a:115c:a1e0::42")) {
		t.Fatalf("expected tailnet IPs in TLS IPs when IncludeVPN=true, got %v", cgnatTLS)
	}
	if slices.Contains(cgnatTLS, netip.MustParseAddr("192.168.64.1")) {
		t.Fatalf("bridge100 must stay excluded even when IncludeVPN=true: %v", cgnatTLS)
	}
	cgnatMDNS := selectMDNSIPs(eps, ":8443", lan.AdvertiseOptions{IncludeVPN: true})
	if len(cgnatMDNS) != 1 || cgnatMDNS[0] != netip.MustParseAddr("10.171.5.20") {
		t.Fatalf("mDNS should stay physical LAN only even with IncludeVPN=true, got %v", cgnatMDNS)
	}

	// Explicit IP in PUBLIC_BASE_URL is also included in TLS IPs (e.g. Docker Desktop port-publishing).
	pubTLS := selectTLSIPs(eps, ":8443", "https://192.168.1.50:8443", lan.AdvertiseOptions{})
	if !slices.Contains(pubTLS, netip.MustParseAddr("192.168.1.50")) {
		t.Fatalf("expected PUBLIC_BASE_URL IP in TLS IPs, got %v", pubTLS)
	}
}

func TestRenderConnectionCardSanitizesRemoteMetadataPreservingBrandSGR(t *testing.T) {
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")
	t.Setenv("TERM_PROGRAM", "")
	t.Setenv("COLUMNS", "140")

	details := nodeRuntimeDetails{
		Info: &mesh.NodeInfo{
			NodeID: "node\x1b]0;pwn\x07\x1b[2J\rid",
			Name:   "evil\x1b]0;pwn\x07\x1b[31mSPOOF\x1b[0m\x1b[2J\rnode",
			OS:     "linux\x1b[2J",
			Arch:   "amd64\r",
		},
		PortalURL:       "https://192.168.0.129:8443/\x1b]0;pwn\x07\x1b[2J\rportal",
		MDNSURL:         "https://evil.local:8443/\x1b]0;pwn\x07",
		LocalURL:        "https://127.0.0.1:8443/\x1b[2J",
		TrustURL:        "http://192.168.0.129:8080/trust\rspoof",
		TLSMode:         "auto",
		PQCProfile:      "hybrid\x1b[2J",
		CASHA256:        "abcdef0123456789\x1b]0;pwn\x07",
		WANMode:         "overlay\x1b[31m\r",
		QuickPIN:        "482910",
		QuickVerifyCode: "A1B2\x1b]0;pwn\x07\x1b[2J\r-C3D4",
	}
	maliciousQRURL := "https://192.168.0.129:8443/\x1b]0;pwn\x07\x1b[2J\rqr"

	var buf bytes.Buffer
	if err := renderConnectionCard(&buf, "Go-Share\x1b]0;pwn\x07\r Card", maliciousQRURL, details, qr.TerminalCompact, true); err != nil {
		t.Fatalf("renderConnectionCard: %v", err)
	}
	out := buf.String()

	// All injected OSC, non-SGR CSI, remote SGR spoof (\x1b[31m), BEL, and CR must be stripped.
	for _, forbidden := range []string{"\x1b]0;", "pwn", "\x07", "\x1b[2J", "\x1b[31m", "\r"} {
		if strings.Contains(out, forbidden) {
			t.Fatalf("renderConnectionCard leaked forbidden sequence %q:\n%q", forbidden, out)
		}
	}
	// Legitimate Brand Book v0.3.3 SGR styling must still be present (Bold, Zinc 245, Signal 36).
	for _, wantSGR := range []string{"\x1b[1m", "\x1b[38;5;245m", "\x1b[38;5;36m"} {
		if !strings.Contains(out, wantSGR) {
			t.Fatalf("renderConnectionCard lost legitimate Brand SGR %q:\n%q", wantSGR, out)
		}
	}
	// Sanitized visible payload text should remain readable.
	if !strings.Contains(out, "evilSPOOF node") {
		t.Fatalf("expected sanitized node name in card output:\n%q", out)
	}

	// Also verify renderTSNetAuthQR strips OSC/CSI/CR from remote authURL while preserving SGR.
	var tsBuf bytes.Buffer
	t.Setenv("FORCE_COLOR", "1")
	renderTSNetAuthQR(&tsBuf, "https://login.tailscale.com/a/\x1b]0;pwn\x07\x1b[2J\rabc", false, false, false)
	tsOut := tsBuf.String()
	for _, forbidden := range []string{"\x1b]0;", "pwn", "\x07", "\x1b[2J", "\r"} {
		if strings.Contains(tsOut, forbidden) {
			t.Fatalf("renderTSNetAuthQR leaked forbidden sequence %q:\n%q", forbidden, tsOut)
		}
	}
	if !strings.Contains(tsOut, "\x1b[1m") || !strings.Contains(tsOut, "https://login.tailscale.com/a/ abc") {
		t.Fatalf("renderTSNetAuthQR missing sanitized URL or Brand Bold SGR:\n%q", tsOut)
	}
}

func TestRenderConnectionCard80ColLongMDNSNoWrap(t *testing.T) {
	t.Setenv("COLUMNS", "80")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	longMDNS := "https://goshare-abcdefghijklmnopqrs.local:28480"
	details := nodeRuntimeDetails{
		Info: &mesh.NodeInfo{
			NodeID: "9f15c03fd942b9cb",
			Name:   "sambit-workstation",
		},
		PortalURL: "https://192.168.0.129:28480",
		MDNSURL:   longMDNS,
		TrustURL:  "http://192.168.0.129:28080/trust",
		TLSMode:   "auto",
		WANMode:   "off",
	}

	var buf bytes.Buffer
	mdnsTrust := deriveMDNSTrustURL(details.MDNSURL, details.TrustURL)
	if err := renderConnectionCardWithVerbose(&buf, "Go-Share Smart Connect", mdnsTrust+"?next=portal", details, qr.TerminalCompact, true, false); err != nil {
		t.Fatalf("renderConnectionCardWithVerbose: %v", err)
	}
	got := buf.String()
	plain := termui.StripANSI(got)
	if !strings.Contains(plain, longMDNS) {
		t.Fatalf("expected long mDNS URL %q in rendered card:\n%s", longMDNS, plain)
	}
	if !strings.Contains(plain, "mDNS") {
		t.Fatalf("expected aligned mDNS row in rendered card:\n%s", plain)
	}
	for _, line := range strings.Split(plain, "\n") {
		if w := termui.VisibleWidth(line); w > 78 {
			t.Fatalf("rendered 80-col TUI card line exceeds 78 visible cols (%d): %q", w, line)
		}
	}
	if !strings.Contains(plain, "Scan with phone") || !strings.Contains(plain, "IP fallback: go-share qr --ip") {
		t.Fatalf("expected Smart Connect .local IP fallback subtitle in rendered card:\n%s", plain)
	}
}

func TestSmartConnectSubtitleAndRedirectMDNSWiring(t *testing.T) {
	// 1. Default Smart Connect with mDNS encodes .local /trust?next=portal with IP fallback listed cleanly underneath.
	t.Setenv("COLUMNS", "110")
	t.Setenv("NO_COLOR", "")
	t.Setenv("TERM", "xterm-256color")

	details := nodeRuntimeDetails{
		PortalURL:    "https://192.168.0.129:8443",
		MDNSURL:      "https://goshare-studio.local:8443",
		TrustURL:     "http://192.168.0.129:8080/trust",
		RedirectAddr: ":8080",
		TLSMode:      "auto",
	}
	title, target, err := pickQRTargetURLWithOptions(details, false, false, false)
	if err != nil || title != "Go-Share Smart Connect" || target != "http://goshare-studio.local:8080/trust?next=portal" {
		t.Fatalf("expected Smart Connect .local /trust default, got title=%q target=%q err=%v", title, target, err)
	}
	var wide bytes.Buffer
	if err := renderConnectionCardWithVerbose(&wide, title, target, details, qr.TerminalCompact, true, false); err != nil {
		t.Fatalf("renderConnectionCardWithVerbose: %v", err)
	}
	widePlain := termui.StripANSI(wide.String())
	if !strings.Contains(widePlain, "Scan with phone · IP fallback: go-share qr --ip") {
		t.Fatalf("expected concise Smart Connect .local IP fallback subtitle:\n%s", widePlain)
	}
	for _, want := range []string{
		"http://goshare-studio.local:8080/trust?next=portal",
		"https://192.168.0.129:8443",
		"http://192.168.0.129:8080/trust",
	} {
		if !strings.Contains(widePlain, want) {
			t.Fatalf("Smart Connect card missing %q:\n%s", want, widePlain)
		}
	}
	// Verify side-by-side layout stayed intact (QR blocks appear on the same line as the title).
	sideBySideFound := false
	for _, line := range strings.Split(widePlain, "\n") {
		if strings.Contains(line, "Go-Share Smart Connect") && strings.ContainsAny(line, "█▀▄") {
			sideBySideFound = true
			break
		}
	}
	if !sideBySideFound {
		t.Fatalf("expected side-by-side layout to remain intact at 110 cols:\n%s", widePlain)
	}

	// 1b. --ip forces IP Smart Connect URL and uses the clean direct camera subtitle.
	ipTitle, ipTarget, err := pickQRTargetURLWithMode(details, false, false, false, true)
	if err != nil || ipTitle != "Go-Share Smart Connect" || ipTarget != "http://192.168.0.129:8080/trust?next=portal" {
		t.Fatalf("expected Smart Connect --ip fallback, got title=%q target=%q err=%v", ipTitle, ipTarget, err)
	}
	var ipCard bytes.Buffer
	if err := renderConnectionCardWithVerbose(&ipCard, ipTitle, ipTarget, details, qr.TerminalCompact, true, false); err != nil {
		t.Fatalf("renderConnectionCardWithVerbose --ip: %v", err)
	}
	if !strings.Contains(termui.StripANSI(ipCard.String()), "Scan with your phone camera to connect") {
		t.Fatalf("expected IP Smart Connect subtitle:\n%s", termui.StripANSI(ipCard.String()))
	}

	// 1c. When mDNS is absent, default Smart Connect automatically falls back to IP.
	noMDNS := details
	noMDNS.MDNSURL = ""
	_, fbTarget, err := pickQRTargetURLWithOptions(noMDNS, false, false, false)
	if err != nil || fbTarget != "http://192.168.0.129:8080/trust?next=portal" {
		t.Fatalf("expected IP fallback when mDNS unavailable, got target=%q err=%v", fbTarget, err)
	}

	// 2. --mdns continues to encode the direct .local portal URL cleanly.
	mdnsTitle, mdnsTarget, err := pickQRTargetURLWithOptions(details, false, true, false)
	if err != nil || mdnsTitle != "Go-Share LAN Portal (mDNS)" || mdnsTarget != "https://goshare-studio.local:8443" {
		t.Fatalf("--mdns mismatch: title=%q target=%q err=%v", mdnsTitle, mdnsTarget, err)
	}

	// 3. Plain-HTTP redirect /trust listener forwards GetMDNSURL into HTML + strict connect-src CSP.
	fakeCA := []byte("-----BEGIN CERTIFICATE-----\nFAKECA\n-----END CERTIFICATE-----\n")
	h := newHTTPRedirectHandlerWithOptions(httpRedirectOptions{
		HTTPSPort:  "8443",
		NodeName:   "Studio-Mac",
		GetCA:      func() ([]byte, *tlsutil.CertInfo) { return fakeCA, nil },
		GetMDNSURL: func() string { return "https://goshare-studio.local:8443" },
	})
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "http://192.168.0.129:8080/trust?next=portal", nil)
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on :8080/trust, got %d", rec.Code)
	}
	wantCSP := tlsutil.BuildTrustPageCSP("https://192.168.0.129:8443/", "https://goshare-studio.local:8443")
	if gotCSP := rec.Header().Get("Content-Security-Policy"); gotCSP != wantCSP {
		t.Fatalf("unexpected :8080/trust CSP:\ngot:  %q\nwant: %q", gotCSP, wantCSP)
	}
	if !strings.Contains(rec.Body.String(), `data-mdns-url="https://goshare-studio.local:8443"`) {
		t.Fatal("expected data-mdns-url on :8080/trust when mDNS is active")
	}
}
