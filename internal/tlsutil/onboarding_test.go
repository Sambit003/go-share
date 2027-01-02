package tlsutil

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestBuildMobileConfigAndTrustOnboarding(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(ManagerOptions{
		CertsDir:  dir,
		Hostnames: []string{"localhost", "goshare-test.local"},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	info := mgr.Info()

	// 1. BuildMobileConfig produces valid XML plist with escaped node name and com.apple.security.root
	profile, err := BuildMobileConfig(`Test <Node> & "Quotes"`, mgr.CACertPEM(), &info)
	if err != nil {
		t.Fatalf("BuildMobileConfig: %v", err)
	}
	xmlStr := string(profile)
	if !strings.Contains(xmlStr, "<string>com.apple.security.root</string>") {
		t.Fatal("missing com.apple.security.root payload type")
	}
	if strings.Contains(xmlStr, `Test <Node>`) {
		t.Fatal("unescaped XML characters found in mobileconfig")
	}
	if !strings.Contains(xmlStr, "Test &lt;Node&gt; &amp; &#34;Quotes&#34;") {
		t.Fatalf("expected XML-escaped node name in mobileconfig, got:\n%s", xmlStr)
	}
	// Verify XML parses cleanly with encoding/xml decoder
	dec := xml.NewDecoder(strings.NewReader(xmlStr))
	for {
		if _, err := dec.Token(); err != nil {
			if err.Error() == "EOF" {
				break
			}
			t.Fatalf("mobileconfig XML failed to parse: %v", err)
		}
	}

	// Deterministic UUIDs across repeated calls
	profile2, err := BuildMobileConfig(`Test <Node> & "Quotes"`, mgr.CACertPEM(), &info)
	if err != nil {
		t.Fatalf("second BuildMobileConfig: %v", err)
	}
	if string(profile) != string(profile2) {
		t.Fatal("expected deterministic mobileconfig output")
	}

	// 2. WriteTrustOnboardingResponse sets strict CSP with exact script SHA-256 hash,
	// escapes HTML, and links /ca.der, /ca.crt, and /ca.mobileconfig.
	rec := httptest.NewRecorder()
	WriteTrustOnboardingResponse(rec, `<script>alert(1)</script>`, "https://192.168.0.129:8443/", &info)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	wantCSP := BuildTrustPageCSP("https://192.168.0.129:8443/", "")
	if csp != wantCSP {
		t.Fatalf("unexpected CSP: got %q want %q", csp, wantCSP)
	}
	if strings.Contains(csp, "script-src 'unsafe-inline'") {
		t.Fatalf("SECURITY FAILURE: script-src must not allow 'unsafe-inline': %q", csp)
	}
	if strings.Contains(csp, " https:;") || strings.Contains(csp, " https: ") || strings.Contains(csp, "*") {
		t.Fatalf("SECURITY FAILURE: connect-src must never allow broad https: or wildcards: %q", csp)
	}
	if !strings.Contains(csp, "connect-src 'self' https://192.168.0.129:8443;") {
		t.Fatalf("CSP must pin exact httpsOrigin in connect-src: %q", csp)
	}

	body := rec.Body.String()
	if strings.Contains(body, "<script>alert(1)</script>") {
		t.Fatal("XSS vulnerability: unescaped script tag in trust HTML")
	}
	if !strings.Contains(body, "&lt;script&gt;alert(1)&lt;/script&gt;") {
		t.Fatal("expected HTML-escaped node name in trust HTML")
	}
	if !strings.Contains(body, `href="/ca.crt"`) || !strings.Contains(body, `href="/ca.der"`) || !strings.Contains(body, `href="/ca.mobileconfig"`) {
		t.Fatal("expected /ca.crt, /ca.der, and /ca.mobileconfig links in trust HTML")
	}
	headStart := strings.Index(body, "<head>")
	headEnd := strings.Index(body, "</head>")
	if headStart < 0 || headEnd <= headStart || !strings.Contains(body[headStart:headEnd], `<link rel="icon" href="data:,">`) {
		t.Fatal("expected inline data: favicon link inside <head> to prevent /favicon.ico 308 CSP errors")
	}

	// Verify exact SHA-256 hash of the embedded <script> block matches TrustPageCSP!
	startIdx := strings.Index(body, "<script>")
	endIdx := strings.Index(body, "</script>")
	if startIdx < 0 || endIdx <= startIdx {
		t.Fatal("expected single inline <script> probe block in trust HTML")
	}
	// Ensure there is ONLY ONE <script> tag in the entire rendered page.
	if strings.Count(body, "<script>") != 1 || strings.Count(body, "</script>") != 1 {
		t.Fatalf("expected exactly 1 <script> tag, got open=%d close=%d", strings.Count(body, "<script>"), strings.Count(body, "</script>"))
	}
	scriptContent := body[startIdx+len("<script>") : endIdx]
	sum := sha256.Sum256([]byte(scriptContent))
	wantHash := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	if wantHash != TrustProbeScriptSHA256() {
		t.Fatalf("TrustProbeScriptSHA256 mismatch: got %q computed %q", TrustProbeScriptSHA256(), wantHash)
	}
	if !strings.Contains(csp, "script-src '"+wantHash+"'") {
		t.Fatalf("CSP does not pin exact inline script SHA-256 hash %q: %q", wantHash, csp)
	}

	// 3. WriteMobileConfigResponse sets Apple Aspen profile MIME type
	recMC := httptest.NewRecorder()
	WriteMobileConfigResponse(recMC, "Node", mgr.CACertPEM(), &info)
	if recMC.Code != http.StatusOK || recMC.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("unexpected mobileconfig response: code=%d ct=%q", recMC.Code, recMC.Header().Get("Content-Type"))
	}

	// 4. WriteCADERResponse returns valid DER CA cert with application/pkix-cert
	recDER := httptest.NewRecorder()
	WriteCADERResponse(recDER, mgr.CACertPEM())
	if recDER.Code != http.StatusOK || recDER.Header().Get("Content-Type") != "application/pkix-cert" {
		t.Fatalf("unexpected /ca.der response: code=%d ct=%q", recDER.Code, recDER.Header().Get("Content-Type"))
	}
	if cert, err := x509.ParseCertificate(recDER.Body.Bytes()); err != nil || !cert.IsCA {
		t.Fatalf("expected valid DER CA cert, err=%v", err)
	}
}

func TestTrustOnboardingUserAgentAndOptions(t *testing.T) {
	info := &CertInfo{
		CAFingerprintSHA256: "6f304503d74d40196a774244abcdef0123456789abcdef01234567899a1c8e2b",
		CAFingerprintSHA384: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
	}

	// 1. User-Agent classification unit matrix
	uaCases := []struct {
		name string
		ua   string
		want TrustPlatform
	}{
		{
			name: "iOS Safari",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			want: PlatformIOSSafari,
		},
		{
			name: "iOS Chrome (CriOS)",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/130.0.6723.90 Mobile/15E148 Safari/604.1",
			want: PlatformIOSNonSafari,
		},
		{
			name: "iOS Firefox (FxiOS)",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/131.0 Mobile/15E148 Safari/605.1.15",
			want: PlatformIOSNonSafari,
		},
		{
			name: "iOS in-app WKWebView",
			ua:   "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/15E148",
			want: PlatformIOSNonSafari,
		},
		{
			name: "Android Chrome",
			ua:   "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Mobile Safari/537.36",
			want: PlatformAndroid,
		},
		{
			name: "macOS Desktop",
			ua:   "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Safari/605.1.15",
			want: PlatformMacOS,
		},
		{
			name: "Windows Desktop",
			ua:   "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
			want: PlatformWindows,
		},
		{
			name: "Linux Desktop",
			ua:   "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/130.0.0.0 Safari/537.36",
			want: PlatformLinux,
		},
	}
	for _, tc := range uaCases {
		if got := DetectTrustPlatform(tc.ua); got != tc.want {
			t.Errorf("DetectTrustPlatform(%s) = %q, want %q", tc.name, got, tc.want)
		}
	}

	// 2. iOS Safari renders active iOS 3-step card with short fingerprint, Unsigned Profile reassurance,
	// .mobileconfig primary CTA, highlighted amber Step 3 callout, and NO "Open this link in Safari" banner.
	reqIOS := httptest.NewRequest(http.MethodGet, "http://192.168.1.20:8080/trust?next=mobile_login", nil)
	reqIOS.Header.Set("User-Agent", uaCases[0].ua)
	recIOS := httptest.NewRecorder()
	WriteTrustOnboardingResponseWithOptions(recIOS, reqIOS, TrustOnboardingOptions{
		NodeName:     "Studio-Mac",
		HTTPSURL:     "https://192.168.1.20:8443/",
		TrustURL:     "http://192.168.1.20:8080/trust",
		QuickDropURL: "http://192.168.1.20:8080/quick?s=abc123",
		CertInfo:     info,
	})
	bodyIOS := recIOS.Body.String()
	for _, want := range []string{
		`data-platform="ios-safari"`,
		`data-active-tab="ios"`,
		`data-next="mobile_login"`,
		`<section data-panel="ios">`,
		`<section data-panel="android" hidden>`,
		"6F30 4503 … 9A1C 8E2B",
		"Unsigned Profile",
		"Download Security Profile (.mobileconfig)",
		"callout-amber",
		"Certificate Trust Settings",
		"Verify Padlock &amp; Open Go-Share",
		`<span id="verify-step-num" class="num">4</span>Verify Trust`,
		`<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f3f1ec">`,
		`<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#09090b">`,
		`--bg:#f3f1ec`,
		`--card:#0e0f12`,
		`--soft:#14171c`,
		`fill="#10b981"`,
		`env(safe-area-inset-top,0px)`,
		`-webkit-tap-highlight-color:transparent`,
		`overscroll-behavior:none`,
		"/?mobile_login=1",
		"window.location.hash",
		"Just sending one file? <a href=\"http://192.168.1.20:8080/quick?s=abc123\">Skip CA install and use Quick&nbsp;Drop&nbsp;&rarr;</a>",
	} {
		if !strings.Contains(bodyIOS, want) {
			t.Errorf("iOS Safari /trust missing expected snippet %q", want)
		}
	}
	if strings.Contains(bodyIOS, "transition:all") {
		t.Error("/trust HTML must not use transition:all")
	}
	if strings.Contains(bodyIOS, "Open this link in Safari") {
		t.Error("iOS Safari should not render non-Safari warning banner")
	}

	// 3. iOS CriOS renders bold "Open this link in Safari" banner + Copy URL button
	reqCriOS := httptest.NewRequest(http.MethodGet, "http://192.168.1.20:8080/trust?next=portal", nil)
	reqCriOS.Header.Set("User-Agent", uaCases[1].ua)
	recCriOS := httptest.NewRecorder()
	WriteTrustOnboardingResponseWithOptions(recCriOS, reqCriOS, TrustOnboardingOptions{
		NodeName: "Studio-Mac",
		HTTPSURL: "https://192.168.1.20:8443/",
		CertInfo: info,
	})
	bodyCriOS := recCriOS.Body.String()
	for _, want := range []string{
		`data-platform="ios-non-safari"`,
		`data-next="portal"`,
		"Open this link in Safari",
		`data-copy-current-url="1"`,
		`class="steps steps-dimmed"`,
	} {
		if !strings.Contains(bodyCriOS, want) {
			t.Errorf("iOS CriOS /trust missing expected snippet %q", want)
		}
	}
	if strings.Index(bodyCriOS, "safari-banner") > strings.Index(bodyCriOS, `class="steps steps-dimmed"`) {
		t.Error("iOS non-Safari banner must appear above the iOS steps")
	}

	// 4. Android renders active Android 2-step card with primary /ca.der, fallback /ca.crt, and Settings search hint
	reqAndroid := httptest.NewRequest(http.MethodGet, "http://192.168.1.20:8080/trust", nil)
	reqAndroid.Header.Set("User-Agent", uaCases[4].ua)
	recAndroid := httptest.NewRecorder()
	WriteTrustOnboardingResponseWithOptions(recAndroid, reqAndroid, TrustOnboardingOptions{
		NodeName: "Studio-Mac",
		HTTPSURL: "https://192.168.1.20:8443/",
		CertInfo: info,
	})
	bodyAndroid := recAndroid.Body.String()
	for _, want := range []string{
		`data-platform="android"`,
		`data-active-tab="android"`,
		`<section data-panel="android">`,
		`<section data-panel="ios" hidden>`,
		`<span id="verify-step-num" class="num">3</span>Verify Trust`,
		`href="/ca.der"`,
		`href="/ca.crt"`,
		"CA certificate",
	} {
		if !strings.Contains(bodyAndroid, want) {
			t.Errorf("Android /trust missing expected snippet %q", want)
		}
	}

	// 5. Desktop (macOS) renders go-share trust-ca snippet + scannable /trust QR SVG, and blocks unsafe QuickDropURL
	reqMac := httptest.NewRequest(http.MethodGet, "http://192.168.1.20:8080/trust", nil)
	reqMac.Header.Set("User-Agent", uaCases[5].ua)
	recMac := httptest.NewRecorder()
	WriteTrustOnboardingResponseWithOptions(recMac, reqMac, TrustOnboardingOptions{
		NodeName:     "Studio-Mac",
		HTTPSURL:     "https://192.168.1.20:8443/",
		TrustURL:     "http://192.168.1.20:8080/trust",
		QuickDropURL: "javascript:alert(1)",
		CertInfo:     info,
	})
	bodyMac := recMac.Body.String()
	for _, want := range []string{
		`data-platform="macos"`,
		`<section data-panel="macos">`,
		`<span id="verify-step-num" class="num">2</span>Verify Trust`,
		"go-share trust-ca",
		`<div class="qr-svg"><svg`,
		"http://192.168.1.20:8080/trust",
	} {
		if !strings.Contains(bodyMac, want) {
			t.Errorf("macOS /trust missing expected snippet %q", want)
		}
	}
	if strings.Contains(bodyMac, "javascript:alert(1)") || strings.Contains(bodyMac, "Skip CA install") {
		t.Error("SECURITY FAILURE: unsafe javascript: QuickDropURL was not rejected")
	}
	if !strings.Contains(bodyMac, "Ask the host for a 6-digit Instant Drop code.") {
		t.Error("expected calm Instant Drop escape hatch reassurance when QuickDropURL is empty/rejected")
	}

	// 6. Consumer rewrite, FAQ accordion, Technical details disclosure, mobile 390px unclipped tabs,
	// frame-0 dark-mode defaults, and visual tap-path chips.
	for _, tc := range []struct {
		name string
		ua   string
		want []string
	}{
		{
			name: "iOS Safari consumer polish",
			ua:   uaCases[0].ua,
			want: []string{
				`<meta name="color-scheme" content="dark light">`,
				`@media(prefers-color-scheme:dark){:root,html,body{color-scheme:dark;background:#09090b;`,
				`.pills{display:flex;flex-wrap:wrap;gap:6px;`,
				`.pill{appearance:none;border:1px solid var(--bd);background:var(--soft);color:var(--muted);min-height:44px;`,
				`Private HTTPS`,
				`One-Time Safe Connection Profile`,
				`<details class="why-box">`,
				`Why does my browser show a security warning?`,
				`<details class="meta">`,
				`<summary>Technical details</summary>`,
				`Hybrid PQC TLS 1.3`,
				`Dual-CA · Local Root CA`,
				`Tap Download`,
				`Profile Downloaded`,
				`tap-chip-on">Toggle ON`,
			},
		},
		{
			name: "iOS non-Safari tap-path chips",
			ua:   uaCases[1].ua,
			want: []string{
				`Copy URL`,
				`Open Safari`,
				`Paste &amp; Go`,
			},
		},
		{
			name: "Android search mock and tap-path chips",
			ua:   uaCases[4].ua,
			want: []string{
				`class="search-mock"`,
				`Install anyway`,
				`go-share-ca.cer`,
				`Alternative download (.crt)`,
			},
		},
		{
			name: "macOS tap-path chips and plain-English copy",
			ua:   uaCases[5].ua,
			want: []string{
				`Set Up Automatically (Recommended)`,
				`Copy command`,
				`Open Terminal`,
				`Paste &amp; Enter`,
				`Advanced options`,
			},
		},
		{
			name: "Windows tap-path chips",
			ua:   uaCases[6].ua,
			want: []string{
				`data-panel="windows"`,
				`no Administrator prompt needed`,
				`Copy command`,
			},
		},
		{
			name: "Linux tap-path chips",
			ua:   uaCases[7].ua,
			want: []string{
				`data-panel="linux"`,
				`update-ca-certificates`,
				`Copy command`,
			},
		},
	} {
		req := httptest.NewRequest(http.MethodGet, "http://192.168.1.20:8080/trust", nil)
		req.Header.Set("User-Agent", tc.ua)
		rec := httptest.NewRecorder()
		WriteTrustOnboardingResponseWithOptions(rec, req, TrustOnboardingOptions{
			NodeName: "Home-Laptop",
			HTTPSURL: "https://192.168.1.20:8443/",
			CertInfo: info,
		})
		body := rec.Body.String()
		for _, w := range tc.want {
			if !strings.Contains(body, w) {
				t.Errorf("%s missing expected snippet %q", tc.name, w)
			}
		}
		for _, banned := range []string{
			"local Name-Constrained Root CA",
			"Zero-Sudo Login Keychain",
			"<script src=",
			"fonts.googleapis.com",
			"cdn.jsdelivr.net",
		} {
			if strings.Contains(body, banned) {
				t.Errorf("%s contains banned jargon or external dependency %q", tc.name, banned)
			}
		}
		// Ensure Hybrid PQC TLS 1.3 only lives inside <details class="meta"> Technical details.
		metaIdx := strings.Index(body, `<details class="meta">`)
		pqcIdx := strings.Index(body, "Hybrid PQC TLS 1.3")
		if metaIdx < 0 || pqcIdx < metaIdx {
			t.Errorf("%s must tuck Hybrid PQC TLS 1.3 inside <details class=\"meta\">", tc.name)
		}
	}

	// 7. BuildMobileConfig uses plain-English labels shown in iOS Settings.
	dir := t.TempDir()
	mgr, err := NewManager(ManagerOptions{CertsDir: dir, Hostnames: []string{"localhost"}})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	mcInfo := mgr.Info()
	mc, err := BuildMobileConfig("LivingRoom", mgr.CACertPEM(), &mcInfo)
	if err != nil {
		t.Fatalf("BuildMobileConfig: %v", err)
	}
	mcStr := string(mc)
	for _, want := range []string{
		"Go-Share Safe Connection (LivingRoom)",
		"Go-Share Private HTTPS (LivingRoom)",
		"Go-Share Local Wi-Fi",
		"Private connection profile for LivingRoom on local Wi-Fi",
	} {
		if !strings.Contains(mcStr, want) {
			t.Errorf("BuildMobileConfig missing plain-English string %q", want)
		}
	}
	if strings.Contains(mcStr, "Hybrid PQC") {
		t.Error("BuildMobileConfig should not expose Hybrid PQC jargon in iOS Settings")
	}
}

func TestTrustOnboardingMDNSAutoUpgradeCSPAndOpenRedirectGuards(t *testing.T) {
	info := &CertInfo{
		CAFingerprintSHA256: "6f304503d74d40196a774244abcdef0123456789abcdef01234567899a1c8e2b",
	}

	// 1. Valid MDNSURL sets data-mdns-url, calm 1-line note, strict connect-src with ONLY
	// 'self' + httpsOrigin + mdnsOrigin, exact script SHA-256 hash, 700ms AbortController probe,
	// and /api/v1/health endpoint.
	req := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:8080/trust?next=/clipboard", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1")
	rec := httptest.NewRecorder()
	WriteTrustOnboardingResponseWithOptions(rec, req, TrustOnboardingOptions{
		NodeName: "Studio-Mac",
		HTTPSURL: "https://192.168.1.50:8443/",
		MDNSURL:  "https://goshare-studio.local:8443/",
		CertInfo: info,
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	wantCSP := BuildTrustPageCSP("https://192.168.1.50:8443/", "https://goshare-studio.local:8443")
	if csp != wantCSP {
		t.Fatalf("unexpected CSP:\ngot:  %q\nwant: %q", csp, wantCSP)
	}
	if !strings.Contains(csp, "connect-src 'self' https://192.168.1.50:8443 https://goshare-studio.local:8443;") {
		t.Fatalf("CSP connect-src must contain ONLY 'self', httpsOrigin, and mdnsOrigin: %q", csp)
	}
	if strings.Contains(csp, "*") || strings.Contains(csp, " https:;") {
		t.Fatalf("SECURITY FAILURE: CSP connect-src must never contain wildcard or broad https:: %q", csp)
	}

	body := rec.Body.String()
	// Verify script hash matches exact inline script bytes
	sIdx := strings.Index(body, "<script>")
	eIdx := strings.Index(body, "</script>")
	if sIdx < 0 || eIdx <= sIdx || strings.Count(body, "<script>") != 1 {
		t.Fatal("expected single inline <script> block")
	}
	sum := sha256.Sum256([]byte(body[sIdx+len("<script>") : eIdx]))
	wantHash := "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
	if !strings.Contains(csp, "script-src '"+wantHash+"'") {
		t.Fatalf("CSP hash mismatch: want %q in %q", wantHash, csp)
	}

	for _, want := range []string{
		`data-https-url="https://192.168.1.50:8443/"`,
		`data-mdns-url="https://goshare-studio.local:8443"`,
		`data-next="/clipboard"`,
		`href="https://192.168.1.50:8443/clipboard"`,
		`Permanent address: <code>goshare-studio.local</code> &middot; auto-used when supported by your phone`,
		`"/api/v1/health"`,
		`AbortController`,
		`probeOrigin(mdnsOrigin,700)`,
		`probeOrigin(ipOrigin,700)`,
		`mode:"no-cors",cache:"no-store"`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("/trust HTML missing expected mDNS upgrade snippet %q", want)
		}
	}

	// 2. Spoofed, non-.local, non-HTTPS, path-bearing, or CSP-injection MDNSURL values MUST be rejected.
	badMDNS := []string{
		"http://goshare-studio.local:8080",
		"https://evil.example.com:8443",
		"https://goshare-studio.local.evil.com:8443",
		"https://.local:8443",
		"https://goshare-studio.local:8443/evil",
		"https://goshare-studio.local:8443?x=1",
		"https://user@goshare-studio.local:8443",
		"https://goshare-studio.local:8443; script-src 'unsafe-inline'",
		"https://-bad.local:8443",
		"https://bad-.local:8443",
		"https://goshare-studio.local:99999",
		"https://goshare-studio.local:08443",
		"javascript:alert(1)",
	}
	for _, raw := range badMDNS {
		if got := SanitizeMDNSURL(raw); got != "" {
			t.Errorf("SECURITY FAILURE: SanitizeMDNSURL(%q) = %q, want empty", raw, got)
		}
		recBad := httptest.NewRecorder()
		WriteTrustOnboardingResponseWithOptions(recBad, nil, TrustOnboardingOptions{
			NodeName: "Studio-Mac",
			HTTPSURL: "https://192.168.1.50:8443/",
			MDNSURL:  raw,
			CertInfo: info,
		})
		cspBad := recBad.Header().Get("Content-Security-Policy")
		if cspBad != BuildTrustPageCSP("https://192.168.1.50:8443/", "") {
			t.Errorf("SECURITY FAILURE: rejected MDNSURL %q polluted CSP: %q", raw, cspBad)
		}
		bodyBad := recBad.Body.String()
		if !strings.Contains(bodyBad, `data-mdns-url=""`) || strings.Contains(bodyBad, "Permanent address:") {
			t.Errorf("SECURITY FAILURE: rejected MDNSURL %q leaked into /trust HTML", raw)
		}
	}

	// 3. Open-redirect protection on ?next= and safe relative path acceptance.
	nextCases := []struct {
		raw  string
		want string
	}{
		{"mobile_login", "mobile_login"},
		{"portal", "portal"},
		{"/drop", "/drop"},
		{"/clipboard?tab=history", "/clipboard?tab=history"},
		{"https://evil.example.com/", ""},
		{"http://evil.example.com/", ""},
		{"//evil.example.com/phish", ""},
		{"/\\evil.example.com/phish", ""},
		{"javascript:alert(1)", ""},
		{"data:text/html,<script>alert(1)</script>", ""},
		{"/ok#injected-hash", ""},
		{"/ok\r\nEvil: 1", ""},
		{"evil.com/path", ""},
	}
	for _, tc := range nextCases {
		if got := sanitizeNextParam(tc.raw); got != tc.want {
			t.Errorf("sanitizeNextParam(%q) = %q, want %q", tc.raw, got, tc.want)
		}
		reqNext := httptest.NewRequest(http.MethodGet, "http://192.168.1.50:8080/trust", nil)
		q := reqNext.URL.Query()
		q.Set("next", tc.raw)
		reqNext.URL.RawQuery = q.Encode()
		recNext := httptest.NewRecorder()
		WriteTrustOnboardingResponseWithOptions(recNext, reqNext, TrustOnboardingOptions{
			NodeName: "Studio-Mac",
			HTTPSURL: "https://192.168.1.50:8443/",
			MDNSURL:  "https://goshare-studio.local:8443",
			CertInfo: info,
		})
		b := recNext.Body.String()
		if !strings.Contains(b, `data-next="`+tc.want+`"`) {
			t.Errorf("?next=%q rendered unexpected data-next in HTML (want %q)", tc.raw, tc.want)
		}
		if tc.want == "" && strings.Contains(b, "evil.example.com") {
			t.Errorf("SECURITY FAILURE: unsafe ?next=%q leaked into /trust HTML", tc.raw)
		}
	}
}
