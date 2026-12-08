package tlsutil

import (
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

	// 2. WriteTrustOnboardingResponse sets strict CSP, escapes HTML, and links both /ca.crt & /ca.mobileconfig
	rec := httptest.NewRecorder()
	WriteTrustOnboardingResponse(rec, `<script>alert(1)</script>`, "https://192.168.0.129:8443/", &info)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200, got %d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") != TrustPageCSP {
		t.Fatalf("unexpected CSP: %q", rec.Header().Get("Content-Security-Policy"))
	}
	body := rec.Body.String()
	if strings.Contains(body, "<script>") {
		t.Fatal("XSS vulnerability: unescaped script tag in trust HTML")
	}
	if !strings.Contains(body, `href="/ca.crt"`) || !strings.Contains(body, `href="/ca.mobileconfig"`) {
		t.Fatal("expected both /ca.crt and /ca.mobileconfig links in trust HTML")
	}

	// 3. WriteMobileConfigResponse sets Apple Aspen profile MIME type
	recMC := httptest.NewRecorder()
	WriteMobileConfigResponse(recMC, "Node", mgr.CACertPEM(), &info)
	if recMC.Code != http.StatusOK || recMC.Header().Get("Content-Type") != "application/x-apple-aspen-config" {
		t.Fatalf("unexpected mobileconfig response: code=%d ct=%q", recMC.Code, recMC.Header().Get("Content-Type"))
	}
}
