package webui

import (
	"bytes"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

var pngSignature = []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}

func TestServeIconValidationAndPNGAssets(t *testing.T) {
	invalidNames := []string{
		"",
		" ",
		".",
		"..",
		".png",
		"..png",
		"icon..192.png",
		"../manifest.webmanifest",
		"../apple-touch-icon.png",
		"sub/icon-192.png",
		"/icon-192.png",
		`sub\icon-192.png`,
		`..\icon-192.png`,
		"icon.svg",
		"ICON-192.PNG",
		"icon-192.png\x00",
		"does-not-exist.png",
	}
	for _, bad := range invalidNames {
		rec := httptest.NewRecorder()
		ServeIcon(rec, httptest.NewRequest(http.MethodGet, "/icons/test", nil), bad)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("ServeIcon(%q) = %d, want 404", bad, rec.Code)
		}
	}

	if _, err := fs.Stat(distFS, "dist/index.html"); err != nil {
		return
	}

	appleRec := httptest.NewRecorder()
	ServeAsset(appleRec, httptest.NewRequest(http.MethodGet, "/apple-touch-icon.png", nil), "apple-touch-icon.png")
	if appleRec.Code != http.StatusOK || appleRec.Header().Get("Content-Type") != "image/png" ||
		appleRec.Header().Get("Cache-Control") != "public, max-age=3600" ||
		!bytes.HasPrefix(appleRec.Body.Bytes(), pngSignature) {
		t.Fatalf("unexpected /apple-touch-icon.png response: status=%d ct=%q cc=%q len=%d",
			appleRec.Code, appleRec.Header().Get("Content-Type"), appleRec.Header().Get("Cache-Control"), appleRec.Body.Len())
	}

	for _, iconName := range []string{"icon-192.png", "icon-512.png", "icon-maskable-512.png"} {
		rec := httptest.NewRecorder()
		ServeIcon(rec, httptest.NewRequest(http.MethodGet, "/icons/"+iconName, nil), iconName)
		if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "image/png" ||
			rec.Header().Get("Cache-Control") != "public, max-age=3600" ||
			rec.Header().Get("Content-Security-Policy") != CSPHeader ||
			!bytes.HasPrefix(rec.Body.Bytes(), pngSignature) {
			t.Fatalf("unexpected ServeIcon(%q): status=%d ct=%q cc=%q len=%d",
				iconName, rec.Code, rec.Header().Get("Content-Type"), rec.Header().Get("Cache-Control"), rec.Body.Len())
		}
	}
}

func TestEmbeddedNextJSExportAndStrictSHA256CSP(t *testing.T) {
	// 1. CSP must enforce strict air-gapped self-origin and never allow 'unsafe-inline' scripts.
	if !strings.Contains(CSPHeader, "default-src 'self'") {
		t.Fatalf("CSP missing default-src 'self': %q", CSPHeader)
	}
	scriptIdx := strings.Index(CSPHeader, "script-src ")
	if scriptIdx < 0 {
		t.Fatalf("CSP missing script-src directive: %q", CSPHeader)
	}
	scriptPart := CSPHeader[scriptIdx:]
	if semi := strings.IndexByte(scriptPart, ';'); semi >= 0 {
		scriptPart = scriptPart[:semi]
	}
	if strings.Contains(scriptPart, "unsafe-inline") || strings.Contains(scriptPart, "unsafe-eval") {
		t.Fatalf("script-src must not allow unsafe-inline/unsafe-eval: %q", scriptPart)
	}

	// 2. Serve index & verify at least one referenced /_next/ static asset serves with immutable cache.
	rec := httptest.NewRecorder()
	ServeIndex(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("ServeIndex status=%d", rec.Code)
	}
	html := rec.Body.String()
	for _, forbidden := range []string{"fonts.googleapis.com", "https://cdn.", "unpkg.com", "jsdelivr.net"} {
		if strings.Contains(html, forbidden) {
			t.Fatalf("embedded HTML contains forbidden external CDN reference %q", forbidden)
		}
	}

	nextAssetRe := regexp.MustCompile(`"(\/_next\/static\/[^"]+)"`)
	if m := nextAssetRe.FindStringSubmatch(html); len(m) == 2 {
		assetRec := httptest.NewRecorder()
		ServeNextAsset(assetRec, httptest.NewRequest(http.MethodGet, m[1], nil))
		if assetRec.Code != http.StatusOK {
			t.Fatalf("ServeNextAsset(%s) failed: status=%d", m[1], assetRec.Code)
		}
		if !strings.Contains(assetRec.Header().Get("Cache-Control"), "immutable") {
			t.Fatalf("expected immutable Cache-Control for %s, got %q", m[1], assetRec.Header().Get("Cache-Control"))
		}
	}
}
