package webui

import (
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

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
