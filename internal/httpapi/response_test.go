package httpapi

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestSafeProxyResponseWriterDefenseInDepth(t *testing.T) {
	// 1. Direct active/ambiguous Content-Type values MUST never serve inline or preserve active MIME,
	//    even when allowInline=true and fileName spoofs a passive .mp4 extension.
	for _, evilCT := range []string{
		"text/html; charset=utf-8",
		"image/svg+xml",
		"application/xhtml+xml",
		"text/xml",
		"application/xml",
		"application/javascript",
		"text/javascript",
		"multipart/x-mixed-replace",
		"application/octet-stream",
		"",
	} {
		rec := httptest.NewRecorder()
		sw := newSafeProxyResponseWriter(rec, "demo.mp4", true)
		if evilCT != "" {
			sw.Header().Set("Content-Type", evilCT)
		}
		sw.Header().Set("Content-Disposition", `inline; filename="pwn.html"`)
		sw.WriteHeader(http.StatusOK)
		_, _ = sw.Write([]byte("<!doctype html><script>alert(1)</script>"))

		if gotCT := rec.Header().Get("Content-Type"); gotCT != "application/octet-stream" {
			t.Fatalf("evilCT=%q: Content-Type=%q, want application/octet-stream", evilCT, gotCT)
		}
		if gotDisp := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(gotDisp, "attachment") || strings.Contains(gotDisp, "pwn.html") {
			t.Fatalf("evilCT=%q: Content-Disposition=%q, want sanitized attachment", evilCT, gotDisp)
		}
		if gotCSP := rec.Header().Get("Content-Security-Policy"); gotCSP != proxyDownloadSandboxCSP {
			t.Fatalf("evilCT=%q: CSP=%q, want %q", evilCT, gotCSP, proxyDownloadSandboxCSP)
		}
		if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
			t.Fatalf("evilCT=%q: missing X-Content-Type-Options: nosniff", evilCT)
		}
	}

	// 2. Inner writer (ProxyDownload) already set attachment: allowInline=true MUST NOT upgrade to inline.
	rec := httptest.NewRecorder()
	sw := newSafeProxyResponseWriter(rec, "demo.mp4", true)
	sw.Header().Set("Content-Type", "video/mp4")
	sw.Header().Set("Content-Disposition", `attachment; filename="demo.mp4"`)
	sw.WriteHeader(http.StatusOK)
	if gotDisp := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(gotDisp, "attachment") {
		t.Fatalf("expected existing attachment disposition to be preserved, got %q", gotDisp)
	}

	// 3. Non-2xx HTML error body from upstream peer MUST also be forced to attachment + octet-stream.
	errRec := httptest.NewRecorder()
	errSW := newSafeProxyResponseWriter(errRec, "demo.mp4", true)
	errSW.Header().Set("Content-Type", "text/html")
	errSW.WriteHeader(http.StatusNotFound)
	if gotCT := errRec.Header().Get("Content-Type"); gotCT != "application/octet-stream" {
		t.Fatalf("404 HTML upstream leaked Content-Type=%q", gotCT)
	}
	if gotDisp := errRec.Header().Get("Content-Disposition"); !strings.HasPrefix(gotDisp, "attachment") {
		t.Fatalf("404 HTML upstream Content-Disposition=%q, want attachment", gotDisp)
	}

	// 4. Explicit passive video/mp4 with allowInline=true and non-attachment disposition streams inline under sandbox CSP.
	okRec := httptest.NewRecorder()
	okSW := newSafeProxyResponseWriter(okRec, "demo.mp4", true)
	okSW.Header().Set("Content-Type", "video/mp4")
	okSW.Header().Set("Content-Disposition", `inline; filename="demo.mp4"`)
	okSW.WriteHeader(http.StatusPartialContent)
	if okRec.Header().Get("Content-Type") != "video/mp4" ||
		!strings.HasPrefix(okRec.Header().Get("Content-Disposition"), "inline") ||
		okRec.Header().Get("Content-Security-Policy") != proxyDownloadSandboxCSP ||
		okRec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatalf("expected passive 206 video/mp4 inline with sandbox CSP, got %+v", okRec.Header())
	}
}

func TestH2_PutDownloadCopyBufScrubsBytes(t *testing.T) {
	bp := downloadCopyBufPool.Get().(*[]byte)
	full := (*bp)[:cap(*bp)]
	for i := range full {
		full[i] = 0xE7
	}
	*bp = (*bp)[:41]
	putDownloadCopyBuf(bp)
	for i, b := range full {
		if b != 0 {
			t.Fatalf("putDownloadCopyBuf failed to zero byte %d (got 0x%02x)", i, b)
		}
	}
}
