package webui

import (
	"embed"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// CSPHeader enforces a strict, zero-CDN Content Security Policy for air-gapped LAN operation.
const CSPHeader = "default-src 'self'; img-src 'self' data:; style-src 'self'; script-src 'self'; frame-ancestors 'none'"

//go:embed assets/*
var assetsFS embed.FS

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", CSPHeader)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// ServeIndex serves the embedded LAN Web Portal shell (GET / and GET /app/*).
func ServeIndex(w http.ResponseWriter, r *http.Request) {
	serveEmbeddedFile(w, "assets/index.html", "text/html; charset=utf-8")
}

// ServeSharePage serves the friendly browser landing page for public share links (GET /s/{token}).
func ServeSharePage(w http.ResponseWriter, r *http.Request) {
	serveEmbeddedFile(w, "assets/share.html", "text/html; charset=utf-8")
}

// ServeManifest serves the air-gapped PWA manifest (GET /manifest.webmanifest).
func ServeManifest(w http.ResponseWriter, r *http.Request) {
	serveEmbeddedFile(w, "assets/manifest.webmanifest", "application/manifest+json; charset=utf-8")
}

// ServeServiceWorker serves the air-gapped PWA service worker (GET /sw.js).
func ServeServiceWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Service-Worker-Allowed", "/")
	serveEmbeddedFile(w, "assets/sw.js", "application/javascript; charset=utf-8")
}

// ServeAsset serves static CSS/JS assets under /app/assets/{name}.
func ServeAsset(w http.ResponseWriter, r *http.Request, name string) {
	clean := path.Clean("/" + strings.TrimSpace(name))
	base := strings.TrimPrefix(clean, "/")
	if base == "" || strings.Contains(base, "/") {
		http.NotFound(w, r)
		return
	}
	var contentType string
	switch path.Ext(base) {
	case ".css":
		contentType = "text/css; charset=utf-8"
	case ".js":
		contentType = "application/javascript; charset=utf-8"
	case ".svg":
		contentType = "image/svg+xml; charset=utf-8"
	default:
		http.NotFound(w, r)
		return
	}
	serveEmbeddedFile(w, "assets/"+base, contentType)
}

func serveEmbeddedFile(w http.ResponseWriter, filePath, contentType string) {
	data, err := fs.ReadFile(assetsFS, filePath)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
