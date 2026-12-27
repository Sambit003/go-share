package webui

import (
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"io/fs"
	"net/http"
	"path"
	"regexp"
	"sort"
	"strings"
)

//go:embed all:dist
var distFS embed.FS

// CSPHeader enforces a strict, zero-CDN Content Security Policy for air-gapped LAN operation.
// Inline Next.js App Router hydration scripts are pinned by their exact SHA-256 hashes computed
// from the embedded HTML files at startup—no 'unsafe-inline' in script-src and zero external hosts.
var CSPHeader = buildCSPHeader()

var inlineScriptRe = regexp.MustCompile(`(?is)<script\b([^>]*)>(.*?)</script>`)

func buildCSPHeader() string {
	hashes := make(map[string]struct{})
	_ = fs.WalkDir(distFS, "dist", func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".html") {
			return nil
		}
		raw, rErr := fs.ReadFile(distFS, p)
		if rErr != nil {
			return nil
		}
		matches := inlineScriptRe.FindAllSubmatch(raw, -1)
		for _, m := range matches {
			attrs := strings.ToLower(string(m[1]))
			if strings.Contains(attrs, "src=") {
				continue
			}
			body := m[2]
			if len(body) == 0 {
				continue
			}
			sum := sha256.Sum256(body)
			hashes["'sha256-"+base64.StdEncoding.EncodeToString(sum[:])+"'"] = struct{}{}
		}
		return nil
	})

	sorted := make([]string, 0, len(hashes))
	for h := range hashes {
		sorted = append(sorted, h)
	}
	sort.Strings(sorted)

	scriptSrc := "'self'"
	if len(sorted) > 0 {
		scriptSrc += " " + strings.Join(sorted, " ")
	}
	return "default-src 'self'; img-src 'self' data: blob:; media-src 'self' blob:; frame-src 'self' blob:; style-src 'self' 'unsafe-inline'; script-src " + scriptSrc + "; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'"
}

func setSecurityHeaders(w http.ResponseWriter) {
	w.Header().Set("Content-Security-Policy", CSPHeader)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
}

// ServeIndex serves the embedded Next.js root portal (GET / and GET /app).
func ServeIndex(w http.ResponseWriter, r *http.Request) {
	if _, err := fs.Stat(distFS, "dist/index.html"); err != nil {
		setSecurityHeaders(w)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\"><title>Go-Share</title></head><body><h1>Go-Share API Running</h1><p>Embedded web UI assets were not built into this binary. Run <code>make build</code> (or <code>cd web &amp;&amp; npm run build:embed</code>) before <code>go build</code>.</p></body></html>"))
		return
	}
	serveEmbeddedFile(w, "dist/index.html", "text/html; charset=utf-8", "no-cache")
}

// ServePage serves a named static Next.js route (/nodes, /clipboard, /drop, /security).
func ServePage(w http.ResponseWriter, r *http.Request, page string) {
	clean := strings.Trim(path.Clean("/"+strings.TrimSpace(page)), "/")
	if clean == "" || strings.Contains(clean, "/") || clean == "app" {
		ServeIndex(w, r)
		return
	}
	for _, candidate := range []string{"dist/" + clean + ".html", "dist/" + clean + "/index.html"} {
		if _, err := fs.Stat(distFS, candidate); err == nil {
			serveEmbeddedFile(w, candidate, "text/html; charset=utf-8", "no-cache")
			return
		}
	}
	ServeIndex(w, r)
}

// ServeSharePage serves the branded Next.js landing page for public share links (GET /s/{token}).
func ServeSharePage(w http.ResponseWriter, r *http.Request) {
	for _, candidate := range []string{"dist/s.html", "dist/s/index.html", "dist/index.html"} {
		if _, err := fs.Stat(distFS, candidate); err == nil {
			serveEmbeddedFile(w, candidate, "text/html; charset=utf-8", "no-cache")
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

// ServeRoomPage serves the Live LAN Broadcast Room page (GET /room and GET /room/{code}).
func ServeRoomPage(w http.ResponseWriter, r *http.Request) {
	for _, candidate := range []string{"dist/room.html", "dist/room/index.html", "dist/index.html"} {
		if _, err := fs.Stat(distFS, candidate); err == nil {
			serveEmbeddedFile(w, candidate, "text/html; charset=utf-8", "no-cache")
			return
		}
	}
	w.WriteHeader(http.StatusNotFound)
}

// ServeManifest serves the air-gapped PWA manifest (GET /manifest.webmanifest).
func ServeManifest(w http.ResponseWriter, r *http.Request) {
	serveEmbeddedFile(w, "dist/manifest.webmanifest", "application/manifest+json; charset=utf-8", "no-cache")
}

// ServeServiceWorker serves the air-gapped PWA service worker (GET /sw.js).
func ServeServiceWorker(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Service-Worker-Allowed", "/")
	serveEmbeddedFile(w, "dist/sw.js", "application/javascript; charset=utf-8", "no-cache")
}

// ServeAsset serves top-level static assets (/logo.svg, /icon.svg, /apple-touch-icon.png, etc.).
func ServeAsset(w http.ResponseWriter, r *http.Request, name string) {
	clean := strings.TrimPrefix(path.Clean("/"+strings.TrimSpace(name)), "/")
	if clean == "" || strings.Contains(clean, "/") {
		http.NotFound(w, r)
		return
	}
	ct := contentTypeForExt(path.Ext(clean))
	if ct == "" {
		http.NotFound(w, r)
		return
	}
	serveEmbeddedFile(w, "dist/"+clean, ct, "public, max-age=3600")
}

// ServeIcon serves embedded PWA PNG icons under /icons/{name}, strictly validating a
// single-segment *.png basename (no "/", "\", or "..") and rejecting invalid names with 404.
func ServeIcon(w http.ResponseWriter, r *http.Request, name string) {
	trimmed := strings.TrimSpace(name)
	if trimmed == "" ||
		trimmed == ".png" ||
		strings.Contains(trimmed, "/") ||
		strings.Contains(trimmed, `\`) ||
		strings.Contains(trimmed, "..") ||
		strings.ContainsRune(trimmed, 0) ||
		path.Base(trimmed) != trimmed ||
		!strings.HasSuffix(trimmed, ".png") {
		http.NotFound(w, r)
		return
	}
	serveEmbeddedFile(w, "dist/icons/"+trimmed, "image/png", "public, max-age=3600")
}

// ServeNextAsset serves hashed immutable Next.js static chunks under /_next/*.
func ServeNextAsset(w http.ResponseWriter, r *http.Request) {
	clean := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if !strings.HasPrefix(clean, "_next/") || strings.Contains(clean, "..") {
		http.NotFound(w, r)
		return
	}
	ct := contentTypeForExt(path.Ext(clean))
	if ct == "" {
		ct = "application/octet-stream"
	}
	serveEmbeddedFile(w, "dist/"+clean, ct, "public, max-age=31536000, immutable")
}

func contentTypeForExt(ext string) string {
	switch strings.ToLower(ext) {
	case ".html":
		return "text/html; charset=utf-8"
	case ".css":
		return "text/css; charset=utf-8"
	case ".js", ".mjs":
		return "application/javascript; charset=utf-8"
	case ".json", ".map":
		return "application/json; charset=utf-8"
	case ".svg":
		return "image/svg+xml; charset=utf-8"
	case ".png":
		return "image/png"
	case ".ico":
		return "image/x-icon"
	case ".woff2":
		return "font/woff2"
	case ".woff":
		return "font/woff"
	case ".txt":
		return "text/plain; charset=utf-8"
	case ".webmanifest":
		return "application/manifest+json; charset=utf-8"
	default:
		return ""
	}
}

func serveEmbeddedFile(w http.ResponseWriter, filePath, contentType, cacheControl string) {
	data, err := fs.ReadFile(distFS, filePath)
	if err != nil {
		w.WriteHeader(http.StatusNotFound)
		return
	}
	setSecurityHeaders(w)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", cacheControl)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}
