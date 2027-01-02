package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"go-share/internal/domain"
	"go-share/internal/service"
)

// ErrorBody is the uniform JSON error envelope returned across all API endpoints.
type ErrorBody struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	Field     string `json:"field,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	if w.Header().Get("Cache-Control") == "" {
		w.Header().Set("Cache-Control", "no-store")
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if data == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg, field string) {
	writeJSON(w, status, ErrorBody{
		Error:     msg,
		Code:      code,
		Field:     field,
		RequestID: RequestIDFromContext(r.Context()),
	})
}

func writeDomainError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	var valErr *domain.ValidationError
	if errors.As(err, &valErr) {
		writeError(w, r, http.StatusBadRequest, "validation_error", valErr.Message, valErr.Field)
		return
	}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size", "")
		return
	}

	switch {
	case errors.Is(err, domain.ErrValidation):
		writeError(w, r, http.StatusBadRequest, "validation_error", err.Error(), "")
	case errors.Is(err, domain.ErrInvalidCredentials):
		writeError(w, r, http.StatusUnauthorized, "invalid_credentials", "invalid email or password", "")
	case errors.Is(err, domain.ErrInvalidToken), errors.Is(err, domain.ErrUnauthorized):
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required", "")
	case errors.Is(err, domain.ErrRegistrationClosed):
		writeError(w, r, http.StatusForbidden, "registration_closed", "account registration is closed", "")
	case errors.Is(err, service.ErrRateLimited):
		w.Header().Set("Retry-After", "60")
		writeError(w, r, http.StatusTooManyRequests, "rate_limited", err.Error(), "")
	case errors.Is(err, service.ErrQuickSessionExpired):
		writeError(w, r, http.StatusGone, "quick_session_expired", err.Error(), "")
	case errors.Is(err, service.ErrQuickSessionInvalid):
		writeError(w, r, http.StatusUnauthorized, "quick_pin_invalid", err.Error(), "")
	case errors.Is(err, domain.ErrForbidden):
		writeError(w, r, http.StatusForbidden, "forbidden", "you do not have permission to perform this action", "")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "resource not found", "")
	case errors.Is(err, domain.ErrConflict):
		writeError(w, r, http.StatusConflict, "conflict", "resource already exists", "")
	case errors.Is(err, domain.ErrExpired):
		writeError(w, r, http.StatusGone, "link_expired", "share link has expired", "")
	case errors.Is(err, domain.ErrRevoked):
		writeError(w, r, http.StatusGone, "link_revoked", "share link has been revoked", "")
	case errors.Is(err, domain.ErrDownloadLimitReached):
		writeError(w, r, http.StatusGone, "download_limit_reached", "share link download limit has been reached", "")
	case errors.Is(err, domain.ErrPassphraseRequired):
		writeError(w, r, http.StatusUnauthorized, "passphrase_required", "a password or decryption passphrase is required", "")
	case errors.Is(err, domain.ErrInvalidPassphrase):
		writeError(w, r, http.StatusUnauthorized, "invalid_passphrase", "incorrect password or decryption passphrase", "")
	case errors.Is(err, domain.ErrEncryptionDisabled):
		writeError(w, r, http.StatusBadRequest, "encryption_disabled", "server-managed encryption is not enabled; run `go-share init` or set STORAGE_MASTER_KEY to enable it", "")
	case errors.Is(err, domain.ErrTooLarge):
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "file exceeds maximum allowed size", "")
	case errors.Is(err, domain.ErrQuotaExceeded):
		writeError(w, r, http.StatusInsufficientStorage, "quota_exceeded", "storage quota exceeded", "")
	default:
		if logger != nil {
			logger.Error("internal request error",
				"request_id", RequestIDFromContext(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"error", err,
			)
		}
		writeError(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred", "")
	}
}

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20 // 1 MiB default for JSON bodies
	}
	lr := io.LimitReader(r.Body, maxBytes+1)
	dec := json.NewDecoder(lr)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return domain.NewValidationError("body", "request body must not be empty")
		}
		return domain.NewValidationError("body", "invalid JSON payload")
	}
	// Ensure no trailing JSON tokens.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return domain.NewValidationError("body", "unexpected trailing JSON data")
	}
	return nil
}

const (
	inlineMediaCSP          = "script-src 'none'; object-src 'self'; base-uri 'none'"
	proxyDownloadSandboxCSP = "default-src 'none'; sandbox"
)

// safeProxyResponseWriter wraps http.ResponseWriter before delegating to mesh CatalogService.ProxyDownload
// so untrusted or compromised peers can never inject executable Content-Type (HTML, SVG, XML, JS) or
// inline Content-Disposition under the portal's origin (FINDING-02 defense-in-depth).
type safeProxyResponseWriter struct {
	http.ResponseWriter
	fileName    string
	allowInline bool
	wroteHeader bool
}

func newSafeProxyResponseWriter(w http.ResponseWriter, fileName string, allowInline bool) *safeProxyResponseWriter {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", proxyDownloadSandboxCSP)
	return &safeProxyResponseWriter{
		ResponseWriter: w,
		fileName:       fileName,
		allowInline:    allowInline,
	}
}

func (s *safeProxyResponseWriter) WriteHeader(statusCode int) {
	if !s.wroteHeader {
		s.wroteHeader = true
		s.enforceSafeHeaders(statusCode)
	}
	s.ResponseWriter.WriteHeader(statusCode)
}

func (s *safeProxyResponseWriter) Write(p []byte) (int, error) {
	if !s.wroteHeader {
		s.WriteHeader(http.StatusOK)
	}
	return s.ResponseWriter.Write(p)
}

func (s *safeProxyResponseWriter) Flush() {
	if f, ok := s.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *safeProxyResponseWriter) Unwrap() http.ResponseWriter {
	return s.ResponseWriter
}

func (s *safeProxyResponseWriter) enforceSafeHeaders(statusCode int) {
	h := s.ResponseWriter.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", proxyDownloadSandboxCSP)
	h.Set("Cache-Control", "no-store")

	rawCT := h.Get("Content-Type")
	if statusCode == http.StatusNotModified || statusCode == http.StatusNoContent {
		if isActiveContentMIME(rawCT) {
			h.Set("Content-Type", "application/octet-stream")
		}
		h.Del("Content-Disposition")
		return
	}

	cleanName := domain.SanitizeFilename(s.fileName)
	if cleanName == "" {
		cleanName = "download.bin"
	}

	existingDisp := strings.ToLower(strings.TrimSpace(h.Get("Content-Disposition")))
	alreadyAttachment := strings.HasPrefix(existingDisp, "attachment")
	safeCT, isPassive := safeProxyPassiveContentType(rawCT, cleanName)

	if statusCode >= 200 && statusCode < 300 && s.allowInline && !alreadyAttachment && isPassive {
		disp := mime.FormatMediaType("inline", map[string]string{"filename": cleanName})
		if disp == "" {
			disp = "inline"
		}
		h.Set("Content-Type", safeCT)
		h.Set("Content-Disposition", disp)
		return
	}

	disp := mime.FormatMediaType("attachment", map[string]string{"filename": cleanName})
	if disp == "" {
		disp = "attachment"
	}
	h.Set("Content-Disposition", disp)
	if statusCode >= 200 && statusCode < 300 && isPassive {
		h.Set("Content-Type", safeCT)
	} else {
		h.Set("Content-Type", "application/octet-stream")
	}
}

func isActiveContentMIME(contentType string) bool {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	if ct == "" {
		return false
	}
	switch ct {
	case "text/html", "image/svg+xml", "application/xhtml+xml", "text/xml", "application/xml",
		"text/javascript", "application/javascript", "application/x-javascript", "text/ecmascript",
		"application/ecmascript", "text/xsl", "application/xslt+xml",
		"application/x-shockwave-flash", "multipart/x-mixed-replace":
		return true
	}
	return strings.HasSuffix(ct, "+xml") || strings.HasSuffix(ct, "/xml") ||
		strings.Contains(ct, "html") || strings.Contains(ct, "svg") || strings.Contains(ct, "script")
}

// safeProxyPassiveContentType validates an explicit passive Content-Type for cross-node proxied
// downloads without ever inferring a passive MIME from the filename extension when Content-Type
// is empty or application/octet-stream (preventing downgraded active responses from being
// re-promoted to inline via a spoofed .mp4/.pdf/.png filename).
func safeProxyPassiveContentType(contentType, fileName string) (string, bool) {
	if isActiveContentMIME(contentType) {
		return "", false
	}
	switch strings.ToLower(path.Ext(fileName)) {
	case ".html", ".htm", ".xhtml", ".svg", ".svgz", ".xml", ".xsl", ".xslt", ".js", ".mjs":
		return "", false
	}

	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	if ct == "" || ct == "application/octet-stream" {
		return "", false
	}

	switch {
	case ct == "image/png" || ct == "image/jpeg" || ct == "image/gif" || ct == "image/webp" || ct == "image/avif":
		return ct, true
	case isSafeMediaTypePrefix(ct, "video/") || isSafeMediaTypePrefix(ct, "audio/"):
		return ct, true
	case ct == "application/pdf":
		return "application/pdf", true
	case ct == "text/plain" || ct == "text/markdown" || ct == "text/csv" || ct == "application/json":
		return "text/plain; charset=utf-8", true
	}
	return "", false
}

// safeInlineContentType enforces a strict allowlist of passive MIME types permitted
// for Content-Disposition: inline responses. Active document types (HTML, SVG, XML)
// and unknown types are rejected so callers fall back to attachment + octet-stream.
func safeInlineContentType(contentType, fileName string) (string, bool) {
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}

	// Never serve active HTML/SVG/XML inline on the same origin, even when a
	// filename spoofs a safe extension (e.g., report.pdf with text/xml).
	switch ct {
	case "text/html", "image/svg+xml", "application/xhtml+xml", "text/xml", "application/xml":
		return "", false
	}
	if strings.HasSuffix(ct, "+xml") {
		return "", false
	}

	switch {
	case ct == "image/png" || ct == "image/jpeg" || ct == "image/gif" || ct == "image/webp" || ct == "image/avif":
		return ct, true
	case isSafeMediaTypePrefix(ct, "video/") || isSafeMediaTypePrefix(ct, "audio/"):
		return ct, true
	case ct == "application/pdf":
		return "application/pdf", true
	case ct == "text/plain" || ct == "text/markdown" || ct == "text/csv" || ct == "application/json":
		return "text/plain; charset=utf-8", true
	}

	// Only infer a canonical passive MIME from the extension when no specific
	// Content-Type was provided (empty or generic application/octet-stream).
	if ct != "" && ct != "application/octet-stream" {
		return "", false
	}
	switch strings.ToLower(path.Ext(fileName)) {
	case ".png":
		return "image/png", true
	case ".jpg", ".jpeg":
		return "image/jpeg", true
	case ".gif":
		return "image/gif", true
	case ".webp":
		return "image/webp", true
	case ".avif":
		return "image/avif", true
	case ".mp4", ".m4v":
		return "video/mp4", true
	case ".webm":
		return "video/webm", true
	case ".mov":
		return "video/quicktime", true
	case ".mkv":
		return "video/x-matroska", true
	case ".mp3":
		return "audio/mpeg", true
	case ".wav":
		return "audio/wav", true
	case ".ogg":
		return "audio/ogg", true
	case ".m4a":
		return "audio/mp4", true
	case ".flac":
		return "audio/flac", true
	case ".pdf":
		return "application/pdf", true
	case ".txt", ".md", ".csv", ".json":
		return "text/plain; charset=utf-8", true
	}
	return "", false
}

func isSafeMediaTypePrefix(ct, prefix string) bool {
	if !strings.HasPrefix(ct, prefix) || len(ct) <= len(prefix) {
		return false
	}
	sub := ct[len(prefix):]
	for i := 0; i < len(sub); i++ {
		c := sub[i]
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_' {
			continue
		}
		return false
	}
	return true
}

func streamDownload(w http.ResponseWriter, r *http.Request, logger *slog.Logger, res *service.DownloadResult) {
	contentType := res.File.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}
	streamWithDisposition(w, r, logger, res, "attachment", contentType)
}

func streamMediaInline(w http.ResponseWriter, r *http.Request, logger *slog.Logger, res *service.DownloadResult) {
	w.Header().Set("Content-Security-Policy", inlineMediaCSP)
	if safeCT, ok := safeInlineContentType(res.File.ContentType, res.File.Name); ok {
		streamWithDisposition(w, r, logger, res, "inline", safeCT)
		return
	}
	streamWithDisposition(w, r, logger, res, "attachment", "application/octet-stream")
}

func streamWithDisposition(w http.ResponseWriter, r *http.Request, logger *slog.Logger, res *service.DownloadResult, dispType, contentType string) {
	defer res.Reader.Close()

	// Clear server WriteTimeout so multi-GB downloads over slower LAN/Wi-Fi links
	// are not terminated mid-stream (client disconnects still cancel r.Context()).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	disposition := mime.FormatMediaType(dispType, map[string]string{"filename": res.File.Name})
	if disposition == "" {
		disposition = dispType
	}
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if res.File.SHA256 != "" {
		w.Header().Set("ETag", `"`+res.File.SHA256+`"`)
	}

	if rs, ok := res.Reader.(io.ReadSeeker); ok && res.AllowRange && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		http.ServeContent(w, r, res.File.Name, res.File.UpdatedAt, rs)
		return
	}

	w.Header().Set("Accept-Ranges", "none")
	if res.File.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(res.File.Size, 10))
	}

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, res.Reader); err != nil && logger != nil {
		logger.Warn("stream download interrupted",
			"request_id", RequestIDFromContext(r.Context()),
			"file_id", res.File.ID,
			"error", err,
		)
	}
}
