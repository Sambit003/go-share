package httpapi

import (
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/qr"
	"go-share/internal/service"
)

type dropHandler struct {
	dropSvc        *service.DropService
	shareSvc       *service.ShareService
	broker         *events.Broker
	auditLog       *audit.Logger
	logger         *slog.Logger
	maxUploadBytes int64
	trustedProxies []netip.Prefix
	publicBaseURL  string
	reachableURLs  func() []string
}

func (h *dropHandler) createSession(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}
	var in service.CreateDropSessionInput
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 32<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}
	sess, err := h.dropSvc.Create(r.Context(), UserIDFromContext(r.Context()), in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	dropURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies) + "/drop?pin=" + sess.PIN
	qrSVG := ""
	if sym, qErr := qr.Encode(dropURL, qr.Medium); qErr == nil {
		qrSVG = sym.RenderSVG(6, 3)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":          sess.ID,
		"owner_id":    sess.OwnerID,
		"pin":         sess.PIN,
		"description": sess.Description,
		"max_files":   sess.MaxFiles,
		"uploaded":    sess.Uploaded,
		"expires_at":  sess.ExpiresAt,
		"created_at":  sess.CreatedAt,
		"drop_url":    dropURL,
		"qr_svg":      qrSVG,
	})
}

func (h *dropHandler) listSessions(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}
	items, err := h.dropSvc.ListByOwner(r.Context(), UserIDFromContext(r.Context()))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *dropHandler) closeSession(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}
	id := PathParam(r, "id")
	if !domain.IsValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid drop session id", "id")
		return
	}
	if err := h.dropSvc.Close(r.Context(), UserIDFromContext(r.Context()), id); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *dropHandler) uploadByPIN(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}

	// Pre-flight PIN, lockout, expiry, file-count, and remaining byte budget validation
	// BEFORE touching r.Body so unauthenticated callers without a valid PIN cannot spill
	// gigabytes to disk or hold connections open.
	pin := PathParam(r, "pin")
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	remainingBytes, err := h.dropSvc.AuthorizePIN(clientIP, pin)
	if err != nil {
		if errors.Is(err, service.ErrDropLockedOut) {
			w.Header().Set("Retry-After", "60")
			writeError(w, r, http.StatusTooManyRequests, "pin_locked_out", err.Error(), "pin")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}

	// Apply rolling idle read deadline and cap request body to the session's remaining
	// byte budget (plus small multipart framing overhead) before streaming via MultipartReader.
	const multipartFrameOverhead int64 = 64 << 10
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)

	var bodyCap int64
	if remainingBytes > 0 {
		if remainingBytes > math.MaxInt64-multipartFrameOverhead {
			bodyCap = math.MaxInt64
		} else {
			bodyCap = remainingBytes + multipartFrameOverhead
		}
	}
	if h.maxUploadBytes > 0 {
		maxCap := h.maxUploadBytes
		if maxCap <= math.MaxInt64-multipartFrameOverhead {
			maxCap += multipartFrameOverhead
		}
		if bodyCap == 0 || maxCap < bodyCap {
			bodyCap = maxCap
		}
	}
	if bodyCap > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, bodyCap)
	}

	mr, err := r.MultipartReader()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeDomainError(w, r, h.logger, err)
			return
		}
		writeError(w, r, http.StatusBadRequest, "invalid_multipart", "failed to parse multipart/form-data upload", "file")
		return
	}

	var (
		file         *domain.File
		foundFile    bool
		uploadErr    error
		skippedParts int
	)
	const maxSkippedMultipartParts = 32
	for {
		part, pErr := mr.NextPart()
		if errors.Is(pErr, io.EOF) {
			break
		}
		if pErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(pErr, &maxErr) {
				writeDomainError(w, r, h.logger, pErr)
				return
			}
			writeError(w, r, http.StatusBadRequest, "invalid_multipart", "failed to parse multipart/form-data upload", "file")
			return
		}
		if part.FormName() == "file" {
			foundFile = true
			file, uploadErr = h.dropSvc.UploadByPIN(r.Context(), clientIP, pin, part.FileName(), part.Header.Get("Content-Type"), part)
			_ = part.Close()
			break
		}
		_ = part.Close()
		skippedParts++
		if skippedParts > maxSkippedMultipartParts {
			writeError(w, r, http.StatusBadRequest, "invalid_multipart", "too many non-file multipart parts", "file")
			return
		}
	}

	if !foundFile {
		writeError(w, r, http.StatusBadRequest, "validation_error", "missing file field in multipart form", "file")
		return
	}
	if uploadErr != nil {
		if errors.Is(uploadErr, service.ErrDropLockedOut) {
			w.Header().Set("Retry-After", "60")
			writeError(w, r, http.StatusTooManyRequests, "pin_locked_out", uploadErr.Error(), "pin")
			return
		}
		writeDomainError(w, r, h.logger, uploadErr)
		return
	}
	if h.auditLog != nil && file != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  file.OwnerID,
			Action:   "drop.upload",
			TargetID: file.ID,
			RemoteIP: clientIP,
			Detail:   file.Name,
		})
	}
	if h.broker != nil && file != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeDropReceived,
			UserID: file.OwnerID,
			Data:   map[string]any{"file_id": file.ID, "name": file.Name, "size": file.Size},
		})
	}
	writeJSON(w, http.StatusCreated, file)
}

// shareLinkQR serves GET /api/v1/s/{token}/qr returning a crisp SVG QR code for the share URL.
func (h *dropHandler) shareLinkQR(w http.ResponseWriter, r *http.Request) {
	token := PathParam(r, "token")
	if _, err := h.shareSvc.InspectPublicLink(r.Context(), token); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	shareURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies) + "/s/" + token
	sym, err := qr.Encode(shareURL, qr.Medium)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "qr_error", "failed to generate QR code", "")
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "private, max-age=60")
	w.Header().Set("Vary", "Host")
	w.Header().Set("X-Share-URL", shareURL)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sym.RenderSVG(8, 4)))
}

func currentURLs(fn func() []string) []string {
	if fn == nil {
		return nil
	}
	return fn()
}

// preferredShareBaseURL resolves the best mobile-reachable base URL (e.g. https://192.168.0.129:8443
// or https://files.example.com) for public share links, drop links, rooms, stream tokens, and QR codes.
// Priority:
//  1. Valid configured PUBLIC_BASE_URL when the request came via a trusted proxy, a non-LAN host,
//     a mobile-unresolvable host, or a Host matching PUBLIC_BASE_URL (prevents http:// downgrade
//     behind TLS-terminating reverse proxies with TLS_MODE=off).
//  2. Effective scheme from isRequestHTTPS(r, trustedProxies) + valid mobile-resolvable r.Host.
//  3. First mobile-resolvable URL from the live reachableURLs list.
func preferredShareBaseURL(r *http.Request, reachableURLs []string, publicBaseURL string, trustedProxies []netip.Prefix) string {
	reqHost := strings.TrimSpace(r.Host)
	if !isSafeRequestHost(reqHost) {
		reqHost = ""
	}

	if pubURL, pubHost, ok := parseValidPublicBaseURL(publicBaseURL); ok {
		if isTrustedProxyPeer(r, trustedProxies) ||
			reqHost == "" ||
			isMobileUnresolvableHost(reqHost) ||
			strings.EqualFold(extractHostOnly(reqHost), pubHost) ||
			!isOwnReachablePrivateIPHost(reqHost, reachableURLs) {
			return pubURL
		}
	}

	scheme := "http"
	if isRequestHTTPS(r, trustedProxies) {
		scheme = "https"
	}
	if reqHost != "" && !isMobileUnresolvableHost(reqHost) {
		return scheme + "://" + reqHost
	}
	for _, raw := range reachableURLs {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || parsed.Host == "" {
			continue
		}
		if !isMobileUnresolvableHost(parsed.Host) {
			return u
		}
	}
	if reqHost != "" {
		return scheme + "://" + reqHost
	}
	return scheme + "://localhost"
}

func parseValidPublicBaseURL(raw string) (cleanURL, lowerHost string, ok bool) {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return "", "", false
	}
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return "", "", false
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", "", false
	}
	return u, strings.ToLower(strings.TrimSuffix(parsed.Hostname(), ".")), true
}

func extractHostOnly(hostport string) string {
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(h), "[]"), "."))
	}
	return strings.ToLower(strings.TrimSuffix(strings.Trim(strings.TrimSpace(hostport), "[]"), "."))
}

func isDirectPrivateIPHost(hostport string) bool {
	addr, err := netip.ParseAddr(extractHostOnly(hostport))
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsPrivate() || addr.IsLinkLocalUnicast()
}

// isOwnReachablePrivateIPHost reports whether hostport is a direct private/link-local IP
// that matches one of the server's own live reachableURLs hosts (preventing spoofed RFC 1918
// Host headers from overriding a configured PUBLIC_BASE_URL).
func isOwnReachablePrivateIPHost(hostport string, reachableURLs []string) bool {
	if !isDirectPrivateIPHost(hostport) {
		return false
	}
	reqHost := extractHostOnly(hostport)
	_, reqPort, reqHasPort := splitHostPortSafe(hostport)
	for _, raw := range reachableURLs {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || parsed.Host == "" {
			continue
		}
		if !strings.EqualFold(extractHostOnly(parsed.Host), reqHost) {
			continue
		}
		_, candPort, candHasPort := splitHostPortSafe(parsed.Host)
		if !candHasPort {
			if strings.EqualFold(parsed.Scheme, "https") {
				candPort = "443"
			} else if strings.EqualFold(parsed.Scheme, "http") {
				candPort = "80"
			}
		}
		if !reqHasPort {
			if candPort == "80" || candPort == "443" || candPort == "" {
				return true
			}
			continue
		}
		if reqPort == candPort {
			return true
		}
	}
	return false
}

func splitHostPortSafe(hostport string) (host, port string, hasPort bool) {
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		return strings.Trim(strings.TrimSpace(h), "[]"), p, p != ""
	}
	return strings.Trim(strings.TrimSpace(hostport), "[]"), "", false
}

// isSafeRequestHost rejects malformed Host headers containing URL delimiters, userinfo, paths, or control characters.
func isSafeRequestHost(hostport string) bool {
	if hostport == "" || len(hostport) > 255 {
		return false
	}
	for i := 0; i < len(hostport); i++ {
		c := hostport[i]
		if c <= 0x20 || c >= 0x7f || c == '/' || c == '\\' || c == '@' || c == '?' || c == '#' || c == '"' || c == '\'' {
			return false
		}
	}
	parsed, err := url.Parse("http://" + hostport)
	return err == nil && parsed.Host == hostport && parsed.User == nil && parsed.Path == ""
}

func isMobileUnresolvableHost(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	} else {
		host = strings.Trim(hostport, "[]")
	}
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".local") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.IsLoopback() || addr.IsUnspecified()
	}
	return false
}
