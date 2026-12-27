package httpapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/service"
	"go-share/internal/webui"
)

const (
	defaultGuestFunnelMaxUploadBytes int64   = 1 << 30 // 1 GiB
	defaultGuestFunnelRateLimitRPS   float64 = 5
	defaultGuestFunnelPINLimitRPS    float64 = 5.0 / 60.0 // 5 req/min/IP
	defaultGuestFunnelPINLimitBurst  int     = 5
)

// GuestRouterDeps bundles the minimal services exposed on the physically separate
// public Guest Funnel HTTP mux (`--wan=guest-funnel`).
// Private surfaces (WebDAV, clipboard, auth, vault files, mesh, admin/system, rooms, trust/CA)
// are intentionally omitted and can never be mounted here (Invariant #4).
type GuestRouterDeps struct {
	Logger            *slog.Logger
	ShareService      *service.ShareService
	FileService       *service.FileService
	DropService       *service.DropService
	UploadService     service.UploadSessionService
	PQCSigner         crypto.Signer
	EventBroker       *events.Broker
	AuditLog          *audit.Logger
	TrustedProxies    []netip.Prefix
	PublicBaseURL     string
	PublicURLFunc     func() string
	MaxUploadBytes    int64
	RateLimitRPS      float64
	RateLimitBurst    int
	PINRateLimitRPS   float64
	PINRateLimitBurst int
}

// NewGuestFunnelRouter constructs a physically separate http.ServeMux mounting ONLY
// the strict Guest Funnel allowlist (`/s`, `/s/{token}`, `/api/v1/s/{token}/*`,
// `/drop`, `/api/v1/drop/{pin}/*`, and minimal static assets for those two pages).
// It NEVER wraps or delegates to the primary application router.
func NewGuestFunnelRouter(deps GuestRouterDeps) http.Handler {
	maxUpload := deps.MaxUploadBytes
	if maxUpload <= 0 {
		maxUpload = defaultGuestFunnelMaxUploadBytes
	}
	rps := deps.RateLimitRPS
	if rps <= 0 {
		rps = defaultGuestFunnelRateLimitRPS
	}
	burst := deps.RateLimitBurst
	if burst <= 0 {
		burst = int(math.Ceil(rps * 2))
		if burst < 10 {
			burst = 10
		}
	}
	pinRPS := deps.PINRateLimitRPS
	if pinRPS <= 0 {
		pinRPS = defaultGuestFunnelPINLimitRPS
	}
	pinBurst := deps.PINRateLimitBurst
	if pinBurst <= 0 {
		pinBurst = defaultGuestFunnelPINLimitBurst
	}

	urlProvider := func() []string {
		if deps.PublicURLFunc != nil {
			if u := strings.TrimSpace(deps.PublicURLFunc()); u != "" {
				return []string{u}
			}
		}
		if u := strings.TrimSpace(deps.PublicBaseURL); u != "" {
			return []string{u}
		}
		return nil
	}

	shareH := &shareHandler{
		svc:            deps.ShareService,
		fileSvc:        deps.FileService,
		logger:         deps.Logger,
		publicBaseURL:  deps.PublicBaseURL,
		trustedProxies: deps.TrustedProxies,
		reachableURLs:  urlProvider,
		wanMode:        "guest-funnel",
	}
	manifestH := &manifestHandler{
		files:  deps.FileService,
		shares: deps.ShareService,
		signer: deps.PQCSigner,
		logger: deps.Logger,
	}
	// Pass auditLog: nil to the internal dropHandler so guest_router records distinct
	// `guest_funnel_drop` audit entries without duplicate `drop.upload` entries.
	dropH := &dropHandler{
		dropSvc:        deps.DropService,
		shareSvc:       deps.ShareService,
		uploadSvc:      deps.UploadService,
		broker:         deps.EventBroker,
		auditLog:       nil,
		logger:         deps.Logger,
		maxUploadBytes: maxUpload,
		trustedProxies: deps.TrustedProxies,
		publicBaseURL:  deps.PublicBaseURL,
		reachableURLs:  urlProvider,
		wanMode:        "guest-funnel",
	}

	guestLimiter := NewRateLimiter(rps, burst)
	guestLimitMW := guestLimiter.Middleware(deps.TrustedProxies)
	pinLimiter := NewRateLimiter(pinRPS, pinBurst)
	pinLimitMW := pinLimiter.Middleware(deps.TrustedProxies)
	shareH.pwLimiter = pinLimiter

	mux := http.NewServeMux()

	// Catch-all returns uniform 404 Not Found for every unmounted private route
	// (/, /dav/*, /clipboard, /api/v1/auth/*, /api/v1/files/*, /api/v1/mesh/*, /api/v1/system/*, etc.).
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, r, http.StatusNotFound, "not_found", "endpoint not found", "")
	})

	// 1. Minimal static frontend assets strictly required by /s and /drop
	mux.Handle("GET /_next/{path...}", http.HandlerFunc(webui.ServeNextAsset))
	mux.Handle("HEAD /_next/{path...}", http.HandlerFunc(webui.ServeNextAsset))
	mux.Handle("GET /s.txt", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "s.txt") }))
	mux.Handle("GET /drop.txt", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "drop.txt") }))
	mux.Handle("GET /icon.svg", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "icon.svg") }))
	mux.Handle("GET /logo.svg", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "logo.svg") }))
	mux.Handle("GET /apple-touch-icon.png", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webui.ServeAsset(w, r, "apple-touch-icon.png")
	}))
	mux.Handle("GET /icons/{name}", withMuxPathParams(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webui.ServeIcon(w, r, PathParam(r, "name"))
	}), "name"))
	mux.Handle("GET /manifest.webmanifest", http.HandlerFunc(webui.ServeManifest))

	// 2. Public share link pages & API
	mux.Handle("GET /s", http.HandlerFunc(webui.ServeSharePage))
	mux.Handle("GET /s/{token}", http.HandlerFunc(webui.ServeSharePage))
	mux.Handle("GET /api/v1/s/{token}",
		guestLimitMW(withMuxPathParams(http.HandlerFunc(shareH.inspectPublicLink), "token")))
	mux.Handle("GET /api/v1/s/{token}/manifest",
		guestLimitMW(withMuxPathParams(http.HandlerFunc(manifestH.publicLinkManifest), "token")))
	mux.Handle("GET /api/v1/s/{token}/qr",
		guestLimitMW(withMuxPathParams(http.HandlerFunc(dropH.shareLinkQR), "token")))

	downloadHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token := PathParam(r, "token")
		var targetID, targetDetail string
		if deps.ShareService != nil {
			if preview, err := deps.ShareService.InspectPublicLink(r.Context(), token); err == nil && preview != nil {
				targetID = preview.FileName
				targetDetail = preview.FileName
			}
		}

		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		shareH.downloadPublicLink(rec, r)

		if deps.AuditLog != nil && rec.status >= 200 && rec.status < 300 {
			detail := fmt.Sprintf("method=%s status=%d bytes=%d", r.Method, rec.status, rec.bytes)
			if targetDetail != "" {
				detail = targetDetail + " (" + detail + ")"
			}
			_, _ = deps.AuditLog.Record(audit.RecordInput{
				Action:   "guest_funnel_download",
				TargetID: targetID,
				RemoteIP: lan.ClientIPString(r, deps.TrustedProxies),
				Detail:   detail,
			})
		}
	})
	mux.Handle("GET /api/v1/s/{token}/download",
		guestLimitMW(withMuxPathParams(downloadHandler, "token")))
	mux.Handle("POST /api/v1/s/{token}/download",
		guestLimitMW(withMuxPathParams(downloadHandler, "token")))

	// 3. Public Quick-Drop page & PIN-gated guest drop API
	mux.Handle("GET /drop", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webui.ServePage(w, r, "drop")
	}))
	mux.Handle("GET /api/v1/drop/{pin}/info",
		guestLimitMW(pinLimitMW(withMuxPathParams(http.HandlerFunc(dropH.verifyPINInfo), "pin"))))
	mux.Handle("POST /api/v1/drop/{pin}",
		guestLimitMW(pinLimitMW(withMuxPathParams(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			guestUploadByPIN(w, r, dropH, deps.AuditLog, deps.TrustedProxies, maxUpload)
		}), "pin"))))
	mux.Handle("POST /api/v1/drop/{pin}/uploads",
		guestLimitMW(withMuxPathParams(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			guestCreateDropUpload(w, r, dropH, maxUpload)
		}), "pin")))
	mux.Handle("PATCH /api/v1/drop/{pin}/uploads/{uploadId}",
		guestLimitMW(withMuxPathParams(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			guestAppendDropUploadChunk(w, r, dropH, maxUpload)
		}), "pin", "uploadId")))
	mux.Handle("POST /api/v1/drop/{pin}/uploads/{uploadId}/complete",
		guestLimitMW(withMuxPathParams(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			guestAuditedDropCall(w, r, dropH.completeDropUpload, deps.AuditLog, deps.TrustedProxies, "resumable_upload")
		}), "pin", "uploadId")))
	mux.Handle("DELETE /api/v1/drop/{pin}/uploads/{uploadId}",
		guestLimitMW(withMuxPathParams(http.HandlerFunc(dropH.abortDropUpload), "pin", "uploadId")))
	mux.Handle("POST /api/v1/drop/{pin}/text",
		guestLimitMW(pinLimitMW(withMuxPathParams(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			guestAuditedDropCall(w, r, dropH.dropText, deps.AuditLog, deps.TrustedProxies, "text_drop")
		}), "pin"))))

	guardedMux := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hasDotOrBackslashPath(r.URL) {
			writeError(w, r, http.StatusNotFound, "not_found", "endpoint not found", "")
			return
		}
		mux.ServeHTTP(w, r)
	})

	return chain(
		guardedMux,
		RequestIDMiddleware,
		RecoveryMiddleware(deps.Logger),
		SecurityHeadersMiddleware,
		LoggingMiddleware(deps.Logger, deps.TrustedProxies),
	)
}

func hasDotOrBackslashPath(u *url.URL) bool {
	if u == nil {
		return false
	}
	if strings.Contains(u.Path, `\`) {
		return true
	}
	for _, seg := range strings.Split(u.Path, "/") {
		if seg == "." || seg == ".." {
			return true
		}
	}
	if u.RawPath != "" {
		lower := strings.ToLower(u.RawPath)
		if strings.Contains(lower, "%2f") || strings.Contains(lower, "%5c") {
			return true
		}
		for _, seg := range strings.Split(lower, "/") {
			if seg == "." || seg == ".." || seg == "%2e" || seg == "%2e%2e" || seg == ".%2e" || seg == "%2e." {
				return true
			}
		}
	}
	return false
}

func withMuxPathParams(next http.Handler, names ...string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		params := make(map[string]string, len(names))
		for _, n := range names {
			params[n] = r.PathValue(n)
		}
		ctx := context.WithValue(r.Context(), ctxKeyPathParams, params)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// maxSizeReader enforces a strict byte cap on an incoming file stream, returning
// domain.ErrTooLarge immediately if the payload exceeds limit bytes.
type maxSizeReader struct {
	r     io.Reader
	limit int64
	read  int64
}

func (m *maxSizeReader) Read(p []byte) (int, error) {
	if m.read > m.limit {
		return 0, domain.ErrTooLarge
	}
	remain := m.limit - m.read
	if int64(len(p)) > remain+1 {
		p = p[:remain+1]
	}
	n, err := m.r.Read(p)
	m.read += int64(n)
	if m.read > m.limit {
		return 0, domain.ErrTooLarge
	}
	return n, err
}

// guestUploadByPIN handles POST /api/v1/drop/{pin} on the Guest Funnel listener with strict
// FUNNEL_MAX_UPLOAD_BYTES enforcement, rolling idle read deadline, and ML-DSA-87 `guest_funnel_drop` audit logging.
func guestUploadByPIN(
	w http.ResponseWriter,
	r *http.Request,
	h *dropHandler,
	auditLog *audit.Logger,
	trustedProxies []netip.Prefix,
	maxUploadBytes int64,
) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}

	pin := PathParam(r, "pin")
	dropToken := strings.TrimSpace(r.Header.Get(headerDropToken))
	clientIP := lan.ClientIPString(r, trustedProxies)

	var remainingBytes int64
	if dropToken != "" {
		var err error
		remainingBytes, err = h.dropSvc.AuthorizeDropToken(pin, dropToken)
		if err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	} else {
		var err error
		remainingBytes, err = h.dropSvc.AuthorizePIN(clientIP, pin)
		if err != nil {
			if errors.Is(err, service.ErrDropLockedOut) {
				w.Header().Set("Retry-After", "60")
				writeError(w, r, http.StatusTooManyRequests, "pin_locked_out", err.Error(), "pin")
				return
			}
			writeDomainError(w, r, h.logger, err)
			return
		}
	}

	effectiveFileCap := maxUploadBytes
	if remainingBytes > 0 && remainingBytes < effectiveFileCap {
		effectiveFileCap = remainingBytes
	}

	const multipartFrameOverhead int64 = 64 << 10
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)

	bodyCap := effectiveFileCap
	if bodyCap <= math.MaxInt64-multipartFrameOverhead {
		bodyCap += multipartFrameOverhead
	}
	r.Body = http.MaxBytesReader(w, r.Body, bodyCap)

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

	senderName := strings.TrimSpace(r.URL.Query().Get("sender_name"))
	if senderName == "" {
		senderName = strings.TrimSpace(r.Header.Get("X-Drop-Sender-Name"))
	}
	note := strings.TrimSpace(r.URL.Query().Get("note"))
	if note == "" {
		note = strings.TrimSpace(r.Header.Get("X-Drop-Note"))
	}
	subFolder := strings.TrimSpace(r.URL.Query().Get("sub_folder"))

	var (
		file         *domain.File
		snap         *service.DropSession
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
		switch part.FormName() {
		case "sender_name":
			raw, _ := io.ReadAll(io.LimitReader(part, 1024))
			_ = part.Close()
			if v := strings.TrimSpace(string(raw)); v != "" {
				senderName = v
			}
			skippedParts++
		case "note":
			raw, _ := io.ReadAll(io.LimitReader(part, 2048))
			_ = part.Close()
			if v := strings.TrimSpace(string(raw)); v != "" {
				note = v
			}
			skippedParts++
		case "sub_folder", "folder_path":
			raw, _ := io.ReadAll(io.LimitReader(part, 1024))
			_ = part.Close()
			if v := strings.TrimSpace(string(raw)); v != "" {
				subFolder = v
			}
			skippedParts++
		case "file":
			foundFile = true
			cappedPart := &maxSizeReader{r: part, limit: effectiveFileCap}
			file, snap, uploadErr = h.dropSvc.UploadByPINWithMeta(
				r.Context(),
				clientIP,
				pin,
				dropToken,
				part.FileName(),
				part.Header.Get("Content-Type"),
				cappedPart,
				service.DropUploadMeta{
					SenderName: senderName,
					Note:       note,
					SubFolder:  subFolder,
				},
			)
			_ = part.Close()
		default:
			_ = part.Close()
			skippedParts++
		}
		if foundFile {
			break
		}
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
	if auditLog != nil && file != nil {
		_, _ = auditLog.Record(audit.RecordInput{
			ActorID:  file.OwnerID,
			Action:   "guest_funnel_drop",
			TargetID: file.ID,
			RemoteIP: clientIP,
			Detail:   file.Name,
		})
	}
	h.publishDropReceived(file, snap, senderName, note)
	writeJSON(w, http.StatusCreated, file)
}

// guestCreateDropUpload enforces FUNNEL_MAX_UPLOAD_BYTES on POST /api/v1/drop/{pin}/uploads.
func guestCreateDropUpload(w http.ResponseWriter, r *http.Request, h *dropHandler, maxUploadBytes int64) {
	raw, err := io.ReadAll(io.LimitReader(r.Body, (64<<10)+1))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "validation_error", "failed to read upload request body", "body")
		return
	}
	if len(raw) > 64<<10 {
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size", "")
		return
	}
	var probe struct {
		TotalSize int64 `json:"total_size"`
	}
	if err := json.Unmarshal(raw, &probe); err == nil && maxUploadBytes > 0 && probe.TotalSize > maxUploadBytes {
		writeDomainError(w, r, h.logger, domain.ErrTooLarge)
		return
	}
	r.Body = io.NopCloser(bytes.NewReader(raw))
	h.createDropUpload(w, r)
}

// guestAppendDropUploadChunk enforces FUNNEL_MAX_UPLOAD_BYTES + rolling idle deadline on PATCH chunks.
func guestAppendDropUploadChunk(w http.ResponseWriter, r *http.Request, h *dropHandler, maxUploadBytes int64) {
	if maxUploadBytes > 0 {
		offsetRaw := strings.TrimSpace(r.Header.Get("Upload-Offset"))
		if offsetRaw != "" {
			if offset, err := strconv.ParseInt(offsetRaw, 10, 64); err == nil && offset >= 0 {
				if offset > maxUploadBytes {
					writeDomainError(w, r, h.logger, domain.ErrTooLarge)
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes-offset)
			}
		} else {
			r.Body = http.MaxBytesReader(w, r.Body, maxUploadBytes)
		}
	}
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)
	h.appendDropUploadChunk(w, r)
}

type capturingResponseWriter struct {
	http.ResponseWriter
	status int
	body   bytes.Buffer
}

func (c *capturingResponseWriter) WriteHeader(code int) {
	c.status = code
	c.ResponseWriter.WriteHeader(code)
}

func (c *capturingResponseWriter) Write(p []byte) (int, error) {
	if c.body.Len() < 8<<10 {
		rem := (8 << 10) - c.body.Len()
		if len(p) <= rem {
			_, _ = c.body.Write(p)
		} else {
			_, _ = c.body.Write(p[:rem])
		}
	}
	return c.ResponseWriter.Write(p)
}

func (c *capturingResponseWriter) Unwrap() http.ResponseWriter {
	return c.ResponseWriter
}

func guestAuditedDropCall(
	w http.ResponseWriter,
	r *http.Request,
	fn func(http.ResponseWriter, *http.Request),
	auditLog *audit.Logger,
	trustedProxies []netip.Prefix,
	kind string,
) {
	capW := &capturingResponseWriter{ResponseWriter: w, status: http.StatusOK}
	fn(capW, r)
	if auditLog == nil || capW.status < 200 || capW.status >= 300 {
		return
	}
	var created struct {
		ID      string `json:"id"`
		OwnerID string `json:"owner_id"`
		Name    string `json:"name"`
	}
	_ = json.Unmarshal(capW.body.Bytes(), &created)
	detail := created.Name
	if detail == "" {
		detail = kind
	}
	_, _ = auditLog.Record(audit.RecordInput{
		ActorID:  created.OwnerID,
		Action:   "guest_funnel_drop",
		TargetID: created.ID,
		RemoteIP: lan.ClientIPString(r, trustedProxies),
		Detail:   detail,
	})
}
