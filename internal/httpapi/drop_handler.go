package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"net/netip"

	"go-share/internal/domain"
	"go-share/internal/audit"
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
	writeJSON(w, http.StatusCreated, sess)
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
	if h.maxUploadBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxUploadBytes)
	}
	if err := r.ParseMultipartForm(16 << 20); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeDomainError(w, r, h.logger, err)
			return
		}
		writeError(w, r, http.StatusBadRequest, "invalid_multipart", "failed to parse multipart/form-data upload", "file")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	src, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "validation_error", "missing file field in multipart form", "file")
		return
	}
	defer src.Close()

	pin := PathParam(r, "pin")
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	file, err := h.dropSvc.UploadByPIN(r.Context(), clientIP, pin, header.Filename, header.Header.Get("Content-Type"), src)
	if err != nil {
		if errors.Is(err, service.ErrDropLockedOut) {
			w.Header().Set("Retry-After", "60")
			writeError(w, r, http.StatusTooManyRequests, "pin_locked_out", err.Error(), "pin")
			return
		}
		writeDomainError(w, r, h.logger, err)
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
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	host := r.Host
	if host == "" {
		host = "localhost"
	}
	shareURL := scheme + "://" + host + "/s/" + token
	sym, err := qr.Encode(shareURL, qr.Medium)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "qr_error", "failed to generate QR code", "")
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=300")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sym.RenderSVG(8, 4)))
}
