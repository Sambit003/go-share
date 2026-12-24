package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go-share/internal/domain"
	"go-share/internal/service"
)

type uploadHandler struct {
	svc    service.UploadSessionService
	logger *slog.Logger
}

func (h *uploadHandler) create(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "resumable_uploads_unavailable", "resumable upload service is not configured", "")
		return
	}
	var req service.CreateUploadRequest
	if err := decodeJSON(r, &req, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	sess, err := h.svc.Create(r.Context(), UserIDFromContext(r.Context()), req)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.Header().Set("Location", "/api/v1/uploads/"+sess.ID)
	w.Header().Set("Upload-Offset", strconv.FormatInt(sess.Offset, 10))
	w.Header().Set("Upload-Length", strconv.FormatInt(sess.TotalSize, 10))
	writeJSON(w, http.StatusCreated, sess)
}

func (h *uploadHandler) status(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "resumable_uploads_unavailable", "resumable upload service is not configured", "")
		return
	}
	id := PathParam(r, "id")
	if !domain.IsValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid upload session id", "id")
		return
	}
	sess, err := h.svc.Status(r.Context(), UserIDFromContext(r.Context()), id)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Upload-Offset", strconv.FormatInt(sess.Offset, 10))
	w.Header().Set("Upload-Length", strconv.FormatInt(sess.TotalSize, 10))
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	writeJSON(w, http.StatusOK, sess)
}

func (h *uploadHandler) appendChunk(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "resumable_uploads_unavailable", "resumable upload service is not configured", "")
		return
	}
	id := PathParam(r, "id")
	if !domain.IsValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid upload session id", "id")
		return
	}
	offsetRaw := strings.TrimSpace(r.Header.Get("Upload-Offset"))
	if offsetRaw == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "Upload-Offset header is required", "Upload-Offset")
		return
	}
	offset, err := strconv.ParseInt(offsetRaw, 10, 64)
	if err != nil || offset < 0 {
		writeError(w, r, http.StatusBadRequest, "validation_error", "Upload-Offset must be a non-negative integer", "Upload-Offset")
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)
	sess, err := h.svc.AppendChunk(r.Context(), UserIDFromContext(r.Context()), id, offset, r.Body)
	if err != nil {
		var mismatch *service.OffsetMismatchError
		if errors.As(err, &mismatch) {
			w.Header().Set("Upload-Offset", strconv.FormatInt(mismatch.Expected, 10))
			writeError(w, r, http.StatusConflict, "offset_mismatch", mismatch.Error(), "Upload-Offset")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}

	w.Header().Set("Upload-Offset", strconv.FormatInt(sess.Offset, 10))
	w.Header().Set("Upload-Length", strconv.FormatInt(sess.TotalSize, 10))
	writeJSON(w, http.StatusOK, sess)
}

func (h *uploadHandler) complete(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "resumable_uploads_unavailable", "resumable upload service is not configured", "")
		return
	}
	id := PathParam(r, "id")
	if !domain.IsValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid upload session id", "id")
		return
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	passphrase := r.Header.Get("X-File-Passphrase")
	file, err := h.svc.Complete(r.Context(), UserIDFromContext(r.Context()), id, passphrase)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, file)
}

func (h *uploadHandler) abort(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "resumable_uploads_unavailable", "resumable upload service is not configured", "")
		return
	}
	id := PathParam(r, "id")
	if !domain.IsValidUUID(id) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid upload session id", "id")
		return
	}
	if err := h.svc.Abort(r.Context(), UserIDFromContext(r.Context()), id); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
