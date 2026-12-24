package httpapi

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"math"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/audit"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/qr"
	"go-share/internal/service"
	"go-share/internal/wan"
)

const headerDropToken = "X-GoShare-Drop-Token"

type guestDropUploadMeta struct {
	sessionID     string
	reservationID string
	ownerID       string
	senderName    string
	note          string
	fileName      string
	expiresAt     time.Time
}

type dropReceivedFileDTO struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	Filename   string    `json:"filename"`
	Size       int64     `json:"size"`
	SizeBytes  int64     `json:"size_bytes"`
	SenderName string    `json:"sender_name,omitempty"`
	Note       string    `json:"note,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type dropHandler struct {
	dropSvc        *service.DropService
	shareSvc       *service.ShareService
	uploadSvc      service.UploadSessionService
	broker         *events.Broker
	auditLog       *audit.Logger
	logger         *slog.Logger
	maxUploadBytes int64
	trustedProxies []netip.Prefix
	publicBaseURL  string
	reachableURLs  func() []string
	wanMode        string
	guestFunnel    *wan.GuestFunnelController

	mu           sync.Mutex
	guestUploads map[string]guestDropUploadMeta // uploadID -> drop session binding
}

func (h *dropHandler) sweepStaleGuestUploads(now time.Time) {
	var stale []guestDropUploadMeta
	h.mu.Lock()
	for upID, meta := range h.guestUploads {
		if !meta.expiresAt.IsZero() && !now.Before(meta.expiresAt) {
			stale = append(stale, meta)
			delete(h.guestUploads, upID)
		}
	}
	h.mu.Unlock()
	if h.dropSvc != nil {
		for _, meta := range stale {
			if meta.reservationID != "" {
				h.dropSvc.ReleaseDropUpload(meta.sessionID, meta.reservationID)
			}
		}
	}
}

func (h *dropHandler) removeGuestUploadsForSession(sessionID string) {
	h.mu.Lock()
	for upID, meta := range h.guestUploads {
		if meta.sessionID == sessionID {
			delete(h.guestUploads, upID)
		}
	}
	h.mu.Unlock()
}

func toDropReceivedDTOs(in []service.DropReceivedFile) []dropReceivedFileDTO {
	out := make([]dropReceivedFileDTO, 0, len(in))
	for _, f := range in {
		out = append(out, dropReceivedFileDTO{
			ID:         f.ID,
			Name:       f.Name,
			Filename:   f.Name,
			Size:       f.Size,
			SizeBytes:  f.Size,
			SenderName: f.SenderName,
			Note:       f.Note,
			CreatedAt:  f.CreatedAt,
		})
	}
	return out
}

func (h *dropHandler) publishDropReceived(file *domain.File, snap *service.DropSession, senderName, note string) {
	if h.broker == nil || file == nil {
		return
	}
	data := map[string]any{
		"file_id":     file.ID,
		"name":        file.Name,
		"file_name":   file.Name,
		"filename":    file.Name,
		"size":        file.Size,
		"size_bytes":  file.Size,
		"folder_path": file.FolderPath,
		"sender_name": senderName,
		"note":        note,
	}
	if snap != nil {
		data["session_id"] = snap.ID
		rem := snap.MaxFiles - snap.Uploaded
		if rem < 0 {
			rem = 0
		}
		data["remaining_files"] = rem
	}
	h.broker.Publish(events.Event{
		Type:   events.TypeDropReceived,
		UserID: file.OwnerID,
		Data:   data,
	})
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
	baseURL, scope := effectiveShareBaseAndScope(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies, h.wanMode, h.guestFunnel)
	dropURL := baseURL + "/drop?pin=" + sess.PIN
	qrSVG := ""
	if sym, qErr := qr.Encode(dropURL, qr.Medium); qErr == nil {
		qrSVG = sym.RenderSVG(6, 3)
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":             sess.ID,
		"owner_id":       sess.OwnerID,
		"pin":            sess.PIN,
		"description":    sess.Description,
		"folder_path":    sess.FolderPath,
		"max_files":      sess.MaxFiles,
		"uploaded":       sess.Uploaded,
		"max_bytes":      sess.MaxBytes,
		"used_bytes":     sess.UsedBytes,
		"received_files": toDropReceivedDTOs(sess.ReceivedFiles),
		"expires_at":     sess.ExpiresAt,
		"created_at":     sess.CreatedAt,
		"drop_url":       dropURL,
		"qr_svg":         qrSVG,
		"scope":          scope,
	})
}

func (h *dropHandler) listSessions(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	items, err := h.dropSvc.ListByOwner(r.Context(), ownerID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	baseURL, scope := effectiveShareBaseAndScope(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies, h.wanMode, h.guestFunnel)
	enriched := make([]map[string]any, 0, len(items))
	for _, s := range items {
		dropURL := baseURL + "/drop"
		if pin, ok := h.dropSvc.SessionPIN(ownerID, s.ID); ok && pin != "" {
			dropURL = baseURL + "/drop?pin=" + pin
		}
		enriched = append(enriched, map[string]any{
			"id":             s.ID,
			"owner_id":       s.OwnerID,
			"description":    s.Description,
			"folder_path":    s.FolderPath,
			"max_files":      s.MaxFiles,
			"uploaded":       s.Uploaded,
			"max_bytes":      s.MaxBytes,
			"used_bytes":     s.UsedBytes,
			"received_files": toDropReceivedDTOs(s.ReceivedFiles),
			"expires_at":     s.ExpiresAt,
			"created_at":     s.CreatedAt,
			"drop_url":       dropURL,
			"scope":          scope,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": enriched})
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
	h.removeGuestUploadsForSession(id)
	w.WriteHeader(http.StatusNoContent)
}

// verifyPINInfo serves GET /api/v1/drop/{pin}/info (5/min/IP, Cache-Control: no-store),
// verifying the 6-digit PIN and returning session metadata plus a scoped X-GoShare-Drop-Token.
func (h *dropHandler) verifyPINInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}
	pin := PathParam(r, "pin")
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	res, err := h.dropSvc.VerifyPIN(clientIP, pin)
	if err != nil {
		if errors.Is(err, service.ErrDropLockedOut) {
			w.Header().Set("Retry-After", "60")
			writeError(w, r, http.StatusTooManyRequests, "pin_locked_out", err.Error(), "pin")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *dropHandler) uploadByPIN(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}

	// Pre-flight PIN / DropToken, lockout, expiry, file-count, and remaining byte budget validation
	// BEFORE touching r.Body so unauthenticated callers without a valid PIN cannot spill
	// gigabytes to disk or hold connections open.
	pin := PathParam(r, "pin")
	dropToken := strings.TrimSpace(r.Header.Get(headerDropToken))
	clientIP := lan.ClientIPString(r, h.trustedProxies)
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
			file, snap, uploadErr = h.dropSvc.UploadByPINWithMeta(
				r.Context(),
				clientIP,
				pin,
				dropToken,
				part.FileName(),
				part.Header.Get("Content-Type"),
				part,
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
	if h.auditLog != nil && file != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  file.OwnerID,
			Action:   "drop.upload",
			TargetID: file.ID,
			RemoteIP: clientIP,
			Detail:   file.Name,
		})
	}
	h.publishDropReceived(file, snap, senderName, note)
	writeJSON(w, http.StatusCreated, file)
}

// createDropUpload serves POST /api/v1/drop/{pin}/uploads authorized strictly by X-GoShare-Drop-Token.
func (h *dropHandler) createDropUpload(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil || h.uploadSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "resumable quick-drop uploads are not configured", "")
		return
	}
	h.sweepStaleGuestUploads(time.Now().UTC())

	pin := PathParam(r, "pin")
	dropToken := strings.TrimSpace(r.Header.Get(headerDropToken))
	if _, err := h.dropSvc.ValidateDropToken(pin, dropToken); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	var in struct {
		FileName    string `json:"file_name"`
		Filename    string `json:"filename"`
		ContentType string `json:"content_type"`
		TotalSize   int64  `json:"total_size"`
		SenderName  string `json:"sender_name,omitempty"`
		Note        string `json:"note,omitempty"`
		SubFolder   string `json:"sub_folder,omitempty"`
		FolderPath  string `json:"folder_path,omitempty"`
	}
	if err := decodeJSON(r, &in, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	fileName := strings.TrimSpace(in.FileName)
	if fileName == "" {
		fileName = strings.TrimSpace(in.Filename)
	}
	if in.TotalSize < 0 {
		writeError(w, r, http.StatusBadRequest, "validation_error", "total_size must be non-negative", "total_size")
		return
	}

	// Atomically reserve +1 file slot and TotalSize bytes under DropService.mu before creating staging session.
	sess, resID, err := h.dropSvc.ReserveDropUpload(pin, dropToken, in.TotalSize, 0)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	reserved := true
	defer func() {
		if reserved {
			h.dropSvc.ReleaseDropUpload(sess.ID, resID)
		}
	}()

	folderPath := sess.FolderPath
	sub := strings.TrimSpace(in.SubFolder)
	if sub == "" {
		sub = strings.TrimSpace(in.FolderPath)
	}
	if sub != "" {
		cleanSub, sErr := domain.SanitizeFolderPath(sub)
		if sErr != nil {
			writeDomainError(w, r, h.logger, sErr)
			return
		}
		if cleanSub != "" {
			if folderPath != "" {
				combined, cErr := domain.SanitizeFolderPath(folderPath + "/" + cleanSub)
				if cErr != nil {
					writeDomainError(w, r, h.logger, cErr)
					return
				}
				folderPath = combined
			} else {
				folderPath = cleanSub
			}
		}
	}

	desc := sess.Description
	if desc == "" {
		desc = "Uploaded via LAN Quick-Drop"
	}
	if s := strings.TrimSpace(in.SenderName); s != "" {
		desc += " | From: " + s
	}
	if n := strings.TrimSpace(in.Note); n != "" {
		desc += " | Note: " + n
	}

	upSess, err := h.uploadSvc.Create(r.Context(), sess.OwnerID, service.CreateUploadRequest{
		FileName:    fileName,
		FolderPath:  folderPath,
		ContentType: in.ContentType,
		Description: desc,
		TotalSize:   in.TotalSize,
	})
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	metaExp := sess.ExpiresAt
	if !upSess.ExpiresAt.IsZero() && (metaExp.IsZero() || upSess.ExpiresAt.Before(metaExp)) {
		metaExp = upSess.ExpiresAt
	}

	h.mu.Lock()
	if h.guestUploads == nil {
		h.guestUploads = make(map[string]guestDropUploadMeta)
	}
	h.guestUploads[upSess.ID] = guestDropUploadMeta{
		sessionID:     sess.ID,
		reservationID: resID,
		ownerID:       sess.OwnerID,
		senderName:    strings.TrimSpace(in.SenderName),
		note:          strings.TrimSpace(in.Note),
		fileName:      upSess.FileName,
		expiresAt:     metaExp,
	}
	h.mu.Unlock()
	reserved = false

	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeDropUploading,
			UserID: sess.OwnerID,
			Data: map[string]any{
				"session_id":  sess.ID,
				"upload_id":   upSess.ID,
				"filename":    upSess.FileName,
				"offset":      upSess.Offset,
				"total_size":  upSess.TotalSize,
				"sender_name": strings.TrimSpace(in.SenderName),
			},
		})
	}

	w.Header().Set("Location", "/api/v1/drop/"+pin+"/uploads/"+upSess.ID)
	w.Header().Set("Upload-Offset", strconv.FormatInt(upSess.Offset, 10))
	w.Header().Set("Upload-Length", strconv.FormatInt(upSess.TotalSize, 10))
	writeJSON(w, http.StatusCreated, upSess)
}

// appendDropUploadChunk serves PATCH /api/v1/drop/{pin}/uploads/{uploadId} with rolling idle deadline.
func (h *dropHandler) appendDropUploadChunk(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil || h.uploadSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "resumable quick-drop uploads are not configured", "")
		return
	}
	h.sweepStaleGuestUploads(time.Now().UTC())

	pin := PathParam(r, "pin")
	dropToken := strings.TrimSpace(r.Header.Get(headerDropToken))
	uploadID := PathParam(r, "uploadId")
	if !domain.IsValidUUID(uploadID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid upload session id", "uploadId")
		return
	}
	h.mu.Lock()
	meta, ok := h.guestUploads[uploadID]
	h.mu.Unlock()
	if !ok {
		writeError(w, r, http.StatusNotFound, "not_found", "drop upload session not found", "uploadId")
		return
	}
	sess, err := h.dropSvc.ValidateReservedUpload(pin, dropToken, meta.sessionID, meta.reservationID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.mu.Lock()
			delete(h.guestUploads, uploadID)
			h.mu.Unlock()
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if meta.sessionID != sess.ID || meta.ownerID != sess.OwnerID {
		writeError(w, r, http.StatusNotFound, "not_found", "drop upload session not found", "uploadId")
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

	upSess, err := h.uploadSvc.AppendChunk(r.Context(), sess.OwnerID, uploadID, offset, r.Body)
	if err != nil {
		var mismatch *service.OffsetMismatchError
		if errors.As(err, &mismatch) {
			w.Header().Set("Upload-Offset", strconv.FormatInt(mismatch.Expected, 10))
			writeError(w, r, http.StatusConflict, "offset_mismatch", mismatch.Error(), "Upload-Offset")
			return
		}
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrExpired) {
			h.mu.Lock()
			delete(h.guestUploads, uploadID)
			h.mu.Unlock()
			h.dropSvc.ReleaseDropUpload(meta.sessionID, meta.reservationID)
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeDropUploading,
			UserID: sess.OwnerID,
			Data: map[string]any{
				"session_id":  sess.ID,
				"upload_id":   upSess.ID,
				"filename":    upSess.FileName,
				"offset":      upSess.Offset,
				"total_size":  upSess.TotalSize,
				"sender_name": meta.senderName,
			},
		})
	}
	w.Header().Set("Upload-Offset", strconv.FormatInt(upSess.Offset, 10))
	w.Header().Set("Upload-Length", strconv.FormatInt(upSess.TotalSize, 10))
	writeJSON(w, http.StatusOK, upSess)
}

// completeDropUpload serves POST /api/v1/drop/{pin}/uploads/{uploadId}/complete.
func (h *dropHandler) completeDropUpload(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil || h.uploadSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "resumable quick-drop uploads are not configured", "")
		return
	}
	h.sweepStaleGuestUploads(time.Now().UTC())

	pin := PathParam(r, "pin")
	dropToken := strings.TrimSpace(r.Header.Get(headerDropToken))
	uploadID := PathParam(r, "uploadId")
	if !domain.IsValidUUID(uploadID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid upload session id", "uploadId")
		return
	}
	h.mu.Lock()
	meta, ok := h.guestUploads[uploadID]
	h.mu.Unlock()
	if !ok {
		writeError(w, r, http.StatusNotFound, "not_found", "drop upload session not found", "uploadId")
		return
	}
	sess, err := h.dropSvc.ValidateReservedUpload(pin, dropToken, meta.sessionID, meta.reservationID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			h.mu.Lock()
			delete(h.guestUploads, uploadID)
			h.mu.Unlock()
			_ = h.uploadSvc.Abort(context.Background(), meta.ownerID, uploadID)
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if meta.sessionID != sess.ID || meta.ownerID != sess.OwnerID {
		writeError(w, r, http.StatusNotFound, "not_found", "drop upload session not found", "uploadId")
		return
	}

	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	file, err := h.uploadSvc.Complete(r.Context(), sess.OwnerID, uploadID, "")
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrExpired) {
			h.mu.Lock()
			delete(h.guestUploads, uploadID)
			h.mu.Unlock()
			h.dropSvc.ReleaseDropUpload(meta.sessionID, meta.reservationID)
		}
		writeDomainError(w, r, h.logger, err)
		return
	}

	h.mu.Lock()
	delete(h.guestUploads, uploadID)
	h.mu.Unlock()

	snap, commitErr := h.dropSvc.CommitReservedDropUpload(sess.ID, meta.reservationID, file, meta.senderName, meta.note)
	if commitErr != nil {
		writeDomainError(w, r, h.logger, commitErr)
		return
	}
	if h.auditLog != nil && file != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  file.OwnerID,
			Action:   "drop.upload",
			TargetID: file.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   file.Name,
		})
	}
	h.publishDropReceived(file, snap, meta.senderName, meta.note)
	writeJSON(w, http.StatusCreated, file)
}

// abortDropUpload serves DELETE /api/v1/drop/{pin}/uploads/{uploadId}, aborting staged chunks
// and immediately releasing the in-flight drop session quota reservation.
func (h *dropHandler) abortDropUpload(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil || h.uploadSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "resumable quick-drop uploads are not configured", "")
		return
	}
	h.sweepStaleGuestUploads(time.Now().UTC())

	pin := PathParam(r, "pin")
	dropToken := strings.TrimSpace(r.Header.Get(headerDropToken))
	uploadID := PathParam(r, "uploadId")
	if !domain.IsValidUUID(uploadID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid upload session id", "uploadId")
		return
	}
	h.mu.Lock()
	meta, ok := h.guestUploads[uploadID]
	h.mu.Unlock()
	if !ok {
		writeError(w, r, http.StatusNotFound, "not_found", "drop upload session not found", "uploadId")
		return
	}
	sess, err := h.dropSvc.ValidateReservedUpload(pin, dropToken, meta.sessionID, meta.reservationID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if meta.sessionID != sess.ID || meta.ownerID != sess.OwnerID {
		writeError(w, r, http.StatusNotFound, "not_found", "drop upload session not found", "uploadId")
		return
	}

	h.mu.Lock()
	delete(h.guestUploads, uploadID)
	h.mu.Unlock()
	h.dropSvc.ReleaseDropUpload(meta.sessionID, meta.reservationID)
	_ = h.uploadSvc.Abort(r.Context(), meta.ownerID, uploadID)
	w.WriteHeader(http.StatusNoContent)
}

// dropText serves POST /api/v1/drop/{pin}/text for guest text/link drops.
func (h *dropHandler) dropText(w http.ResponseWriter, r *http.Request) {
	if h.dropSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "quick_drop_unavailable", "quick-drop service is not configured", "")
		return
	}
	pin := PathParam(r, "pin")
	dropToken := strings.TrimSpace(r.Header.Get(headerDropToken))
	clientIP := lan.ClientIPString(r, h.trustedProxies)

	var in struct {
		Text       string `json:"text"`
		SenderName string `json:"sender_name,omitempty"`
	}
	if err := decodeJSON(r, &in, service.MaxDropTextBytes+(16<<10)); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	file, snap, err := h.dropSvc.DropText(r.Context(), clientIP, pin, dropToken, in.SenderName, in.Text)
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
			Action:   "drop.text",
			TargetID: file.ID,
			RemoteIP: clientIP,
			Detail:   file.Name,
		})
	}
	h.publishDropReceived(file, snap, in.SenderName, "")
	writeJSON(w, http.StatusCreated, file)
}

// shareLinkQR serves GET /api/v1/s/{token}/qr returning a crisp SVG QR code for the share URL.
func (h *dropHandler) shareLinkQR(w http.ResponseWriter, r *http.Request) {
	token := PathParam(r, "token")
	if _, err := h.shareSvc.InspectPublicLink(r.Context(), token); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	baseURL, _ := effectiveShareBaseAndScope(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies, h.wanMode, h.guestFunnel)
	shareURL := baseURL + "/s/" + token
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
	reqHost := ""
	if r != nil {
		reqHost = strings.TrimSpace(r.Host)
	}
	if !isSafeRequestHost(reqHost) {
		reqHost = ""
	}

	pubURL, pubHost, pubOK := parseValidPublicBaseURL(publicBaseURL)
	if reqHost != "" && !isTrustedRequestHost(r, reqHost, reachableURLs, pubHost, pubOK, trustedProxies) {
		reqHost = ""
	}

	if pubOK {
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
	if reqHost != "" && (isTrustedProxyPeer(r, trustedProxies) || isOwnReachableHost(reqHost, reachableURLs) || isLoopbackOrLocalhostHost(reqHost)) {
		return scheme + "://" + reqHost
	}
	for _, raw := range reachableURLs {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if parsed, err := url.Parse(u); err == nil && parsed != nil && parsed.Host != "" {
			return u
		}
	}
	return scheme + "://localhost"
}

// isTrustedRequestHost validates r.Host against configured PUBLIC_BASE_URL, known server
// reachableURLs (IPs, mDNS .local, overlay FQDNs), or an explicitly configured reverse proxy,
// preventing Host-header spoofing on minted QR codes, handoff links, and share URLs (F-11).
func isTrustedRequestHost(r *http.Request, reqHost string, reachableURLs []string, pubHost string, pubOK bool, trustedProxies []netip.Prefix) bool {
	if isTrustedProxyPeer(r, trustedProxies) {
		return true
	}
	if pubOK && strings.EqualFold(extractHostOnly(reqHost), pubHost) {
		return true
	}
	if isOwnReachableHost(reqHost, reachableURLs) {
		return true
	}
	if !hasMobileResolvableReachableURL(reachableURLs) && isLoopbackOrLocalhostHost(reqHost) {
		return true
	}
	return false
}

func hasMobileResolvableReachableURL(reachableURLs []string) bool {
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
			return true
		}
	}
	return false
}

func isLoopbackOrLocalhostHost(hostport string) bool {
	h := extractHostOnly(hostport)
	if h == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(h); err == nil {
		return addr.Unmap().IsLoopback()
	}
	return false
}

// isOwnReachableHost reports whether hostport matches one of the server's own live reachableURLs
// (by exact hostname/IP and port).
func isOwnReachableHost(hostport string, reachableURLs []string) bool {
	reqHost := extractHostOnly(hostport)
	if reqHost == "" {
		return false
	}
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
