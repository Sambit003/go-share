package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/qr"
	"go-share/internal/rooms"
)

type roomHandler struct {
	manager        *rooms.Manager
	tokens         *auth.TokenManager
	publicBaseURL  string
	reachableURLs  func() []string
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

func (h *roomHandler) optionalUserID(r *http.Request) string {
	if h.tokens == nil {
		return ""
	}
	hdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if hdr == "" {
		return ""
	}
	parts := strings.SplitN(hdr, " ", 2)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}
	claims, err := h.tokens.Verify(strings.TrimSpace(parts[1]), auth.TokenTypeAccess)
	if err != nil {
		return ""
	}
	return claims.Subject
}

func (h *roomHandler) roomResponse(r *http.Request, snap rooms.RoomSnapshot) map[string]any {
	shareURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies) + "/room/" + snap.Code
	return map[string]any{
		"code":             snap.Code,
		"name":             snap.Name,
		"allow_guest_post": snap.AllowGuestPost,
		"has_passphrase":   snap.HasPassphrase,
		"participants":     snap.Participants,
		"item_count":       snap.ItemCount,
		"created_at":       snap.CreatedAt,
		"expires_at":       snap.ExpiresAt,
		"items":            snap.Items,
		"share_url":        shareURL,
		"qr_url":           "/api/v1/rooms/" + snap.Code + "/qr",
	}
}

func roomTokenFromRequest(r *http.Request) string {
	if tok := strings.TrimSpace(r.Header.Get("X-Room-Token")); tok != "" {
		return tok
	}
	return strings.TrimSpace(r.URL.Query().Get("rt"))
}

func (h *roomHandler) requireRoomAccess(w http.ResponseWriter, r *http.Request, code string) bool {
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	ok, err := h.manager.AuthorizeAccessFromIP(code, h.optionalUserID(r), r.Header.Get("X-Room-Passphrase"), roomTokenFromRequest(r), clientIP)
	if err != nil {
		h.writeRoomError(w, r, err)
		return false
	}
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "room_passphrase_required", "room passphrase is required", "passphrase")
		return false
	}
	return true
}

func (h *roomHandler) writeRoomError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, rooms.ErrRoomNotFound), errors.Is(err, rooms.ErrItemNotFound):
		writeError(w, r, http.StatusNotFound, "room_not_found", err.Error(), "")
	case errors.Is(err, rooms.ErrRoomClosed):
		writeError(w, r, http.StatusGone, "room_closed", err.Error(), "")
	case errors.Is(err, rooms.ErrGuestPostDisabled):
		writeError(w, r, http.StatusForbidden, "guest_post_disabled", err.Error(), "")
	case errors.Is(err, rooms.ErrPassphraseRequired), errors.Is(err, rooms.ErrInvalidPassphrase):
		writeError(w, r, http.StatusUnauthorized, "invalid_room_passphrase", err.Error(), "passphrase")
	case errors.Is(err, rooms.ErrRoomStorageFull):
		writeError(w, r, http.StatusInsufficientStorage, "room_storage_full", err.Error(), "")
	case errors.Is(err, rooms.ErrRoomLockedOut):
		w.Header().Set("Retry-After", "60")
		writeError(w, r, http.StatusTooManyRequests, "room_locked_out", err.Error(), "passphrase")
	case errors.Is(err, rooms.ErrRoomLimitReached), errors.Is(err, rooms.ErrSubscriberLimitReached):
		writeError(w, r, http.StatusTooManyRequests, "room_limit_reached", err.Error(), "")
	default:
		writeDomainError(w, r, h.logger, err)
	}
}

// createRoom serves POST /api/v1/rooms (Bearer).
func (h *roomHandler) createRoom(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	var in struct {
		Name           string `json:"name,omitempty"`
		TTLSeconds     int64  `json:"ttl_seconds,omitempty"`
		AllowGuestPost *bool  `json:"allow_guest_post,omitempty"`
		Passphrase     string `json:"passphrase,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 16<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}
	allowGuests := true
	if in.AllowGuestPost != nil {
		allowGuests = *in.AllowGuestPost
	}
	ownerID := UserIDFromContext(r.Context())
	snap, err := h.manager.CreateRoomWithPassphrase(ownerID, in.Name, time.Duration(in.TTLSeconds)*time.Second, allowGuests, in.Passphrase)
	if err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "room.create",
			TargetID: snap.Code,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   snap.Name,
		})
	}
	writeJSON(w, http.StatusCreated, h.roomResponse(r, snap))
}

// listRooms serves GET /api/v1/rooms (Bearer).
func (h *roomHandler) listRooms(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	snaps := h.manager.ListByOwner(UserIDFromContext(r.Context()))
	items := make([]map[string]any, 0, len(snaps))
	for _, s := range snaps {
		items = append(items, h.roomResponse(r, s))
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

// closeRoom serves DELETE /api/v1/rooms/{code} (Bearer).
func (h *roomHandler) closeRoom(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	code := PathParam(r, "code")
	ownerID := UserIDFromContext(r.Context())
	if err := h.manager.CloseRoom(ownerID, code); err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "room.close",
			TargetID: rooms.NormalizeCode(code),
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// getRoom serves GET /api/v1/rooms/{code} (public with room code; hides items if passphrase-locked).
func (h *roomHandler) getRoom(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	code := PathParam(r, "code")
	snap, err := h.manager.GetRoom(code)
	if err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	callerID := h.optionalUserID(r)
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	authorized, authErr := h.manager.AuthorizeAccessFromIP(code, callerID, r.Header.Get("X-Room-Passphrase"), roomTokenFromRequest(r), clientIP)
	if authErr != nil {
		h.writeRoomError(w, r, authErr)
		return
	}
	if !authorized {
		snap.Items = nil
	}
	resp := h.roomResponse(r, snap)
	resp["is_host"] = callerID != "" && callerID == snap.OwnerID
	resp["locked"] = !authorized
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, resp)
}

// unlockRoom serves POST /api/v1/rooms/{code}/unlock verifying the room passphrase and returning an opaque session token.
func (h *roomHandler) unlockRoom(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	var in struct {
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(r, &in, 8<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	snap, tok, err := h.manager.UnlockRoomFromIP(PathParam(r, "code"), in.Passphrase, clientIP)
	if err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	roomResp := h.roomResponse(r, snap)
	callerID := h.optionalUserID(r)
	roomResp["is_host"] = callerID != "" && callerID == snap.OwnerID
	roomResp["locked"] = false
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"room":       roomResp,
		"room_token": tok,
	})
}

// roomQR serves GET /api/v1/rooms/{code}/qr returning a crisp SVG QR code for the LAN room URL.
func (h *roomHandler) roomQR(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	snap, err := h.manager.GetRoom(PathParam(r, "code"))
	if err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	roomURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies) + "/room/" + snap.Code
	sym, err := qr.Encode(roomURL, qr.Medium)
	if err != nil {
		writeError(w, r, http.StatusInternalServerError, "qr_error", "failed to generate room QR code", "")
		return
	}
	w.Header().Set("Content-Type", "image/svg+xml; charset=utf-8")
	w.Header().Set("Cache-Control", "private, max-age=60")
	w.Header().Set("Vary", "Host")
	w.Header().Set("X-Room-URL", roomURL)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(sym.RenderSVG(8, 4)))
}

// streamRoom serves GET /api/v1/rooms/{code}/events as a live SSE stream for all participants.
func (h *roomHandler) streamRoom(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	code := PathParam(r, "code")
	if !h.requireRoomAccess(w, r, code) {
		return
	}
	ch, cancel, err := h.manager.Subscribe(code)
	if err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	defer cancel()

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, r, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported", "")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"code\":%q}\n\n", rooms.NormalizeCode(code))
	flusher.Flush()

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			payload, err := json.Marshal(ev.Data)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, payload)
			flusher.Flush()
		}
	}
}

// postMessage serves POST /api/v1/rooms/{code}/messages.
func (h *roomHandler) postMessage(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	code := PathParam(r, "code")
	if !h.requireRoomAccess(w, r, code) {
		return
	}
	var in struct {
		Text     string `json:"text,omitempty"`
		URL      string `json:"url,omitempty"`
		Author   string `json:"author,omitempty"`
		Language string `json:"language,omitempty"`
	}
	if err := decodeJSON(r, &in, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	cleanURL := strings.TrimSpace(in.URL)
	cleanText := strings.TrimSpace(in.Text)
	if cleanURL == "" && (strings.HasPrefix(cleanText, "http://") || strings.HasPrefix(cleanText, "https://")) && !strings.ContainsAny(cleanText, " \t\r\n") {
		cleanURL = cleanText
	}
	if cleanURL != "" {
		parsed, err := url.Parse(cleanURL)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
			writeError(w, r, http.StatusBadRequest, "validation_error", "url must be a valid http:// or https:// URL", "url")
			return
		}
	}
	item, err := h.manager.PostMessageWithLanguage(code, h.optionalUserID(r), in.Author, cleanText, cleanURL, in.Language)
	if err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, item)
}

// postFile serves POST /api/v1/rooms/{code}/files (multipart/form-data streaming upload).
func (h *roomHandler) postFile(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	code := PathParam(r, "code")
	if !h.requireRoomAccess(w, r, code) {
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)
	r.Body = http.MaxBytesReader(w, r.Body, rooms.MaxRoomFileBytes+(2<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "validation_error", "expected multipart/form-data upload", "")
		return
	}
	author := strings.TrimSpace(r.URL.Query().Get("author"))
	var (
		created *rooms.RoomItem
		postErr error
	)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "validation_error", "invalid multipart upload", "")
			return
		}
		if part.FormName() == "author" {
			raw, _ := io.ReadAll(io.LimitReader(part, 128))
			_ = part.Close()
			if v := strings.TrimSpace(string(raw)); v != "" {
				author = v
			}
			continue
		}
		if part.FormName() == "file" {
			item, err := h.manager.PostFile(
				PathParam(r, "code"),
				h.optionalUserID(r),
				author,
				part.FileName(),
				part.Header.Get("Content-Type"),
				part,
			)
			_ = part.Close()
			if err != nil {
				postErr = err
				break
			}
			created = &item
			break
		}
		_ = part.Close()
	}
	if postErr != nil {
		h.writeRoomError(w, r, postErr)
		return
	}
	if created == nil {
		writeError(w, r, http.StatusBadRequest, "validation_error", "multipart field 'file' is required", "file")
		return
	}
	writeJSON(w, http.StatusCreated, created)
}

// downloadItem serves GET /api/v1/rooms/{code}/items/{itemId}/download.
func (h *roomHandler) downloadItem(w http.ResponseWriter, r *http.Request) {
	if h.manager == nil {
		writeError(w, r, http.StatusNotImplemented, "rooms_unavailable", "broadcast rooms are not configured", "")
		return
	}
	code := PathParam(r, "code")
	if !h.requireRoomAccess(w, r, code) {
		return
	}
	itemID := PathParam(r, "itemId")
	if !domain.IsValidUUID(itemID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid item id", "itemId")
		return
	}
	item, f, err := h.manager.OpenItemFile(PathParam(r, "code"), itemID)
	if err != nil {
		h.writeRoomError(w, r, err)
		return
	}
	defer f.Close()

	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": item.FileName})
	if disposition == "" {
		disposition = "attachment"
	}
	w.Header().Set("Content-Type", item.ContentType)
	w.Header().Set("Content-Length", strconv.FormatInt(item.Size, 10))
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = io.Copy(w, f)
}
