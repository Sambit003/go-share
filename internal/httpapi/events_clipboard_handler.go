package httpapi

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/clipbridge"
	"go-share/internal/clipboard"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/presence"
	"go-share/internal/service"
)

type eventsHandler struct {
	broker           *events.Broker
	tokens           *auth.TokenManager
	authSvc          *service.AuthService
	presence         *presence.Registry
	trustedProxies   []netip.Prefix
	claimDeviceOwner func(deviceID, userID string) bool
	logger           *slog.Logger
}

// stream serves GET /api/v1/events as a pure-stdlib Server-Sent Events (SSE) stream.
// Accepts Authorization: Bearer <jwt>, HttpOnly SameSite=Strict goshare_access cookie
// (for zero-URL-JWT browser EventSource), or ?access_token=<jwt> for legacy compatibility.
func (h *eventsHandler) stream(w http.ResponseWriter, r *http.Request) {
	if h.broker == nil || h.tokens == nil {
		writeError(w, r, http.StatusNotImplemented, "events_unavailable", "real-time event stream is not configured", "")
		return
	}

	rawToken := ""
	if hdr := strings.TrimSpace(r.Header.Get("Authorization")); hdr != "" {
		parts := strings.SplitN(hdr, " ", 2)
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
			rawToken = strings.TrimSpace(parts[1])
		}
	}
	if rawToken == "" {
		if cookieTok, ok := readAccessCookie(r); ok {
			rawToken = cookieTok
		}
	}
	if rawToken == "" {
		rawToken = strings.TrimSpace(r.URL.Query().Get("access_token"))
	}
	if rawToken == "" {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "authorization token required", "")
		return
	}
	claims, err := h.tokens.Verify(rawToken, auth.TokenTypeAccess)
	if err != nil {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "invalid or expired access token", "")
		return
	}
	if claims.DeviceID != "" && (h.tokens.IsDeviceRevoked(claims.DeviceID) || h.tokens.IsUserDeviceRevoked(claims.Subject, claims.DeviceID)) {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "device session has been revoked", "")
		return
	}
	subRole := domain.NormalizeRole(claims.Role)
	if h.authSvc != nil {
		if liveUser, uErr := h.authSvc.ResolveLiveUser(r.Context(), claims.Subject, claims.Email); uErr != nil {
			if errors.Is(uErr, domain.ErrNotFound) {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "account is no longer active", "")
				return
			}
		} else if liveUser != nil {
			subRole = domain.NormalizeRole(liveUser.Role)
		}
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, r, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported by response writer", "")
		return
	}

	q := r.URL.Query()
	// F-03: Signed JWT claims.DeviceID (mobile QR session) is ALWAYS authoritative;
	// never allow ?device_id= query overrides to hide from revocation or hijack another user's device!
	deviceID := strings.TrimSpace(claims.DeviceID)
	fromSignedClaim := deviceID != ""
	if !fromSignedClaim {
		deviceID = sanitizeClientDeviceID(q.Get("device_id"))
		if deviceID != "" && h.claimDeviceOwner != nil && !h.claimDeviceOwner(deviceID, claims.Subject) {
			deviceID = ""
		}
	}
	if deviceID == "" {
		if genID, idErr := domain.NewUUID(); idErr == nil {
			deviceID = genID
		}
	}
	if h.claimDeviceOwner != nil {
		h.claimDeviceOwner(deviceID, claims.Subject)
	}

	// F-09: Enforce per-user and global concurrent SSE subscriber caps BEFORE writing 200 OK headers.
	ch, cancel, subErr := h.broker.TrySubscribeDevice(claims.Subject, deviceID)
	if subErr != nil {
		if errors.Is(subErr, events.ErrSubscriberLimitReached) {
			writeError(w, r, http.StatusTooManyRequests, "sse_limit_reached", "too many concurrent event streams", "")
			return
		}
		writeError(w, r, http.StatusServiceUnavailable, "events_unavailable", "real-time event stream unavailable", "")
		return
	}
	defer cancel()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	streamCtx, streamCancel := context.WithCancel(r.Context())
	defer streamCancel()

	deviceName, deviceModel, platform := resolveRequestDeviceIdentity(
		r,
		q.Get("device_name"),
		q.Get("device_model"),
		q.Get("platform"),
	)

	effectiveDeviceID := deviceID
	if h.presence != nil {
		clientIP := lan.ClientIPString(r, h.trustedProxies)
		connID, dev, _ := h.presence.ConnectWithInput(presence.ConnectInput{
			UserID:      claims.Subject,
			DeviceID:    deviceID,
			DeviceName:  deviceName,
			DeviceModel: deviceModel,
			Platform:    platform,
			IP:          clientIP,
			UserAgent:   r.UserAgent(),
			CancelFn:    streamCancel,
		})
		effectiveDeviceID = dev.DeviceID
		if h.claimDeviceOwner != nil {
			h.claimDeviceOwner(dev.DeviceID, claims.Subject)
		}
		defer h.presence.Disconnect(claims.Subject, dev.DeviceID, connID)
	}

	// Emit initial handshake event immediately so clients know stream is live.
	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"user_id\":%q,\"device_id\":%q}\n\n", claims.Subject, effectiveDeviceID)
	flusher.Flush()

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-streamCtx.Done():
			return
		case <-keepalive.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			flusher.Flush()
		case ev, open := <-ch:
			if !open {
				return
			}
			if strings.HasPrefix(ev.Type, "update.") {
				if h.authSvc != nil {
					if liveUser, uErr := h.authSvc.ResolveLiveUser(streamCtx, claims.Subject, claims.Email); uErr == nil && liveUser != nil {
						subRole = domain.NormalizeRole(liveUser.Role)
					} else if errors.Is(uErr, domain.ErrNotFound) {
						subRole = domain.RoleMember
					}
				}
				if subRole != domain.RoleAdmin {
					continue
				}
			}
			payload, err := json.Marshal(ev)
			if err != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "id: %s\nevent: %s\ndata: %s\n\n", ev.ID, ev.Type, payload)
			flusher.Flush()
		}
	}
}

type clipboardHandler struct {
	store          *clipboard.Store
	shortcutTokens *clipboard.ShortcutTokenStore
	tokens         *auth.TokenManager
	authSvc        *service.AuthService
	bridge         *clipbridge.Bridge
	broker         *events.Broker
	pairing        *mesh.PairingService
	registry       *mesh.PeerRegistry
	presence       *presence.Registry
	nodeName       string
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

type clipboardSyncPayload struct {
	Action           string `json:"action,omitempty"` // "set" (default), "delete_item", "wipe_all"
	OwnerID          string `json:"owner_id"`
	ItemID           string `json:"item_id,omitempty"`
	Kind             string `json:"kind,omitempty"` // "text" | "image"
	MimeType         string `json:"mime_type,omitempty"`
	Text             string `json:"text,omitempty"`
	ImageB64         string `json:"image_b64,omitempty"`
	SHA256           string `json:"sha256,omitempty"`
	Sensitive        bool   `json:"sensitive,omitempty"`
	TTLSeconds       int64  `json:"ttl_seconds,omitempty"`
	Seq              uint64 `json:"seq,omitempty"`
	UpdatedAtMs      int64  `json:"updated_at_ms,omitempty"`
	WipedAtMs        int64  `json:"wiped_at_ms,omitempty"`
	OriginNodeID     string `json:"origin_node_id,omitempty"`
	OriginDeviceName string `json:"origin_device_name,omitempty"`
}

func (h *clipboardHandler) selfNodeName() string {
	if h.registry != nil && strings.TrimSpace(h.registry.Self().Name) != "" {
		return strings.TrimSpace(h.registry.Self().Name)
	}
	return strings.TrimSpace(h.nodeName)
}

func (h *clipboardHandler) resolveOriginDeviceName(r *http.Request, explicit string) string {
	if clean := sanitizeDeviceLabel(explicit); clean != "" {
		if presence.IsGenericDeviceName(clean) && r != nil {
			if resolved, model, _ := resolveRequestDeviceIdentity(r, clean, "", ""); model != "" && resolved != "" {
				return resolved
			}
		}
		return clean
	}
	if r != nil {
		if devID := DeviceIDFromContext(r.Context()); devID != "" && h.presence != nil {
			if dev, ok := h.presence.Get(UserIDFromContext(r.Context()), devID); ok && strings.TrimSpace(dev.DeviceName) != "" {
				return dev.DeviceName
			}
		}
		if resolved, _, _ := resolveRequestDeviceIdentity(r, "", "", ""); resolved != "" && resolved != "Unknown Device" {
			return resolved
		}
	}
	return h.selfNodeName()
}

const (
	eventTypeClipboardBridgeUpdated = "clipboard.bridge_updated"
	maxGossipConcurrency            = 8
)

func (h *clipboardHandler) attachBridge(b *clipbridge.Bridge) {
	if b == nil {
		return
	}
	h.bridge = b
	b.SetOnStatusChange(func(st clipbridge.Status) {
		if st.OwnerID != "" {
			h.publishBridgeStatus(st.OwnerID, st)
		}
	})
	b.SetOnLocal(func(_ context.Context, p clipbridge.Payload) error {
		ownerID := b.OwnerID()
		if ownerID == "" || h.store == nil {
			return clipbridge.ErrUnbound
		}
		originID := h.selfNodeID()
		originDev := h.selfNodeName()
		snip, _, err := h.store.SetItem(ownerID, clipboard.SetInput{
			Kind:             p.Kind,
			MimeType:         p.MimeType,
			Text:             p.Text,
			Data:             p.Data,
			OriginNodeID:     originID,
			OriginDeviceName: originDev,
		})
		if err != nil || snip == nil {
			return err
		}
		h.publishUpdateWithSource(ownerID, snip, "bridge")
		// Gossip both brand-new items and promoted history re-copies so A -> B -> A stays synced across peers.
		syncPayload := clipboardSyncPayload{
			Action:           "set",
			OwnerID:          ownerID,
			ItemID:           snip.ID,
			Kind:             snip.Kind,
			MimeType:         snip.MimeType,
			Text:             p.Text,
			SHA256:           snip.SHA256,
			Sensitive:        snip.Sensitive,
			TTLSeconds:       int64(time.Until(snip.ExpiresAt).Seconds()),
			Seq:              snip.Seq,
			UpdatedAtMs:      snip.UpdatedAtMs,
			OriginNodeID:     originID,
			OriginDeviceName: originDev,
		}
		if p.Kind == clipboard.KindImage && len(p.Data) > 0 {
			syncPayload.ImageB64 = base64.StdEncoding.EncodeToString(p.Data)
		}
		go h.gossipToPeers(syncPayload, "")
		return nil
	})
}

func (h *clipboardHandler) selfNodeID() string {
	if h.registry != nil {
		return h.registry.Self().NodeID
	}
	return ""
}

func (h *clipboardHandler) publishUpdate(ownerID string, snip *clipboard.Snippet) {
	h.publishUpdateWithSource(ownerID, snip, "api")
}

func (h *clipboardHandler) publishUpdateWithSource(ownerID string, snip *clipboard.Snippet, source string) {
	if h.broker == nil || snip == nil {
		return
	}
	data := map[string]any{
		"id":                 snip.ID,
		"kind":               snip.Kind,
		"category":           snip.Category,
		"sensitive":          snip.Sensitive,
		"size":               snip.Size,
		"sha256":             snip.SHA256,
		"origin_node_id":     snip.OriginNodeID,
		"origin_device_name": snip.OriginDeviceName,
		"expires_at":         snip.ExpiresAt,
	}
	if source != "" {
		data["source"] = source
	}
	h.broker.Publish(events.Event{
		Type:   events.TypeClipboardUpdated,
		UserID: ownerID,
		Data:   data,
	})
}

func (h *clipboardHandler) publishBridgeStatus(ownerID string, st clipbridge.Status) {
	if h.broker == nil || ownerID == "" {
		return
	}
	st.OwnerID = ""
	h.broker.Publish(events.Event{
		Type:   eventTypeClipboardBridgeUpdated,
		UserID: ownerID,
		Data:   st,
	})
}

func (h *clipboardHandler) applyToLocalBridge(ownerID string, p clipbridge.Payload) {
	if h.bridge == nil || ownerID == "" || h.bridge.OwnerID() != ownerID {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		defer cancel()
		_, _ = h.bridge.ApplyRemote(ctx, p)
	}()
}

func (h *clipboardHandler) set(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	var in struct {
		Text             string `json:"text"`
		TTLSeconds       int64  `json:"ttl_seconds,omitempty"`
		Gossip           *bool  `json:"gossip,omitempty"`
		TargetNodeID     string `json:"target_node_id,omitempty"`
		Sensitive        bool   `json:"sensitive,omitempty"`
		OriginDeviceName string `json:"origin_device_name,omitempty"`
	}
	if err := decodeJSON(r, &in, 256<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	ownerID := UserIDFromContext(r.Context())
	ttl := time.Duration(in.TTLSeconds) * time.Second
	originID := h.selfNodeID()
	originDev := h.resolveOriginDeviceName(r, in.OriginDeviceName)

	snip, _, err := h.store.SetItem(ownerID, clipboard.SetInput{
		Kind:             clipboard.KindText,
		Text:             in.Text,
		TTL:              ttl,
		OriginNodeID:     originID,
		OriginDeviceName: originDev,
		ForceSensitive:   in.Sensitive,
	})
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	h.publishUpdateWithSource(ownerID, snip, "api")
	h.applyToLocalBridge(ownerID, clipbridge.Payload{
		Kind:     clipboard.KindText,
		MimeType: snip.MimeType,
		Text:     in.Text,
		SHA256:   snip.SHA256,
		Origin:   originDev,
	})

	shouldGossip := in.Gossip == nil || *in.Gossip
	if shouldGossip {
		go h.gossipToPeers(clipboardSyncPayload{
			Action:           "set",
			OwnerID:          ownerID,
			ItemID:           snip.ID,
			Kind:             clipboard.KindText,
			MimeType:         snip.MimeType,
			Text:             in.Text,
			SHA256:           snip.SHA256,
			Sensitive:        snip.Sensitive,
			TTLSeconds:       in.TTLSeconds,
			Seq:              snip.Seq,
			UpdatedAtMs:      snip.UpdatedAtMs,
			OriginNodeID:     originID,
			OriginDeviceName: originDev,
		}, strings.TrimSpace(in.TargetNodeID))
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, snip)
}

// setImage handles POST /api/v1/clipboard/image accepting multipart ("image") or raw image bytes (PNG/JPEG/WebP <= 8 MiB).
func (h *clipboardHandler) setImage(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	r.Body = http.MaxBytesReader(w, r.Body, clipboard.MaxImageBytes+(128<<10))

	var (
		data             []byte
		ttlSec           int64
		gossip           = true
		targetNodeID     string
		explicitOrigName string
	)

	ct := strings.ToLower(r.Header.Get("Content-Type"))
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(clipboard.MaxImageBytes); err != nil {
			writeError(w, r, http.StatusBadRequest, "validation_error", "invalid multipart image upload (max 8 MiB)", "image")
			return
		}
		defer func() {
			if r.MultipartForm != nil {
				_ = r.MultipartForm.RemoveAll()
			}
		}()
		f, _, err := r.FormFile("image")
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "validation_error", "image field is required", "image")
			return
		}
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, clipboard.MaxImageBytes+1))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "validation_error", "failed to read image", "image")
			return
		}
		data = raw
		if v := strings.TrimSpace(r.FormValue("ttl_seconds")); v != "" {
			ttlSec, _ = strconv.ParseInt(v, 10, 64)
		}
		if v := strings.TrimSpace(r.FormValue("gossip")); v != "" {
			gossip = !strings.EqualFold(v, "false") && v != "0"
		}
		targetNodeID = strings.TrimSpace(r.FormValue("target_node_id"))
		explicitOrigName = strings.TrimSpace(r.FormValue("origin_device_name"))
	} else {
		raw, err := io.ReadAll(io.LimitReader(r.Body, clipboard.MaxImageBytes+1))
		if err != nil {
			writeError(w, r, http.StatusBadRequest, "validation_error", "failed to read image body", "image")
			return
		}
		data = raw
		if v := strings.TrimSpace(r.URL.Query().Get("ttl_seconds")); v != "" {
			ttlSec, _ = strconv.ParseInt(v, 10, 64)
		}
		if v := strings.TrimSpace(r.URL.Query().Get("gossip")); v != "" {
			gossip = !strings.EqualFold(v, "false") && v != "0"
		}
		targetNodeID = strings.TrimSpace(r.URL.Query().Get("target_node_id"))
		explicitOrigName = strings.TrimSpace(r.URL.Query().Get("origin_device_name"))
	}

	originID := h.selfNodeID()
	originDev := h.resolveOriginDeviceName(r, explicitOrigName)
	snip, _, err := h.store.SetItem(ownerID, clipboard.SetInput{
		Kind:             clipboard.KindImage,
		Data:             data,
		TTL:              time.Duration(ttlSec) * time.Second,
		OriginNodeID:     originID,
		OriginDeviceName: originDev,
	})
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	h.publishUpdateWithSource(ownerID, snip, "api")
	h.applyToLocalBridge(ownerID, clipbridge.Payload{
		Kind:     clipboard.KindImage,
		MimeType: snip.MimeType,
		Data:     append([]byte(nil), data...),
		SHA256:   snip.SHA256,
		Origin:   originDev,
	})

	if gossip {
		imgB64 := base64.StdEncoding.EncodeToString(data)
		go h.gossipToPeers(clipboardSyncPayload{
			Action:           "set",
			OwnerID:          ownerID,
			ItemID:           snip.ID,
			Kind:             clipboard.KindImage,
			MimeType:         snip.MimeType,
			ImageB64:         imgB64,
			SHA256:           snip.SHA256,
			TTLSeconds:       ttlSec,
			Seq:              snip.Seq,
			UpdatedAtMs:      snip.UpdatedAtMs,
			OriginNodeID:     originID,
			OriginDeviceName: originDev,
		}, targetNodeID)
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, snip)
}

func (h *clipboardHandler) get(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	snip, err := h.store.Get(UserIDFromContext(r.Context()))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, snip)
}

func (h *clipboardHandler) history(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	items, err := h.store.List(UserIDFromContext(r.Context()))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"items":         items,
		"max_items":     clipboard.MaxHistoryItems,
		"max_ram_bytes": clipboard.MaxUserRAMBytes,
	})
}

func (h *clipboardHandler) itemContent(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	itemID := strings.TrimSpace(PathParam(r, "id"))
	snip, err := h.store.GetItemContent(UserIDFromContext(r.Context()), itemID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Type", snip.MimeType)
	w.Header().Set("Content-Disposition", "inline")
	w.WriteHeader(http.StatusOK)
	if snip.Kind == clipboard.KindImage {
		_, _ = w.Write(snip.Data)
		for i := range snip.Data {
			snip.Data[i] = 0
		}
		return
	}
	_, _ = io.WriteString(w, snip.Text)
}

func (h *clipboardHandler) pinItem(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	var in struct {
		Pinned bool `json:"pinned"`
	}
	if err := decodeJSON(r, &in, 8<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	itemID := strings.TrimSpace(PathParam(r, "id"))
	ownerID := UserIDFromContext(r.Context())
	snip, err := h.store.SetPinned(ownerID, itemID, in.Pinned)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	h.publishUpdate(ownerID, snip)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, snip)
}

func (h *clipboardHandler) deleteItem(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	itemID := strings.TrimSpace(PathParam(r, "id"))
	deletedHash := h.store.DeleteItem(ownerID, itemID)
	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeClipboardUpdated,
			UserID: ownerID,
			Data:   map[string]any{"deleted_id": itemID},
		})
	}
	if deletedHash != "" {
		go h.gossipToPeers(clipboardSyncPayload{
			Action:       "delete_item",
			OwnerID:      ownerID,
			ItemID:       itemID,
			SHA256:       deletedHash,
			OriginNodeID: h.selfNodeID(),
		}, "")
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *clipboardHandler) delete(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	wipedAtMs := h.store.Delete(ownerID)
	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeClipboardUpdated,
			UserID: ownerID,
			Data:   map[string]any{"cleared": true, "wiped_at_ms": wipedAtMs},
		})
	}
	// Mesh-wide wipe tombstone: zero secrets from RAM on every paired LAN peer simultaneously.
	go h.gossipToPeers(clipboardSyncPayload{
		Action:       "wipe_all",
		OwnerID:      ownerID,
		WipedAtMs:    wipedAtMs,
		OriginNodeID: h.selfNodeID(),
	}, "")
	w.WriteHeader(http.StatusNoContent)
}

func maskBridgeStatusForCaller(st clipbridge.Status, callerID string) clipbridge.Status {
	// Do not leak another user's owner_id; show bound status relative to caller.
	if st.OwnerID != "" && st.OwnerID != callerID {
		st.OwnerID = ""
		st.Bound = false
		st.Paused = true
		st.Enabled = false
	}
	return st
}

func (h *clipboardHandler) bridgeStatus(w http.ResponseWriter, r *http.Request) {
	if UserRoleFromContext(r.Context()) != domain.RoleAdmin {
		writeJSON(w, http.StatusOK, clipbridge.Status{Available: false, Running: false, Paused: true, Enabled: false, Bound: false})
		return
	}
	if h.bridge == nil {
		writeJSON(w, http.StatusOK, clipbridge.Status{Available: false, Running: false, Paused: true, Enabled: false, Bound: false})
		return
	}
	ownerID := UserIDFromContext(r.Context())
	st := maskBridgeStatusForCaller(h.bridge.Status(), ownerID)
	writeJSON(w, http.StatusOK, st)
}

func (h *clipboardHandler) toggleBridge(w http.ResponseWriter, r *http.Request) {
	if UserRoleFromContext(r.Context()) != domain.RoleAdmin {
		writeError(w, r, http.StatusForbidden, "forbidden", "administrator role required to control the host OS clipboard bridge", "")
		return
	}
	if h.bridge == nil {
		writeError(w, r, http.StatusNotImplemented, "bridge_unavailable", "native OS clipboard bridge is not running on this node", "")
		return
	}
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &in, 8<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	ownerID := UserIDFromContext(r.Context())
	prevOwner := h.bridge.OwnerID()
	prevPaused := h.bridge.Status().Paused
	if in.Enabled {
		h.bridge.SetOwner(ownerID)
		h.bridge.SetPaused(false)
		if err := h.bridge.PersistPref(true, ownerID); err != nil && h.logger != nil {
			h.logger.Warn("failed to persist clipboard sync preference", "error", err)
		}
	} else {
		if prevOwner == ownerID || prevOwner == "" {
			h.bridge.SetPaused(true)
			if err := h.bridge.PersistPref(false, ownerID); err != nil && h.logger != nil {
				h.logger.Warn("failed to persist clipboard sync preference", "error", err)
			}
		}
	}
	rawSt := h.bridge.Status()
	st := maskBridgeStatusForCaller(rawSt, ownerID)
	// Ensure WebUI receives a real-time bridge_updated event even when neither SetOwner nor SetPaused fired one.
	if rawSt.Paused == prevPaused && rawSt.OwnerID == prevOwner {
		h.publishBridgeStatus(ownerID, st)
	}
	if prevOwner != "" && prevOwner != rawSt.OwnerID {
		h.publishBridgeStatus(prevOwner, maskBridgeStatusForCaller(rawSt, prevOwner))
	}
	writeJSON(w, http.StatusOK, st)
}

// requireClipboardAuth accepts either a normal access JWT OR a scoped revocable "gsc_..." shortcut token
// (via X-Clipboard-Token or Authorization: Bearer gsc_...) ONLY on clipboard data endpoints.
func (h *clipboardHandler) requireClipboardAuth(next http.Handler) http.Handler {
	standardAuth := AuthMiddlewareWithUsers(h.tokens, h.authSvc)(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rawShortcut := strings.TrimSpace(r.Header.Get("X-Clipboard-Token"))
		if rawShortcut == "" {
			if hdr := strings.TrimSpace(r.Header.Get("Authorization")); hdr != "" {
				parts := strings.SplitN(hdr, " ", 2)
				if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") &&
					strings.HasPrefix(strings.TrimSpace(parts[1]), clipboard.ShortcutTokenPrefix) {
					rawShortcut = strings.TrimSpace(parts[1])
				}
			}
		}
		if rawShortcut != "" {
			if h.shortcutTokens == nil {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "shortcut tokens are not enabled", "")
				return
			}
			ownerID, _, ok := h.shortcutTokens.Verify(rawShortcut)
			if !ok {
				writeError(w, r, http.StatusUnauthorized, "invalid_shortcut_token", "invalid or revoked clipboard shortcut token", "")
				return
			}
			ctx := context.WithValue(r.Context(), ctxKeyUserID, ownerID)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		standardAuth.ServeHTTP(w, r)
	})
}

func (h *clipboardHandler) listShortcutTokens(w http.ResponseWriter, r *http.Request) {
	if h.shortcutTokens == nil {
		writeJSON(w, http.StatusOK, map[string]any{"items": []clipboard.ShortcutToken{}})
		return
	}
	items := h.shortcutTokens.List(UserIDFromContext(r.Context()))
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *clipboardHandler) createShortcutToken(w http.ResponseWriter, r *http.Request) {
	if h.shortcutTokens == nil {
		writeError(w, r, http.StatusNotImplemented, "shortcut_tokens_unavailable", "clipboard shortcut tokens are not configured", "")
		return
	}
	if !requireSudo(w, r, h.tokens) {
		return
	}
	var in struct {
		Label   string `json:"label"`
		TTLDays int    `json:"ttl_days,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 16<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}
	ttl := clipboard.DefaultShortcutTTL
	if in.TTLDays > 0 {
		ttl = time.Duration(in.TTLDays) * 24 * time.Hour
	}
	ownerID := UserIDFromContext(r.Context())
	rec, rawToken, err := h.shortcutTokens.Create(ownerID, in.Label, ttl)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "clipboard.shortcut_token_create",
			TargetID: rec.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   rec.Label,
		})
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"item":  rec,
		"token": rawToken,
	})
}

func (h *clipboardHandler) revokeShortcutToken(w http.ResponseWriter, r *http.Request) {
	if h.shortcutTokens == nil {
		writeError(w, r, http.StatusNotImplemented, "shortcut_tokens_unavailable", "clipboard shortcut tokens are not configured", "")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	tokenID := strings.TrimSpace(PathParam(r, "id"))
	if h.shortcutTokens.Revoke(ownerID, tokenID) && h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "clipboard.shortcut_token_revoke",
			TargetID: tokenID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// syncFromPeer handles POST /api/v1/mesh/sync/clipboard authenticated via PeerAuthMiddleware.
func (h *clipboardHandler) syncFromPeer(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	var payload clipboardSyncPayload
	if err := decodeJSON(r, &payload, 12<<20); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !domain.IsValidUUID(payload.OwnerID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid owner_id", "owner_id")
		return
	}

	action := strings.ToLower(strings.TrimSpace(payload.Action))
	if action == "" {
		action = "set"
	}

	switch action {
	case "wipe_all":
		removed := h.store.ApplyMeshWipe(payload.OwnerID, payload.WipedAtMs)
		if h.broker != nil {
			h.broker.Publish(events.Event{
				Type:   events.TypeClipboardUpdated,
				UserID: payload.OwnerID,
				Data:   map[string]any{"cleared": true, "wiped_at_ms": payload.WipedAtMs},
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "wiped", "removed": removed})
		return

	case "delete_item":
		key := strings.TrimSpace(payload.SHA256)
		if key == "" {
			key = strings.TrimSpace(payload.ItemID)
		}
		h.store.DeleteItem(payload.OwnerID, key)
		if h.broker != nil {
			h.broker.Publish(events.Event{
				Type:   events.TypeClipboardUpdated,
				UserID: payload.OwnerID,
				Data:   map[string]any{"deleted_id": payload.ItemID},
			})
		}
		writeJSON(w, http.StatusOK, map[string]any{"status": "deleted"})
		return

	case "set":
		kind := strings.ToLower(strings.TrimSpace(payload.Kind))
		if kind == "" {
			kind = clipboard.KindText
		}
		in := clipboard.SetInput{
			ID:               payload.ItemID,
			Kind:             kind,
			MimeType:         payload.MimeType,
			Text:             payload.Text,
			TTL:              time.Duration(payload.TTLSeconds) * time.Second,
			OriginNodeID:     payload.OriginNodeID,
			OriginDeviceName: payload.OriginDeviceName,
			UpdatedAtMs:      payload.UpdatedAtMs,
			Seq:              payload.Seq,
			ForceSensitive:   payload.Sensitive,
		}
		if kind == clipboard.KindImage {
			raw, err := base64.StdEncoding.DecodeString(payload.ImageB64)
			if err != nil || len(raw) == 0 {
				writeError(w, r, http.StatusBadRequest, "validation_error", "invalid base64 image payload", "image_b64")
				return
			}
			in.Data = raw
		}

		snip, _, err := h.store.SetItem(payload.OwnerID, in)
		if err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
		if snip == nil {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ignored_stale"})
			return
		}
		h.publishUpdateWithSource(payload.OwnerID, snip, "peer")
		// Apply both new items and promoted history re-copies to the local OS clipboard
		// (wipe-tombstone stale drops already returned snip == nil above).
		peerOrigin := strings.TrimSpace(payload.OriginDeviceName)
		if peerOrigin == "" {
			peerOrigin = strings.TrimSpace(payload.OriginNodeID)
		}
		h.applyToLocalBridge(payload.OwnerID, clipbridge.Payload{
			Kind:     snip.Kind,
			MimeType: snip.MimeType,
			Text:     payload.Text,
			Data:     in.Data,
			SHA256:   snip.SHA256,
			Origin:   peerOrigin,
		})
		writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "id": snip.ID})
		return

	default:
		writeError(w, r, http.StatusBadRequest, "validation_error", "unsupported clipboard sync action", "action")
	}
}

func (h *clipboardHandler) gossipToPeers(payload clipboardSyncPayload, targetNodeID string) {
	if h.pairing == nil || h.pairing.Peers() == nil || h.pairing.Signer() == nil {
		return
	}
	listCtx, listCancel := context.WithTimeout(context.Background(), 3*time.Second)
	peers, err := h.pairing.Peers().List(listCtx)
	listCancel()
	if err != nil || len(peers) == 0 {
		return
	}
	targets := make([]domain.TrustedPeer, 0, len(peers))
	for _, peer := range peers {
		if targetNodeID != "" && peer.NodeID != targetNodeID {
			continue
		}
		targets = append(targets, peer)
	}
	if len(targets) == 0 {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	perPeerTimeout := 5 * time.Second
	if payload.Kind == clipboard.KindImage {
		perPeerTimeout = 15 * time.Second
	}
	sem := make(chan struct{}, maxGossipConcurrency)
	var wg sync.WaitGroup
	for _, peer := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(p domain.TrustedPeer) {
			defer wg.Done()
			defer func() { <-sem }()
			pCtx, cancel := context.WithTimeout(context.Background(), perPeerTimeout)
			defer cancel()
			resp, err := mesh.DoSignedPeerJSON(pCtx, h.pairing.Signer(), p, http.MethodPost, "/api/v1/mesh/sync/clipboard", body, h.pairing.Now())
			if err != nil {
				return
			}
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
		}(peer)
	}
	wg.Wait()
}
