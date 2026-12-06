package httpapi

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go-share/internal/auth"
	"go-share/internal/clipboard"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/mesh"
)

type eventsHandler struct {
	broker *events.Broker
	tokens *auth.TokenManager
	logger *slog.Logger
}

// stream serves GET /api/v1/events as a pure-stdlib Server-Sent Events (SSE) stream.
// Accepts standard Authorization: Bearer <jwt> or ?access_token=<jwt> for browser EventSource compatibility.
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

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, r, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported by response writer", "")
		return
	}
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	ch, cancel := h.broker.Subscribe(claims.Subject)
	defer cancel()

	// Emit initial handshake event immediately so clients know stream is live.
	_, _ = fmt.Fprintf(w, "event: connected\ndata: {\"user_id\":%q}\n\n", claims.Subject)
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
	store    *clipboard.Store
	broker   *events.Broker
	pairing  *mesh.PairingService
	registry *mesh.PeerRegistry
	logger   *slog.Logger
}

type clipboardSyncPayload struct {
	OwnerID      string `json:"owner_id"`
	Text         string `json:"text"`
	TTLSeconds   int64  `json:"ttl_seconds,omitempty"`
	OriginNodeID string `json:"origin_node_id,omitempty"`
}

func (h *clipboardHandler) set(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	var in struct {
		Text       string `json:"text"`
		TTLSeconds int64  `json:"ttl_seconds,omitempty"`
		Gossip     *bool  `json:"gossip,omitempty"`
	}
	if err := decodeJSON(r, &in, 128<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	ownerID := UserIDFromContext(r.Context())
	ttl := time.Duration(in.TTLSeconds) * time.Second
	originID := ""
	if h.registry != nil {
		originID = h.registry.Self().NodeID
	}

	snip, err := h.store.Set(ownerID, in.Text, ttl, originID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeClipboardUpdated,
			UserID: ownerID,
			Data: map[string]any{
				"id":             snip.ID,
				"size":           snip.Size,
				"origin_node_id": snip.OriginNodeID,
				"expires_at":     snip.ExpiresAt,
			},
		})
	}
	shouldGossip := in.Gossip == nil || *in.Gossip
	if shouldGossip {
		go h.gossipToPeers(clipboardSyncPayload{
			OwnerID:      ownerID,
			Text:         in.Text,
			TTLSeconds:   in.TTLSeconds,
			OriginNodeID: originID,
		})
	}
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

func (h *clipboardHandler) delete(w http.ResponseWriter, r *http.Request) {
	if h.store == nil {
		writeError(w, r, http.StatusNotImplemented, "clipboard_unavailable", "LAN clipboard is not configured", "")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	h.store.Delete(ownerID)
	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeClipboardUpdated,
			UserID: ownerID,
			Data:   map[string]any{"cleared": true},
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
	if err := decodeJSON(r, &payload, 128<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !domain.IsValidUUID(payload.OwnerID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid owner_id", "owner_id")
		return
	}
	snip, err := h.store.Set(payload.OwnerID, payload.Text, time.Duration(payload.TTLSeconds)*time.Second, payload.OriginNodeID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeClipboardUpdated,
			UserID: payload.OwnerID,
			Data: map[string]any{
				"id":             snip.ID,
				"size":           snip.Size,
				"origin_node_id": snip.OriginNodeID,
				"expires_at":     snip.ExpiresAt,
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "ok", "id": snip.ID})
}

func (h *clipboardHandler) gossipToPeers(payload clipboardSyncPayload) {
	if h.pairing == nil || h.pairing.Peers() == nil || h.pairing.Signer() == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	peers, err := h.pairing.Peers().List(ctx)
	if err != nil || len(peers) == 0 {
		return
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return
	}
	for _, peer := range peers {
		resp, err := mesh.DoSignedPeerJSON(ctx, h.pairing.Signer(), peer, http.MethodPost, "/api/v1/mesh/sync/clipboard", body, h.pairing.Now())
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}
