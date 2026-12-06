package httpapi

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	"go-share/internal/domain"
	"go-share/internal/mesh"
)

type meshPeerCtxKey struct{}

// MeshPeerFromContext extracts the authenticated TrustedPeer verified by PeerAuthMiddleware.
func MeshPeerFromContext(ctx context.Context) *domain.TrustedPeer {
	v, _ := ctx.Value(meshPeerCtxKey{}).(*domain.TrustedPeer)
	return v
}

type meshHandler struct {
	registry     *mesh.PeerRegistry
	pairing      *mesh.PairingService
	identitySync *mesh.IdentitySyncService
	logger       *slog.Logger
}

// self serves GET /api/v1/mesh/self (unauthenticated) with the local node's identity and ML-DSA-87 fingerprint.
func (h *meshHandler) self(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh peer registry is not configured", "")
		return
	}
	writeJSON(w, http.StatusOK, h.registry.Self())
}

// peers serves GET /api/v1/mesh/peers (authenticated) with the local node and all discovered/paired LAN peers.
func (h *meshHandler) peers(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh peer registry is not configured", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"self":  h.registry.Self(),
		"peers": h.registry.ListPeers(),
	})
}

// startPairing serves POST /api/v1/mesh/pair/start (Bearer) opening a 6-digit pairing window.
func (h *meshHandler) startPairing(w http.ResponseWriter, r *http.Request) {
	if h.pairing == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing service is not configured", "")
		return
	}
	var in struct {
		TTLSeconds int64 `json:"ttl_seconds,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 16<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}
	offer, err := h.pairing.StartPairing(r.Context(), in.TTLSeconds)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, offer)
}

// acceptPairing serves POST /api/v1/mesh/pair/accept (Bearer) initiating outbound mutual pairing with a peer.
func (h *meshHandler) acceptPairing(w http.ResponseWriter, r *http.Request) {
	if h.pairing == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing service is not configured", "")
		return
	}
	var in mesh.AcceptPairingInput
	if err := decodeJSON(r, &in, 128<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	peer, err := h.pairing.AcceptPairing(r.Context(), in)
	if err != nil {
		if errors.Is(err, mesh.ErrPairingLockedOut) {
			writeError(w, r, http.StatusTooManyRequests, "pairing_locked_out", err.Error(), "code")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, peer)
}

// completePairing serves POST /api/v1/mesh/pair/complete (public, rate-limited) for peer handshake exchange.
func (h *meshHandler) completePairing(w http.ResponseWriter, r *http.Request) {
	if h.pairing == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing service is not configured", "")
		return
	}
	var req mesh.PairingCompleteRequest
	if err := decodeJSON(r, &req, 256<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	resp, err := h.pairing.CompletePairing(r.Context(), req)
	if err != nil {
		if errors.Is(err, mesh.ErrPairingLockedOut) {
			writeError(w, r, http.StatusTooManyRequests, "pairing_locked_out", err.Error(), "code")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// unpairPeer serves DELETE /api/v1/mesh/peers/{nodeId} (Bearer).
func (h *meshHandler) unpairPeer(w http.ResponseWriter, r *http.Request) {
	if h.pairing == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing service is not configured", "")
		return
	}
	nodeID := strings.TrimSpace(PathParam(r, "nodeId"))
	if nodeID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "nodeId is required", "nodeId")
		return
	}
	if err := h.pairing.Unpair(r.Context(), nodeID); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// rpcPing serves POST /api/v1/mesh/rpc/ping authenticated via PeerAuthMiddleware.
func (h *meshHandler) rpcPing(w http.ResponseWriter, r *http.Request) {
	peer := MeshPeerFromContext(r.Context())
	if peer == nil || h.registry == nil {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "authenticated mesh peer required", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status": "ok",
		"caller": peer.NodeID,
		"node":   h.registry.Self(),
	})
}

// syncUsers serves POST /api/v1/mesh/sync/users authenticated via PeerAuthMiddleware.
func (h *meshHandler) syncUsers(w http.ResponseWriter, r *http.Request) {
	if h.identitySync == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh identity sync is not configured", "")
		return
	}
	var payload mesh.UserSyncPayload
	if err := decodeJSON(r, &payload, 4<<20); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	localRecords, err := h.identitySync.HandleSyncUsers(r.Context(), payload.Users)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, mesh.UserSyncPayload{Users: localRecords})
}

// PeerAuthMiddleware verifies ML-DSA-87 signed node-to-node RPC headers and body integrity
// against a paired TrustedPeer in TrustedPeerRepository.
func (h *meshHandler) requireSignedPeer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if h.pairing == nil || h.pairing.Peers() == nil {
			writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing is not configured", "")
			return
		}
		nodeID := strings.TrimSpace(r.Header.Get(mesh.HeaderNodeID))
		if nodeID == "" {
			writeError(w, r, http.StatusUnauthorized, "unauthorized", "missing X-GoShare-Node-ID header", "")
			return
		}
		peer, err := h.pairing.Peers().GetByNodeID(r.Context(), nodeID)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) {
				writeError(w, r, http.StatusForbidden, "untrusted_peer", "peer node is not paired", "")
				return
			}
			writeDomainError(w, r, h.logger, err)
			return
		}

		body, err := mesh.ReadLimitedBody(r, 2<<20)
		if err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))

		if err := mesh.VerifyPeerRequest(peer, r, body, h.pairing.Now()); err != nil {
			writeError(w, r, http.StatusUnauthorized, "invalid_peer_signature", "invalid or expired ML-DSA-87 peer RPC signature", "")
			return
		}
		ctx := context.WithValue(r.Context(), meshPeerCtxKey{}, peer)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}
