package httpapi

import (
	"log/slog"
	"net/http"

	"go-share/internal/mesh"
)

type meshHandler struct {
	registry *mesh.PeerRegistry
	logger   *slog.Logger
}

// self serves GET /api/v1/mesh/self (unauthenticated) with the local node's identity and ML-DSA-87 fingerprint.
func (h *meshHandler) self(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh peer registry is not configured", "")
		return
	}
	writeJSON(w, http.StatusOK, h.registry.Self())
}

// peers serves GET /api/v1/mesh/peers (authenticated) with the local node and all discovered LAN peers.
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
