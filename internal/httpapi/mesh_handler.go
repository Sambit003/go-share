package httpapi

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"

	"go-share/internal/audit"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/service"
)

type meshPeerCtxKey struct{}

// MeshPeerFromContext extracts the authenticated TrustedPeer verified by PeerAuthMiddleware.
func MeshPeerFromContext(ctx context.Context) *domain.TrustedPeer {
	v, _ := ctx.Value(meshPeerCtxKey{}).(*domain.TrustedPeer)
	return v
}

type meshHandler struct {
	registry       *mesh.PeerRegistry
	pairing        *mesh.PairingService
	identitySync   *mesh.IdentitySyncService
	catalog        *mesh.CatalogService
	queue          *mesh.TransferQueue
	fileSvc        *service.FileService
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	logger         *slog.Logger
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
	if h.auditLog != nil && peer != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "mesh.pair",
			TargetID: peer.NodeID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   peer.Name,
		})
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
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "mesh.unpair",
			TargetID: nodeID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
		})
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

// syncCatalog serves POST /api/v1/mesh/sync/catalog authenticated via PeerAuthMiddleware.
func (h *meshHandler) syncCatalog(w http.ResponseWriter, r *http.Request) {
	if h.catalog == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh catalog service is not configured", "")
		return
	}
	var payload mesh.CatalogSyncPayload
	if err := decodeJSON(r, &payload, 8<<20); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	localPayload, err := h.catalog.HandleSyncCatalog(r.Context(), payload)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, localPayload)
}

// rpcKEMKey serves POST /api/v1/mesh/rpc/kem-key authenticated via PeerAuthMiddleware,
// returning this node's ML-KEM-1024 transfer encapsulation key for encrypted peer pushes.
func (h *meshHandler) rpcKEMKey(w http.ResponseWriter, r *http.Request) {
	if h.catalog == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh catalog service is not configured", "")
		return
	}
	alg, pub := h.catalog.TransferKEMPublicKey()
	writeJSON(w, http.StatusOK, map[string]any{
		"algorithm":  string(alg),
		"public_key": pub,
	})
}

// rpcReceiveBlob serves POST /api/v1/mesh/rpc/receive-blob as a streaming ML-DSA-87 signed RPC.
func (h *meshHandler) rpcReceiveBlob(w http.ResponseWriter, r *http.Request) {
	if h.pairing == nil || h.pairing.Peers() == nil || h.catalog == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh catalog service is not configured", "")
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
	bodySHA384 := strings.TrimSpace(r.Header.Get(mesh.HeaderBodySHA384))
	if bodySHA384 == "" {
		writeError(w, r, http.StatusUnauthorized, "invalid_peer_signature", "missing X-GoShare-Body-SHA384 header", "")
		return
	}
	if err := mesh.VerifyPeerRequestHash(peer, r, bodySHA384, h.pairing.Now()); err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid_peer_signature", "invalid or expired ML-DSA-87 peer RPC signature", "")
		return
	}

	rawMeta, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(r.Header.Get(mesh.HeaderBlobMeta)))
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid X-GoShare-Blob-Meta header", "")
		return
	}
	var meta mesh.ReceiveBlobMeta
	if err := json.Unmarshal(rawMeta, &meta); err != nil {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid blob metadata JSON", "")
		return
	}

	stored, err := h.catalog.ReceiveBlob(r.Context(), meta, bodySHA384, r.Body)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, stored)
}

// rpcDownloadFile serves GET/HEAD /api/v1/mesh/rpc/files/{id}/download authenticated via PeerAuthMiddleware,
// streaming decrypted bytes (with full Range support) to a paired peer proxying a user download.
func (h *meshHandler) rpcDownloadFile(w http.ResponseWriter, r *http.Request) {
	if h.fileSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "file service is not configured", "")
		return
	}
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	actorID := strings.TrimSpace(r.Header.Get(mesh.HeaderActorID))
	if !domain.IsValidUUID(actorID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "missing or invalid X-GoShare-Actor-ID header", "")
		return
	}
	secret := r.Header.Get("X-File-Passphrase")
	if decapKey := strings.TrimSpace(r.Header.Get("X-PQC-Decap-Key")); decapKey != "" {
		secret = decapKey
	}
	res, err := h.fileSvc.Download(r.Context(), actorID, fileID, secret)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	streamDownload(w, r, h.logger, res)
}

// pushFile serves POST /api/v1/mesh/push (Bearer), pushing a local file blob to a paired peer.
// If the target peer is temporarily offline and queue_if_offline is enabled (default true),
// the transfer is durably enqueued and 202 Accepted is returned with the queued job.
func (h *meshHandler) pushFile(w http.ResponseWriter, r *http.Request) {
	if h.catalog == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh catalog service is not configured", "")
		return
	}
	var in struct {
		FileID         string `json:"file_id"`
		TargetNodeID   string `json:"target_node_id"`
		QueueIfOffline *bool  `json:"queue_if_offline,omitempty"`
	}
	if err := decodeJSON(r, &in, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !domain.IsValidUUID(in.FileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file_id", "file_id")
		return
	}
	targetID := strings.TrimSpace(in.TargetNodeID)
	if targetID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "target_node_id is required", "target_node_id")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	updated, err := h.catalog.PushFileToPeer(r.Context(), ownerID, in.FileID, targetID)
	if err != nil {
		queueAllowed := in.QueueIfOffline == nil || *in.QueueIfOffline
		if h.queue != nil && queueAllowed && mesh.IsTransientTransferError(err) {
			job, qErr := h.queue.Enqueue(r.Context(), ownerID, in.FileID, targetID)
			if qErr == nil {
				writeJSON(w, http.StatusAccepted, map[string]any{
					"queued": true,
					"job":    job,
				})
				return
			}
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil && updated != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "file.push",
			TargetID: updated.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   "target=" + targetID,
		})
	}
	writeJSON(w, http.StatusOK, updated)
}

// listTransfers serves GET /api/v1/mesh/transfers (Bearer).
func (h *meshHandler) listTransfers(w http.ResponseWriter, r *http.Request) {
	if h.queue == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh transfer queue is not configured", "")
		return
	}
	jobs, err := h.queue.ListByOwner(r.Context(), UserIDFromContext(r.Context()))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": jobs})
}

// cancelTransfer serves DELETE /api/v1/mesh/transfers/{id} (Bearer).
func (h *meshHandler) cancelTransfer(w http.ResponseWriter, r *http.Request) {
	if h.queue == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh transfer queue is not configured", "")
		return
	}
	jobID := PathParam(r, "id")
	if !domain.IsValidUUID(jobID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid transfer job id", "id")
		return
	}
	if err := h.queue.Cancel(r.Context(), UserIDFromContext(r.Context()), jobID); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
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
