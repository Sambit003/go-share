package httpapi

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
	"go-share/internal/events"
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
	registry        *mesh.PeerRegistry
	pairing         *mesh.PairingService
	pki             *mesh.PKIService
	identitySync    *mesh.IdentitySyncService
	catalog         *mesh.CatalogService
	queue           *mesh.TransferQueue
	fileSvc         *service.FileService
	tokens          *auth.TokenManager
	broker          *events.Broker
	auditLog        *audit.Logger
	discoveryStatus func() mdns.DiscoveryStatus
	directoryStore  *mesh.PeerDirectoryStore
	trustedProxies  []netip.Prefix
	logger          *slog.Logger
}

// MeshDirectoryOptions configures NewMeshDirectoryHandler for GET /api/v1/mesh/directory.
type MeshDirectoryOptions struct {
	Registry       *mesh.PeerRegistry
	Pairing        *mesh.PairingService
	DirectoryStore *mesh.PeerDirectoryStore
	Logger         *slog.Logger
}

// NewMeshDirectoryHandler returns an http.Handler serving GET /api/v1/mesh/directory with this node's
// freshly ML-DSA-87 signed PeerDirectoryRecord plus any verified paired peers' signed records.
func NewMeshDirectoryHandler(opts MeshDirectoryOptions) http.Handler {
	h := &meshHandler{
		registry:       opts.Registry,
		pairing:        opts.Pairing,
		directoryStore: opts.DirectoryStore,
		logger:         opts.Logger,
	}
	return http.HandlerFunc(h.Directory)
}

// Directory serves GET /api/v1/mesh/directory returning 200 {"records": [...], "public_keys": {...}}
// containing self's freshly ML-DSA-87 signed PeerDirectoryRecord (splitting lan_addrs vs
// overlay_addrs/overlay_fqdn via lan.OverlayCIDRs()) plus verified paired peers' signed records.
func (h *meshHandler) Directory(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", "")
		return
	}
	if h.registry == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh peer registry is not configured", "")
		return
	}

	now := time.Now().UTC()
	if h.pairing != nil {
		now = h.pairing.Now().UTC()
	}

	records := make([]mesh.PeerDirectoryRecord, 0, 4)
	pubKeys := make(map[string]crypto.PublicKeyRecord)

	self := h.registry.Self()
	selfNodeIDLower := strings.ToLower(strings.TrimSpace(self.NodeID))

	if h.pairing != nil && h.pairing.Signer() != nil {
		signer := h.pairing.Signer()
		defaultPort := "8080"
		if self.TLS {
			defaultPort = "8443"
		}
		lanAddrs, overlayAddrs, overlayFQDN := mesh.SplitPeerEndpoints(self.URLs, defaultPort)
		localAlias := mesh.NormalizeLocalAlias(self.Hostname)
		if localAlias == "" {
			localAlias = mesh.DefaultMDNSHostname() + ".local"
		} else if !mesh.IsLocalAlias(localAlias) {
			localAlias += ".local"
		}
		certSHA256 := mesh.CertSHA256FromPEM(h.pairing.CACertPEM())

		selfRec := mesh.PeerDirectoryRecord{
			NodeID:       self.NodeID,
			LocalAlias:   localAlias,
			LANAddrs:     lanAddrs,
			OverlayAddrs: overlayAddrs,
			OverlayFQDN:  overlayFQDN,
			CertSHA256:   certSHA256,
			IssuedAt:     now,
			ExpiresAt:    now.Add(mesh.DefaultPeerDirectoryTTL),
		}
		if err := mesh.SignPeerDirectoryRecord(signer, &selfRec); err != nil {
			if h.logger != nil {
				h.logger.Warn("failed to sign self peer directory record", "error", err)
			}
		} else {
			records = append(records, selfRec)
			pubKeys[strings.ToLower(selfRec.NodeID)] = crypto.PublicKeyRecordFromSigner(signer)
		}
	}

	var trustedByID map[string]domain.TrustedPeer
	if h.pairing != nil && h.pairing.Peers() != nil {
		if peers, err := h.pairing.Peers().List(r.Context()); err == nil {
			trustedByID = make(map[string]domain.TrustedPeer, len(peers))
			for _, p := range peers {
				id := strings.ToLower(strings.TrimSpace(p.NodeID))
				if id == "" {
					continue
				}
				trustedByID[id] = p
				if len(p.SigningPublicKey) > 0 {
					alg := p.SigningAlgorithm
					if strings.TrimSpace(alg) == "" {
						alg = string(crypto.SignMLDSA87)
					}
					fp := p.FingerprintSHA384
					if fp == "" {
						sum := sha512.Sum384(p.SigningPublicKey)
						fp = hex.EncodeToString(sum[:])
					}
					pubKeys[id] = crypto.PublicKeyRecord{
						KeyID:             p.NodeID,
						Algorithm:         alg,
						Use:               "sig",
						PublicKeyB64:      base64.StdEncoding.EncodeToString(p.SigningPublicKey),
						FingerprintSHA384: fp,
					}
				}
			}
		}
	}

	if h.directoryStore != nil {
		for _, rec := range h.directoryStore.List() {
			id := strings.ToLower(strings.TrimSpace(rec.NodeID))
			if id == "" || (selfNodeIDLower != "" && id == selfNodeIDLower) {
				continue
			}
			if trustedByID != nil {
				peer, ok := trustedByID[id]
				if !ok {
					continue
				}
				if err := mesh.VerifyPeerDirectoryRecordForPeer(&peer, rec, now); err != nil {
					continue
				}
			}
			records = append(records, rec)
		}
	}

	resp := map[string]any{
		"records": records,
	}
	if len(pubKeys) > 0 {
		resp["public_keys"] = pubKeys
	}
	writeJSON(w, http.StatusOK, resp)
}

// selfWithAttestation returns the local node snapshot plus an ML-DSA-87 signed Root CA attestation when TLS CA is active.
func (h *meshHandler) selfWithAttestation() mesh.NodeInfo {
	info := h.registry.Self()
	if h.pairing != nil && h.pairing.Signer() != nil {
		if caPEM := h.pairing.CACertPEM(); len(caPEM) > 0 {
			if att, err := mesh.SignCAAttestation(h.pairing.Signer(), info.NodeID, caPEM, h.pairing.Now()); err == nil {
				info.CAAttestation = att
			}
		}
	}
	return info
}

// self serves GET /api/v1/mesh/self (unauthenticated) with the local node's identity,
// ML-DSA-87 fingerprint, and live mDNS discovery telemetry.
func (h *meshHandler) self(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh peer registry is not configured", "")
		return
	}
	disc := mdns.DiscoveryStatus{
		MDNSActive: false,
		Backend:    "off",
	}
	if h.discoveryStatus != nil {
		disc = h.discoveryStatus()
		if disc.Backend == "" {
			disc.Backend = "off"
		}
	}
	writeJSON(w, http.StatusOK, struct {
		mesh.NodeInfo
		Discovery mdns.DiscoveryStatus `json:"discovery"`
	}{
		NodeInfo:  h.selfWithAttestation(),
		Discovery: disc,
	})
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
	if !requireSudo(w, r, h.tokens) {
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

// cancelPairing serves DELETE /api/v1/mesh/pair/start (Bearer) immediately revoking any active pairing offer.
func (h *meshHandler) cancelPairing(w http.ResponseWriter, r *http.Request) {
	if h.pairing == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing service is not configured", "")
		return
	}
	if h.pairing.CancelPairing() && h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "mesh.pair_cancel",
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
		})
	}
	w.WriteHeader(http.StatusNoContent)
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
	if !requireSudo(w, r, h.tokens) {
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

// renamePeer serves PATCH /api/v1/mesh/peers/{nodeId} (admin Bearer), updating or resetting
// a peer's persistent local nickname, auditing mesh.peer.renamed, and broadcasting mesh.peer_updated.
func (h *meshHandler) renamePeer(w http.ResponseWriter, r *http.Request) {
	if h.registry == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh peer registry is not configured", "")
		return
	}
	nodeID := strings.TrimSpace(PathParam(r, "nodeId"))
	if nodeID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "nodeId is required", "nodeId")
		return
	}

	const maxRenameBodyBytes = 8 << 10
	r.Body = http.MaxBytesReader(w, r.Body, maxRenameBodyBytes)
	var in struct {
		Name  string `json:"name"`
		Reset bool   `json:"reset,omitempty"`
	}
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeDomainError(w, r, h.logger, err)
			return
		}
		if errors.Is(err, io.EOF) {
			writeError(w, r, http.StatusBadRequest, "validation_error", "request body must not be empty", "body")
			return
		}
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid JSON payload", "body")
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "unexpected trailing JSON data", "body")
		return
	}

	cleanName := mesh.SanitizePeerName(in.Name)
	if !in.Reset && cleanName == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "name is required unless reset is true", "name")
		return
	}

	updated, err := h.registry.RenamePeer(r.Context(), nodeID, cleanName, in.Reset)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			writeError(w, r, http.StatusNotFound, "peer_not_found", "peer not found", "nodeId")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}

	if h.auditLog != nil {
		detail := updated.Name
		if in.Reset {
			detail = "reset -> " + updated.Name
		}
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "mesh.peer.renamed",
			TargetID: updated.NodeID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   detail,
		})
	}
	if h.broker != nil && !h.registry.HasOnPeerUpdated() {
		h.broker.Publish(events.Event{
			Type: events.TypeMeshPeerUpdated,
			Data: map[string]any{
				"node_id":     updated.NodeID,
				"name":        updated.Name,
				"custom_name": updated.CustomName,
				"urls":        updated.URLs,
				"paired":      updated.Paired,
				"online":      updated.Online,
			},
		})
	}
	writeJSON(w, http.StatusOK, updated)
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
		"node":   h.selfWithAttestation(),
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

// pushFile serves POST /api/v1/mesh/push (Bearer), pushing a local file blob to a single paired peer
// or—when all=true or target_node_id="*"—broadcasting it in parallel to every paired peer.
// If a target peer is temporarily offline and queue_if_offline is enabled (default true),
// the transfer is durably enqueued and 202 Accepted is returned with the queued job(s).
func (h *meshHandler) pushFile(w http.ResponseWriter, r *http.Request) {
	if h.catalog == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh catalog service is not configured", "")
		return
	}
	var in struct {
		FileID         string `json:"file_id"`
		TargetNodeID   string `json:"target_node_id"`
		All            bool   `json:"all,omitempty"`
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
	queueAllowed := in.QueueIfOffline == nil || *in.QueueIfOffline
	targetID := strings.TrimSpace(in.TargetNodeID)
	if in.All || targetID == "*" {
		h.executeBroadcast(w, r, in.FileID, queueAllowed)
		return
	}
	if targetID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "target_node_id is required (or set all=true)", "target_node_id")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	updated, err := h.catalog.PushFileToPeer(r.Context(), ownerID, in.FileID, targetID)
	if err != nil {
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

// broadcastFile serves POST /api/v1/mesh/broadcast (Bearer), broadcasting a local file blob
// in parallel to every paired peer that does not already hold a replica (queuing offline peers).
func (h *meshHandler) broadcastFile(w http.ResponseWriter, r *http.Request) {
	if h.catalog == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh catalog service is not configured", "")
		return
	}
	var in struct {
		FileID         string `json:"file_id"`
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
	queueAllowed := in.QueueIfOffline == nil || *in.QueueIfOffline
	h.executeBroadcast(w, r, in.FileID, queueAllowed)
}

type broadcastFailure struct {
	NodeID string `json:"node_id"`
	Name   string `json:"name,omitempty"`
	Error  string `json:"error"`
}

func (h *meshHandler) executeBroadcast(w http.ResponseWriter, r *http.Request, fileID string, queueAllowed bool) {
	if h.pairing == nil || h.pairing.Peers() == nil || h.fileSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing or file service is not configured", "")
		return
	}
	ctx := r.Context()
	ownerID := UserIDFromContext(ctx)

	file, err := h.fileSvc.GetMetadata(ctx, ownerID, fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if file.StorageKey == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "file blob is not stored locally on this node", "file_id")
		return
	}

	peers, err := h.pairing.Peers().List(ctx)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	pushed := make([]string, 0)
	queued := make([]string, 0)
	skipped := make([]string, 0)
	failed := make([]broadcastFailure, 0)
	jobs := make([]domain.MeshTransferJob, 0)

	targets := make([]domain.TrustedPeer, 0, len(peers))
	for _, p := range peers {
		if slices.Contains(file.Replicas, p.NodeID) {
			skipped = append(skipped, p.NodeID)
			continue
		}
		targets = append(targets, p)
	}

	const maxConcurrentBroadcasts = 4
	sem := make(chan struct{}, maxConcurrentBroadcasts)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, peer := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(p domain.TrustedPeer) {
			defer wg.Done()
			defer func() { <-sem }()

			_, pushErr := h.catalog.PushFileToPeer(ctx, ownerID, fileID, p.NodeID)
			if pushErr == nil {
				mu.Lock()
				pushed = append(pushed, p.NodeID)
				mu.Unlock()
				return
			}
			if h.queue != nil && queueAllowed && mesh.IsTransientTransferError(pushErr) {
				job, qErr := h.queue.Enqueue(ctx, ownerID, fileID, p.NodeID)
				if qErr == nil {
					mu.Lock()
					queued = append(queued, p.NodeID)
					if job != nil {
						jobs = append(jobs, *job)
					}
					mu.Unlock()
					return
				}
			}
			mu.Lock()
			failed = append(failed, broadcastFailure{
				NodeID: p.NodeID,
				Name:   p.Name,
				Error:  pushErr.Error(),
			})
			mu.Unlock()
		}(peer)
	}
	wg.Wait()

	// Refresh file metadata so replicas include all newly completed pushes.
	if latest, err := h.fileSvc.GetMetadata(ctx, ownerID, fileID); err == nil && latest != nil {
		file = latest
	}

	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "file.broadcast",
			TargetID: fileID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("pushed=%d queued=%d skipped=%d failed=%d", len(pushed), len(queued), len(skipped), len(failed)),
		})
	}

	status := http.StatusOK
	if len(queued) > 0 {
		status = http.StatusAccepted
	}
	writeJSON(w, status, map[string]any{
		"broadcast":   true,
		"file_id":     fileID,
		"total_peers": len(peers),
		"pushed":      pushed,
		"queued":      queued,
		"skipped":     skipped,
		"failed":      failed,
		"jobs":        jobs,
		"file":        file,
	})
}

type meshBeamPayload struct {
	ID           string    `json:"id"`
	OwnerID      string    `json:"owner_id"`
	URL          string    `json:"url,omitempty"`
	Title        string    `json:"title,omitempty"`
	Note         string    `json:"note,omitempty"`
	FromNodeID   string    `json:"from_node_id"`
	FromNodeName string    `json:"from_node_name"`
	SentAt       time.Time `json:"sent_at"`
}

func validateBeamURL(raw string) (string, error) {
	u := strings.TrimSpace(raw)
	if u == "" {
		return "", nil
	}
	if len(u) > 2048 {
		return "", domain.NewValidationError("url", "must be at most 2048 characters")
	}
	parsed, err := url.Parse(u)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return "", domain.NewValidationError("url", "must be a valid http:// or https:// URL")
	}
	return u, nil
}

// beam serves POST /api/v1/mesh/beam (Bearer), beaming a URL or short note to one or all paired nodes
// over ML-DSA-87 signed RPC so the receiving device pops a real-time interactive Open/Copy notification.
func (h *meshHandler) beam(w http.ResponseWriter, r *http.Request) {
	if h.pairing == nil || h.pairing.Peers() == nil || h.pairing.Signer() == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_unavailable", "mesh pairing is not configured", "")
		return
	}
	var in struct {
		URL          string `json:"url,omitempty"`
		Title        string `json:"title,omitempty"`
		Note         string `json:"note,omitempty"`
		TargetNodeID string `json:"target_node_id,omitempty"`
		All          bool   `json:"all,omitempty"`
	}
	if err := decodeJSON(r, &in, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	cleanURL, err := validateBeamURL(in.URL)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	cleanTitle := strings.TrimSpace(in.Title)
	if len(cleanTitle) > 160 {
		cleanTitle = cleanTitle[:160]
	}
	cleanNote := strings.TrimSpace(in.Note)
	if len(cleanNote) > 4096 {
		writeError(w, r, http.StatusBadRequest, "validation_error", "note must be at most 4096 characters", "note")
		return
	}
	if cleanURL == "" && cleanNote == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "url or note is required", "url")
		return
	}

	ctx := r.Context()
	ownerID := UserIDFromContext(ctx)
	targetID := strings.TrimSpace(in.TargetNodeID)

	var targets []domain.TrustedPeer
	if in.All || targetID == "*" || targetID == "" {
		peers, err := h.pairing.Peers().List(ctx)
		if err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
		targets = peers
	} else {
		peer, err := h.pairing.Peers().GetByNodeID(ctx, targetID)
		if err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
		targets = []domain.TrustedPeer{*peer}
	}

	var selfInfo mesh.NodeInfo
	if h.registry != nil {
		selfInfo = h.registry.Self()
	}
	beamID, err := domain.NewUUID()
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	payload := meshBeamPayload{
		ID:           beamID,
		OwnerID:      ownerID,
		URL:          cleanURL,
		Title:        cleanTitle,
		Note:         cleanNote,
		FromNodeID:   selfInfo.NodeID,
		FromNodeName: selfInfo.Name,
		SentAt:       h.pairing.Now().UTC(),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	delivered := make([]string, 0, len(targets))
	failed := make([]broadcastFailure, 0)
	var mu sync.Mutex
	var wg sync.WaitGroup

	for _, peer := range targets {
		wg.Add(1)
		go func(p domain.TrustedPeer) {
			defer wg.Done()
			resp, err := mesh.DoSignedPeerJSON(ctx, h.pairing.Signer(), p, http.MethodPost, "/api/v1/mesh/rpc/beam", body, h.pairing.Now())
			if err != nil {
				mu.Lock()
				failed = append(failed, broadcastFailure{NodeID: p.NodeID, Name: p.Name, Error: err.Error()})
				mu.Unlock()
				return
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
				mu.Lock()
				failed = append(failed, broadcastFailure{NodeID: p.NodeID, Name: p.Name, Error: fmt.Sprintf("HTTP %d", resp.StatusCode)})
				mu.Unlock()
				return
			}
			mu.Lock()
			delivered = append(delivered, p.NodeID)
			mu.Unlock()
		}(peer)
	}
	wg.Wait()

	if h.auditLog != nil {
		detail := cleanURL
		if detail == "" {
			detail = "note"
		}
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "mesh.beam",
			TargetID: beamID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("delivered=%d failed=%d target=%s", len(delivered), len(failed), detail),
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"id":          beamID,
		"total_peers": len(targets),
		"delivered":   delivered,
		"failed":      failed,
	})
}

// rpcBeam serves POST /api/v1/mesh/rpc/beam authenticated via PeerAuthMiddleware,
// pushing a real-time mesh.beam SSE event to connected browser clients on the receiving device.
func (h *meshHandler) rpcBeam(w http.ResponseWriter, r *http.Request) {
	peer := MeshPeerFromContext(r.Context())
	if peer == nil {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "authenticated mesh peer required", "")
		return
	}
	var payload meshBeamPayload
	if err := decodeJSON(r, &payload, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	cleanURL, err := validateBeamURL(payload.URL)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if cleanURL == "" && strings.TrimSpace(payload.Note) == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "url or note is required", "url")
		return
	}
	fromName := strings.TrimSpace(payload.FromNodeName)
	if fromName == "" {
		fromName = peer.Name
	}
	if h.broker != nil {
		h.broker.Publish(events.Event{
			Type:   events.TypeMeshBeam,
			UserID: payload.OwnerID,
			Data: map[string]any{
				"id":             payload.ID,
				"url":            cleanURL,
				"title":          strings.TrimSpace(payload.Title),
				"note":           strings.TrimSpace(payload.Note),
				"from_node_id":   peer.NodeID,
				"from_node_name": fromName,
				"sent_at":        payload.SentAt,
			},
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": "delivered"})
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

// pkiStatus serves GET /api/v1/mesh/pki/status (Bearer) exposing local Mesh PKI hierarchy & renewal posture.
func (h *meshHandler) pkiStatus(w http.ResponseWriter, r *http.Request) {
	if h.pki == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_pki_unavailable", "mesh PKI service is not configured", "")
		return
	}
	writeJSON(w, http.StatusOK, h.pki.Status())
}

// pkiChallenge serves POST /api/v1/mesh/pki/challenge enforcing TLS 1.3 channel binding.
func (h *meshHandler) pkiChallenge(w http.ResponseWriter, r *http.Request) {
	if h.pki == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_pki_unavailable", "mesh PKI service is not configured", "")
		return
	}
	var req mesh.PKIChallengeRequest
	if err := decodeJSON(r, &req, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	resp, err := h.pki.IssueChallenge(r.Context(), r.TLS, req)
	if err != nil {
		if errors.Is(err, mesh.ErrTLS13Required) {
			writeError(w, r, http.StatusUpgradeRequired, "tls13_required", err.Error(), "")
			return
		}
		if errors.Is(err, mesh.ErrPKIRateLimited) {
			writeError(w, r, http.StatusTooManyRequests, "rate_limited", err.Error(), "")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

// pkiEnroll serves POST /api/v1/mesh/pki/enroll and /api/v1/mesh/pki/renew enforcing TLS 1.3 channel binding
// and ML-DSA-87 challenge-response authentication before zero-trust Sub-CA CSR signing.
func (h *meshHandler) pkiEnroll(action string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if h.pki == nil {
			writeError(w, r, http.StatusNotImplemented, "mesh_pki_unavailable", "mesh PKI service is not configured", "")
			return
		}
		var req mesh.PKIEnrollRequest
		if err := decodeJSON(r, &req, 128<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
		resp, err := h.pki.HandleEnroll(r.Context(), r.TLS, req)
		if err != nil {
			if errors.Is(err, mesh.ErrTLS13Required) {
				writeError(w, r, http.StatusUpgradeRequired, "tls13_required", err.Error(), "")
				return
			}
			writeDomainError(w, r, h.logger, err)
			return
		}
		if h.auditLog != nil {
			_, _ = h.auditLog.Record(audit.RecordInput{
				ActorID:  req.NodeID,
				Action:   action,
				TargetID: resp.MeshID,
				RemoteIP: lan.ClientIPString(r, h.trustedProxies),
				Detail:   fmt.Sprintf("epoch=%d has_cross_cert=%t", resp.Epoch, len(resp.CrossCertPEM) > 0),
			})
		}
		writeJSON(w, http.StatusOK, resp)
	}
}

// pkiStandbyCrossCert serves POST /api/v1/mesh/pki/standby-crosscert enforcing TLS 1.3 channel binding
// and ML-DSA-87 peer authentication to issue a 90-day Name-Constrained CrossCert(CA2 by CA1).
func (h *meshHandler) pkiStandbyCrossCert(w http.ResponseWriter, r *http.Request) {
	if h.pki == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_pki_unavailable", "mesh PKI service is not configured", "")
		return
	}
	var req mesh.PKIStandbyRequest
	if err := decodeJSON(r, &req, 128<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	resp, err := h.pki.HandleStandbyCrossCert(r.Context(), r.TLS, req)
	if err != nil {
		if errors.Is(err, mesh.ErrTLS13Required) {
			writeError(w, r, http.StatusUpgradeRequired, "tls13_required", err.Error(), "")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  req.NodeID,
			Action:   "mesh.pki.standby_crosscert",
			TargetID: resp.MeshID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("epoch=%d", resp.Epoch),
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// pkiRotateRoot serves POST /api/v1/mesh/pki/rotate-root (Bearer) performing zero-downtime Root CA rotation.
func (h *meshHandler) pkiRotateRoot(w http.ResponseWriter, r *http.Request) {
	if h.pki == nil {
		writeError(w, r, http.StatusNotImplemented, "mesh_pki_unavailable", "mesh PKI service is not configured", "")
		return
	}
	if !requireSudo(w, r, h.tokens) {
		return
	}
	res, err := h.pki.RotateRootCA(r.Context())
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "mesh.pki.rotate_root",
			TargetID: res.NewFingerprintSHA256,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("transition_cross=%t upgraded_v1=%t", res.HasTransitionCross, res.UpgradedFromV1),
		})
	}
	writeJSON(w, http.StatusOK, res)
}
