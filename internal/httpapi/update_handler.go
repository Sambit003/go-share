package httpapi

import (
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/updater"
)

const (
	maxRelayedMultipartOverhead int64 = 4 << 20
	maxRelayedMultipartParts          = 16
)

type updateHandler struct {
	updater         *updater.Orchestrator
	tokens          *auth.TokenManager
	pairing         *mesh.PairingService
	activeTransfers func() int64
	auditLog        *audit.Logger
	trustedProxies  []netip.Prefix
	logger          *slog.Logger
}

// getStatus serves GET /api/v1/system/update (RequireAdmin).
func (h *updateHandler) getStatus(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, r, http.StatusNotImplemented, "update_unavailable", "auto-update service is not configured", "")
		return
	}
	writeJSON(w, http.StatusOK, h.updater.Status())
}

// updateConfig serves PATCH /api/v1/system/update/config (RequireAdmin).
func (h *updateHandler) updateConfig(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, r, http.StatusNotImplemented, "update_unavailable", "auto-update service is not configured", "")
		return
	}
	var upd updater.ConfigUpdate
	if err := decodeJSON(r, &upd, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	snap, err := h.updater.UpdateConfig(upd)
	if err != nil {
		if errors.Is(err, updater.ErrInvalidConfig) {
			writeError(w, r, http.StatusBadRequest, "validation_error", err.Error(), "")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "system.update.config",
			TargetID: "updater",
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("mode=%s interval_seconds=%d allow_mesh=%t", snap.Mode, snap.IntervalSeconds, snap.AllowMesh),
		})
	}
	writeJSON(w, http.StatusOK, snap)
}

// checkNow serves POST /api/v1/system/update/check (RequireAdmin).
func (h *updateHandler) checkNow(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, r, http.StatusNotImplemented, "update_unavailable", "auto-update service is not configured", "")
		return
	}
	snap, err := h.updater.CheckNow(r.Context())
	if err != nil && snap.CheckError == "" {
		snap.CheckError = err.Error()
	}
	writeJSON(w, http.StatusOK, snap)
}

// startRollout serves POST /api/v1/system/update/rollout (RequireAdmin + X-GoShare-Sudo).
func (h *updateHandler) startRollout(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, r, http.StatusNotImplemented, "update_unavailable", "auto-update service is not configured", "")
		return
	}
	if !requireSudo(w, r, h.tokens) {
		return
	}
	var req updater.RolloutRequest
	if err := decodeJSON(r, &req, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	rollout, err := h.updater.StartRollout(r.Context(), req)
	if err != nil {
		h.writeUpdaterError(w, r, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "system.update.rollout",
			TargetID: rollout.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("scope=%s target_version=%s force=%t", rollout.Scope, req.TargetVersion, req.Force),
		})
	}
	writeJSON(w, http.StatusAccepted, rollout)
}

// meshUpdateStatus serves GET /api/v1/mesh/update/status (ML-DSA-87 PeerAuthMiddleware).
func (h *updateHandler) meshUpdateStatus(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, r, http.StatusNotImplemented, "update_unavailable", "auto-update service is not configured", "")
		return
	}
	st := h.updater.PeerStatus()
	if h.activeTransfers != nil {
		if active := int(h.activeTransfers()); active > st.ActiveTransfers {
			st.ActiveTransfers = active
		}
	}
	writeJSON(w, http.StatusOK, st)
}

// meshUpdateApply serves POST /api/v1/mesh/update/apply with streaming ML-DSA-87 verification.
// The multipart payload is spooled to a bounded temporary file while tee-hashing SHA-384 and
// compared against the ML-DSA-87 signed X-GoShare-Body-SHA384 header BEFORE parsing any form
// fields or invoking Orchestrator.ApplyRelayedArchive (zero full-archive RAM buffering).
func (h *updateHandler) meshUpdateApply(w http.ResponseWriter, r *http.Request) {
	if h.updater == nil {
		writeError(w, r, http.StatusNotImplemented, "update_unavailable", "auto-update service is not configured", "")
		return
	}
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

	bodySHA384 := strings.ToLower(strings.TrimSpace(r.Header.Get(mesh.HeaderBodySHA384)))
	if len(bodySHA384) != 96 {
		writeError(w, r, http.StatusUnauthorized, "invalid_peer_signature", "missing or invalid X-GoShare-Body-SHA384 header", "")
		return
	}
	if _, hexErr := hex.DecodeString(bodySHA384); hexErr != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid_peer_signature", "invalid X-GoShare-Body-SHA384 hex digest", "")
		return
	}
	if err := mesh.VerifyPeerRequestHash(peer, r, bodySHA384, h.pairing.Now()); err != nil {
		writeError(w, r, http.StatusUnauthorized, "invalid_peer_signature", "invalid or expired ML-DSA-87 peer RPC signature", "")
		return
	}

	peerSt := h.updater.PeerStatus()
	if !peerSt.AllowMesh {
		h.writeUpdaterError(w, r, updater.ErrMeshUpdateDisabled)
		return
	}
	if !peerSt.CanSelfUpdate {
		h.writeUpdaterError(w, r, updater.ErrSelfUpdateUnsupported)
		return
	}
	if peerSt.State == updater.RolloutStateRunning {
		h.writeUpdaterError(w, r, updater.ErrRolloutInProgress)
		return
	}

	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || !strings.EqualFold(mediaType, "multipart/form-data") || strings.TrimSpace(params["boundary"]) == "" {
		writeError(w, r, http.StatusBadRequest, "invalid_multipart", "Content-Type must be multipart/form-data with boundary", "")
		return
	}

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)

	maxBodyBytes := updater.MaxUpdateArchiveSize + maxRelayedMultipartOverhead
	tmpBody, err := os.CreateTemp("", "goshare-mesh-update-body-*")
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	tmpBodyPath := tmpBody.Name()
	defer func() {
		_ = tmpBody.Close()
		_ = os.Remove(tmpBodyPath)
	}()

	bodyHasher := sha512.New384()
	written, copyErr := io.Copy(io.MultiWriter(tmpBody, bodyHasher), io.LimitReader(r.Body, maxBodyBytes+1))
	if copyErr != nil {
		writeError(w, r, http.StatusBadRequest, "read_error", "failed to read relayed update payload", "")
		return
	}
	if written > maxBodyBytes {
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "relayed update payload exceeds maximum allowed size", "")
		return
	}

	actualSHA384 := hex.EncodeToString(bodyHasher.Sum(nil))
	if subtle.ConstantTimeCompare([]byte(actualSHA384), []byte(bodySHA384)) != 1 {
		writeError(w, r, http.StatusUnauthorized, "invalid_peer_signature", "relayed update body SHA-384 does not match signed header", "")
		return
	}

	if _, err := tmpBody.Seek(0, io.SeekStart); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	req, archiveFile, archivePath, parseStatus, parseCode, parseMsg := parseRelayedUpdateMultipart(tmpBody, params["boundary"])
	if archiveFile != nil {
		defer func() {
			_ = archiveFile.Close()
			_ = os.Remove(archivePath)
		}()
	}
	if parseStatus != 0 {
		writeError(w, r, parseStatus, parseCode, parseMsg, "")
		return
	}

	if err := h.updater.ApplyRelayedArchive(r.Context(), req); err != nil {
		h.writeUpdaterError(w, r, err)
		return
	}
	if cleanTag, nErr := updater.NormalizeReleaseTag(req.TargetVersion); nErr == nil {
		req.TargetVersion = cleanTag
	}

	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  peer.NodeID,
			Action:   "mesh.update.apply",
			TargetID: req.TargetVersion,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("peer=%s asset=%s force=%t", peer.Name, req.AssetName, req.Force),
		})
	}
	writeJSON(w, http.StatusAccepted, map[string]any{
		"status":         "accepted",
		"target_version": req.TargetVersion,
	})
}

func parseRelayedUpdateMultipart(r io.Reader, boundary string) (
	req updater.RelayedArchiveRequest,
	archiveFile *os.File,
	archivePath string,
	errStatus int,
	errCode string,
	errMsg string,
) {
	mr := multipart.NewReader(r, boundary)
	partCount := 0

	readBoundedPart := func(p *multipart.Part, limit int64) ([]byte, bool, error) {
		data, err := io.ReadAll(io.LimitReader(p, limit+1))
		if err != nil {
			return nil, false, err
		}
		if int64(len(data)) > limit {
			return nil, true, nil
		}
		return data, false, nil
	}

	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return req, archiveFile, archivePath, http.StatusBadRequest, "invalid_multipart", "failed to parse relayed update multipart body"
		}
		partCount++
		if partCount > maxRelayedMultipartParts {
			_ = part.Close()
			return req, archiveFile, archivePath, http.StatusBadRequest, "invalid_multipart", "too many multipart fields in relayed update"
		}

		switch part.FormName() {
		case "tag":
			raw, tooBig, rErr := readBoundedPart(part, 128)
			_ = part.Close()
			if rErr != nil || tooBig {
				return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "invalid tag field"
			}
			req.TargetVersion = strings.TrimSpace(string(raw))
		case "asset_name":
			raw, tooBig, rErr := readBoundedPart(part, 256)
			_ = part.Close()
			if rErr != nil || tooBig {
				return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "invalid asset_name field"
			}
			req.AssetName = strings.TrimSpace(string(raw))
		case "force":
			raw, tooBig, rErr := readBoundedPart(part, 16)
			_ = part.Close()
			if rErr != nil || tooBig {
				return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "invalid force field"
			}
			v := strings.TrimSpace(string(raw))
			if v != "" {
				b, bErr := strconv.ParseBool(v)
				if bErr != nil {
					return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "force must be a boolean"
				}
				req.Force = b
			}
		case "sums":
			raw, tooBig, rErr := readBoundedPart(part, updater.MaxUpdateMetadataSize)
			_ = part.Close()
			if rErr != nil {
				return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "failed to read sums field"
			}
			if tooBig {
				return req, archiveFile, archivePath, http.StatusRequestEntityTooLarge, "payload_too_large", "sums field exceeds 1 MiB limit"
			}
			req.SumsBytes = raw
		case "manifest":
			raw, tooBig, rErr := readBoundedPart(part, updater.MaxUpdateMetadataSize)
			_ = part.Close()
			if rErr != nil {
				return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "failed to read manifest field"
			}
			if tooBig {
				return req, archiveFile, archivePath, http.StatusRequestEntityTooLarge, "payload_too_large", "manifest field exceeds 1 MiB limit"
			}
			req.ManifestBytes = raw
		case "archive":
			if archiveFile != nil {
				_ = part.Close()
				return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "multiple archive parts are not supported"
			}
			tmp, tErr := os.CreateTemp("", "goshare-mesh-update-archive-*")
			if tErr != nil {
				_ = part.Close()
				return req, archiveFile, archivePath, http.StatusInternalServerError, "internal_error", "failed to allocate temporary archive file"
			}
			archiveFile = tmp
			archivePath = tmp.Name()
			n, cErr := io.Copy(tmp, io.LimitReader(part, updater.MaxUpdateArchiveSize+1))
			_ = part.Close()
			if cErr != nil {
				return req, archiveFile, archivePath, http.StatusBadRequest, "invalid_multipart", "failed to read archive part"
			}
			if n == 0 {
				return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "archive part is empty"
			}
			if n > updater.MaxUpdateArchiveSize {
				return req, archiveFile, archivePath, http.StatusRequestEntityTooLarge, "payload_too_large", "relayed archive exceeds 256 MiB limit"
			}
			if _, sErr := tmp.Seek(0, io.SeekStart); sErr != nil {
				return req, archiveFile, archivePath, http.StatusInternalServerError, "internal_error", "failed to rewind archive file"
			}
			req.ArchiveReader = tmp
		default:
			_, _ = io.Copy(io.Discard, io.LimitReader(part, 64<<10))
			_ = part.Close()
		}
	}

	if req.TargetVersion == "" {
		return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "tag field is required"
	}
	if req.ArchiveReader == nil {
		return req, archiveFile, archivePath, http.StatusBadRequest, "validation_error", "archive field is required"
	}
	return req, archiveFile, archivePath, 0, "", ""
}

func (h *updateHandler) writeUpdaterError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, updater.ErrRolloutInProgress):
		writeError(w, r, http.StatusConflict, "rollout_in_progress", err.Error(), "")
	case errors.Is(err, updater.ErrMeshUpdateDisabled):
		writeError(w, r, http.StatusForbidden, "mesh_update_disabled", err.Error(), "")
	case errors.Is(err, updater.ErrInvalidConfig):
		writeError(w, r, http.StatusBadRequest, "validation_error", err.Error(), "")
	case errors.Is(err, updater.ErrDowngradeNotAllowed):
		writeError(w, r, http.StatusBadRequest, "downgrade_not_allowed", err.Error(), "")
	case errors.Is(err, updater.ErrAlreadyUpToDate):
		writeError(w, r, http.StatusBadRequest, "already_up_to_date", err.Error(), "")
	case errors.Is(err, updater.ErrSelfUpdateUnsupported):
		writeError(w, r, http.StatusBadRequest, "self_update_unsupported", err.Error(), "")
	default:
		writeError(w, r, http.StatusBadRequest, "update_error", err.Error(), "")
	}
}
