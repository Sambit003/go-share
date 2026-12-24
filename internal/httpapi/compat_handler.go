package httpapi

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/compat/localsend"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/service"
)

type compatHandler struct {
	localSend      *localsend.Bridge
	fileSvc        *service.FileService
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// getLocalSendStatus serves GET /api/v1/system/compat/localsend (RequireAdmin).
func (h *compatHandler) getLocalSendStatus(w http.ResponseWriter, r *http.Request) {
	if h.localSend == nil {
		writeJSON(w, http.StatusOK, localsend.Status{
			Enabled:      false,
			Running:      false,
			Alias:        "Go-Share",
			Port:         localsend.DefaultPort,
			TargetFolder: localsend.DefaultTargetFolder,
		})
		return
	}
	writeJSON(w, http.StatusOK, h.localSend.Status())
}

// updateLocalSendConfig serves PATCH /api/v1/system/compat/localsend (RequireAdmin),
// toggling or reconfiguring the LocalSend v2.1 bridge live at runtime without restarting Go-Share.
func (h *compatHandler) updateLocalSendConfig(w http.ResponseWriter, r *http.Request) {
	if h.localSend == nil {
		writeError(w, r, http.StatusNotImplemented, "localsend_unavailable", "LocalSend compatibility bridge is not configured", "")
		return
	}
	var in localsend.ConfigUpdate
	if err := decodeJSON(r, &in, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	status, err := h.localSend.UpdateConfig(in)
	if err != nil {
		var valErr *domain.ValidationError
		if errors.As(err, &valErr) {
			writeDomainError(w, r, h.logger, err)
			return
		}
		writeError(w, r, http.StatusInternalServerError, "localsend_error", err.Error(), "")
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "compat.localsend.update",
			TargetID: "localsend",
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("enabled=%t running=%t auto_accept=%t pin_enabled=%t folder=%s", status.Enabled, status.Running, status.AutoAccept, status.PINEnabled, status.TargetFolder),
		})
	}
	writeJSON(w, http.StatusOK, status)
}

// decideLocalSendSession serves POST /api/v1/compat/localsend/sessions/{id}/decision (RequireAdmin).
func (h *compatHandler) decideLocalSendSession(w http.ResponseWriter, r *http.Request) {
	if h.localSend == nil {
		writeError(w, r, http.StatusNotImplemented, "localsend_unavailable", "LocalSend compatibility bridge is not configured", "")
		return
	}
	sessionID := strings.TrimSpace(PathParam(r, "id"))
	if sessionID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "session id is required", "id")
		return
	}
	var in struct {
		Accept bool `json:"accept"`
	}
	if err := decodeJSON(r, &in, 4<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	decision, err := h.localSend.DecideSession(sessionID, in.Accept)
	if err != nil {
		switch {
		case errors.Is(err, localsend.ErrSessionNotFound):
			writeError(w, r, http.StatusNotFound, "not_found", "LocalSend session not found or expired", "id")
		case errors.Is(err, localsend.ErrSessionAlreadyResolved):
			writeError(w, r, http.StatusConflict, "already_resolved", "LocalSend session has already been resolved", "id")
		default:
			writeError(w, r, http.StatusInternalServerError, "internal_error", "failed to resolve LocalSend session", "")
		}
		return
	}

	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "localsend_decision",
			TargetID: sessionID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   decision,
		})
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": decision})
}

// sendToLocalSendPeer serves POST /api/v1/compat/localsend/send (RequireAuth, owner check, rate-limited),
// streaming a decrypted Vault file directly to a discovered pure-LAN LocalSend v2.x peer.
func (h *compatHandler) sendToLocalSendPeer(w http.ResponseWriter, r *http.Request) {
	if h.localSend == nil || h.fileSvc == nil {
		writeError(w, r, http.StatusNotImplemented, "localsend_unavailable", "LocalSend compatibility bridge is not configured", "")
		return
	}
	if !h.localSend.IsRunning() {
		writeError(w, r, http.StatusConflict, "localsend_disabled", "LocalSend compatibility bridge is not enabled", "")
		return
	}

	var in struct {
		PeerID string `json:"peer_id"`
		FileID string `json:"file_id"`
		PIN    string `json:"pin,omitempty"`
	}
	if err := decodeJSON(r, &in, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	peerID := strings.TrimSpace(in.PeerID)
	if peerID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "peer_id is required", "peer_id")
		return
	}
	if !domain.IsValidUUID(in.FileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file_id", "file_id")
		return
	}

	peer, ok := h.localSend.GetPeer(peerID)
	if !ok {
		writeError(w, r, http.StatusNotFound, "peer_not_found", "LocalSend peer not found or offline", "peer_id")
		return
	}

	userID := UserIDFromContext(r.Context())
	file, err := h.fileSvc.GetMetadata(r.Context(), userID, in.FileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !file.IsActive() {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}
	if file.OwnerID != userID {
		writeError(w, r, http.StatusForbidden, "forbidden", "only the file owner can send this file to a LocalSend device", "")
		return
	}
	if file.EncryptionMode != domain.EncryptionManaged && file.EncryptionMode != domain.EncryptionNone {
		writeError(w, r, http.StatusBadRequest, "send_requires_managed_encryption", "LocalSend outbound transfer is only available for managed or unencrypted files", "")
		return
	}

	res, err := h.fileSvc.Download(r.Context(), userID, file.ID, "")
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	defer res.Reader.Close()

	meta := localsend.FileMetadata{
		ID:       file.ID,
		FileName: file.Name,
		Size:     file.Size,
		FileType: file.ContentType,
		SHA256:   file.SHA256,
	}
	// Clear the main http.Server WriteTimeout so waiting up to 60s for remote approval
	// plus streaming a large decrypted Vault file over Wi-Fi is not aborted mid-transfer.
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	if err := h.localSend.SendFile(r.Context(), peer, meta, res.Reader, in.PIN); err != nil {
		switch {
		case errors.Is(err, localsend.ErrPINRequired):
			writeError(w, r, http.StatusUnauthorized, "pin_required", "LocalSend peer requires a PIN", "pin")
		case errors.Is(err, localsend.ErrPeerDeclined):
			writeError(w, r, http.StatusForbidden, "peer_declined", "LocalSend peer declined the transfer", "")
		case errors.Is(err, localsend.ErrNonLANPeer):
			writeError(w, r, http.StatusForbidden, "lan_access_denied", "LocalSend target peer is outside pure-LAN addresses", "")
		case errors.Is(err, localsend.ErrFingerprintMismatch):
			writeError(w, r, http.StatusBadGateway, "fingerprint_mismatch", "LocalSend peer TLS certificate fingerprint mismatch", "")
		default:
			if h.logger != nil {
				h.logger.Warn("LocalSend outbound transfer failed", "peer_id", peer.ID, "file_id", file.ID, "error", err)
			}
			writeError(w, r, http.StatusBadGateway, "transfer_failed", "failed to send file to LocalSend peer", "")
		}
		return
	}

	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   "localsend_send",
			TargetID: file.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("peer=%s(%s) file=%s size=%d", peer.Alias, peer.IP, file.Name, file.Size),
		})
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "sent"})
}
