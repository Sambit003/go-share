package httpapi

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/presence"
	"go-share/internal/service"
)

const beamFileOfferTTL = 5 * time.Minute

type deviceHandler struct {
	presence       *presence.Registry
	tokens         *auth.TokenManager
	fileSvc        *service.FileService
	mediaH         *mediaHandler
	broker         *events.Broker
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	nodeName       string
	logger         *slog.Logger

	ownerMu      sync.RWMutex
	deviceOwners map[string]string // deviceID -> userID
}

func newDeviceHandler(
	pres *presence.Registry,
	tokens *auth.TokenManager,
	fileSvc *service.FileService,
	mediaH *mediaHandler,
	broker *events.Broker,
	auditLog *audit.Logger,
	trustedProxies []netip.Prefix,
	nodeName string,
	logger *slog.Logger,
) *deviceHandler {
	return &deviceHandler{
		presence:       pres,
		tokens:         tokens,
		fileSvc:        fileSvc,
		mediaH:         mediaH,
		broker:         broker,
		auditLog:       auditLog,
		trustedProxies: trustedProxies,
		nodeName:       nodeName,
		logger:         logger,
		deviceOwners:   make(map[string]string),
	}
}

func (h *deviceHandler) recordOwner(deviceID, userID string) {
	did := strings.TrimSpace(deviceID)
	uid := strings.TrimSpace(userID)
	if did == "" || uid == "" {
		return
	}
	h.ownerMu.Lock()
	if len(h.deviceOwners) > 8192 {
		// Bounded eviction if ever saturated.
		for k := range h.deviceOwners {
			delete(h.deviceOwners, k)
			if len(h.deviceOwners) <= 4096 {
				break
			}
		}
	}
	h.deviceOwners[did] = uid
	h.ownerMu.Unlock()
}

func (h *deviceHandler) knownOwner(deviceID string) (string, bool) {
	did := strings.TrimSpace(deviceID)
	if did == "" {
		return "", false
	}
	h.ownerMu.RLock()
	uid, ok := h.deviceOwners[did]
	h.ownerMu.RUnlock()
	return uid, ok
}

// list serves GET /api/v1/devices (Bearer) returning caller's live connected devices.
func (h *deviceHandler) list(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())
	devices := []presence.Device{}
	if h.presence != nil {
		devices = h.presence.List(userID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"devices": devices})
}

// revoke serves DELETE /api/v1/devices/{deviceId} (Bearer), immediately terminating any active
// SSE streams for that device and adding deviceId to the JWT DeviceRevocationList.
func (h *deviceHandler) revoke(w http.ResponseWriter, r *http.Request) {
	deviceID := strings.TrimSpace(PathParam(r, "deviceId"))
	if deviceID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "deviceId is required", "deviceId")
		return
	}
	userID := UserIDFromContext(r.Context())
	callerRole := UserRoleFromContext(r.Context())
	callerDeviceID := DeviceIDFromContext(r.Context())

	owner, ok := h.knownOwner(deviceID)
	if !ok && h.presence != nil {
		if _, found := h.presence.Get(userID, deviceID); found {
			owner, ok = userID, true
		}
	}
	if ok {
		if owner != userID && callerRole != domain.RoleAdmin {
			writeError(w, r, http.StatusForbidden, "forbidden", "cannot revoke another user's device", "")
			return
		}
	} else if callerRole != domain.RoleAdmin && callerDeviceID != deviceID {
		writeError(w, r, http.StatusNotFound, "not_found", "device not found", "deviceId")
		return
	}

	targetUserID := userID
	if ok && owner != "" {
		targetUserID = owner
	}
	if h.presence != nil {
		h.presence.ForceDisconnect(targetUserID, deviceID)
	}
	if h.tokens != nil {
		h.tokens.RevokeDevice(deviceID)
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   "device.revoke",
			TargetID: deviceID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

// beamFile serves POST /api/v1/devices/{deviceId}/beam-file (Bearer), verifying file ownership,
// minting a 5-minute single-use download grant, and pushing a real-time device.file_offer SSE
// notification strictly to the caller's connected device.
func (h *deviceHandler) beamFile(w http.ResponseWriter, r *http.Request) {
	if h.presence == nil || h.fileSvc == nil || h.mediaH == nil {
		writeError(w, r, http.StatusNotImplemented, "beam_unavailable", "device file beaming is not configured", "")
		return
	}
	deviceID := strings.TrimSpace(PathParam(r, "deviceId"))
	if deviceID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "deviceId is required", "deviceId")
		return
	}

	var in struct {
		FileID string `json:"file_id"`
	}
	if err := decodeJSON(r, &in, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !domain.IsValidUUID(in.FileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file_id", "file_id")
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
		writeError(w, r, http.StatusForbidden, "forbidden", "only the file owner can beam this file", "")
		return
	}
	if file.EncryptionMode != domain.EncryptionManaged && file.EncryptionMode != domain.EncryptionNone {
		writeError(w, r, http.StatusBadRequest, "beam_requires_passphrase", "direct device beaming is only available for managed or unencrypted files", "")
		return
	}

	dev, ok := h.presence.Get(userID, deviceID)
	if !ok {
		if owner, known := h.knownOwner(deviceID); known && owner != userID {
			writeError(w, r, http.StatusForbidden, "forbidden", "target device belongs to another user", "")
			return
		}
		writeError(w, r, http.StatusNotFound, "device_not_connected", "target device is not currently connected", "deviceId")
		return
	}

	downloadURL, exp, err := h.mediaH.issueOneTimeGrant(r, userID, file.ID, beamFileOfferTTL)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	fromDevice := ""
	if callerDevID := DeviceIDFromContext(r.Context()); callerDevID != "" {
		if callerDev, found := h.presence.Get(userID, callerDevID); found {
			fromDevice = callerDev.DeviceName
		}
	}
	if fromDevice == "" {
		parsedName, _ := presence.ParseDeviceLabel(r.UserAgent())
		if parsedName != "" && parsedName != "Unknown Device" {
			fromDevice = parsedName
		} else if h.nodeName != "" {
			fromDevice = h.nodeName
		} else {
			fromDevice = "Go-Share"
		}
	}

	if h.broker != nil {
		h.broker.PublishToDevice(userID, dev.DeviceID, events.Event{
			Type: events.TypeDeviceFileOffer,
			Data: map[string]any{
				"device_id":        dev.DeviceID,
				"file_id":          file.ID,
				"filename":         file.Name,
				"size_bytes":       file.Size,
				"mime_type":        file.ContentType,
				"download_url":     downloadURL,
				"from_device":      fromDevice,
				"from_device_name": fromDevice,
				"expires_at":       exp,
			},
		})
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   "device.beam_file",
			TargetID: dev.DeviceID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   file.Name,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":       "sent",
		"offered":      true,
		"download_url": downloadURL,
	})
}
