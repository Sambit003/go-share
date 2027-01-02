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

const (
	beamFileOfferTTL   = 5 * time.Minute
	maxDevicesPerUser  = 64
	maxTotalDeviceKeys = 8192
)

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
	deviceOwners map[string]string               // deviceID -> primary owner userID (never overwritten across users)
	userDevices  map[string]map[string]time.Time // userID -> deviceID -> lastSeen (per-user bounded)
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
		userDevices:    make(map[string]map[string]time.Time),
	}
}

func sanitizeClientDeviceID(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > 128 {
		return ""
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= 0x20 || c >= 0x7f || c == ':' || c == '/' || c == '\\' {
			return ""
		}
	}
	return s
}

func parseClientHintModel(header string) string {
	return presence.ParseClientHintModel(header)
}

func sanitizeDeviceLabel(raw string) string {
	return presence.SanitizeDeviceLabel(raw)
}

func parseClientHintPlatform(header string) string {
	raw := presence.ParseClientHintModel(header)
	switch strings.ToLower(raw) {
	case "android":
		return "android"
	case "ios":
		return "ios"
	case "macos":
		return "macos"
	case "windows":
		return "windows"
	case "linux":
		return "linux"
	case "chrome os", "chromeos":
		return "chromeos"
	default:
		return ""
	}
}

// resolveRequestDeviceIdentity resolves (deviceName, deviceModel, platform) from explicit
// client fields, HTTP Client Hints (Sec-CH-UA-Model / Sec-CH-UA-Platform), and User-Agent.
// When deviceName is generic and a real hardware model is detected, deviceName upgrades to deviceModel.
func resolveRequestDeviceIdentity(r *http.Request, rawName, rawModel, rawPlatform string) (deviceName, deviceModel, platform string) {
	var ua string
	if r != nil {
		ua = r.UserAgent()
	}
	parsedName, parsedPlatform := presence.ParseDeviceLabel(ua)

	deviceModel = parseClientHintModel(rawModel)
	if deviceModel == "" && r != nil {
		deviceModel = parseClientHintModel(r.Header.Get("Sec-CH-UA-Model"))
	}
	if deviceModel == "" && ua != "" {
		deviceModel = presence.ExtractUADeviceModel(ua)
	}

	deviceName = sanitizeDeviceLabel(rawName)
	if deviceName == "" {
		if deviceModel != "" {
			deviceName = deviceModel
		} else {
			deviceName = parsedName
		}
	} else if presence.IsGenericDeviceName(deviceName) && deviceModel != "" {
		deviceName = deviceModel
	}

	platform = strings.ToLower(sanitizeDeviceLabel(rawPlatform))
	if platform == "" {
		platform = parsedPlatform
	}
	if (platform == "" || platform == "unknown") && r != nil {
		if hintPlat := parseClientHintPlatform(r.Header.Get("Sec-CH-UA-Platform")); hintPlat != "" {
			platform = hintPlat
		}
	}
	return deviceName, deviceModel, platform
}

// claimOwner binds deviceID to userID if unowned or already owned by userID.
// Returns false without mutating ownership if deviceID is already bound to a different user,
// defeating cross-user device hijack & revocation attacks (F-03).
func (h *deviceHandler) claimOwner(deviceID, userID string) bool {
	did := strings.TrimSpace(deviceID)
	uid := strings.TrimSpace(userID)
	if did == "" || uid == "" {
		return false
	}
	now := time.Now().UTC()

	h.ownerMu.Lock()
	defer h.ownerMu.Unlock()

	if existing, ok := h.deviceOwners[did]; ok && existing != uid {
		return false
	}
	uMap := h.userDevices[uid]
	if uMap == nil {
		if len(h.deviceOwners) >= maxTotalDeviceKeys {
			return false
		}
		uMap = make(map[string]time.Time)
		h.userDevices[uid] = uMap
	}
	if _, alreadyTracked := uMap[did]; !alreadyTracked && len(uMap) >= maxDevicesPerUser {
		// Evict only the caller's own oldest device entry so one user can never evict another user's devices.
		var oldestDID string
		var oldestSeen time.Time
		for candDID, seen := range uMap {
			if oldestDID == "" || seen.Before(oldestSeen) {
				oldestDID = candDID
				oldestSeen = seen
			}
		}
		if oldestDID != "" {
			delete(uMap, oldestDID)
			if h.deviceOwners[oldestDID] == uid {
				delete(h.deviceOwners, oldestDID)
			}
		}
	}
	uMap[did] = now
	h.deviceOwners[did] = uid
	return true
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

func (h *deviceHandler) disconnectUserDevice(userID, deviceID string) {
	if h.presence != nil && userID != "" && deviceID != "" {
		h.presence.ForceDisconnect(userID, deviceID)
	}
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

// rename serves PATCH /api/v1/devices/{deviceId} (Bearer), strictly verifying that the
// authenticated caller owns deviceId, sanitizing device_name, updating presence.Registry
// (which broadcasts device.updated over SSE), and returning the updated DeviceSession JSON.
func (h *deviceHandler) rename(w http.ResponseWriter, r *http.Request) {
	if h.presence == nil {
		writeError(w, r, http.StatusNotImplemented, "devices_unavailable", "device presence is not configured", "")
		return
	}
	deviceID := strings.TrimSpace(PathParam(r, "deviceId"))
	if deviceID == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "deviceId is required", "deviceId")
		return
	}
	var in struct {
		DeviceName string `json:"device_name"`
	}
	if err := decodeJSON(r, &in, 8<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	cleanName := sanitizeDeviceLabel(in.DeviceName)
	if cleanName == "" {
		writeError(w, r, http.StatusBadRequest, "validation_error", "device_name is required", "device_name")
		return
	}

	userID := UserIDFromContext(r.Context())
	// Strictly owner-scoped: neither another member nor an admin may rename someone else's device.
	if owner, known := h.knownOwner(deviceID); known && owner != userID {
		writeError(w, r, http.StatusForbidden, "forbidden", "cannot rename another user's device", "")
		return
	}
	if _, owned := h.presence.Get(userID, deviceID); !owned {
		if h.presence.IsOwnedByOther(userID, deviceID) {
			writeError(w, r, http.StatusForbidden, "forbidden", "cannot rename another user's device", "")
			return
		}
		writeError(w, r, http.StatusNotFound, "not_found", "device not found", "deviceId")
		return
	}

	updated, ok := h.presence.Rename(userID, deviceID, cleanName)
	if !ok || updated == nil {
		writeError(w, r, http.StatusNotFound, "not_found", "device not found", "deviceId")
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   "device.rename",
			TargetID: deviceID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   cleanName,
		})
	}
	writeJSON(w, http.StatusOK, updated)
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
		h.tokens.RevokeUserDevice(targetUserID, deviceID)
		if callerRole == domain.RoleAdmin {
			h.tokens.RevokeDevice(deviceID)
		}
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
		resolvedName, _, _ := resolveRequestDeviceIdentity(r, "", "", "")
		if resolvedName != "" && resolvedName != "Unknown Device" {
			fromDevice = resolvedName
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
