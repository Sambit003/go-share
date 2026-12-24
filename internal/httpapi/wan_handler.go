package httpapi

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"

	"go-share/internal/audit"
	"go-share/internal/lan"
	"go-share/internal/wan"
)

type wanHandler struct {
	funnel         *wan.GuestFunnelController
	maxUploadBytes int64
	rateLimitRPS   float64
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

// getGuestFunnelStatus serves GET /api/v1/system/wan/guest-funnel (RequireAdmin).
func (h *wanHandler) getGuestFunnelStatus(w http.ResponseWriter, r *http.Request) {
	if h.funnel == nil {
		maxBytes := h.maxUploadBytes
		if maxBytes <= 0 {
			maxBytes = defaultGuestFunnelMaxUploadBytes
		}
		rps := h.rateLimitRPS
		if rps <= 0 {
			rps = defaultGuestFunnelRateLimitRPS
		}
		writeJSON(w, http.StatusOK, wan.GuestFunnelStatus{
			Enabled:        false,
			Running:        false,
			PublicURL:      "",
			MaxUploadBytes: maxBytes,
			RateLimitRPS:   rps,
			LastError:      "",
		})
		return
	}
	writeJSON(w, http.StatusOK, h.funnel.Status())
}

// setGuestFunnelEnabled serves POST /api/v1/system/wan/guest-funnel (RequireAdmin),
// providing a live runtime start / instant kill switch for the public Guest Funnel listener.
func (h *wanHandler) setGuestFunnelEnabled(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(r, &in, 4<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	if h.funnel == nil {
		if !in.Enabled {
			h.getGuestFunnelStatus(w, r)
			return
		}
		writeError(w, r, http.StatusNotImplemented, "tsnet_not_built", wan.ErrTSNetNotBuilt.Error(), "")
		return
	}

	status, err := h.funnel.SetEnabled(in.Enabled)
	if h.auditLog != nil {
		detail := fmt.Sprintf("enabled=%t running=%t public_url=%s", status.Enabled, status.Running, status.PublicURL)
		if err != nil {
			detail += " error=" + err.Error()
		}
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "wan.guest_funnel.toggle",
			TargetID: "guest-funnel",
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   detail,
		})
	}
	if err != nil {
		if errors.Is(err, wan.ErrTSNetNotBuilt) {
			writeError(w, r, http.StatusNotImplemented, "tsnet_not_built", err.Error(), "")
			return
		}
		writeError(w, r, http.StatusBadGateway, "guest_funnel_error", err.Error(), "")
		return
	}

	writeJSON(w, http.StatusOK, status)
}
