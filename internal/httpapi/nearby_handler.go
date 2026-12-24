package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"go-share/internal/compat/localsend"
	"go-share/internal/discovery/mdns"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/presence"
)

type nearbyDevice struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"` // "mesh_node" | "client_device" | "localsend_device"
	Name      string    `json:"name"`
	Platform  string    `json:"platform,omitempty"`
	OS        string    `json:"os,omitempty"`
	Paired    bool      `json:"paired"`
	Online    bool      `json:"online"`
	URL       string    `json:"url,omitempty"`
	IP        string    `json:"ip,omitempty"`
	Transport string    `json:"transport"` // "lan" | "overlay"
	LastSeen  time.Time `json:"last_seen"`
}

type nearbyHandler struct {
	meshRegistry    *mesh.PeerRegistry
	presence        *presence.Registry
	localSend       *localsend.Bridge
	discoveryStatus func() mdns.DiscoveryStatus
	logger          *slog.Logger
}

func (h *nearbyHandler) currentDiscovery() mdns.DiscoveryStatus {
	d := mdns.DiscoveryStatus{
		MDNSActive: false,
		Backend:    "off",
	}
	if h.discoveryStatus != nil {
		d = h.discoveryStatus()
		if d.Backend == "" {
			d.Backend = "off"
		}
	}
	return d
}

func (h *nearbyHandler) buildPayload(userID string) map[string]any {
	devices := make([]nearbyDevice, 0)

	if h.meshRegistry != nil {
		for _, peer := range h.meshRegistry.ListPeers() {
			primaryURL := ""
			if len(peer.URLs) > 0 {
				primaryURL = peer.URLs[0]
			}
			ip := extractIPFromPeerURLs(peer.URLs)
			devices = append(devices, nearbyDevice{
				ID:        peer.NodeID,
				Kind:      "mesh_node",
				Name:      peer.Name,
				Platform:  peer.OS,
				OS:        peer.OS,
				Paired:    peer.Paired,
				Online:    peer.Online,
				URL:       primaryURL,
				IP:        ip,
				Transport: classifyTransportByIP(ip),
				LastSeen:  peer.LastSeenAt,
			})
		}
	}

	if h.presence != nil {
		for _, dev := range h.presence.List(userID) {
			devices = append(devices, nearbyDevice{
				ID:        dev.DeviceID,
				Kind:      "client_device",
				Name:      dev.DeviceName,
				Platform:  dev.Platform,
				OS:        dev.Platform,
				Paired:    true,
				Online:    true,
				IP:        dev.IP,
				Transport: classifyTransportByIP(dev.IP),
				LastSeen:  dev.LastSeenAt,
			})
		}
	}

	if h.localSend != nil && h.localSend.IsRunning() {
		for _, peer := range h.localSend.ListPeers() {
			devices = append(devices, nearbyDevice{
				ID:        peer.ID,
				Kind:      "localsend_device",
				Name:      peer.Alias,
				Platform:  peer.DeviceModel,
				OS:        peer.DeviceType,
				Paired:    false,
				Online:    true,
				URL:       peer.URL(),
				IP:        peer.IP,
				Transport: "lan",
				LastSeen:  peer.LastSeenAt,
			})
		}
	}

	return map[string]any{
		"discovery": h.currentDiscovery(),
		"devices":   devices,
	}
}

// list serves GET /api/v1/nearby (Bearer) unifying mesh nodes, connected client devices, and discovery status.
func (h *nearbyHandler) list(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())
	writeJSON(w, http.StatusOK, h.buildPayload(userID))
}

// scan serves POST /api/v1/nearby/scan (Bearer, rate-limited), triggering an immediate mDNS/peer discovery pass
// and returning the updated /api/v1/nearby snapshot.
func (h *nearbyHandler) scan(w http.ResponseWriter, r *http.Request) {
	scanCtx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()
	if h.localSend != nil && h.localSend.IsRunning() {
		h.localSend.TriggerScan(scanCtx)
	}
	if h.meshRegistry != nil {
		_ = h.meshRegistry.ScanNow(scanCtx)
	}
	userID := UserIDFromContext(r.Context())
	writeJSON(w, http.StatusOK, h.buildPayload(userID))
}

func extractIPFromPeerURLs(urls []string) string {
	for _, raw := range urls {
		parsed, err := url.Parse(strings.TrimSpace(raw))
		if err != nil {
			continue
		}
		host := strings.Trim(strings.TrimSpace(parsed.Hostname()), "[]")
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap().String()
		}
	}
	return ""
}

func classifyTransportByIP(ip string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(ip))
	if err != nil {
		return "lan"
	}
	if lan.ContainsAddr(lan.OverlayCIDRs(), addr.Unmap()) {
		return "overlay"
	}
	return "lan"
}
