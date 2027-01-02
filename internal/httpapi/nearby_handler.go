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
	ID          string    `json:"id"`
	Kind        string    `json:"kind"` // "mesh_node" | "client_device" | "localsend_device"
	Name        string    `json:"name"`
	DeviceModel string    `json:"device_model,omitempty"`
	Platform    string    `json:"platform,omitempty"`
	OS          string    `json:"os,omitempty"`
	Paired      bool      `json:"paired"`
	Online      bool      `json:"online"`
	URL         string    `json:"url,omitempty"`
	IP          string    `json:"ip,omitempty"`
	Transport   string    `json:"transport"` // "lan" | "overlay"
	OverlayFQDN string    `json:"overlay_fqdn,omitempty"`
	LastSeen    time.Time `json:"last_seen"`
}

type nearbyHandler struct {
	meshRegistry    *mesh.PeerRegistry
	peerDirectory   *mesh.PeerDirectoryStore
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
			transport, overlayFQDN := classifyPeerTransportAndOverlay(peer.URLs, ip)

			if h.peerDirectory != nil {
				if rec, ok := h.peerDirectory.LookupByNodeID(peer.NodeID); ok {
					if overlayFQDN == "" && rec.OverlayFQDN != "" {
						overlayFQDN = rec.OverlayFQDN
					}
					// If peer has no direct LAN URL advertised and is reachable via verified overlay, mark overlay.
					if transport == "lan" && !hasDirectLANEndpoint(peer.URLs) && (len(rec.OverlayAddrs) > 0 || rec.OverlayFQDN != "") {
						transport = "overlay"
					}
				}
			}

			devices = append(devices, nearbyDevice{
				ID:          peer.NodeID,
				Kind:        "mesh_node",
				Name:        peer.Name,
				Platform:    peer.OS,
				OS:          peer.OS,
				Paired:      peer.Paired,
				Online:      peer.Online,
				URL:         primaryURL,
				IP:          ip,
				Transport:   transport,
				OverlayFQDN: overlayFQDN,
				LastSeen:    peer.LastSeenAt,
			})
		}
	}

	if h.presence != nil {
		for _, dev := range h.presence.List(userID) {
			devices = append(devices, nearbyDevice{
				ID:          dev.DeviceID,
				Kind:        "client_device",
				Name:        dev.DeviceName,
				DeviceModel: dev.DeviceModel,
				Platform:    dev.Platform,
				OS:          dev.Platform,
				Paired:      true,
				Online:      true,
				IP:          dev.IP,
				Transport:   classifyTransportByIP(dev.IP),
				LastSeen:    dev.LastSeenAt,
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

func extractHostFromURL(raw string) string {
	parsed, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return ""
	}
	return strings.Trim(strings.TrimSpace(parsed.Hostname()), "[]")
}

func classifyURLTransport(rawURL string) (transport string, overlayFQDN string, known bool) {
	host := extractHostFromURL(rawURL)
	if host == "" {
		return "", "", false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if lan.ContainsAddr(lan.OverlayCIDRs(), addr.Unmap()) {
			return "overlay", "", true
		}
		return "lan", "", true
	}
	norm := mesh.NormalizeLocalAlias(host)
	if mesh.IsOverlayHostname(norm) {
		return "overlay", norm, true
	}
	return "", "", false
}

func hasDirectLANEndpoint(urls []string) bool {
	for _, raw := range urls {
		host := extractHostFromURL(raw)
		if host == "" {
			continue
		}
		if addr, err := netip.ParseAddr(host); err == nil {
			unmapped := addr.Unmap()
			if !unmapped.IsLoopback() && !lan.ContainsAddr(lan.OverlayCIDRs(), unmapped) {
				return true
			}
		}
	}
	return false
}

// classifyPeerTransportAndOverlay inspects a mesh_node's active URLs and IP to determine whether
// the peer is currently reached over "lan" or "overlay" (lan.OverlayCIDRs() or .ts.net/.internal)
// and extracts any advertised overlay FQDN for Stage C NearbyDevicesStrip rendering.
func classifyPeerTransportAndOverlay(urls []string, fallbackIP string) (transport string, overlayFQDN string) {
	transport = ""
	for _, raw := range urls {
		t, fqdn, known := classifyURLTransport(raw)
		if fqdn != "" && overlayFQDN == "" {
			overlayFQDN = fqdn
		}
		if transport == "" && known {
			transport = t
		}
	}
	if transport == "" {
		transport = classifyTransportByIP(fallbackIP)
	}
	return transport, overlayFQDN
}
