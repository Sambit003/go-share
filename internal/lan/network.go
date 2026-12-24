package lan

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
)

// InterfaceClass categorizes a discovered host network interface.
type InterfaceClass string

const (
	ClassLAN      InterfaceClass = "lan"      // RFC 1918 / RFC 4193 ULA private LAN
	ClassVPN      InterfaceClass = "vpn"      // RFC 6598 CGNAT / Tailscale / WireGuard
	ClassVirtual  InterfaceClass = "virtual"  // Docker, WSL, Hyper-V, VM bridges
	ClassLoopback InterfaceClass = "loopback" // Loopback (127.0.0.0/8, ::1)
	ClassPublic   InterfaceClass = "public"   // Publicly routable interface
)

// Endpoint represents a discovered local network address suitable for LAN binding or advertisement.
type Endpoint struct {
	InterfaceName string         `json:"interface_name"`
	Addr          netip.Addr     `json:"addr"`
	Prefix        netip.Prefix   `json:"prefix"`
	Class         InterfaceClass `json:"class"`
	Preferred     bool           `json:"preferred"`
	DefaultRoute  bool           `json:"default_route,omitempty"`
}

// AdvertiseOptions controls how discovered endpoints are filtered and prioritized
// when building reachable URLs, TLS certificate SANs, and mDNS records.
type AdvertiseOptions struct {
	// IncludeVPN includes ClassVPN endpoints (e.g. Tailscale/WireGuard/utun/CGNAT).
	// Disabled by default so private LAN URLs and TLS SANs exclude tunnel interfaces
	// unless explicitly opted in (for example via TLS_ALLOW_CGNAT=true).
	IncludeVPN bool

	// PreferredInterface optionally pins a specific OS interface name (case-insensitive,
	// e.g. "en0", "eth0", "utun0") as the primary advertised interface.
	PreferredInterface string
}

var (
	prefixRFC1918_10  = netip.MustParsePrefix("10.0.0.0/8")
	prefixRFC1918_172 = netip.MustParsePrefix("172.16.0.0/12")
	prefixRFC1918_192 = netip.MustParsePrefix("192.168.0.0/16")
	prefixCGNAT       = netip.MustParsePrefix("100.64.0.0/10")
	prefixTailscale6  = netip.MustParsePrefix("fd7a:115c:a1e0::/48")
	prefixLoopback4   = netip.MustParsePrefix("127.0.0.0/8")
	prefixLinkLocal4  = netip.MustParsePrefix("169.254.0.0/16")
	prefixLoopback6   = netip.MustParsePrefix("::1/128")
	prefixULA6        = netip.MustParsePrefix("fc00::/7")
	prefixLinkLocal6  = netip.MustParsePrefix("fe80::/10")

	// detectDefaultRouteIPFn is overridable in tests to avoid depending on host routing tables.
	detectDefaultRouteIPFn = detectDefaultRouteIP
)

// DefaultPrivateCIDRs returns pure-LAN private prefixes (RFC 1918, RFC 4193 ULA,
// loopback, and link-local) permitted in --wan=off LAN-only mode.
// RFC 6598 CGNAT (100.64.0.0/10) is intentionally excluded by default so ISP/shared NAT
// traffic cannot access a pure-LAN node; opt into --wan=overlay (OverlayPrivateCIDRs)
// to allow Tailscale/Headscale/NetBird overlay subnets.
func DefaultPrivateCIDRs() []netip.Prefix {
	return []netip.Prefix{
		prefixRFC1918_10,
		prefixRFC1918_172,
		prefixRFC1918_192,
		prefixLoopback4,
		prefixLinkLocal4,
		prefixLoopback6,
		prefixULA6,
		prefixLinkLocal6,
	}
}

// OverlayCIDRs returns the private WAN overlay prefixes (RFC 6598 CGNAT 100.64.0.0/10
// used by Tailscale/Headscale/NetBird and Tailscale IPv6 ULA fd7a:115c:a1e0::/48)
// enabled when opting into --wan=overlay.
func OverlayCIDRs() []netip.Prefix {
	return []netip.Prefix{
		prefixCGNAT,
		prefixTailscale6,
	}
}

// OverlayPrivateCIDRs returns the combined pure-LAN and WAN overlay prefixes
// (DefaultPrivateCIDRs + OverlayCIDRs), while continuing to reject all public internet IPs.
func OverlayPrivateCIDRs() []netip.Prefix {
	base := DefaultPrivateCIDRs()
	overlay := OverlayCIDRs()
	out := make([]netip.Prefix, 0, len(base)+len(overlay))
	out = append(out, base...)
	out = append(out, overlay...)
	return out
}

// ParseCIDRs parses CIDR strings (or bare IP addresses) into validated netip.Prefix values.
func ParseCIDRs(raw []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(raw))
	for _, entry := range raw {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			p, err := netip.ParsePrefix(s)
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
			}
			out = append(out, p.Masked())
			continue
		}
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid IP/CIDR %q: %w", s, err)
		}
		addr = addr.Unmap()
		out = append(out, netip.PrefixFrom(addr, addr.BitLen()))
	}
	return out, nil
}

// ClassifyInterface categorizes an interface name and IP address into LAN, VPN, virtual, loopback, or public.
func ClassifyInterface(ifaceName string, addr netip.Addr) InterfaceClass {
	addr = addr.Unmap()
	if addr.IsLoopback() {
		return ClassLoopback
	}
	if isVirtualInterfaceName(ifaceName) {
		return ClassVirtual
	}
	if prefixCGNAT.Contains(addr) || prefixTailscale6.Contains(addr) || isVPNInterfaceName(ifaceName) {
		return ClassVPN
	}
	if isPrivateLANAddr(addr) {
		return ClassLAN
	}
	return ClassPublic
}

func isPrivateLANAddr(addr netip.Addr) bool {
	return prefixRFC1918_10.Contains(addr) ||
		prefixRFC1918_172.Contains(addr) ||
		prefixRFC1918_192.Contains(addr) ||
		prefixULA6.Contains(addr)
}

func isVirtualInterfaceName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	virtualPrefixes := []string{
		"bridge", "awdl", "llw", "anpi", "feth", "gif", "stf",
		"cali", "kube", "dummy",
	}
	for _, pfx := range virtualPrefixes {
		if strings.HasPrefix(n, pfx) {
			return true
		}
	}
	virtualTokens := []string{
		"docker", "veth", "br-", "virbr", "lxcbr", "lxdbr", "incusbr", "mpqemubr",
		"vmenet", "vmnet", "vboxnet", "virtualbox", "vmware",
		"vethernet", "wsl", "hyper-v", "cni", "flannel", "cilium", "calico",
		"podman", "waydroid", "anbox",
	}
	for _, tok := range virtualTokens {
		if strings.Contains(n, tok) {
			return true
		}
	}
	return false
}

func isVPNInterfaceName(name string) bool {
	n := strings.ToLower(strings.TrimSpace(name))
	vpnPrefixes := []string{
		"tailscale", "wg", "wireguard", "utun", "tun", "tap", "zt",
		"zerotier", "ppp", "ipsec", "nordlynx", "mullvad", "proton",
	}
	for _, pfx := range vpnPrefixes {
		if strings.HasPrefix(n, pfx) {
			return true
		}
	}
	vpnTokens := []string{
		"tailscale", "wireguard", "zerotier", "openvpn", "wintun", "tap-windows", "nordlynx",
	}
	for _, tok := range vpnTokens {
		if strings.Contains(n, tok) {
			return true
		}
	}
	return false
}

// detectDefaultRouteIP asks the OS routing table for the local IPv4 address used to reach
// an external destination. UDP Dial only performs a local route lookup and sends no packets.
func detectDefaultRouteIP() (netip.Addr, bool) {
	conn, err := net.Dial("udp4", "1.1.1.1:80")
	if err != nil {
		return netip.Addr{}, false
	}
	defer conn.Close()
	udpAddr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok || udpAddr == nil {
		return netip.Addr{}, false
	}
	addr, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		return netip.Addr{}, false
	}
	addr = addr.Unmap()
	if !addr.IsValid() || addr.IsLoopback() || addr.IsUnspecified() {
		return netip.Addr{}, false
	}
	return addr, true
}

// DiscoverEndpoints enumerates active network interfaces and ranks preferred LAN addresses first.
func DiscoverEndpoints() ([]Endpoint, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, fmt.Errorf("list network interfaces: %w", err)
	}

	defaultIP, hasDefaultIP := detectDefaultRouteIPFn()

	endpoints := make([]Endpoint, 0)
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap()
			if addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() || addr.IsMulticast() || addr.IsUnspecified() {
				continue
			}
			ones, _ := ipNet.Mask.Size()
			prefix := netip.PrefixFrom(addr, ones).Masked()
			endpoints = append(endpoints, Endpoint{
				InterfaceName: iface.Name,
				Addr:          addr,
				Prefix:        prefix,
				Class:         ClassifyInterface(iface.Name, addr),
				DefaultRoute:  hasDefaultIP && addr == defaultIP,
			})
		}
	}

	RankEndpoints(endpoints)
	return endpoints, nil
}

// RankEndpoints sorts endpoints by LAN suitability (default-route IPv4 LAN > other IPv4 LAN >
// IPv6 LAN > VPN > public > virtual > loopback) and marks the highest-ranked private LAN/VPN
// endpoint as Preferred.
func RankEndpoints(endpoints []Endpoint) {
	sort.SliceStable(endpoints, func(i, j int) bool {
		ri, rj := endpointRank(endpoints[i]), endpointRank(endpoints[j])
		if ri != rj {
			return ri < rj
		}
		if endpoints[i].InterfaceName != endpoints[j].InterfaceName {
			return endpoints[i].InterfaceName < endpoints[j].InterfaceName
		}
		return endpoints[i].Addr.Less(endpoints[j].Addr)
	})
	for i := range endpoints {
		endpoints[i].Preferred = false
	}
	for i := range endpoints {
		if endpoints[i].Class == ClassLAN || endpoints[i].Class == ClassVPN {
			endpoints[i].Preferred = true
			break
		}
	}
}

func endpointRank(e Endpoint) int {
	v4Bonus := 0
	if !e.Addr.Is4() {
		v4Bonus = 2
	}
	routeBonus := 1
	if e.DefaultRoute {
		routeBonus = 0
	}
	switch e.Class {
	case ClassLAN:
		return 0 + v4Bonus + routeBonus
	case ClassVPN:
		return 10 + v4Bonus + routeBonus
	case ClassPublic:
		return 20 + v4Bonus + routeBonus
	case ClassVirtual:
		return 30 + v4Bonus + routeBonus
	case ClassLoopback:
		return 40 + v4Bonus + routeBonus
	default:
		return 50 + v4Bonus + routeBonus
	}
}

// PrioritizeEndpoints returns a ranked copy of endpoints with any endpoints matching
// preferredInterface (case-insensitive) promoted to the front (IPv4 before IPv6).
func PrioritizeEndpoints(endpoints []Endpoint, preferredInterface string) []Endpoint {
	out := append([]Endpoint(nil), endpoints...)
	RankEndpoints(out)

	pref := strings.TrimSpace(preferredInterface)
	if pref == "" {
		return out
	}

	var matched, rest []Endpoint
	for _, ep := range out {
		if strings.EqualFold(ep.InterfaceName, pref) {
			matched = append(matched, ep)
		} else {
			rest = append(rest, ep)
		}
	}
	if len(matched) == 0 {
		return out
	}
	// Keep IPv4 ahead of IPv6 within the pinned interface.
	sort.SliceStable(matched, func(i, j int) bool {
		if matched[i].Addr.Is4() != matched[j].Addr.Is4() {
			return matched[i].Addr.Is4()
		}
		return matched[i].Addr.Less(matched[j].Addr)
	})
	combined := append(matched, rest...)
	for i := range combined {
		combined[i].Preferred = i == 0
	}
	return combined
}

// SelectAdvertisedEndpoints filters and orders endpoints eligible for advertisement in
// reachable URLs and TLS SANs. Physical LAN endpoints are always included; VPN/tunnel
// endpoints are included only when opts.IncludeVPN is true; an explicitly pinned
// opts.PreferredInterface is always included first regardless of class.
func SelectAdvertisedEndpoints(endpoints []Endpoint, opts AdvertiseOptions) []Endpoint {
	ordered := PrioritizeEndpoints(endpoints, opts.PreferredInterface)
	pref := strings.TrimSpace(opts.PreferredInterface)

	out := make([]Endpoint, 0, len(ordered))
	for _, ep := range ordered {
		if pref != "" && strings.EqualFold(ep.InterfaceName, pref) {
			out = append(out, ep)
			continue
		}
		if ep.Class == ClassLAN {
			out = append(out, ep)
			continue
		}
		if opts.IncludeVPN && ep.Class == ClassVPN {
			out = append(out, ep)
		}
	}
	return out
}

// HasInterface reports whether any endpoint matches ifaceName (case-insensitive).
func HasInterface(endpoints []Endpoint, ifaceName string) bool {
	target := strings.TrimSpace(ifaceName)
	if target == "" {
		return false
	}
	for _, ep := range endpoints {
		if strings.EqualFold(ep.InterfaceName, target) {
			return true
		}
	}
	return false
}

// ResolveBindAddr maps HTTP_ADDR + BIND_MODE onto a concrete net.Listen address.
// Supported bindMode values: "lan" (default), "all", "loopback", or "interface:<name>".
func ResolveBindAddr(httpAddr, bindMode string, endpoints []Endpoint) (string, error) {
	host, port, err := splitHostPortDefault(httpAddr)
	if err != nil {
		return "", err
	}
	mode := strings.TrimSpace(bindMode)
	lower := strings.ToLower(mode)

	switch {
	case lower == "", lower == "lan", lower == "all":
		if host != "" {
			return net.JoinHostPort(host, port), nil
		}
		return ":" + port, nil
	case lower == "loopback":
		return net.JoinHostPort("127.0.0.1", port), nil
	case strings.HasPrefix(lower, "interface:"):
		ifaceName := strings.TrimSpace(mode[len("interface:"):])
		if ifaceName == "" {
			return "", fmt.Errorf("BIND_MODE %q requires an interface name", bindMode)
		}
		for _, ep := range endpoints {
			if strings.EqualFold(ep.InterfaceName, ifaceName) && ep.Addr.Is4() {
				return net.JoinHostPort(ep.Addr.String(), port), nil
			}
		}
		for _, ep := range endpoints {
			if strings.EqualFold(ep.InterfaceName, ifaceName) {
				return net.JoinHostPort(ep.Addr.String(), port), nil
			}
		}
		return "", fmt.Errorf("interface %q not found among active endpoints", ifaceName)
	default:
		return "", fmt.Errorf("unsupported BIND_MODE %q (expected lan, loopback, all, or interface:<name>)", bindMode)
	}
}

// ReachableURLs computes user-friendly URLs for startup banners and system diagnostics,
// excluding virtual bridges and VPN/tunnel interfaces by default.
func ReachableURLs(scheme, listenAddr string, endpoints []Endpoint, publicBaseURL string) []string {
	return ReachableURLsWithOptions(scheme, listenAddr, endpoints, publicBaseURL, AdvertiseOptions{})
}

// ReachableURLsWithOptions computes user-friendly URLs for startup banners, QR codes,
// and system diagnostics according to opts.
func ReachableURLsWithOptions(scheme, listenAddr string, endpoints []Endpoint, publicBaseURL string, opts AdvertiseOptions) []string {
	if scheme == "" {
		scheme = "http"
	}
	urls := make([]string, 0, len(endpoints)+2)
	seen := make(map[string]struct{})
	add := func(u string) {
		u = strings.TrimRight(u, "/")
		if _, ok := seen[u]; !ok {
			seen[u] = struct{}{}
			urls = append(urls, u)
		}
	}

	if trimmed := strings.TrimSpace(publicBaseURL); trimmed != "" {
		add(trimmed)
	}

	host, port, err := splitHostPortDefault(listenAddr)
	if err != nil {
		return urls
	}
	if host != "" && host != "0.0.0.0" && host != "::" {
		add(fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port)))
		return urls
	}

	for _, ep := range SelectAdvertisedEndpoints(endpoints, opts) {
		add(fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(ep.Addr.String(), port)))
	}
	add(fmt.Sprintf("%s://%s", scheme, net.JoinHostPort("127.0.0.1", port)))
	return urls
}

func splitHostPortDefault(addr string) (host, port string, err error) {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return "", "8080", nil
	}
	if !strings.Contains(addr, ":") {
		return "", addr, nil
	}
	host, port, err = net.SplitHostPort(addr)
	if err != nil {
		return "", "", fmt.Errorf("invalid listen address %q: %w", addr, err)
	}
	return host, port, nil
}

// ContainsAddr reports whether addr matches any prefix in list.
func ContainsAddr(list []netip.Prefix, addr netip.Addr) bool {
	addr = addr.Unmap()
	for _, p := range list {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ClientIP extracts the real client IP address from r.
// X-Forwarded-For is ONLY inspected when the direct peer IP matches trustedProxies,
// preventing header spoofing from untrusted clients.
func ClientIP(r *http.Request, trustedProxies []netip.Prefix) (netip.Addr, bool) {
	peer, ok := parseRemoteAddr(r.RemoteAddr)
	if !ok {
		return netip.Addr{}, false
	}
	if len(trustedProxies) > 0 && ContainsAddr(trustedProxies, peer) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			parts := strings.Split(xff, ",")
			// Walk right-to-left skipping trusted proxy hops to find the true edge client.
			for i := len(parts) - 1; i >= 0; i-- {
				cand, err := netip.ParseAddr(strings.TrimSpace(parts[i]))
				if err != nil {
					break
				}
				cand = cand.Unmap()
				if !ContainsAddr(trustedProxies, cand) {
					return cand, true
				}
			}
		}
	}
	return peer, true
}

// ClientIPString returns the validated client IP string (or raw RemoteAddr if unparseable).
func ClientIPString(r *http.Request, trustedProxies []netip.Prefix) string {
	if addr, ok := ClientIP(r, trustedProxies); ok {
		return addr.String()
	}
	return r.RemoteAddr
}

func parseRemoteAddr(remoteAddr string) (netip.Addr, bool) {
	remoteAddr = strings.TrimSpace(remoteAddr)
	if remoteAddr == "" {
		return netip.Addr{}, false
	}
	if host, _, err := net.SplitHostPort(remoteAddr); err == nil {
		remoteAddr = host
	}
	// Strip IPv6 zone identifier if present (e.g. fe80::1%eth0).
	if idx := strings.IndexByte(remoteAddr, '%'); idx >= 0 {
		remoteAddr = remoteAddr[:idx]
	}
	addr, err := netip.ParseAddr(remoteAddr)
	if err != nil {
		return netip.Addr{}, false
	}
	return addr.Unmap(), true
}

// AllowlistMiddleware restricts HTTP access to source IPs matching allowed prefixes.
// When allowed is empty, all requests are permitted.
func AllowlistMiddleware(allowed []netip.Prefix, trustedProxies []netip.Prefix, logger *slog.Logger) func(http.Handler) http.Handler {
	if len(allowed) == 0 {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			addr, ok := ClientIP(r, trustedProxies)
			if !ok || !ContainsAddr(allowed, addr) {
				if logger != nil {
					logger.Warn("blocked request outside allowed LAN CIDRs",
						"remote_addr", r.RemoteAddr,
						"resolved_ip", addr.String(),
						"method", r.Method,
						"path", r.URL.Path,
					)
				}
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.WriteHeader(http.StatusForbidden)
				_ = json.NewEncoder(w).Encode(map[string]string{
					"error": "access restricted to allowed local network addresses",
					"code":  "lan_access_denied",
				})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
