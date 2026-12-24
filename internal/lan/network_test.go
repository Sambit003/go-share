package lan

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestClassifyAndRankEndpoints(t *testing.T) {
	cases := []struct {
		iface string
		ip    string
		want  InterfaceClass
	}{
		{"eth0", "192.168.1.42", ClassLAN},
		{"wlan0", "10.0.0.15", ClassLAN},
		{"en0", "172.20.10.2", ClassLAN},
		{"br0", "192.168.10.5", ClassLAN}, // Linux physical LAN bridge
		{"eth0", "fd12:3456:789a::1", ClassLAN},
		{"tailscale0", "100.88.1.20", ClassVPN},
		{"utun0", "100.92.10.5", ClassVPN},
		{"utun0", "fd7a:115c:a1e0::42", ClassVPN},
		{"eth9", "fd7a:115c:a1e0::99", ClassVPN}, // Tailscale ULA prefix even on renamed NIC
		{"WireGuard Tunnel", "10.66.66.2", ClassVPN},
		{"bridge100", "192.168.64.1", ClassVirtual},
		{"bridge0", "192.168.2.1", ClassVirtual},
		{"vmenet0", "192.168.64.2", ClassVirtual},
		{"vmnet8", "192.168.100.1", ClassVirtual},
		{"awdl0", "fd00::1", ClassVirtual},
		{"llw0", "fd00::2", ClassVirtual},
		{"anpi0", "169.254.1.1", ClassVirtual},
		{"docker0", "172.17.0.1", ClassVirtual},
		{"vEthernet (WSL)", "172.28.0.1", ClassVirtual},
		{"VirtualBox Host-Only Network", "192.168.56.1", ClassVirtual},
		{"br-123456", "172.18.0.1", ClassVirtual},
		{"lo", "127.0.0.1", ClassLoopback},
		{"eth1", "203.0.113.5", ClassPublic},
	}
	for _, tc := range cases {
		got := ClassifyInterface(tc.iface, netip.MustParseAddr(tc.ip))
		if got != tc.want {
			t.Errorf("ClassifyInterface(%q, %q) = %s, want %s", tc.iface, tc.ip, got, tc.want)
		}
	}

	eps := []Endpoint{
		{InterfaceName: "lo", Addr: netip.MustParseAddr("127.0.0.1"), Class: ClassLoopback},
		{InterfaceName: "docker0", Addr: netip.MustParseAddr("172.17.0.1"), Class: ClassVirtual},
		{InterfaceName: "bridge100", Addr: netip.MustParseAddr("192.168.64.1"), Class: ClassVirtual},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("100.88.1.20"), Class: ClassVPN},
		{InterfaceName: "en1", Addr: netip.MustParseAddr("192.168.1.50"), Class: ClassLAN},
		{InterfaceName: "wlan0", Addr: netip.MustParseAddr("10.171.5.20"), Class: ClassLAN, DefaultRoute: true},
	}
	RankEndpoints(eps)
	if eps[0].InterfaceName != "wlan0" || !eps[0].Preferred {
		t.Fatalf("expected default-route wlan0 to rank first & preferred over alphabetically earlier en1/bridge100, got %+v", eps[0])
	}
	for i := 1; i < len(eps); i++ {
		if eps[i].Preferred {
			t.Fatalf("expected only one preferred endpoint, got extra at %d: %+v", i, eps[i])
		}
	}
}

func TestResolveBindAddrAndReachableURLs(t *testing.T) {
	eps := []Endpoint{
		{InterfaceName: "eth0", Addr: netip.MustParseAddr("192.168.1.42"), Class: ClassLAN, Preferred: true, DefaultRoute: true},
		{InterfaceName: "tailscale0", Addr: netip.MustParseAddr("100.64.0.9"), Class: ClassVPN},
		{InterfaceName: "docker0", Addr: netip.MustParseAddr("172.17.0.1"), Class: ClassVirtual},
	}

	if addr, err := ResolveBindAddr(":8080", "lan", eps); err != nil || addr != ":8080" {
		t.Fatalf("lan bind: addr=%q err=%v", addr, err)
	}
	if addr, err := ResolveBindAddr(":8080", "loopback", eps); err != nil || addr != "127.0.0.1:8080" {
		t.Fatalf("loopback bind: addr=%q err=%v", addr, err)
	}
	if addr, err := ResolveBindAddr(":8443", "interface:eth0", eps); err != nil || addr != "192.168.1.42:8443" {
		t.Fatalf("interface bind: addr=%q err=%v", addr, err)
	}
	if _, err := ResolveBindAddr(":8080", "interface:missing0", eps); err == nil {
		t.Fatal("expected error for unknown interface")
	}
	if _, err := ResolveBindAddr(":8080", "bogus", eps); err == nil {
		t.Fatal("expected error for unsupported BIND_MODE")
	}

	// Default ReachableURLs excludes VPN/tailnet and virtual interfaces.
	urls := ReachableURLs("http", ":8080", eps, "http://goshare.local:8080/")
	if len(urls) != 3 || urls[0] != "http://goshare.local:8080" || urls[1] != "http://192.168.1.42:8080" || urls[2] != "http://127.0.0.1:8080" {
		t.Fatalf("unexpected default reachable URLs: %v", urls)
	}

	// With IncludeVPN opted in, tailscale0 is included after the physical LAN interface.
	vpnURLs := ReachableURLsWithOptions("http", ":8080", eps, "http://goshare.local:8080/", AdvertiseOptions{IncludeVPN: true})
	if len(vpnURLs) != 4 || vpnURLs[0] != "http://goshare.local:8080" || vpnURLs[1] != "http://192.168.1.42:8080" || vpnURLs[2] != "http://100.64.0.9:8080" {
		t.Fatalf("unexpected VPN-enabled reachable URLs: %v", vpnURLs)
	}
}

func TestMacOSBridgeAndTailnetSelection(t *testing.T) {
	// Reproduces issue #113: macOS host with en0 (default-route LAN), bridge100/vmenet0 (VM bridge),
	// and utun0 (Tailscale CGNAT IPv4 + ULA IPv6).
	eps := []Endpoint{
		{InterfaceName: "bridge100", Addr: netip.MustParseAddr("192.168.64.1"), Class: ClassifyInterface("bridge100", netip.MustParseAddr("192.168.64.1"))},
		{InterfaceName: "vmenet0", Addr: netip.MustParseAddr("192.168.64.2"), Class: ClassifyInterface("vmenet0", netip.MustParseAddr("192.168.64.2"))},
		{InterfaceName: "en0", Addr: netip.MustParseAddr("10.171.5.20"), Class: ClassifyInterface("en0", netip.MustParseAddr("10.171.5.20")), DefaultRoute: true},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("100.92.1.5"), Class: ClassifyInterface("utun0", netip.MustParseAddr("100.92.1.5"))},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("fd7a:115c:a1e0::42"), Class: ClassifyInterface("utun0", netip.MustParseAddr("fd7a:115c:a1e0::42"))},
	}

	defaultURLs := ReachableURLs("https", ":8443", eps, "")
	if len(defaultURLs) != 2 || defaultURLs[0] != "https://10.171.5.20:8443" || defaultURLs[1] != "https://127.0.0.1:8443" {
		t.Fatalf("expected only en0 + loopback in default reachable URLs, got %v", defaultURLs)
	}

	// Opt-in VPN includes utun0 after en0, while still excluding bridge100/vmenet0.
	cgnatURLs := ReachableURLsWithOptions("https", ":8443", eps, "", AdvertiseOptions{IncludeVPN: true})
	if len(cgnatURLs) != 4 || cgnatURLs[0] != "https://10.171.5.20:8443" || cgnatURLs[1] != "https://100.92.1.5:8443" || cgnatURLs[2] != "https://[fd7a:115c:a1e0::42]:8443" || cgnatURLs[3] != "https://127.0.0.1:8443" {
		t.Fatalf("unexpected CGNAT-enabled reachable URLs: %v", cgnatURLs)
	}

	// Pinning PREFERRED_INTERFACE=utun0 promotes utun0 IPv4 ahead of en0.
	pinnedURLs := ReachableURLsWithOptions("https", ":8443", eps, "", AdvertiseOptions{PreferredInterface: "utun0"})
	if len(pinnedURLs) < 3 || pinnedURLs[0] != "https://100.92.1.5:8443" || pinnedURLs[1] != "https://[fd7a:115c:a1e0::42]:8443" || pinnedURLs[2] != "https://10.171.5.20:8443" {
		t.Fatalf("expected utun0 promoted first when pinned, got %v", pinnedURLs)
	}

	// Full-tunnel VPN holding default route still stays ClassVPN and does not hijack physical LAN.
	fullTunnel := []Endpoint{
		{InterfaceName: "en0", Addr: netip.MustParseAddr("10.171.5.20"), Class: ClassLAN},
		{InterfaceName: "utun0", Addr: netip.MustParseAddr("100.92.1.5"), Class: ClassVPN, DefaultRoute: true},
	}
	RankEndpoints(fullTunnel)
	if fullTunnel[0].InterfaceName != "en0" || !fullTunnel[0].Preferred {
		t.Fatalf("expected physical LAN en0 to rank ahead of full-tunnel VPN utun0, got %+v", fullTunnel)
	}
}

func TestParseCIDRs(t *testing.T) {
	prefixes, err := ParseCIDRs([]string{"192.168.1.0/24", "10.0.0.5", "fd00::/8"})
	if err != nil {
		t.Fatalf("ParseCIDRs: %v", err)
	}
	if len(prefixes) != 3 {
		t.Fatalf("expected 3 prefixes, got %d", len(prefixes))
	}
	if !ContainsAddr(prefixes, netip.MustParseAddr("10.0.0.5")) {
		t.Fatal("expected single IP promoted to /32 to match")
	}
	if _, err := ParseCIDRs([]string{"not-a-cidr"}); err == nil {
		t.Fatal("expected error for invalid CIDR")
	}
}

func TestAllowlistMiddlewareAndXFFSpoofingDefense(t *testing.T) {
	allowed := DefaultPrivateCIDRs()
	trustedProxies, _ := ParseCIDRs([]string{"10.0.0.1/32"})

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	mw := AllowlistMiddleware(allowed, trustedProxies, nil)(okHandler)

	// 1. Direct LAN peer allowed
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.RemoteAddr = "192.168.1.25:51234"
	rec := httptest.NewRecorder()
	mw.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for LAN peer, got %d", rec.Code)
	}

	// 2. IPv4-mapped IPv6 LAN peer allowed
	reqMapped := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqMapped.RemoteAddr = "[::ffff:10.0.0.99]:44444"
	recMapped := httptest.NewRecorder()
	mw.ServeHTTP(recMapped, reqMapped)
	if recMapped.Code != http.StatusOK {
		t.Fatalf("expected 200 for IPv4-mapped LAN peer, got %d", recMapped.Code)
	}

	// 3. Public IP rejected with 403
	reqPub := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqPub.RemoteAddr = "203.0.113.42:55555"
	recPub := httptest.NewRecorder()
	mw.ServeHTTP(recPub, reqPub)
	if recPub.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for public IP, got %d", recPub.Code)
	}
	var errBody map[string]string
	_ = json.NewDecoder(recPub.Body).Decode(&errBody)
	if errBody["code"] != "lan_access_denied" {
		t.Fatalf("unexpected error body: %+v", errBody)
	}

	// 4. Spoofed X-Forwarded-For from untrusted public peer MUST STILL BE REJECTED!
	reqSpoof := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqSpoof.RemoteAddr = "203.0.113.42:55555"
	reqSpoof.Header.Set("X-Forwarded-For", "192.168.1.10")
	recSpoof := httptest.NewRecorder()
	mw.ServeHTTP(recSpoof, reqSpoof)
	if recSpoof.Code != http.StatusForbidden {
		t.Fatalf("SECURITY FAILURE: spoofed X-Forwarded-For bypassed LAN allowlist (status=%d)", recSpoof.Code)
	}

	// 5. Trusted proxy forwarding a private client -> allowed
	reqProxyOK := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqProxyOK.RemoteAddr = "10.0.0.1:44321"
	reqProxyOK.Header.Set("X-Forwarded-For", "192.168.1.77, 10.0.0.1")
	recProxyOK := httptest.NewRecorder()
	mw.ServeHTTP(recProxyOK, reqProxyOK)
	if recProxyOK.Code != http.StatusOK {
		t.Fatalf("expected 200 from trusted proxy forwarding LAN client, got %d", recProxyOK.Code)
	}

	// 6. Trusted proxy forwarding a public client -> rejected
	reqProxyDeny := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqProxyDeny.RemoteAddr = "10.0.0.1:44321"
	reqProxyDeny.Header.Set("X-Forwarded-For", "198.51.100.9")
	recProxyDeny := httptest.NewRecorder()
	mw.ServeHTTP(recProxyDeny, reqProxyDeny)
	if recProxyDeny.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from trusted proxy forwarding public client, got %d", recProxyDeny.Code)
	}

	// 7. Pure-LAN --wan=off MUST reject RFC 6598 CGNAT (100.64.0.0/10) both direct and via proxy
	reqCGNAT := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqCGNAT.RemoteAddr = "100.64.0.10:51234"
	recCGNAT := httptest.NewRecorder()
	mw.ServeHTTP(recCGNAT, reqCGNAT)
	if recCGNAT.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for CGNAT peer under pure-LAN DefaultPrivateCIDRs, got %d", recCGNAT.Code)
	}

	reqProxyCGNAT := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqProxyCGNAT.RemoteAddr = "10.0.0.1:44321"
	reqProxyCGNAT.Header.Set("X-Forwarded-For", "100.88.1.20")
	recProxyCGNAT := httptest.NewRecorder()
	mw.ServeHTTP(recProxyCGNAT, reqProxyCGNAT)
	if recProxyCGNAT.Code != http.StatusForbidden {
		t.Fatalf("expected 403 from trusted proxy forwarding CGNAT peer under pure-LAN mode, got %d", recProxyCGNAT.Code)
	}
}

func TestPureLANVsOverlayCIDRs(t *testing.T) {
	pureLAN := DefaultPrivateCIDRs()
	overlayOnly := OverlayCIDRs()
	overlayAll := OverlayPrivateCIDRs()

	// Pure-LAN MUST exclude 100.64.0.0/10 CGNAT while retaining RFC 1918, ULA, loopback, link-local
	if ContainsAddr(pureLAN, netip.MustParseAddr("100.64.0.10")) {
		t.Fatal("DefaultPrivateCIDRs must exclude 100.64.0.0/10 CGNAT under --wan=off")
	}
	if ContainsAddr(pureLAN, netip.MustParseAddr("100.127.255.254")) {
		t.Fatal("DefaultPrivateCIDRs must exclude entire 100.64.0.0/10 CGNAT range")
	}
	for _, wantLAN := range []string{"10.0.0.5", "172.16.1.2", "192.168.1.50", "127.0.0.1", "169.254.1.1", "::1", "fd12:3456::1", "fe80::1"} {
		if !ContainsAddr(pureLAN, netip.MustParseAddr(wantLAN)) {
			t.Fatalf("DefaultPrivateCIDRs missing pure-LAN address %s", wantLAN)
		}
	}

	// OverlayCIDRs MUST contain CGNAT 100.64.0.0/10 and Tailscale IPv6 fd7a:115c:a1e0::/48
	if !ContainsAddr(overlayOnly, netip.MustParseAddr("100.64.0.10")) {
		t.Fatal("OverlayCIDRs must contain 100.64.0.0/10")
	}
	if !ContainsAddr(overlayOnly, netip.MustParseAddr("fd7a:115c:a1e0::1")) {
		t.Fatal("OverlayCIDRs must contain Tailscale IPv6 fd7a:115c:a1e0::/48")
	}
	if ContainsAddr(overlayOnly, netip.MustParseAddr("192.168.1.50")) {
		t.Fatal("OverlayCIDRs should not duplicate RFC 1918 LAN prefixes")
	}
	if ContainsAddr(overlayOnly, netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("OverlayCIDRs must never contain public IPs")
	}

	// OverlayPrivateCIDRs (--wan=overlay) MUST allow LAN + CGNAT + Tailscale IPv6 and STILL reject public IPs
	trustedProxies, _ := ParseCIDRs([]string{"127.0.0.1/32"})
	mw := AllowlistMiddleware(overlayAll, trustedProxies, nil)(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, addr := range []string{
		"192.168.1.25:50000",
		"100.64.0.10:50000",
		"100.100.100.100:50000",
		"[fd7a:115c:a1e0::1]:50000",
		"127.0.0.1:50000",
	} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = addr
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("expected 200 under --wan=overlay for %s, got %d", addr, rec.Code)
		}
	}

	// Loopback proxy (e.g., tailscale serve) forwarding tailnet CGNAT client -> allowed
	reqTS := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	reqTS.RemoteAddr = "127.0.0.1:54321"
	reqTS.Header.Set("X-Forwarded-For", "100.92.1.5")
	recTS := httptest.NewRecorder()
	mw.ServeHTTP(recTS, reqTS)
	if recTS.Code != http.StatusOK {
		t.Fatalf("expected 200 for tailnet client via loopback proxy under --wan=overlay, got %d", recTS.Code)
	}

	// Public internet IPs MUST STILL BE REJECTED under --wan=overlay!
	for _, pub := range []string{"203.0.113.5:50000", "8.8.8.8:50000", "[2606:4700:4700::1111]:50000"} {
		req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
		req.RemoteAddr = pub
		rec := httptest.NewRecorder()
		mw.ServeHTTP(rec, req)
		if rec.Code != http.StatusForbidden {
			t.Fatalf("SECURITY FAILURE: --wan=overlay allowed public IP %s (status=%d)", pub, rec.Code)
		}
	}
}
