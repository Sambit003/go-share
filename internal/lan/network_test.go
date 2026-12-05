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
		{"eth0", "fd12:3456:789a::1", ClassLAN},
		{"tailscale0", "100.88.1.20", ClassVPN},
		{"docker0", "172.17.0.1", ClassVirtual},
		{"vEthernet (WSL)", "172.28.0.1", ClassVirtual},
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
		{InterfaceName: "tailscale0", Addr: netip.MustParseAddr("100.88.1.20"), Class: ClassVPN},
		{InterfaceName: "wlan0", Addr: netip.MustParseAddr("192.168.1.50"), Class: ClassLAN},
	}
	RankEndpoints(eps)
	if eps[0].InterfaceName != "wlan0" || !eps[0].Preferred {
		t.Fatalf("expected wlan0 to rank first & preferred, got %+v", eps[0])
	}
	for i := 1; i < len(eps); i++ {
		if eps[i].Preferred {
			t.Fatalf("expected only one preferred endpoint, got extra at %d: %+v", i, eps[i])
		}
	}
}

func TestResolveBindAddrAndReachableURLs(t *testing.T) {
	eps := []Endpoint{
		{InterfaceName: "eth0", Addr: netip.MustParseAddr("192.168.1.42"), Class: ClassLAN, Preferred: true},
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

	urls := ReachableURLs("http", ":8080", eps, "http://goshare.local:8080/")
	if len(urls) != 4 || urls[0] != "http://goshare.local:8080" || urls[1] != "http://192.168.1.42:8080" {
		t.Fatalf("unexpected reachable URLs: %v", urls)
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
}
