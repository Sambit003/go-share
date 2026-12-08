package mesh

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
)

func TestMDNSHostnameSanitization(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"DESKTOP-AB12CD", "goshare-desktop-ab12cd"},
		{"sambit_linux.local", "goshare-sambit-linux"},
		{"My MacBook Pro!", "goshare-my-macbook-pro"},
		{"goshare-pi4", "goshare-pi4"},
		{"localhost", "goshare"},
		{"   ", "goshare"},
		{strings.Repeat("a", 80), "goshare-" + strings.Repeat("a", 55)},
	}

	for _, tc := range cases {
		got := MDNSHostnameForHost(tc.in)
		if got != tc.want {
			t.Errorf("MDNSHostnameForHost(%q) = %q, want %q", tc.in, got, tc.want)
		}
		if len(got) > 63 {
			t.Errorf("MDNSHostnameForHost(%q) exceeded 63 chars: len=%d", tc.in, len(got))
		}
	}
}

func TestPeerRegistryDiscoverySelfFilterAndTTL(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	self := BuildLocalNodeInfo(signer, "Windows-Laptop", "goshare-win", []string{"http://192.168.0.129:8080"}, false)
	if self.NodeID != signer.KeyID() || len(self.SigningKeyFP) != 96 || self.Hostname != "goshare-win.local" {
		t.Fatalf("unexpected local node info: %+v", self)
	}

	reg := NewPeerRegistry(self, nil)
	now := time.Date(2026, 12, 6, 18, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })

	onlineEvents := 0
	reg.SetOnPeerOnline(func(n NodeInfo) {
		onlineEvents++
	})

	// Mock mDNS browse returning self + one Linux peer
	reg.SetBrowseFunc(func(ctx context.Context, serviceType string, timeout time.Duration) ([]mdns.DiscoveredPeer, error) {
		return []mdns.DiscoveredPeer{
			{
				InstanceName: "Go-Share (Windows-Laptop)",
				Hostname:     "goshare-win.local",
				Port:         8080,
				Addrs:        []netip.Addr{netip.MustParseAddr("192.168.0.129")},
				TXT:          map[string]string{"node_id": self.NodeID, "os": "windows", "arch": "amd64"},
			},
			{
				InstanceName: "Go-Share (Linux-Desktop)",
				Hostname:     "goshare-linux.local",
				Port:         8443,
				Addrs:        []netip.Addr{netip.MustParseAddr("192.168.0.105")},
				TXT: map[string]string{
					"node_id":   "aabbccdd11223344",
					"node_name": "Linux-Desktop",
					"os":        "linux",
					"arch":      "amd64",
					"version":   "v0.2.0",
					"tls":       "true",
					"pqc_fp":    "deadbeef0123456789abcdef01234567",
				},
			},
		}, nil
	})

	if err := reg.ScanOnce(context.Background(), time.Second, 30*time.Second); err != nil {
		t.Fatalf("ScanOnce 1: %v", err)
	}
	peers := reg.ListPeers()
	if len(peers) != 1 {
		t.Fatalf("expected 1 peer (self filtered out), got %d: %+v", len(peers), peers)
	}
	if peers[0].NodeID != "aabbccdd11223344" || peers[0].Name != "Linux-Desktop" || !peers[0].Online || !peers[0].TLS {
		t.Fatalf("unexpected peer metadata: %+v", peers[0])
	}
	if len(peers[0].URLs) == 0 || peers[0].URLs[0] != "https://goshare-linux.local:8443" {
		t.Fatalf("unexpected peer URLs: %v", peers[0].URLs)
	}
	if onlineEvents != 1 {
		t.Fatalf("expected 1 onPeerOnline event, got %d", onlineEvents)
	}

	// Second scan while still online should NOT fire duplicate online event
	now = now.Add(10 * time.Second)
	if err := reg.ScanOnce(context.Background(), time.Second, 30*time.Second); err != nil {
		t.Fatalf("ScanOnce 2: %v", err)
	}
	if onlineEvents != 1 {
		t.Fatalf("expected still 1 online event on heartbeat, got %d", onlineEvents)
	}

	// Peer disappears -> after TTL (30s) it transitions to offline
	reg.SetBrowseFunc(func(ctx context.Context, serviceType string, timeout time.Duration) ([]mdns.DiscoveredPeer, error) {
		return nil, nil
	})
	now = now.Add(35 * time.Second)
	_ = reg.ScanOnce(context.Background(), time.Second, 30*time.Second)
	peers = reg.ListPeers()
	if len(peers) != 1 || peers[0].Online {
		t.Fatalf("expected peer to be marked offline after TTL, got %+v", peers)
	}

	// After 3*TTL, unpaired stale peer is evicted
	now = now.Add(70 * time.Second)
	_ = reg.ScanOnce(context.Background(), time.Second, 30*time.Second)
	if got := reg.ListPeers(); len(got) != 0 {
		t.Fatalf("expected unpaired stale peer to be evicted after 3*TTL, got %+v", got)
	}
}

func TestFilterRemotePeerURLsAndDialOrder(t *testing.T) {
	in := []string{
		"http://goshare-win.local:8080/",
		"http://192.168.0.129:8080",
		"http://127.0.0.1:8080",
		"http://localhost:8080",
		"http://[::1]:8080",
		"http://192.168.0.129:8080/",
		"http://nas.home.arpa:8080",
	}

	gotFiltered := filterRemotePeerURLs(in)
	wantFiltered := []string{
		"http://goshare-win.local:8080",
		"http://192.168.0.129:8080",
		"http://nas.home.arpa:8080",
	}
	if !reflect.DeepEqual(gotFiltered, wantFiltered) {
		t.Fatalf("filterRemotePeerURLs = %v, want %v", gotFiltered, wantFiltered)
	}

	gotDial := orderedDialURLs(in)
	wantDial := []string{
		"http://192.168.0.129:8080",
		"http://nas.home.arpa:8080",
		"http://goshare-win.local:8080",
	}
	if !reflect.DeepEqual(gotDial, wantDial) {
		t.Fatalf("orderedDialURLs = %v, want %v", gotDial, wantDial)
	}

	// Loopback-only URLs (e.g. local tests) must be preserved.
	loopOnly := []string{"http://127.0.0.1:45678"}
	if got := filterRemotePeerURLs(loopOnly); !reflect.DeepEqual(got, loopOnly) {
		t.Fatalf("loopback-only URLs should be preserved, got %v", got)
	}

	// Cloud metadata (169.254.169.254), link-local IPv6, unspecified, multicast, userinfo, and non-root paths must be rejected.
	unsafe := []string{
		"http://169.254.169.254",
		"http://169.254.169.254:80/latest/meta-data",
		"http://[fe80::1]:8080",
		"http://0.0.0.0:8080",
		"http://224.0.0.251:5353",
		"http://admin:secret@192.168.0.50:8080",
		"https://192.168.0.50:8443/evil/subpath",
		"https://192.168.0.50:8443?token=leak",
		"file:///etc/passwd",
	}
	for _, u := range unsafe {
		if IsSafePeerBaseURL(u) {
			t.Fatalf("expected IsSafePeerBaseURL(%q) == false", u)
		}
	}
	if got := filterRemotePeerURLs(append(unsafe, "https://192.168.0.50:8443/")); !reflect.DeepEqual(got, []string{"https://192.168.0.50:8443"}) {
		t.Fatalf("filterRemotePeerURLs failed to drop unsafe URLs: got %v", got)
	}
}

func TestPeerRegistryHTTPProbeMarksPairedPeerOnlineWhenMDNSBlocked(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	self := BuildLocalNodeInfo(signer, "Linux-Desktop", "goshare-linux", []string{"http://192.168.0.105:8080"}, false)

	remoteNodeID := "1122334455667788"
	serveNodeID := remoteNodeID
	remoteSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mesh/self" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(NodeInfo{
			NodeID:   serveNodeID,
			Name:     "SAMBIT_AVB_S14O",
			Hostname: "goshare-sambit-avb-s14o.local",
			OS:       "windows",
			Arch:     "amd64",
			Version:  "v0.2.2",
			URLs:     []string{"http://goshare-sambit-avb-s14o.local:8080", "http://127.0.0.1:8080"},
			Online:   true,
		})
	}))
	defer remoteSrv.Close()

	reg := NewPeerRegistry(self, nil)
	now := time.Date(2026, 12, 7, 15, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })
	reg.SetProbeTimeout(time.Second)

	// Simulate Wi-Fi multicast isolation: mDNS returns zero peers.
	reg.SetBrowseFunc(func(ctx context.Context, serviceType string, timeout time.Duration) ([]mdns.DiscoveredPeer, error) {
		return nil, nil
	})

	trustedPeer := domain.TrustedPeer{
		NodeID:   remoteNodeID,
		Name:     "SAMBIT_AVB_S14O",
		Hostname: "goshare-sambit-avb-s14o.local",
		OS:       "windows",
		Arch:     "amd64",
		BaseURLs: []string{remoteSrv.URL},
		PairedAt: now.Add(-time.Hour),
	}
	reg.LoadTrustedPeers([]domain.TrustedPeer{trustedPeer})
	reg.SetTrustedPeerLister(func(ctx context.Context) ([]domain.TrustedPeer, error) {
		return []domain.TrustedPeer{trustedPeer}, nil
	})

	onlineEvents := 0
	reg.SetOnPeerOnline(func(n NodeInfo) {
		if n.NodeID == remoteNodeID {
			onlineEvents++
		}
	})

	// Starts offline right after LoadTrustedPeers.
	initial := reg.ListPeers()
	if len(initial) != 1 || initial[0].Online || !initial[0].Paired {
		t.Fatalf("expected 1 paired offline peer initially, got %+v", initial)
	}

	// ScanOnce with mismatched node_id must NOT mark peer online.
	serveNodeID = "ffffffffffffffff"
	if err := reg.ScanOnce(context.Background(), 100*time.Millisecond, 30*time.Second); err != nil {
		t.Fatalf("ScanOnce mismatch: %v", err)
	}
	if got := reg.ListPeers(); len(got) != 1 || got[0].Online {
		t.Fatalf("expected peer to stay offline on node_id mismatch, got %+v", got)
	}

	// ScanOnce with matching node_id marks peer online and fires onPeerOnline once.
	serveNodeID = remoteNodeID
	if err := reg.ScanOnce(context.Background(), 100*time.Millisecond, 30*time.Second); err != nil {
		t.Fatalf("ScanOnce probe: %v", err)
	}
	peers := reg.ListPeers()
	if len(peers) != 1 || !peers[0].Online || peers[0].Version != "v0.2.2" {
		t.Fatalf("expected peer online via HTTP probe with v0.2.2, got %+v", peers)
	}
	if onlineEvents != 1 {
		t.Fatalf("expected 1 onPeerOnline event, got %d", onlineEvents)
	}

	// Second scan 20s later keeps peer online without duplicate online event.
	now = now.Add(20 * time.Second)
	if err := reg.ScanOnce(context.Background(), 100*time.Millisecond, 30*time.Second); err != nil {
		t.Fatalf("ScanOnce heartbeat: %v", err)
	}
	if peers := reg.ListPeers(); len(peers) != 1 || !peers[0].Online {
		t.Fatalf("expected peer to remain online, got %+v", peers)
	}
	if onlineEvents != 1 {
		t.Fatalf("expected still 1 onPeerOnline event, got %d", onlineEvents)
	}

	// Peer stops responding -> after TTL, marked offline but retained because Paired=true.
	remoteSrv.Close()
	now = now.Add(35 * time.Second)
	if err := reg.ScanOnce(context.Background(), 100*time.Millisecond, 30*time.Second); err != nil {
		t.Fatalf("ScanOnce offline: %v", err)
	}
	peers = reg.ListPeers()
	if len(peers) != 1 || peers[0].Online || !peers[0].Paired {
		t.Fatalf("expected paired peer to transition to offline (retained), got %+v", peers)
	}
}
