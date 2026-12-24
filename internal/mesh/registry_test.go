package mesh

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"reflect"
	"strings"
	"sync"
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

	// Loopback-only URLs MUST be dropped unconditionally by default (FINDING-04).
	loopOnly := []string{"http://127.0.0.1:45678", "http://localhost:8080", "http://[::1]:8443"}
	if got := filterRemotePeerURLs(loopOnly); len(got) != 0 {
		t.Fatalf("loopback-only URLs must be rejected by default, got %v", got)
	}
	for _, lu := range loopOnly {
		if IsSafePeerBaseURL(lu) {
			t.Fatalf("expected IsSafePeerBaseURL(%q) == false by default", lu)
		}
	}

	// Explicit test hook SetAllowLoopbackPeersForTest allows in-process httptest loopback peers when opted in.
	restore := SetAllowLoopbackPeersForTest(true)
	if got := filterRemotePeerURLs([]string{"http://127.0.0.1:45678"}); !reflect.DeepEqual(got, []string{"http://127.0.0.1:45678"}) {
		restore()
		t.Fatalf("SetAllowLoopbackPeersForTest(true) should allow loopback test URL, got %v", got)
	}
	restore()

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
	reg.SetAllowLoopbackForTest(true)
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

func TestPeerRegistryPassiveEventsOfflineAndUpdatedHooks(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	self := BuildLocalNodeInfo(signer, "Laptop", "goshare-laptop", []string{"https://192.168.1.10:8443"}, true)
	reg := NewPeerRegistry(self, nil)
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	reg.SetClock(func() time.Time { return now })

	var (
		mu      sync.Mutex
		online  []NodeInfo
		updated []NodeInfo
		offline []NodeInfo
	)
	reg.SetOnPeerOnline(func(n NodeInfo) {
		mu.Lock()
		online = append(online, n)
		mu.Unlock()
	})
	reg.SetOnPeerUpdated(func(n NodeInfo) {
		mu.Lock()
		updated = append(updated, n)
		mu.Unlock()
	})
	reg.SetOnPeerOffline(func(n NodeInfo) {
		mu.Lock()
		offline = append(offline, n)
		mu.Unlock()
	})

	// 1. Passive online announcement triggers onPeerOnline immediately.
	peerA := mdns.DiscoveredPeer{
		InstanceName: "Go-Share (MacMini)",
		Hostname:     "goshare-macmini.local",
		Port:         8443,
		Addrs:        []netip.Addr{netip.MustParseAddr("192.168.1.30")},
		TXT: map[string]string{
			"node_id":   "macmini-id-1",
			"node_name": "MacMini",
			"os":        "darwin",
			"arch":      "arm64",
			"version":   "0.4.0",
			"tls":       "true",
		},
	}
	reg.IngestPassiveEvent(mdns.PeerEvent{Online: true, Peer: peerA})

	// Plain heartbeat with identical fields must NOT trigger onPeerUpdated.
	now = now.Add(5 * time.Second)
	reg.IngestPassiveEvent(mdns.PeerEvent{Online: true, Peer: peerA})

	// 2. IP change while already online triggers onPeerUpdated (not duplicate onPeerOnline).
	peerAUpdated := peerA
	peerAUpdated.Addrs = []netip.Addr{netip.MustParseAddr("192.168.1.31")}
	reg.IngestPassiveEvent(mdns.PeerEvent{Online: true, Peer: peerAUpdated})

	// 3. Pairing change triggers onPeerUpdated.
	reg.SetPaired("macmini-id-1", true)

	// 4. Passive TTL=0 goodbye (with node_id) triggers onPeerOffline immediately.
	reg.IngestPassiveEvent(mdns.PeerEvent{
		Online: false,
		Peer: mdns.DiscoveredPeer{
			InstanceName: "Go-Share (MacMini)",
			Hostname:     "goshare-macmini.local",
			TXT:          map[string]string{"node_id": "macmini-id-1"},
		},
	})

	// Duplicate goodbye while already offline must not double-fire onPeerOffline.
	reg.IngestPassiveEvent(mdns.PeerEvent{
		Online: false,
		Peer: mdns.DiscoveredPeer{
			Hostname: "goshare-macmini.local",
		},
	})

	// 5. Re-announce brings it back online; PTR/SRV-only goodbye (no TXT node_id) also marks offline.
	reg.IngestPassiveEvent(mdns.PeerEvent{Online: true, Peer: peerAUpdated})
	reg.IngestPassiveEvent(mdns.PeerEvent{
		Online: false,
		Peer: mdns.DiscoveredPeer{
			InstanceName: "Go-Share (MacMini)",
			Hostname:     "goshare-macmini.local",
		},
	})

	// 6. Re-announce and expire via MarkStaleOffline -> also fires onPeerOffline.
	reg.IngestPassiveEvent(mdns.PeerEvent{Online: true, Peer: peerAUpdated})
	now = now.Add(DefaultPeerTTL + time.Second)
	if changed := reg.MarkStaleOffline(DefaultPeerTTL); changed != 1 {
		t.Fatalf("expected MarkStaleOffline to transition 1 peer, got %d", changed)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(online) != 3 {
		t.Fatalf("expected 3 online transitions, got %d", len(online))
	}
	if len(updated) != 2 {
		t.Fatalf("expected 2 updated transitions (IP change + SetPaired), got %d: %+v", len(updated), updated)
	}
	if len(offline) != 3 {
		t.Fatalf("expected 3 offline transitions (TXT goodbye + hostname goodbye + TTL expiry), got %d", len(offline))
	}
}

func TestPeerRegistryScanNowAndConcurrentHooksRace(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	self := BuildLocalNodeInfo(signer, "Host", "goshare-host", []string{"https://192.168.1.5:8443"}, true)
	reg := NewPeerRegistry(self, nil)
	reg.SetBrowseFunc(func(ctx context.Context, serviceType string, timeout time.Duration) ([]mdns.DiscoveredPeer, error) {
		return []mdns.DiscoveredPeer{{
			InstanceName: "Peer-1",
			Hostname:     "goshare-p1.local",
			Port:         8443,
			Addrs:        []netip.Addr{netip.MustParseAddr("192.168.1.88")},
			TXT:          map[string]string{"node_id": "p1", "node_name": "Peer-1", "tls": "true"},
		}}, nil
	})

	// Verify hooks can safely call reg.ListPeers() without deadlock.
	reg.SetOnPeerOnline(func(_ NodeInfo) { _ = reg.ListPeers() })
	reg.SetOnPeerUpdated(func(_ NodeInfo) { _ = reg.ListPeers() })
	reg.SetOnPeerOffline(func(_ NodeInfo) { _ = reg.ListPeers() })

	if err := reg.ScanNow(context.Background()); err != nil {
		t.Fatalf("ScanNow: %v", err)
	}
	if peers := reg.ListPeers(); len(peers) != 1 || !peers[0].Online {
		t.Fatalf("expected 1 online peer after ScanNow, got %+v", peers)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				reg.IngestPassiveEvent(mdns.PeerEvent{
					Online: j%2 == 0,
					Peer: mdns.DiscoveredPeer{
						InstanceName: "Peer-1",
						Hostname:     "goshare-p1.local",
						Port:         8443,
						Addrs:        []netip.Addr{netip.MustParseAddr("192.168.1.88")},
						TXT:          map[string]string{"node_id": "p1", "version": "0.4." + string(rune('0'+(j%5)))},
					},
				})
				_ = reg.ListPeers()
			}
		}(i)
	}
	wg.Wait()
}
