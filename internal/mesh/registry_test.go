package mesh

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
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
