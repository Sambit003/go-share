//go:build !windows

package mdns

import (
	"net"
	"net/netip"
	"syscall"
	"testing"
)

func TestConfigureMulticastSocketSetsTTL255AndLoop(t *testing.T) {
	cases := []struct {
		name string
		ip   netip.Addr
	}{
		{"with-ipv4", netip.MustParseAddr("127.0.0.1")},
		{"fallback-zero-ip", netip.Addr{}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				t.Fatalf("ListenUDP: %v", err)
			}
			defer conn.Close()

			configureMulticastSocket(conn, tc.ip)

			raw, err := conn.SyscallConn()
			if err != nil {
				t.Fatalf("SyscallConn: %v", err)
			}
			var (
				ttl     int
				loop    int
				ttlErr  error
				loopErr error
			)
			if err := raw.Control(func(fd uintptr) {
				ttl, ttlErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_TTL)
				loop, loopErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IP, syscall.IP_MULTICAST_LOOP)
			}); err != nil {
				t.Fatalf("raw.Control: %v", err)
			}
			if ttlErr != nil {
				t.Fatalf("GetsockoptInt(IP_MULTICAST_TTL): %v", ttlErr)
			}
			if ttl != 255 {
				t.Fatalf("IP_MULTICAST_TTL = %d, want 255 (RFC 6762 §11)", ttl)
			}
			if loopErr != nil {
				t.Fatalf("GetsockoptInt(IP_MULTICAST_LOOP): %v", loopErr)
			}
			if loop != 1 {
				t.Fatalf("IP_MULTICAST_LOOP = %d, want 1", loop)
			}
		})
	}
}

func TestFormatLocalNetworkHintDarwin(t *testing.T) {
	if hint := formatLocalNetworkHint("darwin", syscall.EPERM); hint == "" {
		t.Fatal("expected macOS Local Network hint for EPERM on darwin")
	}
	if hint := formatLocalNetworkHint("darwin", syscall.EHOSTUNREACH); hint == "" {
		t.Fatal("expected macOS Local Network hint for EHOSTUNREACH on darwin")
	}
	if hint := formatLocalNetworkHint("linux", syscall.EPERM); hint != "" {
		t.Fatalf("expected no macOS hint on linux, got %q", hint)
	}
}

func TestConfigureMulticastSocketV6SetsHopLimit255AndLoop(t *testing.T) {
	conn, err := net.ListenUDP("udp6", &net.UDPAddr{IP: net.IPv6loopback, Port: 0})
	if err != nil {
		t.Skipf("IPv6 unavailable in test environment: %v", err)
	}
	defer conn.Close()

	configureMulticastSocketV6(conn, 0)

	raw, err := conn.SyscallConn()
	if err != nil {
		t.Fatalf("SyscallConn: %v", err)
	}
	var (
		hops    int
		loop    int
		hopsErr error
		loopErr error
	)
	if err := raw.Control(func(fd uintptr) {
		hops, hopsErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_HOPS)
		loop, loopErr = syscall.GetsockoptInt(int(fd), syscall.IPPROTO_IPV6, syscall.IPV6_MULTICAST_LOOP)
	}); err != nil {
		t.Fatalf("raw.Control: %v", err)
	}
	if hopsErr != nil {
		t.Fatalf("GetsockoptInt(IPV6_MULTICAST_HOPS): %v", hopsErr)
	}
	if hops != 255 {
		t.Fatalf("IPV6_MULTICAST_HOPS = %d, want 255 (RFC 6762 §11)", hops)
	}
	if loopErr != nil {
		t.Fatalf("GetsockoptInt(IPV6_MULTICAST_LOOP): %v", loopErr)
	}
	if loop != 1 {
		t.Fatalf("IPV6_MULTICAST_LOOP = %d, want 1", loop)
	}
}
