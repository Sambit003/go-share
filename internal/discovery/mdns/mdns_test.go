package mdns

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"
)

func TestDNSWireEncodingAndCompressionPointers(t *testing.T) {
	srvData, err := encodeSRVRData(0, 0, 8443, "goshare.local")
	if err != nil {
		t.Fatalf("encodeSRVRData: %v", err)
	}
	ptrData, err := encodeDNSName("LivingRoom._goshare._tcp.local")
	if err != nil {
		t.Fatalf("encodeDNSName: %v", err)
	}
	txtData := encodeTXTRData(map[string]string{"version": "0.1.0", "tls": "true", "api": "/api/v1"})
	rt, aData := encodeAddrRData(netip.MustParseAddr("192.168.1.42"))

	orig := dnsMessage{
		ID:    0,
		Flags: flagResponseAA,
		Answers: []dnsRecord{
			{Name: "_goshare._tcp.local", Type: typePTR, Class: classIN, TTL: 120, RData: ptrData},
			{Name: "LivingRoom._goshare._tcp.local", Type: typeSRV, Class: classIN, CacheFlush: true, TTL: 120, RData: srvData},
			{Name: "LivingRoom._goshare._tcp.local", Type: typeTXT, Class: classIN, CacheFlush: true, TTL: 120, RData: txtData},
			{Name: "goshare.local", Type: rt, Class: classIN, CacheFlush: true, TTL: 120, RData: aData},
		},
	}

	wire, err := encodeDNSMessage(orig)
	if err != nil {
		t.Fatalf("encodeDNSMessage: %v", err)
	}
	decoded, err := decodeDNSMessage(wire)
	if err != nil {
		t.Fatalf("decodeDNSMessage: %v", err)
	}
	if !decoded.IsResponse() || len(decoded.Answers) != 4 {
		t.Fatalf("unexpected decoded message: %+v", decoded)
	}
	port, target, err := decodeSRVRData(decoded.Answers[1].RData)
	if err != nil || port != 8443 || target != "goshare.local" {
		t.Fatalf("SRV mismatch: port=%d target=%q err=%v", port, target, err)
	}
	txt := decodeTXTRData(decoded.Answers[2].RData)
	if txt["version"] != "0.1.0" || txt["tls"] != "true" || txt["api"] != "/api/v1" {
		t.Fatalf("TXT mismatch: %+v", txt)
	}

	// Verify RFC 1035 compression pointer decoding
	// Offset 0: "local\0", Offset 7: "goshare" + pointer to offset 0 (0xC0 0x00)
	compressed := []byte{
		5, 'l', 'o', 'c', 'a', 'l', 0,
		7, 'g', 'o', 's', 'h', 'a', 'r', 'e', 0xC0, 0x00,
	}
	name, next, err := decodeDNSName(compressed, 7)
	if err != nil || name != "goshare.local" || next != len(compressed) {
		t.Fatalf("pointer decode failed: name=%q next=%d err=%v", name, next, err)
	}
}

func TestAdvertiserQueryBrowseUpdateAndGoodbye(t *testing.T) {
	// Use loopback UDP sockets so tests run reliably on every OS/CI without multicast privileges.
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srvConn.Close()
		t.Fatalf("listen sink udp: %v", err)
	}
	defer sinkConn.Close()

	resp, err := newResponder(ServiceConfig{
		InstanceName: "Lab-NAS",
		ServiceType:  DefaultServiceType,
		Hostname:     "goshare",
		Port:         8443,
		IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.42")},
		TXT:          map[string]string{"version": "0.1.0", "tls": "true"},
		TTL:          120,
	}, srvConn, sinkConn.LocalAddr())
	if err != nil {
		t.Fatalf("newResponder: %v", err)
	}
	// This test exercises browseWithConn over 127.0.0.1 loopback sockets.
	resp.allowUnicastSource = func(net.Addr) bool { return true }

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	if err := resp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Verify unsolicited startup announcement arrived at sinkConn with TTL=120
	buf := make([]byte, 4096)
	_ = sinkConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := sinkConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("expected startup announcement: %v", err)
	}
	ann, err := decodeDNSMessage(buf[:n])
	if err != nil || len(ann.Answers) < 5 || ann.Answers[0].TTL != 120 {
		t.Fatalf("unexpected startup announcement: %+v err=%v", ann, err)
	}

	// UpdateIPs triggers fresh announcement with updated LAN IP
	resp.UpdateIPs([]netip.Addr{netip.MustParseAddr("10.0.0.55")})
	_ = sinkConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = sinkConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("expected UpdateIPs announcement: %v", err)
	}

	// Browse directly against responder via loopback UDP socket
	clientConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen client udp: %v", err)
	}
	defer clientConn.Close()

	peers, err := browseWithConn(ctx, clientConn, srvConn.LocalAddr(), DefaultServiceType, 300*time.Millisecond)
	if err != nil {
		t.Fatalf("browseWithConn: %v", err)
	}
	if len(peers) != 1 {
		t.Fatalf("expected 1 discovered peer, got %d (%+v)", len(peers), peers)
	}
	p := peers[0]
	if p.InstanceName != "Lab-NAS" || p.Hostname != "goshare.local" || p.Port != 8443 {
		t.Fatalf("unexpected peer metadata: %+v", p)
	}
	if len(p.Addrs) != 1 || p.Addrs[0] != netip.MustParseAddr("10.0.0.55") {
		t.Fatalf("expected updated IP 10.0.0.55, got %v", p.Addrs)
	}
	if p.URL() != "https://goshare.local:8443" {
		t.Fatalf("unexpected peer URL: %s", p.URL())
	}

	// Verify serveLoop also sent a multicast response to target (sinkConn) alongside QU=1 unicast.
	_ = sinkConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = sinkConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("expected multicast query reply at target alongside QU=1 unicast: %v", err)
	}
	mcastReply, err := decodeDNSMessage(buf[:n])
	if err != nil || !mcastReply.IsResponse() || len(mcastReply.Answers) < 5 {
		t.Fatalf("unexpected multicast reply: %+v err=%v", mcastReply, err)
	}

	// Close MUST emit RFC 6762 goodbye packet with TTL=0.
	if err := resp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	var bye dnsMessage
	foundGoodbye := false
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		_ = sinkConn.SetReadDeadline(deadline)
		n, _, err = sinkConn.ReadFrom(buf)
		if err != nil {
			break
		}
		decoded, decErr := decodeDNSMessage(buf[:n])
		if decErr == nil && len(decoded.Answers) > 0 && decoded.Answers[0].TTL == 0 {
			bye = decoded
			foundGoodbye = true
			break
		}
	}
	if !foundGoodbye {
		t.Fatal("expected TTL=0 goodbye packet on Close")
	}
	for _, a := range bye.Answers {
		if a.TTL != 0 {
			t.Fatalf("expected TTL=0 in goodbye record %+v", a)
		}
	}
}

func TestDecodeDNSMessageRejectsSpoofedRecordCounts(t *testing.T) {
	cases := []struct {
		name      string
		fieldOff  int
		fieldVal  uint16
	}{
		{name: "QDCOUNT=65535", fieldOff: 4, fieldVal: 65535},
		{name: "ANCOUNT=65535", fieldOff: 6, fieldVal: 65535},
		{name: "NSCOUNT=65535", fieldOff: 8, fieldVal: 65535},
		{name: "ARCOUNT=65535", fieldOff: 10, fieldVal: 65535},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pkt := make([]byte, dnsHeaderSize)
			binary.BigEndian.PutUint16(pkt[tc.fieldOff:tc.fieldOff+2], tc.fieldVal)

			_, err := decodeDNSMessage(pkt)
			if err == nil {
				t.Fatalf("expected error for 12-byte packet with %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), "exceeds packet size") {
				t.Fatalf("unexpected error for %s: %v", tc.name, err)
			}
		})
	}
}

func TestDecodeDNSNameRejectsCompressedNameExceeding255Bytes(t *testing.T) {
	// Build a backward-pointing acyclic compression chain (4 jumps <= 32 limit)
	// whose 5 labels of 60 bytes each expand to 5 * (60 + 1) = 305 > 255 bytes.
	var wire []byte
	offsets := make([]int, 0, 5)
	for i := 0; i < 5; i++ {
		off := len(wire)
		offsets = append(offsets, off)
		wire = append(wire, 60)
		wire = append(wire, make([]byte, 60)...)
		for j := len(wire) - 60; j < len(wire); j++ {
			wire[j] = byte('a' + i)
		}
		if i == 0 {
			wire = append(wire, 0)
		} else {
			prev := offsets[i-1]
			wire = append(wire, 0xC0|byte(prev>>8), byte(prev))
		}
	}

	_, _, err := decodeDNSName(wire, offsets[4])
	if err == nil {
		t.Fatal("expected error for compressed DNS name exceeding 255 bytes, got nil")
	}
	if !strings.Contains(err.Error(), "exceeds 255 bytes") {
		t.Fatalf("unexpected error: %v", err)
	}

	// 4 labels of 60 bytes each = 4 * (60 + 1) = 244 <= 255 must still decode cleanly.
	name, next, err := decodeDNSName(wire, offsets[3])
	if err != nil {
		t.Fatalf("expected valid 244-byte compressed name to decode, got err=%v", err)
	}
	if next != len(wire)-63 {
		t.Fatalf("unexpected next offset: got %d want %d", next, len(wire)-63)
	}
	if len(strings.Split(name, ".")) != 4 {
		t.Fatalf("expected 4 labels, got %q", name)
	}
}

func TestSanitizeInstanceLabelUTF8Safe(t *testing.T) {
	cases := []struct {
		name string
		in   string
	}{
		{"ascii-long", strings.Repeat("a", 80)},
		{"dots-replaced", "MacBook.Pro.local"},
		{"japanese-3byte-runes", strings.Repeat("日", 30)}, // 90 bytes -> 21 runes = 63 bytes
		{"emoji-4byte-runes", strings.Repeat("🚀", 20)},   // 80 bytes -> 15 runes = 60 bytes
		{"mixed-utf8-boundary", strings.Repeat("x", 61) + "éé"},
		{"empty-fallback", "   "},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sanitizeInstanceLabel(tc.in)
			if got == "" {
				t.Fatal("sanitizeInstanceLabel returned empty string")
			}
			if len(got) > 63 {
				t.Fatalf("sanitizeInstanceLabel(%q) length %d > 63: %q", tc.in, len(got), got)
			}
			if !utf8.ValidString(got) {
				t.Fatalf("sanitizeInstanceLabel(%q) produced invalid UTF-8: %x", tc.in, []byte(got))
			}
			if strings.Contains(got, ".") {
				t.Fatalf("sanitizeInstanceLabel(%q) still contains '.': %q", tc.in, got)
			}
		})
	}

	if got := sanitizeInstanceLabel("   "); got != "Go-Share" {
		t.Fatalf("expected empty fallback Go-Share, got %q", got)
	}
	if got := sanitizeInstanceLabel(strings.Repeat("🚀", 20)); len(got) != 60 {
		t.Fatalf("expected 15 4-byte emoji (60 bytes), got %d bytes", len(got))
	}
	if got := sanitizeInstanceLabel(strings.Repeat("日", 30)); len(got) != 63 {
		t.Fatalf("expected 21 3-byte runes (63 bytes), got %d bytes", len(got))
	}

	// Control chars (< 0x20, 0x7f) and leading '-' MUST be stripped from instance labels and Bonjour args.
	if got := sanitizeInstanceLabel("\x00--evil\r\nname\x7f"); got != "evilname" {
		t.Fatalf("expected control chars and leading '-' stripped, got %q", got)
	}
	if got := sanitizeInstanceLabel("---..."); got != "Go-Share" {
		t.Fatalf("expected all-dash/dot fallback Go-Share, got %q", got)
	}
	bArgs := buildBonjourArgs(ServiceConfig{
		InstanceName: "--bad\ninst\x1b",
		ServiceType:  "--_goshare._tcp\x00",
		Port:         8443,
		TXT: map[string]string{
			"--flag": "val\r\n\x7f",
			"ok":     "1\x012",
		},
	})
	for i, arg := range bArgs {
		if i > 0 && strings.HasPrefix(arg, "-") {
			t.Fatalf("buildBonjourArgs arg[%d] must not start with '-': %q (all=%v)", i, arg, bArgs)
		}
		for _, r := range arg {
			if r < 0x20 || r == 0x7f {
				t.Fatalf("buildBonjourArgs arg[%d] contains control char %U: %q", i, r, arg)
			}
		}
	}
}

func TestStartupMultipleAnnouncementsRFC6762(t *testing.T) {
	srvConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen server udp: %v", err)
	}
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = srvConn.Close()
		t.Fatalf("listen sink udp: %v", err)
	}
	defer sinkConn.Close()

	resp, err := newResponder(ServiceConfig{
		InstanceName: "MultiAnnounce",
		Hostname:     "goshare-multi",
		Port:         8443,
		IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.10")},
		TTL:          120,
	}, srvConn, sinkConn.LocalAddr())
	if err != nil {
		t.Fatalf("newResponder: %v", err)
	}
	resp.startupAnnounceDelays = []time.Duration{15 * time.Millisecond, 25 * time.Millisecond}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := resp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer resp.Close()

	buf := make([]byte, 4096)
	received := 0
	deadline := time.Now().Add(500 * time.Millisecond)
	for received < 3 && time.Now().Before(deadline) {
		_ = sinkConn.SetReadDeadline(deadline)
		n, _, err := sinkConn.ReadFrom(buf)
		if err != nil {
			break
		}
		msg, err := decodeDNSMessage(buf[:n])
		if err == nil && msg.IsResponse() && len(msg.Answers) > 0 && msg.Answers[0].TTL == 120 {
			received++
		}
	}
	if received != 3 {
		t.Fatalf("expected 3 RFC 6762 §8.3 startup announcements, got %d", received)
	}
}

type failingPacketConn struct {
	net.PacketConn
	writeErr atomic.Pointer[error]
	writes   atomic.Int32
}

func (f *failingPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	f.writes.Add(1)
	if errPtr := f.writeErr.Load(); errPtr != nil && *errPtr != nil {
		return 0, *errPtr
	}
	return f.PacketConn.WriteTo(p, addr)
}

func TestDiscoveryStatusAndWriteErrorLogging(t *testing.T) {
	baseConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen udp: %v", err)
	}
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		_ = baseConn.Close()
		t.Fatalf("listen sink udp: %v", err)
	}
	defer sinkConn.Close()

	fConn := &failingPacketConn{PacketConn: baseConn}
	sendErr := errors.New("operation not permitted")
	fConn.writeErr.Store(&sendErr)

	var logBuf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	resp, err := newResponder(ServiceConfig{
		InstanceName: "StatusBox",
		Hostname:     "goshare-status",
		Port:         8443,
		IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.99")},
		Logger:       logger,
	}, fConn, sinkConn.LocalAddr())
	if err != nil {
		t.Fatalf("newResponder: %v", err)
	}
	resp.startupAnnounceDelays = nil

	// Before Start: backend off, inactive.
	st := resp.Status()
	if st.MDNSActive || st.Backend != "off" || st.Hostname != "goshare-status.local" {
		t.Fatalf("unexpected pre-start status: %+v", st)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := resp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}

	// Startup announce failed -> LastError populated, MDNSActive=false, warning logged.
	st = resp.Status()
	if st.MDNSActive || st.Backend != "multicast" || !strings.Contains(st.LastError, "operation not permitted") {
		t.Fatalf("expected failed send status, got %+v", st)
	}
	if !strings.Contains(logBuf.String(), "mDNS packet send failed") {
		t.Fatalf("expected warning log on WriteTo error, got %q", logBuf.String())
	}

	// Clear write error and re-announce -> MDNSActive=true, LastError cleared.
	var nilErr error
	fConn.writeErr.Store(&nilErr)
	resp.UpdateIPs([]netip.Addr{netip.MustParseAddr("192.168.1.99")})
	st = resp.Status()
	if !st.MDNSActive || st.LastError != "" || st.IP != "192.168.1.99" {
		t.Fatalf("expected recovered active status, got %+v", st)
	}

	// Close -> backend off, inactive.
	if err := resp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	st = resp.Status()
	if st.MDNSActive || st.Backend != "off" {
		t.Fatalf("expected closed status off, got %+v", st)
	}
}

func TestUpdateIPsNoOpAvoidsSocketChurn(t *testing.T) {
	sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen sink: %v", err)
	}
	defer sinkConn.Close()

	var (
		openCalls atomic.Int32
		opened    []*net.UDPConn
		openMu    sync.Mutex
	)
	resp, err := newResponder(ServiceConfig{
		InstanceName: "NoChurn",
		Hostname:     "goshare-nochurn",
		Port:         8443,
		IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.10"), netip.MustParseAddr("10.0.0.2")},
	}, nil, sinkConn.LocalAddr())
	if err != nil {
		t.Fatalf("newResponder: %v", err)
	}
	resp.bonjourStarter = nil
	resp.startupAnnounceDelays = nil
	resp.socketOpener = func(preferredIPs []netip.Addr) []boundSocket {
		openCalls.Add(1)
		c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			return nil
		}
		openMu.Lock()
		opened = append(opened, c)
		openMu.Unlock()
		return []boundSocket{{conn: c, ifaceName: "en0", ip: firstIPv4(preferredIPs)}}
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := resp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer resp.Close()

	if openCalls.Load() != 1 {
		t.Fatalf("expected 1 socket open on Start, got %d", openCalls.Load())
	}

	// Same IP set (different order + duplicate) MUST NOT close/reopen sockets.
	resp.UpdateIPs([]netip.Addr{
		netip.MustParseAddr("10.0.0.2"),
		netip.MustParseAddr("192.168.1.10"),
		netip.MustParseAddr("10.0.0.2"),
	})
	if openCalls.Load() != 1 {
		t.Fatalf("UpdateIPs with unchanged IP set must NOT rebind sockets; openCalls=%d", openCalls.Load())
	}

	// Actually changing the IP set MUST rebind sockets once.
	resp.UpdateIPs([]netip.Addr{netip.MustParseAddr("192.168.1.55")})
	if openCalls.Load() != 2 {
		t.Fatalf("UpdateIPs with changed IP set should rebind sockets; openCalls=%d", openCalls.Load())
	}
	if st := resp.Status(); st.IP != "192.168.1.55" || st.Interface != "en0" {
		t.Fatalf("unexpected status after IP change: %+v", st)
	}
}

type fakeBonjourHandle struct {
	closed atomic.Bool
}

func (h *fakeBonjourHandle) Close() error {
	h.closed.Store(true)
	return nil
}

func TestBonjourArgsAndBackendFallback(t *testing.T) {
	args := buildBonjourArgs(ServiceConfig{
		InstanceName: "Sambit.Mac",
		ServiceType:  "_goshare._tcp.local.",
		Port:         8443,
		TXT: map[string]string{
			"tls":     "true",
			"api":     "/api/v1",
			"version": "0.4.0",
		},
	})
	want := []string{"-R", "Sambit-Mac", "_goshare._tcp", "local", "8443", "api=/api/v1", "tls=true", "version=0.4.0"}
	if !slices.Equal(args, want) {
		t.Fatalf("buildBonjourArgs() = %v, want %v", args, want)
	}

	t.Run("bonjour active with companion multicast and fallback on unexpected exit", func(t *testing.T) {
		sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen sink: %v", err)
		}
		defer sinkConn.Close()

		resp, err := newResponder(ServiceConfig{
			InstanceName: "MacNode",
			Hostname:     "goshare-mac",
			Port:         8443,
			IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.25")},
		}, nil, sinkConn.LocalAddr())
		if err != nil {
			t.Fatalf("newResponder: %v", err)
		}
		resp.startupAnnounceDelays = nil
		resp.fallbackMulticastDial = nil
		var (
			exitFn   func(error)
			handle   = &fakeBonjourHandle{}
			sockOpen atomic.Int32
		)
		resp.bonjourStarter = func(ctx context.Context, cfg ServiceConfig, onExit func(error)) (bonjourHandle, error) {
			exitFn = onExit
			return handle, nil
		}
		resp.socketOpener = func(preferredIPs []netip.Addr) []boundSocket {
			sockOpen.Add(1)
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				return nil
			}
			return []boundSocket{{conn: c, ifaceName: "en0", ip: firstIPv4(preferredIPs)}}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := resp.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer resp.Close()

		// Companion multicast socket runs alongside Bonjour while Backend stays "bonjour".
		st := resp.Status()
		if !st.MDNSActive || st.Backend != "bonjour" {
			t.Fatalf("expected bonjour active status alongside companion multicast, got %+v", st)
		}
		if sockOpen.Load() != 1 {
			t.Fatalf("expected 1 companion multicast socket opened alongside bonjour, got %d", sockOpen.Load())
		}

		// Simulate unexpected dns-sd exit -> seamlessly switches backend to multicast reusing live socket.
		exitFn(errors.New("dns-sd terminated unexpectedly"))
		st = resp.Status()
		if !st.MDNSActive || st.Backend != "multicast" {
			t.Fatalf("expected fallback to multicast after bonjour exit, status=%+v", st)
		}
	})

	t.Run("bonjour stays active when companion multicast sockets fail or block", func(t *testing.T) {
		resp, err := newResponder(ServiceConfig{
			InstanceName: "MacBlockedUDP",
			Hostname:     "goshare-mac-blocked",
			Port:         8443,
			IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.27")},
		}, nil, nil)
		if err != nil {
			t.Fatalf("newResponder: %v", err)
		}
		resp.startupAnnounceDelays = nil
		resp.bonjourStarter = func(ctx context.Context, cfg ServiceConfig, onExit func(error)) (bonjourHandle, error) {
			return &fakeBonjourHandle{}, nil
		}
		resp.socketOpener = func([]netip.Addr) []boundSocket { return nil }
		resp.fallbackMulticastDial = func() (*net.UDPConn, error) {
			return nil, errors.New("operation not permitted")
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := resp.Start(ctx); err != nil {
			t.Fatalf("Start must succeed via Bonjour even if multicast fails: %v", err)
		}
		defer resp.Close()

		st := resp.Status()
		if !st.MDNSActive || st.Backend != "bonjour" {
			t.Fatalf("expected MDNSActive=true Backend=bonjour despite multicast bind error, got %+v", st)
		}
	})

	t.Run("bonjour startup error falls back immediately to multicast", func(t *testing.T) {
		sinkConn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
		if err != nil {
			t.Fatalf("listen sink: %v", err)
		}
		defer sinkConn.Close()

		resp, err := newResponder(ServiceConfig{
			InstanceName: "MacFallback",
			Hostname:     "goshare-mac-fb",
			Port:         8443,
			IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.30")},
		}, nil, sinkConn.LocalAddr())
		if err != nil {
			t.Fatalf("newResponder: %v", err)
		}
		resp.startupAnnounceDelays = nil
		resp.bonjourStarter = func(ctx context.Context, cfg ServiceConfig, onExit func(error)) (bonjourHandle, error) {
			return nil, errors.New("dns-sd missing")
		}
		resp.socketOpener = func(preferredIPs []netip.Addr) []boundSocket {
			c, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
			if err != nil {
				return nil
			}
			return []boundSocket{{conn: c, ifaceName: "en0", ip: firstIPv4(preferredIPs)}}
		}

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		if err := resp.Start(ctx); err != nil {
			t.Fatalf("Start: %v", err)
		}
		defer resp.Close()

		if st := resp.Status(); !st.MDNSActive || st.Backend != "multicast" {
			t.Fatalf("expected multicast fallback status, got %+v", st)
		}
	})
}

func TestBrowseFollowUpSRVTXTAAndMulticastReceive(t *testing.T) {
	// Simulate an mDNSResponder/Avahi peer that replies in 3 separate stages:
	//   1) PTR query -> PTR-only answer (no SRV, TXT, or A)
	//   2) Follow-up SRV/TXT query -> SRV + TXT (no A)
	//   3) Follow-up A/AAAA query -> A record
	// Also deliver responses ONLY to a separate multicast-listener socket (not the
	// ephemeral query socket) to prove browseMultiConn hears multicast replies even
	// when a stateful firewall drops unicast replies to ephemeral ports.
	mockServer, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mock server: %v", err)
	}
	defer mockServer.Close()

	sendSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen send sock: %v", err)
	}
	defer sendSock.Close()

	mcastRecvSock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 0})
	if err != nil {
		t.Fatalf("listen mcast recv sock: %v", err)
	}
	defer mcastRecvSock.Close()

	const (
		svcFQDN  = "_goshare._tcp.local"
		instFQDN = "MacBook-Air._goshare._tcp.local"
		hostFQDN = "MacBook-Air.local"
	)

	var (
		sawPTR atomic.Bool
		sawSRV atomic.Bool
		sawA   atomic.Bool
	)
	doneServer := make(chan struct{})
	go func() {
		defer close(doneServer)
		buf := make([]byte, 4096)
		for {
			_ = mockServer.SetReadDeadline(time.Now().Add(600 * time.Millisecond))
			n, _, err := mockServer.ReadFrom(buf)
			if err != nil {
				return
			}
			qMsg, err := decodeDNSMessage(buf[:n])
			if err != nil || qMsg.IsResponse() {
				continue
			}
			var answers []dnsRecord
			for _, q := range qMsg.Questions {
				qName := normalizeDNSName(q.Name)
				switch {
				case qName == svcFQDN && q.Type == typePTR:
					sawPTR.Store(true)
					ptrRData, _ := encodeDNSName(instFQDN)
					answers = append(answers, dnsRecord{
						Name: svcFQDN, Type: typePTR, Class: classIN, TTL: 120, RData: ptrRData,
					})
				case qName == normalizeDNSName(instFQDN) && q.Type == typeSRV:
					sawSRV.Store(true)
					srvRData, _ := encodeSRVRData(0, 0, 8443, hostFQDN)
					answers = append(answers, dnsRecord{
						Name: instFQDN, Type: typeSRV, Class: classIN, CacheFlush: true, TTL: 120, RData: srvRData,
					})
				case qName == normalizeDNSName(instFQDN) && q.Type == typeTXT:
					txtRData := encodeTXTRData(map[string]string{"tls": "true", "node_id": "abc123", "os": "darwin"})
					answers = append(answers, dnsRecord{
						Name: instFQDN, Type: typeTXT, Class: classIN, CacheFlush: true, TTL: 120, RData: txtRData,
					})
				case qName == normalizeDNSName(hostFQDN) && q.Type == typeA:
					sawA.Store(true)
					rt, aRData := encodeAddrRData(netip.MustParseAddr("192.168.1.77"))
					answers = append(answers, dnsRecord{
						Name: hostFQDN, Type: rt, Class: classIN, CacheFlush: true, TTL: 120, RData: aRData,
					})
				}
			}
			if len(answers) > 0 {
				wire, err := encodeDNSMessage(dnsMessage{Flags: flagResponseAA, Answers: answers})
				if err == nil {
					// Deliver exclusively to the multicast receive socket.
					_, _ = mockServer.WriteTo(wire, mcastRecvSock.LocalAddr())
				}
			}
		}
	}()

	peers, err := browseMultiConn(
		context.Background(),
		[]net.PacketConn{sendSock},
		[]net.PacketConn{mcastRecvSock},
		mockServer.LocalAddr(),
		DefaultServiceType,
		350*time.Millisecond,
	)
	_ = mockServer.Close()
	<-doneServer

	if err != nil {
		t.Fatalf("browseMultiConn: %v", err)
	}
	if !sawPTR.Load() || !sawSRV.Load() || !sawA.Load() {
		t.Fatalf("expected PTR + follow-up SRV + follow-up A queries, got ptr=%v srv=%v a=%v", sawPTR.Load(), sawSRV.Load(), sawA.Load())
	}
	if len(peers) != 1 {
		t.Fatalf("expected 1 resolved peer from PTR-only initial response, got %d (%+v)", len(peers), peers)
	}
	p := peers[0]
	if p.InstanceName != "MacBook-Air" || p.Hostname != "MacBook-Air.local" || p.Port != 8443 {
		t.Fatalf("unexpected resolved peer metadata: %+v", p)
	}
	if p.TXT["os"] != "darwin" || p.TXT["node_id"] != "abc123" || p.TXT["tls"] != "true" {
		t.Fatalf("unexpected resolved peer TXT: %+v", p.TXT)
	}
	if len(p.Addrs) != 1 || p.Addrs[0] != netip.MustParseAddr("192.168.1.77") {
		t.Fatalf("expected resolved peer IP 192.168.1.77, got %v", p.Addrs)
	}
}

type mockInboundPkt struct {
	data []byte
	src  net.Addr
}

type mockMDNSPacketConn struct {
	in     chan mockInboundPkt
	closed chan struct{}
	once   sync.Once
	mu     sync.Mutex
	sent   []net.Addr
}

func newMockMDNSPacketConn() *mockMDNSPacketConn {
	return &mockMDNSPacketConn{
		in:     make(chan mockInboundPkt, 32),
		closed: make(chan struct{}),
	}
}

func (m *mockMDNSPacketConn) ReadFrom(p []byte) (int, net.Addr, error) {
	select {
	case pkt := <-m.in:
		n := copy(p, pkt.data)
		return n, pkt.src, nil
	case <-m.closed:
		return 0, nil, net.ErrClosed
	}
}

func (m *mockMDNSPacketConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	m.mu.Lock()
	m.sent = append(m.sent, addr)
	m.mu.Unlock()
	return len(p), nil
}

func (m *mockMDNSPacketConn) Close() error {
	m.once.Do(func() { close(m.closed) })
	return nil
}

func (m *mockMDNSPacketConn) LocalAddr() net.Addr                { return &net.UDPAddr{IP: net.IPv4(192, 168, 1, 10), Port: 5353} }
func (m *mockMDNSPacketConn) SetDeadline(time.Time) error        { return nil }
func (m *mockMDNSPacketConn) SetReadDeadline(time.Time) error    { return nil }
func (m *mockMDNSPacketConn) SetWriteDeadline(time.Time) error   { return nil }

func (m *mockMDNSPacketConn) sentAddrs() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, 0, len(m.sent))
	for _, a := range m.sent {
		out = append(out, a.String())
	}
	return out
}

func TestMDNSQUUnicastSourceValidationAndMulticastRateLimit(t *testing.T) {
	// 1. Unit tests for isAllowedMDNSUnicastSource.
	cases := []struct {
		addr *net.UDPAddr
		want bool
	}{
		{&net.UDPAddr{IP: net.IPv4(192, 168, 1, 20), Port: 5353}, true},
		{&net.UDPAddr{IP: net.IPv4(10, 0, 0, 5), Port: 54321}, true},
		{&net.UDPAddr{IP: net.IPv4(169, 254, 1, 2), Port: 5353}, true},
		{&net.UDPAddr{IP: net.ParseIP("fe80::1"), Port: 5353}, true},
		{&net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 5353}, false},      // public IP
		{&net.UDPAddr{IP: net.IPv4(1, 1, 1, 1), Port: 54321}, false},     // public IP
		{&net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 5353}, false},    // loopback
		{&net.UDPAddr{IP: net.IPv6loopback, Port: 5353}, false},          // IPv6 loopback
		{&net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}, false},  // multicast
		{&net.UDPAddr{IP: net.IPv4(192, 168, 1, 20), Port: 53}, false},   // privileged port < 1024
		{&net.UDPAddr{IP: net.IPv4(192, 168, 1, 20), Port: 80}, false},   // privileged port < 1024
	}
	for _, tc := range cases {
		if got := isAllowedMDNSUnicastSource(tc.addr); got != tc.want {
			t.Fatalf("isAllowedMDNSUnicastSource(%s) = %v, want %v", tc.addr.String(), got, tc.want)
		}
	}

	// 2. serveLoop integration: reject off-link/privileged QU=1 unicast, accept LAN QU=1,
	//    and throttle multicast replies to at most 1 Hz per socket.
	mockConn := newMockMDNSPacketConn()
	target := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	var clockMu sync.Mutex
	curTime := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)

	resp, err := newResponder(ServiceConfig{
		InstanceName: "RateLimitBox",
		Hostname:     "goshare-rl",
		Port:         8443,
		IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.10")},
	}, mockConn, target)
	if err != nil {
		t.Fatalf("newResponder: %v", err)
	}
	resp.startupAnnounceDelays = nil
	resp.now = func() time.Time {
		clockMu.Lock()
		defer clockMu.Unlock()
		return curTime
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := resp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer resp.Close()

	// Clear the initial startup announcement so we only count query replies.
	mockConn.mu.Lock()
	mockConn.sent = nil
	mockConn.mu.Unlock()

	quQuery, err := encodeDNSMessage(dnsMessage{
		Questions: []dnsQuestion{{
			Name:        "_goshare._tcp.local",
			Type:        typePTR,
			Class:       classIN,
			UnicastResp: true,
		}},
	})
	if err != nil {
		t.Fatalf("encode query: %v", err)
	}

	// Send 3 rapid QU=1 queries at t=0: off-link public IP, privileged LAN port, valid LAN peer.
	mockConn.in <- mockInboundPkt{data: quQuery, src: &net.UDPAddr{IP: net.IPv4(8, 8, 8, 8), Port: 5353}}
	mockConn.in <- mockInboundPkt{data: quQuery, src: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 53}}
	mockConn.in <- mockInboundPkt{data: quQuery, src: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 50), Port: 54321}}

	deadline := time.Now().Add(time.Second)
	for len(mockConn.sentAddrs()) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(30 * time.Millisecond)

	addrs := mockConn.sentAddrs()
	mcastCount := 0
	lanUnicastCount := 0
	for _, a := range addrs {
		switch a {
		case target.String():
			mcastCount++
		case "192.168.1.50:54321":
			lanUnicastCount++
		case "8.8.8.8:5353", "192.168.1.50:53":
			t.Fatalf("forbidden QU=1 unicast reply sent to %s (all=%v)", a, addrs)
		}
	}
	if mcastCount != 1 {
		t.Fatalf("expected 1 Hz throttle to emit exactly 1 multicast reply for 3 rapid queries, got %d (all=%v)", mcastCount, addrs)
	}
	if lanUnicastCount != 1 {
		t.Fatalf("expected 1 valid LAN unicast reply, got %d (all=%v)", lanUnicastCount, addrs)
	}

	// Advance mock clock by 1.1s -> next query emits a 2nd multicast reply.
	clockMu.Lock()
	curTime = curTime.Add(1100 * time.Millisecond)
	clockMu.Unlock()
	mockConn.in <- mockInboundPkt{data: quQuery, src: &net.UDPAddr{IP: net.IPv4(192, 168, 1, 51), Port: 5353}}

	deadline = time.Now().Add(time.Second)
	for len(mockConn.sentAddrs()) < 4 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	mcastCount = 0
	for _, a := range mockConn.sentAddrs() {
		if a == target.String() {
			mcastCount++
		}
	}
	if mcastCount != 2 {
		t.Fatalf("expected 2nd multicast reply after 1s throttle window elapsed, got %d (all=%v)", mcastCount, mockConn.sentAddrs())
	}
}

func TestResponderPassivePeerEventsOnlineGoodbyeAndSelfFilter(t *testing.T) {
	mockConn := newMockMDNSPacketConn()
	target := &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

	eventsCh := make(chan PeerEvent, 16)
	resp, err := newResponder(ServiceConfig{
		InstanceName: "Local-Node",
		ServiceType:  DefaultServiceType,
		Hostname:     "goshare-local",
		Port:         8443,
		IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.10")},
		TXT:          map[string]string{"node_id": "self-node-1", "tls": "true"},
		TTL:          120,
		OnPeerEvent: func(ev PeerEvent) {
			eventsCh <- ev
		},
	}, mockConn, target)
	if err != nil {
		t.Fatalf("newResponder: %v", err)
	}
	resp.startupAnnounceDelays = nil

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := resp.Start(ctx); err != nil {
		t.Fatalf("Start: %v", err)
	}
	defer resp.Close()

	// Helper to build a raw unsolicited mDNS announcement/goodbye for a peer.
	buildPeerPacket := func(inst, host string, port uint16, ip netip.Addr, txt map[string]string, ttl uint32) []byte {
		ptrData, _ := encodeDNSName(inst + "._goshare._tcp.local")
		srvData, _ := encodeSRVRData(0, 0, port, host)
		txtData := encodeTXTRData(txt)
		rt, addrData := encodeAddrRData(ip)
		wire, err := encodeDNSMessage(dnsMessage{
			Flags: flagResponseAA,
			Answers: []dnsRecord{
				{Name: "_goshare._tcp.local", Type: typePTR, Class: classIN, TTL: ttl, RData: ptrData},
				{Name: inst + "._goshare._tcp.local", Type: typeSRV, Class: classIN, TTL: ttl, RData: srvData},
				{Name: inst + "._goshare._tcp.local", Type: typeTXT, Class: classIN, TTL: ttl, RData: txtData},
				{Name: host, Type: rt, Class: classIN, TTL: ttl, RData: addrData},
			},
		})
		if err != nil {
			t.Fatalf("encodeDNSMessage: %v", err)
		}
		return wire
	}

	src := &net.UDPAddr{IP: net.IPv4(192, 168, 1, 22), Port: 5353}

	// 1. Self announcement must be filtered out.
	mockConn.in <- mockInboundPkt{
		data: buildPeerPacket("Local-Node", "goshare-local.local", 8443, netip.MustParseAddr("192.168.1.10"), map[string]string{"node_id": "self-node-1"}, 120),
		src:  src,
	}

	// 2. Remote peer unsolicited startup announcement (TTL=120) -> Online=true.
	mockConn.in <- mockInboundPkt{
		data: buildPeerPacket("Studio-Mac", "goshare-studio.local", 8443, netip.MustParseAddr("192.168.1.22"), map[string]string{"node_id": "remote-mac-1", "node_name": "Studio Mac", "tls": "true"}, 120),
		src:  src,
	}

	select {
	case ev := <-eventsCh:
		if !ev.Online || ev.Peer.TXT["node_id"] != "remote-mac-1" || ev.Peer.Port != 8443 || len(ev.Peer.Addrs) != 1 || ev.Peer.Addrs[0].String() != "192.168.1.22" {
			t.Fatalf("unexpected passive online event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for passive online PeerEvent")
	}

	// 3. Remote peer RFC 6762 goodbye (TTL=0) -> Online=false.
	mockConn.in <- mockInboundPkt{
		data: buildPeerPacket("Studio-Mac", "goshare-studio.local", 8443, netip.MustParseAddr("192.168.1.22"), map[string]string{"node_id": "remote-mac-1"}, 0),
		src:  src,
	}

	select {
	case ev := <-eventsCh:
		if ev.Online || ev.Peer.TXT["node_id"] != "remote-mac-1" {
			t.Fatalf("unexpected passive goodbye event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for passive goodbye PeerEvent")
	}

	// 4. SetOnPeerEvent replaces callback dynamically.
	var replaced atomic.Bool
	resp.SetOnPeerEvent(func(ev PeerEvent) {
		if ev.Online && ev.Peer.TXT["node_id"] == "remote-mac-2" {
			replaced.Store(true)
		}
	})
	mockConn.in <- mockInboundPkt{
		data: buildPeerPacket("Mini-Mac", "goshare-mini.local", 8443, netip.MustParseAddr("192.168.1.23"), map[string]string{"node_id": "remote-mac-2"}, 120),
		src:  src,
	}
	deadline := time.Now().Add(time.Second)
	for !replaced.Load() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !replaced.Load() {
		t.Fatal("expected dynamically registered SetOnPeerEvent callback to fire")
	}
}
