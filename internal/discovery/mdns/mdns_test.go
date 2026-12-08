package mdns

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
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

	// Close MUST emit RFC 6762 goodbye packet with TTL=0
	if err := resp.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	_ = sinkConn.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err = sinkConn.ReadFrom(buf)
	if err != nil {
		t.Fatalf("expected TTL=0 goodbye packet on Close: %v", err)
	}
	bye, err := decodeDNSMessage(buf[:n])
	if err != nil || len(bye.Answers) == 0 {
		t.Fatalf("failed to decode goodbye packet: %v", err)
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
