package mdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	DefaultServiceType = "_goshare._tcp"
	DefaultHostname    = "goshare"
	DefaultTTL         = uint32(120)
	dnsSDMetaService   = "_services._dns-sd._udp.local"
)

var mdnsIPv4Addr = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}

// ServiceConfig defines the DNS-SD service record published on the local network.
type ServiceConfig struct {
	InstanceName string            // e.g. "Go-Share"
	ServiceType  string            // default "_goshare._tcp"
	Hostname     string            // e.g. "goshare" -> advertises goshare.local
	Port         uint16
	IPs          []netip.Addr      // LAN IPv4/IPv6 addresses
	TXT          map[string]string // e.g. version=0.1.0, tls=false, api=/api/v1
	TTL          uint32            // default 120 seconds
	Logger       *slog.Logger
}

// DiscoveredPeer represents a go-share node discovered on the LAN via mDNS/DNS-SD.
type DiscoveredPeer struct {
	InstanceName string            `json:"instance_name"`
	Hostname     string            `json:"hostname"`
	Addrs        []netip.Addr      `json:"addrs"`
	Port         uint16            `json:"port"`
	TXT          map[string]string `json:"txt"`
}

// URL returns the primary HTTP(S) base URL for a discovered peer.
func (p DiscoveredPeer) URL() string {
	scheme := "http"
	if strings.EqualFold(p.TXT["tls"], "true") {
		scheme = "https"
	}
	host := p.Hostname
	if host == "" && len(p.Addrs) > 0 {
		host = p.Addrs[0].String()
	}
	if host == "" {
		return ""
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, fmt.Sprintf("%d", p.Port)))
}

// Advertiser responds to mDNS queries and announces service availability on the LAN.
type Advertiser interface {
	Start(ctx context.Context) error
	UpdateIPs(ips []netip.Addr)
	Close() error
}

type responder struct {
	mu          sync.RWMutex
	cfg         ServiceConfig
	serviceFQDN string // _goshare._tcp.local
	instanceFQDN string // Go-Share._goshare._tcp.local
	hostFQDN    string // goshare.local
	ips         []netip.Addr

	conn      net.PacketConn
	target    net.Addr
	started   bool
	closed    bool
	cancel    context.CancelFunc
	doneCh    chan struct{}
	closeOnce sync.Once
}

// NewAdvertiser validates cfg and constructs an RFC 6762/6763 mDNS responder.
func NewAdvertiser(cfg ServiceConfig) (Advertiser, error) {
	return newResponder(cfg, nil, mdnsIPv4Addr)
}

func newResponder(cfg ServiceConfig, conn net.PacketConn, target net.Addr) (*responder, error) {
	if cfg.Port == 0 {
		return nil, errors.New("mdns service port must be non-zero")
	}
	if strings.TrimSpace(cfg.ServiceType) == "" {
		cfg.ServiceType = DefaultServiceType
	}
	if strings.TrimSpace(cfg.InstanceName) == "" {
		cfg.InstanceName = "Go-Share"
	}
	if strings.TrimSpace(cfg.Hostname) == "" {
		cfg.Hostname = DefaultHostname
	}
	if cfg.TTL == 0 {
		cfg.TTL = DefaultTTL
	}

	svc := strings.TrimSuffix(strings.TrimSpace(cfg.ServiceType), ".")
	if !strings.HasSuffix(strings.ToLower(svc), ".local") {
		svc += ".local"
	}
	host := strings.TrimSuffix(strings.TrimSpace(cfg.Hostname), ".")
	if !strings.HasSuffix(strings.ToLower(host), ".local") {
		host += ".local"
	}
	inst := sanitizeInstanceLabel(cfg.InstanceName) + "." + svc

	txtCopy := make(map[string]string, len(cfg.TXT))
	for k, v := range cfg.TXT {
		txtCopy[k] = v
	}
	cfg.TXT = txtCopy

	ips := dedupeAddrs(cfg.IPs)
	return &responder{
		cfg:          cfg,
		serviceFQDN:  svc,
		instanceFQDN: inst,
		hostFQDN:     host,
		ips:          ips,
		conn:         conn,
		target:       target,
	}, nil
}

func sanitizeInstanceLabel(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, ".", "-")
	if len(s) > 63 {
		s = s[:63]
	}
	if s == "" {
		return "Go-Share"
	}
	return s
}

func dedupeAddrs(in []netip.Addr) []netip.Addr {
	seen := make(map[netip.Addr]struct{}, len(in))
	out := make([]netip.Addr, 0, len(in))
	for _, a := range in {
		a = a.Unmap()
		if !a.IsValid() || a.IsLoopback() || a.IsUnspecified() {
			continue
		}
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

// Start binds the mDNS UDP multicast socket (unless a custom PacketConn was injected),
// emits an unsolicited startup announcement, and serves incoming mDNS queries until ctx or Close.
func (r *responder) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	if r.conn == nil {
		c, err := net.ListenMulticastUDP("udp4", nil, mdnsIPv4Addr)
		if err != nil {
			r.mu.Unlock()
			return fmt.Errorf("bind mDNS multicast %s: %w", mdnsIPv4Addr, err)
		}
		r.conn = c
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.cancel = cancel
	r.doneCh = make(chan struct{})
	r.started = true
	r.mu.Unlock()

	// Unsolicited startup announcement (RFC 6762 §8.3)
	_ = r.announce(r.cfg.TTL)

	go r.serveLoop(runCtx)
	return nil
}

func (r *responder) UpdateIPs(ips []netip.Addr) {
	r.mu.Lock()
	r.ips = dedupeAddrs(ips)
	started := r.started && !r.closed
	r.mu.Unlock()

	if started {
		_ = r.announce(r.cfg.TTL)
	}
}

func (r *responder) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		started := r.started
		cancel := r.cancel
		done := r.doneCh
		conn := r.conn
		r.mu.Unlock()

		// Emit RFC 6762 §10.1 goodbye packet (TTL=0) before closing socket.
		if started && conn != nil {
			_ = r.announce(0)
		}
		if cancel != nil {
			cancel()
		}
		if conn != nil {
			closeErr = conn.Close()
		}
		if done != nil {
			<-done
		}
	})
	return closeErr
}

func (r *responder) serveLoop(ctx context.Context) {
	defer close(r.doneCh)
	buf := make([]byte, 4096)

	for {
		_ = r.conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, src, err := r.conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			r.mu.RLock()
			closed := r.closed
			r.mu.RUnlock()
			if closed {
				return
			}
			continue
		}

		msg, err := decodeDNSMessage(buf[:n])
		if err != nil || msg.IsResponse() || len(msg.Questions) == 0 {
			continue
		}

		resp, unicast, ok := r.buildQueryResponse(msg.Questions)
		if !ok {
			continue
		}
		wire, err := encodeDNSMessage(resp)
		if err != nil {
			continue
		}
		dst := r.target
		if unicast && src != nil {
			dst = src
		}
		_, _ = r.conn.WriteTo(wire, dst)
	}
}

func (r *responder) announce(ttl uint32) error {
	msg, err := r.buildFullAnnouncement(ttl)
	if err != nil {
		return err
	}
	wire, err := encodeDNSMessage(msg)
	if err != nil {
		return err
	}
	r.mu.RLock()
	conn := r.conn
	target := r.target
	r.mu.RUnlock()
	if conn == nil || target == nil {
		return nil
	}
	_, err = conn.WriteTo(wire, target)
	return err
}

func (r *responder) buildFullAnnouncement(ttl uint32) (dnsMessage, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()

	ptrSvc, err := encodeDNSName(r.serviceFQDN)
	if err != nil {
		return dnsMessage{}, err
	}
	ptrInst, err := encodeDNSName(r.instanceFQDN)
	if err != nil {
		return dnsMessage{}, err
	}
	srvData, err := encodeSRVRData(0, 0, r.cfg.Port, r.hostFQDN)
	if err != nil {
		return dnsMessage{}, err
	}
	txtData := encodeTXTRData(r.cfg.TXT)

	answers := []dnsRecord{
		{Name: dnsSDMetaService, Type: typePTR, Class: classIN, TTL: ttl, RData: ptrSvc},
		{Name: r.serviceFQDN, Type: typePTR, Class: classIN, TTL: ttl, RData: ptrInst},
		{Name: r.instanceFQDN, Type: typeSRV, Class: classIN, CacheFlush: true, TTL: ttl, RData: srvData},
		{Name: r.instanceFQDN, Type: typeTXT, Class: classIN, CacheFlush: true, TTL: ttl, RData: txtData},
	}
	for _, ip := range r.ips {
		rt, rd := encodeAddrRData(ip)
		answers = append(answers, dnsRecord{
			Name:       r.hostFQDN,
			Type:       rt,
			Class:      classIN,
			CacheFlush: true,
			TTL:        ttl,
			RData:      rd,
		})
	}
	return dnsMessage{
		ID:      0,
		Flags:   flagResponseAA,
		Answers: answers,
	}, nil
}

func (r *responder) buildQueryResponse(questions []dnsQuestion) (dnsMessage, bool, bool) {
	r.mu.RLock()
	svcNorm := normalizeDNSName(r.serviceFQDN)
	instNorm := normalizeDNSName(r.instanceFQDN)
	hostNorm := normalizeDNSName(r.hostFQDN)
	metaNorm := normalizeDNSName(dnsSDMetaService)
	ttl := r.cfg.TTL
	r.mu.RUnlock()

	matched := false
	unicast := false
	for _, q := range questions {
		qName := normalizeDNSName(q.Name)
		switch qName {
		case metaNorm:
			if q.Type == typePTR || q.Type == typeANY {
				matched = true
			}
		case svcNorm:
			if q.Type == typePTR || q.Type == typeANY {
				matched = true
			}
		case instNorm:
			if q.Type == typeSRV || q.Type == typeTXT || q.Type == typeANY {
				matched = true
			}
		case hostNorm:
			if q.Type == typeA || q.Type == typeAAAA || q.Type == typeANY {
				matched = true
			}
		}
		if q.UnicastResp {
			unicast = true
		}
	}
	if !matched {
		return dnsMessage{}, false, false
	}
	msg, err := r.buildFullAnnouncement(ttl)
	if err != nil {
		return dnsMessage{}, false, false
	}
	return msg, unicast, true
}

// Browse queries the LAN for active mDNS services (default _goshare._tcp) until timeout or ctx cancel.
func Browse(ctx context.Context, serviceType string, timeout time.Duration) ([]DiscoveredPeer, error) {
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
	if err != nil {
		return nil, fmt.Errorf("open mDNS browse socket: %w", err)
	}
	defer conn.Close()
	return browseWithConn(ctx, conn, mdnsIPv4Addr, serviceType, timeout)
}

func browseWithConn(ctx context.Context, conn net.PacketConn, target net.Addr, serviceType string, timeout time.Duration) ([]DiscoveredPeer, error) {
	if strings.TrimSpace(serviceType) == "" {
		serviceType = DefaultServiceType
	}
	svc := strings.TrimSuffix(strings.TrimSpace(serviceType), ".")
	if !strings.HasSuffix(strings.ToLower(svc), ".local") {
		svc += ".local"
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}

	query := dnsMessage{
		ID: 0,
		Questions: []dnsQuestion{{
			Name:        svc,
			Type:        typePTR,
			Class:       classIN,
			UnicastResp: true, // Request unicast reply so non-root ephemeral socket receives answers directly
		}},
	}
	wire, err := encodeDNSMessage(query)
	if err != nil {
		return nil, err
	}
	if _, err := conn.WriteTo(wire, target); err != nil {
		return nil, fmt.Errorf("send mDNS browse query: %w", err)
	}

	deadline := time.Now().Add(timeout)
	svcNorm := normalizeDNSName(svc)

	peers := make(map[string]*DiscoveredPeer)
	hostAddrs := make(map[string][]netip.Addr)
	buf := make([]byte, 4096)

	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			break
		}
		remaining := time.Until(deadline)
		if remaining > 200*time.Millisecond {
			remaining = 200 * time.Millisecond
		}
		_ = conn.SetReadDeadline(time.Now().Add(remaining))
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			break
		}

		msg, err := decodeDNSMessage(buf[:n])
		if err != nil || !msg.IsResponse() {
			continue
		}

		allRecs := append(append([]dnsRecord(nil), msg.Answers...), msg.Additional...)
		for _, rec := range allRecs {
			if rec.TTL == 0 {
				continue
			}
			recName := normalizeDNSName(rec.Name)
			switch rec.Type {
			case typePTR:
				if recName == svcNorm {
					inst, _, err := decodeDNSName(rec.RData, 0)
					if err == nil && inst != "" {
						key := normalizeDNSName(inst)
						if _, ok := peers[key]; !ok {
							peers[key] = &DiscoveredPeer{
								InstanceName: strings.TrimSuffix(inst, "."+svc),
								TXT:          make(map[string]string),
							}
						}
					}
				}
			case typeSRV:
				if strings.HasSuffix(recName, "."+svcNorm) {
					port, host, err := decodeSRVRData(rec.RData)
					if err == nil {
						p := peers[recName]
						if p == nil {
							p = &DiscoveredPeer{
								InstanceName: strings.TrimSuffix(rec.Name, "."+svc),
								TXT:          make(map[string]string),
							}
							peers[recName] = p
						}
						p.Port = port
						p.Hostname = strings.TrimSuffix(host, ".")
					}
				}
			case typeTXT:
				if strings.HasSuffix(recName, "."+svcNorm) {
					p := peers[recName]
					if p == nil {
						p = &DiscoveredPeer{
							InstanceName: strings.TrimSuffix(rec.Name, "."+svc),
							TXT:          make(map[string]string),
						}
						peers[recName] = p
					}
					for k, v := range decodeTXTRData(rec.RData) {
						p.TXT[k] = v
					}
				}
			case typeA:
				if len(rec.RData) == 4 {
					var a4 [4]byte
					copy(a4[:], rec.RData)
					hostAddrs[recName] = appendUniqueAddr(hostAddrs[recName], netip.AddrFrom4(a4))
				}
			case typeAAAA:
				if len(rec.RData) == 16 {
					var a16 [16]byte
					copy(a16[:], rec.RData)
					hostAddrs[recName] = appendUniqueAddr(hostAddrs[recName], netip.AddrFrom16(a16))
				}
			}
		}
	}

	out := make([]DiscoveredPeer, 0, len(peers))
	for _, p := range peers {
		if p.Port == 0 {
			continue
		}
		if addrs, ok := hostAddrs[normalizeDNSName(p.Hostname)]; ok {
			p.Addrs = addrs
		}
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].InstanceName < out[j].InstanceName
	})
	return out, nil
}

func appendUniqueAddr(list []netip.Addr, a netip.Addr) []netip.Addr {
	for _, existing := range list {
		if existing == a {
			return list
		}
	}
	return append(list, a)
}
