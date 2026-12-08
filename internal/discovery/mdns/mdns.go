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

	"go-share/internal/lan"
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
	mu           sync.RWMutex
	cfg          ServiceConfig
	serviceFQDN  string // _goshare._tcp.local
	instanceFQDN string // Go-Share._goshare._tcp.local
	hostFQDN     string // goshare.local
	ips          []netip.Addr

	conn       net.PacketConn   // optional injected conn for deterministic unit tests
	conns      []net.PacketConn // active per-interface multicast sockets
	target     net.Addr
	started    bool
	closed     bool
	parentCtx  context.Context
	cancel     context.CancelFunc
	loopCancel context.CancelFunc
	rebindMu   sync.Mutex
	wg         sync.WaitGroup
	closeOnce  sync.Once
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

// Start binds mDNS UDP multicast sockets across all active LAN/Wi-Fi interfaces (unless a
// custom PacketConn was injected), emits an unsolicited startup announcement, and serves
// incoming mDNS queries until ctx or Close.
func (r *responder) Start(ctx context.Context) error {
	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	var sockets []net.PacketConn
	if r.conn != nil {
		sockets = []net.PacketConn{r.conn}
	} else {
		sockets = openMulticastSockets(r.ips)
		if len(sockets) == 0 {
			c, err := net.ListenMulticastUDP("udp4", nil, mdnsIPv4Addr)
			if err != nil {
				r.mu.Unlock()
				return fmt.Errorf("bind mDNS multicast %s: %w", mdnsIPv4Addr, err)
			}
			sockets = []net.PacketConn{c}
		}
	}
	r.conns = sockets
	runCtx, cancel := context.WithCancel(ctx)
	loopCtx, loopCancel := context.WithCancel(runCtx)
	r.parentCtx = runCtx
	r.cancel = cancel
	r.loopCancel = loopCancel
	r.started = true
	r.mu.Unlock()

	// Unsolicited startup announcement (RFC 6762 §8.3)
	_ = r.announce(r.cfg.TTL)

	for _, c := range sockets {
		r.wg.Add(1)
		go func(conn net.PacketConn) {
			defer r.wg.Done()
			r.serveLoop(loopCtx, conn)
		}(c)
	}
	return nil
}

// UpdateIPs refreshes the advertised LAN addresses and—for real UDP multicast listeners—re-binds
// per-interface 224.0.0.251:5353 multicast sockets so IGMP memberships dropped during OS sleep/wake
// or Wi-Fi roaming heal automatically.
func (r *responder) UpdateIPs(ips []netip.Addr) {
	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	cleanIPs := dedupeAddrs(ips)
	r.mu.Lock()
	r.ips = cleanIPs
	started := r.started && !r.closed
	injected := r.conn != nil
	oldLoopCancel := r.loopCancel
	var oldConns []net.PacketConn
	if started && !injected {
		oldConns = r.conns
		r.conns = nil
		r.loopCancel = nil
	}
	parentCtx := r.parentCtx
	r.mu.Unlock()

	if !started {
		return
	}
	if injected {
		_ = r.announce(r.cfg.TTL)
		return
	}

	if oldLoopCancel != nil {
		oldLoopCancel()
	}
	for _, c := range oldConns {
		_ = c.Close()
	}

	sockets := openMulticastSockets(cleanIPs)
	if len(sockets) == 0 {
		if c, err := net.ListenMulticastUDP("udp4", nil, mdnsIPv4Addr); err == nil {
			sockets = []net.PacketConn{c}
		}
	}
	if len(sockets) == 0 {
		return
	}

	r.mu.Lock()
	if r.closed || parentCtx == nil || parentCtx.Err() != nil {
		r.mu.Unlock()
		for _, c := range sockets {
			_ = c.Close()
		}
		return
	}
	loopCtx, loopCancel := context.WithCancel(parentCtx)
	r.conns = sockets
	r.loopCancel = loopCancel
	for _, c := range sockets {
		r.wg.Add(1)
		go func(conn net.PacketConn) {
			defer r.wg.Done()
			r.serveLoop(loopCtx, conn)
		}(c)
	}
	r.mu.Unlock()

	_ = r.announce(r.cfg.TTL)
}

func (r *responder) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		started := r.started
		cancel := r.cancel
		loopCancel := r.loopCancel
		conns := append([]net.PacketConn(nil), r.conns...)
		r.mu.Unlock()

		// Emit RFC 6762 §10.1 goodbye packet (TTL=0) before closing sockets.
		if started && len(conns) > 0 {
			_ = r.announce(0)
		}
		if loopCancel != nil {
			loopCancel()
		}
		if cancel != nil {
			cancel()
		}
		for _, c := range conns {
			if err := c.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}
		r.wg.Wait()
	})
	return closeErr
}

func (r *responder) serveLoop(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, 4096)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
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
		_, _ = conn.WriteTo(wire, dst)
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
	conns := append([]net.PacketConn(nil), r.conns...)
	target := r.target
	r.mu.RUnlock()
	if len(conns) == 0 || target == nil {
		return nil
	}
	var lastErr error
	for _, c := range conns {
		if _, err := c.WriteTo(wire, target); err != nil {
			lastErr = err
		}
	}
	return lastErr
}

// openMulticastSockets joins 224.0.0.251:5353 on every active non-virtual IPv4 LAN/VPN interface
// and pins IP_MULTICAST_IF + IP_MULTICAST_LOOP so multi-homed Windows/Linux hosts (e.g. WSL + Wi-Fi)
// answer mDNS queries reliably on the physical LAN as well as locally.
func openMulticastSockets(preferredIPs []netip.Addr) []net.PacketConn {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	prefSet := make(map[netip.Addr]struct{}, len(preferredIPs))
	for _, ip := range preferredIPs {
		prefSet[ip.Unmap()] = struct{}{}
	}

	var sockets []net.PacketConn
	for i := range ifaces {
		iface := ifaces[i]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagMulticast == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		var chosenIP netip.Addr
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
			if !addr.Is4() || addr.IsLoopback() || addr.IsLinkLocalUnicast() {
				continue
			}
			cls := lan.ClassifyInterface(iface.Name, addr)
			if _, inPref := prefSet[addr]; inPref || cls == lan.ClassLAN || cls == lan.ClassVPN {
				chosenIP = addr
				break
			}
		}
		if !chosenIP.IsValid() {
			continue
		}
		c, err := net.ListenMulticastUDP("udp4", &iface, mdnsIPv4Addr)
		if err != nil {
			continue
		}
		configureMulticastSocket(c, chosenIP)
		sockets = append(sockets, c)
	}
	return sockets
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

// Browse queries all active LAN/VPN interfaces for active mDNS services (default _goshare._tcp)
// until timeout or ctx cancel, deduplicating peers discovered across interfaces.
func Browse(ctx context.Context, serviceType string, timeout time.Duration) ([]DiscoveredPeer, error) {
	lanIPs := discoverBrowseIPv4Addrs()
	if len(lanIPs) == 0 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, fmt.Errorf("open mDNS browse socket: %w", err)
		}
		defer conn.Close()
		return browseWithConn(ctx, conn, mdnsIPv4Addr, serviceType, timeout)
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		merged  = make(map[string]DiscoveredPeer)
		firstEr error
	)
	for _, ip := range lanIPs {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 0})
		if err != nil {
			if firstEr == nil {
				firstEr = err
			}
			continue
		}
		wg.Add(1)
		go func(c *net.UDPConn) {
			defer wg.Done()
			defer c.Close()
			found, err := browseWithConn(ctx, c, mdnsIPv4Addr, serviceType, timeout)
			mu.Lock()
			defer mu.Unlock()
			if err != nil && firstEr == nil {
				firstEr = err
			}
			for _, p := range found {
				key := strings.ToLower(p.InstanceName + "|" + p.Hostname)
				if prev, exists := merged[key]; !exists || len(p.Addrs) > len(prev.Addrs) {
					merged[key] = p
				}
			}
		}(conn)
	}
	wg.Wait()
	if len(merged) == 0 && firstEr != nil {
		return nil, firstEr
	}
	out := make([]DiscoveredPeer, 0, len(merged))
	for _, p := range merged {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].InstanceName != out[j].InstanceName {
			return out[i].InstanceName < out[j].InstanceName
		}
		return out[i].Hostname < out[j].Hostname
	})
	return out, nil
}

func discoverBrowseIPv4Addrs() []net.IP {
	eps, err := lan.DiscoverEndpoints()
	if err != nil {
		return nil
	}
	var out []net.IP
	for _, ep := range eps {
		if ep.Addr.Is4() && (ep.Class == lan.ClassLAN || ep.Class == lan.ClassVPN) {
			b := ep.Addr.As4()
			out = append(out, net.IPv4(b[0], b[1], b[2], b[3]))
		}
	}
	return out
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
