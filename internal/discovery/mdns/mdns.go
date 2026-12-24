package mdns

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"go-share/internal/lan"
)

const (
	DefaultServiceType = "_goshare._tcp"
	DefaultHostname    = "goshare"
	DefaultTTL         = uint32(120)
	dnsSDMetaService   = "_services._dns-sd._udp.local"

	sendWarnMinInterval       = 30 * time.Second
	defaultMulticastReplyRate = 1 * time.Second
)

var (
	mdnsIPv4Addr          = &net.UDPAddr{IP: net.IPv4(224, 0, 0, 251), Port: 5353}
	errBonjourUnsupported = errors.New("native Bonjour dns-sd registration is only supported on darwin")
)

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
	OnPeerEvent  func(PeerEvent) // optional passive callback for unsolicited peer announcements/goodbyes
}

// PeerEvent reports a passively observed unsolicited mDNS announcement (Online=true)
// or RFC 6762 TTL=0 goodbye packet (Online=false) for a peer on the local network.
type PeerEvent struct {
	Online bool           `json:"online"`
	Peer   DiscoveredPeer `json:"peer"`
}

// DiscoveryStatus reports the live state of mDNS/Bonjour service advertisement.
type DiscoveryStatus struct {
	MDNSActive bool   `json:"mdns_active"`
	Backend    string `json:"backend"` // "bonjour", "multicast", or "off"
	Hostname   string `json:"hostname"`
	Interface  string `json:"interface,omitempty"`
	IP         string `json:"ip,omitempty"`
	LastError  string `json:"last_error,omitempty"`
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
	SetOnPeerEvent(fn func(PeerEvent))
	Status() DiscoveryStatus
	Close() error
}

type bonjourHandle interface {
	Close() error
}

type boundSocket struct {
	conn      net.PacketConn
	ifaceName string
	ip        netip.Addr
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
	backend    string // "off", "bonjour", "multicast"
	mdnsActive bool
	ifaceName  string
	primaryIP  string
	lastError  string
	lastWarnAt time.Time

	bonjour                bonjourHandle
	bonjourStarter         func(ctx context.Context, cfg ServiceConfig, onExit func(error)) (bonjourHandle, error)
	socketOpener           func(preferredIPs []netip.Addr) []boundSocket
	fallbackMulticastDial  func() (*net.UDPConn, error)
	allowUnicastSource     func(src net.Addr) bool
	onPeerEvent            func(PeerEvent)
	multicastReplyInterval time.Duration
	now                    func() time.Time
	startupAnnounceDelays  []time.Duration

	parentCtx      context.Context
	cancel         context.CancelFunc
	loopCancel     context.CancelFunc
	announceCancel context.CancelFunc
	rebindMu       sync.Mutex
	wg             sync.WaitGroup
	announceWg     sync.WaitGroup
	closeOnce      sync.Once
}

// NewAdvertiser validates cfg and constructs an RFC 6762/6763 mDNS responder
// (preferring native Bonjour /usr/bin/dns-sd registration on macOS with automatic
// fallback to the pure-Go multicast responder).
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
	ifaceName, primaryIP := primaryInterfaceAndIP(ips)
	return &responder{
		cfg:                   cfg,
		serviceFQDN:           svc,
		instanceFQDN:          inst,
		hostFQDN:              host,
		ips:                   ips,
		conn:                  conn,
		target:                target,
		backend:               "off",
		ifaceName:             ifaceName,
		primaryIP:             primaryIP,
		bonjourStarter:         startPlatformBonjour,
		socketOpener:           openMulticastSockets,
		fallbackMulticastDial:  defaultListenMulticastUDP,
		allowUnicastSource:     isAllowedMDNSUnicastSource,
		onPeerEvent:            cfg.OnPeerEvent,
		multicastReplyInterval: defaultMulticastReplyRate,
		now:                    time.Now,
		startupAnnounceDelays:  []time.Duration{1 * time.Second, 2 * time.Second},
	}, nil
}

func defaultListenMulticastUDP() (*net.UDPConn, error) {
	return net.ListenMulticastUDP("udp4", nil, mdnsIPv4Addr)
}

func stripASCIIControls(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func sanitizeInstanceLabel(s string) string {
	s = stripASCIIControls(s)
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, ".", "-")
	s = strings.TrimLeft(s, "-")
	s = truncateUTF8(s, 63)
	s = strings.TrimSpace(s)
	s = strings.TrimLeft(s, "-")
	if s == "" {
		return "Go-Share"
	}
	return s
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes && utf8.ValidString(s) {
		return s
	}
	var b strings.Builder
	b.Grow(min(len(s), maxBytes))
	for _, r := range s {
		if r == utf8.RuneError {
			continue
		}
		rl := utf8.RuneLen(r)
		if rl <= 0 || b.Len()+rl > maxBytes {
			if rl > 0 && b.Len()+rl > maxBytes {
				break
			}
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func buildBonjourArgs(cfg ServiceConfig) []string {
	inst := sanitizeInstanceLabel(cfg.InstanceName)
	svc := strings.TrimLeft(strings.TrimSpace(stripASCIIControls(cfg.ServiceType)), "-")
	if svc == "" {
		svc = DefaultServiceType
	}
	svc = strings.TrimSuffix(svc, ".")
	if len(svc) >= len(".local") && strings.EqualFold(svc[len(svc)-len(".local"):], ".local") {
		svc = svc[:len(svc)-len(".local")]
	}
	args := []string{"-R", inst, svc, "local", strconv.Itoa(int(cfg.Port))}
	if len(cfg.TXT) > 0 {
		keys := make([]string, 0, len(cfg.TXT))
		for k := range cfg.TXT {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cleanKey := strings.TrimLeft(strings.TrimSpace(stripASCIIControls(k)), "-")
			if cleanKey == "" {
				continue
			}
			cleanVal := stripASCIIControls(cfg.TXT[k])
			entry := cleanKey + "=" + cleanVal
			if len(entry) > 255 {
				entry = truncateUTF8(entry, 255)
			}
			args = append(args, entry)
		}
	}
	return args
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

func sameIPSet(a, b []netip.Addr) bool {
	if len(a) != len(b) {
		return false
	}
	if len(a) == 0 {
		return true
	}
	sa := append([]netip.Addr(nil), a...)
	sb := append([]netip.Addr(nil), b...)
	slices.SortFunc(sa, func(x, y netip.Addr) int { return x.Compare(y) })
	slices.SortFunc(sb, func(x, y netip.Addr) int { return x.Compare(y) })
	for i := range sa {
		if sa[i] != sb[i] {
			return false
		}
	}
	return true
}

func firstIPv4(ips []netip.Addr) netip.Addr {
	for _, ip := range ips {
		ip = ip.Unmap()
		if ip.IsValid() && ip.Is4() {
			return ip
		}
	}
	return netip.Addr{}
}

func primaryInterfaceAndIP(ips []netip.Addr) (string, string) {
	if len(ips) == 0 {
		return "", ""
	}
	ip := firstIPv4(ips)
	if !ip.IsValid() {
		ip = ips[0].Unmap()
	}
	return lookupInterfaceForIP(ip), ip.String()
}

func lookupInterfaceForIP(target netip.Addr) string {
	if !target.IsValid() {
		return ""
	}
	target = target.Unmap()
	ifaces, err := net.Interfaces()
	if err != nil {
		return ""
	}
	for i := range ifaces {
		addrs, err := ifaces[i].Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			if addr.Unmap() == target {
				return ifaces[i].Name
			}
		}
	}
	return ""
}

// SetOnPeerEvent registers or replaces the passive callback invoked whenever an unsolicited
// mDNS announcement (TTL > 0) or goodbye (TTL == 0) for this service type arrives.
func (r *responder) SetOnPeerEvent(fn func(PeerEvent)) {
	r.mu.Lock()
	r.onPeerEvent = fn
	r.mu.Unlock()
}

// Status returns the live status of this mDNS/Bonjour advertiser.
func (r *responder) Status() DiscoveryStatus {
	r.mu.RLock()
	defer r.mu.RUnlock()
	backend := r.backend
	if backend == "" {
		backend = "off"
	}
	return DiscoveryStatus{
		MDNSActive: r.mdnsActive && r.started && !r.closed,
		Backend:    backend,
		Hostname:   r.hostFQDN,
		Interface:  r.ifaceName,
		IP:         r.primaryIP,
		LastError:  r.lastError,
	}
}

// Start registers the service via native Bonjour on macOS (falling back to pure-Go multicast
// when unavailable) or binds mDNS UDP multicast sockets across all active LAN/Wi-Fi interfaces,
// emits RFC 6762 §8.3 startup announcements, and serves incoming queries until ctx or Close.
func (r *responder) Start(ctx context.Context) error {
	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	r.mu.Lock()
	if r.started {
		r.mu.Unlock()
		return nil
	}
	if r.closed {
		r.mu.Unlock()
		return errors.New("mdns advertiser already closed")
	}
	runCtx, cancel := context.WithCancel(ctx)
	r.parentCtx = runCtx
	r.cancel = cancel
	r.started = true
	injected := r.conn != nil
	starter := r.bonjourStarter
	cfgCopy := r.cfg
	r.mu.Unlock()

	if !injected && starter != nil {
		h, err := starter(runCtx, cfgCopy, r.handleBonjourExit)
		if err == nil {
			r.mu.Lock()
			if r.closed {
				r.mu.Unlock()
				_ = h.Close()
				return nil
			}
			r.bonjour = h
			r.backend = "bonjour"
			r.mdnsActive = true
			r.lastError = ""
			if r.primaryIP == "" && len(r.ips) > 0 {
				r.ifaceName, r.primaryIP = primaryInterfaceAndIP(r.ips)
			}
			logger := r.cfg.Logger
			r.mu.Unlock()
			// Also run pure-Go multicast best-effort alongside Bonjour so goshare-<host>.local
			// A/AAAA queries are answered whenever UDP :5353 is permitted, while keeping
			// Backend="bonjour" and MDNSActive=true even if multicast sockets fail/block.
			if mErr := r.startMulticastLocked(runCtx); mErr != nil && logger != nil {
				logger.Debug("companion mDNS multicast responder unavailable alongside Bonjour", "error", mErr)
			}
			if logger != nil {
				logger.Info("advertising go-share via native macOS Bonjour (dns-sd)", "service", r.serviceFQDN, "port", r.cfg.Port)
			}
			return nil
		}
		if !errors.Is(err, errBonjourUnsupported) && cfgCopy.Logger != nil {
			cfgCopy.Logger.Warn("native Bonjour dns-sd unavailable; falling back to pure-Go mDNS multicast", "error", err)
		}
	}

	if err := r.startMulticastLocked(runCtx); err != nil {
		r.mu.Lock()
		r.started = false
		r.backend = "off"
		r.mdnsActive = false
		r.lastError = err.Error()
		r.mu.Unlock()
		cancel()
		return err
	}
	return nil
}

func (r *responder) startMulticastLocked(runCtx context.Context) error {
	r.mu.RLock()
	injectedConn := r.conn
	ips := append([]netip.Addr(nil), r.ips...)
	opener := r.socketOpener
	fallbackDial := r.fallbackMulticastDial
	r.mu.RUnlock()

	var bound []boundSocket
	if injectedConn != nil {
		ifaceName, _ := primaryInterfaceAndIP(ips)
		bound = []boundSocket{{conn: injectedConn, ifaceName: ifaceName, ip: firstIPv4(ips)}}
	} else {
		if opener != nil {
			bound = opener(ips)
		}
		if len(bound) == 0 && fallbackDial != nil {
			c, err := fallbackDial()
			if err != nil {
				return fmt.Errorf("bind mDNS multicast %s: %w", mdnsIPv4Addr, err)
			}
			primaryV4 := firstIPv4(ips)
			configureMulticastSocket(c, primaryV4)
			bound = []boundSocket{{conn: c, ifaceName: lookupInterfaceForIP(primaryV4), ip: primaryV4}}
		}
		if len(bound) == 0 {
			return fmt.Errorf("bind mDNS multicast %s: no multicast sockets available", mdnsIPv4Addr)
		}
	}

	conns := make([]net.PacketConn, 0, len(bound))
	var chosenIface, chosenIP string
	for _, b := range bound {
		conns = append(conns, b.conn)
		if chosenIP == "" && b.ip.IsValid() {
			chosenIP = b.ip.String()
		}
		if chosenIface == "" && b.ifaceName != "" {
			chosenIface = b.ifaceName
		}
	}
	if chosenIP == "" && len(ips) > 0 {
		chosenIface, chosenIP = primaryInterfaceAndIP(ips)
	}

	r.mu.Lock()
	if r.closed || runCtx.Err() != nil {
		r.mu.Unlock()
		if injectedConn == nil {
			for _, c := range conns {
				_ = c.Close()
			}
		}
		return nil
	}
	loopCtx, loopCancel := context.WithCancel(runCtx)
	announceCtx, announceCancel := context.WithCancel(loopCtx)
	r.conns = conns
	r.loopCancel = loopCancel
	r.announceCancel = announceCancel
	if r.bonjour == nil {
		r.backend = "multicast"
	}
	r.mdnsActive = true
	r.lastError = ""
	if chosenIface != "" {
		r.ifaceName = chosenIface
	}
	if chosenIP != "" {
		r.primaryIP = chosenIP
	}
	ttl := r.cfg.TTL
	delays := append([]time.Duration(nil), r.startupAnnounceDelays...)
	r.mu.Unlock()

	for _, c := range conns {
		r.wg.Add(1)
		go func(conn net.PacketConn) {
			defer r.wg.Done()
			r.serveLoop(loopCtx, conn)
		}(c)
	}

	// RFC 6762 §8.3: Emit immediate announcement (0s) plus follow-up announcements (1s, 3s).
	sentOK, annErr := r.announceWithStats(ttl)
	r.recordSendResult(sentOK, annErr, "startup_announce")

	if len(delays) > 0 {
		r.announceWg.Add(1)
		go func() {
			defer r.announceWg.Done()
			for _, d := range delays {
				timer := time.NewTimer(d)
				select {
				case <-announceCtx.Done():
					timer.Stop()
					return
				case <-timer.C:
				}
				ok, err := r.announceWithStats(ttl)
				r.recordSendResult(ok, err, "startup_announce")
			}
		}()
	}

	return nil
}

func (r *responder) handleBonjourExit(exitErr error) {
	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	r.mu.Lock()
	if r.closed || !r.started || r.backend != "bonjour" || r.parentCtx == nil || r.parentCtx.Err() != nil {
		r.mu.Unlock()
		return
	}
	parentCtx := r.parentCtx
	logger := r.cfg.Logger
	r.bonjour = nil
	alreadyHasMulticast := len(r.conns) > 0
	if alreadyHasMulticast {
		r.backend = "multicast"
		r.mdnsActive = true
	}
	ttl := r.cfg.TTL
	r.mu.Unlock()

	if logger != nil {
		logger.Warn("native Bonjour dns-sd exited unexpectedly; falling back to pure-Go mDNS multicast", "error", exitErr)
	}
	if alreadyHasMulticast {
		sentOK, err := r.announceWithStats(ttl)
		r.recordSendResult(sentOK, err, "bonjour_exit_announce")
		return
	}
	if err := r.startMulticastLocked(parentCtx); err != nil {
		r.mu.Lock()
		r.backend = "off"
		r.mdnsActive = false
		r.lastError = err.Error()
		r.mu.Unlock()
		if logger != nil {
			logger.Warn("mDNS multicast fallback failed after Bonjour exit", "error", err)
		}
	}
}

// UpdateIPs refreshes the advertised LAN addresses. When the sorted IP set has not changed,
// existing multicast sockets are preserved (avoiding periodic 45s teardown churn) and only a
// lightweight refresh announcement is emitted.
func (r *responder) UpdateIPs(ips []netip.Addr) {
	r.rebindMu.Lock()
	defer r.rebindMu.Unlock()

	cleanIPs := dedupeAddrs(ips)
	newIface, newIP := primaryInterfaceAndIP(cleanIPs)

	r.mu.Lock()
	unchanged := sameIPSet(r.ips, cleanIPs)
	r.ips = cleanIPs
	if newIP != "" {
		r.primaryIP = newIP
	}
	if newIface != "" {
		r.ifaceName = newIface
	}
	started := r.started && !r.closed
	backend := r.backend
	injected := r.conn != nil
	hasConns := len(r.conns) > 0
	ttl := r.cfg.TTL
	parentCtx := r.parentCtx
	r.mu.Unlock()

	if !started {
		return
	}
	// Native macOS Bonjour (mDNSResponder) tracks interface/IP changes automatically;
	// if companion multicast sockets are not active, there is nothing to rebind.
	if backend == "bonjour" && !hasConns {
		return
	}
	// Injected test socket or unchanged IP set with live sockets: skip close/re-bind churn.
	if injected || (unchanged && hasConns) {
		sentOK, err := r.announceWithStats(ttl)
		r.recordSendResult(sentOK, err, "update_ips_announce")
		return
	}

	r.stopStartupAnnouncements()

	r.mu.Lock()
	oldLoopCancel := r.loopCancel
	oldConns := r.conns
	r.conns = nil
	r.loopCancel = nil
	opener := r.socketOpener
	fallbackDial := r.fallbackMulticastDial
	r.mu.Unlock()

	if oldLoopCancel != nil {
		oldLoopCancel()
	}
	for _, c := range oldConns {
		_ = c.Close()
	}

	var bound []boundSocket
	if opener != nil {
		bound = opener(cleanIPs)
	}
	if len(bound) == 0 && fallbackDial != nil {
		if c, err := fallbackDial(); err == nil {
			primaryV4 := firstIPv4(cleanIPs)
			configureMulticastSocket(c, primaryV4)
			bound = []boundSocket{{conn: c, ifaceName: lookupInterfaceForIP(primaryV4), ip: primaryV4}}
		}
	}
	if len(bound) == 0 {
		r.mu.Lock()
		if r.bonjour == nil {
			r.mdnsActive = false
			r.lastError = "no multicast sockets available after IP update"
		}
		r.mu.Unlock()
		return
	}

	conns := make([]net.PacketConn, 0, len(bound))
	var chosenIface, chosenIP string
	for _, b := range bound {
		conns = append(conns, b.conn)
		if chosenIP == "" && b.ip.IsValid() {
			chosenIP = b.ip.String()
		}
		if chosenIface == "" && b.ifaceName != "" {
			chosenIface = b.ifaceName
		}
	}

	r.mu.Lock()
	if r.closed || parentCtx == nil || parentCtx.Err() != nil {
		r.mu.Unlock()
		for _, c := range conns {
			_ = c.Close()
		}
		return
	}
	loopCtx, loopCancel := context.WithCancel(parentCtx)
	r.conns = conns
	r.loopCancel = loopCancel
	if chosenIface != "" {
		r.ifaceName = chosenIface
	}
	if chosenIP != "" {
		r.primaryIP = chosenIP
	}
	for _, c := range conns {
		r.wg.Add(1)
		go func(conn net.PacketConn) {
			defer r.wg.Done()
			r.serveLoop(loopCtx, conn)
		}(c)
	}
	r.mu.Unlock()

	sentOK, err := r.announceWithStats(ttl)
	r.recordSendResult(sentOK, err, "update_ips_announce")
}

func (r *responder) stopStartupAnnouncements() {
	r.mu.Lock()
	cancel := r.announceCancel
	r.announceCancel = nil
	r.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	r.announceWg.Wait()
}

func (r *responder) Close() error {
	var closeErr error
	r.closeOnce.Do(func() {
		r.mu.Lock()
		r.closed = true
		started := r.started
		bonjour := r.bonjour
		r.bonjour = nil
		announceCancel := r.announceCancel
		r.announceCancel = nil
		loopCancel := r.loopCancel
		cancel := r.cancel
		conns := append([]net.PacketConn(nil), r.conns...)
		r.backend = "off"
		r.mdnsActive = false
		r.mu.Unlock()

		// Stop any pending RFC 6762 startup re-announcements before emitting TTL=0 goodbye.
		if announceCancel != nil {
			announceCancel()
		}
		r.announceWg.Wait()

		// Stopping /usr/bin/dns-sd triggers mDNSResponder to emit an RFC 6762 TTL=0 goodbye.
		if bonjour != nil {
			if err := bonjour.Close(); err != nil && closeErr == nil {
				closeErr = err
			}
		}

		// Emit RFC 6762 §10.1 goodbye packet (TTL=0) before closing multicast sockets.
		if started && len(conns) > 0 {
			_, _ = r.announceOnConns(conns, 0)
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

func formatLocalNetworkHint(goos string, err error) string {
	if err != nil && goos == "darwin" && isLocalNetworkPermissionErr(err) {
		return "macOS Local Network permission may be denied. Enable Go-Share / your terminal under System Settings -> Privacy & Security -> Local Network."
	}
	return ""
}

func (r *responder) recordSendResult(sentOK int, err error, op string) {
	var (
		shouldWarn bool
		logger     *slog.Logger
	)
	now := time.Now()
	r.mu.Lock()
	logger = r.cfg.Logger
	bonjourActive := r.bonjour != nil && r.started && !r.closed
	if err != nil {
		if !bonjourActive {
			r.lastError = err.Error()
			if sentOK == 0 {
				r.mdnsActive = false
			}
		}
		if r.lastWarnAt.IsZero() || now.Sub(r.lastWarnAt) >= sendWarnMinInterval {
			r.lastWarnAt = now
			shouldWarn = true
		}
	} else if sentOK > 0 {
		r.lastError = ""
		if r.started && !r.closed {
			r.mdnsActive = true
		}
	}
	r.mu.Unlock()

	if shouldWarn && logger != nil {
		if hint := formatLocalNetworkHint(runtime.GOOS, err); hint != "" {
			logger.Warn("mDNS packet send failed", "op", op, "error", err, "hint", hint)
		} else {
			logger.Warn("mDNS packet send failed", "op", op, "error", err)
		}
	}
}

func isAllowedMDNSUnicastSource(src net.Addr) bool {
	udpAddr, ok := src.(*net.UDPAddr)
	if !ok || udpAddr == nil || udpAddr.IP == nil {
		return false
	}
	if udpAddr.Port != 5353 && udpAddr.Port < 1024 {
		return false
	}
	srcIP, ok := netip.AddrFromSlice(udpAddr.IP)
	if !ok {
		return false
	}
	srcIP = srcIP.Unmap()
	if !srcIP.IsValid() || srcIP.IsLoopback() || srcIP.IsMulticast() || srcIP.IsUnspecified() {
		return false
	}
	return lan.ContainsAddr(lan.DefaultPrivateCIDRs(), srcIP)
}

func (r *responder) serveLoop(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, 4096)
	var lastMulticastReply time.Time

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
		if err != nil {
			continue
		}
		if msg.IsResponse() {
			r.handlePassiveResponse(msg)
			continue
		}
		if len(msg.Questions) == 0 {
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

		r.mu.RLock()
		target := r.target
		allowUnicast := r.allowUnicastSource
		mcastInterval := r.multicastReplyInterval
		nowFn := r.now
		r.mu.RUnlock()
		if allowUnicast == nil {
			allowUnicast = isAllowedMDNSUnicastSource
		}
		if nowFn == nil {
			nowFn = time.Now
		}

		// Throttle multicast query replies to at most 1 Hz per socket (RFC 6762 §6),
		// and validate unicast QU=1 destinations to private/link-local LAN peers only
		// (blocking off-link UDP reflection/amplification per RFC 6762 §5.4 / §6.7).
		var (
			sentOK   int
			firstErr error
		)
		if target != nil {
			now := nowFn()
			if mcastInterval <= 0 || lastMulticastReply.IsZero() || now.Sub(lastMulticastReply) >= mcastInterval {
				lastMulticastReply = now
				if _, wErr := conn.WriteTo(wire, target); wErr != nil {
					firstErr = wErr
				} else {
					sentOK++
				}
			}
		}
		if unicast && src != nil && (target == nil || src.String() != target.String()) && allowUnicast(src) {
			if _, wErr := conn.WriteTo(wire, src); wErr != nil {
				if firstErr == nil {
					firstErr = wErr
				}
			} else {
				sentOK++
			}
		}
		if firstErr != nil || sentOK > 0 {
			r.recordSendResult(sentOK, firstErr, "query_response")
		}
	}
}

func (r *responder) handlePassiveResponse(msg dnsMessage) {
	r.mu.RLock()
	cb := r.onPeerEvent
	svc := r.serviceFQDN
	selfInst := normalizeDNSName(r.instanceFQDN)
	r.mu.RUnlock()

	if cb == nil || svc == "" {
		return
	}

	svcNorm := normalizeDNSName(svc)
	allRecs := append(append([]dnsRecord(nil), msg.Answers...), msg.Additional...)
	if len(allRecs) == 0 {
		return
	}

	onlinePeers := make(map[string]*DiscoveredPeer)
	onlineHostAddrs := make(map[string][]netip.Addr)
	goodbyePeers := make(map[string]*DiscoveredPeer)
	goodbyeHostAddrs := make(map[string][]netip.Addr)

	ensurePeer := func(m map[string]*DiscoveredPeer, key, rawName string) *DiscoveredPeer {
		if p, ok := m[key]; ok {
			return p
		}
		p := &DiscoveredPeer{
			InstanceName: trimServiceSuffix(rawName, svc),
			TXT:          make(map[string]string),
		}
		m[key] = p
		return p
	}

	for _, rec := range allRecs {
		recName := normalizeDNSName(rec.Name)
		targetPeers := onlinePeers
		targetAddrs := onlineHostAddrs
		if rec.TTL == 0 {
			targetPeers = goodbyePeers
			targetAddrs = goodbyeHostAddrs
		}

		switch rec.Type {
		case typePTR:
			if recName == svcNorm {
				inst, _, err := decodeDNSName(rec.RData, 0)
				if err == nil && inst != "" {
					key := normalizeDNSName(inst)
					if key != selfInst {
						ensurePeer(targetPeers, key, inst)
					}
				}
			}
		case typeSRV:
			if strings.HasSuffix(recName, "."+svcNorm) && recName != selfInst {
				port, host, err := decodeSRVRData(rec.RData)
				if err == nil {
					p := ensurePeer(targetPeers, recName, rec.Name)
					p.Port = port
					p.Hostname = strings.TrimSuffix(host, ".")
				}
			}
		case typeTXT:
			if strings.HasSuffix(recName, "."+svcNorm) && recName != selfInst {
				p := ensurePeer(targetPeers, recName, rec.Name)
				for k, v := range decodeTXTRData(rec.RData) {
					p.TXT[k] = v
				}
			}
		case typeA:
			if len(rec.RData) == 4 {
				var a4 [4]byte
				copy(a4[:], rec.RData)
				targetAddrs[recName] = appendUniqueAddr(targetAddrs[recName], netip.AddrFrom4(a4))
			}
		case typeAAAA:
			if len(rec.RData) == 16 {
				var a16 [16]byte
				copy(a16[:], rec.RData)
				targetAddrs[recName] = appendUniqueAddr(targetAddrs[recName], netip.AddrFrom16(a16))
			}
		}
	}

	emittedOnline := make(map[string]bool)
	if len(onlinePeers) > 0 {
		keys := make([]string, 0, len(onlinePeers))
		for k := range onlinePeers {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := onlinePeers[k]
			if p.Port == 0 {
				continue
			}
			if addrs, ok := onlineHostAddrs[normalizeDNSName(p.Hostname)]; ok {
				p.Addrs = append([]netip.Addr(nil), addrs...)
			}
			emittedOnline[k] = true
			cb(PeerEvent{Online: true, Peer: *p})
		}
	}

	if len(goodbyePeers) > 0 {
		keys := make([]string, 0, len(goodbyePeers))
		for k := range goodbyePeers {
			if emittedOnline[k] {
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			p := goodbyePeers[k]
			if addrs, ok := goodbyeHostAddrs[normalizeDNSName(p.Hostname)]; ok {
				p.Addrs = append([]netip.Addr(nil), addrs...)
			}
			cb(PeerEvent{Online: false, Peer: *p})
		}
	}
}

func (r *responder) announce(ttl uint32) error {
	_, err := r.announceWithStats(ttl)
	return err
}

func (r *responder) announceWithStats(ttl uint32) (int, error) {
	r.mu.RLock()
	conns := append([]net.PacketConn(nil), r.conns...)
	r.mu.RUnlock()
	return r.announceOnConns(conns, ttl)
}

func (r *responder) announceOnConns(conns []net.PacketConn, ttl uint32) (int, error) {
	msg, err := r.buildFullAnnouncement(ttl)
	if err != nil {
		return 0, err
	}
	wire, err := encodeDNSMessage(msg)
	if err != nil {
		return 0, err
	}
	r.mu.RLock()
	target := r.target
	r.mu.RUnlock()
	if len(conns) == 0 || target == nil {
		return 0, nil
	}
	var (
		sentOK  int
		lastErr error
	)
	for _, c := range conns {
		if _, err := c.WriteTo(wire, target); err != nil {
			lastErr = err
		} else {
			sentOK++
		}
	}
	return sentOK, lastErr
}

// openMulticastSockets joins 224.0.0.251:5353 on every active non-virtual IPv4 LAN/VPN interface
// and pins IP_MULTICAST_IF + IP_MULTICAST_TTL=255 + IP_MULTICAST_LOOP=1 so multi-homed hosts
// answer mDNS queries reliably on the physical LAN as well as locally.
func openMulticastSockets(preferredIPs []netip.Addr) []boundSocket {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	prefSet := make(map[netip.Addr]struct{}, len(preferredIPs))
	for _, ip := range preferredIPs {
		prefSet[ip.Unmap()] = struct{}{}
	}

	var sockets []boundSocket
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
			if _, inPref := prefSet[addr]; inPref || cls == lan.ClassLAN {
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
		sockets = append(sockets, boundSocket{
			conn:      c,
			ifaceName: iface.Name,
			ip:        chosenIP,
		})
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
// until timeout or ctx cancel, listening on both per-interface ephemeral unicast sockets (pinned
// with IP_MULTICAST_IF and IP_MULTICAST_TTL=255) and multicast 224.0.0.251:5353 so multicast
// replies and mDNSResponder/Avahi announcements are heard reliably through stateful firewalls.
func Browse(ctx context.Context, serviceType string, timeout time.Duration) ([]DiscoveredPeer, error) {
	lanIPs := discoverBrowseIPv4Addrs()

	var (
		sendConns []net.PacketConn
		recvConns []net.PacketConn
		allOpened []net.PacketConn
		firstErr  error
	)
	defer func() {
		for _, c := range allOpened {
			_ = c.Close()
		}
	}()

	lanAddrs := make([]netip.Addr, 0, len(lanIPs))
	if len(lanIPs) == 0 {
		conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4zero, Port: 0})
		if err != nil {
			return nil, fmt.Errorf("open mDNS browse socket: %w", err)
		}
		configureMulticastSocket(conn, netip.Addr{})
		sendConns = append(sendConns, conn)
		allOpened = append(allOpened, conn)
	} else {
		for _, ip := range lanIPs {
			addr, ok := netip.AddrFromSlice(ip)
			if ok {
				addr = addr.Unmap()
				lanAddrs = append(lanAddrs, addr)
			}
			conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: ip, Port: 0})
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			configureMulticastSocket(conn, addr)
			sendConns = append(sendConns, conn)
			allOpened = append(allOpened, conn)
		}
		if len(sendConns) == 0 {
			return nil, firstErr
		}
	}

	// Also listen on multicast 224.0.0.251:5353 alongside the ephemeral unicast sockets so
	// standard multicast replies and mDNSResponder announcements are captured even when a
	// stateful firewall drops unsolicited replies to ephemeral ports.
	mcastSockets := openMulticastSockets(lanAddrs)
	if len(mcastSockets) == 0 {
		if c, err := net.ListenMulticastUDP("udp4", nil, mdnsIPv4Addr); err == nil {
			configureMulticastSocket(c, firstIPv4(lanAddrs))
			mcastSockets = []boundSocket{{conn: c}}
		}
	}
	for _, ms := range mcastSockets {
		recvConns = append(recvConns, ms.conn)
		allOpened = append(allOpened, ms.conn)
	}

	return browseMultiConn(ctx, sendConns, recvConns, mdnsIPv4Addr, serviceType, timeout)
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

func trimServiceSuffix(fqdn, svc string) string {
	fqdn = strings.TrimSuffix(fqdn, ".")
	suffix := "." + strings.TrimSuffix(svc, ".")
	if len(fqdn) > len(suffix) && strings.EqualFold(fqdn[len(fqdn)-len(suffix):], suffix) {
		return fqdn[:len(fqdn)-len(suffix)]
	}
	return fqdn
}

func browseWithConn(ctx context.Context, conn net.PacketConn, target net.Addr, serviceType string, timeout time.Duration) ([]DiscoveredPeer, error) {
	return browseMultiConn(ctx, []net.PacketConn{conn}, nil, target, serviceType, timeout)
}

func browseMultiConn(
	ctx context.Context,
	sendConns []net.PacketConn,
	extraRecvConns []net.PacketConn,
	target net.Addr,
	serviceType string,
	timeout time.Duration,
) ([]DiscoveredPeer, error) {
	if len(sendConns) == 0 {
		return nil, errors.New("no mDNS browse sockets available")
	}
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

	sendQuestions := func(questions []dnsQuestion) error {
		query := dnsMessage{
			ID:        0,
			Questions: questions,
		}
		wire, err := encodeDNSMessage(query)
		if err != nil {
			return err
		}
		var (
			sentOK   int
			firstErr error
		)
		for _, c := range sendConns {
			if _, wErr := c.WriteTo(wire, target); wErr != nil {
				if firstErr == nil {
					firstErr = wErr
				}
			} else {
				sentOK++
			}
		}
		if sentOK == 0 && firstErr != nil {
			return firstErr
		}
		return nil
	}

	if err := sendQuestions([]dnsQuestion{{
		Name:        svc,
		Type:        typePTR,
		Class:       classIN,
		UnicastResp: true,
	}}); err != nil {
		return nil, fmt.Errorf("send mDNS browse query: %w", err)
	}

	deadline := time.Now().Add(timeout)
	browseCtx, cancel := context.WithDeadline(ctx, deadline)
	defer cancel()

	// Gather all receive sockets (both ephemeral unicast sockets and multicast :5353 listeners).
	allRecv := make([]net.PacketConn, 0, len(sendConns)+len(extraRecvConns))
	allRecv = append(allRecv, sendConns...)
	allRecv = append(allRecv, extraRecvConns...)

	pktCh := make(chan []byte, 64)
	var readWg sync.WaitGroup
	for _, c := range allRecv {
		readWg.Add(1)
		go func(rc net.PacketConn) {
			defer readWg.Done()
			buf := make([]byte, 4096)
			for {
				if browseCtx.Err() != nil {
					return
				}
				rem := time.Until(deadline)
				if rem <= 0 {
					return
				}
				if rem > 100*time.Millisecond {
					rem = 100 * time.Millisecond
				}
				_ = rc.SetReadDeadline(time.Now().Add(rem))
				n, _, err := rc.ReadFrom(buf)
				if err != nil {
					var netErr net.Error
					if errors.As(err, &netErr) && netErr.Timeout() {
						continue
					}
					return
				}
				pkt := append([]byte(nil), buf[:n]...)
				select {
				case pktCh <- pkt:
				case <-browseCtx.Done():
					return
				}
			}
		}(c)
	}

	svcNorm := normalizeDNSName(svc)
	peers := make(map[string]*DiscoveredPeer)
	instFQDNs := make(map[string]string)
	hostAddrs := make(map[string][]netip.Addr)
	queriedInstance := make(map[string]bool)
	queriedHost := make(map[string]bool)

	processPacket := func(raw []byte) {
		msg, err := decodeDNSMessage(raw)
		if err != nil || !msg.IsResponse() {
			return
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
								InstanceName: trimServiceSuffix(inst, svc),
								TXT:          make(map[string]string),
							}
							instFQDNs[key] = strings.TrimSuffix(inst, ".")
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
								InstanceName: trimServiceSuffix(rec.Name, svc),
								TXT:          make(map[string]string),
							}
							peers[recName] = p
							instFQDNs[recName] = strings.TrimSuffix(rec.Name, ".")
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
							InstanceName: trimServiceSuffix(rec.Name, svc),
							TXT:          make(map[string]string),
						}
						peers[recName] = p
						instFQDNs[recName] = strings.TrimSuffix(rec.Name, ".")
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

		// Issue follow-up SRV/TXT and A/AAAA queries for peers discovered via PTR-only
		// or incomplete responses (common with Apple mDNSResponder and Avahi).
		var followUp []dnsQuestion
		for key, p := range peers {
			if (p.Port == 0 || len(p.TXT) == 0) && !queriedInstance[key] {
				queriedInstance[key] = true
				fqdn := instFQDNs[key]
				if fqdn == "" {
					fqdn = key
				}
				followUp = append(followUp,
					dnsQuestion{Name: fqdn, Type: typeSRV, Class: classIN, UnicastResp: true},
					dnsQuestion{Name: fqdn, Type: typeTXT, Class: classIN, UnicastResp: true},
				)
			}
			if p.Hostname != "" {
				hKey := normalizeDNSName(p.Hostname)
				if len(hostAddrs[hKey]) == 0 && !queriedHost[hKey] {
					queriedHost[hKey] = true
					followUp = append(followUp,
						dnsQuestion{Name: p.Hostname, Type: typeA, Class: classIN, UnicastResp: true},
						dnsQuestion{Name: p.Hostname, Type: typeAAAA, Class: classIN, UnicastResp: true},
					)
				}
			}
		}
		if len(followUp) > 0 {
			_ = sendQuestions(followUp)
		}
	}

	for {
		select {
		case <-browseCtx.Done():
			goto done
		case pkt := <-pktCh:
			processPacket(pkt)
		}
	}

done:
	cancel()
	now := time.Now()
	for _, rc := range allRecv {
		_ = rc.SetReadDeadline(now)
	}
	readWg.Wait()
	for _, rc := range allRecv {
		_ = rc.SetReadDeadline(time.Time{})
	}
	// Drain any packets already buffered before exit.
	for {
		select {
		case pkt := <-pktCh:
			processPacket(pkt)
		default:
			goto buildOut
		}
	}

buildOut:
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
		if out[i].InstanceName != out[j].InstanceName {
			return out[i].InstanceName < out[j].InstanceName
		}
		return out[i].Hostname < out[j].Hostname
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
