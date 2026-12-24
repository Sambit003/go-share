package localsend

import (
	"context"
	"encoding/json"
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

// Discovery manages LocalSend v2.1 UDP multicast announcements (224.0.0.167:53317)
// and tracks passively discovered pure-LAN LocalSend peers with expiry sweeping.
type Discovery struct {
	groupAddr      *net.UDPAddr
	selfProvider   func(announce bool) Announcement
	onPeersChanged func(count int)
	logger         *slog.Logger
	peerTTL        time.Duration
	disableUDP     bool
	allowLoopback  bool

	now func() time.Time

	injectedConn   net.PacketConn
	injectedTarget net.Addr

	peersMu sync.RWMutex
	peers   map[string]DiscoveredPeer

	replyMu     sync.Mutex
	lastReplyAt time.Time

	mu        sync.Mutex
	conns     []net.PacketConn
	cancel    context.CancelFunc
	wg        sync.WaitGroup
	closeOnce sync.Once
}

type discoveryOptions struct {
	MulticastAddr  string
	Port           int
	DisableUDP     bool
	AllowLoopback  bool
	PeerTTL        time.Duration
	SelfProvider   func(announce bool) Announcement
	OnPeersChanged func(count int)
	Logger         *slog.Logger
	InjectedConn   net.PacketConn
	InjectedTarget net.Addr
}

func newDiscovery(opts discoveryOptions) (*Discovery, error) {
	mcastHost := strings.TrimSpace(opts.MulticastAddr)
	if mcastHost == "" {
		mcastHost = DefaultMulticastAddr
	}
	port := opts.Port
	if port <= 0 {
		port = DefaultPort
	}
	ip := net.ParseIP(mcastHost)
	if ip == nil || ip.To4() == nil {
		return nil, fmt.Errorf("invalid IPv4 multicast address %q", mcastHost)
	}
	ttl := opts.PeerTTL
	if ttl <= 0 {
		ttl = PeerTTL
	}
	return &Discovery{
		groupAddr:      &net.UDPAddr{IP: ip.To4(), Port: port},
		selfProvider:   opts.SelfProvider,
		onPeersChanged: opts.OnPeersChanged,
		logger:         opts.Logger,
		peerTTL:        ttl,
		disableUDP:     opts.DisableUDP,
		allowLoopback:  opts.AllowLoopback,
		now:            time.Now,
		injectedConn:   opts.InjectedConn,
		injectedTarget: opts.InjectedTarget,
		peers:          make(map[string]DiscoveredPeer),
	}, nil
}

// Start joins the LocalSend UDP multicast group on active pure-LAN IPv4 interfaces,
// begins listening for peer announcements, and schedules startup + periodic announcements.
// Even if multicast join fails, the expiry sweeper still starts so HTTP /register peers
// continue to be tracked cleanly.
func (d *Discovery) Start(parentCtx context.Context) error {
	ctx, cancel := context.WithCancel(parentCtx)
	d.mu.Lock()
	d.cancel = cancel
	d.mu.Unlock()

	// Always run peer expiry sweeper even when UDP is disabled or degraded.
	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.sweepLoop(ctx)
	}()

	if d.disableUDP {
		return nil
	}

	var (
		conns   []net.PacketConn
		joinErr error
	)
	if d.injectedConn != nil {
		conns = []net.PacketConn{d.injectedConn}
	} else {
		conns = openLANMulticastSockets(d.groupAddr)
		if len(conns) == 0 {
			c, err := net.ListenMulticastUDP("udp4", nil, d.groupAddr)
			if err != nil {
				joinErr = fmt.Errorf("join LocalSend UDP multicast %s: %w", d.groupAddr.String(), err)
				if d.logger != nil {
					d.logger.Warn("LocalSend UDP multicast unavailable; continuing with HTTPS /register discovery only", "error", err)
				}
				return joinErr
			}
			configureMulticastSocket(c, netip.Addr{})
			conns = []net.PacketConn{c}
		}
	}

	d.mu.Lock()
	d.conns = conns
	d.mu.Unlock()

	for _, c := range conns {
		conn := c
		d.wg.Add(1)
		go func() {
			defer d.wg.Done()
			d.readLoop(ctx, conn)
		}()
	}

	d.wg.Add(1)
	go func() {
		defer d.wg.Done()
		d.announceLoop(ctx)
	}()

	return nil
}

// Close shuts down all multicast sockets and background goroutines cleanly.
func (d *Discovery) Close() error {
	d.closeOnce.Do(func() {
		d.mu.Lock()
		cancel := d.cancel
		conns := append([]net.PacketConn(nil), d.conns...)
		d.conns = nil
		d.mu.Unlock()

		if cancel != nil {
			cancel()
		}
		for _, c := range conns {
			_ = c.Close()
		}
		d.wg.Wait()
	})
	return nil
}

// TriggerScan sweeps expired peers and immediately broadcasts an announce:true discovery packet.
func (d *Discovery) TriggerScan(ctx context.Context) {
	if d == nil {
		return
	}
	d.SweepExpired()
	d.BroadcastAnnouncement(true)
	// Briefly yield so LAN peers responding within a few hundred ms are captured before returning.
	if ctx != nil {
		timer := time.NewTimer(150 * time.Millisecond)
		defer timer.Stop()
		select {
		case <-ctx.Done():
		case <-timer.C:
		}
	}
}

// BroadcastAnnouncement sends our LocalSend v2.1 JSON announcement to the multicast group.
func (d *Discovery) BroadcastAnnouncement(announce bool) {
	if d == nil || d.selfProvider == nil {
		return
	}
	payload, err := json.Marshal(d.selfProvider(announce))
	if err != nil {
		return
	}
	target := net.Addr(d.groupAddr)
	if d.injectedTarget != nil {
		target = d.injectedTarget
	}

	d.mu.Lock()
	conns := append([]net.PacketConn(nil), d.conns...)
	d.mu.Unlock()

	for _, c := range conns {
		_, _ = c.WriteTo(payload, target)
	}
}

// RecordPeer validates and upserts a discovered LocalSend peer from UDP multicast or HTTP /register.
// Returns true if the peer set or peer metadata changed.
func (d *Discovery) RecordPeer(ip string, ann Announcement) bool {
	if d == nil {
		return false
	}
	addr, ok := parseDirectPeerAddr(ip)
	if !ok || !IsPureLANAddr(addr) {
		return false
	}
	if addr.IsLoopback() && !d.allowLoopback {
		return false
	}
	alias := strings.TrimSpace(ann.Alias)
	if alias == "" {
		return false
	}
	if len(alias) > 128 {
		alias = alias[:128]
	}

	normFP := NormalizeFingerprint(ann.Fingerprint)
	if !isValidSHA256Hex(normFP) {
		return false
	}
	if d.selfProvider != nil {
		selfFP := NormalizeFingerprint(d.selfProvider(false).Fingerprint)
		if selfFP != "" && normFP == selfFP {
			return false
		}
	}

	port := ann.Port
	if port <= 0 {
		port = DefaultPort
	}
	if port > 65535 {
		return false
	}
	proto := strings.ToLower(strings.TrimSpace(ann.Protocol))
	if proto == "" {
		proto = "https"
	}
	if proto != "https" {
		return false
	}
	version := strings.TrimSpace(ann.Version)
	if version == "" {
		version = ProtocolVersion
	}

	peerID := normFP
	now := d.now().UTC()
	cutoff := now.Add(-d.peerTTL)

	peer := DiscoveredPeer{
		ID:          peerID,
		Alias:       alias,
		Version:     version,
		DeviceModel: strings.TrimSpace(ann.DeviceModel),
		DeviceType:  strings.TrimSpace(ann.DeviceType),
		Fingerprint: normFP,
		IP:          addr.String(),
		Port:        port,
		Protocol:    proto,
		Download:    ann.Download,
		LastSeenAt:  now,
	}

	changed := false
	var count int

	d.peersMu.Lock()
	existing, exists := d.peers[peerID]
	if !exists {
		if len(d.peers) >= maxDiscoveredPeers {
			// Evict oldest peer to keep memory strictly bounded.
			var oldestKey string
			var oldestTime time.Time
			for k, v := range d.peers {
				if oldestKey == "" || v.LastSeenAt.Before(oldestTime) {
					oldestKey = k
					oldestTime = v.LastSeenAt
				}
			}
			if oldestKey != "" {
				delete(d.peers, oldestKey)
			}
		}
		changed = true
	} else if !existing.LastSeenAt.After(cutoff) {
		changed = true
	} else if existing.IP != peer.IP {
		// Prevent an unverified multicast/register packet from a different IP from
		// hijacking an active peer's fingerprint entry.
		d.peersMu.Unlock()
		return false
	} else if existing.Alias != peer.Alias ||
		existing.Port != peer.Port ||
		existing.Protocol != peer.Protocol ||
		existing.DeviceModel != peer.DeviceModel ||
		existing.DeviceType != peer.DeviceType {
		changed = true
	}
	d.peers[peerID] = peer
	count = len(d.peers)
	d.peersMu.Unlock()

	if changed && d.onPeersChanged != nil {
		d.onPeersChanged(count)
	}
	return changed
}

// ListPeers returns a sorted snapshot of active, non-expired discovered LocalSend peers.
func (d *Discovery) ListPeers() []DiscoveredPeer {
	if d == nil {
		return nil
	}
	cutoff := d.now().UTC().Add(-d.peerTTL)
	d.peersMu.RLock()
	out := make([]DiscoveredPeer, 0, len(d.peers))
	for _, p := range d.peers {
		if p.LastSeenAt.After(cutoff) {
			out = append(out, p)
		}
	}
	d.peersMu.RUnlock()

	sort.Slice(out, func(i, j int) bool {
		if out[i].Alias != out[j].Alias {
			return out[i].Alias < out[j].Alias
		}
		return out[i].ID < out[j].ID
	})
	return out
}

// GetPeer retrieves an active discovered peer by ID (normalized fingerprint or ip:port).
func (d *Discovery) GetPeer(id string) (DiscoveredPeer, bool) {
	if d == nil {
		return DiscoveredPeer{}, false
	}
	trimmed := strings.TrimSpace(id)
	norm := NormalizeFingerprint(trimmed)
	cutoff := d.now().UTC().Add(-d.peerTTL)

	d.peersMu.RLock()
	defer d.peersMu.RUnlock()
	if p, ok := d.peers[trimmed]; ok && p.LastSeenAt.After(cutoff) {
		return p, true
	}
	if p, ok := d.peers[norm]; ok && p.LastSeenAt.After(cutoff) {
		return p, true
	}
	return DiscoveredPeer{}, false
}

// Count returns the number of active, non-expired discovered peers.
func (d *Discovery) Count() int {
	if d == nil {
		return 0
	}
	cutoff := d.now().UTC().Add(-d.peerTTL)
	d.peersMu.RLock()
	n := 0
	for _, p := range d.peers {
		if p.LastSeenAt.After(cutoff) {
			n++
		}
	}
	d.peersMu.RUnlock()
	return n
}

// SweepExpired prunes peers whose LastSeenAt exceeds PeerTTL.
func (d *Discovery) SweepExpired() int {
	if d == nil {
		return 0
	}
	cutoff := d.now().UTC().Add(-d.peerTTL)
	removed := 0
	var count int

	d.peersMu.Lock()
	for id, p := range d.peers {
		if !p.LastSeenAt.After(cutoff) {
			delete(d.peers, id)
			removed++
		}
	}
	count = len(d.peers)
	d.peersMu.Unlock()

	if removed > 0 && d.onPeersChanged != nil {
		d.onPeersChanged(count)
	}
	return removed
}

func (d *Discovery) sweepLoop(ctx context.Context) {
	interval := d.peerTTL / 4
	if interval < time.Second {
		interval = time.Second
	}
	if interval > 15*time.Second {
		interval = 15 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.SweepExpired()
		}
	}
}

func (d *Discovery) announceLoop(ctx context.Context) {
	// Burst announcements at startup so LocalSend apps discover Go-Share within <3s.
	delays := []time.Duration{0, 500 * time.Millisecond, 2 * time.Second}
	for _, wait := range delays {
		if wait > 0 {
			t := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-t.C:
			}
		}
		d.BroadcastAnnouncement(true)
	}

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			d.BroadcastAnnouncement(true)
		}
	}
}

func (d *Discovery) readLoop(ctx context.Context, conn net.PacketConn) {
	buf := make([]byte, 8192)
	for {
		if ctx.Err() != nil {
			return
		}
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		if n == 0 || src == nil {
			continue
		}
		d.handlePacket(buf[:n], src)
	}
}

func (d *Discovery) handlePacket(data []byte, src net.Addr) {
	srcAddr, ok := parseDirectPeerAddr(src.String())
	if !ok || !IsPureLANAddr(srcAddr) || (srcAddr.IsLoopback() && !d.allowLoopback) {
		return
	}
	var ann Announcement
	if err := json.Unmarshal(data, &ann); err != nil {
		return
	}
	normFP := NormalizeFingerprint(ann.Fingerprint)
	if d.selfProvider != nil {
		selfFP := NormalizeFingerprint(d.selfProvider(false).Fingerprint)
		if selfFP != "" && normFP == selfFP {
			return
		}
	}

	d.RecordPeer(srcAddr.String(), ann)

	// Per LocalSend v2.1: when a peer broadcasts announce:true, respond with announce:false
	// (rate-limited to prevent reflection/broadcast storms).
	if ann.Announce {
		now := d.now()
		d.replyMu.Lock()
		canReply := now.Sub(d.lastReplyAt) >= 500*time.Millisecond
		if canReply {
			d.lastReplyAt = now
		}
		d.replyMu.Unlock()
		if canReply {
			d.BroadcastAnnouncement(false)
		}
	}
}

// openLANMulticastSockets joins 224.0.0.167:<port> strictly on active pure-LAN IPv4 interfaces
// (lan.ClassLAN only; never VPN/CGNAT, virtual bridges, or public interfaces).
func openLANMulticastSockets(groupAddr *net.UDPAddr) []net.PacketConn {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	var conns []net.PacketConn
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
			if lan.ClassifyInterface(iface.Name, addr) == lan.ClassLAN && IsPureLANAddr(addr) {
				chosenIP = addr
				break
			}
		}
		if !chosenIP.IsValid() {
			continue
		}
		c, err := net.ListenMulticastUDP("udp4", &iface, groupAddr)
		if err != nil {
			continue
		}
		configureMulticastSocket(c, chosenIP)
		conns = append(conns, c)
	}
	return conns
}
