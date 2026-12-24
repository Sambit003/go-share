package mesh

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
)

const (
	DefaultBrowseInterval = 15 * time.Second
	DefaultBrowseTimeout  = 2 * time.Second
	DefaultPeerTTL        = 45 * time.Second
	DefaultProbeTimeout   = 2 * time.Second

	probeFreshnessWindow = 5 * time.Second
	maxConcurrentProbes  = 8
)

// BrowseFunc queries the local network for active Go-Share mDNS peers.
type BrowseFunc func(ctx context.Context, serviceType string, timeout time.Duration) ([]mdns.DiscoveredPeer, error)

// TrustedPeerLister returns persisted paired peers (including pinned Root CA PEMs) for direct HTTP liveness probing.
type TrustedPeerLister func(ctx context.Context) ([]domain.TrustedPeer, error)

// TrustedPeerUpserter persists updates to a paired peer record (e.g., an ML-DSA-87 verified Root CA upgrade).
type TrustedPeerUpserter func(ctx context.Context, peer *domain.TrustedPeer) error

var (
	allowLoopbackPeersForTest atomic.Bool
	loopbackTestNodeIDs       sync.Map
)

// SetAllowLoopbackPeersForTest enables or disables 127.0.0.1/::1/localhost peer URLs ONLY
// inside `go test` binaries using in-process httptest.NewServer instances.
// In production binaries (`testing.Testing() == false`), this function is a strict no-op.
func SetAllowLoopbackPeersForTest(allow bool) func() {
	if !testing.Testing() {
		return func() {}
	}
	prev := allowLoopbackPeersForTest.Swap(allow)
	return func() {
		allowLoopbackPeersForTest.Store(prev)
	}
}

func isLoopbackTestAllowed(nodeIDs ...string) bool {
	if !testing.Testing() {
		return false
	}
	if allowLoopbackPeersForTest.Load() {
		return true
	}
	for _, id := range nodeIDs {
		norm := strings.ToLower(strings.TrimSpace(id))
		if norm != "" {
			if _, ok := loopbackTestNodeIDs.Load(norm); ok {
				return true
			}
		}
	}
	return false
}

func allURLsAreLoopback(urls []string) bool {
	if len(urls) == 0 {
		return false
	}
	validCount := 0
	for _, raw := range urls {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" {
			continue
		}
		if !isLoopbackURL(u) {
			return false
		}
		validCount++
	}
	return validCount > 0
}

// PeerRegistry maintains a live, thread-safe view of discovered and paired Go-Share LAN nodes.
type PeerRegistry struct {
	mu                      sync.RWMutex
	self                    NodeInfo
	peers                   map[string]*NodeInfo // keyed by NodeID (or fallback URL/instance key for legacy v0.1.0 peers)
	now                     func() time.Time
	browseFn                BrowseFunc
	mdnsEnabled             bool
	trustedPeerLister       TrustedPeerLister
	trustedPeerUpserter     TrustedPeerUpserter
	caBootstrapPort         string
	probeTimeout            time.Duration
	allowLoopbackTest       bool
	explicitLoopbackTest    bool
	logger                  *slog.Logger
	onPeerOnlineHooks       []func(NodeInfo)
	onPeerOfflineHooks      []func(NodeInfo)
	onPeerUpdatedHooks      []func(NodeInfo)
	onPeerCandidateURLHooks []func(nodeID string, urls []string)
	onCloneDetectedFns      []func(NodeInfo)
}

// NewPeerRegistry creates a PeerRegistry initialized with the local node's identity.
func NewPeerRegistry(self NodeInfo, logger *slog.Logger) *PeerRegistry {
	reg := &PeerRegistry{
		self:         self,
		peers:        make(map[string]*NodeInfo),
		now:          time.Now,
		browseFn:     mdns.Browse,
		mdnsEnabled:  true,
		probeTimeout: DefaultProbeTimeout,
		logger:       logger,
	}
	reg.syncAutoLoopbackTestLocked()
	return reg
}

func (r *PeerRegistry) syncAutoLoopbackTestLocked() {
	if !testing.Testing() {
		r.allowLoopbackTest = false
		return
	}
	if !r.explicitLoopbackTest {
		r.allowLoopbackTest = allURLsAreLoopback(r.self.URLs)
	}
	normID := strings.ToLower(strings.TrimSpace(r.self.NodeID))
	if normID != "" {
		if r.allowLoopbackTest {
			loopbackTestNodeIDs.Store(normID, true)
		} else {
			loopbackTestNodeIDs.Delete(normID)
		}
	}
}

// SetAllowLoopbackForTest enables or disables loopback peer endpoints for this registry in unit tests.
// Strictly ignored outside `go test`.
func (r *PeerRegistry) SetAllowLoopbackForTest(allow bool) {
	if !testing.Testing() {
		return
	}
	r.mu.Lock()
	r.explicitLoopbackTest = true
	r.allowLoopbackTest = allow
	r.syncAutoLoopbackTestLocked()
	r.mu.Unlock()
}

func (r *PeerRegistry) allowLoopbackLocked() bool {
	if !testing.Testing() {
		return false
	}
	return r.allowLoopbackTest || isLoopbackTestAllowed(r.self.NodeID)
}

func (r *PeerRegistry) allowLoopback() bool {
	if !testing.Testing() {
		return false
	}
	r.mu.RLock()
	ok := r.allowLoopbackLocked()
	r.mu.RUnlock()
	return ok
}

// SetOnPeerCandidateURLs registers an optional callback invoked when unauthenticated mDNS discovery
// advertises new candidate URLs for an already-paired peer so callers can verify them cryptographically
// before updating persistent storage.
func (r *PeerRegistry) SetOnPeerCandidateURLs(fn func(nodeID string, urls []string)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.onPeerCandidateURLHooks = append(r.onPeerCandidateURLHooks, fn)
	r.mu.Unlock()
}

// SetClock overrides the time source (intended for deterministic tests).
func (r *PeerRegistry) SetClock(fn func() time.Time) {
	if fn != nil {
		r.mu.Lock()
		r.now = fn
		r.mu.Unlock()
	}
}

// SetBrowseFunc overrides the mDNS discovery function (intended for deterministic tests).
func (r *PeerRegistry) SetBrowseFunc(fn BrowseFunc) {
	if fn != nil {
		r.mu.Lock()
		r.browseFn = fn
		r.mu.Unlock()
	}
}

// SetMDNSEnabled toggles whether ScanOnce runs mDNS multicast browsing in addition to paired-peer HTTP probing.
func (r *PeerRegistry) SetMDNSEnabled(enabled bool) {
	r.mu.Lock()
	r.mdnsEnabled = enabled
	r.mu.Unlock()
}

// SetTrustedPeerLister registers a lookup function so ScanOnce can directly probe paired peers over HTTP/HTTPS
// when mDNS multicast packets are dropped by Wi-Fi routers or firewalls.
func (r *PeerRegistry) SetTrustedPeerLister(fn TrustedPeerLister) {
	r.mu.Lock()
	r.trustedPeerLister = fn
	r.mu.Unlock()
}

// SetTrustedPeerUpserter registers a persistence callback so ProbePairedPeers can store an ML-DSA-87
// verified Root CA upgrade when an already-paired peer enables HTTPS-first TLS.
func (r *PeerRegistry) SetTrustedPeerUpserter(fn TrustedPeerUpserter) {
	r.mu.Lock()
	r.trustedPeerUpserter = fn
	r.mu.Unlock()
}

// SetCABootstrapPort overrides the plain-HTTP /ca.crt bootstrap port used for verified CA upgrades (intended for tests).
func (r *PeerRegistry) SetCABootstrapPort(port string) {
	r.mu.Lock()
	r.caBootstrapPort = strings.TrimSpace(port)
	r.mu.Unlock()
}

// SetProbeTimeout overrides the per-URL HTTP timeout used when probing paired peers.
func (r *PeerRegistry) SetProbeTimeout(d time.Duration) {
	if d > 0 {
		r.mu.Lock()
		r.probeTimeout = d
		r.mu.Unlock()
	}
}

// SetOnPeerOnline registers an optional callback fired whenever a peer transitions to online.
// Multiple subscribers may be registered; each non-nil callback is appended.
func (r *PeerRegistry) SetOnPeerOnline(fn func(NodeInfo)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.onPeerOnlineHooks = append(r.onPeerOnlineHooks, fn)
	r.mu.Unlock()
}

// SetOnPeerOffline registers an optional callback fired whenever an online peer transitions
// to offline (via passive mDNS TTL=0 goodbye or TTL expiration).
func (r *PeerRegistry) SetOnPeerOffline(fn func(NodeInfo)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.onPeerOfflineHooks = append(r.onPeerOfflineHooks, fn)
	r.mu.Unlock()
}

// SetOnPeerUpdated registers an optional callback fired whenever an already-online peer's
// metadata, addresses, TLS flag, or paired state changes.
func (r *PeerRegistry) SetOnPeerUpdated(fn func(NodeInfo)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.onPeerUpdatedHooks = append(r.onPeerUpdatedHooks, fn)
	r.mu.Unlock()
}

// SetOnCloneDetected registers a security callback fired if another host on the LAN announces
// this node's exact NodeID with a different ephemeral BootNonce (cloned VM / copied ML-DSA key).
func (r *PeerRegistry) SetOnCloneDetected(fn func(NodeInfo)) {
	if fn == nil {
		return
	}
	r.mu.Lock()
	r.onCloneDetectedFns = append(r.onCloneDetectedFns, fn)
	r.mu.Unlock()
}

// Self returns a snapshot of the local node's identity with a current timestamp.
func (r *PeerRegistry) Self() NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()
	cp := cloneNodeInfo(r.self)
	cp.Online = true
	cp.LastSeenAt = r.now().UTC()
	return cp
}

// SetSelfURLs updates the local node's advertised reachable URLs.
func (r *PeerRegistry) SetSelfURLs(urls []string) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.self.URLs = append([]string(nil), urls...)
	r.syncAutoLoopbackTestLocked()
}

// UpsertDiscovered records a peer discovered via unauthenticated mDNS, ignoring self announcements.
// For already-paired peers, unauthenticated mDNS is NEVER permitted to overwrite URLs, TLS state,
// hostname, name, or SigningKeyFP; new candidate URLs are forwarded to verified-ping hooks instead.
func (r *PeerRegistry) UpsertDiscovered(info NodeInfo) {
	r.upsertPeer(info, false)
}

func (r *PeerRegistry) upsertVerifiedPeer(info NodeInfo) {
	r.upsertPeer(info, true)
}

func (r *PeerRegistry) upsertPeer(info NodeInfo, verified bool) {
	key := peerKey(info)
	if key == "" {
		return
	}

	var (
		onlineFns     []func(NodeInfo)
		updatedFns    []func(NodeInfo)
		candURLFns    []func(string, []string)
		candidateURLs []string
		candNodeID    string
		snapshot      NodeInfo
		becameOnline  bool
		updated       bool
	)

	r.mu.Lock()
	if r.isSelfLocked(info) {
		isClone := info.NodeID != "" &&
			strings.EqualFold(info.NodeID, r.self.NodeID) &&
			info.BootNonce != "" &&
			r.self.BootNonce != "" &&
			info.BootNonce != r.self.BootNonce
		var cloneFns []func(NodeInfo)
		if isClone && len(r.onCloneDetectedFns) > 0 {
			cloneFns = make([]func(NodeInfo), len(r.onCloneDetectedFns))
			copy(cloneFns, r.onCloneDetectedFns)
		}
		r.mu.Unlock()
		if isClone {
			if r.logger != nil {
				r.logger.Error("SECURITY ALERT: duplicate NodeID with different boot_nonce detected on LAN (cloned VM or copied signing key)",
					"node_id", info.NodeID,
					"local_boot_nonce", r.self.BootNonce,
					"remote_boot_nonce", info.BootNonce,
					"remote_urls", info.URLs,
				)
			}
			for _, fn := range cloneFns {
				fn(cloneNodeInfo(info))
			}
		}
		return
	}

	now := r.now().UTC()
	allowLoop := r.allowLoopbackLocked()
	sanitizedURLs := filterRemotePeerURLsWithLoopback(info.URLs, allowLoop)
	existing, ok := r.peers[key]
	if !ok {
		cp := cloneNodeInfo(info)
		cp.URLs = sanitizedURLs
		cp.Online = true
		cp.LastSeenAt = now
		r.peers[key] = &cp
		becameOnline = true
		snapshot = cloneNodeInfo(cp)
	} else if existing.Paired && !verified {
		wasOnline := existing.Online
		if info.Version != "" && info.Version != existing.Version {
			existing.Version = info.Version
			updated = true
		}
		// Never trust unauthenticated mDNS to overwrite existing.URLs, existing.TLS,
		// existing.Hostname, existing.Name, or existing.SigningKeyFP on a paired peer.
		for _, u := range sanitizedURLs {
			if existing.TLS && !strings.HasPrefix(strings.ToLower(u), "https://") {
				continue
			}
			if !wasOnline || !containsURLFold(existing.URLs, u) {
				candidateURLs = append(candidateURLs, u)
			}
		}
		if len(candidateURLs) > 0 && existing.NodeID != "" && len(r.onPeerCandidateURLHooks) > 0 {
			candNodeID = existing.NodeID
			candURLFns = make([]func(string, []string), len(r.onPeerCandidateURLHooks))
			copy(candURLFns, r.onPeerCandidateURLHooks)
		}
		existing.Online = true
		existing.LastSeenAt = now
		if !wasOnline {
			becameOnline = true
			updated = false
			snapshot = cloneNodeInfo(*existing)
		} else if updated {
			snapshot = cloneNodeInfo(*existing)
		}
	} else {
		wasOnline := existing.Online
		if info.Name != "" && info.Name != existing.Name {
			existing.Name = info.Name
			updated = true
		}
		if info.Hostname != "" && info.Hostname != existing.Hostname {
			existing.Hostname = info.Hostname
			updated = true
		}
		if info.OS != "" && info.OS != existing.OS {
			existing.OS = info.OS
			updated = true
		}
		if info.Arch != "" && info.Arch != existing.Arch {
			existing.Arch = info.Arch
			updated = true
		}
		if info.Version != "" && info.Version != existing.Version {
			existing.Version = info.Version
			updated = true
		}
		nextURLs := sanitizedURLs
		if existing.Paired && existing.TLS {
			nextURLs = filterPeerURLsForTLS(nextURLs, true)
		}
		if len(nextURLs) > 0 && !equalStringSlices(existing.URLs, nextURLs) {
			existing.URLs = nextURLs
			updated = true
		}
		// Never downgrade TLS from true -> false on a paired peer even on verified probes.
		if info.TLS != existing.TLS && !(existing.Paired && existing.TLS && !info.TLS) {
			existing.TLS = info.TLS
			updated = true
		}
		if info.SigningKeyFP != "" && info.SigningKeyFP != existing.SigningKeyFP && !existing.Paired {
			existing.SigningKeyFP = info.SigningKeyFP
			updated = true
		}
		existing.Online = true
		existing.LastSeenAt = now
		if !wasOnline {
			becameOnline = true
			updated = false
			snapshot = cloneNodeInfo(*existing)
		} else if updated {
			snapshot = cloneNodeInfo(*existing)
		}
	}
	if becameOnline && len(r.onPeerOnlineHooks) > 0 {
		onlineFns = make([]func(NodeInfo), len(r.onPeerOnlineHooks))
		copy(onlineFns, r.onPeerOnlineHooks)
	}
	if updated && len(r.onPeerUpdatedHooks) > 0 {
		updatedFns = make([]func(NodeInfo), len(r.onPeerUpdatedHooks))
		copy(updatedFns, r.onPeerUpdatedHooks)
	}
	r.mu.Unlock()

	for _, fn := range candURLFns {
		fn(candNodeID, append([]string(nil), candidateURLs...))
	}
	for _, fn := range onlineFns {
		fn(cloneNodeInfo(snapshot))
	}
	for _, fn := range updatedFns {
		fn(cloneNodeInfo(snapshot))
	}
}

func containsURLFold(haystack []string, needle string) bool {
	for _, u := range haystack {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(u), "/"), strings.TrimRight(strings.TrimSpace(needle), "/")) {
			return true
		}
	}
	return false
}

// IngestPassiveEvent processes an unsolicited mDNS announcement (Online=true) or RFC 6762
// TTL=0 goodbye packet (Online=false) for sub-second LAN peer presence transitions.
func (r *PeerRegistry) IngestPassiveEvent(ev mdns.PeerEvent) {
	if ev.Online {
		r.UpsertDiscovered(nodeInfoFromMDNSPeer(ev.Peer))
		return
	}

	info := nodeInfoFromMDNSPeer(ev.Peer)
	var (
		offlineFns []func(NodeInfo)
		wentOff    []NodeInfo
	)

	r.mu.Lock()
	if r.isSelfLocked(info) {
		r.mu.Unlock()
		return
	}

	// Match goodbye by NodeID first, falling back to hostname or instance name when
	// Apple mDNSResponder/Avahi sends PTR-only or SRV-only TTL=0 goodbyes without TXT.
	if info.NodeID != "" {
		key := "id:" + strings.ToLower(info.NodeID)
		if p, ok := r.peers[key]; ok && p.Online {
			p.Online = false
			wentOff = append(wentOff, cloneNodeInfo(*p))
		}
	} else {
		hostNorm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(info.Hostname), "."))
		instNorm := strings.ToLower(strings.TrimSpace(ev.Peer.InstanceName))
		for _, p := range r.peers {
			if !p.Online {
				continue
			}
			pHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Hostname), "."))
			pName := strings.ToLower(strings.TrimSpace(p.Name))
			matched := (hostNorm != "" && pHost == hostNorm) ||
				(instNorm != "" && (pName == instNorm || instNorm == "go-share ("+pName+")"))
			if matched {
				p.Online = false
				wentOff = append(wentOff, cloneNodeInfo(*p))
			}
		}
	}
	if len(wentOff) > 0 && len(r.onPeerOfflineHooks) > 0 {
		offlineFns = make([]func(NodeInfo), len(r.onPeerOfflineHooks))
		copy(offlineFns, r.onPeerOfflineHooks)
	}
	r.mu.Unlock()

	for _, snap := range wentOff {
		for _, fn := range offlineFns {
			fn(cloneNodeInfo(snap))
		}
	}
}

// MarkStaleOffline transitions peers not seen within ttl to Online=false, fires onPeerOffline
// hooks for peers that transitioned offline, and evicts unpaired peers offline longer than 3*ttl.
func (r *PeerRegistry) MarkStaleOffline(ttl time.Duration) int {
	if ttl <= 0 {
		ttl = DefaultPeerTTL
	}

	var (
		wentOff    []NodeInfo
		offlineFns []func(NodeInfo)
	)

	r.mu.Lock()
	now := r.now().UTC()
	changed := 0
	for k, p := range r.peers {
		age := now.Sub(p.LastSeenAt)
		if age >= ttl && p.Online {
			p.Online = false
			changed++
			wentOff = append(wentOff, cloneNodeInfo(*p))
		}
		if !p.Paired && age >= 3*ttl {
			delete(r.peers, k)
		}
	}
	if len(wentOff) > 0 && len(r.onPeerOfflineHooks) > 0 {
		offlineFns = make([]func(NodeInfo), len(r.onPeerOfflineHooks))
		copy(offlineFns, r.onPeerOfflineHooks)
	}
	r.mu.Unlock()

	for _, snap := range wentOff {
		for _, fn := range offlineFns {
			fn(cloneNodeInfo(snap))
		}
	}
	return changed
}

// SetPaired updates the paired status of a peer in the registry.
func (r *PeerRegistry) SetPaired(nodeID string, paired bool) {
	var (
		updatedFns []func(NodeInfo)
		snapshot   NodeInfo
		changed    bool
	)
	r.mu.Lock()
	key := "id:" + strings.ToLower(nodeID)
	if p, ok := r.peers[key]; ok && p.Paired != paired {
		p.Paired = paired
		changed = true
		snapshot = cloneNodeInfo(*p)
		if len(r.onPeerUpdatedHooks) > 0 {
			updatedFns = make([]func(NodeInfo), len(r.onPeerUpdatedHooks))
			copy(updatedFns, r.onPeerUpdatedHooks)
		}
	}
	r.mu.Unlock()

	if changed {
		for _, fn := range updatedFns {
			fn(cloneNodeInfo(snapshot))
		}
	}
}

// MarkTrustedPeer inserts or updates a cryptographically paired peer in the registry.
func (r *PeerRegistry) MarkTrustedPeer(tp domain.TrustedPeer) {
	var (
		onlineFns    []func(NodeInfo)
		updatedFns   []func(NodeInfo)
		snapshot     NodeInfo
		becameOnline bool
		updated      bool
	)

	r.mu.Lock()
	key := "id:" + strings.ToLower(tp.NodeID)
	allowLoop := r.allowLoopbackLocked()
	reqHTTPS := peerRequiresHTTPS(tp)
	sanitizedURLs := filterPeerURLsForTLS(filterRemotePeerURLsWithLoopback(tp.BaseURLs, allowLoop), reqHTTPS)
	if existing, ok := r.peers[key]; ok {
		wasOnline := existing.Online
		if !existing.Paired {
			existing.Paired = true
			updated = true
		}
		if reqHTTPS && !existing.TLS {
			existing.TLS = true
			updated = true
		}
		if tp.Name != "" && tp.Name != existing.Name {
			existing.Name = tp.Name
			updated = true
		}
		if tp.Hostname != "" && tp.Hostname != existing.Hostname {
			existing.Hostname = tp.Hostname
			updated = true
		}
		if len(sanitizedURLs) > 0 && !equalStringSlices(existing.URLs, sanitizedURLs) {
			existing.URLs = sanitizedURLs
			updated = true
		} else if existing.TLS {
			filteredExisting := filterPeerURLsForTLS(existing.URLs, true)
			if !equalStringSlices(existing.URLs, filteredExisting) {
				existing.URLs = filteredExisting
				updated = true
			}
		}
		if tp.FingerprintSHA384 != existing.SigningKeyFP {
			existing.SigningKeyFP = tp.FingerprintSHA384
			updated = true
		}
		existing.Online = true
		existing.LastSeenAt = r.now().UTC()
		snapshot = cloneNodeInfo(*existing)
		if !wasOnline {
			becameOnline = true
			updated = false
		}
	} else {
		np := &NodeInfo{
			NodeID:       tp.NodeID,
			Name:         tp.Name,
			Hostname:     tp.Hostname,
			OS:           tp.OS,
			Arch:         tp.Arch,
			URLs:         sanitizedURLs,
			TLS:          reqHTTPS,
			SigningKeyFP: tp.FingerprintSHA384,
			Paired:       true,
			Online:       true,
			LastSeenAt:   r.now().UTC(),
		}
		r.peers[key] = np
		snapshot = cloneNodeInfo(*np)
		becameOnline = true
	}
	if becameOnline && len(r.onPeerOnlineHooks) > 0 {
		onlineFns = make([]func(NodeInfo), len(r.onPeerOnlineHooks))
		copy(onlineFns, r.onPeerOnlineHooks)
	}
	if updated && len(r.onPeerUpdatedHooks) > 0 {
		updatedFns = make([]func(NodeInfo), len(r.onPeerUpdatedHooks))
		copy(updatedFns, r.onPeerUpdatedHooks)
	}
	r.mu.Unlock()

	for _, fn := range onlineFns {
		fn(cloneNodeInfo(snapshot))
	}
	for _, fn := range updatedFns {
		fn(cloneNodeInfo(snapshot))
	}
}

// LoadTrustedPeers hydrates the registry on startup with previously paired peers.
func (r *PeerRegistry) LoadTrustedPeers(peers []domain.TrustedPeer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	allowLoop := r.allowLoopbackLocked()
	for _, tp := range peers {
		key := "id:" + strings.ToLower(tp.NodeID)
		reqHTTPS := peerRequiresHTTPS(tp)
		sanitizedURLs := filterPeerURLsForTLS(filterRemotePeerURLsWithLoopback(tp.BaseURLs, allowLoop), reqHTTPS)
		if existing, ok := r.peers[key]; ok {
			existing.Paired = true
			if reqHTTPS {
				existing.TLS = true
				existing.URLs = filterPeerURLsForTLS(existing.URLs, true)
			}
			if len(sanitizedURLs) > 0 {
				existing.URLs = sanitizedURLs
			}
			if tp.FingerprintSHA384 != "" {
				existing.SigningKeyFP = tp.FingerprintSHA384
			}
			continue
		}
		r.peers[key] = &NodeInfo{
			NodeID:       tp.NodeID,
			Name:         tp.Name,
			Hostname:     tp.Hostname,
			OS:           tp.OS,
			Arch:         tp.Arch,
			URLs:         sanitizedURLs,
			TLS:          reqHTTPS,
			SigningKeyFP: tp.FingerprintSHA384,
			Paired:       true,
			Online:       false,
			LastSeenAt:   tp.PairedAt,
		}
	}
}

// ListPeers returns all known LAN peers sorted with paired & online peers first.
func (r *PeerRegistry) ListPeers() []NodeInfo {
	r.mu.RLock()
	defer r.mu.RUnlock()

	out := make([]NodeInfo, 0, len(r.peers))
	for _, p := range r.peers {
		out = append(out, cloneNodeInfo(*p))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Paired != out[j].Paired {
			return out[i].Paired
		}
		if out[i].Online != out[j].Online {
			return out[i].Online
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// ScanNow triggers an immediate on-demand discovery pass using default browse timeout
// and peer TTL (suitable for POST /api/v1/nearby/scan).
func (r *PeerRegistry) ScanNow(ctx context.Context) error {
	return r.ScanOnce(ctx, DefaultBrowseTimeout, DefaultPeerTTL)
}

// ScanOnce runs a single mDNS discovery pass plus direct HTTP/HTTPS liveness probes for
// paired peers, then updates peer online/offline state.
func (r *PeerRegistry) ScanOnce(ctx context.Context, browseTimeout, peerTTL time.Duration) error {
	if browseTimeout <= 0 {
		browseTimeout = DefaultBrowseTimeout
	}
	if peerTTL <= 0 {
		peerTTL = DefaultPeerTTL
	}

	r.mu.RLock()
	browse := r.browseFn
	mdnsEnabled := r.mdnsEnabled
	r.mu.RUnlock()

	var browseErr error
	if mdnsEnabled && browse != nil {
		discovered, err := browse(ctx, mdns.DefaultServiceType, browseTimeout)
		if err != nil {
			browseErr = err
		} else {
			for _, p := range discovered {
				r.UpsertDiscovered(nodeInfoFromMDNSPeer(p))
			}
		}
	}

	// Always fall back to direct HTTP/HTTPS probing for paired peers so nodes stay online
	// even on Wi-Fi routers or firewalls that drop UDP 5353 mDNS multicast packets.
	r.ProbePairedPeers(ctx)

	r.MarkStaleOffline(peerTTL)
	return browseErr
}

type probeCandidate struct {
	nodeID      string
	urls        []string
	caCertPEM   []byte
	trustedPeer *domain.TrustedPeer
}

// ProbePairedPeers directly probes paired peers via GET /api/v1/mesh/self when they were not
// just refreshed by mDNS, marking reachable peers online and firing onPeerOnline hooks.
func (r *PeerRegistry) ProbePairedPeers(ctx context.Context) {
	if ctx.Err() != nil {
		return
	}

	r.mu.RLock()
	lister := r.trustedPeerLister
	now := r.now().UTC()
	selfID := r.self.NodeID
	probeTimeout := r.probeTimeout
	allowLoop := r.allowLoopbackLocked()
	if probeTimeout <= 0 {
		probeTimeout = DefaultProbeTimeout
	}
	registryPeers := make(map[string]NodeInfo, len(r.peers))
	for k, p := range r.peers {
		registryPeers[k] = cloneNodeInfo(*p)
	}
	r.mu.RUnlock()

	var candidates []probeCandidate
	seenKeys := make(map[string]struct{})

	if lister != nil {
		if trusted, err := lister(ctx); err == nil {
			for _, tp := range trusted {
				if tp.NodeID == "" || strings.EqualFold(tp.NodeID, selfID) {
					continue
				}
				key := "id:" + strings.ToLower(tp.NodeID)
				seenKeys[key] = struct{}{}

				var mergedURLs []string
				if regPeer, ok := registryPeers[key]; ok {
					if regPeer.Online && now.Sub(regPeer.LastSeenAt) < probeFreshnessWindow {
						continue
					}
					mergedURLs = append(mergedURLs, regPeer.URLs...)
				}
				mergedURLs = append(mergedURLs, tp.BaseURLs...)
				reqHTTPS := peerRequiresHTTPS(tp)
				urls := filterPeerURLsForTLS(orderedDialURLsWithLoopback(mergedURLs, allowLoop), reqHTTPS)
				if len(urls) == 0 {
					continue
				}
				tpCopy := tp.Clone()
				candidates = append(candidates, probeCandidate{
					nodeID:      tp.NodeID,
					urls:        urls,
					caCertPEM:   append([]byte(nil), tp.CACertPEM...),
					trustedPeer: &tpCopy,
				})
			}
		}
	}

	// Also probe any paired peer present in memory if no TrustedPeerLister was wired (or as fallback).
	for key, p := range registryPeers {
		if !p.Paired || p.NodeID == "" || strings.EqualFold(p.NodeID, selfID) {
			continue
		}
		if _, already := seenKeys[key]; already {
			continue
		}
		if p.Online && now.Sub(p.LastSeenAt) < probeFreshnessWindow {
			continue
		}
		urls := filterPeerURLsForTLS(orderedDialURLsWithLoopback(p.URLs, allowLoop), p.TLS)
		if len(urls) == 0 {
			continue
		}
		candidates = append(candidates, probeCandidate{
			nodeID: p.NodeID,
			urls:   urls,
		})
	}

	if len(candidates) == 0 {
		return
	}

	sem := make(chan struct{}, maxConcurrentProbes)
	var wg sync.WaitGroup
	for _, cand := range candidates {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(c probeCandidate) {
			defer wg.Done()
			defer func() { <-sem }()
			r.probeSinglePeer(ctx, c, probeTimeout)
		}(cand)
	}
	wg.Wait()
}

func (r *PeerRegistry) probeSinglePeer(ctx context.Context, cand probeCandidate, timeout time.Duration) {
	r.mu.RLock()
	upserter := r.trustedPeerUpserter
	bootstrapPort := r.caBootstrapPort
	nowFn := r.now
	allowLoop := r.allowLoopbackLocked()
	r.mu.RUnlock()

	requireHTTPS := len(bytes.TrimSpace(cand.caCertPEM)) > 0 || (cand.trustedPeer != nil && peerRequiresHTTPS(*cand.trustedPeer))
	client := newPeerHTTPClientWithLoopback(cand.caCertPEM, timeout, allowLoop)
	for _, base := range cand.urls {
		if ctx.Err() != nil {
			return
		}
		if requireHTTPS && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(base)), "https://") {
			continue
		}
		pctx, cancel := context.WithTimeout(ctx, timeout)
		req, err := http.NewRequestWithContext(pctx, http.MethodGet, strings.TrimRight(base, "/")+"/api/v1/mesh/self", nil)
		if err != nil {
			cancel()
			continue
		}
		resp, err := client.Do(req)
		if err != nil {
			if isUnknownAuthorityError(err) && cand.trustedPeer != nil && len(cand.trustedPeer.SigningPublicKey) > 0 {
				upgraded := r.tryVerifiedCAUpgrade(ctx, cand, base, bootstrapPort, timeout, nowFn, upserter, allowLoop)
				cancel()
				if upgraded {
					return
				}
				continue
			}
			cancel()
			continue
		}
		// If a legacy plain-HTTP paired peer returns a same-host redirect to HTTPS, verify ML-DSA-87 CA attestation before upgrading.
		if !requireHTTPS &&
			(resp.StatusCode == http.StatusMovedPermanently ||
				resp.StatusCode == http.StatusFound ||
				resp.StatusCode == http.StatusTemporaryRedirect ||
				resp.StatusCode == http.StatusPermanentRedirect) &&
			cand.trustedPeer != nil && len(cand.trustedPeer.SigningPublicKey) > 0 {
			locURL, locErr := resp.Location()
			_ = resp.Body.Close()
			cancel()
			if locErr == nil && locURL != nil && strings.EqualFold(locURL.Scheme, "https") && strings.EqualFold(locURL.Hostname(), req.URL.Hostname()) {
				httpsOrigin := "https://" + locURL.Host
				if isSafePeerBaseURLWithLoopback(httpsOrigin, allowLoop) {
					if r.tryVerifiedCAUpgrade(ctx, cand, httpsOrigin, bootstrapPort, timeout, nowFn, upserter, allowLoop) {
						return
					}
				}
			}
			continue
		}
		var info NodeInfo
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info)
		finalBase := effectiveOrigin(resp, base)
		_ = resp.Body.Close()
		cancel()

		if resp.StatusCode != http.StatusOK || decodeErr != nil {
			continue
		}
		if info.NodeID == "" || !strings.EqualFold(info.NodeID, cand.nodeID) {
			continue
		}
		if requireHTTPS {
			info.TLS = true
		}

		// Preserve the peer's advertised URLs (filtered of remote loopback) and ensure the
		// URL that just answered stays present.
		info.CAAttestation = nil
		info.URLs = filterPeerURLsForTLS(filterRemotePeerURLsWithLoopback(append(info.URLs, finalBase), allowLoop), requireHTTPS)
		r.upsertVerifiedPeer(info)
		return
	}
}

// tryVerifiedCAUpgrade fetches a peer's candidate Root CA, probes GET /api/v1/mesh/self over strict TLS
// pinned to that CA, and ONLY persists the CA if the peer's ML-DSA-87 CAAttestation verifies against
// the already-paired SigningPublicKey.
func (r *PeerRegistry) tryVerifiedCAUpgrade(
	ctx context.Context,
	cand probeCandidate,
	baseURL string,
	bootstrapPort string,
	timeout time.Duration,
	nowFn func() time.Time,
	upserter TrustedPeerUpserter,
	allowLoopback bool,
) bool {
	caPEM, _, _, err := fetchBootstrapCAWithAttestation(ctx, baseURL, bootstrapPort, timeout, allowLoopback)
	if err != nil {
		return false
	}

	pctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	candClient := newPeerHTTPClientWithLoopback(caPEM, timeout, allowLoopback)
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/mesh/self", nil)
	if err != nil {
		return false
	}
	resp, err := candClient.Do(req)
	if err != nil {
		return false
	}
	var info NodeInfo
	decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&info)
	finalBase := effectiveOrigin(resp, baseURL)
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK || decodeErr != nil {
		return false
	}
	if info.NodeID == "" || !strings.EqualFold(info.NodeID, cand.nodeID) {
		return false
	}

	if err := VerifyCAAttestation(cand.trustedPeer, info.CAAttestation, caPEM, nowFn()); err != nil {
		if r.logger != nil {
			r.logger.Warn("rejected unverified peer Root CA upgrade", "node_id", cand.nodeID, "url", baseURL, "error", err)
		}
		return false
	}

	mergedURLs := filterPeerURLsForTLS(filterRemotePeerURLsWithLoopback(append(info.URLs, finalBase), allowLoopback), true)
	if upserter != nil {
		updated := cand.trustedPeer.Clone()
		updated.CACertPEM = append([]byte(nil), caPEM...)
		updated.BaseURLs = prependUniqueURL(finalBase, filterPeerURLsForTLS(filterRemotePeerURLsWithLoopback(append(mergedURLs, updated.BaseURLs...), allowLoopback), true))
		if err := upserter(ctx, &updated); err != nil && r.logger != nil {
			r.logger.Warn("failed to persist verified peer Root CA upgrade", "node_id", cand.nodeID, "error", err)
		}
	}
	if r.logger != nil {
		r.logger.Info("verified ML-DSA-87 CA attestation and pinned upgraded TLS Root CA for paired peer",
			"node_id", cand.nodeID,
			"name", cand.trustedPeer.Name,
			"url", finalBase,
		)
	}

	info.CAAttestation = nil
	info.TLS = true
	info.URLs = mergedURLs
	r.upsertVerifiedPeer(info)
	return true
}

func effectiveOrigin(resp *http.Response, fallbackBase string) string {
	if resp != nil && resp.Request != nil && resp.Request.URL != nil && resp.Request.URL.Host != "" {
		return resp.Request.URL.Scheme + "://" + resp.Request.URL.Host
	}
	return fallbackBase
}

// StartWatcher launches a background goroutine that periodically scans the LAN via mDNS
// and probes paired peers over HTTP/HTTPS until ctx is cancelled.
func (r *PeerRegistry) StartWatcher(ctx context.Context, interval, browseTimeout, peerTTL time.Duration) {
	if interval <= 0 {
		interval = DefaultBrowseInterval
	}
	if browseTimeout <= 0 {
		browseTimeout = DefaultBrowseTimeout
	}
	if peerTTL <= 0 {
		peerTTL = DefaultPeerTTL
	}

	scanBudget := browseTimeout + 5*time.Second

	go func() {
		// Initial immediate discovery + paired-peer HTTP liveness pass.
		scanCtx, cancel := context.WithTimeout(ctx, scanBudget)
		if err := r.ScanOnce(scanCtx, browseTimeout, peerTTL); err != nil && r.logger != nil {
			r.logger.Debug("initial LAN peer scan unavailable", "error", err)
		}
		cancel()

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				sctx, scancel := context.WithTimeout(ctx, scanBudget)
				if err := r.ScanOnce(sctx, browseTimeout, peerTTL); err != nil && r.logger != nil {
					r.logger.Debug("periodic LAN peer scan error", "error", err)
				}
				scancel()
			}
		}
	}()
}

func (r *PeerRegistry) isSelfLocked(info NodeInfo) bool {
	if r.self.NodeID != "" && info.NodeID != "" && strings.EqualFold(r.self.NodeID, info.NodeID) {
		return true
	}
	if r.self.Hostname != "" && info.Hostname != "" && strings.EqualFold(r.self.Hostname, info.Hostname) {
		// Only match by hostname when NodeID wasn't provided (legacy v0.1.0 peers).
		if info.NodeID == "" {
			return true
		}
	}
	return false
}

func peerKey(info NodeInfo) string {
	if info.NodeID != "" {
		return "id:" + strings.ToLower(info.NodeID)
	}
	if len(info.URLs) > 0 {
		return "url:" + strings.ToLower(info.URLs[0])
	}
	if info.Hostname != "" {
		return "host:" + strings.ToLower(info.Hostname)
	}
	return ""
}

func nodeInfoFromMDNSPeer(p mdns.DiscoveredPeer) NodeInfo {
	tlsEnabled := strings.EqualFold(p.TXT["tls"], "true")
	scheme := "http"
	if tlsEnabled {
		scheme = "https"
	}

	urls := make([]string, 0, len(p.Addrs)+1)
	if host := strings.TrimSuffix(strings.TrimSpace(p.Hostname), "."); host != "" && p.Port > 0 {
		urls = append(urls, fmt.Sprintf("%s://%s:%d", scheme, host, p.Port))
	}
	for _, addr := range p.Addrs {
		if p.Port > 0 {
			urls = append(urls, fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(addr.String(), strconv.Itoa(int(p.Port)))))
		}
	}
	if len(urls) == 0 {
		if u := p.URL(); u != "" {
			urls = append(urls, u)
		}
	}

	name := strings.TrimSpace(p.TXT["node_name"])
	if name == "" {
		name = strings.TrimSpace(p.InstanceName)
	}
	return NodeInfo{
		NodeID:       strings.TrimSpace(p.TXT["node_id"]),
		Name:         name,
		Hostname:     strings.TrimSuffix(strings.TrimSpace(p.Hostname), "."),
		OS:           strings.TrimSpace(p.TXT["os"]),
		Arch:         strings.TrimSpace(p.TXT["arch"]),
		Version:      strings.TrimSpace(p.TXT["version"]),
		URLs:         urls,
		TLS:          tlsEnabled,
		SigningKeyFP: strings.TrimSpace(p.TXT["pqc_fp"]),
		BootNonce:    strings.TrimSpace(p.TXT["boot_nonce"]),
		Online:       true,
	}
}

func cloneNodeInfo(n NodeInfo) NodeInfo {
	cp := n
	if n.URLs != nil {
		cp.URLs = append([]string(nil), n.URLs...)
	} else {
		cp.URLs = []string{}
	}
	return cp
}

func equalStringSlices(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// IsSafePeerBaseURL validates that raw is an http:// or https:// base URL without userinfo, query,
// fragment, or non-root path, and rejects loopback (127.0.0.0/8, ::1, localhost), zero-network (0.0.0.0/8),
// cloud-metadata / link-local (169.254.0.0/16, fe80::/10), unspecified (0.0.0.0, ::), broadcast,
// and multicast destinations to prevent mesh SSRF.
func IsSafePeerBaseURL(raw string) bool {
	return isSafePeerBaseURLWithLoopback(raw, isLoopbackTestAllowed())
}

func isSafePeerBaseURLWithLoopback(raw string, allowLoopback bool) bool {
	u := strings.TrimRight(strings.TrimSpace(raw), "/")
	if u == "" {
		return false
	}
	for _, r := range u {
		if r <= 0x20 || r == 0x7f {
			return false
		}
	}
	parsed, err := url.Parse(u)
	if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		return false
	}
	if parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return false
	}
	if parsed.Path != "" && parsed.Path != "/" {
		return false
	}
	if portStr := parsed.Port(); portStr != "" {
		port, err := strconv.Atoi(portStr)
		if err != nil || port < 1 || port > 65535 {
			return false
		}
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return false
	}
	if !allowLoopback && (host == "localhost" || strings.HasSuffix(host, ".localhost")) {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return isSafePeerResolvedIP(addr, allowLoopback)
	}
	return true
}

func isSafePeerResolvedIP(addr netip.Addr, allowLoopback bool) bool {
	unmapped := addr.Unmap()
	if !unmapped.IsValid() {
		return false
	}
	if unmapped.IsUnspecified() || unmapped.IsMulticast() || unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() {
		return false
	}
	if unmapped.Is4() {
		b := unmapped.As4()
		if b[0] == 0 || b == [4]byte{255, 255, 255, 255} {
			return false
		}
	}
	if !allowLoopback && unmapped.IsLoopback() {
		return false
	}
	return true
}

// filterRemotePeerURLs trims, deduplicates, rejects unsafe SSRF/non-base URLs, and unconditionally
// drops loopback addresses (127.0.0.1, ::1, localhost) without ever falling back to loopback.
func filterRemotePeerURLs(urls []string) []string {
	return filterRemotePeerURLsWithLoopback(urls, isLoopbackTestAllowed())
}

func filterRemotePeerURLsWithLoopback(urls []string, allowLoopback bool) []string {
	if len(urls) == 0 {
		return nil
	}
	deduped := make([]string, 0, len(urls))
	seen := make(map[string]struct{}, len(urls))
	hasNonLoopback := false

	for _, raw := range urls {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if !isSafePeerBaseURLWithLoopback(u, allowLoopback) {
			continue
		}
		if !allowLoopback && isLoopbackURL(u) {
			continue
		}
		key := strings.ToLower(u)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		deduped = append(deduped, u)
		if !isLoopbackURL(u) {
			hasNonLoopback = true
		}
	}
	if !allowLoopback {
		return deduped
	}
	if !hasNonLoopback {
		return deduped
	}
	out := make([]string, 0, len(deduped))
	for _, u := range deduped {
		if !isLoopbackURL(u) {
			out = append(out, u)
		}
	}
	return out
}

func peerRequiresHTTPS(peer domain.TrustedPeer) bool {
	if len(bytes.TrimSpace(peer.CACertPEM)) > 0 {
		return true
	}
	for _, raw := range peer.BaseURLs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "https://") {
			return true
		}
	}
	return false
}

func filterPeerURLsForTLS(urls []string, requireHTTPS bool) []string {
	if !requireHTTPS {
		return urls
	}
	out := make([]string, 0, len(urls))
	for _, u := range urls {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
			out = append(out, u)
		}
	}
	return out
}

// orderedDialURLs returns remote peer URLs ordered for fast, reliable direct dialing:
//  1. Direct non-loopback IP literals (e.g. https://192.168.0.129:8443)
//  2. Other non-.local hostnames
//  3. .local mDNS hostnames (fallback when a peer's DHCP IP changes)
func orderedDialURLs(urls []string) []string {
	return orderedDialURLsWithLoopback(urls, isLoopbackTestAllowed())
}

func orderedDialURLsWithLoopback(urls []string, allowLoopback bool) []string {
	filtered := filterRemotePeerURLsWithLoopback(urls, allowLoopback)
	if len(filtered) <= 1 {
		return filtered
	}
	out := append([]string(nil), filtered...)
	sort.SliceStable(out, func(i, j int) bool {
		pi, pj := dialURLPriority(out[i]), dialURLPriority(out[j])
		if pi != pj {
			return pi < pj
		}
		// Prefer https:// ahead of http:// within the same host priority tier.
		si := strings.HasPrefix(strings.ToLower(out[i]), "https://")
		sj := strings.HasPrefix(strings.ToLower(out[j]), "https://")
		if si != sj {
			return si
		}
		return false
	})
	return out
}

func orderedDialURLsForPeer(peer domain.TrustedPeer, allowLoopback bool) []string {
	ordered := orderedDialURLsWithLoopback(peer.BaseURLs, allowLoopback)
	return filterPeerURLsForTLS(ordered, peerRequiresHTTPS(peer))
}

func dialURLPriority(raw string) int {
	parsed, err := url.Parse(raw)
	if err != nil {
		return 3
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return 3
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.IsLoopback() {
			return 1
		}
		return 0
	}
	if strings.HasSuffix(host, ".local") {
		return 2
	}
	return 1
}

func isLoopbackURL(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		addr = addr.Unmap()
		if addr.IsLoopback() {
			return true
		}
		if addr.Is4() && addr.As4()[0] == 0 {
			return true
		}
	}
	return false
}
