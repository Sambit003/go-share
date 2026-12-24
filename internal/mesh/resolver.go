package mesh

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go-share/internal/discovery/mdns"
)

const (
	// DefaultLANTimeout is the strict 150ms fast-path budget before failing over from LAN to WAN overlay.
	DefaultLANTimeout = 150 * time.Millisecond

	// DefaultOverlayTimeout is the default TCP dial timeout for WAN overlay endpoints (Tailscale/Headscale).
	DefaultOverlayTimeout = 5 * time.Second

	// PathDirect indicates a non-.local host passed directly to the standard net.Dialer.
	PathDirect = "direct"

	// PathLAN indicates a *.local connection established over a direct LAN endpoint.
	PathLAN = "lan"

	// PathOverlay indicates a *.local connection established over a verified WAN overlay endpoint.
	PathOverlay = "overlay"
)

var (
	// ErrPeerNotFound is returned when a *.local host has no verified PeerDirectoryRecord and no live mDNS match.
	ErrPeerNotFound = errors.New("no verified peer directory record or live mDNS peer found for .local host")

	// ErrCertPinMismatch is returned when a TLS peer's presented/verified certificate chain does not match
	// the pinned CertSHA256 in its ML-DSA-87 signed PeerDirectoryRecord.
	ErrCertPinMismatch = errors.New("TLS certificate SHA-256 does not match pinned peer directory cert_sha256")
)

// ResolverOption configures a LocalFirstResolver.
type ResolverOption func(*LocalFirstResolver)

// WithDialer sets the underlying net.Dialer used for TCP dials.
func WithDialer(d *net.Dialer) ResolverOption {
	return func(r *LocalFirstResolver) {
		if d != nil {
			r.dialer = d
		}
	}
}

// WithDialFunc overrides the low-level TCP dial function (useful for deterministic latency/blackhole tests).
func WithDialFunc(fn func(ctx context.Context, network, addr string) (net.Conn, error)) ResolverOption {
	return func(r *LocalFirstResolver) {
		r.dialFn = fn
	}
}

// WithLANTimeout overrides the 150ms LAN-first fast-path timeout.
func WithLANTimeout(d time.Duration) ResolverOption {
	return func(r *LocalFirstResolver) {
		if d > 0 {
			r.LANTimeout = d
		}
	}
}

// WithOverlayTimeout overrides the WAN overlay fallback dial timeout.
func WithOverlayTimeout(d time.Duration) ResolverOption {
	return func(r *LocalFirstResolver) {
		if d > 0 {
			r.OverlayTimeout = d
		}
	}
}

// WithBrowseFunc overrides the mDNS browse implementation used when live mDNS fallback is enabled.
func WithBrowseFunc(fn BrowseFunc) ResolverOption {
	return func(r *LocalFirstResolver) {
		r.browseFn = fn
	}
}

// WithMDNSFallback toggles optional live mdns.Browse probing when a *.local host has no cached LAN addresses.
func WithMDNSFallback(enabled bool) ResolverOption {
	return func(r *LocalFirstResolver) {
		r.enableMDNS = enabled
	}
}

// WithUnknownOSFallback controls whether an unknown *.local hostname (not present in PeerDirectoryStore
// and not found via live mDNS) falls back to the OS net.Dialer. Known peers in PeerDirectoryStore NEVER
// consult OS DNS regardless of this setting.
func WithUnknownOSFallback(enabled bool) ResolverOption {
	return func(r *LocalFirstResolver) {
		r.allowUnknownOSFallback = enabled
	}
}

// LocalFirstResolver intercepts *.local hostnames at the application layer (before OS DNS is consulted),
// racing direct LAN connections within a strict 150ms budget before transparently failing over to
// ML-DSA-87 verified WAN overlay endpoints, with leaf/CA certificate pinning across both paths.
type LocalFirstResolver struct {
	dialer                 *net.Dialer
	dialFn                 func(ctx context.Context, network, addr string) (net.Conn, error)
	store                  *PeerDirectoryStore
	browseFn               BrowseFunc
	enableMDNS             bool
	allowUnknownOSFallback bool

	// LANTimeout bounds the direct LAN race before failing over to WAN overlay (default 150ms).
	LANTimeout time.Duration
	// OverlayTimeout bounds the WAN overlay dial attempt (default 5s).
	OverlayTimeout time.Duration

	mu             sync.RWMutex
	lastPath       string
	lastPathByHost map[string]string
}

// NewLocalFirstResolver builds a LocalFirstResolver backed by store with 150ms LAN-first failover.
func NewLocalFirstResolver(store *PeerDirectoryStore, opts ...ResolverOption) *LocalFirstResolver {
	r := &LocalFirstResolver{
		dialer: &net.Dialer{
			Timeout:   DefaultOverlayTimeout,
			KeepAlive: 30 * time.Second,
		},
		store:          store,
		browseFn:       mdns.Browse,
		LANTimeout:     DefaultLANTimeout,
		OverlayTimeout: DefaultOverlayTimeout,
		lastPathByHost: make(map[string]string),
	}
	for _, opt := range opts {
		if opt != nil {
			opt(r)
		}
	}
	return r
}

// Store returns the backing PeerDirectoryStore.
func (r *LocalFirstResolver) Store() *PeerDirectoryStore {
	return r.store
}

// LastPath returns the path selected by the most recent successful DialContext call
// ("lan", "overlay", or "direct").
func (r *LocalFirstResolver) LastPath() string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastPath
}

// LastPathFor returns the most recent path selected for a specific hostname.
func (r *LocalFirstResolver) LastPathFor(host string) string {
	norm := NormalizeLocalAlias(host)
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.lastPathByHost[norm]
}

func (r *LocalFirstResolver) recordPath(host, path string) {
	norm := NormalizeLocalAlias(host)
	r.mu.Lock()
	r.lastPath = path
	if norm != "" {
		r.lastPathByHost[norm] = path
	}
	r.mu.Unlock()
}

// DialContext intercepts *.local addresses before OS DNS is consulted:
//  1. Looks up a verified PeerDirectoryRecord by local_alias and concurrently races TCP dials to
//     cached lan_addrs (or a live mDNS probe if no cached LAN addrs exist) within LANTimeout (150ms).
//  2. If LAN succeeds, returns the direct connection immediately (LastPath() == "lan").
//  3. If LAN times out or errors, immediately dials verified overlay_addrs / overlay_fqdn within
//     OverlayTimeout (LastPath() == "overlay").
//
// Non-.local hosts pass through transparently to the underlying net.Dialer.
func (r *LocalFirstResolver) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if r.dialFn != nil {
		return r.dialFn(ctx, network, addr)
	}
	return r.dialer.DialContext(ctx, network, addr)
}

func (r *LocalFirstResolver) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		conn, dErr := r.dial(ctx, network, addr)
		if dErr == nil {
			r.recordPath(addr, PathDirect)
		}
		return conn, dErr
	}

	if !IsLocalAlias(host) {
		conn, dErr := r.dial(ctx, network, addr)
		if dErr == nil {
			r.recordPath(host, PathDirect)
		}
		return conn, dErr
	}

	normHost := NormalizeLocalAlias(host)
	lanTimeout := r.LANTimeout
	if lanTimeout <= 0 {
		lanTimeout = DefaultLANTimeout
	}
	overlayTimeout := r.OverlayTimeout
	if overlayTimeout <= 0 {
		overlayTimeout = DefaultOverlayTimeout
	}

	var (
		rec   PeerDirectoryRecord
		found bool
	)
	if r.store != nil {
		rec, found = r.store.LookupByAlias(normHost)
	}

	// Step 1: Strict LAN-first fast path (default 150ms total budget).
	var lanErr error
	lanCtx, lanCancel := context.WithTimeout(ctx, lanTimeout)
	lanTargets := normalizeDialTargets(rec.LANAddrs, port)
	if len(lanTargets) == 0 && r.enableMDNS && r.browseFn != nil {
		lanTargets = r.probeMDNSLANTargets(lanCtx, normHost, port)
	}
	if len(lanTargets) > 0 {
		var conn net.Conn
		conn, lanErr = r.dialFirst(lanCtx, network, lanTargets)
		lanCancel()
		if lanErr == nil && conn != nil {
			r.recordPath(normHost, PathLAN)
			return conn, nil
		}
	} else {
		lanCancel()
	}

	// Check parent context before proceeding to overlay fallback.
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Step 2: Verified WAN overlay fallback (Tailscale/Headscale overlay_addrs + overlay_fqdn).
	if found {
		overlayTargets := buildOverlayDialTargets(rec, port)
		if len(overlayTargets) > 0 {
			ovCtx, ovCancel := context.WithTimeout(ctx, overlayTimeout)
			conn, ovErr := r.dialFirst(ovCtx, network, overlayTargets)
			ovCancel()
			if ovErr == nil && conn != nil {
				r.recordPath(normHost, PathOverlay)
				return conn, nil
			}
			if lanErr != nil {
				return nil, fmt.Errorf("dial %s failed on LAN (%v) and WAN overlay (%w)", addr, lanErr, ovErr)
			}
			return nil, fmt.Errorf("dial %s failed on WAN overlay: %w", addr, ovErr)
		}
		if lanErr != nil {
			return nil, fmt.Errorf("dial %s failed on LAN and no overlay endpoints are advertised: %w", addr, lanErr)
		}
		return nil, fmt.Errorf("peer %s has no dialable LAN or overlay endpoints", normHost)
	}

	// Peer is not in the verified directory and live mDNS did not produce a reachable LAN connection.
	if r.allowUnknownOSFallback {
		conn, osErr := r.dial(ctx, network, addr)
		if osErr == nil {
			r.recordPath(normHost, PathDirect)
			return conn, nil
		}
		if lanErr != nil {
			return nil, fmt.Errorf("dial %s failed (mDNS LAN: %v; OS fallback: %w)", addr, lanErr, osErr)
		}
		return nil, osErr
	}
	if lanErr != nil {
		return nil, fmt.Errorf("dial %s failed on LAN: %w", addr, lanErr)
	}
	return nil, fmt.Errorf("%w: %s", ErrPeerNotFound, normHost)
}

func (r *LocalFirstResolver) probeMDNSLANTargets(ctx context.Context, normHost, defaultPort string) []string {
	deadline, ok := ctx.Deadline()
	budget := r.LANTimeout
	if ok {
		remaining := time.Until(deadline)
		if remaining <= 0 {
			return nil
		}
		// Reserve roughly half the remaining budget for the TCP handshake after mDNS discovery.
		budget = remaining / 2
		if budget < 15*time.Millisecond {
			budget = remaining
		}
	}
	browseCtx, cancel := context.WithTimeout(ctx, budget)
	defer cancel()

	peers, err := r.browseFn(browseCtx, mdns.DefaultServiceType, budget)
	if err != nil || len(peers) == 0 {
		return nil
	}

	seen := make(map[string]struct{})
	var targets []string
	for _, p := range peers {
		if NormalizeLocalAlias(p.Hostname) != normHost {
			continue
		}
		targetPort := defaultPort
		if targetPort == "" && p.Port > 0 {
			targetPort = strconv.Itoa(int(p.Port))
		}
		for _, ip := range p.Addrs {
			ip = ip.Unmap()
			if !ip.IsValid() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
				continue
			}
			hp := net.JoinHostPort(ip.String(), targetPort)
			if _, dup := seen[hp]; !dup {
				seen[hp] = struct{}{}
				targets = append(targets, hp)
			}
		}
	}
	return targets
}

// dialFirst concurrently dials every address in targets and returns the first established net.Conn,
// immediately cancelling all losing dials and closing any late-winning connections to prevent leaks.
func (r *LocalFirstResolver) dialFirst(ctx context.Context, network string, targets []string) (net.Conn, error) {
	if len(targets) == 0 {
		return nil, errors.New("no dial targets")
	}
	if len(targets) == 1 {
		return r.dial(ctx, network, targets[0])
	}

	raceCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var claimed atomic.Bool
	winCh := make(chan net.Conn, 1)
	errCh := make(chan error, len(targets))

	var wg sync.WaitGroup
	for _, target := range targets {
		wg.Add(1)
		go func(addr string) {
			defer wg.Done()
			conn, err := r.dial(raceCtx, network, addr)
			if err != nil {
				errCh <- err
				return
			}
			if claimed.CompareAndSwap(false, true) {
				cancel()
				winCh <- conn
				return
			}
			_ = conn.Close()
		}(target)
	}

	allDone := make(chan struct{})
	go func() {
		wg.Wait()
		close(allDone)
	}()

	select {
	case conn := <-winCh:
		return conn, nil
	case <-allDone:
		if !claimed.CompareAndSwap(false, true) {
			return <-winCh, nil
		}
		select {
		case err := <-errCh:
			return nil, err
		default:
			return nil, errors.New("all dial attempts failed")
		}
	case <-ctx.Done():
		cancel()
		if !claimed.CompareAndSwap(false, true) {
			conn := <-winCh
			_ = conn.Close()
		}
		return nil, ctx.Err()
	}
}

func normalizeDialTargets(addrs []string, fallbackPort string) []string {
	if len(addrs) == 0 {
		return nil
	}
	seen := make(map[string]struct{}, len(addrs))
	out := make([]string, 0, len(addrs))
	for _, raw := range addrs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		target := s
		if _, _, err := net.SplitHostPort(s); err != nil {
			if fallbackPort == "" {
				continue
			}
			target = net.JoinHostPort(strings.Trim(s, "[]"), fallbackPort)
		}
		if _, dup := seen[target]; !dup {
			seen[target] = struct{}{}
			out = append(out, target)
		}
	}
	return out
}

func buildOverlayDialTargets(rec PeerDirectoryRecord, fallbackPort string) []string {
	targets := normalizeDialTargets(rec.OverlayAddrs, fallbackPort)
	fqdn := NormalizeLocalAlias(rec.OverlayFQDN)
	if fqdn != "" && fallbackPort != "" {
		hp := net.JoinHostPort(fqdn, fallbackPort)
		dup := false
		for _, existing := range targets {
			if strings.EqualFold(existing, hp) {
				dup = true
				break
			}
		}
		if !dup {
			targets = append(targets, hp)
		}
	}
	return targets
}

// VerifyConnection enforces TLS certificate pinning (leaf or verified CA CertSHA256) for *.local
// peers present in PeerDirectoryStore on BOTH LAN and WAN overlay connections, preventing MITM
// or path-downgrade attacks.
func (r *LocalFirstResolver) VerifyConnection(cs tls.ConnectionState) error {
	serverName := NormalizeLocalAlias(cs.ServerName)
	if !IsLocalAlias(serverName) || r.store == nil {
		return nil
	}
	rec, ok := r.store.LookupByAlias(serverName)
	if !ok {
		return nil
	}
	pin := strings.ToLower(strings.TrimSpace(rec.CertSHA256))
	if pin == "" {
		return ErrCertPinMismatch
	}
	return verifyCertPin(pin, cs.VerifiedChains, cs.PeerCertificates)
}

func verifyCertPin(expectedSHA256 string, verifiedChains [][]*x509.Certificate, peerCerts []*x509.Certificate) error {
	want := []byte(strings.ToLower(strings.TrimSpace(expectedSHA256)))
	if len(want) == 0 {
		return ErrCertPinMismatch
	}
	matchesCert := func(c *x509.Certificate) bool {
		if c == nil || len(c.Raw) == 0 {
			return false
		}
		got := []byte(CertSHA256FromDER(c.Raw))
		return subtle.ConstantTimeCompare(got, want) == 1
	}

	// CA and intermediate pins are accepted ONLY via cryptographically verified chains.
	for _, chain := range verifiedChains {
		for _, c := range chain {
			if matchesCert(c) {
				return nil
			}
		}
	}
	// Leaf pins are checked ONLY against peerCerts[0], never unverified peerCerts[1:]
	// appended by an attacker in a TLS handshake.
	if len(peerCerts) > 0 && matchesCert(peerCerts[0]) {
		return nil
	}
	return ErrCertPinMismatch
}

// TLSConfig returns a cloned *tls.Config (enforcing at least TLS 1.3 and never setting InsecureSkipVerify)
// wired with r.VerifyConnection for peer certificate pinning across both LAN and WAN overlay paths.
func (r *LocalFirstResolver) TLSConfig(base *tls.Config) *tls.Config {
	var cfg *tls.Config
	if base != nil {
		cfg = base.Clone()
	} else {
		cfg = &tls.Config{}
	}
	if cfg.MinVersion == 0 || cfg.MinVersion < tls.VersionTLS13 {
		cfg.MinVersion = tls.VersionTLS13
	}
	prevVerify := cfg.VerifyConnection
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		if prevVerify != nil {
			if err := prevVerify(cs); err != nil {
				return err
			}
		}
		return r.VerifyConnection(cs)
	}
	return cfg
}
