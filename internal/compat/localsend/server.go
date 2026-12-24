package localsend

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
)

// Bridge owns the opt-in LocalSend v2.1 HTTPS listener, UDP multicast discovery,
// pending/active upload sessions, and outbound LocalSend client.
// When disabled, Bridge opens zero sockets and spawns zero goroutines.
type Bridge struct {
	parentCtx context.Context
	deps      BridgeDeps

	lifecycleMu sync.Mutex

	mu              sync.RWMutex
	enabled         bool
	running         bool
	port            int
	boundPort       int
	bindAddr        string
	multicastAddr   string
	disableUDP      bool
	alias           string
	pin             string
	autoAccept      bool
	targetFolder    string
	maxUploadBytes  int64
	approvalTimeout time.Duration
	idleReadTimeout time.Duration
	fingerprint     string
	lastError       string
	listenAddrs     []string

	srv       *http.Server
	listeners []net.Listener
	disc      *Discovery
	runCtx    context.Context
	runCancel context.CancelFunc
	wg        sync.WaitGroup

	sessionsMu sync.Mutex
	sessions   map[string]*uploadSession
	resolved   map[string]time.Time

	pinLimitMu  sync.Mutex
	pinFailures map[string][]time.Time

	prepareLimitMu sync.Mutex
	prepareTimes   map[string][]time.Time

	now func() time.Time
}

// NewBridge constructs a LocalSend v2.1 bridge in a stopped state (zero sockets opened).
// Call Start() explicitly when COMPAT_LOCALSEND / --compat=localsend is enabled, or toggle live via UpdateConfig.
func NewBridge(parentCtx context.Context, cfg BridgeConfig, deps BridgeDeps) *Bridge {
	if parentCtx == nil {
		parentCtx = context.Background()
	}
	port := cfg.Port
	if port < 0 || port > 65535 {
		port = DefaultPort
	}
	if port == 0 && strings.TrimSpace(cfg.BindAddr) == "" {
		port = DefaultPort
	}
	alias := strings.TrimSpace(cfg.Alias)
	if alias == "" {
		alias = "Go-Share"
	}
	targetFolder := strings.TrimSpace(cfg.TargetFolder)
	if targetFolder == "" {
		targetFolder = DefaultTargetFolder
	}
	if clean, err := domain.SanitizeFolderPath(targetFolder); err == nil && clean != "" {
		targetFolder = clean
	} else if err != nil {
		targetFolder = DefaultTargetFolder
	}
	approvalTimeout := cfg.ApprovalTimeout
	if approvalTimeout <= 0 {
		approvalTimeout = ApprovalTimeout
	}
	idleReadTimeout := cfg.IdleReadTimeout
	if idleReadTimeout <= 0 {
		idleReadTimeout = UploadIdleReadTimeout
	}
	mcast := strings.TrimSpace(cfg.MulticastAddr)
	if mcast == "" {
		mcast = DefaultMulticastAddr
	}
	return &Bridge{
		parentCtx:       parentCtx,
		deps:            deps,
		enabled:         cfg.Enabled,
		port:            port,
		bindAddr:        strings.TrimSpace(cfg.BindAddr),
		multicastAddr:   mcast,
		disableUDP:      cfg.DisableUDP,
		alias:           alias,
		pin:             strings.TrimSpace(cfg.PIN),
		autoAccept:      cfg.AutoAccept,
		targetFolder:    targetFolder,
		maxUploadBytes:  cfg.MaxUploadBytes,
		approvalTimeout: approvalTimeout,
		idleReadTimeout: idleReadTimeout,
		sessions:        make(map[string]*uploadSession),
		resolved:        make(map[string]time.Time),
		pinFailures:     make(map[string][]time.Time),
		prepareTimes:    make(map[string][]time.Time),
		now:             time.Now,
	}
}

// Start generates a fresh ephemeral TLS 1.3 cert, opens pure-LAN TCP listener(s) on the
// LocalSend port, and begins UDP multicast discovery on 224.0.0.167:<port>.
func (b *Bridge) Start() error {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()
	return b.startLocked()
}

func (b *Bridge) startLocked() error {
	b.mu.RLock()
	alreadyRunning := b.running
	port := b.port
	bindAddr := b.bindAddr
	mcastAddr := b.multicastAddr
	disableUDP := b.disableUDP
	b.mu.RUnlock()

	if alreadyRunning {
		return nil
	}

	tlsCfg, fingerprint, err := generateEphemeralTLS()
	if err != nil {
		b.setLastError(err.Error())
		return fmt.Errorf("generate ephemeral LocalSend TLS certificate: %w", err)
	}

	listeners, boundPort, listenAddrs, err := openLANListeners(bindAddr, port)
	if err != nil {
		b.setLastError(err.Error())
		return fmt.Errorf("bind LocalSend LAN listener: %w", err)
	}

	runCtx, runCancel := context.WithCancel(b.parentCtx)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/localsend/v2/info", b.handleInfo)
	mux.HandleFunc("/api/localsend/v2/register", b.handleRegister)
	mux.HandleFunc("/api/localsend/v2/prepare-upload", b.handlePrepareUpload)
	mux.HandleFunc("/api/localsend/v2/upload", b.handleUpload)
	mux.HandleFunc("/api/localsend/v2/cancel", b.handleCancel)

	srv := &http.Server{
		Handler:           b.pureLANMiddleware(mux),
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       2 * time.Minute,
	}

	disc, err := newDiscovery(discoveryOptions{
		MulticastAddr: mcastAddr,
		Port:          boundPort,
		DisableUDP:    disableUDP,
		AllowLoopback: bindAddr != "",
		PeerTTL:       PeerTTL,
		SelfProvider:  b.selfAnnouncement,
		OnPeersChanged: func(count int) {
			if b.deps.EventBroker != nil {
				b.deps.EventBroker.Publish(events.Event{
					Type: events.TypeLocalSendPeersUpdated,
					Data: map[string]any{"count": count},
				})
			}
		},
		Logger: b.deps.Logger,
	})
	if err != nil {
		runCancel()
		for _, ln := range listeners {
			_ = ln.Close()
		}
		b.setLastError(err.Error())
		return err
	}

	b.mu.Lock()
	b.enabled = true
	b.running = true
	b.boundPort = boundPort
	b.fingerprint = fingerprint
	b.listenAddrs = listenAddrs
	b.lastError = ""
	b.srv = srv
	b.listeners = listeners
	b.disc = disc
	b.runCtx = runCtx
	b.runCancel = runCancel
	b.mu.Unlock()

	if discErr := disc.Start(runCtx); discErr != nil {
		// Graceful degradation: UDP multicast failed, but HTTPS /api/localsend/v2/register still serves.
		b.setLastError(discErr.Error())
	}

	for _, ln := range listeners {
		tlsLn := tls.NewListener(ln, tlsCfg)
		b.wg.Add(1)
		go func(l net.Listener) {
			defer b.wg.Done()
			if err := srv.Serve(l); err != nil && !errors.Is(err, http.ErrServerClosed) && !errors.Is(err, net.ErrClosed) {
				if b.deps.Logger != nil {
					b.deps.Logger.Warn("LocalSend HTTPS listener exited", "addr", l.Addr().String(), "error", err)
				}
			}
		}(tlsLn)
	}

	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		b.sessionSweepLoop(runCtx)
	}()

	if b.deps.Logger != nil {
		b.deps.Logger.Info("started opt-in LocalSend v2.1 LAN compatibility bridge",
			"alias", b.selfAnnouncement(false).Alias,
			"port", boundPort,
			"listen_addrs", listenAddrs,
			"fingerprint_short", shortFingerprint(fingerprint),
		)
	}
	return nil
}

// Stop gracefully closes all LocalSend HTTPS listeners, UDP sockets, pending approval waits,
// and background goroutines without restarting Go-Share.
func (b *Bridge) Stop() error {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()
	return b.stopLocked()
}

// Close implements io.Closer by delegating to Stop().
func (b *Bridge) Close() error {
	return b.Stop()
}

func (b *Bridge) stopLocked() error {
	b.mu.Lock()
	wasRunning := b.running
	b.enabled = false
	b.running = false
	srv := b.srv
	listeners := b.listeners
	disc := b.disc
	runCancel := b.runCancel
	b.srv = nil
	b.listeners = nil
	b.disc = nil
	b.runCtx = nil
	b.runCancel = nil
	b.fingerprint = ""
	b.listenAddrs = nil
	b.boundPort = 0
	b.lastError = ""
	b.mu.Unlock()

	if !wasRunning {
		return nil
	}

	// Wake any pending approval waits and cancel in-flight upload sessions immediately.
	b.cancelAllSessions()
	if runCancel != nil {
		runCancel()
	}
	if disc != nil {
		_ = disc.Close()
	}
	if srv != nil {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = srv.Shutdown(shutdownCtx)
		cancel()
	}
	for _, ln := range listeners {
		_ = ln.Close()
	}
	b.wg.Wait()

	if b.deps.EventBroker != nil {
		b.deps.EventBroker.Publish(events.Event{
			Type: events.TypeLocalSendPeersUpdated,
			Data: map[string]any{"count": 0},
		})
	}
	if b.deps.Logger != nil {
		b.deps.Logger.Info("stopped LocalSend v2.1 compatibility bridge")
	}
	return nil
}

// UpdateConfig validates and applies live configuration changes (including starting or
// stopping the bridge at runtime) and returns the updated Status snapshot.
func (b *Bridge) UpdateConfig(upd ConfigUpdate) (Status, error) {
	b.lifecycleMu.Lock()
	defer b.lifecycleMu.Unlock()

	var (
		newAlias        *string
		newPIN          *string
		newTargetFolder *string
	)
	if upd.Alias != nil {
		a := strings.TrimSpace(*upd.Alias)
		if a == "" {
			return b.Status(), domain.NewValidationError("alias", "alias must not be empty")
		}
		if len(a) > 100 {
			return b.Status(), domain.NewValidationError("alias", "alias must be at most 100 characters")
		}
		newAlias = &a
	}
	if upd.PIN != nil && !upd.ClearPIN {
		p := strings.TrimSpace(*upd.PIN)
		if len(p) > 64 {
			return b.Status(), domain.NewValidationError("pin", "pin must be at most 64 characters")
		}
		newPIN = &p
	}
	if upd.TargetFolder != nil {
		raw := strings.TrimSpace(*upd.TargetFolder)
		if raw == "" {
			raw = DefaultTargetFolder
		}
		clean, err := domain.SanitizeFolderPath(raw)
		if err != nil {
			return b.Status(), err
		}
		if clean == "" {
			clean = DefaultTargetFolder
		}
		newTargetFolder = &clean
	}

	aliasChanged := false
	b.mu.Lock()
	if newAlias != nil && *newAlias != b.alias {
		b.alias = *newAlias
		aliasChanged = true
	}
	if upd.ClearPIN {
		b.pin = ""
	} else if newPIN != nil && *newPIN != "" {
		b.pin = *newPIN
	}
	if upd.AutoAccept != nil {
		b.autoAccept = *upd.AutoAccept
	}
	if newTargetFolder != nil {
		b.targetFolder = *newTargetFolder
	}
	wasRunning := b.running
	disc := b.disc
	b.mu.Unlock()

	if upd.Enabled != nil {
		if *upd.Enabled && !wasRunning {
			if err := b.startLocked(); err != nil {
				return b.Status(), err
			}
			return b.Status(), nil
		}
		if !*upd.Enabled && wasRunning {
			if err := b.stopLocked(); err != nil {
				return b.Status(), err
			}
			return b.Status(), nil
		}
		if !*upd.Enabled {
			b.mu.Lock()
			b.enabled = false
			b.mu.Unlock()
		}
	}

	if wasRunning && aliasChanged && disc != nil {
		disc.BroadcastAnnouncement(true)
	}
	return b.Status(), nil
}

// Status returns a consistent, concurrency-safe snapshot of the bridge state.
func (b *Bridge) Status() Status {
	b.mu.RLock()
	port := b.port
	if b.running && b.boundPort > 0 {
		port = b.boundPort
	}
	disc := b.disc
	st := Status{
		Enabled:      b.enabled,
		Running:      b.running,
		Alias:        b.alias,
		Port:         port,
		Fingerprint:  b.fingerprint,
		PINEnabled:   b.pin != "",
		AutoAccept:   b.autoAccept,
		TargetFolder: b.targetFolder,
		LastError:    b.lastError,
	}
	b.mu.RUnlock()

	if disc != nil {
		st.DiscoveredCount = disc.Count()
	}
	return st
}

// IsRunning reports whether the LocalSend bridge listener is currently active.
func (b *Bridge) IsRunning() bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.running
}

// BoundPort returns the active TCP port (useful when started with port 0 in tests).
func (b *Bridge) BoundPort() int {
	if b == nil {
		return 0
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	if b.boundPort > 0 {
		return b.boundPort
	}
	return b.port
}

// ListenAddrs returns the concrete TCP addresses currently bound by the bridge.
func (b *Bridge) ListenAddrs() []string {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return append([]string(nil), b.listenAddrs...)
}

// Fingerprint returns the ephemeral TLS certificate's lowercase SHA-256 hex fingerprint.
func (b *Bridge) Fingerprint() string {
	if b == nil {
		return ""
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.fingerprint
}

// ListPeers returns currently discovered nearby LocalSend v2.x peers.
func (b *Bridge) ListPeers() []DiscoveredPeer {
	if b == nil {
		return nil
	}
	b.mu.RLock()
	disc := b.disc
	running := b.running
	b.mu.RUnlock()
	if !running || disc == nil {
		return nil
	}
	return disc.ListPeers()
}

// GetPeer looks up a discovered LocalSend peer by ID (fingerprint or ip:port).
func (b *Bridge) GetPeer(id string) (DiscoveredPeer, bool) {
	if b == nil {
		return DiscoveredPeer{}, false
	}
	b.mu.RLock()
	disc := b.disc
	running := b.running
	b.mu.RUnlock()
	if !running || disc == nil {
		return DiscoveredPeer{}, false
	}
	return disc.GetPeer(id)
}

// RecordPeer manually registers a discovered peer (used by /register and tests).
func (b *Bridge) RecordPeer(ip string, ann Announcement) bool {
	if b == nil {
		return false
	}
	b.mu.RLock()
	disc := b.disc
	running := b.running
	b.mu.RUnlock()
	if !running || disc == nil {
		return false
	}
	return disc.RecordPeer(ip, ann)
}

// TriggerScan broadcasts an immediate LocalSend multicast discovery announcement.
func (b *Bridge) TriggerScan(ctx context.Context) {
	if b == nil {
		return
	}
	b.mu.RLock()
	disc := b.disc
	running := b.running
	b.mu.RUnlock()
	if !running || disc == nil {
		return
	}
	disc.TriggerScan(ctx)
}

// SendFile sends a file stream to a discovered pure-LAN LocalSend peer using this bridge's
// announcement identity and pinning the peer's TLS certificate SHA-256 fingerprint.
func (b *Bridge) SendFile(ctx context.Context, peer DiscoveredPeer, fileMeta FileMetadata, reader io.Reader, pin string) error {
	self := b.selfAnnouncement(false)
	return SendFileWithInfo(ctx, self, peer, fileMeta, reader, pin)
}

func (b *Bridge) selfAnnouncement(announce bool) Announcement {
	b.mu.RLock()
	defer b.mu.RUnlock()
	port := b.port
	if b.boundPort > 0 {
		port = b.boundPort
	}
	return Announcement{
		Alias:       b.alias,
		Version:     ProtocolVersion,
		DeviceModel: DefaultDeviceModel,
		DeviceType:  DefaultDeviceType,
		Fingerprint: b.fingerprint,
		Port:        port,
		Protocol:    "https",
		Download:    false,
		Announce:    announce,
	}
}

func (b *Bridge) setLastError(msg string) {
	b.mu.Lock()
	b.lastError = msg
	b.mu.Unlock()
}

func shortFingerprint(fp string) string {
	if len(fp) <= 16 {
		return fp
	}
	return fp[:16]
}

// generateEphemeralTLS creates an in-memory ECDSA P-256 self-signed TLS 1.3 certificate
// strictly isolated from Go-Share's Dual-CA PKI (Invariant #3).
func generateEphemeralTLS() (*tls.Config, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, "", fmt.Errorf("generate ECDSA P-256 key: %w", err)
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, "", fmt.Errorf("generate certificate serial: %w", err)
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Go-Share LocalSend Bridge",
			Organization: []string{"Go-Share"},
		},
		NotBefore:             now.Add(-1 * time.Hour),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
	}
	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, "", fmt.Errorf("create self-signed certificate: %w", err)
	}
	sum := sha256.Sum256(derBytes)
	fp := hex.EncodeToString(sum[:])

	tlsCert := tls.Certificate{
		Certificate: [][]byte{derBytes},
		PrivateKey:  priv,
	}
	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{tlsCert},
	}
	return tlsCfg, fp, nil
}

// openLANListeners binds TCP listener(s) strictly on pure-LAN and loopback interfaces
// (never 0.0.0.0, VPN/CGNAT 100.64.0.0/10, or public interfaces).
func openLANListeners(bindAddr string, port int) ([]net.Listener, int, []string, error) {
	if bindAddr != "" || port == 0 {
		addr := bindAddr
		if addr == "" {
			addr = "127.0.0.1:0"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, 0, nil, err
		}
		tcpAddr, _ := ln.Addr().(*net.TCPAddr)
		bound := port
		if tcpAddr != nil {
			bound = tcpAddr.Port
		}
		return []net.Listener{ln}, bound, []string{ln.Addr().String()}, nil
	}

	portStr := strconv.Itoa(port)
	candidates := selectPureLANBindIPs()
	var (
		listeners []net.Listener
		addrs     []string
		firstErr  error
	)
	for _, ip := range candidates {
		addr := net.JoinHostPort(ip.String(), portStr)
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		listeners = append(listeners, ln)
		addrs = append(addrs, ln.Addr().String())
	}
	if len(listeners) == 0 {
		if firstErr != nil {
			return nil, 0, nil, firstErr
		}
		return nil, 0, nil, fmt.Errorf("no LAN/loopback addresses available to bind port %d", port)
	}
	return listeners, port, addrs, nil
}

func selectPureLANBindIPs() []netip.Addr {
	seen := make(map[netip.Addr]struct{})
	out := make([]netip.Addr, 0, 4)
	add := func(addr netip.Addr) {
		addr = addr.Unmap()
		if !addr.IsValid() || !IsPureLANAddr(addr) {
			return
		}
		if _, ok := seen[addr]; ok {
			return
		}
		seen[addr] = struct{}{}
		out = append(out, addr)
	}

	if eps, err := lan.DiscoverEndpoints(); err == nil {
		for _, ep := range eps {
			if ep.Class == lan.ClassLAN && IsPureLANAddr(ep.Addr) {
				add(ep.Addr)
			}
		}
	}
	if len(out) == 0 {
		// Fallback to loopback only when no pure-LAN interface is available.
		add(netip.MustParseAddr("127.0.0.1"))
	}
	return out
}
