//go:build tsnet

package wan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	"tailscale.com/tsnet"
)

// TSNetBuildEnabled reports whether this binary was compiled with `-tags tsnet`.
func TSNetBuildEnabled() bool {
	return true
}

type tsnetProvider struct {
	cfg OverlayConfig

	mu         sync.RWMutex
	srv        *tsnet.Server
	running    bool
	connected  bool
	hostname   string
	fqdn       string
	tailnetIPs []netip.Addr
	publicURL  string
	authURL    string
	lastError  string
}

// NewTSNetProvider constructs an embedded Tailscale / Headscale OverlayProvider backed by
// tailscale.com/tsnet. Compiled strictly behind `//go:build tsnet`.
func NewTSNetProvider(cfg OverlayConfig) OverlayProvider {
	return &tsnetProvider{
		cfg:      cfg,
		hostname: SanitizeHostname(cfg.Hostname),
	}
}

func (p *tsnetProvider) Start(ctx context.Context) (OverlayInfo, error) {
	stateDir, err := EnsureStateDir(p.cfg.StateDir)
	if err != nil {
		p.setLastError(err)
		return OverlayInfo{}, err
	}
	hostname := SanitizeHostname(p.cfg.Hostname)
	controlURL := strings.TrimSpace(p.cfg.ControlURL)

	logf := func(format string, args ...any) {
		if p.cfg.Logger != nil {
			p.cfg.Logger.Debug("tsnet", "msg", fmt.Sprintf(format, args...))
		}
	}

	srv := &tsnet.Server{
		Hostname:   hostname,
		Dir:        stateDir,
		ControlURL: controlURL,
		AuthKey:    strings.TrimSpace(p.cfg.AuthKey),
		Logf:       logf,
	}

	p.mu.Lock()
	if p.srv != nil {
		_ = p.srv.Close()
	}
	p.srv = srv
	p.hostname = hostname
	p.running = true
	p.connected = false
	p.lastError = ""
	p.authURL = ""
	p.mu.Unlock()

	if err := srv.Start(); err != nil {
		p.setLastError(err)
		_ = p.Close()
		return OverlayInfo{}, fmt.Errorf("start embedded tsnet engine: %w", err)
	}

	// Poll LocalClient for interactive AuthURL when TS_AUTHKEY is unset so callers can
	// render a scannable terminal QR code before srv.Up(ctx) finishes authenticating.
	pollCtx, cancelPoll := context.WithCancel(ctx)
	defer cancelPoll()
	if strings.TrimSpace(p.cfg.AuthKey) == "" {
		go p.watchInteractiveAuthURL(pollCtx, srv)
	}

	st, err := srv.Up(ctx)
	cancelPoll()
	if err != nil {
		p.setLastError(err)
		_ = p.Close()
		return OverlayInfo{}, fmt.Errorf("bring up embedded tsnet node: %w", err)
	}

	fqdn := ""
	if st != nil && st.Self != nil {
		fqdn = strings.TrimSuffix(strings.TrimSpace(st.Self.DNSName), ".")
	}
	var ips []netip.Addr
	if st != nil {
		ips = append(ips, st.TailscaleIPs...)
	}
	publicURL := ""
	if fqdn != "" {
		publicURL = "https://" + fqdn
	} else if len(ips) > 0 {
		publicURL = "https://" + ips[0].String()
	}

	p.mu.Lock()
	p.connected = true
	p.fqdn = fqdn
	p.tailnetIPs = ips
	p.publicURL = publicURL
	p.authURL = ""
	p.lastError = ""
	p.mu.Unlock()

	return OverlayInfo{
		Provider:   "tsnet",
		Hostname:   hostname,
		FQDN:       fqdn,
		TailnetIPs: ips,
		PublicURL:  publicURL,
		ControlURL: controlURL,
	}, nil
}

func (p *tsnetProvider) watchInteractiveAuthURL(ctx context.Context, srv *tsnet.Server) {
	lc, err := srv.LocalClient()
	if err != nil || lc == nil {
		return
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()

	notified := ""
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			qCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			st, err := lc.StatusWithoutPeers(qCtx)
			cancel()
			if err != nil || st == nil {
				continue
			}
			authURL := strings.TrimSpace(st.AuthURL)
			if authURL != "" && authURL != notified {
				notified = authURL
				p.mu.Lock()
				p.authURL = authURL
				p.mu.Unlock()
				if p.cfg.OnAuthURL != nil {
					p.cfg.OnAuthURL(authURL)
				}
			}
			if st.BackendState == "Running" {
				return
			}
		}
	}
}

func (p *tsnetProvider) ListenTLS(network, addr string) (net.Listener, error) {
	p.mu.RLock()
	srv := p.srv
	p.mu.RUnlock()
	if srv == nil {
		return nil, errors.New("tsnet provider is not started")
	}
	return srv.ListenTLS(network, addr)
}

func (p *tsnetProvider) AuthURL() string {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.authURL
}

func (p *tsnetProvider) Status() OverlayStatus {
	p.mu.RLock()
	defer p.mu.RUnlock()
	ips := make([]string, 0, len(p.tailnetIPs))
	for _, ip := range p.tailnetIPs {
		ips = append(ips, ip.String())
	}
	return OverlayStatus{
		Provider:   "tsnet",
		Running:    p.running,
		Connected:  p.connected,
		Hostname:   p.hostname,
		FQDN:       p.fqdn,
		TailnetIPs: ips,
		PublicURL:  p.publicURL,
		AuthURL:    p.authURL,
		ControlURL: strings.TrimSpace(p.cfg.ControlURL),
		LastError:  p.lastError,
	}
}

func (p *tsnetProvider) Close() error {
	p.mu.Lock()
	srv := p.srv
	p.srv = nil
	p.running = false
	p.connected = false
	p.mu.Unlock()
	if srv != nil {
		return srv.Close()
	}
	return nil
}

func (p *tsnetProvider) tsnetServer() *tsnet.Server {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.srv
}

func (p *tsnetProvider) setLastError(err error) {
	if err == nil {
		return
	}
	p.mu.Lock()
	p.lastError = err.Error()
	p.mu.Unlock()
}
