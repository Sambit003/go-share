//go:build tsnet

package wan

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"tailscale.com/tsnet"
)

type tsnetFunnelListener struct {
	cfg GuestFunnelConfig

	mu        sync.Mutex
	ownedProv *tsnetProvider
	ln        net.Listener
	httpSrv   *http.Server
	running   bool
	publicURL string
	lastError string
}

// NewTSNetFunnelListener constructs a Tailscale Funnel GuestListener (`srv.ListenFunnel("tcp", ":443")`)
// that exposes ONLY the provided isolated guest router handler. Compiled strictly behind `//go:build tsnet`.
func NewTSNetFunnelListener(cfg GuestFunnelConfig) GuestListener {
	return &tsnetFunnelListener{cfg: cfg}
}

func (f *tsnetFunnelListener) Start(ctx context.Context, handler http.Handler) (string, error) {
	if handler == nil {
		return "", errors.New("guest funnel handler must not be nil")
	}

	f.mu.Lock()
	if f.running {
		u := f.publicURL
		f.mu.Unlock()
		return u, nil
	}
	f.mu.Unlock()

	var (
		srv       *tsnet.Server
		publicURL string
		owned     *tsnetProvider
	)

	if shared, ok := f.cfg.SharedProvider.(*tsnetProvider); ok && shared != nil && shared.tsnetServer() != nil {
		srv = shared.tsnetServer()
		publicURL = shared.Status().PublicURL
	} else {
		prov := NewTSNetProvider(f.cfg.Overlay).(*tsnetProvider)
		info, err := prov.Start(ctx)
		if err != nil {
			f.setError(err)
			return "", err
		}
		srv = prov.tsnetServer()
		publicURL = info.PublicURL
		owned = prov
	}
	if srv == nil {
		err := errors.New("tsnet server is not initialized for Funnel")
		f.setError(err)
		if owned != nil {
			_ = owned.Close()
		}
		return "", err
	}

	ln, err := srv.ListenFunnel("tcp", ":443")
	if err != nil {
		f.setError(err)
		if owned != nil {
			_ = owned.Close()
		}
		return "", fmt.Errorf("open Tailscale Funnel listener on :443 (ensure Funnel is enabled on your tailnet): %w", err)
	}

	httpSrv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 15 * time.Second,
		ReadTimeout:       5 * time.Minute,
		WriteTimeout:      5 * time.Minute,
		IdleTimeout:       2 * time.Minute,
	}

	f.mu.Lock()
	f.ownedProv = owned
	f.ln = ln
	f.httpSrv = httpSrv
	f.running = true
	f.publicURL = strings.TrimRight(strings.TrimSpace(publicURL), "/")
	f.lastError = ""
	outURL := f.publicURL
	f.mu.Unlock()

	go func() {
		if serveErr := httpSrv.Serve(ln); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) && !errors.Is(serveErr, net.ErrClosed) {
			f.mu.Lock()
			f.running = false
			f.lastError = serveErr.Error()
			f.mu.Unlock()
		}
	}()

	return outURL, nil
}

func (f *tsnetFunnelListener) Stop() error {
	f.mu.Lock()
	srv := f.httpSrv
	ln := f.ln
	owned := f.ownedProv
	f.httpSrv = nil
	f.ln = nil
	f.ownedProv = nil
	f.running = false
	f.publicURL = ""
	f.mu.Unlock()

	var errs []error
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
			_ = srv.Close()
			errs = append(errs, err)
		}
		cancel()
	}
	if ln != nil {
		_ = ln.Close()
	}
	if owned != nil {
		if err := owned.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (f *tsnetFunnelListener) Status() GuestFunnelStatus {
	f.mu.Lock()
	defer f.mu.Unlock()
	return GuestFunnelStatus{
		Enabled:        f.running,
		Running:        f.running,
		PublicURL:      f.publicURL,
		MaxUploadBytes: f.cfg.MaxUploadBytes,
		RateLimitRPS:   f.cfg.RateLimitRPS,
		LastError:      f.lastError,
	}
}

func (f *tsnetFunnelListener) setError(err error) {
	if err == nil {
		return
	}
	f.mu.Lock()
	f.lastError = err.Error()
	f.running = false
	f.mu.Unlock()
}
