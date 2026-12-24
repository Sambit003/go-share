package wan

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
)

// GuestFunnelStatus captures the runtime state and guardrails of the public guest funnel listener.
type GuestFunnelStatus struct {
	Enabled        bool    `json:"enabled"`
	Running        bool    `json:"running"`
	PublicURL      string  `json:"public_url"`
	MaxUploadBytes int64   `json:"max_upload_bytes"`
	RateLimitRPS   float64 `json:"rate_limit_rps"`
	LastError      string  `json:"last_error"`
}

// GuestListener is the minimal pluggable transport interface for exposing ONLY the physically
// separate guest router (/s/<token> and /drop) over a public HTTPS endpoint (such as Tailscale
// Funnel or a future self-hostable guest-only Go relay binary).
type GuestListener interface {
	Start(ctx context.Context, handler http.Handler) (publicURL string, err error)
	Stop() error
	Status() GuestFunnelStatus
}

// GuestFunnelConfig configures the built-in Tailscale Funnel GuestListener implementation.
type GuestFunnelConfig struct {
	Overlay        OverlayConfig
	MaxUploadBytes int64
	RateLimitRPS   float64
	// SharedProvider optionally reuses an already-started tsnet OverlayProvider.
	SharedProvider OverlayProvider
}

// GuestFunnelController manages live runtime start/stop (instant kill switch) for a GuestListener
// bound strictly to an isolated guest http.Handler.
type GuestFunnelController struct {
	mu             sync.Mutex
	lifecycleCtx   context.Context
	listener       GuestListener
	guestHandler   http.Handler
	maxUploadBytes int64
	rateLimitRPS   float64

	enabled   bool
	running   bool
	publicURL string
	lastError string
}

// NewGuestFunnelController constructs a thread-safe controller managing a pluggable GuestListener.
// lifecycleCtx should be the server's long-lived shutdown context (not a per-request context).
func NewGuestFunnelController(
	lifecycleCtx context.Context,
	listener GuestListener,
	guestHandler http.Handler,
	maxUploadBytes int64,
	rateLimitRPS float64,
) *GuestFunnelController {
	if lifecycleCtx == nil {
		lifecycleCtx = context.Background()
	}
	return &GuestFunnelController{
		lifecycleCtx:   lifecycleCtx,
		listener:       listener,
		guestHandler:   guestHandler,
		maxUploadBytes: maxUploadBytes,
		rateLimitRPS:   rateLimitRPS,
	}
}

// Status returns a consistent snapshot of the guest funnel status.
func (c *GuestFunnelController) Status() GuestFunnelStatus {
	if c == nil {
		return GuestFunnelStatus{}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.statusLocked()
}

// PublicURL returns the active public guest funnel URL when running, or "".
func (c *GuestFunnelController) PublicURL() string {
	st := c.Status()
	if !st.Running {
		return ""
	}
	return st.PublicURL
}

// SetEnabled starts or stops the GuestListener live at runtime (instant kill switch).
func (c *GuestFunnelController) SetEnabled(enabled bool) (GuestFunnelStatus, error) {
	if c == nil {
		return GuestFunnelStatus{}, ErrTSNetNotBuilt
	}
	if enabled {
		return c.Start()
	}
	return c.Stop()
}

// Start activates the GuestListener serving strictly guestHandler.
func (c *GuestFunnelController) Start() (GuestFunnelStatus, error) {
	c.mu.Lock()
	if c.running {
		st := c.statusLocked()
		c.mu.Unlock()
		return st, nil
	}
	listener := c.listener
	handler := c.guestHandler
	ctx := c.lifecycleCtx
	if listener == nil {
		c.enabled = false
		c.running = false
		c.publicURL = ""
		c.lastError = ErrTSNetNotBuilt.Error()
		st := c.statusLocked()
		c.mu.Unlock()
		return st, ErrTSNetNotBuilt
	}
	if handler == nil {
		err := errors.New("guest funnel router handler is not configured")
		c.enabled = false
		c.running = false
		c.publicURL = ""
		c.lastError = err.Error()
		st := c.statusLocked()
		c.mu.Unlock()
		return st, err
	}
	c.mu.Unlock()

	pubURL, err := listener.Start(ctx, handler)

	c.mu.Lock()
	defer c.mu.Unlock()
	if err != nil {
		c.enabled = false
		c.running = false
		c.publicURL = ""
		c.lastError = err.Error()
		return c.statusLocked(), err
	}
	c.enabled = true
	c.running = true
	c.publicURL = strings.TrimRight(strings.TrimSpace(pubURL), "/")
	c.lastError = ""
	return c.statusLocked(), nil
}

// Stop immediately halts the GuestListener and clears public guest exposure.
func (c *GuestFunnelController) Stop() (GuestFunnelStatus, error) {
	c.mu.Lock()
	listener := c.listener
	wasRunning := c.running
	c.enabled = false
	c.running = false
	c.publicURL = ""
	c.lastError = ""
	c.mu.Unlock()

	var stopErr error
	if listener != nil && wasRunning {
		stopErr = listener.Stop()
	}

	c.mu.Lock()
	defer c.mu.Unlock()
	if stopErr != nil {
		c.lastError = stopErr.Error()
	}
	return c.statusLocked(), stopErr
}

// Close shuts down any running GuestListener cleanly during server termination.
func (c *GuestFunnelController) Close() error {
	if c == nil {
		return nil
	}
	_, err := c.Stop()
	return err
}

func (c *GuestFunnelController) statusLocked() GuestFunnelStatus {
	st := GuestFunnelStatus{
		Enabled:        c.enabled,
		Running:        c.running,
		PublicURL:      c.publicURL,
		MaxUploadBytes: c.maxUploadBytes,
		RateLimitRPS:   c.rateLimitRPS,
		LastError:      c.lastError,
	}
	if c.listener != nil && c.running {
		ls := c.listener.Status()
		st.Running = ls.Running
		if ls.PublicURL != "" {
			st.PublicURL = strings.TrimRight(strings.TrimSpace(ls.PublicURL), "/")
		}
		if ls.LastError != "" && st.LastError == "" {
			st.LastError = ls.LastError
		}
	}
	return st
}
