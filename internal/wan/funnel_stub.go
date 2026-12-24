//go:build !tsnet

package wan

import (
	"context"
	"net/http"
)

type stubFunnelListener struct {
	cfg GuestFunnelConfig
}

// NewTSNetFunnelListener returns a stub GuestListener on default zero-dependency builds
// that returns ErrTSNetNotBuilt when Start is invoked.
func NewTSNetFunnelListener(cfg GuestFunnelConfig) GuestListener {
	return &stubFunnelListener{cfg: cfg}
}

func (s *stubFunnelListener) Start(context.Context, http.Handler) (string, error) {
	return "", ErrTSNetNotBuilt
}

func (s *stubFunnelListener) Stop() error {
	return nil
}

func (s *stubFunnelListener) Status() GuestFunnelStatus {
	return GuestFunnelStatus{
		Enabled:        false,
		Running:        false,
		PublicURL:      "",
		MaxUploadBytes: s.cfg.MaxUploadBytes,
		RateLimitRPS:   s.cfg.RateLimitRPS,
		LastError:      ErrTSNetNotBuilt.Error(),
	}
}
