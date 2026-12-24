//go:build !tsnet

package wan

import (
	"context"
	"net"
)

// TSNetBuildEnabled reports whether this binary was compiled with `-tags tsnet`.
func TSNetBuildEnabled() bool {
	return false
}

type stubTSNetProvider struct {
	cfg OverlayConfig
}

// NewTSNetProvider returns a stub OverlayProvider on default zero-dependency builds
// that returns ErrTSNetNotBuilt with clear build/download instructions.
func NewTSNetProvider(cfg OverlayConfig) OverlayProvider {
	return &stubTSNetProvider{cfg: cfg}
}

func (s *stubTSNetProvider) Start(context.Context) (OverlayInfo, error) {
	return OverlayInfo{}, ErrTSNetNotBuilt
}

func (s *stubTSNetProvider) ListenTLS(string, string) (net.Listener, error) {
	return nil, ErrTSNetNotBuilt
}

func (s *stubTSNetProvider) AuthURL() string {
	return ""
}

func (s *stubTSNetProvider) Status() OverlayStatus {
	return OverlayStatus{
		Provider:   "tsnet",
		Running:    false,
		Connected:  false,
		Hostname:   SanitizeHostname(s.cfg.Hostname),
		ControlURL: s.cfg.ControlURL,
		LastError:  ErrTSNetNotBuilt.Error(),
	}
}

func (s *stubTSNetProvider) Close() error {
	return nil
}
