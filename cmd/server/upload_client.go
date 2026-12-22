package main

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"go-share/internal/discovery/mdns"
)

const (
	// defaultUploadChunkSize keeps a fast LAN transfer well inside a node's request limit
	// (20 requests a second by default).
	defaultUploadChunkSize = 4 << 20

	// The rate limiter asks for a second. Longer waits are lockouts, which are reported, not sat out.
	maxRetryAfter    = 5 * time.Second
	maxRateLimitWait = 30 * time.Second

	peerProbeTimeout = time.Second
)

// newUploadHTTPClient is newLANHTTPClient for commands that move files: when the node's rate limiter
// turns a request away, it waits as long as the node asks and sends the request again.
func newUploadHTTPClient(timeout time.Duration) *http.Client {
	client := newLANHTTPClient(timeout)
	if tr, ok := client.Transport.(*http.Transport); ok {
		// Lets the node refuse a chunk before it is sent, rather than hang up halfway through it.
		tr.ExpectContinueTimeout = 2 * time.Second
	}
	client.Transport = &rateLimitRetry{base: client.Transport}
	return client
}

type rateLimitRetry struct {
	base http.RoundTripper
}

// RoundTrip only repeats requests the limiter refused, which no handler has seen, so none runs twice.
func (t *rateLimitRetry) RoundTrip(req *http.Request) (*http.Response, error) {
	var waited time.Duration
	attempt := req
	for {
		resp, err := t.base.RoundTrip(attempt)
		if err != nil || resp.StatusCode != http.StatusTooManyRequests {
			return resp, err
		}
		seconds, err := strconv.Atoi(resp.Header.Get("Retry-After"))
		wait := time.Duration(seconds) * time.Second
		if err != nil || wait <= 0 || wait > maxRetryAfter || waited+wait > maxRateLimitWait {
			return resp, nil
		}
		next := req.Clone(req.Context())
		if req.Body != nil && req.Body != http.NoBody {
			if req.GetBody == nil {
				return resp, nil
			}
			if next.Body, err = req.GetBody(); err != nil {
				return resp, nil
			}
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()

		timer := time.NewTimer(wait)
		select {
		case <-req.Context().Done():
			timer.Stop()
			return nil, req.Context().Err()
		case <-timer.C:
		}
		waited += wait
		attempt = next
	}
}

// peerDialURL returns a base URL this computer can connect to. Peers advertise a .local name, but many
// Linux systems, and builds without cgo, can't look those up. The addresses came with the same
// advertisement, so the first one that answers is used instead.
func peerDialURL(ctx context.Context, p mdns.DiscoveredPeer) string {
	if p.Hostname == "" || len(p.Addrs) == 0 {
		return p.URL()
	}
	lookupCtx, cancel := context.WithTimeout(ctx, peerProbeTimeout)
	defer cancel()
	if _, err := net.DefaultResolver.LookupHost(lookupCtx, p.Hostname); err == nil {
		return p.URL()
	}

	byAddr := func(addr netip.Addr) string {
		peer := p
		peer.Hostname = addr.String()
		return peer.URL()
	}
	dialer := net.Dialer{Timeout: peerProbeTimeout}
	for _, addr := range p.Addrs {
		conn, err := dialer.DialContext(ctx, "tcp", netip.AddrPortFrom(addr, p.Port).String())
		if err == nil {
			_ = conn.Close()
			return byAddr(addr)
		}
	}
	return byAddr(p.Addrs[0])
}
