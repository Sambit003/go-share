package httpapi

import (
	"io"
	"net/http"
	"time"
)

// uploadIdleReadTimeout is the rolling per-read inactivity deadline applied to
// streaming upload bodies. Overridable in tests for deterministic verification.
var uploadIdleReadTimeout = 2 * time.Minute

type idleDeadlineReadCloser struct {
	io.ReadCloser
	rc      *http.ResponseController
	timeout time.Duration
}

// wrapUploadBodyWithIdleDeadline wraps an upload request body so each Read chunk
// advances the connection's read deadline by timeout (default 2 minutes). This
// lets legitimate multi-GB uploads continue indefinitely while ensuring stalled
// or abandoned connections time out cleanly instead of holding goroutines forever.
func wrapUploadBodyWithIdleDeadline(w http.ResponseWriter, body io.ReadCloser, timeout time.Duration) io.ReadCloser {
	if body == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = uploadIdleReadTimeout
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(timeout))
	return &idleDeadlineReadCloser{
		ReadCloser: body,
		rc:         rc,
		timeout:    timeout,
	}
}

func (r *idleDeadlineReadCloser) Read(p []byte) (int, error) {
	_ = r.rc.SetReadDeadline(time.Now().Add(r.timeout))
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		_ = r.rc.SetReadDeadline(time.Now().Add(r.timeout))
	}
	return n, err
}
