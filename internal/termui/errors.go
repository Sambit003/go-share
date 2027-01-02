package termui

import (
	"context"
	"crypto/x509"
	"errors"
	"os"
	"strings"
)

// FriendlyError pairs a calm plain-English explanation with a concrete next command
// and a dim technical detail line for debugging or support screenshots.
type FriendlyError struct {
	Summary string // Calm 1-sentence human explanation
	Hint    string // Exact 1-command or 1-step "What to do"
	Detail  string // Underlying technical error (shown in muted Zinc text)
}

// TranslateError maps common Go/OS/TLS/HTTP errors into calm plain-English guidance.
// If no rule matches, it returns ok=false so callers fall back to raw ErrorBox/ErrorWithHint.
func TranslateError(err error) (FriendlyError, bool) {
	if err == nil {
		return FriendlyError{}, false
	}

	raw := strings.TrimSpace(Sanitize(err.Error()))
	if raw == "" {
		return FriendlyError{}, false
	}
	lower := strings.ToLower(raw)

	var unknownAuth x509.UnknownAuthorityError
	if errors.As(err, &unknownAuth) ||
		strings.Contains(lower, "x509: certificate signed by unknown authority") ||
		strings.Contains(lower, "unknown authority") {
		return FriendlyError{
			Summary: "This computer doesn't trust Go-Share's private security certificate yet.",
			Hint:    "Run `go-share trust-ca` once, then try again.",
			Detail:  raw,
		}, true
	}

	var certInvalid x509.CertificateInvalidError
	if (errors.As(err, &certInvalid) && certInvalid.Reason == x509.Expired) ||
		strings.Contains(lower, "x509: certificate has expired") ||
		strings.Contains(lower, "certificate has expired or is not yet valid") {
		return FriendlyError{
			Summary: "Go-Share's local security certificate has expired.",
			Hint:    "Run `go-share tls rotate-root` and then `go-share restart`.",
			Detail:  raw,
		}, true
	}

	switch {
	case strings.Contains(lower, "address already in use") ||
		strings.Contains(lower, "only one usage of each socket address"):
		return FriendlyError{
			Summary: "Another app (or an earlier Go-Share) is already using this port.",
			Hint:    "Run `go-share status` — if Go-Share is already running, use `go-share open` or `go-share stop`. Otherwise try `HTTP_ADDR=:9443 go-share`.",
			Detail:  raw,
		}, true

	case errors.Is(err, os.ErrPermission) ||
		strings.Contains(lower, "permission denied") ||
		strings.Contains(lower, "eacces") ||
		strings.Contains(lower, "eperm") ||
		strings.Contains(lower, "access is denied"):
		return FriendlyError{
			Summary: "Your computer didn't allow Go-Share to access that file, folder, or network port.",
			Hint:    "Check that you own the folder, or run with `sudo` only if accessing system files/ports (like port 80/443).",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "connection refused") ||
		strings.Contains(lower, "actively refused it"):
		return FriendlyError{
			Summary: "Could not reach Go-Share — it doesn't appear to be running right now.",
			Hint:    "Start it with `go-share` (or `go-share start` for the background), then try again.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "no such host") ||
		strings.Contains(lower, "server misbehaving") ||
		strings.Contains(lower, "getaddrinfo"):
		return FriendlyError{
			Summary: "Couldn't find that device on your Wi-Fi network.",
			Hint:    "Make sure both devices are on the same Wi-Fi, or use the direct IP address from `go-share status`.",
			Detail:  raw,
		}, true

	case errors.Is(err, context.DeadlineExceeded) ||
		strings.Contains(lower, "context deadline exceeded") ||
		strings.Contains(lower, "i/o timeout") ||
		strings.Contains(lower, "client.timeout exceeded"):
		return FriendlyError{
			Summary: "Go-Share took too long to respond and the connection timed out.",
			Hint:    "Check that both devices are on the same Wi-Fi and not blocked by a firewall — run `go-share doctor` to check.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "network is unreachable") ||
		strings.Contains(lower, "no route to host"):
		return FriendlyError{
			Summary: "Your computer couldn't reach the local network.",
			Hint:    "Check your Wi-Fi connection (and on macOS, allow Local Network access in System Settings -> Privacy & Security).",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "invalid credentials"):
		return FriendlyError{
			Summary: "That email or password didn't match your Go-Share account.",
			Hint:    "Check for typos and run `go-share login` again.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "http 401") ||
		strings.Contains(lower, "401 unauthorized") ||
		strings.Contains(lower, "authentication required"):
		return FriendlyError{
			Summary: "You need to sign in (or your saved sign-in expired).",
			Hint:    "Run `go-share login` to sign in again, then retry the command.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "http 403") ||
		strings.Contains(lower, "403 forbidden"):
		return FriendlyError{
			Summary: "You don't have permission to do that with this account.",
			Hint:    "Confirm you're signed in as the owner/admin account, or re-run `go-share login`.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "http 413") ||
		strings.Contains(lower, "request entity too large") ||
		strings.Contains(lower, "exceeds max"):
		return FriendlyError{
			Summary: "That file is larger than the server's current upload limit.",
			Hint:    "Try a smaller file, or raise `MAX_UPLOAD_BYTES` in your config and restart Go-Share.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "no space left on device"):
		return FriendlyError{
			Summary: "Your computer is out of free disk space for this file or backup.",
			Hint:    "Free up some storage space, then try again.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "encryption_disabled"):
		return FriendlyError{
			Summary: "Encrypted uploads aren't turned on in this server's configuration yet.",
			Hint:    "Run `go-share init` (or set `STORAGE_MASTER_KEY`) and restart Go-Share.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "already locked by another instance") ||
		strings.Contains(lower, "state.lock"):
		return FriendlyError{
			Summary: "Go-Share is already running on this computer.",
			Hint:    "Run `go-share status` to see its link, or `go-share stop` before starting again.",
			Detail:  raw,
		}, true

	case strings.Contains(lower, "already running"):
		return FriendlyError{
			Summary: "Go-Share is already running in the background.",
			Hint:    "Run `go-share open` to open it, or `go-share restart` to restart it.",
			Detail:  raw,
		}, true

	case errors.Is(err, os.ErrNotExist) ||
		strings.Contains(lower, "no such file or directory") ||
		strings.Contains(lower, "cannot find the file") ||
		strings.Contains(lower, "cannot find the path"):
		return FriendlyError{
			Summary: "Couldn't find that file or folder.",
			Hint:    "Double-check the path you typed (wrap paths with spaces in quotes).",
			Detail:  raw,
		}, true
	}

	return FriendlyError{}, false
}
