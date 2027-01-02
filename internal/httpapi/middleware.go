package httpapi

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"go-share/internal/auth"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/service"
)

type ctxKey int

const (
	ctxKeyRequestID ctxKey = iota + 1
	ctxKeyUserID
	ctxKeyUserEmail
	ctxKeyUserRole
	ctxKeyDeviceID
	ctxKeyPathParams
)

// RequestIDFromContext extracts the correlation request ID.
func RequestIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyRequestID).(string)
	return v
}

// UserIDFromContext extracts the authenticated user's ID.
func UserIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyUserID).(string)
	return v
}

// UserEmailFromContext extracts the authenticated user's email.
func UserEmailFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyUserEmail).(string)
	return v
}

// UserRoleFromContext extracts the authenticated user's RBAC role ("admin" or "member").
func UserRoleFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyUserRole).(string)
	return v
}

// DeviceIDFromContext extracts the authenticated JWT's optional device ID ("did" claim).
func DeviceIDFromContext(ctx context.Context) string {
	v, _ := ctx.Value(ctxKeyDeviceID).(string)
	return v
}

// PathParam returns a named route parameter captured by the router.
func PathParam(r *http.Request, name string) string {
	params, _ := r.Context().Value(ctxKeyPathParams).(map[string]string)
	return params[name]
}

// Middleware wraps an http.Handler.
type Middleware func(http.Handler) http.Handler

func chain(h http.Handler, mws ...Middleware) http.Handler {
	for i := len(mws) - 1; i >= 0; i-- {
		h = mws[i](h)
	}
	return h
}

func isValidRequestID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' && c != '_' && c != '.' && c != ':' {
			return false
		}
	}
	return true
}

// RequestIDMiddleware attaches or propagates an X-Request-ID header.
func RequestIDMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reqID := r.Header.Get("X-Request-ID")
		if !isValidRequestID(reqID) {
			if id, err := domain.NewUUID(); err == nil {
				reqID = id
			}
		}
		w.Header().Set("X-Request-ID", reqID)
		ctx := context.WithValue(r.Context(), ctxKeyRequestID, reqID)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

const acceptClientHintsHeader = "Sec-CH-UA-Model, Sec-CH-UA-Platform, Sec-CH-UA-Mobile"

// ClientHintsMiddleware emits Accept-CH on primary portal responses (never on the public
// Guest Funnel router) so Chromium-based mobile browsers (Chrome, Edge, Brave, Samsung Internet)
// automatically include the real hardware model in Sec-CH-UA-Model on subsequent HTTPS requests.
func ClientHintsMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Accept-CH", acceptClientHintsHeader)
		next.ServeHTTP(w, r)
	})
}

// SecurityHeadersMiddleware adds baseline HTTP defense-in-depth headers (including HSTS over TLS).
func SecurityHeadersMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
		w.Header().Set("Permissions-Policy", "camera=(self), microphone=(), geolocation=()")
		if r.TLS != nil && shouldEmitHSTS(r.Host) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

// shouldEmitHSTS returns true only for real public FQDNs. Emitting HSTS on local
// IP literals violates RFC 6797 §8.1.1, and emitting HSTS on .local / localhost
// hostnames causes mobile browsers to forcibly upgrade http://<host>:8080/trust
// CA onboarding links to https://<host>:8080/trust (breaking plain-HTTP onboarding).
func shouldEmitHSTS(hostHeader string) bool {
	h := strings.TrimSpace(hostHeader)
	if h == "" {
		return false
	}
	if parsedHost, _, err := net.SplitHostPort(h); err == nil {
		h = parsedHost
	}
	h = strings.ToLower(strings.Trim(strings.TrimSuffix(h, "."), "[]"))
	if h == "" || h == "localhost" || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".localhost") {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return false
	}
	return strings.Contains(h, ".")
}

// RecoveryMiddleware catches panics and returns a clean JSON 500 response.
func RecoveryMiddleware(logger *slog.Logger) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			defer func() {
				if rec := recover(); rec != nil {
					if logger != nil {
						logger.Error("panic recovered",
							"request_id", RequestIDFromContext(r.Context()),
							"method", r.Method,
							"path", r.URL.Path,
							"panic", rec,
						)
					}
					writeError(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred", "")
				}
			}()
			next.ServeHTTP(w, r)
		})
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
	bytes  int64
}

func (sr *statusRecorder) WriteHeader(code int) {
	sr.status = code
	sr.ResponseWriter.WriteHeader(code)
}

func (sr *statusRecorder) Write(p []byte) (int, error) {
	n, err := sr.ResponseWriter.Write(p)
	sr.bytes += int64(n)
	return n, err
}

func (sr *statusRecorder) Flush() {
	if f, ok := sr.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (sr *statusRecorder) Unwrap() http.ResponseWriter {
	return sr.ResponseWriter
}

// LoggingMiddleware logs structured HTTP request telemetry via slog.
func LoggingMiddleware(logger *slog.Logger, trustedProxies []netip.Prefix) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
			next.ServeHTTP(rec, r)
			if logger != nil {
				attrs := []any{
					"request_id", RequestIDFromContext(r.Context()),
					"method", r.Method,
					"path", sanitizeLogPath(r.URL.Path),
					"status", rec.status,
					"bytes", rec.bytes,
					"duration_ms", time.Since(start).Milliseconds(),
					"remote_ip", lan.ClientIPString(r, trustedProxies),
				}
				if r.TLS != nil {
					attrs = append(attrs,
						"tls_version", tls.VersionName(r.TLS.Version),
						"tls_curve", r.TLS.CurveID.String(),
					)
				}
				logger.Info("http_request", attrs...)
			}
		})
	}
}

// sanitizeLogPath redacts raw share tokens, media stream tokens, room codes, and quick-drop PINs from access logs.
func sanitizeLogPath(path string) string {
	for _, prefix := range []string{"/api/v1/s/", "/api/v1/drop/", "/api/v1/stream/", "/api/v1/rooms/", "/s/", "/room/"} {
		if strings.HasPrefix(path, prefix) {
			rest := strings.TrimPrefix(path, prefix)
			if rest == "" {
				return path
			}
			if idx := strings.IndexByte(rest, '/'); idx >= 0 {
				return prefix + "[REDACTED]" + rest[idx:]
			}
			return prefix + "[REDACTED]"
		}
	}
	return path
}

// CORSMiddleware handles CORS headers and OPTIONS preflight requests.
func CORSMiddleware(allowedOrigins []string) Middleware {
	allowAll := false
	originSet := make(map[string]struct{}, len(allowedOrigins))
	for _, o := range allowedOrigins {
		if o == "*" {
			allowAll = true
		}
		originSet[o] = struct{}{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := r.Header.Get("Origin")
			if origin != "" {
				matched := false
				if allowAll {
					w.Header().Set("Access-Control-Allow-Origin", "*")
					matched = true
				} else if _, ok := originSet[origin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					w.Header().Set("Access-Control-Allow-Credentials", "true")
					w.Header().Add("Vary", "Origin")
					matched = true
				}
				if matched {
					w.Header().Set("Access-Control-Allow-Methods", "GET, HEAD, POST, PATCH, PUT, DELETE, OPTIONS")
					w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type, X-Request-ID, X-GoShare-Client, X-GoShare-Sudo, X-GoShare-Drop-Token, X-GoShare-Quick-Token, X-Clipboard-Token, X-File-Passphrase, X-Link-Password, X-PQC-Decap-Key, Upload-Offset, Upload-Length, Range, If-Range")
					w.Header().Set("Access-Control-Expose-Headers", "Content-Disposition, ETag, X-Request-ID, X-GoShare-Remaining-Downloads, Upload-Offset, Upload-Length, Content-Range, Accept-Ranges, Location")
					w.Header().Set("Access-Control-Max-Age", "600")
				}
			}
			if r.Method == http.MethodOptions && r.URL.Path != "/dav" && !strings.HasPrefix(r.URL.Path, "/dav/") {
				w.WriteHeader(http.StatusNoContent)
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// AuthMiddleware requires a valid Bearer access JWT and injects user identity into context.
func AuthMiddleware(tokens *auth.TokenManager) Middleware {
	return AuthMiddlewareWithUsers(tokens, nil)
}

// AuthMiddlewareWithUsers requires a valid Bearer access JWT and, when authSvc is non-nil,
// verifies the user still exists and stamps their live RBAC role into context so role changes
// or account removals take effect immediately without waiting for access JWT expiry.
func AuthMiddlewareWithUsers(tokens *auth.TokenManager, authSvc *service.AuthService) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			header := strings.TrimSpace(r.Header.Get("Authorization"))
			if header == "" {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "authorization header required", "")
				return
			}
			parts := strings.SplitN(header, " ", 2)
			if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || strings.TrimSpace(parts[1]) == "" {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "authorization header must use Bearer scheme", "")
				return
			}

			claims, err := tokens.Verify(strings.TrimSpace(parts[1]), auth.TokenTypeAccess)
			if err != nil {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "invalid or expired access token", "")
				return
			}
			if claims.DeviceID != "" && (tokens.IsDeviceRevoked(claims.DeviceID) || tokens.IsUserDeviceRevoked(claims.Subject, claims.DeviceID)) {
				writeError(w, r, http.StatusUnauthorized, "unauthorized", "device session has been revoked", "")
				return
			}

			role := domain.NormalizeRole(claims.Role)
			email := claims.Email
			if authSvc != nil {
				user, uErr := authSvc.ResolveLiveUser(r.Context(), claims.Subject, claims.Email)
				if uErr != nil {
					if errors.Is(uErr, domain.ErrNotFound) {
						writeError(w, r, http.StatusUnauthorized, "unauthorized", "account is no longer active", "")
						return
					}
					writeDomainError(w, r, nil, uErr)
					return
				}
				role = domain.NormalizeRole(user.Role)
				if user.Email != "" {
					email = user.Email
				}
			}

			ctx := context.WithValue(r.Context(), ctxKeyUserID, claims.Subject)
			ctx = context.WithValue(ctx, ctxKeyUserEmail, email)
			ctx = context.WithValue(ctx, ctxKeyUserRole, role)
			ctx = context.WithValue(ctx, ctxKeyDeviceID, claims.DeviceID)
			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}

// RequireAdmin rejects authenticated callers who do not hold the "admin" role with 403 forbidden.
func RequireAdmin(next http.Handler) http.Handler {
	return RequireLiveAdmin(nil)(next)
}

// RequireLiveAdmin verifies the caller currently holds the live "admin" role in authSvc (when non-nil),
// ensuring demoted administrators lose privileges immediately instead of after JWT expiry.
func RequireLiveAdmin(authSvc *service.AuthService) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if authSvc != nil {
				uid := UserIDFromContext(r.Context())
				email := UserEmailFromContext(r.Context())
				user, err := authSvc.ResolveLiveUser(r.Context(), uid, email)
				if err != nil {
					if errors.Is(err, domain.ErrNotFound) {
						writeError(w, r, http.StatusUnauthorized, "unauthorized", "account is no longer active", "")
						return
					}
					writeError(w, r, http.StatusForbidden, "forbidden", "administrator privileges are required", "")
					return
				}
				if domain.NormalizeRole(user.Role) != domain.RoleAdmin {
					writeError(w, r, http.StatusForbidden, "forbidden", "administrator privileges are required", "")
					return
				}
				next.ServeHTTP(w, r)
				return
			}
			if UserRoleFromContext(r.Context()) != domain.RoleAdmin {
				writeError(w, r, http.StatusForbidden, "forbidden", "administrator privileges are required", "")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// RateLimiter implements a per-IP token-bucket rate limiter with automatic stale bucket cleanup.
type RateLimiter struct {
	mu       sync.Mutex
	rps      float64
	burst    float64
	buckets  map[string]*tokenBucket
	lastGC   time.Time
	now      func() time.Time
}

type tokenBucket struct {
	tokens   float64
	lastSeen time.Time
}

// NewRateLimiter constructs a RateLimiter. If rps <= 0 or burst <= 0, rate limiting is disabled.
func NewRateLimiter(rps float64, burst int) *RateLimiter {
	return &RateLimiter{
		rps:     rps,
		burst:   float64(burst),
		buckets: make(map[string]*tokenBucket),
		lastGC:  time.Now(),
		now:     time.Now,
	}
}

// Allow consumes one token for key and reports whether the request is permitted.
func (rl *RateLimiter) Allow(key string) bool {
	if rl == nil || rl.rps <= 0 || rl.burst <= 0 {
		return true
	}

	now := rl.now()
	rl.mu.Lock()
	defer rl.mu.Unlock()

	if now.Sub(rl.lastGC) > 5*time.Minute {
		for k, b := range rl.buckets {
			if now.Sub(b.lastSeen) > 10*time.Minute {
				delete(rl.buckets, k)
			}
		}
		rl.lastGC = now
	}

	b, ok := rl.buckets[key]
	if !ok {
		rl.buckets[key] = &tokenBucket{tokens: rl.burst - 1, lastSeen: now}
		return true
	}

	elapsed := now.Sub(b.lastSeen).Seconds()
	b.lastSeen = now
	b.tokens += elapsed * rl.rps
	if b.tokens > rl.burst {
		b.tokens = rl.burst
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// Middleware enforces the per-IP rate limit on wrapped handlers using validated client IPs.
func (rl *RateLimiter) Middleware(trustedProxies []netip.Prefix) Middleware {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !rl.Allow(lan.ClientIPString(r, trustedProxies)) {
				w.Header().Set("Retry-After", "1")
				writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many requests, please retry shortly", "")
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}
