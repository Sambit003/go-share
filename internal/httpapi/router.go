package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"sort"
	"strings"

	"go-share/internal/auth"
	"go-share/internal/repository"
	"go-share/internal/service"
	"go-share/internal/storage"
)

// Dependencies bundles all services and settings required by the HTTP API.
type Dependencies struct {
	Logger             *slog.Logger
	Tokens             *auth.TokenManager
	AuthService        *service.AuthService
	FileService        *service.FileService
	ShareService       *service.ShareService
	DBHealth           repository.HealthChecker
	Storage            storage.Backend
	MaxUploadBytes     int64
	CORSAllowedOrigins []string
	RateLimitRPS       float64
	RateLimitBurst     int
}

type route struct {
	method   string
	segments []string
	handler  http.Handler
}

type router struct {
	routes []route
}

func (rt *router) handle(method, pattern string, handler http.Handler) {
	rt.routes = append(rt.routes, route{
		method:   method,
		segments: splitPath(pattern),
		handler:  handler,
	})
}

func (rt *router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqSegs := splitPath(r.URL.Path)
	var allowedMethods []string

	for _, candidate := range rt.routes {
		params, ok := matchSegments(candidate.segments, reqSegs)
		if !ok {
			continue
		}
		if candidate.method == r.Method {
			if len(params) > 0 {
				ctx := context.WithValue(r.Context(), ctxKeyPathParams, params)
				r = r.WithContext(ctx)
			}
			candidate.handler.ServeHTTP(w, r)
			return
		}
		allowedMethods = append(allowedMethods, candidate.method)
	}

	if len(allowedMethods) > 0 {
		sort.Strings(allowedMethods)
		w.Header().Set("Allow", strings.Join(allowedMethods, ", "))
		writeError(w, r, http.StatusMethodNotAllowed, "method_not_allowed", "method not allowed", "")
		return
	}
	writeError(w, r, http.StatusNotFound, "not_found", "endpoint not found", "")
}

func splitPath(p string) []string {
	trimmed := strings.Trim(p, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func matchSegments(pattern, actual []string) (map[string]string, bool) {
	if len(pattern) != len(actual) {
		return nil, false
	}
	var params map[string]string
	for i := range pattern {
		seg := pattern[i]
		if len(seg) > 2 && seg[0] == '{' && seg[len(seg)-1] == '}' {
			if actual[i] == "" {
				return nil, false
			}
			if params == nil {
				params = make(map[string]string, 2)
			}
			params[seg[1:len(seg)-1]] = actual[i]
			continue
		}
		if seg != actual[i] {
			return nil, false
		}
	}
	return params, true
}

// NewHandler constructs the fully wired HTTP handler with middleware and all v1 routes.
func NewHandler(deps Dependencies) http.Handler {
	rt := &router{}

	healthH := &healthHandler{
		db:      deps.DBHealth,
		storage: deps.Storage,
		logger:  deps.Logger,
	}
	authH := &authHandler{
		svc:    deps.AuthService,
		logger: deps.Logger,
	}
	fileH := &fileHandler{
		svc:            deps.FileService,
		logger:         deps.Logger,
		maxUploadBytes: deps.MaxUploadBytes,
	}
	shareH := &shareHandler{
		svc:    deps.ShareService,
		logger: deps.Logger,
	}

	requireAuth := AuthMiddleware(deps.Tokens)
	limiter := NewRateLimiter(deps.RateLimitRPS, deps.RateLimitBurst)

	// Health & OpenAPI docs (unauthenticated, unthrottled)
	rt.handle(http.MethodGet, "/healthz", http.HandlerFunc(healthH.liveness))
	rt.handle(http.MethodGet, "/readyz", http.HandlerFunc(healthH.readiness))
	rt.handle(http.MethodGet, "/openapi.yaml", http.HandlerFunc(healthH.openAPI))

	// Auth endpoints
	rt.handle(http.MethodPost, "/api/v1/auth/register", limiter.Middleware(http.HandlerFunc(authH.register)))
	rt.handle(http.MethodPost, "/api/v1/auth/login", limiter.Middleware(http.HandlerFunc(authH.login)))
	rt.handle(http.MethodPost, "/api/v1/auth/refresh", limiter.Middleware(http.HandlerFunc(authH.refresh)))
	rt.handle(http.MethodGet, "/api/v1/auth/me", limiter.Middleware(requireAuth(http.HandlerFunc(authH.me))))

	// File endpoints (authenticated)
	rt.handle(http.MethodPost, "/api/v1/files", limiter.Middleware(requireAuth(http.HandlerFunc(fileH.upload))))
	rt.handle(http.MethodGet, "/api/v1/files", limiter.Middleware(requireAuth(http.HandlerFunc(fileH.list))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}", limiter.Middleware(requireAuth(http.HandlerFunc(fileH.getMetadata))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/download", limiter.Middleware(requireAuth(http.HandlerFunc(fileH.download))))
	rt.handle(http.MethodPatch, "/api/v1/files/{id}", limiter.Middleware(requireAuth(http.HandlerFunc(fileH.updateMetadata))))
	rt.handle(http.MethodDelete, "/api/v1/files/{id}", limiter.Middleware(requireAuth(http.HandlerFunc(fileH.delete))))

	// Share link management (authenticated, owner-only)
	rt.handle(http.MethodPost, "/api/v1/files/{id}/links", limiter.Middleware(requireAuth(http.HandlerFunc(shareH.createLink))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/links", limiter.Middleware(requireAuth(http.HandlerFunc(shareH.listLinks))))
	rt.handle(http.MethodDelete, "/api/v1/links/{linkId}", limiter.Middleware(requireAuth(http.HandlerFunc(shareH.revokeLink))))

	// User-to-user sharing (authenticated)
	rt.handle(http.MethodPost, "/api/v1/files/{id}/shares", limiter.Middleware(requireAuth(http.HandlerFunc(shareH.shareWithUser))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/shares", limiter.Middleware(requireAuth(http.HandlerFunc(shareH.listFileShares))))
	rt.handle(http.MethodDelete, "/api/v1/files/{id}/shares/{shareId}", limiter.Middleware(requireAuth(http.HandlerFunc(shareH.revokeFileShare))))
	rt.handle(http.MethodGet, "/api/v1/shared-with-me", limiter.Middleware(requireAuth(http.HandlerFunc(shareH.listSharedWithMe))))

	// Public share link access (unauthenticated, rate-limited)
	rt.handle(http.MethodGet, "/api/v1/s/{token}", limiter.Middleware(http.HandlerFunc(shareH.inspectPublicLink)))
	rt.handle(http.MethodGet, "/api/v1/s/{token}/download", limiter.Middleware(http.HandlerFunc(shareH.downloadPublicLink)))
	rt.handle(http.MethodPost, "/api/v1/s/{token}/download", limiter.Middleware(http.HandlerFunc(shareH.downloadPublicLink)))

	return chain(
		rt,
		RequestIDMiddleware,
		RecoveryMiddleware(deps.Logger),
		SecurityHeadersMiddleware,
		CORSMiddleware(deps.CORSAllowedOrigins),
		LoggingMiddleware(deps.Logger),
	)
}
