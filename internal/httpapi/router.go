package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/clipbridge"
	"go-share/internal/clipboard"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/logging"
	"go-share/internal/mesh"
	"go-share/internal/repository"
	"go-share/internal/rooms"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
	"go-share/internal/webdav"
	"go-share/internal/webui"
)

// Dependencies bundles all services and settings required by the HTTP API.
type Dependencies struct {
	Logger             *slog.Logger
	Tokens             *auth.TokenManager
	AuthService        *service.AuthService
	FileService        *service.FileService
	ShareService       *service.ShareService
	PQCService         *service.PQCService
	UploadService      service.UploadSessionService
	DropService        *service.DropService
	DBHealth           repository.HealthChecker
	Storage            storage.Backend
	MaxUploadBytes     int64
	CORSAllowedOrigins []string
	RateLimitRPS       float64
	RateLimitBurst     int
	DropRateLimitRPS   float64
	DropRateLimitBurst int
	AllowedCIDRs          []netip.Prefix
	TrustedProxies        []netip.Prefix
	PublicBaseURL         string
	LANOnly               bool
	BindMode              string
	LANEndpoints            []lan.Endpoint
	LANEndpointsProvider    func() []lan.Endpoint
	ReachableURLs           []string
	ReachableURLsProvider   func() []string
	DiscoveryStatusProvider func() mdns.DiscoveryStatus
	CryptoPosture           crypto.CryptoPosture
	TLSMode            tlsutil.Mode
	TLSManager         *tlsutil.Manager
	OnCAExported       func()
	CACertPEM          []byte
	TLSCertInfo        *tlsutil.CertInfo
	NodeName           string
	PQCSigner          crypto.Signer
	MeshRegistry       *mesh.PeerRegistry
	MeshPairing        *mesh.PairingService
	MeshPKI            *mesh.PKIService
	MeshIdentitySync   *mesh.IdentitySyncService
	MeshCatalog        *mesh.CatalogService
	MeshTransfers      *mesh.TransferQueue
	EventBroker        *events.Broker
	Clipboard          *clipboard.Store
	ClipboardBridge    *clipbridge.Bridge
	ClipboardTokens    *clipboard.ShortcutTokenStore
	Rooms              *rooms.Manager
	AuditLog           *audit.Logger
	LogHub             *logging.Hub
}

type route struct {
	method   string
	segments []string
	handler  http.Handler
}

type router struct {
	routes     []route
	davHandler http.Handler
}

func (rt *router) handle(method, pattern string, handler http.Handler) {
	rt.routes = append(rt.routes, route{
		method:   method,
		segments: splitPath(pattern),
		handler:  handler,
	})
}

func (rt *router) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if (r.Method == http.MethodGet || r.Method == http.MethodHead) && strings.HasPrefix(r.URL.Path, "/_next/") {
		webui.ServeNextAsset(w, r)
		return
	}
	if rt.davHandler != nil && (r.URL.Path == webdav.Prefix || strings.HasPrefix(r.URL.Path, webdav.Prefix+"/")) {
		rc := http.NewResponseController(w)
		switch r.Method {
		case http.MethodGet:
			_ = rc.SetWriteDeadline(time.Time{})
		case http.MethodPut:
			_ = rc.SetWriteDeadline(time.Time{})
			r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)
		}
		rt.davHandler.ServeHTTP(w, r)
		return
	}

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

	jwtAlg := ""
	if deps.Tokens != nil {
		jwtAlg = deps.Tokens.Algorithm()
	}
	nodeName := deps.NodeName
	if nodeName == "" && deps.MeshRegistry != nil {
		nodeName = deps.MeshRegistry.Self().Name
	}
	urlProvider := deps.ReachableURLsProvider
	if urlProvider == nil {
		staticURLs := append([]string(nil), deps.ReachableURLs...)
		urlProvider = func() []string { return staticURLs }
	}
	endpointsProvider := deps.LANEndpointsProvider
	if endpointsProvider == nil {
		staticEps := append([]lan.Endpoint(nil), deps.LANEndpoints...)
		endpointsProvider = func() []lan.Endpoint { return staticEps }
	}

	healthH := &healthHandler{
		db:            deps.DBHealth,
		storage:       deps.Storage,
		auditLog:      deps.AuditLog,
		logger:        deps.Logger,
		lanOnly:       deps.LANOnly,
		bindMode:      deps.BindMode,
		lanEndpoints:    endpointsProvider,
		reachableURLs:   urlProvider,
		discoveryStatus: deps.DiscoveryStatusProvider,
		cryptoPosture:   deps.CryptoPosture,
		tlsMode:       deps.TLSMode,
		tlsManager:    deps.TLSManager,
		onCAExported:  deps.OnCAExported,
		caCertPEM:     deps.CACertPEM,
		tlsCertInfo:   deps.TLSCertInfo,
		nodeName:      nodeName,
		jwtAlg:        jwtAlg,
		pqcSigner:     deps.PQCSigner,
	}
	authH := &authHandler{
		svc:            deps.AuthService,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
	}
	fileH := &fileHandler{
		svc:            deps.FileService,
		meshCatalog:    deps.MeshCatalog,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
		maxUploadBytes: deps.MaxUploadBytes,
		tokens:         deps.Tokens,
	}
	shareH := &shareHandler{
		svc:            deps.ShareService,
		logger:         deps.Logger,
		publicBaseURL:  deps.PublicBaseURL,
		trustedProxies: deps.TrustedProxies,
		reachableURLs:  urlProvider,
	}
	pqcH := &pqcHandler{
		svc:    deps.PQCService,
		logger: deps.Logger,
	}
	manifestH := &manifestHandler{
		files:  deps.FileService,
		shares: deps.ShareService,
		signer: deps.PQCSigner,
		logger: deps.Logger,
	}
	uploadH := &uploadHandler{
		svc:    deps.UploadService,
		logger: deps.Logger,
	}
	dropH := &dropHandler{
		dropSvc:        deps.DropService,
		shareSvc:       deps.ShareService,
		broker:         deps.EventBroker,
		auditLog:       deps.AuditLog,
		logger:         deps.Logger,
		maxUploadBytes: deps.MaxUploadBytes,
		trustedProxies: deps.TrustedProxies,
		publicBaseURL:  deps.PublicBaseURL,
		reachableURLs:  urlProvider,
	}
	eventsH := &eventsHandler{
		broker: deps.EventBroker,
		tokens: deps.Tokens,
		logger: deps.Logger,
	}
	clipTokens := deps.ClipboardTokens
	if clipTokens == nil {
		clipTokens = clipboard.NewShortcutTokenStore("")
	}
	clipH := &clipboardHandler{
		store:          deps.Clipboard,
		shortcutTokens: clipTokens,
		tokens:         deps.Tokens,
		broker:         deps.EventBroker,
		pairing:        deps.MeshPairing,
		registry:       deps.MeshRegistry,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
	}
	clipH.attachBridge(deps.ClipboardBridge)
	meshH := &meshHandler{
		registry:       deps.MeshRegistry,
		pairing:        deps.MeshPairing,
		pki:            deps.MeshPKI,
		identitySync:   deps.MeshIdentitySync,
		catalog:        deps.MeshCatalog,
		queue:          deps.MeshTransfers,
		fileSvc:        deps.FileService,
		tokens:         deps.Tokens,
		broker:         deps.EventBroker,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
	}
	roomH := &roomHandler{
		manager:        deps.Rooms,
		tokens:         deps.Tokens,
		publicBaseURL:  deps.PublicBaseURL,
		reachableURLs:  urlProvider,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
	}
	mediaH := newMediaHandler(deps.FileService, deps.MeshCatalog, urlProvider, deps.PublicBaseURL, deps.TrustedProxies, deps.Logger)
	logsH := &logsHandler{
		hub:    deps.LogHub,
		logger: deps.Logger,
	}

	requireAuth := AuthMiddleware(deps.Tokens)
	limiter := NewRateLimiter(deps.RateLimitRPS, deps.RateLimitBurst)
	limitMW := limiter.Middleware(deps.TrustedProxies)
	dropLimiter := NewRateLimiter(deps.DropRateLimitRPS, deps.DropRateLimitBurst)
	dropLimitMW := dropLimiter.Middleware(deps.TrustedProxies)

	if deps.AuthService != nil && deps.FileService != nil {
		davH := webdav.NewHandler(webdav.Options{
			AuthService:    deps.AuthService,
			FileService:    deps.FileService,
			Tokens:         deps.Tokens,
			MaxUploadBytes: deps.MaxUploadBytes,
			RequireTLS:     deps.TLSMode != "" && deps.TLSMode != tlsutil.ModeOff,
			Logger:         deps.Logger,
		})
		rt.davHandler = limitMW(davH)
	}

	// Embedded air-gapped Next.js + shadcn/ui LAN Web Portal & public share landing pages
	rt.handle(http.MethodGet, "/", http.HandlerFunc(webui.ServeIndex))
	rt.handle(http.MethodGet, "/app", http.HandlerFunc(webui.ServeIndex))
	rt.handle(http.MethodGet, "/nodes", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "nodes") }))
	rt.handle(http.MethodGet, "/clipboard", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "clipboard") }))
	rt.handle(http.MethodGet, "/drop", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "drop") }))
	rt.handle(http.MethodGet, "/security", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "security") }))
	rt.handle(http.MethodGet, "/share-target", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "share-target") }))
	rt.handle(http.MethodPost, "/share-target", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/share-target", http.StatusSeeOther)
	}))
	rt.handle(http.MethodGet, "/logo.svg", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "logo.svg") }))
	rt.handle(http.MethodGet, "/icon.svg", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "icon.svg") }))
	// Next.js App Router static RSC prefetch payloads for zero-reload client navigation
	for _, rscFile := range []string{"index.txt", "nodes.txt", "clipboard.txt", "drop.txt", "security.txt", "share-target.txt", "s.txt", "room.txt"} {
		name := rscFile
		rt.handle(http.MethodGet, "/"+name, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			webui.ServeAsset(w, r, name)
		}))
	}
	rt.handle(http.MethodGet, "/app/assets/{name}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webui.ServeAsset(w, r, PathParam(r, "name"))
	}))
	rt.handle(http.MethodGet, "/app/{page}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webui.ServePage(w, r, PathParam(r, "page"))
	}))
	rt.handle(http.MethodGet, "/s", http.HandlerFunc(webui.ServeSharePage))
	rt.handle(http.MethodGet, "/s/{token}", http.HandlerFunc(webui.ServeSharePage))
	rt.handle(http.MethodGet, "/room", http.HandlerFunc(webui.ServeRoomPage))
	rt.handle(http.MethodGet, "/room/{code}", http.HandlerFunc(webui.ServeRoomPage))
	rt.handle(http.MethodGet, "/manifest.webmanifest", http.HandlerFunc(webui.ServeManifest))
	rt.handle(http.MethodGet, "/sw.js", http.HandlerFunc(webui.ServeServiceWorker))

	// Health & OpenAPI docs (unauthenticated, unthrottled)
	rt.handle(http.MethodGet, "/healthz", http.HandlerFunc(healthH.liveness))
	rt.handle(http.MethodGet, "/readyz", http.HandlerFunc(healthH.readiness))
	rt.handle(http.MethodGet, "/openapi.yaml", http.HandlerFunc(healthH.openAPI))
	rt.handle(http.MethodGet, "/ca.crt", limitMW(http.HandlerFunc(healthH.caCert)))
	rt.handle(http.MethodGet, "/ca.der", limitMW(http.HandlerFunc(healthH.caCertDER)))
	rt.handle(http.MethodGet, "/ca.mobileconfig", limitMW(http.HandlerFunc(healthH.caMobileConfig)))
	rt.handle(http.MethodGet, "/trust", limitMW(http.HandlerFunc(healthH.trustPage)))
	rt.handle(http.MethodGet, "/.well-known/pqc-keys.json", http.HandlerFunc(manifestH.pqcKeys))
	rt.handle(http.MethodGet, "/api/v1/system/network", limitMW(requireAuth(http.HandlerFunc(healthH.networkInfo))))
	rt.handle(http.MethodGet, "/api/v1/system/crypto", limitMW(requireAuth(http.HandlerFunc(healthH.cryptoInfo))))
	rt.handle(http.MethodGet, "/api/v1/system/audit", limitMW(requireAuth(http.HandlerFunc(healthH.auditLogEntries))))
	rt.handle(http.MethodGet, "/api/v1/system/storage", limitMW(requireAuth(http.HandlerFunc(fileH.storageSummary))))
	rt.handle(http.MethodGet, "/api/v1/system/logs", limitMW(requireAuth(http.HandlerFunc(logsH.listLogs))))
	rt.handle(http.MethodGet, "/api/v1/system/logs/stream", limitMW(requireAuth(http.HandlerFunc(logsH.streamLogs))))

	// Multi-node LAN mesh discovery, pairing & ML-DSA-87 signed peer RPC
	rt.handle(http.MethodGet, "/api/v1/mesh/self", limitMW(http.HandlerFunc(meshH.self)))
	rt.handle(http.MethodGet, "/api/v1/mesh/peers", limitMW(requireAuth(http.HandlerFunc(meshH.peers))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pair/start", limitMW(requireAuth(http.HandlerFunc(meshH.startPairing))))
	rt.handle(http.MethodDelete, "/api/v1/mesh/pair/start", limitMW(requireAuth(http.HandlerFunc(meshH.cancelPairing))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pair/accept", limitMW(requireAuth(http.HandlerFunc(meshH.acceptPairing))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pair/complete", limitMW(http.HandlerFunc(meshH.completePairing)))
	rt.handle(http.MethodDelete, "/api/v1/mesh/peers/{nodeId}", limitMW(requireAuth(http.HandlerFunc(meshH.unpairPeer))))
	rt.handle(http.MethodGet, "/api/v1/mesh/pki/status", limitMW(requireAuth(http.HandlerFunc(meshH.pkiStatus))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/challenge", limitMW(http.HandlerFunc(meshH.pkiChallenge)))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/enroll", limitMW(http.HandlerFunc(meshH.pkiEnroll("mesh.pki.enroll"))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/renew", limitMW(http.HandlerFunc(meshH.pkiEnroll("mesh.pki.renew"))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/standby-crosscert", limitMW(http.HandlerFunc(meshH.pkiStandbyCrossCert)))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/rotate-root", limitMW(requireAuth(http.HandlerFunc(meshH.pkiRotateRoot))))
	rt.handle(http.MethodPost, "/api/v1/mesh/rpc/ping", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcPing))))
	rt.handle(http.MethodPost, "/api/v1/mesh/sync/users", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.syncUsers))))
	rt.handle(http.MethodPost, "/api/v1/mesh/sync/catalog", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.syncCatalog))))
	rt.handle(http.MethodPost, "/api/v1/mesh/rpc/kem-key", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcKEMKey))))
	rt.handle(http.MethodPost, "/api/v1/mesh/rpc/receive-blob", limitMW(http.HandlerFunc(meshH.rpcReceiveBlob)))
	rt.handle(http.MethodGet, "/api/v1/mesh/rpc/files/{id}/download", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcDownloadFile))))
	rt.handle(http.MethodHead, "/api/v1/mesh/rpc/files/{id}/download", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcDownloadFile))))
	rt.handle(http.MethodPost, "/api/v1/mesh/push", limitMW(requireAuth(http.HandlerFunc(meshH.pushFile))))
	rt.handle(http.MethodPost, "/api/v1/mesh/broadcast", limitMW(requireAuth(http.HandlerFunc(meshH.broadcastFile))))
	rt.handle(http.MethodPost, "/api/v1/mesh/beam", limitMW(requireAuth(http.HandlerFunc(meshH.beam))))
	rt.handle(http.MethodPost, "/api/v1/mesh/rpc/beam", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcBeam))))
	rt.handle(http.MethodGet, "/api/v1/mesh/transfers", limitMW(requireAuth(http.HandlerFunc(meshH.listTransfers))))
	rt.handle(http.MethodDelete, "/api/v1/mesh/transfers/{id}", limitMW(requireAuth(http.HandlerFunc(meshH.cancelTransfer))))
	rt.handle(http.MethodPost, "/api/v1/mesh/sync/clipboard", limitMW(meshH.requireSignedPeer(http.HandlerFunc(clipH.syncFromPeer))))

	// Real-time SSE events & RAM-only encrypted LAN clipboard
	requireClipAuth := clipH.requireClipboardAuth
	rt.handle(http.MethodGet, "/api/v1/events", limitMW(http.HandlerFunc(eventsH.stream)))
	rt.handle(http.MethodPost, "/api/v1/clipboard", limitMW(requireClipAuth(http.HandlerFunc(clipH.set))))
	rt.handle(http.MethodPost, "/api/v1/clipboard/image", limitMW(requireClipAuth(http.HandlerFunc(clipH.setImage))))
	rt.handle(http.MethodGet, "/api/v1/clipboard", limitMW(requireClipAuth(http.HandlerFunc(clipH.get))))
	rt.handle(http.MethodGet, "/api/v1/clipboard/history", limitMW(requireClipAuth(http.HandlerFunc(clipH.history))))
	rt.handle(http.MethodGet, "/api/v1/clipboard/items/{id}/content", limitMW(requireClipAuth(http.HandlerFunc(clipH.itemContent))))
	rt.handle(http.MethodPost, "/api/v1/clipboard/items/{id}/pin", limitMW(requireAuth(http.HandlerFunc(clipH.pinItem))))
	rt.handle(http.MethodDelete, "/api/v1/clipboard/items/{id}", limitMW(requireClipAuth(http.HandlerFunc(clipH.deleteItem))))
	rt.handle(http.MethodDelete, "/api/v1/clipboard", limitMW(requireClipAuth(http.HandlerFunc(clipH.delete))))
	rt.handle(http.MethodGet, "/api/v1/clipboard/bridge", limitMW(requireAuth(http.HandlerFunc(clipH.bridgeStatus))))
	rt.handle(http.MethodPost, "/api/v1/clipboard/bridge", limitMW(requireAuth(http.HandlerFunc(clipH.toggleBridge))))
	rt.handle(http.MethodGet, "/api/v1/clipboard/shortcut-tokens", limitMW(requireAuth(http.HandlerFunc(clipH.listShortcutTokens))))
	rt.handle(http.MethodPost, "/api/v1/clipboard/shortcut-tokens", limitMW(requireAuth(http.HandlerFunc(clipH.createShortcutToken))))
	rt.handle(http.MethodDelete, "/api/v1/clipboard/shortcut-tokens/{id}", limitMW(requireAuth(http.HandlerFunc(clipH.revokeShortcutToken))))

	// Ephemeral Live LAN Broadcast Rooms (/room/<code>)
	rt.handle(http.MethodPost, "/api/v1/rooms", limitMW(requireAuth(http.HandlerFunc(roomH.createRoom))))
	rt.handle(http.MethodGet, "/api/v1/rooms", limitMW(requireAuth(http.HandlerFunc(roomH.listRooms))))
	rt.handle(http.MethodDelete, "/api/v1/rooms/{code}", limitMW(requireAuth(http.HandlerFunc(roomH.closeRoom))))
	rt.handle(http.MethodGet, "/api/v1/rooms/{code}", limitMW(http.HandlerFunc(roomH.getRoom)))
	rt.handle(http.MethodPost, "/api/v1/rooms/{code}/unlock", dropLimitMW(http.HandlerFunc(roomH.unlockRoom)))
	rt.handle(http.MethodGet, "/api/v1/rooms/{code}/qr", limitMW(http.HandlerFunc(roomH.roomQR)))
	rt.handle(http.MethodGet, "/api/v1/rooms/{code}/events", limitMW(http.HandlerFunc(roomH.streamRoom)))
	rt.handle(http.MethodPost, "/api/v1/rooms/{code}/messages", limitMW(http.HandlerFunc(roomH.postMessage)))
	rt.handle(http.MethodPost, "/api/v1/rooms/{code}/files", dropLimitMW(http.HandlerFunc(roomH.postFile)))
	rt.handle(http.MethodGet, "/api/v1/rooms/{code}/items/{itemId}/download", limitMW(http.HandlerFunc(roomH.downloadItem)))

	// Auth endpoints
	rt.handle(http.MethodPost, "/api/v1/auth/register", limitMW(http.HandlerFunc(authH.register)))
	rt.handle(http.MethodPost, "/api/v1/auth/login", limitMW(http.HandlerFunc(authH.login)))
	rt.handle(http.MethodPost, "/api/v1/auth/refresh", limitMW(http.HandlerFunc(authH.refresh)))
	rt.handle(http.MethodPost, "/api/v1/auth/logout", limitMW(http.HandlerFunc(authH.logout)))
	rt.handle(http.MethodPost, "/api/v1/auth/verify-password", dropLimitMW(requireAuth(http.HandlerFunc(authH.verifyPassword))))
	rt.handle(http.MethodGet, "/api/v1/auth/me", limitMW(requireAuth(http.HandlerFunc(authH.me))))
	rt.handle(http.MethodPost, "/api/v1/auth/keys", limitMW(requireAuth(http.HandlerFunc(pqcH.registerKey))))
	rt.handle(http.MethodGet, "/api/v1/auth/keys", limitMW(requireAuth(http.HandlerFunc(pqcH.getOwnKey))))
	rt.handle(http.MethodGet, "/api/v1/users/{id}/public-key", limitMW(requireAuth(http.HandlerFunc(pqcH.getUserPublicKey))))

	// File endpoints (authenticated)
	rt.handle(http.MethodPost, "/api/v1/files", limitMW(requireAuth(http.HandlerFunc(fileH.upload))))
	rt.handle(http.MethodPost, "/api/v1/files/archive", limitMW(requireAuth(http.HandlerFunc(fileH.downloadSelectedArchive))))
	rt.handle(http.MethodPost, "/api/v1/files/dedup-check", limitMW(requireAuth(http.HandlerFunc(fileH.dedupCheck))))
	rt.handle(http.MethodGet, "/api/v1/files", limitMW(requireAuth(http.HandlerFunc(fileH.list))))
	rt.handle(http.MethodGet, "/api/v1/files/trash", limitMW(requireAuth(http.HandlerFunc(fileH.listTrash))))
	rt.handle(http.MethodDelete, "/api/v1/files/trash", limitMW(requireAuth(http.HandlerFunc(fileH.emptyTrash))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}", limitMW(requireAuth(http.HandlerFunc(fileH.getMetadata))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/download", limitMW(requireAuth(http.HandlerFunc(fileH.download))))
	rt.handle(http.MethodHead, "/api/v1/files/{id}/download", limitMW(requireAuth(http.HandlerFunc(fileH.download))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/stream-token", limitMW(requireAuth(http.HandlerFunc(mediaH.issueStreamToken))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/thumbnail", limitMW(requireAuth(http.HandlerFunc(mediaH.thumbnail))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/trash", limitMW(requireAuth(http.HandlerFunc(fileH.moveToTrash))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/restore", limitMW(requireAuth(http.HandlerFunc(fileH.restoreFromTrash))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/evict", limitMW(requireAuth(http.HandlerFunc(fileH.evictLocalCopy))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/versions", limitMW(requireAuth(http.HandlerFunc(fileH.listVersions))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/versions/{versionId}/download", limitMW(requireAuth(http.HandlerFunc(fileH.downloadVersion))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/versions/{versionId}/restore", limitMW(requireAuth(http.HandlerFunc(fileH.restoreVersion))))
	rt.handle(http.MethodGet, "/api/v1/stream/{token}", limitMW(http.HandlerFunc(mediaH.streamByToken)))
	rt.handle(http.MethodHead, "/api/v1/stream/{token}", limitMW(http.HandlerFunc(mediaH.streamByToken)))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/envelope", limitMW(requireAuth(http.HandlerFunc(pqcH.getFileEnvelope))))
	rt.handle(http.MethodPut, "/api/v1/files/{id}/envelopes/{recipientId}", limitMW(requireAuth(http.HandlerFunc(pqcH.putRecipientEnvelope))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/manifest", limitMW(requireAuth(http.HandlerFunc(manifestH.fileManifest))))
	rt.handle(http.MethodPatch, "/api/v1/files/{id}", limitMW(requireAuth(http.HandlerFunc(fileH.updateMetadata))))
	rt.handle(http.MethodDelete, "/api/v1/files/{id}", limitMW(requireAuth(http.HandlerFunc(fileH.delete))))
	rt.handle(http.MethodGet, "/api/v1/folders/archive", limitMW(requireAuth(http.HandlerFunc(fileH.downloadFolderArchive))))

	// Resumable chunked uploads (authenticated)
	rt.handle(http.MethodPost, "/api/v1/uploads", limitMW(requireAuth(http.HandlerFunc(uploadH.create))))
	rt.handle(http.MethodHead, "/api/v1/uploads/{id}", limitMW(requireAuth(http.HandlerFunc(uploadH.status))))
	rt.handle(http.MethodGet, "/api/v1/uploads/{id}", limitMW(requireAuth(http.HandlerFunc(uploadH.status))))
	rt.handle(http.MethodPatch, "/api/v1/uploads/{id}", limitMW(requireAuth(http.HandlerFunc(uploadH.appendChunk))))
	rt.handle(http.MethodPost, "/api/v1/uploads/{id}/complete", limitMW(requireAuth(http.HandlerFunc(uploadH.complete))))
	rt.handle(http.MethodDelete, "/api/v1/uploads/{id}", limitMW(requireAuth(http.HandlerFunc(uploadH.abort))))

	// Share link management (authenticated, owner-only)
	rt.handle(http.MethodPost, "/api/v1/files/{id}/links", limitMW(requireAuth(http.HandlerFunc(shareH.createLink))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/links", limitMW(requireAuth(http.HandlerFunc(shareH.listLinks))))
	rt.handle(http.MethodDelete, "/api/v1/links/{linkId}", limitMW(requireAuth(http.HandlerFunc(shareH.revokeLink))))

	// User-to-user sharing (authenticated)
	rt.handle(http.MethodPost, "/api/v1/files/{id}/shares", limitMW(requireAuth(http.HandlerFunc(shareH.shareWithUser))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/shares", limitMW(requireAuth(http.HandlerFunc(shareH.listFileShares))))
	rt.handle(http.MethodDelete, "/api/v1/files/{id}/shares/{shareId}", limitMW(requireAuth(http.HandlerFunc(shareH.revokeFileShare))))
	rt.handle(http.MethodGet, "/api/v1/shared-with-me", limitMW(requireAuth(http.HandlerFunc(shareH.listSharedWithMe))))

	// Public share link access (unauthenticated, rate-limited)
	rt.handle(http.MethodGet, "/api/v1/s/{token}", limitMW(http.HandlerFunc(shareH.inspectPublicLink)))
	rt.handle(http.MethodGet, "/api/v1/s/{token}/manifest", limitMW(http.HandlerFunc(manifestH.publicLinkManifest)))
	rt.handle(http.MethodGet, "/api/v1/s/{token}/qr", limitMW(http.HandlerFunc(dropH.shareLinkQR)))
	rt.handle(http.MethodGet, "/api/v1/s/{token}/download", limitMW(http.HandlerFunc(shareH.downloadPublicLink)))
	rt.handle(http.MethodPost, "/api/v1/s/{token}/download", limitMW(http.HandlerFunc(shareH.downloadPublicLink)))

	// Time-boxed 6-digit PIN Quick-Drop inbox
	rt.handle(http.MethodPost, "/api/v1/drop-sessions", limitMW(requireAuth(http.HandlerFunc(dropH.createSession))))
	rt.handle(http.MethodGet, "/api/v1/drop-sessions", limitMW(requireAuth(http.HandlerFunc(dropH.listSessions))))
	rt.handle(http.MethodDelete, "/api/v1/drop-sessions/{id}", limitMW(requireAuth(http.HandlerFunc(dropH.closeSession))))
	rt.handle(http.MethodPost, "/api/v1/drop/{pin}", dropLimitMW(http.HandlerFunc(dropH.uploadByPIN)))

	return chain(
		rt,
		RequestIDMiddleware,
		RecoveryMiddleware(deps.Logger),
		SecurityHeadersMiddleware,
		CORSMiddleware(deps.CORSAllowedOrigins),
		LoggingMiddleware(deps.Logger, deps.TrustedProxies),
		lan.AllowlistMiddleware(deps.AllowedCIDRs, deps.TrustedProxies, deps.Logger),
	)
}
