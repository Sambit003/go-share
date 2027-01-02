package httpapi

import (
	"context"
	"log/slog"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync/atomic"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/clipbridge"
	"go-share/internal/clipboard"
	"go-share/internal/compat/localsend"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/logging"
	"go-share/internal/mesh"
	"go-share/internal/presence"
	"go-share/internal/repository"
	"go-share/internal/rooms"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
	"go-share/internal/updater"
	"go-share/internal/wan"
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
	MobileQR           *service.MobileQRService
	QuickService       *service.QuickSessionService
	Presence           *presence.Registry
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
	WANMode               string
	HTTPRedirectAddr      string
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
	MeshCatalog          *mesh.CatalogService
	MeshTransfers        *mesh.TransferQueue
	MeshDirectoryStore   *mesh.PeerDirectoryStore
	MeshDirectoryHandler http.Handler
	GuestFunnel          *wan.GuestFunnelController
	GuestFunnelMaxBytes  int64
	GuestFunnelRateRPS   float64
	EventBroker          *events.Broker
	Clipboard          *clipboard.Store
	ClipboardBridge    *clipbridge.Bridge
	ClipboardTokens    *clipboard.ShortcutTokenStore
	Rooms              *rooms.Manager
	LocalSend          *localsend.Bridge
	AuditLog           *audit.Logger
	LogHub             *logging.Hub
	Updater            *updater.Orchestrator
	ActiveTransfers    func() int64
	TransferCounter    *atomic.Int64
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

	presReg := deps.Presence
	if presReg == nil {
		presReg = presence.NewRegistry(presence.DefaultDisconnectGrace)
	}
	if deps.EventBroker != nil {
		presReg.SetOnConnect(func(userID string, dev presence.Device) {
			deps.EventBroker.Publish(events.Event{
				Type:   events.TypeDeviceConnected,
				UserID: userID,
				Data:   dev,
			})
		})
		presReg.SetOnDisconnect(func(userID string, dev presence.Device) {
			deps.EventBroker.Publish(events.Event{
				Type:   events.TypeDeviceDisconnected,
				UserID: userID,
				Data:   dev,
			})
		})
		presReg.SetOnUpdate(func(userID string, dev presence.Device) {
			deps.EventBroker.Publish(events.Event{
				Type:   events.TypeDeviceUpdated,
				UserID: userID,
				Data:   dev,
			})
		})
	}
	mobileQR := deps.MobileQR
	if mobileQR == nil {
		mobileQR = service.NewMobileQRService()
	}

	mediaH := newMediaHandler(deps.FileService, deps.MeshCatalog, urlProvider, deps.PublicBaseURL, deps.TrustedProxies, deps.Logger)
	deviceH := newDeviceHandler(presReg, deps.Tokens, deps.FileService, mediaH, deps.EventBroker, deps.AuditLog, deps.TrustedProxies, nodeName, deps.Logger)

	healthH := &healthHandler{
		db:               deps.DBHealth,
		storage:          deps.Storage,
		auditLog:         deps.AuditLog,
		logger:           deps.Logger,
		lanOnly:          deps.LANOnly,
		wanMode:          deps.WANMode,
		guestFunnel:      deps.GuestFunnel,
		bindMode:         deps.BindMode,
		lanEndpoints:     endpointsProvider,
		reachableURLs:    urlProvider,
		discoveryStatus:  deps.DiscoveryStatusProvider,
		cryptoPosture:    deps.CryptoPosture,
		tlsMode:          deps.TLSMode,
		tlsManager:       deps.TLSManager,
		onCAExported:     deps.OnCAExported,
		caCertPEM:        deps.CACertPEM,
		tlsCertInfo:      deps.TLSCertInfo,
		quickSvc:         deps.QuickService,
		httpRedirectAddr: deps.HTTPRedirectAddr,
		publicBaseURL:    deps.PublicBaseURL,
		trustedProxies:   deps.TrustedProxies,
		nodeName:         nodeName,
		jwtAlg:           jwtAlg,
		pqcSigner:        deps.PQCSigner,
	}
	authH := &authHandler{
		svc:               deps.AuthService,
		tokens:            deps.Tokens,
		mobileQR:          mobileQR,
		quickSvc:          deps.QuickService,
		clipBridge:        deps.ClipboardBridge,
		auditLog:          deps.AuditLog,
		trustedProxies:    deps.TrustedProxies,
		publicBaseURL:     deps.PublicBaseURL,
		reachableURLs:     urlProvider,
		discoveryStatus:   deps.DiscoveryStatusProvider,
		tlsMode:           deps.TLSMode,
		wanMode:           deps.WANMode,
		guestFunnel:       deps.GuestFunnel,
		httpRedirectAddr:  deps.HTTPRedirectAddr,
		claimDeviceOwner:   deviceH.claimOwner,
		disconnectUserDev:  deviceH.disconnectUserDevice,
		rememberDeviceHint: presReg.RememberHint,
		logger:             deps.Logger,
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
		fileSvc:        deps.FileService,
		logger:         deps.Logger,
		publicBaseURL:  deps.PublicBaseURL,
		trustedProxies: deps.TrustedProxies,
		reachableURLs:  urlProvider,
		wanMode:        deps.WANMode,
		guestFunnel:    deps.GuestFunnel,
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
		uploadSvc:      deps.UploadService,
		broker:         deps.EventBroker,
		auditLog:       deps.AuditLog,
		logger:         deps.Logger,
		maxUploadBytes: deps.MaxUploadBytes,
		trustedProxies: deps.TrustedProxies,
		publicBaseURL:  deps.PublicBaseURL,
		reachableURLs:  urlProvider,
		wanMode:        deps.WANMode,
		guestFunnel:    deps.GuestFunnel,
	}
	eventsH := &eventsHandler{
		broker:           deps.EventBroker,
		tokens:           deps.Tokens,
		authSvc:          deps.AuthService,
		presence:         presReg,
		trustedProxies:   deps.TrustedProxies,
		claimDeviceOwner: deviceH.claimOwner,
		logger:           deps.Logger,
	}
	clipTokens := deps.ClipboardTokens
	if clipTokens == nil {
		clipTokens = clipboard.NewShortcutTokenStore("")
	}
	clipH := &clipboardHandler{
		store:          deps.Clipboard,
		shortcutTokens: clipTokens,
		tokens:         deps.Tokens,
		authSvc:        deps.AuthService,
		broker:         deps.EventBroker,
		pairing:        deps.MeshPairing,
		registry:       deps.MeshRegistry,
		presence:       presReg,
		nodeName:       nodeName,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
	}
	clipH.attachBridge(deps.ClipboardBridge)
	meshH := &meshHandler{
		registry:        deps.MeshRegistry,
		pairing:         deps.MeshPairing,
		pki:             deps.MeshPKI,
		identitySync:    deps.MeshIdentitySync,
		catalog:         deps.MeshCatalog,
		queue:           deps.MeshTransfers,
		fileSvc:         deps.FileService,
		tokens:          deps.Tokens,
		broker:          deps.EventBroker,
		auditLog:        deps.AuditLog,
		discoveryStatus: deps.DiscoveryStatusProvider,
		directoryStore:  deps.MeshDirectoryStore,
		trustedProxies:  deps.TrustedProxies,
		logger:          deps.Logger,
	}
	nearbyH := &nearbyHandler{
		meshRegistry:    deps.MeshRegistry,
		peerDirectory:   deps.MeshDirectoryStore,
		presence:        presReg,
		localSend:       deps.LocalSend,
		discoveryStatus: deps.DiscoveryStatusProvider,
		logger:          deps.Logger,
	}
	compatH := &compatHandler{
		localSend:      deps.LocalSend,
		fileSvc:        deps.FileService,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
	}
	quickH := &quickHandler{
		quickSvc:       deps.QuickService,
		authSvc:        deps.AuthService,
		fileSvc:        deps.FileService,
		broker:         deps.EventBroker,
		auditLog:       deps.AuditLog,
		maxUploadBytes: deps.MaxUploadBytes,
		trustedProxies: deps.TrustedProxies,
		nodeName:       nodeName,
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
	logsH := &logsHandler{
		hub:    deps.LogHub,
		logger: deps.Logger,
	}
	wanH := &wanHandler{
		funnel:         deps.GuestFunnel,
		maxUploadBytes: deps.GuestFunnelMaxBytes,
		rateLimitRPS:   deps.GuestFunnelRateRPS,
		auditLog:       deps.AuditLog,
		trustedProxies: deps.TrustedProxies,
		logger:         deps.Logger,
	}
	activeTransfersFn := deps.ActiveTransfers
	if activeTransfersFn == nil && deps.TransferCounter != nil {
		activeTransfersFn = deps.TransferCounter.Load
	}
	updateH := &updateHandler{
		updater:         deps.Updater,
		tokens:          deps.Tokens,
		pairing:         deps.MeshPairing,
		activeTransfers: activeTransfersFn,
		auditLog:        deps.AuditLog,
		trustedProxies:  deps.TrustedProxies,
		logger:          deps.Logger,
	}
	trackTransfer := func(next http.Handler) http.Handler {
		if deps.TransferCounter == nil {
			return next
		}
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			deps.TransferCounter.Add(1)
			defer deps.TransferCounter.Add(-1)
			next.ServeHTTP(w, r)
		})
	}

	requireAuth := AuthMiddlewareWithUsers(deps.Tokens, deps.AuthService)
	requireAdmin := func(next http.Handler) http.Handler {
		return requireAuth(RequireLiveAdmin(deps.AuthService)(next))
	}
	limiter := NewRateLimiter(deps.RateLimitRPS, deps.RateLimitBurst)
	limitMW := limiter.Middleware(deps.TrustedProxies)
	var uploadChunkRPS float64
	var uploadChunkBurst int
	if deps.RateLimitRPS > 0 && deps.RateLimitBurst > 0 {
		uploadChunkRPS = max(200.0, deps.RateLimitRPS*10)
		uploadChunkBurst = max(400, deps.RateLimitBurst*10)
	}
	uploadChunkLimiter := NewRateLimiter(uploadChunkRPS, uploadChunkBurst)
	uploadChunkLimitMW := uploadChunkLimiter.Middleware(deps.TrustedProxies)
	dropLimiter := NewRateLimiter(deps.DropRateLimitRPS, deps.DropRateLimitBurst)
	dropLimitMW := dropLimiter.Middleware(deps.TrustedProxies)
	sharePwRPS := deps.DropRateLimitRPS
	sharePwBurst := deps.DropRateLimitBurst
	if sharePwRPS <= 0 || sharePwBurst <= 0 {
		if deps.RateLimitRPS > 0 && deps.RateLimitBurst > 0 {
			sharePwRPS = min(deps.RateLimitRPS, defaultGuestFunnelPINLimitRPS)
			sharePwBurst = min(deps.RateLimitBurst, defaultGuestFunnelPINLimitBurst)
		} else {
			sharePwRPS = defaultGuestFunnelPINLimitRPS
			sharePwBurst = defaultGuestFunnelPINLimitBurst
		}
	}
	shareH.pwLimiter = NewRateLimiter(sharePwRPS, sharePwBurst)
	scanLimiter := NewRateLimiter(0.5, 5)
	scanLimitMW := scanLimiter.Middleware(deps.TrustedProxies)
	compatSendLimiter := NewRateLimiter(2, 15)
	compatSendLimitMW := compatSendLimiter.Middleware(deps.TrustedProxies)

	if deps.AuthService != nil && deps.FileService != nil {
		davH := webdav.NewHandler(webdav.Options{
			AuthService:    deps.AuthService,
			FileService:    deps.FileService,
			Tokens:         deps.Tokens,
			MaxUploadBytes: deps.MaxUploadBytes,
			RequireTLS:     deps.TLSMode != "" && deps.TLSMode != tlsutil.ModeOff,
			TrustedProxies: deps.TrustedProxies,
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
	rt.handle(http.MethodGet, "/quick", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "quick") }))
	rt.handle(http.MethodGet, "/security", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "security") }))
	rt.handle(http.MethodGet, "/share-target", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServePage(w, r, "share-target") }))
	rt.handle(http.MethodPost, "/share-target", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/share-target", http.StatusSeeOther)
	}))
	rt.handle(http.MethodGet, "/logo.svg", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "logo.svg") }))
	rt.handle(http.MethodGet, "/icon.svg", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { webui.ServeAsset(w, r, "icon.svg") }))
	rt.handle(http.MethodGet, "/apple-touch-icon.png", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webui.ServeAsset(w, r, "apple-touch-icon.png")
	}))
	rt.handle(http.MethodGet, "/icons/{name}", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		webui.ServeIcon(w, r, PathParam(r, "name"))
	}))
	// Next.js App Router static RSC prefetch payloads for zero-reload client navigation
	for _, rscFile := range []string{"index.txt", "nodes.txt", "clipboard.txt", "drop.txt", "quick.txt", "security.txt", "share-target.txt", "s.txt", "room.txt"} {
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
	rt.handle(http.MethodGet, "/api/v1/health", http.HandlerFunc(healthH.liveness))
	rt.handle(http.MethodGet, "/readyz", http.HandlerFunc(healthH.readiness))
	rt.handle(http.MethodGet, "/openapi.yaml", http.HandlerFunc(healthH.openAPI))
	rt.handle(http.MethodGet, "/ca.crt", limitMW(http.HandlerFunc(healthH.caCert)))
	rt.handle(http.MethodGet, "/ca.der", limitMW(http.HandlerFunc(healthH.caCertDER)))
	rt.handle(http.MethodGet, "/ca.mobileconfig", limitMW(http.HandlerFunc(healthH.caMobileConfig)))
	rt.handle(http.MethodGet, "/trust", limitMW(http.HandlerFunc(healthH.trustPage)))
	rt.handle(http.MethodGet, "/.well-known/pqc-keys.json", http.HandlerFunc(manifestH.pqcKeys))
	rt.handle(http.MethodGet, "/api/v1/system/network", limitMW(requireAdmin(http.HandlerFunc(healthH.networkInfo))))
	rt.handle(http.MethodGet, "/api/v1/system/crypto", limitMW(requireAuth(http.HandlerFunc(healthH.cryptoInfo))))
	rt.handle(http.MethodGet, "/api/v1/system/audit", limitMW(requireAdmin(http.HandlerFunc(healthH.auditLogEntries))))
	rt.handle(http.MethodGet, "/api/v1/system/storage", limitMW(requireAuth(http.HandlerFunc(fileH.storageSummary))))
	rt.handle(http.MethodGet, "/api/v1/system/logs", limitMW(requireAdmin(http.HandlerFunc(logsH.listLogs))))
	rt.handle(http.MethodGet, "/api/v1/system/logs/stream", limitMW(requireAdmin(http.HandlerFunc(logsH.streamLogs))))
	rt.handle(http.MethodGet, "/api/v1/system/compat/localsend", limitMW(requireAdmin(http.HandlerFunc(compatH.getLocalSendStatus))))
	rt.handle(http.MethodPatch, "/api/v1/system/compat/localsend", limitMW(requireAdmin(http.HandlerFunc(compatH.updateLocalSendConfig))))
	rt.handle(http.MethodGet, "/api/v1/system/wan/guest-funnel", limitMW(requireAdmin(http.HandlerFunc(wanH.getGuestFunnelStatus))))
	rt.handle(http.MethodPost, "/api/v1/system/wan/guest-funnel", limitMW(requireAdmin(http.HandlerFunc(wanH.setGuestFunnelEnabled))))
	rt.handle(http.MethodGet, "/api/v1/system/update", limitMW(requireAdmin(http.HandlerFunc(updateH.getStatus))))
	rt.handle(http.MethodPatch, "/api/v1/system/update/config", limitMW(requireAdmin(http.HandlerFunc(updateH.updateConfig))))
	rt.handle(http.MethodPost, "/api/v1/system/update/check", limitMW(requireAdmin(http.HandlerFunc(updateH.checkNow))))
	rt.handle(http.MethodPost, "/api/v1/system/update/rollout", limitMW(requireAdmin(http.HandlerFunc(updateH.startRollout))))
	rt.handle(http.MethodPost, "/api/v1/compat/localsend/sessions/{id}/decision", limitMW(requireAdmin(http.HandlerFunc(compatH.decideLocalSendSession))))
	rt.handle(http.MethodPost, "/api/v1/compat/localsend/send", compatSendLimitMW(requireAuth(http.HandlerFunc(compatH.sendToLocalSendPeer))))

	// Admin user management (admin-only)
	rt.handle(http.MethodGet, "/api/v1/admin/users", limitMW(requireAdmin(http.HandlerFunc(authH.adminListUsers))))
	rt.handle(http.MethodPost, "/api/v1/admin/users", limitMW(requireAdmin(http.HandlerFunc(authH.adminCreateUser))))
	rt.handle(http.MethodPatch, "/api/v1/admin/users/{id}/role", limitMW(requireAdmin(http.HandlerFunc(authH.adminUpdateUserRole))))

	// Multi-node LAN mesh discovery, pairing & ML-DSA-87 signed peer RPC
	rt.handle(http.MethodGet, "/api/v1/mesh/self", limitMW(http.HandlerFunc(meshH.self)))
	rt.handle(http.MethodGet, "/api/v1/mesh/peers", limitMW(requireAuth(http.HandlerFunc(meshH.peers))))
	meshDirH := deps.MeshDirectoryHandler
	if meshDirH == nil {
		meshDirH = http.HandlerFunc(meshH.Directory)
	}
	rt.handle(http.MethodGet, "/api/v1/mesh/directory", limitMW(requireAuth(meshDirH)))
	rt.handle(http.MethodPost, "/api/v1/mesh/pair/start", limitMW(requireAdmin(http.HandlerFunc(meshH.startPairing))))
	rt.handle(http.MethodDelete, "/api/v1/mesh/pair/start", limitMW(requireAdmin(http.HandlerFunc(meshH.cancelPairing))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pair/accept", limitMW(requireAdmin(http.HandlerFunc(meshH.acceptPairing))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pair/complete", limitMW(http.HandlerFunc(meshH.completePairing)))
	rt.handle(http.MethodPatch, "/api/v1/mesh/peers/{nodeId}", limitMW(requireAdmin(http.HandlerFunc(meshH.renamePeer))))
	rt.handle(http.MethodDelete, "/api/v1/mesh/peers/{nodeId}", limitMW(requireAdmin(http.HandlerFunc(meshH.unpairPeer))))
	rt.handle(http.MethodGet, "/api/v1/mesh/pki/status", limitMW(requireAuth(http.HandlerFunc(meshH.pkiStatus))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/challenge", limitMW(http.HandlerFunc(meshH.pkiChallenge)))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/enroll", limitMW(http.HandlerFunc(meshH.pkiEnroll("mesh.pki.enroll"))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/renew", limitMW(http.HandlerFunc(meshH.pkiEnroll("mesh.pki.renew"))))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/standby-crosscert", limitMW(http.HandlerFunc(meshH.pkiStandbyCrossCert)))
	rt.handle(http.MethodPost, "/api/v1/mesh/pki/rotate-root", limitMW(requireAdmin(http.HandlerFunc(meshH.pkiRotateRoot))))

	// Unified Nearby Devices & Connected Client Devices (AirDrop / Quick Share style)
	rt.handle(http.MethodGet, "/api/v1/devices", limitMW(requireAuth(http.HandlerFunc(deviceH.list))))
	rt.handle(http.MethodPatch, "/api/v1/devices/{deviceId}", limitMW(requireAuth(http.HandlerFunc(deviceH.rename))))
	rt.handle(http.MethodDelete, "/api/v1/devices/{deviceId}", limitMW(requireAuth(http.HandlerFunc(deviceH.revoke))))
	rt.handle(http.MethodPost, "/api/v1/devices/{deviceId}/beam-file", limitMW(requireAuth(http.HandlerFunc(deviceH.beamFile))))
	rt.handle(http.MethodGet, "/api/v1/nearby", limitMW(requireAuth(http.HandlerFunc(nearbyH.list))))
	rt.handle(http.MethodPost, "/api/v1/nearby/scan", scanLimitMW(requireAuth(http.HandlerFunc(nearbyH.scan))))
	rt.handle(http.MethodPost, "/api/v1/mesh/rpc/ping", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcPing))))
	rt.handle(http.MethodPost, "/api/v1/mesh/sync/users", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.syncUsers))))
	rt.handle(http.MethodPost, "/api/v1/mesh/sync/catalog", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.syncCatalog))))
	rt.handle(http.MethodPost, "/api/v1/mesh/rpc/kem-key", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcKEMKey))))
	rt.handle(http.MethodPost, "/api/v1/mesh/rpc/receive-blob", limitMW(trackTransfer(http.HandlerFunc(meshH.rpcReceiveBlob))))
	rt.handle(http.MethodGet, "/api/v1/mesh/rpc/files/{id}/download", limitMW(meshH.requireSignedPeer(trackTransfer(http.HandlerFunc(meshH.rpcDownloadFile)))))
	rt.handle(http.MethodHead, "/api/v1/mesh/rpc/files/{id}/download", limitMW(meshH.requireSignedPeer(http.HandlerFunc(meshH.rpcDownloadFile))))
	rt.handle(http.MethodGet, "/api/v1/mesh/update/status", limitMW(meshH.requireSignedPeer(http.HandlerFunc(updateH.meshUpdateStatus))))
	rt.handle(http.MethodPost, "/api/v1/mesh/update/apply", limitMW(http.HandlerFunc(updateH.meshUpdateApply)))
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
	rt.handle(http.MethodPost, "/api/v1/clipboard/bridge", limitMW(requireAdmin(http.HandlerFunc(clipH.toggleBridge))))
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
	rt.handle(http.MethodGet, "/api/v1/auth/setup-status", limitMW(http.HandlerFunc(authH.setupStatus)))
	rt.handle(http.MethodPost, "/api/v1/auth/register", limitMW(http.HandlerFunc(authH.register)))
	rt.handle(http.MethodPost, "/api/v1/auth/login", limitMW(http.HandlerFunc(authH.login)))
	rt.handle(http.MethodPost, "/api/v1/auth/refresh", limitMW(http.HandlerFunc(authH.refresh)))
	rt.handle(http.MethodPost, "/api/v1/auth/logout", limitMW(http.HandlerFunc(authH.logout)))
	rt.handle(http.MethodPost, "/api/v1/auth/verify-password", dropLimitMW(requireAuth(http.HandlerFunc(authH.verifyPassword))))
	rt.handle(http.MethodGet, "/api/v1/auth/me", limitMW(requireAuth(http.HandlerFunc(authH.me))))
	rt.handle(http.MethodPost, "/api/v1/auth/mobile-qr", limitMW(requireAuth(http.HandlerFunc(authH.createMobileQR))))
	rt.handle(http.MethodPost, "/api/v1/auth/mobile-claim", dropLimitMW(http.HandlerFunc(authH.mobileClaim)))
	rt.handle(http.MethodDelete, "/api/v1/auth/mobile-qr/{handoffId}", limitMW(requireAuth(http.HandlerFunc(authH.cancelMobileQR))))
	rt.handle(http.MethodPost, "/api/v1/auth/keys", limitMW(requireAuth(http.HandlerFunc(pqcH.registerKey))))
	rt.handle(http.MethodGet, "/api/v1/auth/keys", limitMW(requireAuth(http.HandlerFunc(pqcH.getOwnKey))))
	rt.handle(http.MethodGet, "/api/v1/users/{id}/public-key", limitMW(requireAuth(http.HandlerFunc(pqcH.getUserPublicKey))))

	// File endpoints (authenticated)
	rt.handle(http.MethodPost, "/api/v1/files", limitMW(requireAuth(trackTransfer(http.HandlerFunc(fileH.upload)))))
	rt.handle(http.MethodPost, "/api/v1/files/archive", limitMW(requireAuth(trackTransfer(http.HandlerFunc(fileH.downloadSelectedArchive)))))
	rt.handle(http.MethodPost, "/api/v1/files/dedup-check", limitMW(requireAuth(http.HandlerFunc(fileH.dedupCheck))))
	rt.handle(http.MethodGet, "/api/v1/files", limitMW(requireAuth(http.HandlerFunc(fileH.list))))
	rt.handle(http.MethodGet, "/api/v1/files/trash", limitMW(requireAuth(http.HandlerFunc(fileH.listTrash))))
	rt.handle(http.MethodDelete, "/api/v1/files/trash", limitMW(requireAuth(http.HandlerFunc(fileH.emptyTrash))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}", limitMW(requireAuth(http.HandlerFunc(fileH.getMetadata))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/download", limitMW(requireAuth(trackTransfer(http.HandlerFunc(fileH.download)))))
	rt.handle(http.MethodHead, "/api/v1/files/{id}/download", limitMW(requireAuth(http.HandlerFunc(fileH.download))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/stream-token", limitMW(requireAuth(http.HandlerFunc(mediaH.issueStreamToken))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/thumbnail", limitMW(requireAuth(http.HandlerFunc(mediaH.thumbnail))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/trash", limitMW(requireAuth(http.HandlerFunc(fileH.moveToTrash))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/restore", limitMW(requireAuth(http.HandlerFunc(fileH.restoreFromTrash))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/evict", limitMW(requireAuth(http.HandlerFunc(fileH.evictLocalCopy))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/versions", limitMW(requireAuth(http.HandlerFunc(fileH.listVersions))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/versions/{versionId}/download", limitMW(requireAuth(trackTransfer(http.HandlerFunc(fileH.downloadVersion)))))
	rt.handle(http.MethodPost, "/api/v1/files/{id}/versions/{versionId}/restore", limitMW(requireAuth(http.HandlerFunc(fileH.restoreVersion))))
	rt.handle(http.MethodGet, "/api/v1/stream/{token}", limitMW(http.HandlerFunc(mediaH.streamByToken)))
	rt.handle(http.MethodHead, "/api/v1/stream/{token}", limitMW(http.HandlerFunc(mediaH.streamByToken)))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/envelope", limitMW(requireAuth(http.HandlerFunc(pqcH.getFileEnvelope))))
	rt.handle(http.MethodPut, "/api/v1/files/{id}/envelopes/{recipientId}", limitMW(requireAuth(http.HandlerFunc(pqcH.putRecipientEnvelope))))
	rt.handle(http.MethodGet, "/api/v1/files/{id}/manifest", limitMW(requireAuth(http.HandlerFunc(manifestH.fileManifest))))
	rt.handle(http.MethodPatch, "/api/v1/files/{id}", limitMW(requireAuth(http.HandlerFunc(fileH.updateMetadata))))
	rt.handle(http.MethodDelete, "/api/v1/files/{id}", limitMW(requireAuth(http.HandlerFunc(fileH.delete))))
	rt.handle(http.MethodGet, "/api/v1/folders/archive", limitMW(requireAuth(trackTransfer(http.HandlerFunc(fileH.downloadFolderArchive)))))

	// Resumable chunked uploads (authenticated)
	rt.handle(http.MethodPost, "/api/v1/uploads", limitMW(requireAuth(http.HandlerFunc(uploadH.create))))
	rt.handle(http.MethodHead, "/api/v1/uploads/{id}", uploadChunkLimitMW(requireAuth(http.HandlerFunc(uploadH.status))))
	rt.handle(http.MethodGet, "/api/v1/uploads/{id}", limitMW(requireAuth(http.HandlerFunc(uploadH.status))))
	rt.handle(http.MethodPatch, "/api/v1/uploads/{id}", uploadChunkLimitMW(requireAuth(trackTransfer(http.HandlerFunc(uploadH.appendChunk)))))
	rt.handle(http.MethodPost, "/api/v1/uploads/{id}/complete", limitMW(requireAuth(trackTransfer(http.HandlerFunc(uploadH.complete)))))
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
	rt.handle(http.MethodGet, "/api/v1/s/{token}/download", limitMW(trackTransfer(http.HandlerFunc(shareH.downloadPublicLink))))
	rt.handle(http.MethodPost, "/api/v1/s/{token}/download", limitMW(trackTransfer(http.HandlerFunc(shareH.downloadPublicLink))))

	// Time-boxed 6-digit PIN Quick-Drop inbox
	rt.handle(http.MethodPost, "/api/v1/drop-sessions", limitMW(requireAuth(http.HandlerFunc(dropH.createSession))))
	rt.handle(http.MethodGet, "/api/v1/drop-sessions", limitMW(requireAuth(http.HandlerFunc(dropH.listSessions))))
	rt.handle(http.MethodDelete, "/api/v1/drop-sessions/{id}", limitMW(requireAuth(http.HandlerFunc(dropH.closeSession))))
	rt.handle(http.MethodGet, "/api/v1/drop/{pin}/info", dropLimitMW(http.HandlerFunc(dropH.verifyPINInfo)))
	rt.handle(http.MethodPost, "/api/v1/drop/{pin}", dropLimitMW(trackTransfer(http.HandlerFunc(dropH.uploadByPIN))))
	rt.handle(http.MethodPost, "/api/v1/drop/{pin}/uploads", limitMW(http.HandlerFunc(dropH.createDropUpload)))
	rt.handle(http.MethodPatch, "/api/v1/drop/{pin}/uploads/{uploadId}", limitMW(trackTransfer(http.HandlerFunc(dropH.appendDropUploadChunk))))
	rt.handle(http.MethodPost, "/api/v1/drop/{pin}/uploads/{uploadId}/complete", limitMW(trackTransfer(http.HandlerFunc(dropH.completeDropUpload))))
	rt.handle(http.MethodDelete, "/api/v1/drop/{pin}/uploads/{uploadId}", limitMW(http.HandlerFunc(dropH.abortDropUpload)))
	rt.handle(http.MethodPost, "/api/v1/drop/{pin}/text", dropLimitMW(http.HandlerFunc(dropH.dropText)))

	// Zero-CA Quick Drop (--quick TOFU PIN mode; strictly scoped quick tokens ONLY)
	rt.handle(http.MethodGet, "/api/v1/quick/info", limitMW(http.HandlerFunc(quickH.info)))
	rt.handle(http.MethodPost, "/api/v1/quick/verify", dropLimitMW(http.HandlerFunc(quickH.verify)))
	rt.handle(http.MethodPost, "/api/v1/quick/upload", limitMW(http.HandlerFunc(quickH.upload)))
	rt.handle(http.MethodGet, "/api/v1/quick/files/{id}", limitMW(http.HandlerFunc(quickH.downloadStagedFile)))

	return chain(
		rt,
		RequestIDMiddleware,
		RecoveryMiddleware(deps.Logger),
		SecurityHeadersMiddleware,
		ClientHintsMiddleware,
		CORSMiddleware(deps.CORSAllowedOrigins),
		LoggingMiddleware(deps.Logger, deps.TrustedProxies),
		lan.AllowlistMiddleware(deps.AllowedCIDRs, deps.TrustedProxies, deps.Logger),
	)
}
