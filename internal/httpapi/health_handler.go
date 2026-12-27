package httpapi

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"

	"go-share/api"
	"go-share/internal/audit"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/lan"
	"go-share/internal/repository"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
	"go-share/internal/wan"
)

type healthHandler struct {
	db               repository.HealthChecker
	storage          storage.Backend
	auditLog         *audit.Logger
	logger           *slog.Logger
	lanOnly          bool
	wanMode          string
	guestFunnel      *wan.GuestFunnelController
	bindMode         string
	lanEndpoints     func() []lan.Endpoint
	reachableURLs    func() []string
	discoveryStatus  func() mdns.DiscoveryStatus
	cryptoPosture    crypto.CryptoPosture
	tlsMode          tlsutil.Mode
	tlsManager       *tlsutil.Manager
	onCAExported     func()
	caCertPEM        []byte
	tlsCertInfo      *tlsutil.CertInfo
	quickSvc         *service.QuickSessionService
	httpRedirectAddr string
	publicBaseURL    string
	trustedProxies   []netip.Prefix
	nodeName         string
	jwtAlg           string
	pqcSigner        crypto.Signer
}

func (h *healthHandler) liveness(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (h *healthHandler) readiness(w http.ResponseWriter, r *http.Request) {
	checks := map[string]string{
		"database": "ok",
		"storage":  "ok",
	}
	ready := true

	if h.db != nil {
		if err := h.db.Ping(r.Context()); err != nil {
			checks["database"] = "unavailable"
			ready = false
		}
	}
	if h.storage != nil {
		if err := h.storage.Ping(r.Context()); err != nil {
			checks["storage"] = "unavailable"
			ready = false
		}
	}

	status := http.StatusOK
	state := "ready"
	if !ready {
		status = http.StatusServiceUnavailable
		state = "degraded"
	}
	writeJSON(w, status, map[string]any{
		"status": state,
		"checks": checks,
	})
}

func (h *healthHandler) openAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/yaml; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(api.OpenAPISpec)
}

func (h *healthHandler) networkInfo(w http.ResponseWriter, r *http.Request) {
	var endpoints []lan.Endpoint
	if h.lanEndpoints != nil {
		endpoints = h.lanEndpoints()
	}
	if endpoints == nil {
		endpoints = []lan.Endpoint{}
	}
	urls := currentURLs(h.reachableURLs)
	if urls == nil {
		urls = []string{}
	}
	discovery := mdns.DiscoveryStatus{
		MDNSActive: false,
		Backend:    "off",
	}
	if h.discoveryStatus != nil {
		discovery = h.discoveryStatus()
		if discovery.Backend == "" {
			discovery.Backend = "off"
		}
	}
	wanMode, _ := effectiveRuntimeWANMode(h.wanMode, h.guestFunnel)
	writeJSON(w, http.StatusOK, map[string]any{
		"lan_only":       h.lanOnly,
		"wan_mode":       wanMode,
		"bind_mode":      h.bindMode,
		"reachable_urls": urls,
		"endpoints":      endpoints,
		"discovery":      discovery,
	})
}

func (h *healthHandler) cryptoInfo(w http.ResponseWriter, r *http.Request) {
	resp := map[string]any{
		"profile":                    h.cryptoPosture.Profile,
		"stream_format":              h.cryptoPosture.StreamFormat,
		"stream_suite":               h.cryptoPosture.StreamSuite,
		"symmetric_cipher":           h.cryptoPosture.SymmetricCipher,
		"hash_algorithm":             h.cryptoPosture.HashAlgorithm,
		"password_kdf":               h.cryptoPosture.PasswordKDF,
		"managed_encryption_enabled": h.cryptoPosture.ManagedEncryption,
		"preferred_tls_groups":       h.cryptoPosture.PreferredTLSGroups,
		"standards":                  h.cryptoPosture.Standards,
		"tls_mode":                   string(h.tlsMode),
	}
	if h.jwtAlg != "" {
		resp["jwt_algorithm"] = h.jwtAlg
	}
	if h.pqcSigner != nil {
		resp["signing_algorithm"] = string(h.pqcSigner.Algorithm())
		resp["signing_key_id"] = h.pqcSigner.KeyID()
	}
	if _, info := h.activeTLSCA(); info != nil {
		resp["tls_cert"] = info
	}
	if r.TLS != nil {
		resp["connection_tls_curve"] = r.TLS.CurveID.String()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *healthHandler) auditLogEntries(w http.ResponseWriter, r *http.Request) {
	if h.auditLog == nil {
		writeError(w, r, http.StatusNotImplemented, "audit_unavailable", "tamper-evident audit log is not configured", "")
		return
	}
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 {
		limit = 50
	}
	offset, _ := strconv.Atoi(q.Get("offset"))
	if offset < 0 {
		offset = 0
	}
	items, total := h.auditLog.ListRecent(limit, offset)
	writeJSON(w, http.StatusOK, map[string]any{
		"items":  items,
		"total":  total,
		"limit":  limit,
		"offset": offset,
	})
}

func (h *healthHandler) activeTLSCA() ([]byte, *tlsutil.CertInfo) {
	if h.tlsManager != nil {
		info := h.tlsManager.Info()
		return h.tlsManager.CACertPEM(), &info
	}
	return h.caCertPEM, h.tlsCertInfo
}

func (h *healthHandler) caCert(w http.ResponseWriter, r *http.Request) {
	caPEM, _ := h.activeTLSCA()
	if len(caPEM) == 0 {
		writeError(w, r, http.StatusNotFound, "not_found", "local Root CA certificate is not enabled", "")
		return
	}
	if h.onCAExported != nil {
		h.onCAExported()
	}
	tlsutil.WriteCACertResponse(w, caPEM)
}

func (h *healthHandler) caCertDER(w http.ResponseWriter, r *http.Request) {
	caPEM, _ := h.activeTLSCA()
	if len(caPEM) == 0 {
		writeError(w, r, http.StatusNotFound, "not_found", "local Root CA certificate is not enabled", "")
		return
	}
	if h.onCAExported != nil {
		h.onCAExported()
	}
	tlsutil.WriteCADERResponse(w, caPEM)
}

func (h *healthHandler) caMobileConfig(w http.ResponseWriter, r *http.Request) {
	caPEM, info := h.activeTLSCA()
	if len(caPEM) == 0 {
		writeError(w, r, http.StatusNotFound, "not_found", "local Root CA profile is not enabled", "")
		return
	}
	if h.onCAExported != nil {
		h.onCAExported()
	}
	tlsutil.WriteMobileConfigResponse(w, h.nodeName, caPEM, info)
}

func (h *healthHandler) trustPage(w http.ResponseWriter, r *http.Request) {
	caPEM, info := h.activeTLSCA()
	if len(caPEM) == 0 {
		writeError(w, r, http.StatusNotFound, "not_found", "local Root CA onboarding is only available in TLS_MODE=auto", "")
		return
	}
	urls := currentURLs(h.reachableURLs)
	baseURL := preferredShareBaseURL(r, urls, h.publicBaseURL, h.trustedProxies)
	httpBase := derivePlainHTTPBaseURL(baseURL, h.httpRedirectAddr)
	mdnsURL := advertisedMDNSBaseURL(urls, h.discoveryStatus)
	trustURL := ""
	if httpBase != "" {
		trustURL = httpBase + "/trust"
	}
	quickDropURL := ""
	if h.quickSvc != nil && !h.quickSvc.IsExpired() {
		if httpBase != "" {
			quickDropURL = httpBase + "/quick?s=" + h.quickSvc.Nonce()
		} else {
			quickDropURL = "/quick?s=" + h.quickSvc.Nonce()
		}
	}
	// On the HTTPS listener, link back to "/" on the current origin so the page never
	// interpolates an untrusted Host header into HTML hrefs.
	tlsutil.WriteTrustOnboardingResponseWithOptions(w, r, tlsutil.TrustOnboardingOptions{
		NodeName:     h.nodeName,
		HTTPSURL:     "/",
		MDNSURL:      mdnsURL,
		TrustURL:     trustURL,
		QuickDropURL: quickDropURL,
		UserAgent:    r.UserAgent(),
		Next:         r.URL.Query().Get("next"),
		CertInfo:     info,
	})
}
