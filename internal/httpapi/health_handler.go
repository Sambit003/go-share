package httpapi

import (
	"log/slog"
	"net/http"

	"go-share/api"
	"go-share/internal/crypto"
	"go-share/internal/lan"
	"go-share/internal/repository"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
)

type healthHandler struct {
	db            repository.HealthChecker
	storage       storage.Backend
	logger        *slog.Logger
	lanOnly       bool
	bindMode      string
	lanEndpoints  []lan.Endpoint
	reachableURLs []string
	cryptoPosture crypto.CryptoPosture
	tlsMode       tlsutil.Mode
	caCertPEM     []byte
	tlsCertInfo   *tlsutil.CertInfo
	jwtAlg        string
	pqcSigner     crypto.Signer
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
	endpoints := h.lanEndpoints
	if endpoints == nil {
		endpoints = []lan.Endpoint{}
	}
	urls := h.reachableURLs
	if urls == nil {
		urls = []string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"lan_only":       h.lanOnly,
		"bind_mode":      h.bindMode,
		"reachable_urls": urls,
		"endpoints":      endpoints,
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
	if h.tlsCertInfo != nil {
		resp["tls_cert"] = h.tlsCertInfo
	}
	if r.TLS != nil {
		resp["connection_tls_curve"] = r.TLS.CurveID.String()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (h *healthHandler) caCert(w http.ResponseWriter, r *http.Request) {
	if len(h.caCertPEM) == 0 {
		writeError(w, r, http.StatusNotFound, "not_found", "local Root CA certificate is not enabled", "")
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="go-share-ca.crt"`)
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(h.caCertPEM)
}
