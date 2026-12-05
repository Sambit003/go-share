package httpapi

import (
	"log/slog"
	"net/http"

	"go-share/api"
	"go-share/internal/crypto"
	"go-share/internal/lan"
	"go-share/internal/repository"
	"go-share/internal/storage"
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
	writeJSON(w, http.StatusOK, h.cryptoPosture)
}
