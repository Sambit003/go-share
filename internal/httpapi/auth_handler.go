package httpapi

import (
	"log/slog"
	"net/http"
	"net/netip"

	"go-share/internal/audit"
	"go-share/internal/lan"
	"go-share/internal/service"
)

type authHandler struct {
	svc            *service.AuthService
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	logger         *slog.Logger
}

func (h *authHandler) register(w http.ResponseWriter, r *http.Request) {
	var in service.RegisterInput
	if err := decodeJSON(r, &in, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	res, err := h.svc.Register(r.Context(), in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil && res != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  res.User.ID,
			Action:   "auth.register",
			TargetID: res.User.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   res.User.Email,
		})
	}
	writeJSON(w, http.StatusCreated, res)
}

func (h *authHandler) login(w http.ResponseWriter, r *http.Request) {
	var in service.LoginInput
	if err := decodeJSON(r, &in, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	res, err := h.svc.Login(r.Context(), in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil && res != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  res.User.ID,
			Action:   "auth.login",
			TargetID: res.User.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   res.User.Email,
		})
	}
	writeJSON(w, http.StatusOK, res)
}

func (h *authHandler) refresh(w http.ResponseWriter, r *http.Request) {
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := decodeJSON(r, &in, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	pair, err := h.svc.Refresh(r.Context(), in.RefreshToken)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": pair})
}

func (h *authHandler) me(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())
	user, err := h.svc.GetProfile(r.Context(), userID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": user})
}
