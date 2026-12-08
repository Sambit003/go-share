package httpapi

import (
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/lan"
	"go-share/internal/service"
)

const (
	refreshCookieName     = "goshare_refresh"
	refreshCookiePath     = "/api/v1/auth"
	headerWebClient       = "X-GoShare-Client"
	headerSudoToken       = "X-GoShare-Sudo"
	stepUpTTL             = 3 * time.Minute
	stepUpMaxFailures     = 5
	stepUpLockoutDuration = 2 * time.Minute
)

type stepUpAttempt struct {
	failures    int
	lockedUntil time.Time
	lastSeen    time.Time
}

type authHandler struct {
	svc            *service.AuthService
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
	logger         *slog.Logger

	stepUpMu    sync.Mutex
	stepUpFails map[string]stepUpAttempt
}

func isRequestHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	return strings.EqualFold(strings.TrimSpace(r.Header.Get("X-Forwarded-Proto")), "https")
}

func isWebClient(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(headerWebClient)), "web")
}

func setRefreshCookie(w http.ResponseWriter, r *http.Request, refreshToken string, ttl time.Duration) {
	if refreshToken == "" {
		return
	}
	maxAge := int(ttl.Seconds())
	if maxAge <= 0 {
		maxAge = int((7 * 24 * time.Hour).Seconds())
	}
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    refreshToken,
		Path:     refreshCookiePath,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   isRequestHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

func clearRefreshCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name:     refreshCookieName,
		Value:    "",
		Path:     refreshCookiePath,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   isRequestHTTPS(r),
		SameSite: http.SameSiteStrictMode,
	})
}

// validateOptionalSudoHeader validates X-GoShare-Sudo when provided, ensuring forged,
// expired, or mismatched step-up tokens are rejected while preserving CLI compatibility.
func validateOptionalSudoHeader(w http.ResponseWriter, r *http.Request, tokens *auth.TokenManager) bool {
	raw := strings.TrimSpace(r.Header.Get(headerSudoToken))
	if raw == "" {
		return true
	}
	if tokens == nil {
		writeError(w, r, http.StatusForbidden, "sudo_invalid", "step-up verification unavailable", "")
		return false
	}
	claims, err := tokens.Verify(raw, auth.TokenTypeSudo)
	if err != nil || claims.Subject != UserIDFromContext(r.Context()) {
		writeError(w, r, http.StatusForbidden, "sudo_expired", "password confirmation expired — please confirm your password again", "")
		return false
	}
	return true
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
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL())
	out := *res
	if isWebClient(r) {
		out.Tokens.RefreshToken = ""
	}
	writeJSON(w, http.StatusCreated, out)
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
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL())
	out := *res
	if isWebClient(r) {
		out.Tokens.RefreshToken = ""
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *authHandler) refresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Add("Vary", "Cookie")
	var in struct {
		RefreshToken string `json:"refresh_token"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 64<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}
	refreshTok := strings.TrimSpace(in.RefreshToken)
	fromCookie := false
	if refreshTok == "" {
		if c, err := r.Cookie(refreshCookieName); err == nil {
			refreshTok = strings.TrimSpace(c.Value)
			fromCookie = true
		}
	}
	pair, err := h.svc.Refresh(r.Context(), refreshTok)
	if err != nil {
		if fromCookie {
			clearRefreshCookie(w, r)
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	setRefreshCookie(w, r, pair.RefreshToken, h.svc.RefreshTTL())
	outPair := *pair
	if isWebClient(r) {
		outPair.RefreshToken = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": outPair})
}

func (h *authHandler) logout(w http.ResponseWriter, r *http.Request) {
	clearRefreshCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (h *authHandler) verifyPassword(w http.ResponseWriter, r *http.Request) {
	userID := UserIDFromContext(r.Context())
	var in struct {
		Password string `json:"password"`
	}
	if err := decodeJSON(r, &in, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	now := time.Now().UTC()
	h.stepUpMu.Lock()
	if h.stepUpFails == nil {
		h.stepUpFails = make(map[string]stepUpAttempt)
	}
	if att, ok := h.stepUpFails[userID]; ok && now.Before(att.lockedUntil) {
		h.stepUpMu.Unlock()
		writeError(w, r, http.StatusTooManyRequests, "step_up_locked_out", "too many incorrect password attempts — try again in 2 minutes", "password")
		return
	}
	h.stepUpMu.Unlock()

	res, err := h.svc.VerifyPassword(r.Context(), userID, in.Password, stepUpTTL)
	if err != nil {
		h.stepUpMu.Lock()
		att := h.stepUpFails[userID]
		att.failures++
		att.lastSeen = now
		if att.failures >= stepUpMaxFailures {
			att.lockedUntil = now.Add(stepUpLockoutDuration)
			att.failures = 0
		}
		h.stepUpFails[userID] = att
		if len(h.stepUpFails) > 256 {
			for k, v := range h.stepUpFails {
				if now.Sub(v.lastSeen) > 15*time.Minute && now.After(v.lockedUntil) {
					delete(h.stepUpFails, k)
				}
			}
		}
		h.stepUpMu.Unlock()

		if h.auditLog != nil {
			_, _ = h.auditLog.Record(audit.RecordInput{
				ActorID:  userID,
				Action:   "auth.step_up_failed",
				TargetID: userID,
				RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			})
		}
		writeDomainError(w, r, h.logger, err)
		return
	}

	h.stepUpMu.Lock()
	delete(h.stepUpFails, userID)
	h.stepUpMu.Unlock()

	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   "auth.step_up",
			TargetID: userID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
		})
	}
	writeJSON(w, http.StatusOK, res)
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
