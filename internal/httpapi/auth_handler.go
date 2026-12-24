package httpapi

import (
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/lan"
	"go-share/internal/service"
)

const (
	refreshCookieName      = "goshare_refresh"
	refreshCookieChunkPref = "goshare_refresh."
	refreshCookieChunkSize = 3000 // Stay well under RFC 6265 / browser 4096-byte cookie limit (ML-DSA-87 JWTs are ~6.5 KB)
	refreshCookieMaxChunks = 8
	refreshCookiePath      = "/api/v1/auth"
	headerWebClient        = "X-GoShare-Client"
	headerSudoToken        = "X-GoShare-Sudo"
	stepUpTTL              = 3 * time.Minute
	stepUpMaxFailures      = 5
	stepUpLockoutDuration  = 2 * time.Minute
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

func isTrustedProxyPeer(r *http.Request, trustedProxies []netip.Prefix) bool {
	if len(trustedProxies) == 0 || r == nil {
		return false
	}
	raw := strings.TrimSpace(r.RemoteAddr)
	if raw == "" {
		return false
	}
	if host, _, err := net.SplitHostPort(raw); err == nil {
		raw = host
	}
	if idx := strings.IndexByte(raw, '%'); idx >= 0 {
		raw = raw[:idx]
	}
	peer, err := netip.ParseAddr(strings.Trim(raw, "[]"))
	if err != nil {
		return false
	}
	return lan.ContainsAddr(trustedProxies, peer.Unmap())
}

func isRequestHTTPS(r *http.Request, trustedProxies []netip.Prefix) bool {
	if r == nil {
		return false
	}
	if r.TLS != nil {
		return true
	}
	if !isTrustedProxyPeer(r, trustedProxies) {
		return false
	}
	proto := strings.TrimSpace(r.Header.Get("X-Forwarded-Proto"))
	if idx := strings.IndexByte(proto, ','); idx >= 0 {
		proto = strings.TrimSpace(proto[:idx])
	}
	return strings.EqualFold(proto, "https")
}

func isWebClient(r *http.Request) bool {
	return strings.EqualFold(strings.TrimSpace(r.Header.Get(headerWebClient)), "web")
}

func writeClearedCookie(w http.ResponseWriter, r *http.Request, name string, trustedProxies []netip.Prefix) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     refreshCookiePath,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   isRequestHTTPS(r, trustedProxies),
		SameSite: http.SameSiteStrictMode,
	})
}

func setRefreshCookie(w http.ResponseWriter, r *http.Request, refreshToken string, ttl time.Duration, trustedProxies []netip.Prefix) {
	if refreshToken == "" {
		return
	}
	maxAge := int(ttl.Seconds())
	if maxAge <= 0 {
		maxAge = int((7 * 24 * time.Hour).Seconds())
	}
	secure := isRequestHTTPS(r, trustedProxies)

	if len(refreshToken) <= refreshCookieChunkSize {
		http.SetCookie(w, &http.Cookie{
			Name:     refreshCookieName,
			Value:    refreshToken,
			Path:     refreshCookiePath,
			MaxAge:   maxAge,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
		for _, c := range r.Cookies() {
			if strings.HasPrefix(c.Name, refreshCookieChunkPref) {
				writeClearedCookie(w, r, c.Name, trustedProxies)
			}
		}
		return
	}

	// Split oversized PQC (e.g. ML-DSA-87) refresh JWTs across multiple HttpOnly cookies so every
	// Set-Cookie header stays safely below the 4096-byte browser limit enforced by Chrome/Firefox/Safari.
	if _, err := r.Cookie(refreshCookieName); err == nil {
		writeClearedCookie(w, r, refreshCookieName, trustedProxies)
	}
	numChunks := 0
	for offset := 0; offset < len(refreshToken) && numChunks < refreshCookieMaxChunks; offset += refreshCookieChunkSize {
		end := offset + refreshCookieChunkSize
		if end > len(refreshToken) {
			end = len(refreshToken)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     refreshCookieChunkPref + strconv.Itoa(numChunks),
			Value:    refreshToken[offset:end],
			Path:     refreshCookiePath,
			MaxAge:   maxAge,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
		numChunks++
	}
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, refreshCookieChunkPref) {
			idxStr := strings.TrimPrefix(c.Name, refreshCookieChunkPref)
			if idx, err := strconv.Atoi(idxStr); err != nil || idx >= numChunks {
				writeClearedCookie(w, r, c.Name, trustedProxies)
			}
		}
	}
}

func readRefreshCookie(r *http.Request) (string, bool) {
	if c0, err := r.Cookie(refreshCookieChunkPref + "0"); err == nil {
		var b strings.Builder
		b.WriteString(c0.Value)
		for i := 1; i < refreshCookieMaxChunks; i++ {
			c, err := r.Cookie(refreshCookieChunkPref + strconv.Itoa(i))
			if err != nil {
				break
			}
			b.WriteString(c.Value)
		}
		if tok := strings.TrimSpace(b.String()); tok != "" {
			return tok, true
		}
	}
	if c, err := r.Cookie(refreshCookieName); err == nil {
		if tok := strings.TrimSpace(c.Value); tok != "" {
			return tok, true
		}
	}
	return "", false
}

func clearRefreshCookie(w http.ResponseWriter, r *http.Request, trustedProxies []netip.Prefix) {
	writeClearedCookie(w, r, refreshCookieName, trustedProxies)
	seen := make(map[string]struct{})
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, refreshCookieChunkPref) {
			if _, ok := seen[c.Name]; !ok {
				seen[c.Name] = struct{}{}
				writeClearedCookie(w, r, c.Name, trustedProxies)
			}
		}
	}
}

// requireSudo rejects the request unless X-GoShare-Sudo carries a live step-up token issued to the
// authenticated user by POST /api/v1/auth/verify-password. An access token alone is not enough.
func requireSudo(w http.ResponseWriter, r *http.Request, tokens *auth.TokenManager) bool {
	raw := strings.TrimSpace(r.Header.Get(headerSudoToken))
	if raw == "" {
		writeError(w, r, http.StatusForbidden, "sudo_required", "please confirm your password to do this", "")
		return false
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
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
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
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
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
		if cookieTok, ok := readRefreshCookie(r); ok {
			refreshTok = cookieTok
			fromCookie = true
		}
	}
	pair, err := h.svc.Refresh(r.Context(), refreshTok)
	if err != nil {
		if fromCookie {
			clearRefreshCookie(w, r, h.trustedProxies)
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	setRefreshCookie(w, r, pair.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
	outPair := *pair
	if isWebClient(r) {
		outPair.RefreshToken = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": outPair})
}

func (h *authHandler) logout(w http.ResponseWriter, r *http.Request) {
	clearRefreshCookie(w, r, h.trustedProxies)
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
