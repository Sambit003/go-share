package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
	"go-share/internal/clipbridge"
	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/qr"
	"go-share/internal/service"
	"go-share/internal/tlsutil"
	"go-share/internal/wan"
)

const (
	refreshCookieName      = "goshare_refresh"
	refreshCookieChunkPref = "goshare_refresh."
	refreshCookieChunkSize = 3000 // Stay well under RFC 6265 / browser 4096-byte cookie limit (ML-DSA-87 JWTs are ~6.5 KB)
	refreshCookieMaxChunks = 8
	refreshCookiePath      = "/api/v1/auth"

	accessCookieName      = "goshare_access"
	accessCookieChunkPref = "goshare_access."
	accessCookieChunkSize = 3000
	accessCookieMaxChunks = 8
	accessCookiePath      = "/api/v1/events"

	headerWebClient        = "X-GoShare-Client"
	headerSudoToken        = "X-GoShare-Sudo"
	stepUpTTL              = 3 * time.Minute
	stepUpMaxFailures      = 5
	stepUpLockoutDuration  = 2 * time.Minute

	loginMaxFailuresPerAcct = 5
	loginMaxFailuresPerIP   = 15
	loginLockoutDuration    = 2 * time.Minute
	maxTrackedLoginBuckets  = 4096
)

type stepUpAttempt struct {
	failures    int
	tier        int
	lockedUntil time.Time
	lastSeen    time.Time
}

type authHandler struct {
	svc                *service.AuthService
	tokens             *auth.TokenManager
	mobileQR           *service.MobileQRService
	quickSvc           *service.QuickSessionService
	clipBridge         *clipbridge.Bridge
	auditLog           *audit.Logger
	trustedProxies     []netip.Prefix
	publicBaseURL      string
	reachableURLs      func() []string
	discoveryStatus    func() mdns.DiscoveryStatus
	tlsMode            tlsutil.Mode
	wanMode            string
	guestFunnel        *wan.GuestFunnelController
	httpRedirectAddr   string
	claimDeviceOwner   func(deviceID, userID string) bool
	disconnectUserDev  func(userID, deviceID string)
	rememberDeviceHint func(userID, deviceID, name, model, platform string)
	logger             *slog.Logger

	stepUpMu    sync.Mutex
	stepUpFails map[string]stepUpAttempt

	loginMu    sync.Mutex
	loginFails map[string]stepUpAttempt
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

func writeClearedCookieWithPath(w http.ResponseWriter, r *http.Request, name, cookiePath string, trustedProxies []netip.Prefix) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    "",
		Path:     cookiePath,
		MaxAge:   -1,
		Expires:  time.Unix(0, 0).UTC(),
		HttpOnly: true,
		Secure:   isRequestHTTPS(r, trustedProxies),
		SameSite: http.SameSiteStrictMode,
	})
}

func writeClearedCookie(w http.ResponseWriter, r *http.Request, name string, trustedProxies []netip.Prefix) {
	writeClearedCookieWithPath(w, r, name, refreshCookiePath, trustedProxies)
}

func setChunkedHttpOnlyCookie(
	w http.ResponseWriter,
	r *http.Request,
	baseName, chunkPref, cookiePath, token string,
	chunkSize, maxChunks int,
	ttl, fallbackTTL time.Duration,
	trustedProxies []netip.Prefix,
) {
	if token == "" {
		return
	}
	maxAge := int(ttl.Seconds())
	if maxAge <= 0 {
		maxAge = int(fallbackTTL.Seconds())
	}
	secure := isRequestHTTPS(r, trustedProxies)

	if len(token) <= chunkSize {
		http.SetCookie(w, &http.Cookie{
			Name:     baseName,
			Value:    token,
			Path:     cookiePath,
			MaxAge:   maxAge,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
		for _, c := range r.Cookies() {
			if strings.HasPrefix(c.Name, chunkPref) {
				writeClearedCookieWithPath(w, r, c.Name, cookiePath, trustedProxies)
			}
		}
		return
	}

	// Split oversized PQC (e.g. ML-DSA-87) JWTs across multiple HttpOnly cookies so every
	// Set-Cookie header stays safely below the 4096-byte browser limit enforced by Chrome/Firefox/Safari.
	if _, err := r.Cookie(baseName); err == nil {
		writeClearedCookieWithPath(w, r, baseName, cookiePath, trustedProxies)
	}
	numChunks := 0
	for offset := 0; offset < len(token) && numChunks < maxChunks; offset += chunkSize {
		end := offset + chunkSize
		if end > len(token) {
			end = len(token)
		}
		http.SetCookie(w, &http.Cookie{
			Name:     chunkPref + strconv.Itoa(numChunks),
			Value:    token[offset:end],
			Path:     cookiePath,
			MaxAge:   maxAge,
			HttpOnly: true,
			Secure:   secure,
			SameSite: http.SameSiteStrictMode,
		})
		numChunks++
	}
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, chunkPref) {
			idxStr := strings.TrimPrefix(c.Name, chunkPref)
			if idx, err := strconv.Atoi(idxStr); err != nil || idx >= numChunks {
				writeClearedCookieWithPath(w, r, c.Name, cookiePath, trustedProxies)
			}
		}
	}
}

func readChunkedCookie(r *http.Request, baseName, chunkPref string, maxChunks int) (string, bool) {
	if c0, err := r.Cookie(chunkPref + "0"); err == nil {
		var b strings.Builder
		b.WriteString(c0.Value)
		for i := 1; i < maxChunks; i++ {
			c, err := r.Cookie(chunkPref + strconv.Itoa(i))
			if err != nil {
				break
			}
			b.WriteString(c.Value)
		}
		if tok := strings.TrimSpace(b.String()); tok != "" {
			return tok, true
		}
	}
	if c, err := r.Cookie(baseName); err == nil {
		if tok := strings.TrimSpace(c.Value); tok != "" {
			return tok, true
		}
	}
	return "", false
}

func setRefreshCookie(w http.ResponseWriter, r *http.Request, refreshToken string, ttl time.Duration, trustedProxies []netip.Prefix) {
	setChunkedHttpOnlyCookie(
		w, r,
		refreshCookieName, refreshCookieChunkPref, refreshCookiePath,
		refreshToken, refreshCookieChunkSize, refreshCookieMaxChunks,
		ttl, 7*24*time.Hour,
		trustedProxies,
	)
}

func readRefreshCookie(r *http.Request) (string, bool) {
	return readChunkedCookie(r, refreshCookieName, refreshCookieChunkPref, refreshCookieMaxChunks)
}

func clearRefreshCookie(w http.ResponseWriter, r *http.Request, trustedProxies []netip.Prefix) {
	writeClearedCookieWithPath(w, r, refreshCookieName, refreshCookiePath, trustedProxies)
	seen := make(map[string]struct{})
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, refreshCookieChunkPref) {
			if _, ok := seen[c.Name]; !ok {
				seen[c.Name] = struct{}{}
				writeClearedCookieWithPath(w, r, c.Name, refreshCookiePath, trustedProxies)
			}
		}
	}
}

func setAccessCookie(w http.ResponseWriter, r *http.Request, accessToken string, ttl time.Duration, trustedProxies []netip.Prefix) {
	setChunkedHttpOnlyCookie(
		w, r,
		accessCookieName, accessCookieChunkPref, accessCookiePath,
		accessToken, accessCookieChunkSize, accessCookieMaxChunks,
		ttl, 15*time.Minute,
		trustedProxies,
	)
}

func readAccessCookie(r *http.Request) (string, bool) {
	return readChunkedCookie(r, accessCookieName, accessCookieChunkPref, accessCookieMaxChunks)
}

func clearAccessCookie(w http.ResponseWriter, r *http.Request, isChunkedAlg bool, trustedProxies []netip.Prefix) {
	writeClearedCookieWithPath(w, r, accessCookieName, accessCookiePath, trustedProxies)
	seen := make(map[string]struct{})
	for _, c := range r.Cookies() {
		if strings.HasPrefix(c.Name, accessCookieChunkPref) {
			if _, ok := seen[c.Name]; !ok {
				seen[c.Name] = struct{}{}
				writeClearedCookieWithPath(w, r, c.Name, accessCookiePath, trustedProxies)
			}
		}
	}
	// Because browsers do not attach Path=/api/v1/events cookies to POST /api/v1/auth/logout,
	// explicitly clear chunk slots 0..2 when using oversized PQC JWTs (e.g. ML-DSA-87 ~6.5 KB).
	if isChunkedAlg {
		for i := 0; i < 3; i++ {
			name := accessCookieChunkPref + strconv.Itoa(i)
			if _, ok := seen[name]; !ok {
				writeClearedCookieWithPath(w, r, name, accessCookiePath, trustedProxies)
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
	if res != nil && res.User.Role == domain.RoleAdmin {
		if h.clipBridge != nil && h.clipBridge.OwnerID() == "" {
			h.clipBridge.SetOwner(res.User.ID)
		}
		if h.quickSvc != nil && len(h.quickSvc.ListQuickInboxFiles()) > 0 {
			adopted, adoptErr := h.quickSvc.AdoptQuickInboxFiles(r.Context(), res.User.ID)
			if h.logger != nil {
				if adoptErr != nil {
					h.logger.Warn("partial quick-inbox adoption on first admin signup", "user_id", res.User.ID, "adopted", len(adopted), "error", adoptErr)
				} else if len(adopted) > 0 {
					h.logger.Info("adopted quick-inbox files into first admin vault", "user_id", res.User.ID, "count", len(adopted))
				}
			}
		}
	}
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
	setAccessCookie(w, r, res.Tokens.AccessToken, h.svc.AccessTTL(), h.trustedProxies)
	out := *res
	if isWebClient(r) {
		out.Tokens.RefreshToken = ""
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, out)
}

func (h *authHandler) isChunkedJWTAlg() bool {
	return h.tokens != nil && h.tokens.Algorithm() == auth.AlgMLDSA87
}

func (h *authHandler) checkLoginLockout(clientIP, normEmail string, now time.Time) bool {
	h.loginMu.Lock()
	defer h.loginMu.Unlock()
	if h.loginFails == nil {
		return false
	}
	if ipAtt, ok := h.loginFails["ip|"+clientIP]; ok && now.Before(ipAtt.lockedUntil) {
		return true
	}
	if normEmail != "" {
		if acctAtt, ok := h.loginFails["acct|"+clientIP+"|"+normEmail]; ok && now.Before(acctAtt.lockedUntil) {
			return true
		}
	}
	return false
}

func (h *authHandler) recordLoginFailure(clientIP, normEmail string, now time.Time) bool {
	h.loginMu.Lock()
	defer h.loginMu.Unlock()
	if h.loginFails == nil {
		h.loginFails = make(map[string]stepUpAttempt)
	}
	lockedNow := false
	bumpKey := func(key string, threshold int) {
		att := h.loginFails[key]
		if !att.lastSeen.IsZero() && now.Sub(att.lastSeen) > 15*time.Minute && now.After(att.lockedUntil) {
			att = stepUpAttempt{}
		}
		att.failures++
		att.lastSeen = now
		if att.failures >= threshold {
			shift := att.tier
			if shift > 3 {
				shift = 3
			}
			att.lockedUntil = now.Add(loginLockoutDuration << shift)
			att.failures = 0
			att.tier++
			lockedNow = true
		}
		h.loginFails[key] = att
	}
	bumpKey("ip|"+clientIP, loginMaxFailuresPerIP)
	if normEmail != "" {
		bumpKey("acct|"+clientIP+"|"+normEmail, loginMaxFailuresPerAcct)
	}
	if len(h.loginFails) > maxTrackedLoginBuckets {
		var oldestKey string
		var oldestSeen time.Time
		for k, v := range h.loginFails {
			if now.Sub(v.lastSeen) > 15*time.Minute && now.After(v.lockedUntil) {
				delete(h.loginFails, k)
				continue
			}
			if oldestKey == "" || v.lastSeen.Before(oldestSeen) {
				oldestKey = k
				oldestSeen = v.lastSeen
			}
		}
		if len(h.loginFails) > maxTrackedLoginBuckets && oldestKey != "" {
			delete(h.loginFails, oldestKey)
		}
	}
	return lockedNow
}

func (h *authHandler) clearLoginFailures(clientIP, normEmail string) {
	if normEmail == "" {
		return
	}
	h.loginMu.Lock()
	if h.loginFails != nil {
		delete(h.loginFails, "acct|"+clientIP+"|"+normEmail)
	}
	h.loginMu.Unlock()
}

func (h *authHandler) login(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	var in service.LoginInput
	if err := decodeJSON(r, &in, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if len(in.Password) > service.MaxLoginPasswordBytes {
		writeError(w, r, http.StatusBadRequest, "validation_error", "password must be at most 1024 bytes", "password")
		return
	}

	clientIP := lan.ClientIPString(r, h.trustedProxies)
	normEmail := domain.NormalizeEmail(in.Email)
	now := time.Now().UTC()
	if h.checkLoginLockout(clientIP, normEmail, now) {
		w.Header().Set("Retry-After", "120")
		writeError(w, r, http.StatusTooManyRequests, "login_locked_out", "too many failed login attempts — please try again in 2 minutes", "password")
		return
	}

	res, err := h.svc.Login(r.Context(), in)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidCredentials) {
			locked := h.recordLoginFailure(clientIP, normEmail, now)
			if h.auditLog != nil {
				_, _ = h.auditLog.Record(audit.RecordInput{
					Action:   "auth.login_failed",
					RemoteIP: clientIP,
					Detail:   normEmail,
				})
			}
			if locked {
				w.Header().Set("Retry-After", "120")
				writeError(w, r, http.StatusTooManyRequests, "login_locked_out", "too many failed login attempts — please try again in 2 minutes", "password")
				return
			}
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	h.clearLoginFailures(clientIP, normEmail)

	if h.auditLog != nil && res != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  res.User.ID,
			Action:   "auth.login",
			TargetID: res.User.ID,
			RemoteIP: clientIP,
			Detail:   res.User.Email,
		})
	}
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
	setAccessCookie(w, r, res.Tokens.AccessToken, h.svc.AccessTTL(), h.trustedProxies)
	out := *res
	if isWebClient(r) {
		out.Tokens.RefreshToken = ""
	}
	writeJSON(w, http.StatusOK, out)
}

func (h *authHandler) refresh(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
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
			clearAccessCookie(w, r, h.isChunkedJWTAlg(), h.trustedProxies)
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	setRefreshCookie(w, r, pair.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
	setAccessCookie(w, r, pair.AccessToken, h.svc.AccessTTL(), h.trustedProxies)
	outPair := *pair
	// F-02: NEVER echo the raw refresh_token in JSON when authenticated via HttpOnly cookie!
	if isWebClient(r) || fromCookie {
		outPair.RefreshToken = ""
	}
	writeJSON(w, http.StatusOK, map[string]any{"tokens": outPair})
}

func (h *authHandler) logout(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.tokens != nil {
		var candidates []string
		seen := make(map[string]struct{}, 4)
		addCandidate := func(tok string) {
			tok = strings.TrimSpace(tok)
			if tok == "" {
				return
			}
			if _, ok := seen[tok]; ok {
				return
			}
			seen[tok] = struct{}{}
			candidates = append(candidates, tok)
		}

		if hdr := strings.TrimSpace(r.Header.Get("Authorization")); hdr != "" {
			parts := strings.SplitN(hdr, " ", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") {
				addCandidate(parts[1])
			}
		}
		if cookieTok, ok := readRefreshCookie(r); ok {
			addCandidate(cookieTok)
		}
		if accCookieTok, ok := readAccessCookie(r); ok {
			addCandidate(accCookieTok)
		}
		if r.ContentLength != 0 && r.Body != nil {
			var body struct {
				RefreshToken string `json:"refresh_token"`
				AccessToken  string `json:"access_token"`
			}
			if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&body); err == nil {
				addCandidate(body.RefreshToken)
				addCandidate(body.AccessToken)
			}
		}
		for _, rawTok := range candidates {
			if claims, err := h.tokens.VerifyForRevocation(rawTok); err == nil && claims != nil {
				if claims.TokenID != "" {
					h.tokens.RevokeTokenID(claims.TokenID, time.Unix(claims.ExpiresAt, 0))
				}
				if claims.SessionID != "" {
					h.tokens.RevokeSession(claims.SessionID)
				}
				if claims.DeviceID != "" {
					h.tokens.RevokeUserDevice(claims.Subject, claims.DeviceID)
					if h.disconnectUserDev != nil {
						h.disconnectUserDev(claims.Subject, claims.DeviceID)
					}
				}
			}
		}
	}
	clearRefreshCookie(w, r, h.trustedProxies)
	clearAccessCookie(w, r, h.isChunkedJWTAlg(), h.trustedProxies)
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

// setupStatus serves GET /api/v1/auth/setup-status (unauthenticated) exposing minimal non-sensitive
// bootstrap metadata so the Web UI can render SetupWizard, hide Create Account when locked, and
// build accurate /trust & /quick links without waiting for HTTPS API calls.
func (h *authHandler) setupStatus(w http.ResponseWriter, r *http.Request) {
	needsSetup, regOpen, err := h.svc.IsRegistrationOpen(r.Context())
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	tlsMode := string(h.tlsMode)
	if tlsMode == "" {
		tlsMode = string(tlsutil.ModeOff)
	}
	wanMode, _ := effectiveRuntimeWANMode(h.wanMode, h.guestFunnel)
	urls := currentURLs(h.reachableURLs)
	baseURL := preferredShareBaseURL(r, urls, h.publicBaseURL, h.trustedProxies)
	httpBase := derivePlainHTTPBaseURL(baseURL, h.httpRedirectAddr)
	mdnsURL := advertisedMDNSBaseURL(urls, h.discoveryStatus)

	trustURL := ""
	if h.tlsMode == tlsutil.ModeAuto {
		if httpBase != "" {
			trustURL = httpBase + "/trust"
		} else {
			trustURL = "/trust"
		}
	}

	quickMode := h.quickSvc != nil && !h.quickSvc.IsExpired()
	quickDropURL := ""
	if quickMode {
		qBase := httpBase
		if qBase == "" {
			qBase = baseURL
		}
		quickDropURL = qBase + "/quick?s=" + h.quickSvc.Nonce()
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"needs_setup":       needsSetup,
		"registration_open": regOpen,
		"quick_mode":        quickMode,
		"tls_mode":          tlsMode,
		"wan_mode":          wanMode,
		"trust_url":         trustURL,
		"mdns_url":          mdnsURL,
		"quick_drop_url":    quickDropURL,
	})
}

// createMobileQR serves POST /api/v1/auth/mobile-qr (Bearer), minting a single-use 256-bit
// mobile sign-in handoff token embedded strictly in the URL #t= fragment.
func (h *authHandler) createMobileQR(w http.ResponseWriter, r *http.Request) {
	if h.mobileQR == nil {
		writeError(w, r, http.StatusNotImplemented, "mobile_qr_unavailable", "mobile QR sign-in is not configured", "")
		return
	}
	var in struct {
		ForTrustOnboarding bool `json:"for_trust_onboarding,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 8<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}
	ttl := service.DefaultMobileQRTTL
	if in.ForTrustOnboarding {
		ttl = service.TrustOnboardingMobileQRTTL
	}
	userID := UserIDFromContext(r.Context())
	handoff, err := h.mobileQR.Create(userID, ttl)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	urls := currentURLs(h.reachableURLs)
	baseURL := preferredShareBaseURL(r, urls, h.publicBaseURL, h.trustedProxies)
	// Smart IP default: if the caller accessed the WebUI over .local (and no explicit
	// PUBLIC_BASE_URL overrides it), keep the Smart trust QR on the reliable LAN IP so
	// 100% of phones open /trust immediately and auto-upgrade to .local when supported.
	smartBaseURL := baseURL
	if strings.TrimSpace(h.publicBaseURL) == "" && isMDNSURL(smartBaseURL) {
		if lanIPBase := firstDirectLANURL(urls); lanIPBase != "" {
			smartBaseURL = lanIPBase
		}
	}
	claimURL := smartBaseURL + "/?mobile_login=1#t=" + handoff.Token

	trustClaimURL := claimURL
	if h.tlsMode == tlsutil.ModeAuto {
		if httpBase := derivePlainHTTPBaseURL(smartBaseURL, h.httpRedirectAddr); httpBase != "" {
			trustClaimURL = httpBase + "/trust?next=mobile_login#t=" + handoff.Token
		} else {
			trustClaimURL = smartBaseURL + "/trust?next=mobile_login#t=" + handoff.Token
		}
	}

	qrSVG := ""
	if sym, qErr := qr.Encode(claimURL, qr.Medium); qErr == nil {
		qrSVG = sym.RenderSVG(6, 3)
	}
	trustQRSVG := qrSVG
	if trustClaimURL != claimURL {
		if sym, qErr := qr.Encode(trustClaimURL, qr.Medium); qErr == nil {
			trustQRSVG = sym.RenderSVG(6, 3)
		}
	}

	resp := map[string]any{
		"handoff_id":      handoff.HandoffID,
		"claim_url":       claimURL,
		"trust_claim_url": trustClaimURL,
		"qr_svg":          qrSVG,
		"trust_qr_svg":    trustQRSVG,
		"expires_at":      handoff.ExpiresAt,
		"ttl_seconds":     int(ttl.Seconds()),
	}

	// Optional Direct .local QR handoff fields strictly derived from the node's own
	// advertised mDNS origin (never from r.Host or forwarded headers).
	if mdnsBase := advertisedMDNSBaseURL(urls, h.discoveryStatus); mdnsBase != "" {
		mdnsClaimURL := mdnsBase + "/?mobile_login=1#t=" + handoff.Token
		mdnsTrustURL := mdnsClaimURL
		if h.tlsMode == tlsutil.ModeAuto {
			if mdnsHTTPBase := derivePlainHTTPBaseURL(mdnsBase, h.httpRedirectAddr); mdnsHTTPBase != "" {
				mdnsTrustURL = mdnsHTTPBase + "/trust?next=mobile_login#t=" + handoff.Token
			} else {
				mdnsTrustURL = mdnsBase + "/trust?next=mobile_login#t=" + handoff.Token
			}
		}
		mdnsQRSVG := ""
		if sym, qErr := qr.Encode(mdnsClaimURL, qr.Medium); qErr == nil {
			mdnsQRSVG = sym.RenderSVG(6, 3)
		}
		mdnsTrustQRSVG := mdnsQRSVG
		if mdnsTrustURL != mdnsClaimURL {
			if sym, qErr := qr.Encode(mdnsTrustURL, qr.Medium); qErr == nil {
				mdnsTrustQRSVG = sym.RenderSVG(6, 3)
			}
		}
		resp["mdns_url"] = mdnsClaimURL
		resp["mdns_trust_url"] = mdnsTrustURL
		resp["mdns_qr_svg"] = mdnsQRSVG
		resp["mdns_trust_qr_svg"] = mdnsTrustQRSVG
	}

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, resp)
}

// isDirectLoopbackPeer returns true iff the request arrived directly from a loopback
// TCP peer (127.0.0.0/8 or ::1), resolved clientIP is also loopback, AND no reverse-proxy
// forwarding headers (X-Forwarded-For, X-Real-IP, Forwarded) are present. This blocks
// external clients routed through a same-host reverse proxy or tunnel (e.g. Caddy, Nginx,
// tailscale serve, cloudflared) from redeeming LoopbackOnly handoffs.
func isDirectLoopbackPeer(r *http.Request, clientIP string) bool {
	if r == nil {
		return false
	}
	if strings.TrimSpace(r.Header.Get("X-Forwarded-For")) != "" ||
		strings.TrimSpace(r.Header.Get("X-Real-IP")) != "" ||
		strings.TrimSpace(r.Header.Get("Forwarded")) != "" {
		return false
	}
	host, _, err := net.SplitHostPort(strings.TrimSpace(r.RemoteAddr))
	if err != nil {
		return false
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || !addr.Unmap().IsLoopback() {
		return false
	}
	cAddr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil || !cAddr.Unmap().IsLoopback() {
		return false
	}
	return true
}

// mobileClaim serves POST /api/v1/auth/mobile-claim (unauthenticated, rate-limited 5/min/IP),
// atomically burning the single-use QR or local CLI handoff token and minting device-bound JWT
// tokens without granting sudo step-up privileges.
func (h *authHandler) mobileClaim(w http.ResponseWriter, r *http.Request) {
	if h.mobileQR == nil {
		writeError(w, r, http.StatusNotImplemented, "mobile_qr_unavailable", "mobile QR sign-in is not configured", "")
		return
	}
	var in struct {
		Token       string `json:"token"`
		DeviceID    string `json:"device_id"`
		DeviceName  string `json:"device_name"`
		DeviceModel string `json:"device_model"`
		Platform    string `json:"platform"`
	}
	if err := decodeJSON(r, &in, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	directLoopback := isDirectLoopbackPeer(r, clientIP)
	userID, handoffID, loopbackOnly, err := h.mobileQR.ClaimFromPeer(clientIP, in.Token, directLoopback)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	deviceID := sanitizeClientDeviceID(in.DeviceID)
	if deviceID != "" && h.claimDeviceOwner != nil && !h.claimDeviceOwner(deviceID, userID) {
		// Prevent cross-user device_id collision with another user's registered device.
		deviceID = ""
	}
	if deviceID == "" {
		if id, idErr := domain.NewUUID(); idErr == nil {
			deviceID = id
		}
	}
	res, err := h.svc.IssueTokensForUser(r.Context(), userID, deviceID)
	if err != nil {
		if errors.Is(err, domain.ErrRevoked) {
			writeError(w, r, http.StatusUnauthorized, "device_revoked", "this device has been revoked", "")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.claimDeviceOwner != nil {
		h.claimDeviceOwner(deviceID, userID)
	}
	resolvedName, resolvedModel, resolvedPlatform := resolveRequestDeviceIdentity(r, in.DeviceName, in.DeviceModel, in.Platform)
	if h.rememberDeviceHint != nil {
		h.rememberDeviceHint(userID, deviceID, resolvedName, resolvedModel, resolvedPlatform)
	}
	if h.auditLog != nil {
		action := "auth.mobile_qr_login"
		if loopbackOnly {
			action = "auth.cli_web_login"
		}
		detail := fmt.Sprintf("handoff=%s device=%s platform=%s", handoffID, resolvedName, resolvedPlatform)
		if resolvedModel != "" {
			detail += " model=" + resolvedModel
		}
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   action,
			TargetID: deviceID,
			RemoteIP: clientIP,
			Detail:   detail,
		})
	}
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
	setAccessCookie(w, r, res.Tokens.AccessToken, h.svc.AccessTTL(), h.trustedProxies)
	w.Header().Set("Cache-Control", "no-store")
	resp := map[string]any{
		"access_token": res.Tokens.AccessToken,
		"expires_in":   res.Tokens.ExpiresIn,
		"user":         res.User,
		"device_id":    deviceID,
		"device_name":  resolvedName,
	}
	if resolvedModel != "" {
		resp["device_model"] = resolvedModel
	}
	writeJSON(w, http.StatusOK, resp)
}

// cancelMobileQR serves DELETE /api/v1/auth/mobile-qr/{handoffId} (Bearer).
func (h *authHandler) cancelMobileQR(w http.ResponseWriter, r *http.Request) {
	if h.mobileQR == nil {
		writeError(w, r, http.StatusNotImplemented, "mobile_qr_unavailable", "mobile QR sign-in is not configured", "")
		return
	}
	handoffID := strings.TrimSpace(PathParam(r, "handoffId"))
	h.mobileQR.Cancel(UserIDFromContext(r.Context()), handoffID)
	w.WriteHeader(http.StatusNoContent)
}

// adminListUsers serves GET /api/v1/admin/users (Bearer + RequireAdmin).
func (h *authHandler) adminListUsers(w http.ResponseWriter, r *http.Request) {
	users, err := h.svc.ListUsers(r.Context())
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if users == nil {
		users = []*domain.User{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items": users,
		"users": users,
	})
}

// adminCreateUser serves POST /api/v1/admin/users (Bearer + RequireAdmin).
func (h *authHandler) adminCreateUser(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Email    string `json:"email"`
		Name     string `json:"name,omitempty"`
		Password string `json:"password"`
		Role     string `json:"role,omitempty"`
	}
	if err := decodeJSON(r, &in, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	user, err := h.svc.CreateUserByAdmin(r.Context(), in.Email, in.Name, in.Password, in.Role)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "admin.user_create",
			TargetID: user.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("%s (%s)", user.Email, user.Role),
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"id":         user.ID,
		"email":      user.Email,
		"name":       user.Name,
		"role":       user.Role,
		"created_at": user.CreatedAt,
		"updated_at": user.UpdatedAt,
		"user":       user,
	})
}

// adminUpdateUserRole serves PATCH /api/v1/admin/users/{id}/role (Bearer + RequireAdmin).
func (h *authHandler) adminUpdateUserRole(w http.ResponseWriter, r *http.Request) {
	targetID := strings.TrimSpace(PathParam(r, "id"))
	if !domain.IsValidUUID(targetID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid user id", "id")
		return
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := decodeJSON(r, &in, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	newRole := strings.ToLower(strings.TrimSpace(in.Role))
	if !domain.IsValidRole(newRole) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "role must be admin or member", "role")
		return
	}

	// Prevent demoting the last remaining admin account.
	if newRole == domain.RoleMember {
		if users, err := h.svc.ListUsers(r.Context()); err == nil {
			adminCount := 0
			targetIsAdmin := false
			for _, u := range users {
				if u != nil && domain.NormalizeRole(u.Role) == domain.RoleAdmin {
					adminCount++
					if u.ID == targetID {
						targetIsAdmin = true
					}
				}
			}
			if targetIsAdmin && adminCount <= 1 {
				writeError(w, r, http.StatusBadRequest, "validation_error", "cannot demote the last remaining administrator", "role")
				return
			}
		}
	}

	if err := h.svc.UpdateUserRole(r.Context(), targetID, newRole); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	updated, err := h.svc.GetProfile(r.Context(), targetID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "admin.user_role_update",
			TargetID: targetID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   newRole,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"id":         updated.ID,
		"email":      updated.Email,
		"name":       updated.Name,
		"role":       updated.Role,
		"created_at": updated.CreatedAt,
		"updated_at": updated.UpdatedAt,
		"user":       updated,
	})
}

func derivePlainHTTPBaseURL(portalURL, redirectAddr string) string {
	redirectAddr = strings.TrimSpace(redirectAddr)
	if redirectAddr == "" {
		return ""
	}
	_, port, err := net.SplitHostPort(redirectAddr)
	if err != nil || strings.TrimSpace(port) == "" {
		return ""
	}
	parsed, err := url.Parse(strings.TrimSpace(portalURL))
	if err != nil || parsed.Hostname() == "" {
		return ""
	}
	host := parsed.Hostname()
	if port == "80" {
		if strings.Contains(host, ":") {
			return fmt.Sprintf("http://[%s]", host)
		}
		return fmt.Sprintf("http://%s", host)
	}
	return fmt.Sprintf("http://%s", net.JoinHostPort(host, port))
}

// advertisedMDNSBaseURL returns the node's own validated advertised HTTPS .local origin
// (e.g. "https://goshare-studio.local:8443") strictly from server-owned ReachableURLs
// and DiscoveryStatusProvider. It never inspects r.Host or untrusted request headers.
func advertisedMDNSBaseURL(reachableURLs []string, discoveryFn func() mdns.DiscoveryStatus) string {
	if discoveryFn != nil {
		st := discoveryFn()
		if !st.MDNSActive {
			return ""
		}
		for _, raw := range reachableURLs {
			if clean := tlsutil.SanitizeMDNSURL(raw); clean != "" {
				return clean
			}
		}
		host := strings.TrimSuffix(strings.TrimSpace(st.Hostname), ".")
		if host == "" {
			return ""
		}
		if !strings.HasSuffix(strings.ToLower(host), ".local") {
			host += ".local"
		}
		cand := "https://" + host
		if port := httpsPortFromReachableURLs(reachableURLs); port != "" && port != "443" {
			cand = "https://" + net.JoinHostPort(host, port)
		}
		return tlsutil.SanitizeMDNSURL(cand)
	}
	for _, raw := range reachableURLs {
		if clean := tlsutil.SanitizeMDNSURL(raw); clean != "" {
			return clean
		}
	}
	return ""
}

func httpsPortFromReachableURLs(reachableURLs []string) string {
	for _, raw := range reachableURLs {
		u, err := url.Parse(strings.TrimSpace(raw))
		if err != nil || !strings.EqualFold(u.Scheme, "https") {
			continue
		}
		if p := u.Port(); p != "" {
			return p
		}
		return "443"
	}
	return ""
}

func isMDNSURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Hostname() == "" {
		return false
	}
	return strings.HasSuffix(strings.ToLower(strings.TrimSuffix(u.Hostname(), ".")), ".local")
}

func firstDirectLANURL(reachableURLs []string) string {
	for _, raw := range reachableURLs {
		u := strings.TrimRight(strings.TrimSpace(raw), "/")
		if u == "" || isMDNSURL(u) {
			continue
		}
		parsed, err := url.Parse(u)
		if err != nil || parsed.Host == "" {
			continue
		}
		if !isMobileUnresolvableHost(parsed.Host) {
			return u
		}
	}
	return ""
}
