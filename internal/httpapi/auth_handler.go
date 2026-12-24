package httpapi

import (
	"errors"
	"fmt"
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
	svc               *service.AuthService
	tokens            *auth.TokenManager
	mobileQR          *service.MobileQRService
	quickSvc          *service.QuickSessionService
	clipBridge        *clipbridge.Bridge
	auditLog          *audit.Logger
	trustedProxies    []netip.Prefix
	publicBaseURL     string
	reachableURLs     func() []string
	tlsMode           tlsutil.Mode
	wanMode           string
	guestFunnel       *wan.GuestFunnelController
	httpRedirectAddr  string
	recordDeviceOwner func(deviceID, userID string)
	logger            *slog.Logger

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
	baseURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies)
	httpBase := derivePlainHTTPBaseURL(baseURL, h.httpRedirectAddr)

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

	baseURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies)
	claimURL := baseURL + "/?mobile_login=1#t=" + handoff.Token

	trustClaimURL := claimURL
	if h.tlsMode == tlsutil.ModeAuto {
		if httpBase := derivePlainHTTPBaseURL(baseURL, h.httpRedirectAddr); httpBase != "" {
			trustClaimURL = httpBase + "/trust?next=mobile_login#t=" + handoff.Token
		} else {
			trustClaimURL = baseURL + "/trust?next=mobile_login#t=" + handoff.Token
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

	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"handoff_id":      handoff.HandoffID,
		"claim_url":       claimURL,
		"trust_claim_url": trustClaimURL,
		"qr_svg":          qrSVG,
		"trust_qr_svg":    trustQRSVG,
		"expires_at":      handoff.ExpiresAt,
		"ttl_seconds":     int(ttl.Seconds()),
	})
}

// mobileClaim serves POST /api/v1/auth/mobile-claim (unauthenticated, rate-limited 5/min/IP),
// atomically burning the single-use QR handoff token and minting device-bound JWT tokens
// without granting sudo step-up privileges.
func (h *authHandler) mobileClaim(w http.ResponseWriter, r *http.Request) {
	if h.mobileQR == nil {
		writeError(w, r, http.StatusNotImplemented, "mobile_qr_unavailable", "mobile QR sign-in is not configured", "")
		return
	}
	var in struct {
		Token      string `json:"token"`
		DeviceID   string `json:"device_id"`
		DeviceName string `json:"device_name"`
		Platform   string `json:"platform"`
	}
	if err := decodeJSON(r, &in, 32<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	userID, handoffID, err := h.mobileQR.Claim(clientIP, in.Token)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	deviceID := strings.TrimSpace(in.DeviceID)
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
	if h.recordDeviceOwner != nil {
		h.recordDeviceOwner(deviceID, userID)
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   "auth.mobile_qr_login",
			TargetID: deviceID,
			RemoteIP: clientIP,
			Detail:   fmt.Sprintf("handoff=%s device=%s platform=%s", handoffID, strings.TrimSpace(in.DeviceName), strings.TrimSpace(in.Platform)),
		})
	}
	setRefreshCookie(w, r, res.Tokens.RefreshToken, h.svc.RefreshTTL(), h.trustedProxies)
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": res.Tokens.AccessToken,
		"expires_in":   res.Tokens.ExpiresIn,
		"user":         res.User,
		"device_id":    deviceID,
	})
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
