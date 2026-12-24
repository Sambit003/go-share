package httpapi

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/service"
	"go-share/internal/wan"
)

const (
	shareMaxPasswordFailures     = 5
	sharePasswordLockoutDuration = 5 * time.Minute
	maxTrackedShareFailEntries   = 4096
)

type shareHandler struct {
	svc            *service.ShareService
	fileSvc        *service.FileService
	logger         *slog.Logger
	publicBaseURL  string
	trustedProxies []netip.Prefix
	reachableURLs  func() []string
	wanMode        string
	guestFunnel    *wan.GuestFunnelController
	pwLimiter      *RateLimiter

	failMu  sync.Mutex
	pwFails map[string]stepUpAttempt
}

type shareLinkListItem struct {
	domain.ShareLink
	URL   string `json:"url,omitempty"`
	Scope string `json:"scope"`
}

func effectiveRuntimeWANMode(configured string, funnel *wan.GuestFunnelController) (mode string, funnelPublicURL string) {
	mode = strings.ToLower(strings.TrimSpace(configured))
	if mode == "" {
		mode = "off"
	}
	if funnel != nil {
		st := funnel.Status()
		pub := strings.TrimRight(strings.TrimSpace(st.PublicURL), "/")
		if (st.Running && pub != "") || st.Enabled {
			return "guest-funnel", pub
		}
		if mode == "guest-funnel" && !st.Enabled {
			return "off", ""
		}
	}
	return mode, ""
}

func resolveShareScope(wanMode string) string {
	switch strings.ToLower(strings.TrimSpace(wanMode)) {
	case "guest-funnel":
		return "public"
	case "overlay", "tsnet":
		return "overlay"
	default:
		return "lan"
	}
}

func effectiveShareBaseAndScope(r *http.Request, reachableURLs []string, publicBaseURL string, trustedProxies []netip.Prefix, configuredWANMode string, funnel *wan.GuestFunnelController) (baseURL string, scope string) {
	mode, funnelURL := effectiveRuntimeWANMode(configuredWANMode, funnel)
	scope = resolveShareScope(mode)
	if mode == "guest-funnel" {
		if funnelURL != "" {
			return funnelURL, scope
		}
		for _, raw := range reachableURLs {
			if u, _, ok := parseValidPublicBaseURL(raw); ok {
				return u, scope
			}
		}
	}
	return preferredShareBaseURL(r, reachableURLs, publicBaseURL, trustedProxies), scope
}

func (h *shareHandler) createLink(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}

	var in service.CreateShareLinkInput
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 64<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}

	created, err := h.svc.CreateLink(r.Context(), UserIDFromContext(r.Context()), fileID, in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	baseURL, scope := effectiveShareBaseAndScope(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies, h.wanMode, h.guestFunnel)
	writeJSON(w, http.StatusCreated, map[string]any{
		"link":      created.Link,
		"token":     created.Token,
		"url":       "/api/v1/s/" + created.Token,
		"share_url": baseURL + "/s/" + created.Token,
		"scope":     scope,
	})
}

func (h *shareHandler) listLinks(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	links, err := h.svc.ListLinks(r.Context(), UserIDFromContext(r.Context()), fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	baseURL, scope := effectiveShareBaseAndScope(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies, h.wanMode, h.guestFunnel)
	items := make([]shareLinkListItem, 0, len(links))
	for _, l := range links {
		item := shareLinkListItem{
			ShareLink: l,
			Scope:     scope,
		}
		if l.Token != "" {
			item.URL = baseURL + "/s/" + l.Token
		}
		items = append(items, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func (h *shareHandler) revokeLink(w http.ResponseWriter, r *http.Request) {
	linkID := PathParam(r, "linkId")
	if !domain.IsValidUUID(linkID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid link id", "linkId")
		return
	}
	if err := h.svc.RevokeLink(r.Context(), UserIDFromContext(r.Context()), linkID); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *shareHandler) inspectPublicLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := PathParam(r, "token")
	preview, err := h.svc.InspectPublicLink(r.Context(), token)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func shareFailKey(token, clientIP string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:16]) + "|" + clientIP
}

func (h *shareHandler) isShareLockedOut(key string, now time.Time) bool {
	h.failMu.Lock()
	defer h.failMu.Unlock()
	if h.pwFails == nil {
		return false
	}
	att, ok := h.pwFails[key]
	return ok && now.Before(att.lockedUntil)
}

func (h *shareHandler) recordSharePasswordFailure(key string, now time.Time) bool {
	h.failMu.Lock()
	defer h.failMu.Unlock()
	if h.pwFails == nil {
		h.pwFails = make(map[string]stepUpAttempt)
	}
	att := h.pwFails[key]
	if !att.lastSeen.IsZero() && now.Sub(att.lastSeen) > 15*time.Minute && now.After(att.lockedUntil) {
		att = stepUpAttempt{}
	}
	att.failures++
	att.lastSeen = now
	locked := false
	if att.failures >= shareMaxPasswordFailures {
		shift := att.tier
		if shift > 3 {
			shift = 3
		}
		att.lockedUntil = now.Add(sharePasswordLockoutDuration << shift)
		att.failures = 0
		att.tier++
		locked = true
	}
	h.pwFails[key] = att
	if len(h.pwFails) > maxTrackedShareFailEntries {
		var oldestKey string
		var oldestSeen time.Time
		for k, v := range h.pwFails {
			if now.Sub(v.lastSeen) > 15*time.Minute && now.After(v.lockedUntil) {
				delete(h.pwFails, k)
				continue
			}
			if oldestKey == "" || v.lastSeen.Before(oldestSeen) {
				oldestKey = k
				oldestSeen = v.lastSeen
			}
		}
		if len(h.pwFails) > maxTrackedShareFailEntries && oldestKey != "" {
			delete(h.pwFails, oldestKey)
		}
	}
	return locked
}

func (h *shareHandler) clearSharePasswordFailures(key string) {
	h.failMu.Lock()
	if h.pwFails != nil {
		delete(h.pwFails, key)
	}
	h.failMu.Unlock()
}

func (h *shareHandler) downloadPublicLink(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token := PathParam(r, "token")
	linkPassword := r.Header.Get("X-Link-Password")
	filePassphrase := r.Header.Get("X-File-Passphrase")

	if r.Method == http.MethodPost && r.Body != nil && r.ContentLength != 0 {
		var body struct {
			Password   string `json:"password"`
			Passphrase string `json:"passphrase"`
		}
		if err := decodeJSON(r, &body, 32<<10); err != nil && err != io.EOF {
			writeDomainError(w, r, h.logger, err)
			return
		}
		if body.Password != "" {
			linkPassword = body.Password
		}
		if body.Passphrase != "" {
			filePassphrase = body.Passphrase
		}
	}

	if len(linkPassword) > service.MaxLoginPasswordBytes || len(filePassphrase) > service.MaxLoginPasswordBytes {
		writeError(w, r, http.StatusBadRequest, "validation_error", "password exceeds maximum allowed length", "password")
		return
	}

	clientIP := lan.ClientIPString(r, h.trustedProxies)
	failKey := shareFailKey(token, clientIP)
	now := time.Now().UTC()
	if h.isShareLockedOut(failKey, now) {
		w.Header().Set("Retry-After", "60")
		writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many incorrect password attempts, please retry shortly", "password")
		return
	}

	hasSuppliedSecret := strings.TrimSpace(linkPassword) != "" || strings.TrimSpace(filePassphrase) != ""
	if hasSuppliedSecret && h.pwLimiter != nil && !h.pwLimiter.Allow(clientIP) {
		w.Header().Set("Retry-After", "60")
		writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many password attempts, please retry shortly", "")
		return
	}

	isPreview := r.URL.Query().Get("preview") == "1" || strings.EqualFold(r.URL.Query().Get("preview"), "true")

	// Pre-inspect active state & remaining downloads (enforces expiry/revocation/remaining>0).
	preview, err := h.svc.InspectPublicLink(r.Context(), token)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	// Enforce strict per-IP password rate limit whenever the share link requires a password or passphrase.
	if !hasSuppliedSecret && (preview.RequiresLinkPassword || preview.RequiresFilePassphrase) && r.Method == http.MethodPost {
		if h.pwLimiter != nil && !h.pwLimiter.Allow(clientIP) {
			w.Header().Set("Retry-After", "60")
			writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many password attempts, please retry shortly", "")
			return
		}
	}

	// Skip decrement ONLY for previewable inline views when no link password gate requires verification
	// via DownloadPublicLink (never bypassing download caps since InspectPublicLink rejects remaining==0).
	if isPreview && !preview.RequiresLinkPassword && isPreviewableInlineContent(preview.ContentType, preview.FileName) && h.fileSvc != nil {
		file, gErr := h.svc.GetPublicLinkFile(r.Context(), token)
		if gErr != nil {
			writeDomainError(w, r, h.logger, gErr)
			return
		}
		res, dErr := h.fileSvc.Download(r.Context(), file.OwnerID, file.ID, filePassphrase)
		if dErr != nil {
			if strings.TrimSpace(filePassphrase) != "" && errors.Is(dErr, domain.ErrInvalidPassphrase) {
				if h.recordSharePasswordFailure(failKey, now) {
					w.Header().Set("Retry-After", "60")
					writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many incorrect password attempts, please retry shortly", "passphrase")
					return
				}
			}
			writeDomainError(w, r, h.logger, dErr)
			return
		}
		if strings.TrimSpace(filePassphrase) != "" {
			h.clearSharePasswordFailures(failKey)
		}
		if preview.RemainingDownloads != nil {
			w.Header().Set("X-GoShare-Remaining-Downloads", strconv.Itoa(*preview.RemainingDownloads))
		}
		streamMediaInline(w, r, h.logger, res)
		return
	}

	res, err := h.svc.DownloadPublicLink(r.Context(), token, linkPassword, filePassphrase)
	if err != nil {
		if errors.Is(err, domain.ErrInvalidPassphrase) || ((strings.TrimSpace(linkPassword) != "" || strings.TrimSpace(filePassphrase) != "") && errors.Is(err, domain.ErrPassphraseRequired)) {
			if h.recordSharePasswordFailure(failKey, now) {
				w.Header().Set("Retry-After", "60")
				writeError(w, r, http.StatusTooManyRequests, "rate_limited", "too many incorrect password attempts, please retry shortly", "password")
				return
			}
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if preview.RequiresLinkPassword || preview.RequiresFilePassphrase {
		h.clearSharePasswordFailures(failKey)
	}
	if preview != nil && preview.RemainingDownloads != nil {
		rem := *preview.RemainingDownloads - 1
		if rem < 0 {
			rem = 0
		}
		w.Header().Set("X-GoShare-Remaining-Downloads", strconv.Itoa(rem))
	}
	streamDownload(w, r, h.logger, res)
}

func isPreviewableInlineContent(contentType, fileName string) bool {
	_, ok := safeInlineContentType(contentType, fileName)
	return ok
}

func (h *shareHandler) shareWithUser(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	var in service.ShareWithUserInput
	if err := decodeJSON(r, &in, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	share, err := h.svc.ShareWithUser(r.Context(), UserIDFromContext(r.Context()), fileID, in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, share)
}

func (h *shareHandler) listFileShares(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	shares, err := h.svc.ListFileShares(r.Context(), UserIDFromContext(r.Context()), fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": shares})
}

func (h *shareHandler) listSharedWithMe(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))

	page, err := h.svc.ListSharedWithMe(r.Context(), UserIDFromContext(r.Context()), limit, offset)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *shareHandler) revokeFileShare(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	shareID := PathParam(r, "shareId")
	if !domain.IsValidUUID(fileID) || !domain.IsValidUUID(shareID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file or share id", "")
		return
	}
	if err := h.svc.RevokeFileShare(r.Context(), UserIDFromContext(r.Context()), fileID, shareID); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
