package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"

	"go-share/internal/domain"
	"go-share/internal/service"
)

type shareHandler struct {
	svc            *service.ShareService
	fileSvc        *service.FileService
	logger         *slog.Logger
	publicBaseURL  string
	trustedProxies []netip.Prefix
	reachableURLs  func() []string
	wanMode        string
}

type shareLinkListItem struct {
	domain.ShareLink
	URL   string `json:"url,omitempty"`
	Scope string `json:"scope"`
}

func resolveShareScope(wanMode string) string {
	if strings.EqualFold(strings.TrimSpace(wanMode), "overlay") {
		return "overlay"
	}
	return "lan"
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
	writeJSON(w, http.StatusCreated, map[string]any{
		"link":      created.Link,
		"token":     created.Token,
		"url":       "/api/v1/s/" + created.Token,
		"share_url": preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies) + "/s/" + created.Token,
		"scope":     resolveShareScope(h.wanMode),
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
	baseURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies)
	scope := resolveShareScope(h.wanMode)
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
	token := PathParam(r, "token")
	preview, err := h.svc.InspectPublicLink(r.Context(), token)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, preview)
}

func (h *shareHandler) downloadPublicLink(w http.ResponseWriter, r *http.Request) {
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

	isPreview := r.URL.Query().Get("preview") == "1" || strings.EqualFold(r.URL.Query().Get("preview"), "true")

	// Pre-inspect active state & remaining downloads (enforces expiry/revocation/remaining>0).
	preview, err := h.svc.InspectPublicLink(r.Context(), token)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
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
			writeDomainError(w, r, h.logger, dErr)
			return
		}
		if preview.RemainingDownloads != nil {
			w.Header().Set("X-GoShare-Remaining-Downloads", strconv.Itoa(*preview.RemainingDownloads))
		}
		streamMediaInline(w, r, h.logger, res)
		return
	}

	res, err := h.svc.DownloadPublicLink(r.Context(), token, linkPassword, filePassphrase)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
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
	ct := strings.ToLower(strings.TrimSpace(contentType))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	// Never render active HTML/SVG inline on same origin.
	if ct == "text/html" || ct == "image/svg+xml" || ct == "application/xhtml+xml" {
		return false
	}
	switch {
	case ct == "image/png" || ct == "image/jpeg" || ct == "image/gif" || ct == "image/webp" || ct == "image/avif":
		return true
	case strings.HasPrefix(ct, "video/") || strings.HasPrefix(ct, "audio/"):
		return true
	case ct == "application/pdf" || ct == "text/plain" || ct == "text/markdown" || ct == "text/csv" || ct == "application/json":
		return true
	}
	switch strings.ToLower(path.Ext(fileName)) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".avif", ".mp4", ".webm", ".mov", ".mp3", ".wav", ".ogg", ".m4a", ".pdf", ".txt", ".md", ".csv", ".json":
		return true
	}
	return false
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
