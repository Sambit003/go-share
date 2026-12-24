package httpapi

import (
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"

	"go-share/internal/domain"
	"go-share/internal/service"
)

type shareHandler struct {
	svc            *service.ShareService
	logger         *slog.Logger
	publicBaseURL  string
	trustedProxies []netip.Prefix
	reachableURLs  func() []string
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
	writeJSON(w, http.StatusOK, map[string]any{"items": links})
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

	res, err := h.svc.DownloadPublicLink(r.Context(), token, linkPassword, filePassphrase)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	streamDownload(w, r, h.logger, res)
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
