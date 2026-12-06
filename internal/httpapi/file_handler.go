package httpapi

import (
	"errors"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"go-share/internal/domain"
	"go-share/internal/mesh"
	"go-share/internal/service"
)

type fileHandler struct {
	svc            *service.FileService
	meshCatalog    *mesh.CatalogService
	logger         *slog.Logger
	maxUploadBytes int64
}

func (h *fileHandler) upload(w http.ResponseWriter, r *http.Request) {
	if h.maxUploadBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxUploadBytes)
	}

	// Keep up to 16 MiB in RAM and spill larger uploads to temp files automatically.
	const maxMemory = 16 << 20
	if err := r.ParseMultipartForm(maxMemory); err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeDomainError(w, r, h.logger, err)
			return
		}
		writeError(w, r, http.StatusBadRequest, "invalid_multipart", "failed to parse multipart/form-data upload", "file")
		return
	}
	defer func() {
		if r.MultipartForm != nil {
			_ = r.MultipartForm.RemoveAll()
		}
	}()

	src, header, err := r.FormFile("file")
	if err != nil {
		writeError(w, r, http.StatusBadRequest, "validation_error", "missing file field in multipart form", "file")
		return
	}
	defer src.Close()

	passphrase := r.Header.Get("X-File-Passphrase")
	if passphrase == "" {
		passphrase = r.FormValue("passphrase")
	}

	file, err := h.svc.Upload(r.Context(), service.UploadInput{
		OwnerID:        UserIDFromContext(r.Context()),
		FileName:       header.Filename,
		ContentType:    header.Header.Get("Content-Type"),
		Description:    r.FormValue("description"),
		EncryptionMode: domain.EncryptionMode(strings.ToLower(strings.TrimSpace(r.FormValue("encryption_mode")))),
		Passphrase:     passphrase,
		SyncPolicy:     domain.SyncPolicy(strings.ToLower(strings.TrimSpace(r.FormValue("sync_policy")))),
		Content:        src,
	})
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, file)
}

func (h *fileHandler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))

	page, err := h.svc.List(r.Context(), domain.ListFilesFilter{
		OwnerID:   UserIDFromContext(r.Context()),
		Query:     q.Get("q"),
		SortBy:    q.Get("sort_by"),
		Order:     q.Get("order"),
		Limit:     limit,
		Offset:    offset,
		LocalOnly: strings.EqualFold(strings.TrimSpace(q.Get("scope")), "local"),
	})
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, page)
}

func (h *fileHandler) getMetadata(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	file, err := h.svc.GetMetadata(r.Context(), UserIDFromContext(r.Context()), fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, file)
}

func (h *fileHandler) updateMetadata(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	var in service.UpdateFileInput
	if err := decodeJSON(r, &in, 64<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	updated, err := h.svc.UpdateMetadata(r.Context(), UserIDFromContext(r.Context()), fileID, in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, updated)
}

func (h *fileHandler) download(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	userID := UserIDFromContext(r.Context())
	file, err := h.svc.GetMetadata(r.Context(), userID, fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if file.StorageKey == "" {
		if h.meshCatalog == nil {
			writeDomainError(w, r, h.logger, domain.ErrNotFound)
			return
		}
		if err := h.meshCatalog.ProxyDownload(r.Context(), w, r, userID, file); err != nil {
			writeDomainError(w, r, h.logger, err)
		}
		return
	}
	secret := r.Header.Get("X-File-Passphrase")
	if decapKey := strings.TrimSpace(r.Header.Get("X-PQC-Decap-Key")); decapKey != "" {
		secret = decapKey
	}
	res, err := h.svc.Download(r.Context(), userID, fileID, secret)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	streamDownload(w, r, h.logger, res)
}

func (h *fileHandler) delete(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	if err := h.svc.Delete(r.Context(), UserIDFromContext(r.Context()), fileID); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
