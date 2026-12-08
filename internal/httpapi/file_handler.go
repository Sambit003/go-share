package httpapi

import (
	"archive/zip"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"

	"go-share/internal/audit"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/mesh"
	"go-share/internal/service"
)

type fileHandler struct {
	svc            *service.FileService
	meshCatalog    *mesh.CatalogService
	auditLog       *audit.Logger
	trustedProxies []netip.Prefix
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
		FolderPath:     r.FormValue("folder_path"),
		ContentType:    header.Header.Get("Content-Type"),
		Description:    r.FormValue("description"),
		EncryptionMode: domain.EncryptionMode(strings.ToLower(strings.TrimSpace(r.FormValue("encryption_mode")))),
		Passphrase:     passphrase,
		SyncPolicy:     domain.SyncPolicy(strings.ToLower(strings.TrimSpace(r.FormValue("sync_policy")))),
		ExpectedSize:   header.Size,
		Content:        src,
	})
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil && file != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  file.OwnerID,
			Action:   "file.upload",
			TargetID: file.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   file.Name,
		})
	}
	writeJSON(w, http.StatusCreated, file)
}

func (h *fileHandler) list(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	offset, _ := strconv.Atoi(q.Get("offset"))

	folderPrefix, err := domain.SanitizeFolderPath(q.Get("folder"))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	page, err := h.svc.List(r.Context(), domain.ListFilesFilter{
		OwnerID:      UserIDFromContext(r.Context()),
		Query:        q.Get("q"),
		FolderPrefix: folderPrefix,
		SortBy:       q.Get("sort_by"),
		Order:        q.Get("order"),
		Limit:        limit,
		Offset:       offset,
		LocalOnly:    strings.EqualFold(strings.TrimSpace(q.Get("scope")), "local"),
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
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  userID,
			Action:   "file.download",
			TargetID: fileID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   file.Name,
		})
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
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  UserIDFromContext(r.Context()),
			Action:   "file.delete",
			TargetID: fileID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
		})
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *fileHandler) moveToTrash(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	trashed, err := h.svc.MoveToTrash(r.Context(), ownerID, fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "file.trash",
			TargetID: fileID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   trashed.Name,
		})
	}
	writeJSON(w, http.StatusOK, trashed)
}

func (h *fileHandler) restoreFromTrash(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	restored, err := h.svc.RestoreFromTrash(r.Context(), ownerID, fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "file.restore",
			TargetID: fileID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   restored.Name,
		})
	}
	writeJSON(w, http.StatusOK, restored)
}

func (h *fileHandler) listTrash(w http.ResponseWriter, r *http.Request) {
	items, err := h.svc.ListTrash(r.Context(), UserIDFromContext(r.Context()))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"items":          items,
		"total":          len(items),
		"retention_days": int(domain.TrashRetention.Hours() / 24),
	})
}

func (h *fileHandler) emptyTrash(w http.ResponseWriter, r *http.Request) {
	ownerID := UserIDFromContext(r.Context())
	removed, err := h.svc.EmptyTrash(r.Context(), ownerID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "file.trash_empty",
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("purged=%d", removed),
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"purged": removed})
}

func (h *fileHandler) listVersions(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	versions, err := h.svc.ListVersions(r.Context(), UserIDFromContext(r.Context()), fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": versions, "total": len(versions)})
}

func (h *fileHandler) downloadVersion(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	versionID := PathParam(r, "versionId")
	if !domain.IsValidUUID(fileID) || !domain.IsValidUUID(versionID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file or version id", "")
		return
	}
	secret := r.Header.Get("X-File-Passphrase")
	if decapKey := strings.TrimSpace(r.Header.Get("X-PQC-Decap-Key")); decapKey != "" {
		secret = decapKey
	}
	res, err := h.svc.DownloadVersion(r.Context(), UserIDFromContext(r.Context()), fileID, versionID, secret)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	streamDownload(w, r, h.logger, res)
}

func (h *fileHandler) restoreVersion(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	versionID := PathParam(r, "versionId")
	if !domain.IsValidUUID(fileID) || !domain.IsValidUUID(versionID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file or version id", "")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	restored, err := h.svc.RestoreVersion(r.Context(), ownerID, fileID, versionID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "file.version_restore",
			TargetID: restored.ID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   fmt.Sprintf("%s -> v%d", restored.Name, restored.Version),
		})
	}
	writeJSON(w, http.StatusOK, restored)
}

func (h *fileHandler) storageSummary(w http.ResponseWriter, r *http.Request) {
	summary, err := h.svc.StorageSummary(r.Context(), UserIDFromContext(r.Context()))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, summary)
}

func (h *fileHandler) evictLocalCopy(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	ownerID := UserIDFromContext(r.Context())
	updated, err := h.svc.EvictLocalCopy(r.Context(), ownerID, fileID)
	if err != nil {
		if errors.Is(err, service.ErrCannotEvictOnlyCopy) {
			writeError(w, r, http.StatusConflict, "cannot_evict_only_copy", err.Error(), "")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "file.evict_local",
			TargetID: fileID,
			RemoteIP: lan.ClientIPString(r, h.trustedProxies),
			Detail:   updated.Name,
		})
	}
	writeJSON(w, http.StatusOK, updated)
}

// downloadFolderArchive serves GET /api/v1/folders/archive?prefix=<folder> by streaming
// decrypted files directly into an on-the-fly archive/zip HTTP response in O(1) memory.
func (h *fileHandler) downloadFolderArchive(w http.ResponseWriter, r *http.Request) {
	prefixRaw := r.URL.Query().Get("prefix")
	prefix, err := domain.SanitizeFolderPath(prefixRaw)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	userID := UserIDFromContext(r.Context())
	files, err := h.svc.ListFolderFiles(r.Context(), userID, prefix)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if len(files) == 0 {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}

	secret := r.Header.Get("X-File-Passphrase")
	if decapKey := strings.TrimSpace(r.Header.Get("X-PQC-Decap-Key")); decapKey != "" {
		secret = decapKey
	}

	zipName := "go-share-archive.zip"
	if prefix != "" {
		base := domain.SanitizeFilename(path.Base(prefix))
		if base != "" {
			zipName = base + ".zip"
		}
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": zipName})
	if disposition == "" {
		disposition = "attachment"
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)

	zw := zip.NewWriter(w)
	defer zw.Close()

	usedNames := make(map[string]int, len(files))
	for _, f := range files {
		res, dlErr := h.svc.Download(r.Context(), userID, f.ID, secret)
		if dlErr != nil {
			// Skip files requiring a different secret (e.g. passphrase-protected inside mixed folder).
			continue
		}
		relDir := f.FolderPath
		if prefix != "" {
			if relDir == prefix {
				relDir = ""
			} else if strings.HasPrefix(relDir, prefix+"/") {
				relDir = strings.TrimPrefix(relDir, prefix+"/")
			}
		}
		entryPath := f.Name
		if relDir != "" {
			entryPath = relDir + "/" + f.Name
		}
		if cnt := usedNames[entryPath]; cnt > 0 {
			ext := path.Ext(f.Name)
			stem := strings.TrimSuffix(f.Name, ext)
			alt := fmt.Sprintf("%s_%d%s", stem, cnt, ext)
			if relDir != "" {
				entryPath = relDir + "/" + alt
			} else {
				entryPath = alt
			}
		}
		usedNames[entryPath]++

		hdr := &zip.FileHeader{
			Name:     entryPath,
			Method:   zip.Deflate,
			Modified: f.UpdatedAt.UTC(),
		}
		entryW, err := zw.CreateHeader(hdr)
		if err != nil {
			_ = res.Reader.Close()
			return
		}
		_, copyErr := io.Copy(entryW, res.Reader)
		_ = res.Reader.Close()
		if copyErr != nil {
			return
		}
	}
}
