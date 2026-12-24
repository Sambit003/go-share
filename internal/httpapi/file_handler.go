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
	"time"

	"go-share/internal/audit"
	"go-share/internal/auth"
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
	tokens         *auth.TokenManager
}

func (h *fileHandler) upload(w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)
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
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		safeW := newSafeProxyResponseWriter(w, file.Name, false)
		if err := h.meshCatalog.ProxyDownload(r.Context(), safeW, r, userID, file); err != nil {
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
	if !requireSudo(w, r, h.tokens) {
		return
	}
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
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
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
		safeFullDir := sanitizeZipFolderSegments(f.FolderPath)
		relDir := safeFullDir
		if prefix != "" {
			if relDir == prefix {
				relDir = ""
			} else if strings.HasPrefix(relDir, prefix+"/") {
				relDir = strings.TrimPrefix(relDir, prefix+"/")
			} else {
				relDir = ""
			}
		}
		entryPath := uniqueSafeZipEntryPath(relDir, f.Name, f.ID, usedNames)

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

const (
	maxBatchArchiveFiles = 500
	maxDedupCheckHashes  = 500
)

// downloadSelectedArchive serves POST /api/v1/files/archive streaming an on-the-fly ZIP
// for up to 500 caller-authorized files in O(1) memory with Zip-Slip sanitization.
func (h *fileHandler) downloadSelectedArchive(w http.ResponseWriter, r *http.Request) {
	var in struct {
		FileIDs     []string `json:"file_ids"`
		ArchiveName string   `json:"archive_name,omitempty"`
	}
	if err := decodeJSON(r, &in, 128<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if len(in.FileIDs) == 0 {
		writeError(w, r, http.StatusBadRequest, "validation_error", "file_ids must not be empty", "file_ids")
		return
	}
	if len(in.FileIDs) > maxBatchArchiveFiles {
		writeError(w, r, http.StatusBadRequest, "validation_error", fmt.Sprintf("at most %d files may be archived at once", maxBatchArchiveFiles), "file_ids")
		return
	}

	userID := UserIDFromContext(r.Context())
	seen := make(map[string]struct{}, len(in.FileIDs))
	targets := make([]domain.File, 0, len(in.FileIDs))
	for _, rawID := range in.FileIDs {
		id := strings.TrimSpace(rawID)
		if !domain.IsValidUUID(id) {
			writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id in file_ids", "file_ids")
			return
		}
		if _, dup := seen[id]; dup {
			continue
		}
		seen[id] = struct{}{}
		f, err := h.svc.GetMetadata(r.Context(), userID, id)
		if err != nil {
			if errors.Is(err, domain.ErrNotFound) || errors.Is(err, domain.ErrForbidden) {
				continue
			}
			writeDomainError(w, r, h.logger, err)
			return
		}
		if f.StorageKey != "" && f.IsActive() {
			targets = append(targets, *f)
		}
	}
	if len(targets) == 0 {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}

	secret := r.Header.Get("X-File-Passphrase")
	if decapKey := strings.TrimSpace(r.Header.Get("X-PQC-Decap-Key")); decapKey != "" {
		secret = decapKey
	}

	zipName := "go-share-selected.zip"
	if clean := domain.SanitizeFilename(in.ArchiveName); clean != "" {
		if !strings.HasSuffix(strings.ToLower(clean), ".zip") {
			clean += ".zip"
		}
		zipName = clean
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": zipName})
	if disposition == "" {
		disposition = "attachment"
	}
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)

	zw := zip.NewWriter(w)
	defer zw.Close()

	usedNames := make(map[string]int, len(targets))
	for _, f := range targets {
		res, dlErr := h.svc.Download(r.Context(), userID, f.ID, secret)
		if dlErr != nil {
			continue
		}
		safeDir := sanitizeZipFolderSegments(f.FolderPath)
		entryPath := uniqueSafeZipEntryPath(safeDir, f.Name, f.ID, usedNames)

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

// dedupCheck serves POST /api/v1/files/dedup-check returning which caller-owned SHA-256 / SHA-384
// content digests already exist in the user's active vault (used by Mobile Camera Roll Backup).
func (h *fileHandler) dedupCheck(w http.ResponseWriter, r *http.Request) {
	var in struct {
		SHA256 []string `json:"sha256,omitempty"`
		SHA384 []string `json:"sha384,omitempty"`
	}
	if err := decodeJSON(r, &in, 128<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if len(in.SHA256)+len(in.SHA384) > maxDedupCheckHashes {
		writeError(w, r, http.StatusBadRequest, "validation_error", fmt.Sprintf("at most %d hashes per dedup-check request", maxDedupCheckHashes), "")
		return
	}

	userID := UserIDFromContext(r.Context())
	files, err := h.svc.ListFolderFiles(r.Context(), userID, "")
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	have256 := make(map[string]struct{}, len(files))
	have384 := make(map[string]struct{}, len(files))
	for _, f := range files {
		if f.SHA256 != "" {
			have256[strings.ToLower(f.SHA256)] = struct{}{}
		}
		if f.SHA384 != "" {
			have384[strings.ToLower(f.SHA384)] = struct{}{}
		}
	}

	existing256 := make([]string, 0)
	seen256 := make(map[string]struct{})
	for _, hHex := range in.SHA256 {
		k := strings.ToLower(strings.TrimSpace(hHex))
		if _, ok := have256[k]; ok {
			if _, dup := seen256[k]; !dup {
				seen256[k] = struct{}{}
				existing256 = append(existing256, k)
			}
		}
	}
	existing384 := make([]string, 0)
	seen384 := make(map[string]struct{})
	for _, hHex := range in.SHA384 {
		k := strings.ToLower(strings.TrimSpace(hHex))
		if _, ok := have384[k]; ok {
			if _, dup := seen384[k]; !dup {
				seen384[k] = struct{}{}
				existing384 = append(existing384, k)
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"existing_sha256": existing256,
		"existing_sha384": existing384,
	})
}

// sanitizeZipFolderSegments sanitizes a folder path for ZIP archive headers, stripping
// any traversal (".."), absolute leading slashes, backslashes, drive colons, or control chars.
func sanitizeZipFolderSegments(raw string) string {
	if clean, err := domain.SanitizeFolderPath(raw); err == nil {
		return clean
	}
	// If mesh-synced metadata contained unsafe segments (e.g. "team/../../etc"), drop unsafe segments strictly.
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	parts := strings.Split(s, "/")
	out := make([]string, 0, len(parts))
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") || strings.ContainsRune(seg, ':') {
			continue
		}
		cleanSeg := domain.SanitizeFilename(seg)
		if cleanSeg == "" || cleanSeg == "." || cleanSeg == ".." {
			continue
		}
		out = append(out, cleanSeg)
		if len(out) >= 32 {
			break
		}
	}
	return strings.Join(out, "/")
}

func uniqueSafeZipEntryPath(safeDir, rawName, fallbackID string, usedNames map[string]int) string {
	safeDir, err := domain.SanitizeFolderPath(safeDir)
	if err != nil {
		safeDir = ""
	}
	safeName := domain.SanitizeFilename(rawName)
	if safeName == "" || strings.Contains(safeName, "..") || strings.ContainsAny(safeName, "/\\:") {
		safeName = domain.SanitizeFilename(fallbackID)
	}
	if safeName == "" {
		safeName = "file.bin"
	}

	entryPath := safeName
	if safeDir != "" {
		entryPath = safeDir + "/" + safeName
	}
	if cnt := usedNames[entryPath]; cnt > 0 {
		ext := path.Ext(safeName)
		stem := strings.TrimSuffix(safeName, ext)
		alt := fmt.Sprintf("%s_%d%s", stem, cnt, ext)
		if safeDir != "" {
			entryPath = safeDir + "/" + alt
		} else {
			entryPath = alt
		}
	}
	usedNames[entryPath]++

	// Final invariant guard against Zip-Slip ("..", leading "/", or backslashes).
	cleaned := path.Clean(strings.ReplaceAll(entryPath, "\\", "/"))
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, "/") || strings.HasPrefix(cleaned, "../") || strings.Contains(cleaned, "/../") {
		return "file.bin"
	}
	return cleaned
}
