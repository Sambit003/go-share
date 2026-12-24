package httpapi

import (
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/lan"
	"go-share/internal/service"
)

const (
	quickCookieName  = "goshare_quick"
	headerQuickToken = "X-GoShare-Quick-Token"
)

type quickStagedFileDTO struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SizeBytes int64  `json:"size_bytes"`
	MimeType  string `json:"mime_type,omitempty"`
}

type quickHandler struct {
	quickSvc       *service.QuickSessionService
	authSvc        *service.AuthService
	fileSvc        *service.FileService
	broker         *events.Broker
	auditLog       *audit.Logger
	maxUploadBytes int64
	trustedProxies []netip.Prefix
	nodeName       string
	logger         *slog.Logger
}

func toQuickStagedDTOs(files []service.StagedQuickFile) []quickStagedFileDTO {
	out := make([]quickStagedFileDTO, 0, len(files))
	for _, f := range files {
		out = append(out, quickStagedFileDTO{
			ID:        f.ID,
			Name:      f.Name,
			Size:      f.Size,
			SizeBytes: f.Size,
			MimeType:  f.MimeType,
		})
	}
	return out
}

func (h *quickHandler) extractAndValidateToken(r *http.Request) (string, bool) {
	if h.quickSvc == nil {
		return "", false
	}
	tok := strings.TrimSpace(r.Header.Get(headerQuickToken))
	if tok == "" {
		if hdr := strings.TrimSpace(r.Header.Get("Authorization")); hdr != "" {
			parts := strings.SplitN(hdr, " ", 2)
			if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") &&
				strings.HasPrefix(strings.TrimSpace(parts[1]), service.QuickTokenPrefix) {
				tok = strings.TrimSpace(parts[1])
			}
		}
	}
	if tok == "" {
		if c, err := r.Cookie(quickCookieName); err == nil {
			tok = strings.TrimSpace(c.Value)
		}
	}
	if tok == "" || !h.quickSvc.ValidateToken(tok) {
		return "", false
	}
	return tok, true
}

// info serves GET /api/v1/quick/info?s=<nonce> (unauthenticated) returning public quick session metadata.
func (h *quickHandler) info(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.quickSvc == nil || h.quickSvc.IsExpired() {
		writeJSON(w, http.StatusOK, map[string]any{
			"active":       false,
			"host_name":    h.nodeName,
			"staged_files": []quickStagedFileDTO{},
		})
		return
	}
	sessInfo := h.quickSvc.Info()
	nonceParam := strings.TrimSpace(r.URL.Query().Get("s"))
	if nonceParam != "" && subtle.ConstantTimeCompare([]byte(nonceParam), []byte(sessInfo.Nonce)) != 1 {
		writeJSON(w, http.StatusOK, map[string]any{
			"active":       false,
			"host_name":    h.nodeName,
			"staged_files": []quickStagedFileDTO{},
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"active":            true,
		"host_name":         h.nodeName,
		"verification_code": sessInfo.VerificationCode,
		"expires_at":        sessInfo.ExpiresAt,
		"staged_files":      toQuickStagedDTOs(sessInfo.StagedFiles),
	})
}

// verify serves POST /api/v1/quick/verify (unauthenticated, 5/min/IP rate-limited) validating the
// quick session nonce and 6-digit TOFU PIN, setting the HttpOnly goshare_quick cookie and returning
// a scoped quick session token valid ONLY for /api/v1/quick/upload and /api/v1/quick/files/{id}.
func (h *quickHandler) verify(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if h.quickSvc == nil {
		writeError(w, r, http.StatusNotFound, "quick_mode_disabled", "quick drop mode is not enabled on this server", "")
		return
	}
	var in struct {
		Nonce string `json:"nonce"`
		PIN   string `json:"pin"`
	}
	if err := decodeJSON(r, &in, 16<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	clientIP := lan.ClientIPString(r, h.trustedProxies)
	tok, err := h.quickSvc.VerifyPIN(clientIP, in.Nonce, in.PIN)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}

	exp := h.quickSvc.ExpiresAt()
	maxAge := int(time.Until(exp).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}
	http.SetCookie(w, &http.Cookie{
		Name:     quickCookieName,
		Value:    tok,
		Path:     "/api/v1/quick",
		Expires:  exp,
		MaxAge:   maxAge,
		HttpOnly: true,
		Secure:   isRequestHTTPS(r, h.trustedProxies),
		SameSite: http.SameSiteStrictMode,
	})
	if h.auditLog != nil {
		_, _ = h.auditLog.Record(audit.RecordInput{
			Action:   "quick.verify",
			RemoteIP: clientIP,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"token":        tok,
		"expires_at":   exp,
		"staged_files": toQuickStagedDTOs(h.quickSvc.StagedFiles()),
	})
}

// upload serves POST /api/v1/quick/upload authorized strictly by a scoped quick token.
// Streams into the admin's "/Quick Drop" folder if an admin exists, or into the 0-user
// encrypted quick-inbox until adopted on first admin signup.
func (h *quickHandler) upload(w http.ResponseWriter, r *http.Request) {
	if h.quickSvc == nil {
		writeError(w, r, http.StatusNotFound, "quick_mode_disabled", "quick drop mode is not enabled on this server", "")
		return
	}
	if _, ok := h.extractAndValidateToken(r); !ok {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "valid quick session token required", "")
		return
	}

	const multipartFrameOverhead int64 = 64 << 10
	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})
	r.Body = wrapUploadBodyWithIdleDeadline(w, r.Body, uploadIdleReadTimeout)
	if h.maxUploadBytes > 0 {
		r.Body = http.MaxBytesReader(w, r.Body, h.maxUploadBytes+multipartFrameOverhead)
	}

	mr, err := r.MultipartReader()
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			writeDomainError(w, r, h.logger, err)
			return
		}
		writeError(w, r, http.StatusBadRequest, "invalid_multipart", "failed to parse multipart/form-data upload", "file")
		return
	}

	clientIP := lan.ClientIPString(r, h.trustedProxies)
	adminID := h.resolveTargetAdminID(r)

	const maxSkippedParts = 32
	skipped := 0
	for {
		part, pErr := mr.NextPart()
		if errors.Is(pErr, io.EOF) {
			break
		}
		if pErr != nil {
			var maxErr *http.MaxBytesError
			if errors.As(pErr, &maxErr) {
				writeDomainError(w, r, h.logger, pErr)
				return
			}
			writeError(w, r, http.StatusBadRequest, "invalid_multipart", "failed to parse multipart/form-data upload", "file")
			return
		}
		if part.FormName() != "file" {
			_ = part.Close()
			skipped++
			if skipped > maxSkippedParts {
				writeError(w, r, http.StatusBadRequest, "invalid_multipart", "too many non-file multipart parts", "file")
				return
			}
			continue
		}

		fileName := part.FileName()
		ct := part.Header.Get("Content-Type")

		if adminID != "" && h.fileSvc != nil {
			mode := domain.EncryptionNone
			if h.fileSvc.Envelope() != nil && h.fileSvc.Envelope().HasMasterKey() {
				mode = domain.EncryptionManaged
			}
			file, uErr := h.fileSvc.Upload(r.Context(), service.UploadInput{
				OwnerID:        adminID,
				FileName:       fileName,
				FolderPath:     service.QuickDropDefaultFolder,
				ContentType:    ct,
				Description:    "Uploaded via Zero-CA Quick Drop",
				EncryptionMode: mode,
				Content:        part,
			})
			_ = part.Close()
			if uErr != nil {
				writeDomainError(w, r, h.logger, uErr)
				return
			}
			if h.auditLog != nil {
				_, _ = h.auditLog.Record(audit.RecordInput{
					ActorID:  adminID,
					Action:   "quick.upload",
					TargetID: file.ID,
					RemoteIP: clientIP,
					Detail:   file.Name,
				})
			}
			if h.broker != nil {
				h.broker.Publish(events.Event{
					Type:   events.TypeDropReceived,
					UserID: adminID,
					Data: map[string]any{
						"file_id":     file.ID,
						"name":        file.Name,
						"file_name":   file.Name,
						"filename":    file.Name,
						"size":        file.Size,
						"size_bytes":  file.Size,
						"folder_path": file.FolderPath,
						"quick_mode":  true,
					},
				})
			}
			writeJSON(w, http.StatusCreated, map[string]any{
				"id":          file.ID,
				"name":        file.Name,
				"size":        file.Size,
				"size_bytes":  file.Size,
				"folder_path": file.FolderPath,
				"inbox":       false,
				"created_at":  file.CreatedAt,
			})
			return
		}

		item, sErr := h.quickSvc.StoreQuickInboxFile(r.Context(), fileName, ct, part)
		_ = part.Close()
		if sErr != nil {
			writeDomainError(w, r, h.logger, sErr)
			return
		}
		if h.auditLog != nil {
			_, _ = h.auditLog.Record(audit.RecordInput{
				Action:   "quick.inbox_upload",
				TargetID: item.ID,
				RemoteIP: clientIP,
				Detail:   item.Name,
			})
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"id":          item.ID,
			"name":        item.Name,
			"size":        item.Size,
			"size_bytes":  item.Size,
			"folder_path": service.QuickDropDefaultFolder,
			"inbox":       true,
			"created_at":  item.CreatedAt,
		})
		return
	}

	writeError(w, r, http.StatusBadRequest, "validation_error", "missing file field in multipart form", "file")
}

// downloadStagedFile serves GET /api/v1/quick/files/{id} authorized strictly by a scoped quick token.
func (h *quickHandler) downloadStagedFile(w http.ResponseWriter, r *http.Request) {
	if h.quickSvc == nil {
		writeError(w, r, http.StatusNotFound, "quick_mode_disabled", "quick drop mode is not enabled on this server", "")
		return
	}
	if _, ok := h.extractAndValidateToken(r); !ok {
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "valid quick session token required", "")
		return
	}
	id := strings.TrimSpace(PathParam(r, "id"))
	staged, ok := h.quickSvc.GetStagedFile(id)
	if !ok {
		writeError(w, r, http.StatusNotFound, "not_found", "staged file not found", "id")
		return
	}

	f, err := os.Open(staged.Path)
	if err != nil {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.IsDir() {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}

	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	disp := mime.FormatMediaType("attachment", map[string]string{"filename": staged.Name})
	if disp == "" {
		disp = "attachment"
	}
	ct := staged.MimeType
	if ct == "" {
		ct = "application/octet-stream"
	}
	w.Header().Set("Content-Disposition", disp)
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	http.ServeContent(w, r, staged.Name, fi.ModTime(), f)
}

func (h *quickHandler) resolveTargetAdminID(r *http.Request) string {
	if h.authSvc == nil {
		return ""
	}
	users, err := h.authSvc.ListUsers(r.Context())
	if err != nil || len(users) == 0 {
		return ""
	}
	for _, u := range users {
		if u != nil && domain.NormalizeRole(u.Role) == domain.RoleAdmin {
			return u.ID
		}
	}
	return users[0].ID
}
