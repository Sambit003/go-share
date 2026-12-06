package httpapi

import (
	"log/slog"
	"net/http"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/service"
)

type manifestHandler struct {
	files  *service.FileService
	shares *service.ShareService
	signer crypto.Signer
	logger *slog.Logger
	now    func() time.Time
}

// pqcKeys serves GET /.well-known/pqc-keys.json for offline JWT & file manifest verification.
func (h *manifestHandler) pqcKeys(w http.ResponseWriter, r *http.Request) {
	keys := make([]crypto.PublicKeyRecord, 0, 1)
	if h.signer != nil {
		keys = append(keys, crypto.PublicKeyRecordFromSigner(h.signer))
	}
	w.Header().Set("Cache-Control", "public, max-age=300")
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": keys,
	})
}

// fileManifest serves GET /api/v1/files/{id}/manifest for owners and authorized collaborators.
func (h *manifestHandler) fileManifest(w http.ResponseWriter, r *http.Request) {
	if h.signer == nil {
		writeError(w, r, http.StatusNotImplemented, "signing_unavailable", "PQC signing key is not configured", "")
		return
	}
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	file, err := h.files.GetMetadata(r.Context(), UserIDFromContext(r.Context()), fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	h.writeSignedManifest(w, r, file)
}

// publicLinkManifest serves GET /api/v1/s/{token}/manifest for any active public share link.
func (h *manifestHandler) publicLinkManifest(w http.ResponseWriter, r *http.Request) {
	if h.signer == nil {
		writeError(w, r, http.StatusNotImplemented, "signing_unavailable", "PQC signing key is not configured", "")
		return
	}
	token := PathParam(r, "token")
	file, err := h.shares.GetPublicLinkFile(r.Context(), token)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	h.writeSignedManifest(w, r, file)
}

func (h *manifestHandler) writeSignedManifest(w http.ResponseWriter, r *http.Request, file *domain.File) {
	nowFn := h.now
	if nowFn == nil {
		nowFn = time.Now
	}
	manifest := crypto.FileManifest{
		Version:        1,
		FileID:         file.ID,
		Name:           file.Name,
		Size:           file.Size,
		SHA256:         file.SHA256,
		SHA384:         file.SHA384,
		EncryptionMode: string(file.EncryptionMode),
		SignedAt:       nowFn().UTC().Format(time.RFC3339),
	}
	if err := crypto.SignFileManifest(h.signer, &manifest); err != nil {
		if h.logger != nil {
			h.logger.Error("failed to sign file manifest", "file_id", file.ID, "error", err)
		}
		writeError(w, r, http.StatusInternalServerError, "internal_error", "failed to sign file manifest", "")
		return
	}
	writeJSON(w, http.StatusOK, manifest)
}
