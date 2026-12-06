package httpapi

import (
	"log/slog"
	"net/http"

	"go-share/internal/domain"
	"go-share/internal/service"
)

type pqcHandler struct {
	svc    *service.PQCService
	logger *slog.Logger
}

func (h *pqcHandler) registerKey(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "pqc_unavailable", "PQC key service is not configured", "")
		return
	}
	var in service.RegisterPQCKeyInput
	if err := decodeJSON(r, &in, 256<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	key, err := h.svc.RegisterKey(r.Context(), UserIDFromContext(r.Context()), in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusCreated, key)
}

func (h *pqcHandler) getOwnKey(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "pqc_unavailable", "PQC key service is not configured", "")
		return
	}
	key, err := h.svc.GetOwnKey(r.Context(), UserIDFromContext(r.Context()))
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, key)
}

func (h *pqcHandler) getUserPublicKey(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "pqc_unavailable", "PQC key service is not configured", "")
		return
	}
	targetID := PathParam(r, "id")
	if !domain.IsValidUUID(targetID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid user id", "id")
		return
	}
	key, err := h.svc.GetUserPublicKey(r.Context(), targetID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, key)
}

func (h *pqcHandler) getFileEnvelope(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "pqc_unavailable", "PQC key service is not configured", "")
		return
	}
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	env, err := h.svc.GetFileEnvelope(r.Context(), UserIDFromContext(r.Context()), fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, env)
}

func (h *pqcHandler) putRecipientEnvelope(w http.ResponseWriter, r *http.Request) {
	if h.svc == nil {
		writeError(w, r, http.StatusNotImplemented, "pqc_unavailable", "PQC key service is not configured", "")
		return
	}
	fileID := PathParam(r, "id")
	recipientID := PathParam(r, "recipientId")
	if !domain.IsValidUUID(fileID) || !domain.IsValidUUID(recipientID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file or recipient id", "")
		return
	}
	var in service.RecipientEnvelopeInput
	if err := decodeJSON(r, &in, 256<<10); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	env, err := h.svc.PutRecipientEnvelope(r.Context(), UserIDFromContext(r.Context()), fileID, recipientID, in)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	writeJSON(w, http.StatusOK, env)
}
