package httpapi

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strconv"
	"time"

	"go-share/internal/domain"
	"go-share/internal/service"
)

// ErrorBody is the uniform JSON error envelope returned across all API endpoints.
type ErrorBody struct {
	Error     string `json:"error"`
	Code      string `json:"code"`
	Field     string `json:"field,omitempty"`
	RequestID string `json:"request_id,omitempty"`
}

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if data == nil {
		return
	}
	_ = json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, r *http.Request, status int, code, msg, field string) {
	writeJSON(w, status, ErrorBody{
		Error:     msg,
		Code:      code,
		Field:     field,
		RequestID: RequestIDFromContext(r.Context()),
	})
}

func writeDomainError(w http.ResponseWriter, r *http.Request, logger *slog.Logger, err error) {
	var valErr *domain.ValidationError
	if errors.As(err, &valErr) {
		writeError(w, r, http.StatusBadRequest, "validation_error", valErr.Message, valErr.Field)
		return
	}
	var maxBytesErr *http.MaxBytesError
	if errors.As(err, &maxBytesErr) {
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "request body exceeds maximum allowed size", "")
		return
	}

	switch {
	case errors.Is(err, domain.ErrValidation):
		writeError(w, r, http.StatusBadRequest, "validation_error", err.Error(), "")
	case errors.Is(err, domain.ErrInvalidCredentials):
		writeError(w, r, http.StatusUnauthorized, "invalid_credentials", "invalid email or password", "")
	case errors.Is(err, domain.ErrInvalidToken), errors.Is(err, domain.ErrUnauthorized):
		writeError(w, r, http.StatusUnauthorized, "unauthorized", "authentication required", "")
	case errors.Is(err, domain.ErrRegistrationClosed):
		writeError(w, r, http.StatusForbidden, "registration_closed", "account registration is closed", "")
	case errors.Is(err, service.ErrRateLimited):
		w.Header().Set("Retry-After", "60")
		writeError(w, r, http.StatusTooManyRequests, "rate_limited", err.Error(), "")
	case errors.Is(err, service.ErrQuickSessionExpired):
		writeError(w, r, http.StatusGone, "quick_session_expired", err.Error(), "")
	case errors.Is(err, service.ErrQuickSessionInvalid):
		writeError(w, r, http.StatusUnauthorized, "quick_pin_invalid", err.Error(), "")
	case errors.Is(err, domain.ErrForbidden):
		writeError(w, r, http.StatusForbidden, "forbidden", "you do not have permission to perform this action", "")
	case errors.Is(err, domain.ErrNotFound):
		writeError(w, r, http.StatusNotFound, "not_found", "resource not found", "")
	case errors.Is(err, domain.ErrConflict):
		writeError(w, r, http.StatusConflict, "conflict", "resource already exists", "")
	case errors.Is(err, domain.ErrExpired):
		writeError(w, r, http.StatusGone, "link_expired", "share link has expired", "")
	case errors.Is(err, domain.ErrRevoked):
		writeError(w, r, http.StatusGone, "link_revoked", "share link has been revoked", "")
	case errors.Is(err, domain.ErrDownloadLimitReached):
		writeError(w, r, http.StatusGone, "download_limit_reached", "share link download limit has been reached", "")
	case errors.Is(err, domain.ErrPassphraseRequired):
		writeError(w, r, http.StatusUnauthorized, "passphrase_required", "a password or decryption passphrase is required", "")
	case errors.Is(err, domain.ErrInvalidPassphrase):
		writeError(w, r, http.StatusUnauthorized, "invalid_passphrase", "incorrect password or decryption passphrase", "")
	case errors.Is(err, domain.ErrEncryptionDisabled):
		writeError(w, r, http.StatusBadRequest, "encryption_disabled", "server-managed encryption is not enabled; run `go-share init` or set STORAGE_MASTER_KEY to enable it", "")
	case errors.Is(err, domain.ErrTooLarge):
		writeError(w, r, http.StatusRequestEntityTooLarge, "payload_too_large", "file exceeds maximum allowed size", "")
	case errors.Is(err, domain.ErrQuotaExceeded):
		writeError(w, r, http.StatusInsufficientStorage, "quota_exceeded", "storage quota exceeded", "")
	default:
		if logger != nil {
			logger.Error("internal request error",
				"request_id", RequestIDFromContext(r.Context()),
				"method", r.Method,
				"path", r.URL.Path,
				"error", err,
			)
		}
		writeError(w, r, http.StatusInternalServerError, "internal_error", "an internal error occurred", "")
	}
}

func decodeJSON(r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20 // 1 MiB default for JSON bodies
	}
	lr := io.LimitReader(r.Body, maxBytes+1)
	dec := json.NewDecoder(lr)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		if errors.Is(err, io.EOF) {
			return domain.NewValidationError("body", "request body must not be empty")
		}
		return domain.NewValidationError("body", "invalid JSON payload")
	}
	// Ensure no trailing JSON tokens.
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return domain.NewValidationError("body", "unexpected trailing JSON data")
	}
	return nil
}

func streamDownload(w http.ResponseWriter, r *http.Request, logger *slog.Logger, res *service.DownloadResult) {
	streamWithDisposition(w, r, logger, res, "attachment")
}

func streamMediaInline(w http.ResponseWriter, r *http.Request, logger *slog.Logger, res *service.DownloadResult) {
	streamWithDisposition(w, r, logger, res, "inline")
}

func streamWithDisposition(w http.ResponseWriter, r *http.Request, logger *slog.Logger, res *service.DownloadResult, dispType string) {
	defer res.Reader.Close()

	// Clear server WriteTimeout so multi-GB downloads over slower LAN/Wi-Fi links
	// are not terminated mid-stream (client disconnects still cancel r.Context()).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})

	disposition := mime.FormatMediaType(dispType, map[string]string{"filename": res.File.Name})
	if disposition == "" {
		disposition = dispType
	}
	contentType := res.File.ContentType
	if contentType == "" {
		contentType = "application/octet-stream"
	}

	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	if res.File.SHA256 != "" {
		w.Header().Set("ETag", `"`+res.File.SHA256+`"`)
	}

	if rs, ok := res.Reader.(io.ReadSeeker); ok && res.AllowRange && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
		http.ServeContent(w, r, res.File.Name, res.File.UpdatedAt, rs)
		return
	}

	w.Header().Set("Accept-Ranges", "none")
	if res.File.Size >= 0 {
		w.Header().Set("Content-Length", strconv.FormatInt(res.File.Size, 10))
	}

	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	if _, err := io.Copy(w, res.Reader); err != nil && logger != nil {
		logger.Warn("stream download interrupted",
			"request_id", RequestIDFromContext(r.Context()),
			"file_id", res.File.ID,
			"error", err,
		)
	}
}
