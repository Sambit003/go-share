package domain

import (
	"errors"
	"fmt"
)

var (
	ErrNotFound             = errors.New("resource not found")
	ErrConflict             = errors.New("resource conflict")
	ErrUnauthorized         = errors.New("unauthorized")
	ErrForbidden            = errors.New("forbidden")
	ErrValidation           = errors.New("validation failed")
	ErrInvalidCredentials   = errors.New("invalid email or password")
	ErrInvalidToken         = errors.New("invalid or expired token")
	ErrExpired              = errors.New("resource has expired")
	ErrDownloadLimitReached = errors.New("download limit reached")
	ErrRevoked              = errors.New("resource has been revoked")
	ErrPassphraseRequired   = errors.New("passphrase required")
	ErrInvalidPassphrase    = errors.New("invalid passphrase")
	ErrEncryptionDisabled   = errors.New("server-managed encryption is not configured")
	ErrTooLarge             = errors.New("payload too large")
	ErrQuotaExceeded        = errors.New("storage quota exceeded")
)

// ValidationError carries structured validation failure details while matching ErrValidation via errors.Is.
type ValidationError struct {
	Field   string
	Message string
}

func (e *ValidationError) Error() string {
	if e.Field == "" {
		return e.Message
	}
	return fmt.Sprintf("%s: %s", e.Field, e.Message)
}

func (e *ValidationError) Unwrap() error {
	return ErrValidation
}

func NewValidationError(field, message string) error {
	return &ValidationError{Field: field, Message: message}
}
