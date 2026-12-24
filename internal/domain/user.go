package domain

import (
	"errors"
	"net/mail"
	"strings"
	"time"
)

const (
	RoleAdmin  = "admin"
	RoleMember = "member"
)

// ErrRegistrationClosed indicates public account signup is disabled by registration policy.
var ErrRegistrationClosed = errors.New("registration is closed")

// User represents a registered account.
type User struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	Role         string    `json:"role"`
	PasswordHash string    `json:"-"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// IsAdmin reports whether the user holds the administrator role.
func (u User) IsAdmin() bool {
	return u.Role == RoleAdmin
}

// IsValidRole reports whether role is one of the supported user roles ("admin" or "member").
func IsValidRole(role string) bool {
	return role == RoleAdmin || role == RoleMember
}

// NormalizeRole normalizes a user role string, defaulting empty or unknown values to RoleMember.
func NormalizeRole(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case RoleAdmin:
		return RoleAdmin
	default:
		return RoleMember
	}
}

// NormalizeEmail trims whitespace and lowercases an email address.
func NormalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// ValidateEmail checks basic RFC 5322 email syntax without display names.
func ValidateEmail(email string) error {
	e := NormalizeEmail(email)
	if e == "" {
		return NewValidationError("email", "is required")
	}
	if len(e) > 254 {
		return NewValidationError("email", "must be at most 254 characters")
	}
	addr, err := mail.ParseAddress(e)
	if err != nil || addr.Address != e || !strings.Contains(e, "@") {
		return NewValidationError("email", "must be a valid email address")
	}
	parts := strings.SplitN(e, "@", 2)
	if len(parts) != 2 || parts[0] == "" || !strings.Contains(parts[1], ".") {
		return NewValidationError("email", "must be a valid email address")
	}
	return nil
}

// ValidatePassword checks minimum password strength requirements.
func ValidatePassword(password string) error {
	if len(password) < 8 {
		return NewValidationError("password", "must be at least 8 characters")
	}
	if len(password) > 128 {
		return NewValidationError("password", "must be at most 128 characters")
	}
	return nil
}
