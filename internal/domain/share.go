package domain

import "time"

// ShareRole defines what a collaborator can do on a shared file.
type ShareRole string

const (
	ShareRoleViewer ShareRole = "viewer"
	ShareRoleEditor ShareRole = "editor"
)

func (r ShareRole) IsValid() bool {
	return r == ShareRoleViewer || r == ShareRoleEditor
}

// ShareLink represents a public (optionally expiring, download-capped, password-protected) link to a file.
type ShareLink struct {
	ID             string     `json:"id"`
	FileID         string     `json:"file_id"`
	CreatedBy      string     `json:"created_by"`
	TokenHash      string     `json:"-"`
	EncryptedToken string     `json:"-"`
	Token          string     `json:"token,omitempty"`
	PasswordHash   string     `json:"-"`
	HasPassword    bool       `json:"has_password"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	MaxDownloads   *int       `json:"max_downloads,omitempty"`
	DownloadCount  int        `json:"download_count"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

// ValidateActive returns a domain error if the link is revoked, expired, or exhausted.
func (l *ShareLink) ValidateActive(now time.Time) error {
	if l.RevokedAt != nil {
		return ErrRevoked
	}
	if l.ExpiresAt != nil && !now.Before(*l.ExpiresAt) {
		return ErrExpired
	}
	if l.MaxDownloads != nil && l.DownloadCount >= *l.MaxDownloads {
		return ErrDownloadLimitReached
	}
	return nil
}

// FileShare represents a direct user-to-user permission grant on a file.
type FileShare struct {
	ID             string    `json:"id"`
	FileID         string    `json:"file_id"`
	OwnerID        string    `json:"owner_id"`
	RecipientID    string    `json:"recipient_id"`
	RecipientEmail string    `json:"recipient_email"`
	Role           ShareRole `json:"role"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

// SharedFileView combines file metadata with the share permission granted to the requesting user.
type SharedFileView struct {
	File     File      `json:"file"`
	ShareID  string    `json:"share_id"`
	Role     ShareRole `json:"role"`
	SharedAt time.Time `json:"shared_at"`
}
