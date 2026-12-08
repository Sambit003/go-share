package domain

import (
	"path/filepath"
	"strings"
	"time"
)

// EncryptionMode describes how a stored file's contents are protected at rest.
type EncryptionMode string

const (
	EncryptionNone       EncryptionMode = "none"
	EncryptionManaged    EncryptionMode = "managed"
	EncryptionPassphrase EncryptionMode = "passphrase"
	EncryptionPQC        EncryptionMode = "pqc"
)

func (m EncryptionMode) IsValid() bool {
	switch m {
	case EncryptionNone, EncryptionManaged, EncryptionPassphrase, EncryptionPQC:
		return true
	default:
		return false
	}
}

// SyncPolicy governs whether a file stays on its origin node (fetched on demand)
// or replicates automatically across paired LAN nodes.
type SyncPolicy string

const (
	SyncPolicyLocal     SyncPolicy = "local"
	SyncPolicyReplicate SyncPolicy = "replicate"
)

func (p SyncPolicy) IsValid() bool {
	return p == "" || p == SyncPolicyLocal || p == SyncPolicyReplicate
}

// TrashRetention is the soft-delete retention window before automatic permanent purge.
const TrashRetention = 7 * 24 * time.Hour

// File represents stored file metadata. Internal storage paths and wrapped keys are never serialized to JSON.
type File struct {
	ID             string         `json:"id"`
	OwnerID        string         `json:"owner_id"`
	Name           string         `json:"name"`
	FolderPath     string         `json:"folder_path,omitempty"`
	ContentType    string         `json:"content_type"`
	Size           int64          `json:"size"`
	SHA256         string         `json:"sha256"`
	SHA384         string         `json:"sha384,omitempty"`
	Description    string         `json:"description"`
	StorageKey     string         `json:"-"`
	EncryptionMode EncryptionMode `json:"encryption_mode"`
	WrappedDEK     []byte         `json:"-"`
	OriginNodeID   string         `json:"origin_node_id,omitempty"`
	Replicas       []string       `json:"replicas,omitempty"`
	SyncPolicy     SyncPolicy     `json:"sync_policy,omitempty"`
	Version        int            `json:"version,omitempty"`
	ParentFileID   string         `json:"parent_file_id,omitempty"`
	DeletedAt      *time.Time     `json:"deleted_at,omitempty"`
	CreatedAt      time.Time      `json:"created_at"`
	UpdatedAt      time.Time      `json:"updated_at"`
}

// IsActive reports whether the file is neither soft-deleted in Trash nor an archived older version.
func (f *File) IsActive() bool {
	return f.DeletedAt == nil && f.ParentFileID == ""
}

// MergeReplicas returns the deduplicated union of two replica node-ID slices.
func MergeReplicas(a, b []string) []string {
	seen := make(map[string]struct{}, len(a)+len(b))
	out := make([]string, 0, len(a)+len(b))
	for _, list := range [][]string{a, b} {
		for _, id := range list {
			id = strings.TrimSpace(id)
			if id == "" {
				continue
			}
			if _, ok := seen[id]; !ok {
				seen[id] = struct{}{}
				out = append(out, id)
			}
		}
	}
	return out
}

// IsEncrypted reports whether the file contents are encrypted at rest.
func (f *File) IsEncrypted() bool {
	return f.EncryptionMode != "" && f.EncryptionMode != EncryptionNone
}

// SanitizeFilename strips directory components and unsafe control characters from a filename.
func SanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\\", "/")
	name = filepath.Base(strings.TrimSpace(name))
	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	cleaned := strings.TrimSpace(b.String())
	if cleaned == "" || cleaned == "." || cleaned == ".." || cleaned == "/" {
		return ""
	}
	if len(cleaned) > 255 {
		cleaned = cleaned[:255]
	}
	return cleaned
}

// SanitizeFolderPath normalizes a POSIX-style relative folder path (e.g. "projects/go-share/docs"),
// rejecting path traversal ("..", "."), control characters, drive prefixes, and excessive depth.
// Empty or "/" input returns ("", nil) representing the root folder.
func SanitizeFolderPath(raw string) (string, error) {
	s := strings.TrimSpace(strings.ReplaceAll(raw, "\\", "/"))
	s = strings.Trim(s, "/")
	if s == "" {
		return "", nil
	}
	if len(s) > 512 {
		return "", NewValidationError("folder_path", "folder path exceeds 512 characters")
	}
	parts := strings.Split(s, "/")
	if len(parts) > 32 {
		return "", NewValidationError("folder_path", "folder path exceeds maximum depth of 32")
	}
	clean := make([]string, 0, len(parts))
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" {
			continue
		}
		if seg == "." || seg == ".." || strings.Contains(seg, "..") || strings.ContainsRune(seg, ':') {
			return "", NewValidationError("folder_path", "folder path must not contain traversal segments or drive letters")
		}
		for _, r := range seg {
			if r < 0x20 || r == 0x7f || r == 0 {
				return "", NewValidationError("folder_path", "folder path contains invalid control characters")
			}
		}
		if len(seg) > 128 {
			return "", NewValidationError("folder_path", "folder segment exceeds 128 characters")
		}
		clean = append(clean, seg)
	}
	return strings.Join(clean, "/"), nil
}

// MatchesFolderPrefix reports whether fileFolder resides inside prefix (exact match or descendant).
func MatchesFolderPrefix(fileFolder, prefix string) bool {
	if prefix == "" {
		return true
	}
	return fileFolder == prefix || strings.HasPrefix(fileFolder, prefix+"/")
}

// ListFilesFilter controls listing, searching, sorting, and pagination of files.
type ListFilesFilter struct {
	OwnerID      string
	Query        string
	FolderPrefix string
	SortBy       string // "created_at", "name", "size"
	Order        string // "asc", "desc"
	Limit        int
	Offset       int
	LocalOnly    bool
}

// Normalize clamps pagination and sort fields to safe defaults.
func (f *ListFilesFilter) Normalize() {
	if f.Limit <= 0 {
		f.Limit = 20
	}
	if f.Limit > 100 {
		f.Limit = 100
	}
	if f.Offset < 0 {
		f.Offset = 0
	}
	switch f.SortBy {
	case "name", "size", "created_at":
	default:
		f.SortBy = "created_at"
	}
	if strings.ToLower(f.Order) == "asc" {
		f.Order = "asc"
	} else {
		f.Order = "desc"
	}
	f.Query = strings.TrimSpace(f.Query)
}

// Page is a generic paginated list envelope.
type Page[T any] struct {
	Items  []T `json:"items"`
	Total  int `json:"total"`
	Limit  int `json:"limit"`
	Offset int `json:"offset"`
}
