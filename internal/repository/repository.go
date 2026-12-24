package repository

import (
	"context"
	"time"

	"go-share/internal/domain"
)

// UserRepository manages persistence of user accounts.
type UserRepository interface {
	Create(ctx context.Context, user *domain.User) error
	CreateUserWithRole(ctx context.Context, user *domain.User, role string) error
	UpdateUserRole(ctx context.Context, userID, role string) error
	UpsertSynced(ctx context.Context, user *domain.User) error
	GetByID(ctx context.Context, id string) (*domain.User, error)
	GetByEmail(ctx context.Context, email string) (*domain.User, error)
	ListAll(ctx context.Context) ([]domain.User, error)
	ListUsers(ctx context.Context) ([]*domain.User, error)
	CountUsers(ctx context.Context) (int, error)
}

// FileRepository manages persistence of file metadata.
type FileRepository interface {
	Create(ctx context.Context, file *domain.File) error
	Save(ctx context.Context, file *domain.File) error
	UpsertMeshMetadata(ctx context.Context, file *domain.File) error
	GetByID(ctx context.Context, id string) (*domain.File, error)
	List(ctx context.Context, filter domain.ListFilesFilter) (domain.Page[domain.File], error)
	ListAll(ctx context.Context) ([]domain.File, error)
	UpdateMetadata(ctx context.Context, id, name, description string, updatedAt time.Time) (*domain.File, error)
	Delete(ctx context.Context, id string) error
}

// ShareRepository manages persistence of public share links and user-to-user file shares.
type ShareRepository interface {
	CreateLink(ctx context.Context, link *domain.ShareLink) error
	GetLinkByID(ctx context.Context, id string) (*domain.ShareLink, error)
	GetLinkByTokenHash(ctx context.Context, tokenHash string) (*domain.ShareLink, error)
	ListLinksByFile(ctx context.Context, fileID string) ([]domain.ShareLink, error)
	RevokeLink(ctx context.Context, id string, revokedAt time.Time) error
	ConsumeLinkDownload(ctx context.Context, id string, now time.Time) error

	UpsertFileShare(ctx context.Context, share *domain.FileShare) error
	GetFileShare(ctx context.Context, fileID, recipientID string) (*domain.FileShare, error)
	GetFileShareByID(ctx context.Context, id string) (*domain.FileShare, error)
	ListFileShares(ctx context.Context, fileID string) ([]domain.FileShare, error)
	ListSharedWithUser(ctx context.Context, recipientID string, limit, offset int) (domain.Page[domain.SharedFileView], error)
	DeleteFileShare(ctx context.Context, id string) error
}

// PQCKeyRepository manages per-user PQC identity keys and per-recipient DEK envelopes.
type PQCKeyRepository interface {
	UpsertUserKey(ctx context.Context, key *domain.UserPQCKey) error
	GetActiveUserKey(ctx context.Context, userID string) (*domain.UserPQCKey, error)
	UpsertFileEnvelope(ctx context.Context, env *domain.FileKeyEnvelope) error
	GetFileEnvelope(ctx context.Context, fileID, recipientID string) (*domain.FileKeyEnvelope, error)
	DeleteFileEnvelope(ctx context.Context, fileID, recipientID string) error
	ListFileEnvelopes(ctx context.Context, fileID string) ([]domain.FileKeyEnvelope, error)
}

// TrustedPeerRepository persists cryptographically paired Go-Share LAN mesh nodes.
type TrustedPeerRepository interface {
	Upsert(ctx context.Context, peer *domain.TrustedPeer) error
	GetByNodeID(ctx context.Context, nodeID string) (*domain.TrustedPeer, error)
	List(ctx context.Context) ([]domain.TrustedPeer, error)
	Delete(ctx context.Context, nodeID string) error
}

// MeshTransferRepository persists offline-resilient peer transfer jobs.
type MeshTransferRepository interface {
	Upsert(ctx context.Context, job *domain.MeshTransferJob) error
	GetByID(ctx context.Context, id string) (*domain.MeshTransferJob, error)
	List(ctx context.Context) ([]domain.MeshTransferJob, error)
	Delete(ctx context.Context, id string) error
}

// HealthChecker checks backing store readiness.
type HealthChecker interface {
	Ping(ctx context.Context) error
	Close() error
}
