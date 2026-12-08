package service

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"go-share/internal/domain"
)

// ErrCannotEvictOnlyCopy is returned when trying to evict a local file blob that has no replica on another node.
var ErrCannotEvictOnlyCopy = errors.New("cannot evict local copy: file is not replicated on any other paired node")

// StorageSummary reports local storage footprint, configured quotas, Trash/Version usage, and reclaimable space.
type StorageSummary struct {
	UserUsedBytes    int64 `json:"user_used_bytes"`
	UserQuotaBytes   int64 `json:"user_quota_bytes"`
	NodeUsedBytes    int64 `json:"node_used_bytes"`
	NodeQuotaBytes   int64 `json:"node_quota_bytes"`
	LocalFiles       int   `json:"local_files"`
	RemoteOnlyFiles  int   `json:"remote_only_files"`
	TrashFiles       int   `json:"trash_files"`
	TrashBytes       int64 `json:"trash_bytes"`
	VersionFiles     int   `json:"version_files"`
	VersionBytes     int64 `json:"version_bytes"`
	ReclaimableFiles int   `json:"reclaimable_files"`
	ReclaimableBytes int64 `json:"reclaimable_bytes"`
}

// StorageSummary computes local disk usage, configured quotas, and safely reclaimable replicated bytes for ownerID.
func (s *FileService) StorageSummary(ctx context.Context, ownerID string) (StorageSummary, error) {
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return StorageSummary{}, err
	}

	s.quotaMu.Lock()
	userQuota := s.userQuotaBytes
	nodeQuota := s.maxTotalBytes
	s.quotaMu.Unlock()

	sum := StorageSummary{
		UserQuotaBytes: userQuota,
		NodeQuotaBytes: nodeQuota,
	}

	selfID := strings.TrimSpace(s.localNodeID)
	for _, f := range all {
		if f.StorageKey != "" {
			sum.NodeUsedBytes += f.Size
		}
		if f.OwnerID != ownerID {
			continue
		}
		if f.StorageKey != "" {
			sum.UserUsedBytes += f.Size
		}
		switch {
		case f.DeletedAt != nil:
			if f.ParentFileID == "" {
				sum.TrashFiles++
			}
			if f.StorageKey != "" {
				sum.TrashBytes += f.Size
			}
		case f.ParentFileID != "":
			sum.VersionFiles++
			if f.StorageKey != "" {
				sum.VersionBytes += f.Size
			}
		default:
			if f.StorageKey != "" {
				sum.LocalFiles++
				if hasRemoteReplica(f.Replicas, selfID) {
					sum.ReclaimableFiles++
					sum.ReclaimableBytes += f.Size
				}
			} else {
				sum.RemoteOnlyFiles++
			}
		}
	}
	return sum, nil
}

// EvictLocalCopy deletes ONLY the local encrypted blob for a file that is already safely replicated
// on at least one other paired node, freeing local disk while keeping transparent mesh proxy downloads.
func (s *FileService) EvictLocalCopy(ctx context.Context, ownerID, fileID string) (*domain.File, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	if !file.IsActive() {
		return nil, domain.ErrNotFound
	}
	if file.StorageKey == "" {
		return file, nil
	}
	selfID := strings.TrimSpace(s.localNodeID)
	if !hasRemoteReplica(file.Replicas, selfID) {
		return nil, ErrCannotEvictOnlyCopy
	}

	oldStorageKey := file.StorageKey
	remaining := make([]string, 0, len(file.Replicas))
	for _, id := range file.Replicas {
		if selfID != "" && strings.EqualFold(strings.TrimSpace(id), selfID) {
			continue
		}
		remaining = append(remaining, id)
	}

	file.StorageKey = ""
	file.WrappedDEK = nil
	file.Replicas = remaining
	file.SyncPolicy = domain.SyncPolicyLocal
	file.UpdatedAt = s.now().UTC()

	if err := s.files.Save(ctx, file); err != nil {
		return nil, err
	}
	if err := s.storage.Delete(ctx, oldStorageKey); err != nil {
		return nil, fmt.Errorf("delete evicted local blob: %w", err)
	}
	if s.onFileChange != nil {
		s.onFileChange(*file)
	}
	return file, nil
}

func hasRemoteReplica(replicas []string, selfNodeID string) bool {
	for _, r := range replicas {
		r = strings.TrimSpace(r)
		if r == "" {
			continue
		}
		if selfNodeID == "" || !strings.EqualFold(r, selfNodeID) {
			return true
		}
	}
	return false
}
