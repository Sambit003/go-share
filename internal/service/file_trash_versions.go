package service

import (
	"context"
	"fmt"
	"sort"
	"strings"

	"go-share/internal/domain"
)

// archivePreviousVersions links any existing active file with the same owner, folder, and filename
// as an archived older version of newFile, bumping newFile.Version automatically.
func (s *FileService) archivePreviousVersions(ctx context.Context, newFile *domain.File) {
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return
	}
	var priorActive *domain.File
	for i := range all {
		f := &all[i]
		if f.ID == newFile.ID || f.OwnerID != newFile.OwnerID || !f.IsActive() {
			continue
		}
		if f.FolderPath == newFile.FolderPath && strings.EqualFold(f.Name, newFile.Name) {
			cp := *f
			priorActive = &cp
			break
		}
	}
	if priorActive == nil {
		if newFile.Version <= 0 {
			newFile.Version = 1
			_ = s.files.Save(ctx, newFile)
		}
		return
	}

	maxVer := priorActive.Version
	if maxVer <= 0 {
		maxVer = 1
	}
	// Re-parent any older versions that were previously attached to priorActive so the chain stays flat.
	for i := range all {
		f := all[i]
		if f.ParentFileID == priorActive.ID && f.OwnerID == newFile.OwnerID {
			if f.Version > maxVer {
				maxVer = f.Version
			}
			f.ParentFileID = newFile.ID
			_ = s.files.Save(ctx, &f)
		}
	}

	if priorActive.Version <= 0 {
		priorActive.Version = 1
	}
	priorActive.ParentFileID = newFile.ID
	_ = s.files.Save(ctx, priorActive)

	newFile.Version = maxVer + 1
	_ = s.files.Save(ctx, newFile)
}

// MoveToTrash soft-deletes a file (7-day retention) while keeping its encrypted blob intact for 1-click Undo.
func (s *FileService) MoveToTrash(ctx context.Context, ownerID, fileID string) (*domain.File, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	if file.ParentFileID != "" {
		return nil, domain.ErrNotFound
	}
	if file.DeletedAt != nil {
		return file, nil
	}
	now := s.now().UTC()
	file.DeletedAt = &now
	file.UpdatedAt = now
	if err := s.files.Save(ctx, file); err != nil {
		return nil, err
	}
	return file, nil
}

// RestoreFromTrash recovers a soft-deleted file back into the active file listing.
func (s *FileService) RestoreFromTrash(ctx context.Context, ownerID, fileID string) (*domain.File, error) {
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	if file.DeletedAt == nil {
		return file, nil
	}
	now := s.now().UTC()
	file.DeletedAt = nil
	file.UpdatedAt = now
	if err := s.files.Save(ctx, file); err != nil {
		return nil, err
	}
	if s.onFileChange != nil {
		s.onFileChange(*file)
	}
	return file, nil
}

// ListTrash returns all soft-deleted files owned by ownerID (auto-purging expired >7d entries first).
func (s *FileService) ListTrash(ctx context.Context, ownerID string) ([]domain.File, error) {
	s.PurgeExpiredTrash(ctx)
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.File, 0)
	for _, f := range all {
		if f.OwnerID == ownerID && f.DeletedAt != nil && f.ParentFileID == "" {
			out = append(out, f)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].DeletedAt.After(*out[j].DeletedAt)
	})
	return out, nil
}

// EmptyTrash permanently deletes all soft-deleted files (and their archived versions) owned by ownerID.
func (s *FileService) EmptyTrash(ctx context.Context, ownerID string) (int, error) {
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, f := range all {
		if f.OwnerID == ownerID && f.DeletedAt != nil && f.ParentFileID == "" {
			if err := s.Delete(ctx, ownerID, f.ID); err == nil {
				removed++
			}
		}
	}
	return removed, nil
}

// PurgeExpiredTrash permanently deletes any trashed files older than domain.TrashRetention (7 days).
func (s *FileService) PurgeExpiredTrash(ctx context.Context) int {
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return 0
	}
	cutoff := s.now().UTC().Add(-domain.TrashRetention)
	purged := 0
	for _, f := range all {
		if f.DeletedAt != nil && f.ParentFileID == "" && f.DeletedAt.Before(cutoff) {
			if err := s.Delete(ctx, f.OwnerID, f.ID); err == nil {
				purged++
			}
		}
	}
	return purged
}

// ListVersions returns the active file and all archived previous versions sorted newest-first.
func (s *FileService) ListVersions(ctx context.Context, userID, fileID string) ([]domain.File, error) {
	current, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if current.DeletedAt != nil || current.ParentFileID != "" {
		return nil, domain.ErrNotFound
	}
	if err := s.authorizeRead(ctx, userID, current); err != nil {
		return nil, err
	}

	all, err := s.files.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	if current.Version <= 0 {
		current.Version = 1
	}
	versions := []domain.File{*current}
	for _, f := range all {
		if f.ParentFileID == current.ID && f.OwnerID == current.OwnerID {
			if f.Version <= 0 {
				f.Version = 1
			}
			versions = append(versions, f)
		}
	}
	sort.Slice(versions, func(i, j int) bool {
		if versions[i].Version != versions[j].Version {
			return versions[i].Version > versions[j].Version
		}
		return versions[i].CreatedAt.After(versions[j].CreatedAt)
	})
	return versions, nil
}

// DownloadVersion streams a specific archived (or current) version of a file.
func (s *FileService) DownloadVersion(ctx context.Context, userID, fileID, versionID, secret string) (*DownloadResult, error) {
	current, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if current.DeletedAt != nil || current.ParentFileID != "" {
		return nil, domain.ErrNotFound
	}
	if err := s.authorizeRead(ctx, userID, current); err != nil {
		return nil, err
	}
	if versionID == current.ID {
		return s.openFileStream(ctx, current, userID, secret)
	}
	ver, err := s.files.GetByID(ctx, versionID)
	if err != nil {
		return nil, err
	}
	if ver.ParentFileID != current.ID || ver.OwnerID != current.OwnerID {
		return nil, domain.ErrNotFound
	}
	return s.openFileStream(ctx, ver, userID, secret)
}

// RestoreVersion promotes an archived older version to become the active head file while
// preserving the previous head as a historical version (zero DEK re-encryption required).
func (s *FileService) RestoreVersion(ctx context.Context, ownerID, fileID, versionID string) (*domain.File, error) {
	current, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if current.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	if current.DeletedAt != nil || current.ParentFileID != "" {
		return nil, domain.ErrNotFound
	}
	if versionID == current.ID {
		return current, nil
	}
	target, err := s.files.GetByID(ctx, versionID)
	if err != nil {
		return nil, err
	}
	if target.ParentFileID != current.ID || target.OwnerID != ownerID {
		return nil, domain.ErrNotFound
	}

	all, err := s.files.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	maxVer := current.Version
	if maxVer <= 0 {
		maxVer = 1
	}
	for _, f := range all {
		if f.ParentFileID == current.ID && f.Version > maxVer {
			maxVer = f.Version
		}
	}

	now := s.now().UTC()
	// Re-parent sibling archived versions to target.ID
	for i := range all {
		f := all[i]
		if f.ParentFileID == current.ID && f.ID != target.ID && f.OwnerID == ownerID {
			f.ParentFileID = target.ID
			_ = s.files.Save(ctx, &f)
		}
	}

	// Demote current to archived child of target
	if current.Version <= 0 {
		current.Version = 1
	}
	current.ParentFileID = target.ID
	current.UpdatedAt = now
	if err := s.files.Save(ctx, current); err != nil {
		return nil, fmt.Errorf("archive previous head version: %w", err)
	}

	// Promote target to active head with next version number
	target.ParentFileID = ""
	target.DeletedAt = nil
	target.Name = current.Name
	target.FolderPath = current.FolderPath
	target.Version = maxVer + 1
	target.UpdatedAt = now
	if err := s.files.Save(ctx, target); err != nil {
		return nil, fmt.Errorf("promote restored version: %w", err)
	}
	if s.onFileChange != nil {
		s.onFileChange(*target)
	}
	return target, nil
}

// deleteArchivedVersions cleans up any historical version rows & encrypted blobs attached to fileID.
func (s *FileService) deleteArchivedVersions(ctx context.Context, ownerID, fileID string) {
	all, err := s.files.ListAll(ctx)
	if err != nil {
		return
	}
	for _, f := range all {
		if f.ParentFileID == fileID && f.OwnerID == ownerID {
			_ = s.files.Delete(ctx, f.ID)
			if f.StorageKey != "" {
				_ = s.storage.Delete(ctx, f.StorageKey)
			}
		}
	}
}
