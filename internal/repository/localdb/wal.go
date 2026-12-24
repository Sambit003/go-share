package localdb

import (
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"os"
	"path/filepath"
	"time"

	"go-share/internal/domain"
)

const (
	walFrameHeaderSize = 8        // [len uint32 BE][crc32c uint32 BE]
	maxWALFrameSize    = 16 << 20 // 16 MiB safety cap per record
	snapshotVersion    = 1
)

var crc32cTable = crc32.MakeTable(crc32.Castagnoli)

type opType string

const (
	opUserCreate     opType = "user_create"
	opUserUpsert     opType = "user_upsert"
	opUserRoleUpdate opType = "user_role_update"
	opFileCreate     opType = "file_create"
	opFileUpsertMesh opType = "file_upsert_mesh"
	opFileUpdate     opType = "file_update"
	opFileDelete  opType = "file_delete"
	opLinkCreate  opType = "link_create"
	opLinkRevoke  opType = "link_revoke"
	opLinkConsume opType = "link_consume"
	opShareUpsert    opType = "share_upsert"
	opShareDelete    opType = "share_delete"
	opPQCKeyUpsert   opType = "pqc_key_upsert"
	opEnvelopeUpsert opType = "envelope_upsert"
	opEnvelopeDelete opType = "envelope_delete"
	opPeerUpsert     opType = "peer_upsert"
	opPeerDelete     opType = "peer_delete"
	opTransferUpsert opType = "transfer_upsert"
	opTransferDelete opType = "transfer_delete"
)

// Explicit persistence DTOs include security-sensitive fields marked json:"-" on domain structs.

type storedUser struct {
	ID           string    `json:"id"`
	Email        string    `json:"email"`
	Name         string    `json:"name"`
	Role         string    `json:"role,omitempty"`
	PasswordHash string    `json:"password_hash"`
	CreatedAt    time.Time `json:"created_at"`
	UpdatedAt    time.Time `json:"updated_at"`
}

func toStoredUser(u domain.User) storedUser {
	return storedUser{
		ID:           u.ID,
		Email:        u.Email,
		Name:         u.Name,
		Role:         u.Role,
		PasswordHash: u.PasswordHash,
		CreatedAt:    u.CreatedAt,
		UpdatedAt:    u.UpdatedAt,
	}
}

func (u storedUser) toDomain() domain.User {
	return domain.User{
		ID:           u.ID,
		Email:        domain.NormalizeEmail(u.Email),
		Name:         u.Name,
		Role:         u.Role,
		PasswordHash: u.PasswordHash,
		CreatedAt:    u.CreatedAt,
		UpdatedAt:    u.UpdatedAt,
	}
}

type storedFile struct {
	ID             string                `json:"id"`
	OwnerID        string                `json:"owner_id"`
	Name           string                `json:"name"`
	FolderPath     string                `json:"folder_path,omitempty"`
	ContentType    string                `json:"content_type"`
	Size           int64                 `json:"size"`
	SHA256         string                `json:"sha256"`
	SHA384         string                `json:"sha384,omitempty"`
	Description    string                `json:"description"`
	StorageKey     string                `json:"storage_key"`
	EncryptionMode domain.EncryptionMode `json:"encryption_mode"`
	WrappedDEK     []byte                `json:"wrapped_dek,omitempty"`
	OriginNodeID   string                `json:"origin_node_id,omitempty"`
	Replicas       []string              `json:"replicas,omitempty"`
	SyncPolicy     domain.SyncPolicy     `json:"sync_policy,omitempty"`
	Version        int                   `json:"version,omitempty"`
	ParentFileID   string                `json:"parent_file_id,omitempty"`
	DeletedAt      *time.Time            `json:"deleted_at,omitempty"`
	CreatedAt      time.Time             `json:"created_at"`
	UpdatedAt      time.Time             `json:"updated_at"`
}

func toStoredFile(f domain.File) storedFile {
	var dek []byte
	if f.WrappedDEK != nil {
		dek = append([]byte(nil), f.WrappedDEK...)
	}
	var reps []string
	if f.Replicas != nil {
		reps = append([]string(nil), f.Replicas...)
	}
	var delAt *time.Time
	if f.DeletedAt != nil {
		t := *f.DeletedAt
		delAt = &t
	}
	return storedFile{
		ID:             f.ID,
		OwnerID:        f.OwnerID,
		Name:           f.Name,
		FolderPath:     f.FolderPath,
		ContentType:    f.ContentType,
		Size:           f.Size,
		SHA256:         f.SHA256,
		SHA384:         f.SHA384,
		Description:    f.Description,
		StorageKey:     f.StorageKey,
		EncryptionMode: f.EncryptionMode,
		WrappedDEK:     dek,
		OriginNodeID:   f.OriginNodeID,
		Replicas:       reps,
		SyncPolicy:     f.SyncPolicy,
		Version:        f.Version,
		ParentFileID:   f.ParentFileID,
		DeletedAt:      delAt,
		CreatedAt:      f.CreatedAt,
		UpdatedAt:      f.UpdatedAt,
	}
}

func (f storedFile) toDomain() domain.File {
	var dek []byte
	if f.WrappedDEK != nil {
		dek = append([]byte(nil), f.WrappedDEK...)
	}
	var reps []string
	if f.Replicas != nil {
		reps = append([]string(nil), f.Replicas...)
	}
	var delAt *time.Time
	if f.DeletedAt != nil {
		t := *f.DeletedAt
		delAt = &t
	}
	return domain.File{
		ID:             f.ID,
		OwnerID:        f.OwnerID,
		Name:           f.Name,
		FolderPath:     f.FolderPath,
		ContentType:    f.ContentType,
		Size:           f.Size,
		SHA256:         f.SHA256,
		SHA384:         f.SHA384,
		Description:    f.Description,
		StorageKey:     f.StorageKey,
		EncryptionMode: f.EncryptionMode,
		WrappedDEK:     dek,
		OriginNodeID:   f.OriginNodeID,
		Replicas:       reps,
		SyncPolicy:     f.SyncPolicy,
		Version:        f.Version,
		ParentFileID:   f.ParentFileID,
		DeletedAt:      delAt,
		CreatedAt:      f.CreatedAt,
		UpdatedAt:      f.UpdatedAt,
	}
}

type storedLink struct {
	ID             string     `json:"id"`
	FileID         string     `json:"file_id"`
	CreatedBy      string     `json:"created_by"`
	TokenHash      string     `json:"token_hash"`
	EncryptedToken string     `json:"encrypted_token,omitempty"`
	PasswordHash   string     `json:"password_hash,omitempty"`
	ExpiresAt      *time.Time `json:"expires_at,omitempty"`
	MaxDownloads   *int       `json:"max_downloads,omitempty"`
	DownloadCount  int        `json:"download_count"`
	RevokedAt      *time.Time `json:"revoked_at,omitempty"`
	CreatedAt      time.Time  `json:"created_at"`
}

func toStoredLink(l domain.ShareLink) storedLink {
	cp := cloneLink(l)
	return storedLink{
		ID:             cp.ID,
		FileID:         cp.FileID,
		CreatedBy:      cp.CreatedBy,
		TokenHash:      cp.TokenHash,
		EncryptedToken: cp.EncryptedToken,
		PasswordHash:   cp.PasswordHash,
		ExpiresAt:      cp.ExpiresAt,
		MaxDownloads:   cp.MaxDownloads,
		DownloadCount:  cp.DownloadCount,
		RevokedAt:      cp.RevokedAt,
		CreatedAt:      cp.CreatedAt,
	}
}

func (l storedLink) toDomain() domain.ShareLink {
	return cloneLink(domain.ShareLink{
		ID:             l.ID,
		FileID:         l.FileID,
		CreatedBy:      l.CreatedBy,
		TokenHash:      l.TokenHash,
		EncryptedToken: l.EncryptedToken,
		PasswordHash:   l.PasswordHash,
		HasPassword:    l.PasswordHash != "",
		ExpiresAt:      l.ExpiresAt,
		MaxDownloads:   l.MaxDownloads,
		DownloadCount:  l.DownloadCount,
		RevokedAt:      l.RevokedAt,
		CreatedAt:      l.CreatedAt,
	})
}

type userRoleUpdateOp struct {
	ID        string    `json:"id"`
	Role      string    `json:"role"`
	UpdatedAt time.Time `json:"updated_at"`
}

type walRecord struct {
	Op             opType                  `json:"op"`
	User           *storedUser             `json:"user,omitempty"`
	UserRoleUpdate *userRoleUpdateOp       `json:"user_role_update,omitempty"`
	File         *storedFile             `json:"file,omitempty"`
	FileUpdate   *fileUpdateOp           `json:"file_update,omitempty"`
	ID           string                  `json:"id,omitempty"`
	Link         *storedLink             `json:"link,omitempty"`
	Timestamp    *time.Time              `json:"ts,omitempty"`
	Share        *domain.FileShare       `json:"share,omitempty"`
	PQCKey       *domain.UserPQCKey      `json:"pqc_key,omitempty"`
	Envelope     *domain.FileKeyEnvelope `json:"envelope,omitempty"`
	EnvelopePair *envelopePairOp         `json:"envelope_pair,omitempty"`
	TrustedPeer  *domain.TrustedPeer     `json:"trusted_peer,omitempty"`
	TransferJob  *domain.MeshTransferJob `json:"transfer_job,omitempty"`
}

type envelopePairOp struct {
	FileID      string `json:"file_id"`
	RecipientID string `json:"recipient_id"`
}

type fileUpdateOp struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	UpdatedAt   time.Time `json:"updated_at"`
}

type snapshotPayload struct {
	Version   int                               `json:"version"`
	SavedAt   time.Time                         `json:"saved_at"`
	Users     map[string]storedUser             `json:"users"`
	Files     map[string]storedFile             `json:"files"`
	Links     map[string]storedLink             `json:"links"`
	Shares    map[string]domain.FileShare       `json:"shares"`
	PQCKeys       map[string]domain.UserPQCKey      `json:"pqc_keys,omitempty"`
	Envelopes     map[string]domain.FileKeyEnvelope `json:"envelopes,omitempty"`
	TrustedPeers  map[string]domain.TrustedPeer     `json:"trusted_peers,omitempty"`
	MeshTransfers map[string]domain.MeshTransferJob `json:"mesh_transfers,omitempty"`
}

func appendWALRecord(f *os.File, rec walRecord, syncCommit bool) error {
	payload, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal wal record: %w", err)
	}
	if len(payload) > maxWALFrameSize {
		return fmt.Errorf("wal record exceeds max size (%d bytes)", len(payload))
	}

	frame := make([]byte, walFrameHeaderSize+len(payload))
	binary.BigEndian.PutUint32(frame[0:4], uint32(len(payload)))
	binary.BigEndian.PutUint32(frame[4:8], crc32.Checksum(payload, crc32cTable))
	copy(frame[walFrameHeaderSize:], payload)

	if _, err := f.Write(frame); err != nil {
		return fmt.Errorf("write wal frame: %w", err)
	}
	if syncCommit {
		if err := f.Sync(); err != nil {
			return fmt.Errorf("sync wal: %w", err)
		}
	}
	return nil
}

// replayWAL reads all valid CRC32C-verified frames from walFile.
// If the final frame is torn (truncated or checksum mismatch at EOF), it truncates the WAL
// back to the last clean frame boundary and returns truncatedTail=true.
func replayWAL(walFile *os.File, apply func(walRecord) error) (ops int, truncatedTail bool, err error) {
	info, err := walFile.Stat()
	if err != nil {
		return 0, false, fmt.Errorf("stat wal: %w", err)
	}
	fileSize := info.Size()
	if _, err := walFile.Seek(0, io.SeekStart); err != nil {
		return 0, false, fmt.Errorf("seek wal start: %w", err)
	}

	var offset int64
	var hdr [walFrameHeaderSize]byte

	for offset < fileSize {
		n, readErr := io.ReadFull(walFile, hdr[:])
		if errors.Is(readErr, io.EOF) && n == 0 {
			break
		}
		if errors.Is(readErr, io.ErrUnexpectedEOF) {
			if err := truncateWAL(walFile, offset); err != nil {
				return ops, false, err
			}
			return ops, true, nil
		}
		if readErr != nil {
			return ops, false, fmt.Errorf("read wal header at %d: %w", offset, readErr)
		}

		payloadLen := int64(binary.BigEndian.Uint32(hdr[0:4]))
		expectedCRC := binary.BigEndian.Uint32(hdr[4:8])

		if payloadLen == 0 || payloadLen > maxWALFrameSize {
			if err := truncateWAL(walFile, offset); err != nil {
				return ops, false, err
			}
			return ops, true, nil
		}

		nextOffset := offset + walFrameHeaderSize + payloadLen
		if nextOffset > fileSize {
			if err := truncateWAL(walFile, offset); err != nil {
				return ops, false, err
			}
			return ops, true, nil
		}

		payload := make([]byte, payloadLen)
		if _, err := io.ReadFull(walFile, payload); err != nil {
			if errors.Is(err, io.ErrUnexpectedEOF) {
				if terr := truncateWAL(walFile, offset); terr != nil {
					return ops, false, terr
				}
				return ops, true, nil
			}
			return ops, false, fmt.Errorf("read wal payload at %d: %w", offset, err)
		}

		actualCRC := crc32.Checksum(payload, crc32cTable)
		if actualCRC != expectedCRC {
			if nextOffset == fileSize {
				if err := truncateWAL(walFile, offset); err != nil {
					return ops, false, err
				}
				return ops, true, nil
			}
			return ops, false, fmt.Errorf("wal checksum mismatch at offset %d (mid-log corruption)", offset)
		}

		var rec walRecord
		if err := json.Unmarshal(payload, &rec); err != nil {
			return ops, false, fmt.Errorf("decode wal record at offset %d: %w", offset, err)
		}
		if err := apply(rec); err != nil {
			return ops, false, fmt.Errorf("apply wal record at offset %d: %w", offset, err)
		}
		offset = nextOffset
		ops++
	}

	if _, err := walFile.Seek(offset, io.SeekStart); err != nil {
		return ops, false, err
	}
	return ops, false, nil
}

func truncateWAL(walFile *os.File, offset int64) error {
	if err := walFile.Truncate(offset); err != nil {
		return fmt.Errorf("truncate torn wal tail: %w", err)
	}
	if _, err := walFile.Seek(offset, io.SeekStart); err != nil {
		return fmt.Errorf("seek after wal truncate: %w", err)
	}
	return walFile.Sync()
}

func writeSnapshotAtomic(dir string, snap snapshotPayload) error {
	data, err := json.Marshal(snap)
	if err != nil {
		return fmt.Errorf("marshal snapshot: %w", err)
	}

	tmpPath := filepath.Join(dir, "snapshot.json.tmp")
	dstPath := filepath.Join(dir, "snapshot.json")

	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return fmt.Errorf("create temp snapshot: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()

	if _, err := f.Write(data); err != nil {
		return fmt.Errorf("write snapshot: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync snapshot: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close snapshot: %w", err)
	}

	_ = os.Remove(dstPath)
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return fmt.Errorf("commit snapshot: %w", err)
	}
	cleanup = false
	return nil
}

func readSnapshot(dir string) (*snapshotPayload, error) {
	path := filepath.Join(dir, "snapshot.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, fmt.Errorf("read snapshot: %w", err)
	}
	var snap snapshotPayload
	if err := json.Unmarshal(data, &snap); err != nil {
		return nil, fmt.Errorf("decode snapshot: %w", err)
	}
	if snap.Version != snapshotVersion {
		return nil, fmt.Errorf("unsupported snapshot version %d", snap.Version)
	}
	return &snap, nil
}
