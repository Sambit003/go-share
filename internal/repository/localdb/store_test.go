package localdb_test

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/domain"
	"go-share/internal/repository"
	"go-share/internal/repository/localdb"
	"go-share/internal/repository/memory"
)

type repoBundle struct {
	users  repository.UserRepository
	files  repository.FileRepository
	shares repository.ShareRepository
	health repository.HealthChecker
}

// runConformanceSuite verifies identical behavioral semantics across repository implementations.
func runConformanceSuite(t *testing.T, newBundle func(t *testing.T) repoBundle) {
	t.Helper()
	ctx := context.Background()
	now := time.Date(2026, 12, 6, 1, 0, 0, 0, time.UTC)

	t.Run("users_crud_and_conflict", func(t *testing.T) {
		b := newBundle(t)
		u := &domain.User{
			ID: "u-1", Email: "Alice@Example.com", Name: "Alice",
			PasswordHash: "hash1", CreatedAt: now, UpdatedAt: now,
		}
		if err := b.users.Create(ctx, u); err != nil {
			t.Fatalf("Create user: %v", err)
		}
		if err := b.users.Create(ctx, &domain.User{ID: "u-2", Email: "alice@example.com", PasswordHash: "h"}); !errors.Is(err, domain.ErrConflict) {
			t.Fatalf("expected ErrConflict on duplicate email, got %v", err)
		}
		got, err := b.users.GetByEmail(ctx, "ALICE@example.com")
		if err != nil || got.ID != "u-1" || got.Email != "alice@example.com" {
			t.Fatalf("GetByEmail: got=%+v err=%v", got, err)
		}
		if _, err := b.users.GetByID(ctx, "missing"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected ErrNotFound, got %v", err)
		}
	})

	t.Run("files_list_search_sort_update_cascade_delete", func(t *testing.T) {
		b := newBundle(t)
		_ = b.users.Create(ctx, &domain.User{ID: "u-1", Email: "a@ex.com", PasswordHash: "h", CreatedAt: now, UpdatedAt: now})
		_ = b.users.Create(ctx, &domain.User{ID: "u-2", Email: "b@ex.com", PasswordHash: "h", CreatedAt: now, UpdatedAt: now})

		f1 := &domain.File{
			ID: "f-1", OwnerID: "u-1", Name: "beta.txt", ContentType: "text/plain",
			Size: 200, SHA256: "aaa", Description: "alpha note", StorageKey: "u-1/f-1",
			EncryptionMode: domain.EncryptionManaged, WrappedDEK: []byte{1, 2, 3, 4},
			CreatedAt: now, UpdatedAt: now,
		}
		f2 := &domain.File{
			ID: "f-2", OwnerID: "u-1", Name: "alpha.bin", ContentType: "application/octet-stream",
			Size: 500, SHA256: "bbb", Description: "report", StorageKey: "u-1/f-2",
			EncryptionMode: domain.EncryptionNone,
			CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute),
		}
		f3 := &domain.File{
			ID: "f-3", OwnerID: "u-2", Name: "secret.bin", Size: 10, StorageKey: "u-2/f-3",
			CreatedAt: now, UpdatedAt: now,
		}
		for _, f := range []*domain.File{f1, f2, f3} {
			if err := b.files.Create(ctx, f); err != nil {
				t.Fatalf("Create file %s: %v", f.ID, err)
			}
		}

		// Owner-scoped list sorted by name asc
		page, err := b.files.List(ctx, domain.ListFilesFilter{OwnerID: "u-1", SortBy: "name", Order: "asc", Limit: 10})
		if err != nil || page.Total != 2 || page.Items[0].ID != "f-2" || page.Items[1].ID != "f-1" {
			t.Fatalf("unexpected sorted page: %+v err=%v", page, err)
		}

		// Case-insensitive search
		search, err := b.files.List(ctx, domain.ListFilesFilter{OwnerID: "u-1", Query: "REPORT"})
		if err != nil || search.Total != 1 || search.Items[0].ID != "f-2" {
			t.Fatalf("unexpected search result: %+v err=%v", search, err)
		}

		// Update metadata
		upd, err := b.files.UpdateMetadata(ctx, "f-1", "renamed.txt", "new desc", now.Add(2*time.Minute))
		if err != nil || upd.Name != "renamed.txt" || upd.Description != "new desc" {
			t.Fatalf("UpdateMetadata: got=%+v err=%v", upd, err)
		}

		// Attach link + share to f-1, then delete f-1 -> must cascade
		_ = b.shares.CreateLink(ctx, &domain.ShareLink{
			ID: "l-1", FileID: "f-1", CreatedBy: "u-1", TokenHash: "tokhash1", CreatedAt: now,
		})
		_ = b.shares.UpsertFileShare(ctx, &domain.FileShare{
			ID: "s-1", FileID: "f-1", OwnerID: "u-1", RecipientID: "u-2", Role: domain.ShareRoleViewer, CreatedAt: now, UpdatedAt: now,
		})

		if err := b.files.Delete(ctx, "f-1"); err != nil {
			t.Fatalf("Delete file: %v", err)
		}
		if _, err := b.shares.GetLinkByID(ctx, "l-1"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected share link cascade delete, got %v", err)
		}
		if _, err := b.shares.GetFileShare(ctx, "f-1", "u-2"); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected file share cascade delete, got %v", err)
		}
	})

	t.Run("shares_upsert_and_links_lifecycle", func(t *testing.T) {
		b := newBundle(t)
		_ = b.users.Create(ctx, &domain.User{ID: "u-1", Email: "owner@ex.com", PasswordHash: "h", CreatedAt: now, UpdatedAt: now})
		_ = b.users.Create(ctx, &domain.User{ID: "u-2", Email: "collab@ex.com", PasswordHash: "h", CreatedAt: now, UpdatedAt: now})
		_ = b.files.Create(ctx, &domain.File{ID: "f-1", OwnerID: "u-1", Name: "doc.pdf", Size: 42, StorageKey: "u-1/f-1", CreatedAt: now, UpdatedAt: now})

		sh := &domain.FileShare{
			ID: "s-1", FileID: "f-1", OwnerID: "u-1", RecipientID: "u-2", RecipientEmail: "collab@ex.com",
			Role: domain.ShareRoleViewer, CreatedAt: now, UpdatedAt: now,
		}
		if err := b.shares.UpsertFileShare(ctx, sh); err != nil {
			t.Fatalf("UpsertFileShare viewer: %v", err)
		}
		// Upgrade role via upsert preserves ID & CreatedAt
		sh2 := &domain.FileShare{
			ID: "s-new", FileID: "f-1", OwnerID: "u-1", RecipientID: "u-2",
			Role: domain.ShareRoleEditor, CreatedAt: now.Add(time.Hour), UpdatedAt: now.Add(time.Hour),
		}
		if err := b.shares.UpsertFileShare(ctx, sh2); err != nil {
			t.Fatalf("UpsertFileShare editor: %v", err)
		}
		if sh2.ID != "s-1" {
			t.Fatalf("expected upsert to preserve original share ID s-1, got %s", sh2.ID)
		}
		sharedPage, err := b.shares.ListSharedWithUser(ctx, "u-2", 10, 0)
		if err != nil || sharedPage.Total != 1 || sharedPage.Items[0].Role != domain.ShareRoleEditor {
			t.Fatalf("unexpected shared-with-user page: %+v err=%v", sharedPage, err)
		}

		maxDL := 1
		if err := b.shares.CreateLink(ctx, &domain.ShareLink{
			ID: "l-1", FileID: "f-1", CreatedBy: "u-1", TokenHash: "hash-abc", MaxDownloads: &maxDL, CreatedAt: now,
		}); err != nil {
			t.Fatalf("CreateLink: %v", err)
		}
		if err := b.shares.ConsumeLinkDownload(ctx, "l-1", now); err != nil {
			t.Fatalf("first ConsumeLinkDownload: %v", err)
		}
		if err := b.shares.ConsumeLinkDownload(ctx, "l-1", now); !errors.Is(err, domain.ErrDownloadLimitReached) {
			t.Fatalf("expected ErrDownloadLimitReached, got %v", err)
		}
		if err := b.shares.RevokeLink(ctx, "l-1", now.Add(time.Minute)); err != nil {
			t.Fatalf("RevokeLink: %v", err)
		}
		gotLink, _ := b.shares.GetLinkByTokenHash(ctx, "hash-abc")
		if gotLink.RevokedAt == nil {
			t.Fatal("expected RevokedAt to be set")
		}
	})
}

func TestRepositoryConformance(t *testing.T) {
	t.Run("memory", func(t *testing.T) {
		runConformanceSuite(t, func(t *testing.T) repoBundle {
			s := memory.NewStore()
			return repoBundle{users: s.Users(), files: s.Files(), shares: s.Shares(), health: s}
		})
	})

	t.Run("localdb", func(t *testing.T) {
		runConformanceSuite(t, func(t *testing.T) repoBundle {
			s, err := localdb.Open(context.Background(), localdb.Options{
				Dir:      t.TempDir(),
				SyncMode: "normal",
			})
			if err != nil {
				t.Fatalf("localdb.Open: %v", err)
			}
			t.Cleanup(func() { _ = s.Close() })
			return repoBundle{users: s.Users(), files: s.Files(), shares: s.Shares(), health: s}
		})
	})
}

func TestLocalDBDurabilityCompactionAndCrashRecovery(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 2, 0, 0, 0, time.UTC)

	// Open with low compaction threshold to exercise automatic compaction too.
	s, err := localdb.Open(ctx, localdb.Options{
		Dir:             dir,
		SyncMode:        "full",
		CompactAfterOps: 4,
	})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}

	dek := []byte("wrapped-dek-secret-bytes-12345678")
	if err := s.Users().Create(ctx, &domain.User{ID: "u-1", Email: "alice@lan.local", PasswordHash: "ph", CreatedAt: now, UpdatedAt: now}); err != nil {
		t.Fatalf("create user: %v", err)
	}
	if err := s.Files().Create(ctx, &domain.File{
		ID: "f-1", OwnerID: "u-1", Name: "movie.mkv", Size: 999999, SHA256: "deadbeef",
		StorageKey: "u-1/f-1", EncryptionMode: domain.EncryptionManaged, WrappedDEK: dek,
		CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("create file: %v", err)
	}
	maxDL := 5
	if err := s.Shares().CreateLink(ctx, &domain.ShareLink{
		ID: "l-1", FileID: "f-1", CreatedBy: "u-1", TokenHash: "th-1", MaxDownloads: &maxDL, CreatedAt: now,
	}); err != nil {
		t.Fatalf("create link: %v", err)
	}
	// 4th op triggers automatic compaction!
	if err := s.Shares().ConsumeLinkDownload(ctx, "l-1", now); err != nil {
		t.Fatalf("consume 1: %v", err)
	}
	// 5th op lands in fresh WAL after compaction!
	if err := s.Shares().ConsumeLinkDownload(ctx, "l-1", now); err != nil {
		t.Fatalf("consume 2: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Simulate sudden power loss: append a torn/corrupt partial WAL frame to wal.log!
	walPath := filepath.Join(dir, "wal.log")
	wf, err := os.OpenFile(walPath, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatalf("open wal to corrupt tail: %v", err)
	}
	_, _ = wf.Write([]byte{0x00, 0x00, 0x01, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, '{', '"', 'o', 'p'})
	_ = wf.Close()

	// Reopen MUST cleanly recover snapshot + valid WAL record and truncate torn tail!
	s2, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full"})
	if err != nil {
		t.Fatalf("Open 2 after torn tail: %v", err)
	}
	defer s2.Close()

	gotUser, err := s2.Users().GetByEmail(ctx, "alice@lan.local")
	if err != nil || gotUser.PasswordHash != "ph" {
		t.Fatalf("user password hash not persisted across reopen: got=%+v err=%v", gotUser, err)
	}
	gotFile, err := s2.Files().GetByID(ctx, "f-1")
	if err != nil {
		t.Fatalf("GetByID after reopen: %v", err)
	}
	if gotFile.Name != "movie.mkv" || gotFile.StorageKey != "u-1/f-1" || !bytes.Equal(gotFile.WrappedDEK, dek) {
		t.Fatalf("file state corrupted across reopen: %+v", gotFile)
	}
	gotLink, err := s2.Shares().GetLinkByTokenHash(ctx, "th-1")
	if err != nil || gotLink.DownloadCount != 2 || gotLink.TokenHash != "th-1" {
		t.Fatalf("expected DownloadCount=2 and TokenHash preserved after reopen, got=%+v err=%v", gotLink, err)
	}

	// Explicit Compact() succeeds cleanly
	if err := s2.Compact(ctx); err != nil {
		t.Fatalf("explicit Compact: %v", err)
	}
}

func TestLocalDBExclusiveLockAndConcurrentConsume(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Now().UTC()

	s, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "normal"})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Second concurrent Open on same dir MUST fail with ErrLocked
	if _, err := localdb.Open(ctx, localdb.Options{Dir: dir}); !errors.Is(err, localdb.ErrLocked) {
		t.Fatalf("expected ErrLocked on second Open, got %v", err)
	}

	maxDL := 3
	_ = s.Users().Create(ctx, &domain.User{ID: "u-1", Email: "a@b.com", PasswordHash: "h", CreatedAt: now, UpdatedAt: now})
	_ = s.Files().Create(ctx, &domain.File{ID: "f-1", OwnerID: "u-1", Name: "x.bin", Size: 1, StorageKey: "u-1/f-1", CreatedAt: now, UpdatedAt: now})
	_ = s.Shares().CreateLink(ctx, &domain.ShareLink{
		ID: "l-race", FileID: "f-1", CreatedBy: "u-1", TokenHash: "race-hash", MaxDownloads: &maxDL, CreatedAt: now,
	})

	// 20 goroutines racing on max_downloads=3 -> exactly 3 succeed
	var okCount, limitCount atomic.Int32
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			err := s.Shares().ConsumeLinkDownload(ctx, "l-race", now)
			switch {
			case err == nil:
				okCount.Add(1)
			case errors.Is(err, domain.ErrDownloadLimitReached):
				limitCount.Add(1)
			}
		}()
	}
	wg.Wait()
	if okCount.Load() != 3 || limitCount.Load() != 17 {
		t.Fatalf("race failure: ok=%d limit=%d (want 3 ok, 17 limit)", okCount.Load(), limitCount.Load())
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	// Reopening after Close succeeds and persists download_count=3
	s2, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "normal"})
	if err != nil {
		t.Fatalf("Reopen after Close failed: %v", err)
	}
	defer s2.Close()

	l, err := s2.Shares().GetLinkByID(ctx, "l-race")
	if err != nil || l.DownloadCount != 3 {
		t.Fatalf("expected persisted DownloadCount=3, got %+v err=%v", l, err)
	}
}

func TestLocalDBPQCKeysAndEnvelopesDurabilityAndCascade(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

	s, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full", CompactAfterOps: 3})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}

	_ = s.Users().Create(ctx, &domain.User{ID: "u-alice", Email: "alice@lan.local", PasswordHash: "h", CreatedAt: now, UpdatedAt: now})
	_ = s.Users().Create(ctx, &domain.User{ID: "u-bob", Email: "bob@lan.local", PasswordHash: "h", CreatedAt: now, UpdatedAt: now})
	_ = s.Files().Create(ctx, &domain.File{
		ID: "f-pqc", OwnerID: "u-alice", Name: "secret.bin", Size: 42, StorageKey: "u-alice/f-pqc",
		EncryptionMode: domain.EncryptionPQC, CreatedAt: now, UpdatedAt: now,
	})

	// Register v1 and rotate to v2 for Alice
	if err := s.PQCKeys().UpsertUserKey(ctx, &domain.UserPQCKey{
		ID: "k-v1", UserID: "u-alice", Algorithm: "ml-kem-1024",
		PublicKey: []byte("pk-v1"), KeyFingerprint: "fp-v1", EncryptedPrivateKey: []byte("enc-sk-v1"), CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertUserKey v1: %v", err)
	}
	if err := s.PQCKeys().UpsertUserKey(ctx, &domain.UserPQCKey{
		ID: "k-v2", UserID: "u-alice", Algorithm: "ml-kem-1024",
		PublicKey: []byte("pk-v2"), KeyFingerprint: "fp-v2", EncryptedPrivateKey: []byte("enc-sk-v2"), CreatedAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("UpsertUserKey v2: %v", err)
	}
	if err := s.PQCKeys().UpsertFileEnvelope(ctx, &domain.FileKeyEnvelope{
		ID: "e-alice", FileID: "f-pqc", RecipientID: "u-alice", KeyID: "k-v2", Algorithm: "ml-kem-1024",
		Encap: []byte("encap-alice"), WrappedDEK: []byte("ct-alice"), CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertFileEnvelope alice: %v", err)
	}
	if err := s.PQCKeys().UpsertFileEnvelope(ctx, &domain.FileKeyEnvelope{
		ID: "e-bob", FileID: "f-pqc", RecipientID: "u-bob", KeyID: "k-bob", Algorithm: "ml-kem-1024",
		Encap: []byte("encap-bob"), WrappedDEK: []byte("ct-bob"), CreatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertFileEnvelope bob: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close 1: %v", err)
	}

	// Reopen and verify active key + both envelopes survive snapshot + WAL replay
	s2, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full"})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer s2.Close()

	activeKey, err := s2.PQCKeys().GetActiveUserKey(ctx, "u-alice")
	if err != nil || activeKey.ID != "k-v2" || !bytes.Equal(activeKey.PublicKey, []byte("pk-v2")) || !bytes.Equal(activeKey.EncryptedPrivateKey, []byte("enc-sk-v2")) {
		t.Fatalf("unexpected active key after reopen: %+v err=%v", activeKey, err)
	}
	envBob, err := s2.PQCKeys().GetFileEnvelope(ctx, "f-pqc", "u-bob")
	if err != nil || !bytes.Equal(envBob.Encap, []byte("encap-bob")) || !bytes.Equal(envBob.WrappedDEK, []byte("ct-bob")) {
		t.Fatalf("unexpected bob envelope after reopen: %+v err=%v", envBob, err)
	}

	// Deleting Bob's envelope removes only Bob's
	if err := s2.PQCKeys().DeleteFileEnvelope(ctx, "f-pqc", "u-bob"); err != nil {
		t.Fatalf("DeleteFileEnvelope bob: %v", err)
	}
	if _, err := s2.PQCKeys().GetFileEnvelope(ctx, "f-pqc", "u-bob"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for deleted bob envelope, got %v", err)
	}
	if _, err := s2.PQCKeys().GetFileEnvelope(ctx, "f-pqc", "u-alice"); err != nil {
		t.Fatalf("alice envelope should remain intact: %v", err)
	}

	// Deleting file cascades remaining envelopes
	if err := s2.Files().Delete(ctx, "f-pqc"); err != nil {
		t.Fatalf("Delete file: %v", err)
	}
	if _, err := s2.PQCKeys().GetFileEnvelope(ctx, "f-pqc", "u-alice"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected cascade delete of alice envelope, got %v", err)
	}
}

func TestLocalDBTrustedPeersDurability(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 19, 0, 0, 0, time.UTC)

	s, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full", CompactAfterOps: 2})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	peer := &domain.TrustedPeer{
		NodeID:            "peer-linux-01",
		Name:              "Linux-Desktop",
		Hostname:          "goshare-linux.local",
		OS:                "linux",
		Arch:              "amd64",
		BaseURLs:          []string{"https://192.168.0.105:8443"},
		SigningAlgorithm:  "ML-DSA-87",
		SigningPublicKey:  []byte("fake-mldsa87-pk-bytes"),
		FingerprintSHA384: "deadbeef",
		CACertPEM:         []byte("-----BEGIN CERTIFICATE-----\nCA\n-----END CERTIFICATE-----\n"),
		PairedAt:          now,
	}
	if err := s.TrustedPeers().Upsert(ctx, peer); err != nil {
		t.Fatalf("Upsert trusted peer: %v", err)
	}
	if err := s.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	_ = s.Close()

	s2, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full"})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer s2.Close()

	got, err := s2.TrustedPeers().GetByNodeID(ctx, "peer-linux-01")
	if err != nil || got.Name != "Linux-Desktop" || !bytes.Equal(got.SigningPublicKey, peer.SigningPublicKey) || !bytes.Equal(got.CACertPEM, peer.CACertPEM) {
		t.Fatalf("trusted peer corrupted across reopen: got=%+v err=%v", got, err)
	}
	if err := s2.TrustedPeers().Delete(ctx, "peer-linux-01"); err != nil {
		t.Fatalf("Delete trusted peer: %v", err)
	}
	if _, err := s2.TrustedPeers().GetByNodeID(ctx, "peer-linux-01"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestLocalDBMeshCatalogMetadataDurability(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 20, 0, 0, 0, time.UTC)

	s, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full"})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	// Remote-only catalog entry
	if err := s.Files().UpsertMeshMetadata(ctx, &domain.File{
		ID: "f-remote", OwnerID: "u-1", Name: "slides.pdf", Size: 1024,
		OriginNodeID: "node-win", Replicas: []string{"node-win"}, SyncPolicy: domain.SyncPolicyLocal,
		EncryptionMode: domain.EncryptionManaged, CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertMeshMetadata 1: %v", err)
	}
	// Receive local replica -> merges replicas and sets StorageKey
	if err := s.Files().UpsertMeshMetadata(ctx, &domain.File{
		ID: "f-remote", OwnerID: "u-1", Name: "slides.pdf", Size: 1024,
		StorageKey: "u-1/f-remote", WrappedDEK: []byte("local-dek"),
		OriginNodeID: "node-win", Replicas: []string{"node-linux"}, SyncPolicy: domain.SyncPolicyReplicate,
		EncryptionMode: domain.EncryptionManaged, CreatedAt: now, UpdatedAt: now.Add(time.Minute),
	}); err != nil {
		t.Fatalf("UpsertMeshMetadata 2: %v", err)
	}
	if err := s.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	_ = s.Close()

	s2, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full"})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer s2.Close()

	got, err := s2.Files().GetByID(ctx, "f-remote")
	if err != nil {
		t.Fatalf("GetByID after reopen: %v", err)
	}
	if got.OriginNodeID != "node-win" || len(got.Replicas) != 2 || got.StorageKey != "u-1/f-remote" || got.SyncPolicy != domain.SyncPolicyReplicate {
		t.Fatalf("mesh metadata corrupted across reopen: %+v", got)
	}
	localPage, err := s2.Files().List(ctx, domain.ListFilesFilter{OwnerID: "u-1", LocalOnly: true})
	if err != nil || len(localPage.Items) != 1 {
		t.Fatalf("expected LocalOnly=true to return 1 file, got=%+v err=%v", localPage, err)
	}
}

func TestLocalDBMeshTransferQueueDurability(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	now := time.Date(2026, 12, 6, 21, 0, 0, 0, time.UTC)

	s, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full"})
	if err != nil {
		t.Fatalf("Open 1: %v", err)
	}
	job := &domain.MeshTransferJob{
		ID:           "job-1",
		OwnerID:      "u-1",
		FileID:       "f-1",
		FileName:     "notes.pdf",
		FileSHA384:   "abc123",
		TargetNodeID: "node-linux",
		Status:       domain.TransferStatusPending,
		Attempts:     2,
		NextRetryAt:  now.Add(45 * time.Second),
		LastError:    "dial tcp: connection refused",
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.MeshTransfers().Upsert(ctx, job); err != nil {
		t.Fatalf("Upsert job: %v", err)
	}
	if err := s.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	_ = s.Close()

	s2, err := localdb.Open(ctx, localdb.Options{Dir: dir, SyncMode: "full"})
	if err != nil {
		t.Fatalf("Open 2: %v", err)
	}
	defer s2.Close()

	got, err := s2.MeshTransfers().GetByID(ctx, "job-1")
	if err != nil || got.Status != domain.TransferStatusPending || got.Attempts != 2 || got.FileSHA384 != "abc123" {
		t.Fatalf("transfer job corrupted across reopen: got=%+v err=%v", got, err)
	}
	if err := s2.MeshTransfers().Delete(ctx, "job-1"); err != nil {
		t.Fatalf("Delete job: %v", err)
	}
	if _, err := s2.MeshTransfers().GetByID(ctx, "job-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}
}

func TestUserRolesAndShareLinkEncryptedTokenPersistence(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 9, 0, 0, 0, time.UTC)

	for _, tc := range []struct {
		name string
		open func(t *testing.T) repoBundle
	}{
		{
			name: "memory",
			open: func(t *testing.T) repoBundle {
				s := memory.NewStore()
				return repoBundle{users: s.Users(), files: s.Files(), shares: s.Shares(), health: s}
			},
		},
		{
			name: "localdb",
			open: func(t *testing.T) repoBundle {
				s, err := localdb.Open(ctx, localdb.Options{Dir: t.TempDir()})
				if err != nil {
					t.Fatalf("localdb.Open: %v", err)
				}
				t.Cleanup(func() { _ = s.Close() })
				return repoBundle{users: s.Users(), files: s.Files(), shares: s.Shares(), health: s}
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := tc.open(t)

			cnt, err := b.users.CountUsers(ctx)
			if err != nil || cnt != 0 {
				t.Fatalf("CountUsers(empty): cnt=%d err=%v", cnt, err)
			}

			u1 := &domain.User{ID: "u-1", Email: "owner@lan.local", Name: "Owner", PasswordHash: "h1", CreatedAt: now, UpdatedAt: now}
			if err := b.users.CreateUserWithRole(ctx, u1, domain.RoleAdmin); err != nil {
				t.Fatalf("CreateUserWithRole admin: %v", err)
			}
			u2 := &domain.User{ID: "u-2", Email: "bob@lan.local", Name: "Bob", PasswordHash: "h2", CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute)}
			if err := b.users.Create(ctx, u2); err != nil {
				t.Fatalf("Create default member: %v", err)
			}

			cnt, err = b.users.CountUsers(ctx)
			if err != nil || cnt != 2 {
				t.Fatalf("CountUsers: cnt=%d err=%v", cnt, err)
			}
			users, err := b.users.ListUsers(ctx)
			if err != nil || len(users) != 2 {
				t.Fatalf("ListUsers: len=%d err=%v", len(users), err)
			}
			if users[0].ID != "u-1" || users[0].Role != domain.RoleAdmin {
				t.Fatalf("unexpected first user: %+v", users[0])
			}
			if users[1].ID != "u-2" || users[1].Role != domain.RoleMember {
				t.Fatalf("unexpected second user: %+v", users[1])
			}

			// UpdateUserRole
			if err := b.users.UpdateUserRole(ctx, "u-2", domain.RoleAdmin); err != nil {
				t.Fatalf("UpdateUserRole: %v", err)
			}
			got2, err := b.users.GetByID(ctx, "u-2")
			if err != nil || got2.Role != domain.RoleAdmin {
				t.Fatalf("GetByID after role update: got=%+v err=%v", got2, err)
			}
			if err := b.users.UpdateUserRole(ctx, "u-2", "invalid"); !errors.Is(err, domain.ErrValidation) {
				t.Fatalf("expected ErrValidation for invalid role, got %v", err)
			}
			if err := b.users.UpdateUserRole(ctx, "missing", domain.RoleMember); !errors.Is(err, domain.ErrNotFound) {
				t.Fatalf("expected ErrNotFound for missing user, got %v", err)
			}

			// UpsertSynced must never escalate a local member or create a remote admin
			if err := b.users.UpdateUserRole(ctx, "u-2", domain.RoleMember); err != nil {
				t.Fatalf("demote u-2: %v", err)
			}
			if err := b.users.UpsertSynced(ctx, &domain.User{
				ID: "u-2", Email: "bob@lan.local", Name: "Bob Synced", Role: domain.RoleAdmin,
				PasswordHash: "h2", CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(2 * time.Minute),
			}); err != nil {
				t.Fatalf("UpsertSynced existing: %v", err)
			}
			got2, _ = b.users.GetByID(ctx, "u-2")
			if got2.Role != domain.RoleMember {
				t.Fatalf("UpsertSynced escalated existing member to %q", got2.Role)
			}
			if err := b.users.UpsertSynced(ctx, &domain.User{
				ID: "u-3", Email: "remote@lan.local", Name: "Remote", Role: domain.RoleAdmin,
				PasswordHash: "h3", CreatedAt: now.Add(2 * time.Minute), UpdatedAt: now.Add(2 * time.Minute),
			}); err != nil {
				t.Fatalf("UpsertSynced new: %v", err)
			}
			got3, _ := b.users.GetByID(ctx, "u-3")
			if got3.Role != domain.RoleMember {
				t.Fatalf("UpsertSynced granted admin to new remote user: %q", got3.Role)
			}

			// ShareLink.EncryptedToken persists while plaintext Token is never persisted
			_ = b.files.Create(ctx, &domain.File{
				ID: "f-1", OwnerID: "u-1", Name: "doc.pdf", Size: 10, SHA256: "abc", StorageKey: "u-1/f-1",
				CreatedAt: now, UpdatedAt: now,
			})
			if err := b.shares.CreateLink(ctx, &domain.ShareLink{
				ID: "l-1", FileID: "f-1", CreatedBy: "u-1",
				TokenHash: "hash-1", EncryptedToken: "enc-token-v1", Token: "plaintext-should-not-persist",
				CreatedAt: now,
			}); err != nil {
				t.Fatalf("CreateLink: %v", err)
			}
			links, err := b.shares.ListLinksByFile(ctx, "f-1")
			if err != nil || len(links) != 1 {
				t.Fatalf("ListLinksByFile: len=%d err=%v", len(links), err)
			}
			if links[0].EncryptedToken != "enc-token-v1" {
				t.Fatalf("expected EncryptedToken=enc-token-v1, got %q", links[0].EncryptedToken)
			}
			if links[0].Token != "" {
				t.Fatalf("expected plaintext Token not to be persisted, got %q", links[0].Token)
			}
		})
	}
}

func TestLocalDBLegacyV03SnapshotAutoPromotesEarliestAdmin(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()

	// Write a raw v0.3.x snapshot.json whose storedUser objects lack any "role" field.
	legacySnapshot := `{
  "version": 1,
  "saved_at": "2026-12-01T10:00:00Z",
  "users": {
    "u-later": {
      "id": "u-later",
      "email": "second@lan.local",
      "name": "Second",
      "password_hash": "hash2",
      "created_at": "2026-12-01T12:00:00Z",
      "updated_at": "2026-12-01T12:00:00Z"
    },
    "u-earliest": {
      "id": "u-earliest",
      "email": "first@lan.local",
      "name": "First Owner",
      "password_hash": "hash1",
      "created_at": "2026-12-01T08:00:00Z",
      "updated_at": "2026-12-01T08:00:00Z"
    }
  },
  "files": {},
  "links": {},
  "shares": {}
}`
	if err := os.WriteFile(filepath.Join(dir, "snapshot.json"), []byte(legacySnapshot), 0o600); err != nil {
		t.Fatalf("write legacy snapshot: %v", err)
	}

	s, err := localdb.Open(ctx, localdb.Options{Dir: dir})
	if err != nil {
		t.Fatalf("Open legacy snapshot: %v", err)
	}

	uFirst, err := s.Users().GetByID(ctx, "u-earliest")
	if err != nil {
		t.Fatalf("GetByID u-earliest: %v", err)
	}
	if uFirst.Role != domain.RoleAdmin {
		t.Fatalf("expected earliest v0.3.x user to be auto-promoted to admin, got %q", uFirst.Role)
	}
	uSecond, err := s.Users().GetByID(ctx, "u-later")
	if err != nil {
		t.Fatalf("GetByID u-later: %v", err)
	}
	if uSecond.Role != domain.RoleMember {
		t.Fatalf("expected later v0.3.x user to default to member, got %q", uSecond.Role)
	}

	// Compact, close, and reopen: promotion must persist cleanly and never promote additional users.
	if err := s.Compact(ctx); err != nil {
		t.Fatalf("Compact: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}

	s2, err := localdb.Open(ctx, localdb.Options{Dir: dir})
	if err != nil {
		t.Fatalf("reopen after compact: %v", err)
	}
	defer func() { _ = s2.Close() }()

	uFirst2, _ := s2.Users().GetByID(ctx, "u-earliest")
	uSecond2, _ := s2.Users().GetByID(ctx, "u-later")
	if uFirst2.Role != domain.RoleAdmin || uSecond2.Role != domain.RoleMember {
		t.Fatalf("roles did not persist across reopen: first=%q second=%q", uFirst2.Role, uSecond2.Role)
	}
}
