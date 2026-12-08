package mesh

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
)

func testTrustedPeerFromSigner(signer crypto.Signer, now time.Time) *domain.TrustedPeer {
	return &domain.TrustedPeer{
		NodeID:           signer.KeyID(),
		Name:             "peer-node",
		Hostname:         "goshare-peer.local",
		SigningAlgorithm: string(signer.Algorithm()),
		SigningPublicKey: signer.PublicKeyBytes(),
		PairedAt:         now.Add(-time.Hour),
	}
}

func TestRPCSignatureBindsActorIDAndBlobMeta(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	now := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	peer := testTrustedPeerFromSigner(signer, now)

	// Backwards compatibility: empty/nil headers produce exact same payload as BuildRPCSigningPayload.
	body := []byte(`{"ping":true}`)
	sum := sha512.Sum384(body)
	bodyHex := hex.EncodeToString(sum[:])
	wantBase := BuildRPCSigningPayload(http.MethodPost, "/api/v1/mesh/ping", now.Unix(), body)
	if got := buildRPCSigningPayloadWithHeaders(http.MethodPost, "/api/v1/mesh/ping", now.Unix(), bodyHex, nil); !bytes.Equal(got, wantBase) {
		t.Fatalf("nil header payload mismatch:\ngot:  %q\nwant: %q", got, wantBase)
	}
	if got := buildRPCSigningPayloadWithHeaders(http.MethodPost, "/api/v1/mesh/ping", now.Unix(), bodyHex, http.Header{}); !bytes.Equal(got, wantBase) {
		t.Fatalf("empty header payload mismatch:\ngot:  %q\nwant: %q", got, wantBase)
	}

	// 1. Bind X-GoShare-Actor-ID into SignPeerRequest / VerifyPeerRequest.
	actorID := "11111111-1111-4111-8111-111111111111"
	req := httptest.NewRequest(http.MethodGet, "https://peer.local/api/v1/mesh/rpc/files/22222222-2222-4222-8222-222222222222/download", nil)
	req.Header.Set(HeaderActorID, actorID)
	if err := SignPeerRequest(signer, req, nil, now); err != nil {
		t.Fatalf("SignPeerRequest: %v", err)
	}
	if err := VerifyPeerRequest(peer, req, nil, now); err != nil {
		t.Fatalf("VerifyPeerRequest valid request failed: %v", err)
	}

	// Tampering with X-GoShare-Actor-ID must fail verification.
	tamperedActorReq := req.Clone(context.Background())
	tamperedActorReq.Header.Set(HeaderActorID, "99999999-9999-4999-8999-999999999999")
	if err := VerifyPeerRequest(peer, tamperedActorReq, nil, now); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after Actor-ID tamper, got %v", err)
	}

	// Stripping X-GoShare-Actor-ID must also fail verification.
	strippedActorReq := req.Clone(context.Background())
	strippedActorReq.Header.Del(HeaderActorID)
	if err := VerifyPeerRequest(peer, strippedActorReq, nil, now); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after Actor-ID removal, got %v", err)
	}

	// 2. Bind X-GoShare-Blob-Meta into SignPeerRequestHash / VerifyPeerRequestHash.
	metaEncoded := base64.RawURLEncoding.EncodeToString([]byte(`{"file":{"id":"22222222-2222-4222-8222-222222222222","size":16}}`))
	hashReq := httptest.NewRequest(http.MethodPost, "https://peer.local/api/v1/mesh/rpc/receive-blob", nil)
	hashReq.Header.Set(HeaderBlobMeta, metaEncoded)
	if err := SignPeerRequestHash(signer, hashReq, bodyHex, now); err != nil {
		t.Fatalf("SignPeerRequestHash: %v", err)
	}
	if err := VerifyPeerRequestHash(peer, hashReq, bodyHex, now); err != nil {
		t.Fatalf("VerifyPeerRequestHash valid request failed: %v", err)
	}

	tamperedMeta := base64.RawURLEncoding.EncodeToString([]byte(`{"file":{"id":"22222222-2222-4222-8222-222222222222","size":999999}}`))
	tamperedHashReq := hashReq.Clone(context.Background())
	tamperedHashReq.Header.Set(HeaderBlobMeta, tamperedMeta)
	if err := VerifyPeerRequestHash(peer, tamperedHashReq, bodyHex, now); !errors.Is(err, domain.ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized after Blob-Meta tamper, got %v", err)
	}
}

func TestReceiveBlobStreamSizeBoundAndTempCleanup(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	blobDir := t.TempDir()
	localStore, err := storage.NewLocalStorage(blobDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	fileSvc := service.NewFileService(store.Files(), store.Shares(), localStore, nil)

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	self := BuildLocalNodeInfo(signer, "Node-A", "goshare-a", []string{"http://127.0.0.1:8080"}, false)
	reg := NewPeerRegistry(self, nil)
	cat, err := NewCatalogService(nil, reg, store.Files(), fileSvc, nil)
	if err != nil {
		t.Fatalf("NewCatalogService: %v", err)
	}

	// Isolate temp directory so we can assert temp file cleanup deterministically.
	tmpDir := t.TempDir()
	t.Setenv("TMP", tmpDir)
	t.Setenv("TEMP", tmpDir)
	t.Setenv("TMPDIR", tmpDir)

	fileID := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	ownerID := "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"

	// Negative size must be rejected immediately.
	_, err = cat.ReceiveBlob(ctx, ReceiveBlobMeta{
		File: domain.File{
			ID:      fileID,
			OwnerID: ownerID,
			Name:    "neg.bin",
			Size:    -1,
		},
	}, strings.Repeat("0", 96), bytes.NewReader(nil))
	if !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for negative size, got %v", err)
	}

	// Stream exceeding expected ciphertext bound for Size: 16 (2 MiB stream > ~1 MiB bound) must fail with ErrTooLarge.
	oversizedBody := bytes.Repeat([]byte("A"), 2<<20)
	sum := sha512.Sum384(oversizedBody)
	_, err = cat.ReceiveBlob(ctx, ReceiveBlobMeta{
		File: domain.File{
			ID:             fileID,
			OwnerID:        ownerID,
			Name:           "small.bin",
			Size:           16,
			EncryptionMode: domain.EncryptionNone,
		},
	}, hex.EncodeToString(sum[:]), bytes.NewReader(oversizedBody))
	if !errors.Is(err, domain.ErrTooLarge) {
		t.Fatalf("expected ErrTooLarge for oversized blob stream, got %v", err)
	}

	// Verify deferred cleanup removed the temp spool file.
	entries, err := os.ReadDir(tmpDir)
	if err != nil {
		t.Fatalf("ReadDir(%s): %v", tmpDir, err)
	}
	for _, ent := range entries {
		if strings.HasPrefix(ent.Name(), "goshare-mesh-recv-") {
			t.Fatalf("expected temp spool file %s to be cleaned up", filepath.Join(tmpDir, ent.Name()))
		}
	}
}

func TestCatalogTombstoneTimestampAndValidation(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	fileSvc := service.NewFileService(store.Files(), store.Shares(), localStore, nil)

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	self := BuildLocalNodeInfo(signer, "Node-A", "goshare-a", []string{"http://127.0.0.1:8080"}, false)
	reg := NewPeerRegistry(self, nil)
	now := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	pairing, err := NewPairingService(ctx, reg, store.TrustedPeers(), signer, nil)
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}
	pairing.SetClock(func() time.Time { return now })

	cat, err := NewCatalogService(pairing, reg, store.Files(), fileSvc, nil)
	if err != nil {
		t.Fatalf("NewCatalogService: %v", err)
	}

	ownerID := "11111111-1111-4111-8111-111111111111"
	freshFileID := "22222222-2222-4222-8222-222222222222"
	staleTargetID := "33333333-3333-4333-8333-333333333333"

	if err := store.Files().Create(ctx, &domain.File{
		ID:        freshFileID,
		OwnerID:   ownerID,
		Name:      "fresh.txt",
		CreatedAt: now.Add(-2 * time.Hour),
		UpdatedAt: now.Add(-10 * time.Minute),
	}); err != nil {
		t.Fatalf("Create freshFile: %v", err)
	}
	if err := store.Files().Create(ctx, &domain.File{
		ID:        staleTargetID,
		OwnerID:   ownerID,
		Name:      "delete-me.txt",
		CreatedAt: now.Add(-2 * time.Hour),
		UpdatedAt: now.Add(-1 * time.Hour),
	}); err != nil {
		t.Fatalf("Create staleTarget: %v", err)
	}

	// Send stale tombstone for freshFileID, invalid non-UUID tombstone, zero-time tombstone, and valid tombstone for staleTargetID.
	_, err = cat.HandleSyncCatalog(ctx, CatalogSyncPayload{
		Tombstones: []CatalogDeleteTombstone{
			{FileID: freshFileID, DeletedAt: now.Add(-30 * time.Minute)}, // older than freshFile.UpdatedAt
			{FileID: "not-a-uuid", DeletedAt: now},
			{FileID: "44444444-4444-4444-8444-444444444444", DeletedAt: time.Time{}},
			{FileID: staleTargetID, DeletedAt: now.Add(-30 * time.Minute)}, // newer than staleTarget.UpdatedAt
		},
	})
	if err != nil {
		t.Fatalf("HandleSyncCatalog: %v", err)
	}

	if _, err := store.Files().GetByID(ctx, freshFileID); err != nil {
		t.Fatalf("expected freshFile to survive stale tombstone, got %v", err)
	}
	if _, err := store.Files().GetByID(ctx, staleTargetID); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected staleTarget to be deleted by newer tombstone, got %v", err)
	}

	cat.mu.RLock()
	_, hasInvalid := cat.tombstones["not-a-uuid"]
	_, hasZero := cat.tombstones["44444444-4444-4444-8444-444444444444"]
	cat.mu.RUnlock()
	if hasInvalid || hasZero {
		t.Fatalf("expected invalid/zero tombstones to be ignored, hasInvalid=%v hasZero=%v", hasInvalid, hasZero)
	}

	// Verify tombstone pruning caps size at maxCatalogTombstones (4096) and drops >7d old entries.
	cat.mu.Lock()
	cat.tombstones["55555555-5555-4555-8555-555555555555"] = now.Add(-8 * 24 * time.Hour)
	for i := 0; i < maxCatalogTombstones+100; i++ {
		id, err := domain.NewUUID()
		if err != nil {
			cat.mu.Unlock()
			t.Fatalf("NewUUID: %v", err)
		}
		cat.tombstones[id] = now.Add(-time.Duration(i) * time.Second)
	}
	cat.pruneTombstonesLocked(now)
	gotLen := len(cat.tombstones)
	_, hasExpired := cat.tombstones["55555555-5555-4555-8555-555555555555"]
	cat.mu.Unlock()

	if hasExpired {
		t.Fatalf("expected >7 day old tombstone to be pruned")
	}
	if gotLen != maxCatalogTombstones {
		t.Fatalf("expected tombstones capped at %d, got %d", maxCatalogTombstones, gotLen)
	}
}

func TestIdentitySyncValidationAndAccountTakeoverPrevention(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	self := BuildLocalNodeInfo(signer, "Node-A", "goshare-a", []string{"http://127.0.0.1:8080"}, false)
	reg := NewPeerRegistry(self, nil)
	now := time.Date(2026, 12, 8, 8, 0, 0, 0, time.UTC)
	pairing, err := NewPairingService(ctx, reg, store.TrustedPeers(), signer, nil)
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}
	pairing.SetClock(func() time.Time { return now })

	syncSvc := NewIdentitySyncService(ctx, pairing, store.Users(), store.PQCKeys(), nil, nil)

	localUserID := "11111111-1111-4111-8111-111111111111"
	localHash := "$pbkdf2-sha512$i=210000$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA"
	if err := store.Users().Create(ctx, &domain.User{
		ID:           localUserID,
		Email:        "alice@example.com",
		Name:         "Alice Local",
		PasswordHash: localHash,
		CreatedAt:    now.Add(-24 * time.Hour),
		UpdatedAt:    now.Add(-time.Hour),
	}); err != nil {
		t.Fatalf("Create local user: %v", err)
	}

	attackerHash := "$pbkdf2-sha512$i=210000$YXR0YWNrZXI$ZXZpbGhhc2hldmlsaGFzaA"
	newUserID := "22222222-2222-4222-8222-222222222222"
	newUserHash := "$pbkdf2-sha256$i=310000$bmV3c2FsdA$bmV3aGFzaG5ld2hhc2huZXc"

	kp, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		t.Fatalf("GenerateRecipientKeyPair: %v", err)
	}

	incoming := []UserSyncRecord{
		// Invalid UUID
		{
			ID:           "not-a-uuid",
			Email:        "baduuid@example.com",
			Name:         "Bad UUID",
			PasswordHash: newUserHash,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		// Invalid email
		{
			ID:           "33333333-3333-4333-8333-333333333333",
			Email:        "not-an-email",
			Name:         "Bad Email",
			PasswordHash: newUserHash,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		// Overlong name (>100 chars)
		{
			ID:           "44444444-4444-4444-8444-444444444444",
			Email:        "longname@example.com",
			Name:         strings.Repeat("x", 101),
			PasswordHash: newUserHash,
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		// Non-PHC password hash
		{
			ID:           "55555555-5555-4555-8555-555555555555",
			Email:        "badhash@example.com",
			Name:         "Bad Hash",
			PasswordHash: "$2a$10$notpbkdf2hashvalue",
			CreatedAt:    now,
			UpdatedAt:    now,
		},
		// Attempted account takeover against alice@example.com with future UpdatedAt
		{
			ID:           "66666666-6666-4666-8666-666666666666",
			Email:        "ALICE@example.com",
			Name:         "Alice Updated",
			PasswordHash: attackerHash,
			CreatedAt:    now.Add(-time.Hour),
			UpdatedAt:    now.Add(24 * time.Hour),
		},
		// Valid new user with future UpdatedAt (should clamp to now) + PQC public key
		{
			ID:           newUserID,
			Email:        "bob@example.com",
			Name:         "Bob",
			PasswordHash: newUserHash,
			CreatedAt:    now,
			UpdatedAt:    now.Add(2 * time.Hour),
			PQCKey: &domain.UserPQCKey{
				ID:        "77777777-7777-4777-8777-777777777777",
				UserID:    newUserID,
				Algorithm: string(kp.Algorithm),
				PublicKey: kp.EncapsulationKey,
				CreatedAt: now,
			},
		},
	}

	if _, err := syncSvc.HandleSyncUsers(ctx, incoming); err != nil {
		t.Fatalf("HandleSyncUsers: %v", err)
	}

	// Malformed records must not exist.
	for _, badEmail := range []string{"baduuid@example.com", "not-an-email", "longname@example.com", "badhash@example.com"} {
		if _, err := store.Users().GetByEmail(ctx, badEmail); !errors.Is(err, domain.ErrNotFound) {
			t.Fatalf("expected invalid record %s to be rejected, got err=%v", badEmail, err)
		}
	}

	// Existing local user must retain original PasswordHash and clamped UpdatedAt.
	alice, err := store.Users().GetByEmail(ctx, "alice@example.com")
	if err != nil {
		t.Fatalf("GetByEmail(alice): %v", err)
	}
	if alice.PasswordHash != localHash {
		t.Fatalf("alice PasswordHash was overwritten! got=%q want=%q", alice.PasswordHash, localHash)
	}
	if alice.UpdatedAt.After(now) {
		t.Fatalf("expected alice UpdatedAt to be clamped <= %v, got %v", now, alice.UpdatedAt)
	}

	// Valid new user must be synced with clamped UpdatedAt and active PQC key.
	bob, err := store.Users().GetByEmail(ctx, "bob@example.com")
	if err != nil {
		t.Fatalf("GetByEmail(bob): %v", err)
	}
	if bob.PasswordHash != newUserHash {
		t.Fatalf("expected bob PasswordHash=%q, got=%q", newUserHash, bob.PasswordHash)
	}
	if !bob.UpdatedAt.Equal(now) {
		t.Fatalf("expected bob future UpdatedAt clamped to %v, got %v", now, bob.UpdatedAt)
	}
	bobKey, err := store.PQCKeys().GetActiveUserKey(ctx, bob.ID)
	if err != nil || bobKey == nil {
		t.Fatalf("expected bob PQC public key to sync, err=%v", err)
	}
}
