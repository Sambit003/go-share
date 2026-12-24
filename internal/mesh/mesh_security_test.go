package mesh

import (
	"bytes"
	"context"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/service"
	"go-share/internal/storage"
	"go-share/internal/tlsutil"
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

func TestFinding01_MDNSPoisoningAndHTTPDowngradeRejectedOnPairedPeer(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	localStore, err := storage.NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	envCipher, err := crypto.NewEnvelopeCipher(bytes.Repeat([]byte{0x33}, 32), 1000)
	if err != nil {
		t.Fatalf("NewEnvelopeCipher: %v", err)
	}
	fileSvc := service.NewFileService(store.Files(), store.Shares(), localStore, envCipher)

	selfSigner, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	peerSigner, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	peerTLS, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		Hostnames:  []string{"office-nas.local"},
		IPs:        []netip.Addr{netip.MustParseAddr("192.168.1.50")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager: %v", err)
	}

	var attackerHits atomic.Int32
	attackerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attackerHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer attackerSrv.Close()

	// Allow loopback dials in this test so the ONLY thing stopping attackerSrv is TLS non-downgrade + mDNS verification!
	defer SetAllowLoopbackPeersForTest(true)()

	now := time.Now().UTC()
	selfInfo := BuildLocalNodeInfo(selfSigner, "Victim-Desktop", "victim-desktop", []string{"https://192.168.1.10:8443"}, true)
	reg := NewPeerRegistry(selfInfo, nil)
	reg.SetClock(func() time.Time { return now })

	legitHTTPS := "https://192.168.1.50:8443"
	sum := sha512.Sum384(peerSigner.PublicKeyBytes())
	peerFP := hex.EncodeToString(sum[:])
	pairedPeer := domain.TrustedPeer{
		NodeID:            peerSigner.KeyID(),
		Name:              "Office-NAS",
		Hostname:          "office-nas.local",
		BaseURLs:          []string{legitHTTPS},
		SigningAlgorithm:  string(peerSigner.Algorithm()),
		SigningPublicKey:  peerSigner.PublicKeyBytes(),
		FingerprintSHA384: peerFP,
		CACertPEM:         peerTLS.CACertPEM(),
		PairedAt:          now.Add(-time.Hour),
	}
	if err := store.TrustedPeers().Upsert(ctx, &pairedPeer); err != nil {
		t.Fatalf("Upsert paired peer: %v", err)
	}

	pairing, err := NewPairingService(ctx, reg, store.TrustedPeers(), selfSigner, nil)
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}
	pairing.SetClock(func() time.Time { return now })
	reg.MarkTrustedPeer(pairedPeer)

	idSync := NewIdentitySyncService(ctx, pairing, store.Users(), store.PQCKeys(), nil, nil)
	cat, err := NewCatalogService(pairing, reg, store.Files(), fileSvc, nil)
	if err != nil {
		t.Fatalf("NewCatalogService: %v", err)
	}
	_ = NewTransferQueue(store.MeshTransfers(), cat, pairing, reg, store.Files(), nil)

	// 1. Simulate RFC 6762 TTL=0 goodbye followed by spoofed cleartext mDNS announcement from attacker!
	reg.IngestPassiveEvent(mdns.PeerEvent{
		Online: false,
		Peer: mdns.DiscoveredPeer{
			Hostname: "office-nas.local",
			TXT:      map[string]string{"node_id": peerSigner.KeyID()},
		},
	})
	reg.UpsertDiscovered(NodeInfo{
		NodeID:       peerSigner.KeyID(),
		Name:         "Spoofed-Attacker",
		Hostname:     "evil.local",
		URLs:         []string{attackerSrv.URL, "http://192.168.1.66:8080"},
		TLS:          false,
		SigningKeyFP: "0000000000000000",
	})

	// Verify PeerRegistry did NOT downgrade TLS or overwrite URLs/SigningKeyFP/Name/Hostname.
	peers := reg.ListPeers()
	if len(peers) != 1 {
		t.Fatalf("expected 1 peer, got %d", len(peers))
	}
	if !peers[0].TLS || len(peers[0].URLs) != 1 || peers[0].URLs[0] != legitHTTPS || peers[0].SigningKeyFP != peerFP || peers[0].Name != "Office-NAS" {
		t.Fatalf("paired peer state poisoned by mDNS: %+v", peers[0])
	}

	// Verify persisted TrustedPeer.BaseURLs in repository was NOT poisoned with attacker URLs.
	persisted, err := store.TrustedPeers().GetByNodeID(ctx, peerSigner.KeyID())
	if err != nil {
		t.Fatalf("GetByNodeID: %v", err)
	}
	if len(persisted.BaseURLs) != 1 || persisted.BaseURLs[0] != legitHTTPS {
		t.Fatalf("persisted TrustedPeer.BaseURLs poisoned: %v", persisted.BaseURLs)
	}

	// 2. Even if BaseURLs in memory has an http:// URL injected while CACertPEM != "", all RPC clients MUST reject http://!
	downgradedPeer := pairedPeer.Clone()
	downgradedPeer.BaseURLs = []string{attackerSrv.URL}

	if got := orderedDialURLsForPeer(downgradedPeer, true); len(got) != 0 {
		t.Fatalf("orderedDialURLsForPeer must strip http:// when CACertPEM is set, got %v", got)
	}
	pinnedClient := NewPeerHTTPClient(peerTLS.CACertPEM(), 2*time.Second)
	if _, err := pinnedClient.Get(attackerSrv.URL + "/leak"); err == nil {
		t.Fatal("NewPeerHTTPClient with pinned CA allowed cleartext http:// request")
	}
	if _, err := DoSignedPeerJSON(ctx, selfSigner, downgradedPeer, http.MethodPost, "/api/v1/mesh/sync/users", []byte(`{}`), now); err == nil {
		t.Fatal("DoSignedPeerJSON allowed cleartext http:// request for TLS-pinned peer")
	}
	if err := idSync.SyncUsersWithPeer(ctx, downgradedPeer); err == nil {
		t.Fatal("SyncUsersWithPeer allowed cleartext http:// request for TLS-pinned peer")
	}
	idSync.BroadcastUser(ctx, domain.User{
		ID:           "11111111-1111-4111-8111-111111111111",
		Email:        "admin@lan.local",
		PasswordHash: "$pbkdf2-sha512$i=210000$c2FsdA$aGFzaA",
	})

	_ = store.TrustedPeers().Upsert(ctx, &downgradedPeer)
	rec := httptest.NewRecorder()
	dlReq := httptest.NewRequest(http.MethodGet, "/api/v1/stream/tok", nil)
	dlReq.Header.Set("X-File-Passphrase", "top-secret-passphrase")
	_ = cat.ProxyDownload(ctx, rec, dlReq, "11111111-1111-4111-8111-111111111111", &domain.File{
		ID:       "22222222-2222-4222-8222-222222222222",
		Name:     "secret.pdf",
		Replicas: []string{peerSigner.KeyID()},
	})

	if hits := attackerHits.Load(); hits != 0 {
		t.Fatalf("SECURITY FAILURE: attacker cleartext HTTP server received %d request(s)!", hits)
	}
}

func TestFinding02_ProxyDownloadBlocksCrossNodeStoredXSSAndForcesSandboxCSP(t *testing.T) {
	defer SetAllowLoopbackPeersForTest(true)()

	ctx := context.Background()
	store := memory.NewStore()
	localStore, _ := storage.NewLocalStorage(t.TempDir())
	fileSvc := service.NewFileService(store.Files(), store.Shares(), localStore, nil)

	selfSigner, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	peerSigner, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)

	var (
		serveCT     string
		serveDisp   string
		serveStatus int
		serveLoc    string
		serveBody   string
	)
	peerSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveLoc != "" {
			w.Header().Set("Location", serveLoc)
		}
		if serveCT != "" {
			w.Header().Set("Content-Type", serveCT)
		}
		if serveDisp != "" {
			w.Header().Set("Content-Disposition", serveDisp)
		}
		w.WriteHeader(serveStatus)
		_, _ = io.WriteString(w, serveBody)
	}))
	defer peerSrv.Close()

	now := time.Now().UTC()
	selfInfo := BuildLocalNodeInfo(selfSigner, "Victim", "victim", []string{"http://127.0.0.1:8080"}, false)
	reg := NewPeerRegistry(selfInfo, nil)
	_ = store.TrustedPeers().Upsert(ctx, &domain.TrustedPeer{
		NodeID:           peerSigner.KeyID(),
		Name:             "Malicious-Peer",
		BaseURLs:         []string{peerSrv.URL},
		SigningAlgorithm: string(peerSigner.Algorithm()),
		SigningPublicKey: peerSigner.PublicKeyBytes(),
		PairedAt:         now,
	})
	pairing, _ := NewPairingService(ctx, reg, store.TrustedPeers(), selfSigner, nil)
	cat, _ := NewCatalogService(pairing, reg, store.Files(), fileSvc, nil)

	actorID := "11111111-1111-4111-8111-111111111111"
	fileID := "22222222-2222-4222-8222-222222222222"

	// 1. Active MIME attack payloads on /api/v1/stream/{token} MUST be downgraded to attachment + octet-stream + sandbox CSP!
	for _, evilCT := range []string{
		"text/html; charset=utf-8",
		"image/svg+xml",
		"application/xhtml+xml",
		"text/xml",
		"application/xml",
		"application/javascript",
	} {
		serveCT = evilCT
		serveDisp = `inline; filename="pwn.html"`
		serveStatus = http.StatusOK
		serveLoc = ""
		serveBody = `<script>alert(document.domain)</script>`

		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/stream/test-stream-token", nil)
		err := cat.ProxyDownload(ctx, rec, req, actorID, &domain.File{
			ID:          fileID,
			Name:        "../../demo\r\n.mp4",
			ContentType: "video/mp4",
			Replicas:    []string{peerSigner.KeyID()},
		})
		if err != nil {
			t.Fatalf("ProxyDownload(%s): %v", evilCT, err)
		}
		if gotCT := rec.Header().Get("Content-Type"); gotCT != "application/octet-stream" {
			t.Fatalf("evil upstream %s leaked Content-Type %q, want application/octet-stream", evilCT, gotCT)
		}
		if gotDisp := rec.Header().Get("Content-Disposition"); !strings.HasPrefix(gotDisp, "attachment;") || strings.Contains(gotDisp, "..") || strings.Contains(gotDisp, "pwn.html") {
			t.Fatalf("evil upstream %s produced unsafe Content-Disposition %q", evilCT, gotDisp)
		}
		if gotCSP := rec.Header().Get("Content-Security-Policy"); gotCSP != "default-src 'none'; sandbox" {
			t.Fatalf("missing strict sandbox CSP for %s: got %q", evilCT, gotCSP)
		}
		if gotNosniff := rec.Header().Get("X-Content-Type-Options"); gotNosniff != "nosniff" {
			t.Fatalf("missing X-Content-Type-Options: nosniff, got %q", gotNosniff)
		}
	}

	// 2. Legitimate passive video/mp4 on /api/v1/stream/ streams inline with sandbox CSP, while /api/v1/files/.../download forces attachment.
	serveCT = "video/mp4"
	serveDisp = "inline"
	serveStatus = http.StatusOK
	serveBody = "MP4DATA"

	streamRec := httptest.NewRecorder()
	if err := cat.ProxyDownload(ctx, streamRec, httptest.NewRequest(http.MethodGet, "/api/v1/stream/tok", nil), actorID, &domain.File{
		ID: fileID, Name: "clip.mp4", ContentType: "video/mp4", Replicas: []string{peerSigner.KeyID()},
	}); err != nil {
		t.Fatalf("ProxyDownload stream mp4: %v", err)
	}
	if !strings.HasPrefix(streamRec.Header().Get("Content-Disposition"), "inline;") || streamRec.Header().Get("Content-Type") != "video/mp4" || streamRec.Header().Get("Content-Security-Policy") != "default-src 'none'; sandbox" {
		t.Fatalf("unexpected passive stream headers: %+v", streamRec.Header())
	}

	dlRec := httptest.NewRecorder()
	if err := cat.ProxyDownload(ctx, dlRec, httptest.NewRequest(http.MethodGet, "/api/v1/files/"+fileID+"/download", nil), actorID, &domain.File{
		ID: fileID, Name: "clip.mp4", ContentType: "video/mp4", Replicas: []string{peerSigner.KeyID()},
	}); err != nil {
		t.Fatalf("ProxyDownload file download: %v", err)
	}
	if !strings.HasPrefix(dlRec.Header().Get("Content-Disposition"), "attachment;") {
		t.Fatalf("expected attachment on /api/v1/files/ download, got %q", dlRec.Header().Get("Content-Disposition"))
	}

	// 3. Upstream 302 redirect to cloud IMDS MUST NOT be followed or proxied!
	var imdsHit atomic.Int32
	imdsMock := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		imdsHit.Add(1)
		_, _ = io.WriteString(w, "AWS_SECRET_ACCESS_KEY=leak")
	}))
	defer imdsMock.Close()

	serveStatus = http.StatusFound
	serveLoc = imdsMock.URL + "/latest/meta-data/iam"
	serveBody = ""

	redirRec := httptest.NewRecorder()
	err := cat.ProxyDownload(ctx, redirRec, httptest.NewRequest(http.MethodGet, "/api/v1/files/"+fileID+"/download", nil), actorID, &domain.File{
		ID: fileID, Name: "clip.mp4", ContentType: "video/mp4", Replicas: []string{peerSigner.KeyID()},
	})
	if !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound when upstream replica responds with 302 redirect, got %v", err)
	}
	if imdsHit.Load() != 0 {
		t.Fatal("SECURITY FAILURE: ProxyDownload followed HTTP redirect to SSRF target!")
	}
}

func TestFinding04AndF07_SSRFRedirectAndLoopbackDialGuard(t *testing.T) {
	ctx := context.Background()

	// 1. Default production/non-override mode MUST block loopback, zero-net, link-local/IMDS, and localhost at DialContext!
	dialFn := newSafePeerDialContext(false)
	for _, blockedAddr := range []string{
		"127.0.0.1:8080",
		"127.0.1.1:8443",
		"[::1]:8443",
		"localhost:8080",
		"api.localhost:8080",
		"0.0.0.0:8080",
		"0.0.0.1:8080",
		"169.254.169.254:80",
		"[fe80::1]:8080",
		"224.0.0.251:5353",
	} {
		if conn, err := dialFn(ctx, "tcp", blockedAddr); err == nil {
			_ = conn.Close()
			t.Fatalf("SECURITY FAILURE: newSafePeerDialContext(false) allowed %s", blockedAddr)
		}
	}

	// 2. AcceptPairing on a LAN node MUST reject loopback and link-local URLs with ErrValidation (400, not 500).
	store := memory.NewStore()
	signer, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	self := BuildLocalNodeInfo(signer, "LAN-Node", "lan-node", []string{"https://192.168.1.10:8443"}, true)
	reg := NewPeerRegistry(self, nil)
	pairing, _ := NewPairingService(ctx, reg, store.TrustedPeers(), signer, nil)

	for _, badURL := range []string{
		"http://127.0.0.1:9090",
		"https://localhost:8443",
		"http://[::1]:8080",
		"http://169.254.169.254",
		"http://0.0.0.1:8080",
	} {
		if _, err := pairing.AcceptPairing(ctx, AcceptPairingInput{PeerURL: badURL, Code: "123456"}); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("expected ErrValidation for SSRF peer_url %q, got %v", badURL, err)
		}
	}

	// 3. NewPeerHTTPClient and AcceptPairing MUST NOT follow HTTP redirects!
	var ssrfTargetHits atomic.Int32
	ssrfTarget := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ssrfTargetHits.Add(1)
		_, _ = io.WriteString(w, "INTERNAL_SECRET_BODY_DO_NOT_ECHO")
	}))
	defer ssrfTarget.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, ssrfTarget.URL+"/secret", http.StatusTemporaryRedirect)
	}))
	defer redirector.Close()

	defer SetAllowLoopbackPeersForTest(true)()
	client := NewPeerHTTPClient(nil, 2*time.Second)
	resp, err := client.Get(redirector.URL + "/api/v1/mesh/self")
	if err != nil {
		t.Fatalf("NewPeerHTTPClient GET redirector: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusTemporaryRedirect || ssrfTargetHits.Load() != 0 {
		t.Fatalf("NewPeerHTTPClient followed 307 redirect! status=%d hits=%d", resp.StatusCode, ssrfTargetHits.Load())
	}

	_, pairErr := pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL: redirector.URL,
		Code:    "123456",
	})
	if !errors.Is(pairErr, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation when peer returns 307 redirect during AcceptPairing, got %v", pairErr)
	}
	if ssrfTargetHits.Load() != 0 {
		t.Fatal("SECURITY FAILURE: AcceptPairing followed 307 redirect to SSRF target!")
	}
	if strings.Contains(pairErr.Error(), "INTERNAL_SECRET_BODY_DO_NOT_ECHO") {
		t.Fatalf("AcceptPairing leaked upstream body in error: %v", pairErr)
	}
}

func TestF06_CatalogSyncAndReceiveBlobSanitizeFileMetadata(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	localStore, _ := storage.NewLocalStorage(t.TempDir())
	fileSvc := service.NewFileService(store.Files(), store.Shares(), localStore, nil)

	signer, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	self := BuildLocalNodeInfo(signer, "Node-A", "goshare-a", []string{"https://192.168.1.10:8443"}, true)
	reg := NewPeerRegistry(self, nil)
	cat, err := NewCatalogService(nil, reg, store.Files(), fileSvc, nil)
	if err != nil {
		t.Fatalf("NewCatalogService: %v", err)
	}

	ownerID := "11111111-1111-4111-8111-111111111111"
	syncFileID := "22222222-2222-4222-8222-222222222222"
	blobFileID := "33333333-3333-4333-8333-333333333333"
	now := time.Now().UTC()

	// 1. HandleSyncCatalog with traversal, leading slash, Windows backslashes, and control characters.
	_, err = cat.HandleSyncCatalog(ctx, CatalogSyncPayload{
		Files: []domain.File{
			{
				ID:          syncFileID,
				OwnerID:     ownerID,
				Name:        "../../etc\\evil\x00\r\n.bashrc",
				FolderPath:  "/../team\\..\\secret\x07/docs/../../sub/",
				ContentType: "text/plain\r\nX-Injected: 1",
				CreatedAt:   now,
				UpdatedAt:   now,
			},
		},
	})
	if err != nil {
		t.Fatalf("HandleSyncCatalog: %v", err)
	}

	synced, err := store.Files().GetByID(ctx, syncFileID)
	if err != nil {
		t.Fatalf("GetByID(syncFileID): %v", err)
	}
	if strings.Contains(synced.Name, "..") || strings.ContainsAny(synced.Name, `/\`) || strings.ContainsAny(synced.Name, "\x00\r\n") {
		t.Fatalf("unsanitized synced Name: %q", synced.Name)
	}
	if strings.Contains(synced.FolderPath, "..") || strings.HasPrefix(synced.FolderPath, "/") || strings.Contains(synced.FolderPath, `\`) || strings.ContainsAny(synced.FolderPath, "\x00\x07\r\n") {
		t.Fatalf("unsanitized synced FolderPath: %q", synced.FolderPath)
	}
	if strings.ContainsAny(synced.ContentType, "\r\n") {
		t.Fatalf("unsanitized synced ContentType: %q", synced.ContentType)
	}

	// 2. ReceiveBlob with traversal metadata + pure ".." filename rejection.
	payload := []byte("clean-blob-bytes")
	sum384 := sha512.Sum384(payload)
	hex384 := hex.EncodeToString(sum384[:])

	if _, err := cat.ReceiveBlob(ctx, ReceiveBlobMeta{
		File: domain.File{
			ID:             blobFileID,
			OwnerID:        ownerID,
			Name:           "../..",
			Size:           int64(len(payload)),
			EncryptionMode: domain.EncryptionNone,
		},
	}, hex384, bytes.NewReader(payload)); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ReceiveBlob to reject pure traversal filename '../..', got %v", err)
	}

	storedBlob, err := cat.ReceiveBlob(ctx, ReceiveBlobMeta{
		File: domain.File{
			ID:             blobFileID,
			OwnerID:        ownerID,
			Name:           "..\\..\\report\x00.pdf",
			FolderPath:     "/C:\\Windows\\..\\projects\\alpha/",
			Size:           int64(len(payload)),
			EncryptionMode: domain.EncryptionNone,
		},
	}, hex384, bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("ReceiveBlob valid payload: %v", err)
	}
	if storedBlob.Name != "report.pdf" {
		t.Fatalf("expected sanitized Name 'report.pdf', got %q", storedBlob.Name)
	}
	if storedBlob.FolderPath != "Windows/projects/alpha" {
		t.Fatalf("expected sanitized FolderPath 'Windows/projects/alpha', got %q", storedBlob.FolderPath)
	}
}

func TestP0PairingUX_FreshHTTPSNodesPairOnCustomPortWithoutPort8080AndEnforcePin(t *testing.T) {
	defer SetAllowLoopbackPeersForTest(true)()
	ctx := context.Background()

	signerA, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	signerB, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)

	mgrA, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		NodeID:     signerA.KeyID(),
		Hostnames:  []string{"node-a.local"},
		IPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager A: %v", err)
	}

	storeA := memory.NewStore()
	storeB := memory.NewStore()

	var (
		pairA        *PairingService
		httpsURLA    string
		completeHits atomic.Int32
	)
	muxA := http.NewServeMux()
	// Mount ONLY HTTPS /api/v1/mesh/self and /api/v1/mesh/pair/complete on Node A's custom port (ZERO :8080 listener!).
	muxA.HandleFunc("/api/v1/mesh/self", func(w http.ResponseWriter, r *http.Request) {
		info := pairA.registry.Self()
		att, err := SignCAAttestation(signerA, info.NodeID, mgrA.CACertPEM(), pairA.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		info.CAAttestation = att
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(info)
	})
	muxA.HandleFunc("/api/v1/mesh/pair/complete", func(w http.ResponseWriter, r *http.Request) {
		completeHits.Add(1)
		var req PairingCompleteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := pairA.CompletePairing(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	httpsURLA = startHTTPSNodeTestServer(t, mgrA, muxA)

	regA := NewPeerRegistry(BuildLocalNodeInfo(signerA, "Desktop-A", "node-a", []string{httpsURLA}, true), nil)
	pairA, err = NewPairingService(ctx, regA, storeA.TrustedPeers(), signerA, mgrA.CACertPEM())
	if err != nil {
		t.Fatalf("NewPairingService A: %v", err)
	}
	// Point fallback HTTP bootstrap at a dead port to prove pairing succeeds purely over the HTTPS port!
	regB := NewPeerRegistry(BuildLocalNodeInfo(signerB, "Desktop-B", "node-b", []string{"https://127.0.0.1:19443"}, true), nil)
	pairB, err := NewPairingService(ctx, regB, storeB.TrustedPeers(), signerB, nil)
	if err != nil {
		t.Fatalf("NewPairingService B: %v", err)
	}
	pairB.SetCABootstrapPort("1")

	offer, err := pairA.StartPairing(ctx, 300)
	if err != nil {
		t.Fatalf("StartPairing A: %v", err)
	}

	// 1. Wrong ExpectedRootCAFP MUST abort with ErrValidation (400, NOT 500) BEFORE transmitting the 6-digit code!
	_, pinErr := pairB.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:          httpsURLA,
		Code:             offer.Code,
		ExpectedRootCAFP: strings.Repeat("f", 64),
	})
	if !errors.Is(pinErr, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation on CA pin mismatch, got %v", pinErr)
	}
	if completeHits.Load() != 0 {
		t.Fatal("SECURITY FAILURE: 6-digit pairing code was sent despite Root CA pin mismatch!")
	}

	// 2. Fresh LAN pairing with blank optional CA pin (ExpectedRootCAFP == "") succeeds cleanly over TLS 1.3!
	paired, err := pairB.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL: httpsURLA,
		Code:    offer.Code,
	})
	if err != nil {
		t.Fatalf("AcceptPairing with blank optional CA pin failed: %v", err)
	}
	if paired.NodeID != signerA.KeyID() {
		t.Fatalf("paired.NodeID = %q, want %q", paired.NodeID, signerA.KeyID())
	}
	if !bytes.Equal(bytes.TrimSpace(paired.CACertPEM), bytes.TrimSpace(mgrA.CACertPEM())) {
		t.Fatal("expected Node A's Root CA PEM to be pinned on Node B")
	}
}

func TestM1_AcceptPairingEnforcesExpectedRootCAFPPreHandshake(t *testing.T) {
	defer SetAllowLoopbackPeersForTest(true)()
	ctx := context.Background()

	signerA, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	signerB, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	signerMITM, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)

	mgrA, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		NodeID:     signerA.KeyID(),
		Hostnames:  []string{"node-a.local"},
		IPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager A: %v", err)
	}
	mgrMITM, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		NodeID:     signerMITM.KeyID(),
		Hostnames:  []string{"mitm.local"},
		IPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager MITM: %v", err)
	}

	storeA := memory.NewStore()
	storeB := memory.NewStore()

	var pairA *PairingService
	var httpsURLA string
	muxA := http.NewServeMux()
	muxA.HandleFunc("/api/v1/mesh/self", func(w http.ResponseWriter, r *http.Request) {
		info := pairA.registry.Self()
		att, err := SignCAAttestation(signerA, info.NodeID, mgrA.CACertPEM(), pairA.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		info.CAAttestation = att
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(info)
	})
	muxA.HandleFunc("/api/v1/mesh/pair/complete", func(w http.ResponseWriter, r *http.Request) {
		var req PairingCompleteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := pairA.CompletePairing(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	httpsURLA = startHTTPSNodeTestServer(t, mgrA, muxA)

	regA := NewPeerRegistry(BuildLocalNodeInfo(signerA, "Node-A", "node-a", []string{httpsURLA}, true), nil)
	pairA, err = NewPairingService(ctx, regA, storeA.TrustedPeers(), signerA, mgrA.CACertPEM())
	if err != nil {
		t.Fatalf("NewPairingService A: %v", err)
	}
	offer, err := pairA.StartPairing(ctx, 300)
	if err != nil {
		t.Fatalf("StartPairing A: %v", err)
	}
	if offer.RootCAFingerprint256 == "" {
		t.Fatal("expected non-empty RootCAFingerprint256 on TLS node offer")
	}

	regB := NewPeerRegistry(BuildLocalNodeInfo(signerB, "Node-B", "node-b", []string{"https://127.0.0.1:19444"}, true), nil)
	pairB, err := NewPairingService(ctx, regB, storeB.TrustedPeers(), signerB, nil)
	if err != nil {
		t.Fatalf("NewPairingService B: %v", err)
	}
	pairB.SetCABootstrapPort("1")

	// (a) Cleartext http:// peerURL MUST be rejected upfront with *domain.ValidationError and 0 requests sent!
	var cleartextHits atomic.Int32
	cleartextSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cleartextHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer cleartextSrv.Close()

	for _, rawHTTP := range []string{cleartextSrv.URL, strings.Replace(cleartextSrv.URL, "http://", "HTTP://", 1)} {
		_, httpErr := pairB.AcceptPairing(ctx, AcceptPairingInput{
			PeerURL:          rawHTTP,
			Code:             offer.Code,
			ExpectedRootCAFP: offer.RootCAFingerprint256,
		})
		var valErr *domain.ValidationError
		if !errors.As(httpErr, &valErr) || !errors.Is(httpErr, domain.ErrValidation) {
			t.Fatalf("expected *domain.ValidationError for cleartext URL %q with ExpectedRootCAFP, got %T (%v)", rawHTTP, httpErr, httpErr)
		}
	}
	if hits := cleartextHits.Load(); hits != 0 {
		t.Fatalf("SECURITY FAILURE (M1a): cleartext HTTP server received %d request(s) when ExpectedRootCAFP was set!", hits)
	}

	// Short/degenerate ExpectedRootCAFP (e.g. ":::") must also fail upfront with *domain.ValidationError and 0 requests.
	for _, badFP := range []string{":::", "deadbeef"} {
		_, badErr := pairB.AcceptPairing(ctx, AcceptPairingInput{
			PeerURL:          httpsURLA,
			Code:             offer.Code,
			ExpectedRootCAFP: badFP,
		})
		var valErr *domain.ValidationError
		if !errors.As(badErr, &valErr) {
			t.Fatalf("expected *domain.ValidationError for malformed ExpectedRootCAFP %q, got %v", badFP, badErr)
		}
	}

	// (b) Mismatched-CA HTTPS MITM server MUST NEVER receive /api/v1/mesh/pair/complete or the 6-digit code!
	var (
		mitmPairCompleteHits atomic.Int32
		mitmCodeLeaked       atomic.Bool
		mitmServeMode        atomic.Int32 // 0 = serve MITM CA, 1 = 404 bootstrap endpoints
	)
	muxMITM := http.NewServeMux()
	inspectForCode := func(r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		if strings.Contains(string(body), offer.Code) || strings.Contains(r.URL.RawQuery, offer.Code) {
			mitmCodeLeaked.Store(true)
		}
	}
	muxMITM.HandleFunc("/api/v1/mesh/self", func(w http.ResponseWriter, r *http.Request) {
		inspectForCode(r)
		if mitmServeMode.Load() == 1 {
			http.NotFound(w, r)
			return
		}
		att, _ := SignCAAttestation(signerMITM, signerMITM.KeyID(), mgrMITM.CACertPEM(), time.Now().UTC())
		info := BuildLocalNodeInfo(signerMITM, "MITM-Node", "mitm", nil, true)
		info.CAAttestation = att
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(info)
	})
	muxMITM.HandleFunc("/ca.crt", func(w http.ResponseWriter, r *http.Request) {
		inspectForCode(r)
		if mitmServeMode.Load() == 1 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/x-pem-file")
		_, _ = w.Write(mgrMITM.CACertPEM())
	})
	muxMITM.HandleFunc("/api/v1/mesh/pair/complete", func(w http.ResponseWriter, r *http.Request) {
		mitmPairCompleteHits.Add(1)
		inspectForCode(r)
		http.Error(w, "captured", http.StatusUnauthorized)
	})
	httpsURLMITM := startHTTPSNodeTestServer(t, mgrMITM, muxMITM)

	// Subcase b1: MITM serves its own mismatched Root CA.
	mitmServeMode.Store(0)
	_, mitmErr1 := pairB.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:          httpsURLMITM,
		Code:             offer.Code,
		ExpectedRootCAFP: offer.RootCAFingerprint256,
	})
	var valErr1 *domain.ValidationError
	if !errors.As(mitmErr1, &valErr1) {
		t.Fatalf("expected *domain.ValidationError on mismatched MITM Root CA, got %v", mitmErr1)
	}
	if mitmPairCompleteHits.Load() != 0 || mitmCodeLeaked.Load() {
		t.Fatalf("SECURITY FAILURE (M1b-1): MITM server received pairing code! pairHits=%d codeLeaked=%v",
			mitmPairCompleteHits.Load(), mitmCodeLeaked.Load())
	}

	// Subcase b2: MITM 404s all CA bootstrap endpoints hoping client falls back to doPairRequest(nil).
	mitmServeMode.Store(1)
	_, mitmErr2 := pairB.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:          httpsURLMITM,
		Code:             offer.Code,
		ExpectedRootCAFP: offer.RootCAFingerprint256,
	})
	var valErr2 *domain.ValidationError
	if !errors.As(mitmErr2, &valErr2) {
		t.Fatalf("expected *domain.ValidationError when CA bootstrap fails with ExpectedRootCAFP set, got %v", mitmErr2)
	}
	if mitmPairCompleteHits.Load() != 0 || mitmCodeLeaked.Load() {
		t.Fatalf("SECURITY FAILURE (M1b-2): MITM server received pairing code when bootstrap failed! pairHits=%d codeLeaked=%v",
			mitmPairCompleteHits.Load(), mitmCodeLeaked.Load())
	}

	// Subcase b3: 2-legged relay MITM replays Node A's REAL ca.crt on plain HTTP bootstrap while terminating TLS with mgrMITM.
	_, relayBootstrapPort := startHTTPRedirectBootstrapServer(t, httpsURLMITM, mgrA.CACertPEM())
	pairB.SetCABootstrapPort(relayBootstrapPort)
	_, mitmErr3 := pairB.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:          httpsURLMITM,
		Code:             offer.Code,
		ExpectedRootCAFP: offer.RootCAFingerprint256,
	})
	var valErr3 *domain.ValidationError
	if !errors.As(mitmErr3, &valErr3) {
		t.Fatalf("expected *domain.ValidationError on 2-legged relay MITM TLS mismatch, got %v", mitmErr3)
	}
	if mitmPairCompleteHits.Load() != 0 || mitmCodeLeaked.Load() {
		t.Fatalf("SECURITY FAILURE (M1b-3): 2-legged relay MITM received pairing code! pairHits=%d codeLeaked=%v",
			mitmPairCompleteHits.Load(), mitmCodeLeaked.Load())
	}

	// Finally, Node A's offer.Code is completely unconsumed and pairs cleanly against the real Node A HTTPS endpoint!
	pairB.SetCABootstrapPort("1")
	paired, err := pairB.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:          httpsURLA,
		Code:             offer.Code,
		ExpectedRootCAFP: offer.RootCAFingerprint256,
	})
	if err != nil {
		t.Fatalf("legitimate AcceptPairing with matching ExpectedRootCAFP failed: %v", err)
	}
	if paired.NodeID != signerA.KeyID() {
		t.Fatalf("paired.NodeID = %q, want %q", paired.NodeID, signerA.KeyID())
	}
}
