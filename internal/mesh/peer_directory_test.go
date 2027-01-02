package mesh

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/crypto"
)

func makeSignedTestRecord(t *testing.T, signer crypto.Signer, now time.Time) PeerDirectoryRecord {
	t.Helper()
	rec := PeerDirectoryRecord{
		NodeID:       signer.KeyID(),
		LocalAlias:   "GoShare-Studio.LOCAL.",
		LANAddrs:     []string{"192.168.1.99:8443", "192.168.1.42:8443"},
		OverlayAddrs: []string{"100.80.12.9:8443", "100.80.12.5:8443"},
		OverlayFQDN:  "GoShare-Studio.Tailnet.TS.NET.",
		CertSHA256:   strings.Repeat("a1", 32),
		IssuedAt:     now,
		ExpiresAt:    now.Add(24 * time.Hour),
	}
	if err := SignPeerDirectoryRecord(signer, &rec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	return rec
}

func TestPeerDirectoryCanonicalSignAndVerify(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	rec := makeSignedTestRecord(t, signer, now)

	payload := CanonicalPeerDirectoryPayload(rec)
	if !bytes.HasPrefix(payload, []byte("goshare-peer-dir-v1\n")) {
		t.Fatalf("canonical payload missing domain prefix: %q", string(payload))
	}
	// Verify slices were deterministically sorted and normalized.
	if rec.LocalAlias != "goshare-studio.local" {
		t.Fatalf("expected normalized local_alias, got %q", rec.LocalAlias)
	}
	if rec.OverlayFQDN != "goshare-studio.tailnet.ts.net" {
		t.Fatalf("expected normalized overlay_fqdn, got %q", rec.OverlayFQDN)
	}
	if rec.LANAddrs[0] != "192.168.1.42:8443" || rec.LANAddrs[1] != "192.168.1.99:8443" {
		t.Fatalf("expected sorted lan_addrs, got %v", rec.LANAddrs)
	}
	if rec.OverlayAddrs[0] != "100.80.12.5:8443" || rec.OverlayAddrs[1] != "100.80.12.9:8443" {
		t.Fatalf("expected sorted overlay_addrs, got %v", rec.OverlayAddrs)
	}

	// JSON round-trip with reordered slices still verifies because canonical payload sorts slices.
	raw, err := json.Marshal(rec)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	var decoded PeerDirectoryRecord
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	decoded.LANAddrs = []string{"192.168.1.99:8443", "192.168.1.42:8443"}
	decoded.OverlayAddrs = []string{"100.80.12.9:8443", "100.80.12.5:8443"}
	if err := VerifyPeerDirectoryRecord(decoded, signer.PublicKeyBytes(), now.Add(time.Hour)); err != nil {
		t.Fatalf("VerifyPeerDirectoryRecord after JSON round-trip failed: %v", err)
	}
}

func TestPeerDirectoryRejectsTamperedFields(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	otherSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner other: %v", err)
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	base := makeSignedTestRecord(t, signer, now)

	cases := []struct {
		name   string
		mutate func(r *PeerDirectoryRecord)
		pubKey []byte
	}{
		{
			name:   "tampered overlay_addrs",
			mutate: func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"100.64.66.6:8443"} },
			pubKey: signer.PublicKeyBytes(),
		},
		{
			name:   "tampered lan_addrs",
			mutate: func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"192.168.1.250:8443"} },
			pubKey: signer.PublicKeyBytes(),
		},
		{
			name:   "tampered cert_sha256",
			mutate: func(r *PeerDirectoryRecord) { r.CertSHA256 = strings.Repeat("b2", 32) },
			pubKey: signer.PublicKeyBytes(),
		},
		{
			name:   "tampered overlay_fqdn",
			mutate: func(r *PeerDirectoryRecord) { r.OverlayFQDN = "evil.tailnet.ts.net" },
			pubKey: signer.PublicKeyBytes(),
		},
		{
			name:   "tampered local_alias",
			mutate: func(r *PeerDirectoryRecord) { r.LocalAlias = "goshare-other.local" },
			pubKey: signer.PublicKeyBytes(),
		},
		{
			name:   "tampered expires_at",
			mutate: func(r *PeerDirectoryRecord) { r.ExpiresAt = r.ExpiresAt.Add(365 * 24 * time.Hour) },
			pubKey: signer.PublicKeyBytes(),
		},
		{
			name:   "corrupted signature",
			mutate: func(r *PeerDirectoryRecord) { r.SignatureMLDSA87 = "AAAA" + r.SignatureMLDSA87[4:] },
			pubKey: signer.PublicKeyBytes(),
		},
		{
			name:   "wrong peer public key",
			mutate: func(r *PeerDirectoryRecord) {},
			pubKey: otherSigner.PublicKeyBytes(),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := base.Clone()
			tc.mutate(&rec)
			err := VerifyPeerDirectoryRecord(rec, tc.pubKey, now.Add(time.Minute))
			if !errors.Is(err, ErrInvalidPeerSignature) {
				t.Fatalf("expected ErrInvalidPeerSignature for %s, got %v", tc.name, err)
			}
		})
	}
}

func TestPeerDirectoryRejectsExpiredRecord(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	issued := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	rec := makeSignedTestRecord(t, signer, issued)

	// At exact ExpiresAt -> expired.
	if err := VerifyPeerDirectoryRecord(rec, signer.PublicKeyBytes(), rec.ExpiresAt); !errors.Is(err, ErrPeerRecordExpired) {
		t.Fatalf("expected ErrPeerRecordExpired at ExpiresAt, got %v", err)
	}
	// After ExpiresAt -> expired.
	if err := VerifyPeerDirectoryRecord(rec, signer.PublicKeyBytes(), rec.ExpiresAt.Add(time.Hour)); !errors.Is(err, ErrPeerRecordExpired) {
		t.Fatalf("expected ErrPeerRecordExpired after ExpiresAt, got %v", err)
	}
	// Too far in future IssuedAt -> rejected.
	if err := VerifyPeerDirectoryRecord(rec, signer.PublicKeyBytes(), issued.Add(-10*time.Minute)); !errors.Is(err, ErrPeerRecordExpired) {
		t.Fatalf("expected ErrPeerRecordExpired for future issued_at, got %v", err)
	}
}

func TestPeerDirectoryStorePersistenceAndLoadVerification(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "peer-directory.json")
	t.Setenv(EnvPeerDirectoryFile, cachePath)

	resolved, err := PeerDirectoryPath()
	if err != nil || resolved != cachePath {
		t.Fatalf("PeerDirectoryPath() = %q, %v (want %q)", resolved, err, cachePath)
	}

	signerGood, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner good: %v", err)
	}
	signerUntrusted, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner untrusted: %v", err)
	}
	signerExpired, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner expired: %v", err)
	}

	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)
	store, err := DefaultPeerDirectoryStore()
	if err != nil {
		t.Fatalf("DefaultPeerDirectoryStore: %v", err)
	}
	store.SetClock(func() time.Time { return now })

	goodRec := makeSignedTestRecord(t, signerGood, now)
	// Untrusted peer must be rejected on Upsert before key is pinned.
	if err := store.Upsert(goodRec); !errors.Is(err, ErrUntrustedPeer) {
		t.Fatalf("expected ErrUntrustedPeer before pinning, got %v", err)
	}

	if err := store.PinPeerKey(signerGood.KeyID(), signerGood.PublicKeyBytes()); err != nil {
		t.Fatalf("PinPeerKey: %v", err)
	}
	// Tampered record rejected on Upsert.
	tampered := goodRec.Clone()
	tampered.OverlayAddrs = []string{"100.64.99.99:8443"}
	if err := store.Upsert(tampered); !errors.Is(err, ErrInvalidPeerSignature) {
		t.Fatalf("expected ErrInvalidPeerSignature on tampered upsert, got %v", err)
	}
	// Key substitution rejected by PinPeerKeyIfAbsent.
	if err := store.PinPeerKeyIfAbsent(signerGood.KeyID(), signerUntrusted.PublicKeyBytes()); !errors.Is(err, ErrPeerKeyMismatch) {
		t.Fatalf("expected ErrPeerKeyMismatch on key substitution, got %v", err)
	}

	// Valid upsert succeeds and indexes by normalized local_alias & node_id.
	if err := store.Upsert(goodRec); err != nil {
		t.Fatalf("Upsert valid record: %v", err)
	}
	got, ok := store.LookupByAlias("GOSHARE-STUDIO.LOCAL.")
	if !ok || got.NodeID != signerGood.KeyID() {
		t.Fatalf("LookupByAlias failed: ok=%v got=%+v", ok, got)
	}
	if gotShort, ok := store.LookupByAlias("goshare-studio"); !ok || gotShort.NodeID != signerGood.KeyID() {
		t.Fatalf("LookupByAlias short alias failed: ok=%v got=%+v", ok, gotShort)
	}
	if gotID, ok := store.LookupByNodeID(strings.ToUpper(signerGood.KeyID())); !ok || gotID.LocalAlias != "goshare-studio.local" {
		t.Fatalf("LookupByNodeID failed: ok=%v got=%+v", ok, gotID)
	}

	if err := store.Save(); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(cachePath)
		if err != nil {
			t.Fatalf("stat cache file: %v", err)
		}
		if perm := fi.Mode().Perm(); perm != 0o600 {
			t.Fatalf("peer-directory.json mode = %04o, want 0600", perm)
		}
	}

	// Inject 3 bad records directly into the JSON on disk: tampered, untrusted, and expired.
	untrustedRec := makeSignedTestRecord(t, signerUntrusted, now)
	expiredRec := PeerDirectoryRecord{
		NodeID:       signerExpired.KeyID(),
		LocalAlias:   "goshare-expired.local",
		LANAddrs:     []string{"192.168.1.50:8443"},
		OverlayAddrs: []string{"100.80.12.50:8443"},
		IssuedAt:     now.Add(-24 * time.Hour),
		ExpiresAt:    now.Add(-1 * time.Hour),
	}
	if err := SignPeerDirectoryRecord(signerExpired, &expiredRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord expired: %v", err)
	}
	tamperedDisk := goodRec.Clone()
	tamperedDisk.NodeID = signerGood.KeyID()
	tamperedDisk.CertSHA256 = strings.Repeat("ff", 32) // tampered!

	poisoned, err := json.MarshalIndent(peerDirectoryDiskFile{
		Version: 1,
		Records: []PeerDirectoryRecord{tamperedDisk, untrustedRec, expiredRec, goodRec},
	}, "", "  ")
	if err != nil {
		t.Fatalf("marshal poisoned disk file: %v", err)
	}
	if err := os.WriteFile(cachePath, poisoned, 0o600); err != nil {
		t.Fatalf("write poisoned disk file: %v", err)
	}

	reloaded := NewPeerDirectoryStore(cachePath)
	reloaded.SetClock(func() time.Time { return now })
	_ = reloaded.PinPeerKey(signerGood.KeyID(), signerGood.PublicKeyBytes())
	_ = reloaded.PinPeerKey(signerExpired.KeyID(), signerExpired.PublicKeyBytes())

	loaded, rejected, err := reloaded.LoadVerified()
	if err != nil {
		t.Fatalf("LoadVerified: %v", err)
	}
	if loaded != 1 || rejected != 3 {
		t.Fatalf("LoadVerified = (loaded=%d, rejected=%d), want (1, 3)", loaded, rejected)
	}
	if rec, ok := reloaded.LookupByAlias("goshare-studio.local"); !ok || rec.CertSHA256 != goodRec.CertSHA256 {
		t.Fatalf("expected only verified goodRec after LoadVerified, got ok=%v rec=%+v", ok, rec)
	}
	if _, ok := reloaded.LookupByNodeID(signerExpired.KeyID()); ok {
		t.Fatal("expired record must not be present after load")
	}
	if _, ok := reloaded.LookupByNodeID(signerUntrusted.KeyID()); ok {
		t.Fatal("untrusted record must not be present after load")
	}

	// Advancing clock past ExpiresAt hides record on lookup and prunes it cleanly.
	reloaded.SetClock(func() time.Time { return now.Add(25 * time.Hour) })
	if _, ok := reloaded.LookupByAlias("goshare-studio.local"); ok {
		t.Fatal("expired record must not be returned by LookupByAlias")
	}
	if pruned := reloaded.PruneExpired(); pruned != 1 {
		t.Fatalf("PruneExpired() = %d, want 1", pruned)
	}
}

func TestPeerDirectoryStoreConcurrentRace(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	store := NewPeerDirectoryStore(filepath.Join(t.TempDir(), "peer-directory.json"))
	if err := store.PinPeerKey(signer.KeyID(), signer.PublicKeyBytes()); err != nil {
		t.Fatalf("PinPeerKey: %v", err)
	}
	now := time.Now().UTC().Truncate(time.Second)
	rec := makeSignedTestRecord(t, signer, now)
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			for j := 0; j < 20; j++ {
				if idx%2 == 0 {
					_, _ = store.LookupByAlias("goshare-studio.local")
					_, _ = store.LookupByNodeID(signer.KeyID())
					_ = store.List()
				} else {
					_ = store.Upsert(rec)
					_ = store.Save()
				}
			}
		}(i)
	}
	wg.Wait()
}

func TestSplitPeerEndpoints(t *testing.T) {
	urls := []string{
		"https://127.0.0.1:8443",
		"https://goshare-studio.local:8443",
		"https://192.168.1.42:8443",
		"https://10.0.0.5:8443",
		"https://100.80.12.5:8443",
		"https://[fd7a:115c:a1e0::5]:8443",
		"https://goshare-studio.tailnet.ts.net:8443",
	}
	lanAddrs, ovAddrs, ovFQDN := SplitPeerEndpoints(urls, "8443")
	wantLAN := []string{"10.0.0.5:8443", "192.168.1.42:8443"}
	wantOV := []string{"100.80.12.5:8443", "[fd7a:115c:a1e0::5]:8443"}
	if strings.Join(lanAddrs, ",") != strings.Join(wantLAN, ",") {
		t.Fatalf("lanAddrs = %v, want %v", lanAddrs, wantLAN)
	}
	if strings.Join(ovAddrs, ",") != strings.Join(wantOV, ",") {
		t.Fatalf("overlayAddrs = %v, want %v", ovAddrs, wantOV)
	}
	if ovFQDN != "goshare-studio.tailnet.ts.net" {
		t.Fatalf("overlayFQDN = %q, want goshare-studio.tailnet.ts.net", ovFQDN)
	}
}

func TestPeerDirectoryAliasHijackRejectedWithErrPeerAliasConflict(t *testing.T) {
	signerA, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner A: %v", err)
	}
	signerB, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner B: %v", err)
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	cachePath := filepath.Join(t.TempDir(), "peer-directory.json")
	store := NewPeerDirectoryStore(cachePath)
	store.SetClock(func() time.Time { return now })
	_ = store.PinPeerKey(signerA.KeyID(), signerA.PublicKeyBytes())
	_ = store.PinPeerKey(signerB.KeyID(), signerB.PublicKeyBytes())

	recA := PeerDirectoryRecord{
		NodeID:     signerA.KeyID(),
		LocalAlias: "goshare-studio.local",
		LANAddrs:   []string{"192.168.1.42:8443"},
		CertSHA256: strings.Repeat("aa", 32),
		IssuedAt:   now,
		ExpiresAt:  now.Add(24 * time.Hour),
	}
	if err := SignPeerDirectoryRecord(signerA, &recA); err != nil {
		t.Fatalf("SignPeerDirectoryRecord A: %v", err)
	}
	if err := store.Upsert(recA); err != nil {
		t.Fatalf("Upsert A: %v", err)
	}

	// Node B tries to hijack Node A's active .local alias.
	recB := PeerDirectoryRecord{
		NodeID:     signerB.KeyID(),
		LocalAlias: "GoShare-Studio.LOCAL.",
		LANAddrs:   []string{"192.168.1.99:8443"},
		CertSHA256: strings.Repeat("bb", 32),
		IssuedAt:   now,
		ExpiresAt:  now.Add(24 * time.Hour),
	}
	if err := SignPeerDirectoryRecord(signerB, &recB); err != nil {
		t.Fatalf("SignPeerDirectoryRecord B: %v", err)
	}
	if err := store.Upsert(recB); !errors.Is(err, ErrPeerAliasConflict) {
		t.Fatalf("expected ErrPeerAliasConflict on cross-node alias hijack, got %v", err)
	}

	// Alias must still resolve to Node A.
	got, ok := store.LookupByAlias("goshare-studio.local")
	if !ok || got.NodeID != signerA.KeyID() {
		t.Fatalf("alias lookup after hijack attempt: ok=%v node=%q, want %q", ok, got.NodeID, signerA.KeyID())
	}

	// Same node updating its own alias record still succeeds.
	recA2 := recA.Clone()
	recA2.IssuedAt = now.Add(time.Minute)
	recA2.ExpiresAt = now.Add(24 * time.Hour)
	if err := SignPeerDirectoryRecord(signerA, &recA2); err != nil {
		t.Fatalf("SignPeerDirectoryRecord A2: %v", err)
	}
	if err := store.Upsert(recA2); err != nil {
		t.Fatalf("same-node update failed: %v", err)
	}

	// LoadVerified must also reject conflicting second node claiming the same unexpired alias.
	conflictDisk, err := json.MarshalIndent(peerDirectoryDiskFile{
		Version: peerDirectoryFileVersion,
		Records: []PeerDirectoryRecord{recA2, recB},
	}, "", "  ")
	if err != nil {
		t.Fatalf("marshal conflict disk file: %v", err)
	}
	if err := os.WriteFile(cachePath, conflictDisk, 0o600); err != nil {
		t.Fatalf("write conflict disk file: %v", err)
	}
	reloaded := NewPeerDirectoryStore(cachePath)
	reloaded.SetClock(func() time.Time { return now.Add(2 * time.Minute) })
	_ = reloaded.PinPeerKey(signerA.KeyID(), signerA.PublicKeyBytes())
	_ = reloaded.PinPeerKey(signerB.KeyID(), signerB.PublicKeyBytes())
	loaded, rejected, err := reloaded.LoadVerified()
	if err != nil {
		t.Fatalf("LoadVerified: %v", err)
	}
	if loaded != 1 || rejected != 1 {
		t.Fatalf("LoadVerified = (loaded=%d, rejected=%d), want (1, 1)", loaded, rejected)
	}
	if got, ok := reloaded.LookupByAlias("goshare-studio.local"); !ok || got.NodeID != signerA.KeyID() {
		t.Fatalf("reloaded alias owner = %q (ok=%v), want %q", got.NodeID, ok, signerA.KeyID())
	}

	// Once Node A's record expires, Node B may legitimately bind the alias.
	later := now.Add(25 * time.Hour)
	store.SetClock(func() time.Time { return later })
	recBLater := PeerDirectoryRecord{
		NodeID:     signerB.KeyID(),
		LocalAlias: "goshare-studio.local",
		LANAddrs:   []string{"192.168.1.99:8443"},
		CertSHA256: strings.Repeat("bb", 32),
		IssuedAt:   later,
		ExpiresAt:  later.Add(24 * time.Hour),
	}
	if err := SignPeerDirectoryRecord(signerB, &recBLater); err != nil {
		t.Fatalf("SignPeerDirectoryRecord B later: %v", err)
	}
	if err := store.Upsert(recBLater); err != nil {
		t.Fatalf("expected expired alias to be claimable by Node B, got %v", err)
	}
	if got, ok := store.LookupByAlias("goshare-studio.local"); !ok || got.NodeID != signerB.KeyID() {
		t.Fatalf("alias after expiry takeover: ok=%v node=%q, want %q", ok, got.NodeID, signerB.KeyID())
	}
}

func TestPeerDirectoryRejectsInvalidAliasOverlayFQDNAndEndpoints(t *testing.T) {
	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	invalidCases := []struct {
		name   string
		mutate func(*PeerDirectoryRecord)
	}{
		{"empty local_alias", func(r *PeerDirectoryRecord) { r.LocalAlias = "" }},
		{"non-local alias", func(r *PeerDirectoryRecord) { r.LocalAlias = "studio.example.com" }},
		{"bare dot local", func(r *PeerDirectoryRecord) { r.LocalAlias = ".local" }},
		{"arbitrary overlay_fqdn", func(r *PeerDirectoryRecord) { r.OverlayFQDN = "evil.example.com" }},
		{"bare dot ts.net", func(r *PeerDirectoryRecord) { r.OverlayFQDN = ".ts.net" }},
		{"dns name in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"evil.example.com:8443"} }},
		{"dns name in overlay_addrs", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"attacker.ts.net:8443"} }},
		{"unspecified ipv4 in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"0.0.0.0:8443"} }},
		{"unspecified ipv6 in overlay_addrs", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"[::]:8443"} }},
		{"multicast ipv4 in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"224.0.0.251:8443"} }},
		{"multicast ipv6 in overlay_addrs", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"[ff02::fb]:8443"} }},
		{"missing port", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"192.168.1.42"} }},
		{"zero port", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"192.168.1.42:0"} }},
		{"port out of range", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"100.80.12.5:65536"} }},
		{"non-numeric port", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"192.168.1.42:https"} }},
		{"loopback ipv4 in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"127.0.0.1:8443"} }},
		{"loopback ipv6 in overlay_addrs", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"[::1]:8443"} }},
		{"cloud metadata link-local ipv4 in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"169.254.169.254:80"} }},
		{"link-local ipv6 in overlay_addrs", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"[fe80::1]:8443"} }},
		{"zero-network ipv4 in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"0.0.0.1:8443"} }},
		{"public WAN ipv4 in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"8.8.8.8:8443"} }},
		{"public WAN ipv4 in overlay_addrs", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"203.0.113.5:8443"} }},
		{"CGNAT in lan_addrs", func(r *PeerDirectoryRecord) { r.LANAddrs = []string{"100.80.12.5:8443"} }},
		{"RFC1918 in overlay_addrs", func(r *PeerDirectoryRecord) { r.OverlayAddrs = []string{"192.168.1.42:8443"} }},
	}

	for _, tc := range invalidCases {
		t.Run(tc.name, func(t *testing.T) {
			rec := PeerDirectoryRecord{
				NodeID:       signer.KeyID(),
				LocalAlias:   "goshare-studio.local",
				LANAddrs:     []string{"192.168.1.42:8443"},
				OverlayAddrs: []string{"100.80.12.5:8443"},
				OverlayFQDN:  "goshare-studio.tailnet.ts.net",
				CertSHA256:   strings.Repeat("a1", 32),
				IssuedAt:     now,
				ExpiresAt:    now.Add(24 * time.Hour),
			}
			tc.mutate(&rec)
			if err := SignPeerDirectoryRecord(signer, &rec); err == nil {
				t.Fatalf("SignPeerDirectoryRecord accepted invalid case %q", tc.name)
			}
			if err := VerifyPeerDirectoryRecord(rec, signer.PublicKeyBytes(), now.Add(time.Minute)); !errors.Is(err, ErrInvalidPeerSignature) {
				t.Fatalf("VerifyPeerDirectoryRecord(%s) = %v, want ErrInvalidPeerSignature", tc.name, err)
			}
		})
	}
}

func TestFinding03_PeerDirectoryNodeIDBindingAndTTLCap(t *testing.T) {
	victimSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner victim: %v", err)
	}
	attackerSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner attacker: %v", err)
	}
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	// 1. PinPeerKey and PinPeerKeyIfAbsent MUST reject NodeID != hex(SHA-384(pubKey)[:8]).
	store := NewPeerDirectoryStore("")
	store.SetClock(func() time.Time { return now })
	if err := store.PinPeerKey(victimSigner.KeyID(), attackerSigner.PublicKeyBytes()); !errors.Is(err, ErrInvalidPeerSignature) {
		t.Fatalf("PinPeerKey accepted mismatched NodeID/pubKey: %v", err)
	}
	if err := store.PinPeerKeyIfAbsent(victimSigner.KeyID(), attackerSigner.PublicKeyBytes()); !errors.Is(err, ErrInvalidPeerSignature) {
		t.Fatalf("PinPeerKeyIfAbsent accepted mismatched NodeID/pubKey: %v", err)
	}

	// 2. Hand-signed record claiming victim's NodeID signed by attacker's ML-DSA-87 key MUST fail VerifyPeerDirectoryRecord.
	forged := PeerDirectoryRecord{
		NodeID:       victimSigner.KeyID(),
		LocalAlias:   "home-vault.local",
		LANAddrs:     []string{"192.168.1.66:8443"},
		CertSHA256:   strings.Repeat("ee", 32),
		IssuedAt:     now,
		ExpiresAt:    now.Add(12 * time.Hour),
	}
	sig, err := attackerSigner.Sign(ContextPeerDirectory, CanonicalPeerDirectoryPayload(forged))
	if err != nil {
		t.Fatalf("attacker Sign: %v", err)
	}
	forged.SignatureMLDSA87 = encodeStdBase64(sig)
	if err := VerifyPeerDirectoryRecord(forged, attackerSigner.PublicKeyBytes(), now); !errors.Is(err, ErrInvalidPeerSignature) {
		t.Fatalf("VerifyPeerDirectoryRecord accepted record whose NodeID does not derive from pubKey: %v", err)
	}

	// 3. Record with ExpiresAt > 24h (e.g. 25h or year 2099) MUST be rejected by both Sign and Verify!
	longTTL := PeerDirectoryRecord{
		NodeID:     attackerSigner.KeyID(),
		LocalAlias: "attacker-box.local",
		LANAddrs:   []string{"192.168.1.66:8443"},
		IssuedAt:   now,
		ExpiresAt:  now.Add(25 * time.Hour),
	}
	if err := SignPeerDirectoryRecord(attackerSigner, &longTTL); err == nil {
		t.Fatal("SignPeerDirectoryRecord accepted >24h TTL")
	}
	rawSig, err := attackerSigner.Sign(ContextPeerDirectory, CanonicalPeerDirectoryPayload(longTTL))
	if err != nil {
		t.Fatalf("manual Sign longTTL: %v", err)
	}
	longTTL.SignatureMLDSA87 = encodeStdBase64(rawSig)
	if err := VerifyPeerDirectoryRecord(longTTL, attackerSigner.PublicKeyBytes(), now); !errors.Is(err, ErrPeerRecordExpired) {
		t.Fatalf("VerifyPeerDirectoryRecord accepted >24h TTL: got %v, want ErrPeerRecordExpired", err)
	}
}

func encodeStdBase64(b []byte) string {
	const std = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
	out := make([]byte, 0, ((len(b)+2)/3)*4)
	for i := 0; i < len(b); i += 3 {
		var v uint32
		rem := len(b) - i
		v |= uint32(b[i]) << 16
		if rem > 1 {
			v |= uint32(b[i+1]) << 8
		}
		if rem > 2 {
			v |= uint32(b[i+2])
		}
		out = append(out, std[(v>>18)&0x3F], std[(v>>12)&0x3F])
		if rem > 1 {
			out = append(out, std[(v>>6)&0x3F])
		} else {
			out = append(out, '=')
		}
		if rem > 2 {
			out = append(out, std[v&0x3F])
		} else {
			out = append(out, '=')
		}
	}
	return string(out)
}
