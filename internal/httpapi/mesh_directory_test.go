package httpapi

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/mesh"
	"go-share/internal/presence"
	"go-share/internal/repository/memory"
)

func makeTestRootCAPEM(t *testing.T) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(42),
		Subject:               pkix.Name{CommonName: "Go-Share Test Mesh Root CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestMeshDirectoryHandlerReturnsSignedSelfAndVerifiedPairedPeers(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 15, 14, 0, 0, 0, time.UTC)

	selfSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner self: %v", err)
	}
	pairedSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner paired: %v", err)
	}
	unpairedSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner unpaired: %v", err)
	}

	caPEM := makeTestRootCAPEM(t)
	wantCertSHA256 := mesh.CertSHA256FromPEM(caPEM)

	selfURLs := []string{
		"https://192.168.1.42:8443",
		"https://100.80.12.5:8443",
		"https://[fd7a:115c:a1e0::5]:8443",
		"https://goshare-studio.tailnet.ts.net:8443",
		"https://127.0.0.1:8443",
	}
	selfInfo := mesh.BuildLocalNodeInfo(selfSigner, "Studio", "goshare-studio", selfURLs, true)
	registry := mesh.NewPeerRegistry(selfInfo, nil)
	registry.SetClock(func() time.Time { return now })

	memStore := memory.NewStore()
	pairedPeer := domain.TrustedPeer{
		NodeID:           pairedSigner.KeyID(),
		Name:             "Laptop",
		Hostname:         "goshare-laptop.local",
		BaseURLs:         []string{"https://192.168.1.55:8443", "https://100.80.12.9:8443"},
		SigningAlgorithm: string(crypto.SignMLDSA87),
		SigningPublicKey: pairedSigner.PublicKeyBytes(),
		PairedAt:         now,
	}
	if err := memStore.TrustedPeers().Upsert(ctx, &pairedPeer); err != nil {
		t.Fatalf("upsert paired peer: %v", err)
	}

	pairing, err := mesh.NewPairingService(ctx, registry, memStore.TrustedPeers(), selfSigner, caPEM)
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}
	pairing.SetClock(func() time.Time { return now })

	dirStore := mesh.NewPeerDirectoryStore("")
	dirStore.SetClock(func() time.Time { return now })
	_ = dirStore.PinPeerKey(pairedSigner.KeyID(), pairedSigner.PublicKeyBytes())
	_ = dirStore.PinPeerKey(unpairedSigner.KeyID(), unpairedSigner.PublicKeyBytes())

	pairedRec := mesh.PeerDirectoryRecord{
		NodeID:       pairedSigner.KeyID(),
		LocalAlias:   "goshare-laptop.local",
		LANAddrs:     []string{"192.168.1.55:8443"},
		OverlayAddrs: []string{"100.80.12.9:8443"},
		OverlayFQDN:  "goshare-laptop.tailnet.ts.net",
		CertSHA256:   strings.Repeat("cd", 32),
		IssuedAt:     now,
		ExpiresAt:    now.Add(12 * time.Hour),
	}
	if err := mesh.SignPeerDirectoryRecord(pairedSigner, &pairedRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord paired: %v", err)
	}
	if err := dirStore.Upsert(pairedRec); err != nil {
		t.Fatalf("dirStore.Upsert paired: %v", err)
	}

	// Also insert a record for an unpaired node to verify Directory filters strictly to paired peers.
	unpairedRec := mesh.PeerDirectoryRecord{
		NodeID:     unpairedSigner.KeyID(),
		LocalAlias: "goshare-stranger.local",
		LANAddrs:   []string{"192.168.1.99:8443"},
		IssuedAt:   now,
		ExpiresAt:  now.Add(12 * time.Hour),
	}
	if err := mesh.SignPeerDirectoryRecord(unpairedSigner, &unpairedRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord unpaired: %v", err)
	}
	if err := dirStore.Upsert(unpairedRec); err != nil {
		t.Fatalf("dirStore.Upsert unpaired: %v", err)
	}

	handler := NewMeshDirectoryHandler(MeshDirectoryOptions{
		Registry:       registry,
		Pairing:        pairing,
		DirectoryStore: dirStore,
	})

	// Non-GET must return 405.
	postRec := httptest.NewRecorder()
	handler.ServeHTTP(postRec, httptest.NewRequest(http.MethodPost, "/api/v1/mesh/directory", nil))
	if postRec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /api/v1/mesh/directory status = %d, want 405", postRec.Code)
	}

	// GET returns 200 with self + paired peer (excluding unpaired peer).
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/v1/mesh/directory", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/mesh/directory status = %d, body=%s", rec.Code, rec.Body.String())
	}

	var resp struct {
		Records    []mesh.PeerDirectoryRecord        `json:"records"`
		PublicKeys map[string]crypto.PublicKeyRecord `json:"public_keys"`
	}
	if err := json.NewDecoder(rec.Body).Decode(&resp); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if len(resp.Records) != 2 {
		t.Fatalf("expected 2 records (self + 1 paired peer), got %d: %+v", len(resp.Records), resp.Records)
	}

	byID := make(map[string]mesh.PeerDirectoryRecord, len(resp.Records))
	for _, r := range resp.Records {
		byID[r.NodeID] = r
	}

	gotSelf, ok := byID[selfSigner.KeyID()]
	if !ok {
		t.Fatalf("missing self record in response: %+v", resp.Records)
	}
	if err := mesh.VerifyPeerDirectoryRecord(gotSelf, selfSigner.PublicKeyBytes(), now.Add(time.Minute)); err != nil {
		t.Fatalf("self record ML-DSA-87 verification failed: %v", err)
	}
	if gotSelf.LocalAlias != "goshare-studio.local" {
		t.Fatalf("self local_alias = %q, want goshare-studio.local", gotSelf.LocalAlias)
	}
	if strings.Join(gotSelf.LANAddrs, ",") != "192.168.1.42:8443" {
		t.Fatalf("self lan_addrs = %v, want [192.168.1.42:8443]", gotSelf.LANAddrs)
	}
	if strings.Join(gotSelf.OverlayAddrs, ",") != "100.80.12.5:8443,[fd7a:115c:a1e0::5]:8443" {
		t.Fatalf("self overlay_addrs = %v, want [100.80.12.5:8443 [fd7a:115c:a1e0::5]:8443]", gotSelf.OverlayAddrs)
	}
	if gotSelf.OverlayFQDN != "goshare-studio.tailnet.ts.net" {
		t.Fatalf("self overlay_fqdn = %q, want goshare-studio.tailnet.ts.net", gotSelf.OverlayFQDN)
	}
	if gotSelf.CertSHA256 != wantCertSHA256 {
		t.Fatalf("self cert_sha256 = %q, want %q", gotSelf.CertSHA256, wantCertSHA256)
	}

	gotPaired, ok := byID[pairedSigner.KeyID()]
	if !ok {
		t.Fatalf("missing paired peer record in response: %+v", resp.Records)
	}
	if err := mesh.VerifyPeerDirectoryRecord(gotPaired, pairedSigner.PublicKeyBytes(), now.Add(time.Minute)); err != nil {
		t.Fatalf("paired peer record verification failed: %v", err)
	}
	if _, leaked := byID[unpairedSigner.KeyID()]; leaked {
		t.Fatal("unpaired peer record must not be exposed by GET /api/v1/mesh/directory")
	}
}

func TestNearbyHandlerStageCLANVsOverlayAndOverlayFQDN(t *testing.T) {
	now := time.Date(2026, 6, 15, 14, 0, 0, 0, time.UTC)

	selfSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner self: %v", err)
	}
	dirPeerSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner dir peer: %v", err)
	}

	selfInfo := mesh.BuildLocalNodeInfo(selfSigner, "LocalBox", "goshare-localbox", []string{"https://192.168.1.10:8443"}, true)
	reg := mesh.NewPeerRegistry(selfInfo, nil)
	reg.SetClock(func() time.Time { return now })

	// 1. Direct LAN peer (no overlay).
	reg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: "peer-lan-only",
		Name:   "Office Mac",
		OS:     "darwin",
		Paired: true,
		URLs:   []string{"https://192.168.1.42:8443"},
	})
	// 2. Peer reached via Tailscale CGNAT IP.
	reg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: "peer-overlay-cgnat",
		Name:   "Home NAS",
		OS:     "linux",
		Paired: true,
		URLs:   []string{"https://100.80.12.5:8443"},
	})
	// 3. Peer reached via Tailscale MagicDNS .ts.net FQDN.
	reg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: "peer-overlay-tsnet",
		Name:   "Studio Tower",
		OS:     "linux",
		Paired: true,
		URLs:   []string{"https://goshare-studio.tailnet.ts.net:8443"},
	})
	// 4. Peer reached via RFC 9476 .internal FQDN.
	reg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: "peer-overlay-internal",
		Name:   "Build Box",
		OS:     "linux",
		Paired: true,
		URLs:   []string{"https://build.corp.internal:8443"},
	})
	// 5. Peer reached on LAN direct, but also advertises .ts.net overlay FQDN.
	reg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: "peer-lan-with-overlay-fqdn",
		Name:   "Hybrid Laptop",
		OS:     "darwin",
		Paired: true,
		URLs:   []string{"https://192.168.1.88:8443", "https://hybrid-laptop.tailnet.ts.net:8443"},
	})
	// 6. Peer with only .local URL in registry, enriched from verified PeerDirectoryStore with overlay_fqdn.
	reg.UpsertDiscovered(mesh.NodeInfo{
		NodeID: dirPeerSigner.KeyID(),
		Name:   "Remote Studio",
		OS:     "darwin",
		Paired: true,
		URLs:   []string{"https://goshare-remote.local:8443"},
	})

	dirStore := mesh.NewPeerDirectoryStore("")
	dirStore.SetClock(func() time.Time { return now })
	_ = dirStore.PinPeerKey(dirPeerSigner.KeyID(), dirPeerSigner.PublicKeyBytes())
	dirRec := mesh.PeerDirectoryRecord{
		NodeID:       dirPeerSigner.KeyID(),
		LocalAlias:   "goshare-remote.local",
		OverlayAddrs: []string{"100.80.12.77:8443"},
		OverlayFQDN:  "goshare-remote.tailnet.ts.net",
		IssuedAt:     now,
		ExpiresAt:    now.Add(24 * time.Hour),
	}
	if err := mesh.SignPeerDirectoryRecord(dirPeerSigner, &dirRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	if err := dirStore.Upsert(dirRec); err != nil {
		t.Fatalf("dirStore.Upsert: %v", err)
	}

	pres := presence.NewRegistry(0)
	h := &nearbyHandler{
		meshRegistry:  reg,
		peerDirectory: dirStore,
		presence:      pres,
	}

	w := httptest.NewRecorder()
	h.list(w, httptest.NewRequest(http.MethodGet, "/api/v1/nearby", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nearby status = %d", w.Code)
	}

	var payload struct {
		Devices []nearbyDevice `json:"devices"`
	}
	if err := json.NewDecoder(w.Body).Decode(&payload); err != nil {
		t.Fatalf("decode nearby payload: %v", err)
	}

	gotByID := make(map[string]nearbyDevice, len(payload.Devices))
	for _, d := range payload.Devices {
		gotByID[d.ID] = d
	}

	checks := []struct {
		id              string
		wantTransport   string
		wantOverlayFQDN string
	}{
		{"peer-lan-only", "lan", ""},
		{"peer-overlay-cgnat", "overlay", ""},
		{"peer-overlay-tsnet", "overlay", "goshare-studio.tailnet.ts.net"},
		{"peer-overlay-internal", "overlay", "build.corp.internal"},
		{"peer-lan-with-overlay-fqdn", "lan", "hybrid-laptop.tailnet.ts.net"},
		{dirPeerSigner.KeyID(), "overlay", "goshare-remote.tailnet.ts.net"},
	}

	for _, c := range checks {
		dev, ok := gotByID[c.id]
		if !ok {
			t.Fatalf("missing device %q in /api/v1/nearby response: %+v", c.id, payload.Devices)
		}
		if dev.Kind != "mesh_node" {
			t.Fatalf("device %q kind = %q, want mesh_node", c.id, dev.Kind)
		}
		if dev.Transport != c.wantTransport {
			t.Fatalf("device %q transport = %q, want %q", c.id, dev.Transport, c.wantTransport)
		}
		if dev.OverlayFQDN != c.wantOverlayFQDN {
			t.Fatalf("device %q overlay_fqdn = %q, want %q", c.id, dev.OverlayFQDN, c.wantOverlayFQDN)
		}
	}
}

func TestDefaultNewHandlerWiresMeshDirectoryAndNearbyPeerDirectoryStore(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 15, 14, 0, 0, 0, time.UTC)

	selfSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner self: %v", err)
	}
	pairedSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner paired: %v", err)
	}
	caPEM := makeTestRootCAPEM(t)

	selfInfo := mesh.BuildLocalNodeInfo(selfSigner, "Studio", "goshare-studio", []string{"https://192.168.1.42:8443", "https://100.80.12.5:8443"}, true)
	registry := mesh.NewPeerRegistry(selfInfo, nil)
	registry.SetClock(func() time.Time { return now })
	registry.UpsertDiscovered(mesh.NodeInfo{
		NodeID: pairedSigner.KeyID(),
		Name:   "Remote Studio",
		OS:     "darwin",
		Paired: true,
		URLs:   []string{"https://goshare-remote.local:8443"},
	})

	memStore := memory.NewStore()
	pairedPeer := domain.TrustedPeer{
		NodeID:           pairedSigner.KeyID(),
		Name:             "Remote Studio",
		Hostname:         "goshare-remote.local",
		BaseURLs:         []string{"https://100.80.12.77:8443"},
		SigningAlgorithm: string(crypto.SignMLDSA87),
		SigningPublicKey: pairedSigner.PublicKeyBytes(),
		PairedAt:         now,
	}
	if err := memStore.TrustedPeers().Upsert(ctx, &pairedPeer); err != nil {
		t.Fatalf("upsert paired peer: %v", err)
	}

	pairing, err := mesh.NewPairingService(ctx, registry, memStore.TrustedPeers(), selfSigner, caPEM)
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}
	pairing.SetClock(func() time.Time { return now })

	dirStore := mesh.NewPeerDirectoryStore("")
	dirStore.SetClock(func() time.Time { return now })
	dirStore.PinTrustedPeers([]domain.TrustedPeer{pairedPeer})
	pairedRec := mesh.PeerDirectoryRecord{
		NodeID:       pairedSigner.KeyID(),
		LocalAlias:   "goshare-remote.local",
		OverlayAddrs: []string{"100.80.12.77:8443"},
		OverlayFQDN:  "goshare-remote.tailnet.ts.net",
		CertSHA256:   strings.Repeat("ab", 32),
		IssuedAt:     now,
		ExpiresAt:    now.Add(24 * time.Hour),
	}
	if err := mesh.SignPeerDirectoryRecord(pairedSigner, &pairedRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	if err := dirStore.Upsert(pairedRec); err != nil {
		t.Fatalf("dirStore.Upsert: %v", err)
	}

	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("m"), 32), "mesh-dir-default-test", 15*time.Minute, 24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	pair, err := tokens.IssuePair("00000000-0000-0000-0000-000000000001", "admin@lan.local", domain.RoleAdmin)
	if err != nil {
		t.Fatalf("IssuePair: %v", err)
	}
	accessToken := pair.AccessToken

	// Default NewHandler with MeshDirectoryHandler == nil MUST mount GET /api/v1/mesh/directory
	// and wire MeshDirectoryStore into both meshH and nearbyH.
	handler := NewHandler(Dependencies{
		Tokens:             tokens,
		MeshRegistry:       registry,
		MeshPairing:        pairing,
		MeshDirectoryStore: dirStore,
		RateLimitRPS:       100,
		RateLimitBurst:     200,
	})

	// Unauthenticated request returns 401.
	unauthRec := httptest.NewRecorder()
	handler.ServeHTTP(unauthRec, httptest.NewRequest(http.MethodGet, "/api/v1/mesh/directory", nil))
	if unauthRec.Code != http.StatusUnauthorized {
		t.Fatalf("unauth GET /api/v1/mesh/directory = %d, want 401", unauthRec.Code)
	}

	// Authenticated GET /api/v1/mesh/directory returns 200 with self + paired peer records.
	dirReq := httptest.NewRequest(http.MethodGet, "/api/v1/mesh/directory", nil)
	dirReq.Header.Set("Authorization", "Bearer "+accessToken)
	dirRec := httptest.NewRecorder()
	handler.ServeHTTP(dirRec, dirReq)
	if dirRec.Code != http.StatusOK {
		t.Fatalf("authed GET /api/v1/mesh/directory = %d, want 200 (body=%s)", dirRec.Code, dirRec.Body.String())
	}
	var dirResp struct {
		Records []mesh.PeerDirectoryRecord `json:"records"`
	}
	if err := json.NewDecoder(dirRec.Body).Decode(&dirResp); err != nil {
		t.Fatalf("decode directory response: %v", err)
	}
	if len(dirResp.Records) != 2 {
		t.Fatalf("expected 2 directory records (self + paired peer), got %d: %+v", len(dirResp.Records), dirResp.Records)
	}

	// Authenticated GET /api/v1/nearby enriches peer from MeshDirectoryStore.
	nearbyReq := httptest.NewRequest(http.MethodGet, "/api/v1/nearby", nil)
	nearbyReq.Header.Set("Authorization", "Bearer "+accessToken)
	nearbyRec := httptest.NewRecorder()
	handler.ServeHTTP(nearbyRec, nearbyReq)
	if nearbyRec.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/nearby = %d, want 200 (body=%s)", nearbyRec.Code, nearbyRec.Body.String())
	}
	var nearbyResp struct {
		Devices []nearbyDevice `json:"devices"`
	}
	if err := json.NewDecoder(nearbyRec.Body).Decode(&nearbyResp); err != nil {
		t.Fatalf("decode nearby response: %v", err)
	}
	found := false
	for _, dev := range nearbyResp.Devices {
		if dev.ID == pairedSigner.KeyID() {
			found = true
			if dev.Transport != "overlay" || dev.OverlayFQDN != "goshare-remote.tailnet.ts.net" {
				t.Fatalf("nearby peer not enriched from MeshDirectoryStore: %+v", dev)
			}
		}
	}
	if !found {
		t.Fatalf("paired peer missing from /api/v1/nearby: %+v", nearbyResp.Devices)
	}
}
