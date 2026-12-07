package mesh

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/tlsutil"
)

func startHTTPSNodeTestServer(t *testing.T, mgr *tlsutil.Manager, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen: %v", err)
	}
	srv := &http.Server{Handler: handler, TLSConfig: mgr.TLSConfig()}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return "https://" + ln.Addr().String()
}

func startHTTPRedirectBootstrapServer(t *testing.T, httpsOrigin string, caCertPEM []byte) (baseURL string, port string) {
	t.Helper()
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ca.crt" {
			w.Header().Set("Content-Type", "application/x-x509-ca-cert")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(caCertPEM)
			return
		}
		http.Redirect(w, r, httpsOrigin+r.URL.RequestURI(), http.StatusPermanentRedirect)
	}))
	t.Cleanup(ts.Close)
	u, _ := url.Parse(ts.URL)
	return ts.URL, u.Port()
}

func TestHTTPSPairingBootstrapsPeerCAWithoutManualPin(t *testing.T) {
	ctx := t.Context()

	signerA, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateSigner A: %v", err)
	}
	signerB, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateSigner B: %v", err)
	}

	mgrA, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		Hostnames:  []string{"localhost"},
		IPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager A: %v", err)
	}

	storeA := memory.NewStore()
	storeB := memory.NewStore()

	nodeAInfo := BuildLocalNodeInfo(signerA, "Windows-HTTPS", "localhost", nil, true)
	nodeBInfo := BuildLocalNodeInfo(signerB, "Linux-Peer", "localhost", nil, false)

	var pairA *PairingService
	muxA := http.NewServeMux()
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
		_ = json.NewEncoder(w).Encode(resp)
	})
	httpsURLA := startHTTPSNodeTestServer(t, mgrA, muxA)
	_, bootstrapPort := startHTTPRedirectBootstrapServer(t, httpsURLA, mgrA.CACertPEM())

	nodeAInfo.URLs = []string{httpsURLA}
	regA := NewPeerRegistry(nodeAInfo, nil)
	pairA, err = NewPairingService(ctx, regA, storeA.TrustedPeers(), signerA, mgrA.CACertPEM())
	if err != nil {
		t.Fatalf("NewPairingService A: %v", err)
	}

	offer, err := pairA.StartPairing(ctx, 300)
	if err != nil {
		t.Fatalf("StartPairing A: %v", err)
	}

	regB := NewPeerRegistry(nodeBInfo, nil)
	pairB, err := NewPairingService(ctx, regB, storeB.TrustedPeers(), signerB, nil)
	if err != nil {
		t.Fatalf("NewPairingService B: %v", err)
	}
	pairB.SetCABootstrapPort(bootstrapPort)

	// Pair directly against HTTPS URL with PeerCACertPEM == nil (exactly what the Web UI sends).
	paired, err := pairB.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:             httpsURLA,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384,
	})
	if err != nil {
		t.Fatalf("AcceptPairing over HTTPS with auto CA bootstrap failed: %v", err)
	}
	if paired.NodeID != nodeAInfo.NodeID {
		t.Fatalf("unexpected paired node ID: %s", paired.NodeID)
	}
	if !bytes.Equal(bytes.TrimSpace(paired.CACertPEM), bytes.TrimSpace(mgrA.CACertPEM())) {
		t.Fatal("expected Node B to pin Node A's Root CA PEM after HTTPS pairing")
	}
}

func TestPairedPeerAutoUpgradesToHTTPSWithMLDSA87Attestation(t *testing.T) {
	ctx := t.Context()

	signerA, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateSigner A: %v", err)
	}
	signerB, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateSigner B: %v", err)
	}
	mgrA, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		Hostnames:  []string{"localhost"},
		IPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager A: %v", err)
	}

	nodeABase := BuildLocalNodeInfo(signerA, "Windows-Upgraded", "localhost", nil, true)
	var httpsURLA string
	muxA := http.NewServeMux()
	muxA.HandleFunc("/api/v1/mesh/self", func(w http.ResponseWriter, r *http.Request) {
		att, err := SignCAAttestation(signerA, signerA.KeyID(), mgrA.CACertPEM(), time.Now())
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		info := nodeABase
		info.URLs = []string{httpsURLA}
		info.CAAttestation = att
		_ = json.NewEncoder(w).Encode(info)
	})
	httpsURLA = startHTTPSNodeTestServer(t, mgrA, muxA)
	httpRedirectURLA, bootstrapPort := startHTTPRedirectBootstrapServer(t, httpsURLA, mgrA.CACertPEM())

	// Node B paired earlier over HTTP: CACertPEM is empty and BaseURLs still points to old HTTP URL!
	storeB := memory.NewStore()
	if err := storeB.TrustedPeers().Upsert(ctx, &domain.TrustedPeer{
		NodeID:            signerA.KeyID(),
		Name:              "Windows-Old-HTTP",
		Hostname:          "localhost",
		BaseURLs:          []string{httpRedirectURLA},
		SigningAlgorithm:  string(signerA.Algorithm()),
		SigningPublicKey:  signerA.PublicKeyBytes(),
		FingerprintSHA384: nodeABase.SigningKeyFP,
		CACertPEM:         nil,
		PairedAt:          time.Now().UTC(),
	}); err != nil {
		t.Fatalf("seed trusted peer: %v", err)
	}

	regB := NewPeerRegistry(NodeInfo{NodeID: signerB.KeyID(), Name: "Linux-Peer"}, nil)
	if _, err := NewPairingService(ctx, regB, storeB.TrustedPeers(), signerB, nil); err != nil {
		t.Fatalf("NewPairingService B: %v", err)
	}
	regB.SetCABootstrapPort(bootstrapPort)

	// ProbePairedPeers follows 308 -> HTTPS, hits unknown CA, fetches /ca.crt, verifies ML-DSA-87 attestation, and persists CA!
	regB.ProbePairedPeers(ctx)

	peers := regB.ListPeers()
	if len(peers) != 1 || !peers[0].Online || peers[0].NodeID != signerA.KeyID() {
		t.Fatalf("expected Node A to be marked online after verified CA upgrade, got %+v", peers)
	}
	if peers[0].CAAttestation != nil {
		t.Fatal("expected CAAttestation to be stripped from in-memory ListPeers response")
	}

	persisted, err := storeB.TrustedPeers().GetByNodeID(ctx, signerA.KeyID())
	if err != nil {
		t.Fatalf("GetByNodeID: %v", err)
	}
	if !bytes.Equal(bytes.TrimSpace(persisted.CACertPEM), bytes.TrimSpace(mgrA.CACertPEM())) {
		t.Fatal("expected verified Node A Root CA PEM to be persisted in TrustedPeerRepository")
	}
	if len(persisted.BaseURLs) == 0 || persisted.BaseURLs[0] != httpsURLA {
		t.Fatalf("expected upgraded HTTPS URL %q first in BaseURLs, got %v", httpsURLA, persisted.BaseURLs)
	}
}

func TestPairedPeerRejectsSpoofedMITMCAAttestation(t *testing.T) {
	ctx := t.Context()

	legitSignerA, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	rogueSigner, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	signerB, _ := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)

	rogueMgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		Hostnames:  []string{"localhost"},
		IPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager rogue: %v", err)
	}

	// Rogue MITM server presents Node A's NodeID but signs the CA attestation with rogueSigner!
	var rogueHTTPS string
	muxRogue := http.NewServeMux()
	muxRogue.HandleFunc("/api/v1/mesh/self", func(w http.ResponseWriter, r *http.Request) {
		rogueAtt, _ := SignCAAttestation(rogueSigner, legitSignerA.KeyID(), rogueMgr.CACertPEM(), time.Now())
		_ = json.NewEncoder(w).Encode(NodeInfo{
			NodeID:        legitSignerA.KeyID(),
			Name:          "MITM-Imposter",
			Hostname:      "localhost",
			TLS:           true,
			URLs:          []string{rogueHTTPS},
			CAAttestation: rogueAtt,
		})
	})
	rogueHTTPS = startHTTPSNodeTestServer(t, rogueMgr, muxRogue)
	_, roguePort := startHTTPRedirectBootstrapServer(t, rogueHTTPS, rogueMgr.CACertPEM())

	legitInfo := BuildLocalNodeInfo(legitSignerA, "Windows-Legit", "localhost", nil, true)
	storeB := memory.NewStore()
	_ = storeB.TrustedPeers().Upsert(ctx, &domain.TrustedPeer{
		NodeID:            legitSignerA.KeyID(),
		Name:              "Windows-Legit",
		Hostname:          "localhost",
		BaseURLs:          []string{rogueHTTPS},
		SigningAlgorithm:  string(legitSignerA.Algorithm()),
		SigningPublicKey:  legitSignerA.PublicKeyBytes(),
		FingerprintSHA384: legitInfo.SigningKeyFP,
		CACertPEM:         nil,
		PairedAt:          time.Now().UTC(),
	})

	regB := NewPeerRegistry(NodeInfo{NodeID: signerB.KeyID(), Name: "Linux-Peer"}, nil)
	if _, err := NewPairingService(ctx, regB, storeB.TrustedPeers(), signerB, nil); err != nil {
		t.Fatalf("NewPairingService B: %v", err)
	}
	regB.SetCABootstrapPort(roguePort)

	regB.ProbePairedPeers(ctx)

	peers := regB.ListPeers()
	if len(peers) != 1 || peers[0].Online {
		t.Fatalf("expected MITM imposter to remain offline, got %+v", peers)
	}
	persisted, _ := storeB.TrustedPeers().GetByNodeID(ctx, legitSignerA.KeyID())
	if len(persisted.CACertPEM) != 0 {
		t.Fatal("CRITICAL: rogue MITM Root CA MUST NOT be persisted when ML-DSA-87 attestation fails")
	}
}
