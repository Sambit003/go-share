package mesh

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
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
	regB.SetAllowLoopbackForTest(true)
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
	regB.SetAllowLoopbackForTest(true)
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
	regB.SetAllowLoopbackForTest(true)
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

func TestIsUnknownAuthorityErrorHandlesMacOSSecTrustFallback(t *testing.T) {
	mgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:   t.TempDir(),
		Hostnames:  []string{"localhost"},
		IPs:        []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		PQCProfile: crypto.ProfileHybrid,
	})
	if err != nil {
		t.Fatalf("tlsutil.NewManager: %v", err)
	}

	tlsCert, err := mgr.TLSConfig().GetCertificate(&tls.ClientHelloInfo{ServerName: "localhost"})
	if err != nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	chain := make([]*x509.Certificate, 0, len(tlsCert.Certificate))
	for _, der := range tlsCert.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("ParseCertificate: %v", err)
		}
		chain = append(chain, c)
	}
	if len(chain) < 2 {
		t.Fatalf("expected 3-tier leaf+subCA chain from tlsutil.Manager, got %d cert(s)", len(chain))
	}

	// Mint an expired leaf certificate to verify expired certs are never misclassified as untrusted-root errors.
	expKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	expTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "expired.local"},
		NotBefore:    time.Now().Add(-48 * time.Hour),
		NotAfter:     time.Now().Add(-24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"expired.local"},
	}
	expDER, err := x509.CreateCertificate(rand.Reader, expTmpl, expTmpl, &expKey.PublicKey, expKey)
	if err != nil {
		t.Fatalf("CreateCertificate expired: %v", err)
	}
	expCert, err := x509.ParseCertificate(expDER)
	if err != nil {
		t.Fatalf("ParseCertificate expired: %v", err)
	}

	tests := []struct {
		name string
		err  error
		want bool
	}{
		{
			name: "nil error",
			err:  nil,
			want: false,
		},
		{
			name: "non-TLS network error",
			err:  errors.New("dial tcp 192.168.0.129:8443: connect: connection refused"),
			want: false,
		},
		{
			name: "direct x509.UnknownAuthorityError",
			err:  &url.Error{Op: "Post", URL: "https://192.168.0.129:8443", Err: x509.UnknownAuthorityError{Cert: chain[0]}},
			want: true,
		},
		{
			name: "macOS SecTrust untrusted 3-tier intermediate (English)",
			err: &url.Error{
				Op:  "Post",
				URL: "https://192.168.0.129:8443/api/v1/mesh/pair/complete",
				Err: &tls.CertificateVerificationError{
					UnverifiedCertificates: chain,
					Err:                    errors.New(`x509: “Go-Share Node Sub-CA (9e2cc9364cfa)” certificate is not trusted`),
				},
			},
			want: true,
		},
		{
			name: "macOS SecTrust untrusted 3-tier intermediate (localized non-English)",
			err: &tls.CertificateVerificationError{
				UnverifiedCertificates: chain,
				Err:                    errors.New("x509: 証明書は信頼されていません"),
			},
			want: true,
		},
		{
			name: "hostname mismatch is not unknown authority",
			err: &tls.CertificateVerificationError{
				UnverifiedCertificates: chain,
				Err:                    x509.HostnameError{Certificate: chain[0], Host: "wrong.local"},
			},
			want: false,
		},
		{
			name: "typed expired certificate error is not unknown authority",
			err: &tls.CertificateVerificationError{
				UnverifiedCertificates: chain,
				Err:                    x509.CertificateInvalidError{Cert: chain[0], Reason: x509.Expired},
			},
			want: false,
		},
		{
			name: "generic macOS error on actually expired certificate is not unknown authority",
			err: &tls.CertificateVerificationError{
				UnverifiedCertificates: []*x509.Certificate{expCert},
				Err:                    errors.New("x509: certificate error"),
			},
			want: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := isUnknownAuthorityError(tc.err); got != tc.want {
				t.Fatalf("isUnknownAuthorityError(%v) = %v, want %v", tc.err, got, tc.want)
			}
		})
	}
}
