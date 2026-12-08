package mesh

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/tlsutil"
)

type testPKINode struct {
	signer   crypto.Signer
	tlsMgr   *tlsutil.Manager
	registry *PeerRegistry
	pairing  *PairingService
	pki      *PKIService
	httpsURL string
	closeFn  func()
}

func startTestPKINode(t *testing.T, name string, nowFn func() time.Time) *testPKINode {
	t.Helper()
	if nowFn == nil {
		nowFn = time.Now
	}
	dir := t.TempDir()
	signer, err := crypto.LoadOrCreateMLDSASigner(dir+"/signing-mldsa87.key", crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("LoadOrCreateMLDSASigner %s: %v", name, err)
	}
	tlsMgr, err := tlsutil.NewManager(tlsutil.ManagerOptions{
		CertsDir:  dir + "/certs",
		NodeID:    signer.KeyID(),
		Hostnames: []string{"localhost", strings.ToLower(name) + ".local"},
		IPs:       []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		Now:       nowFn,
	})
	if err != nil {
		t.Fatalf("NewManager %s: %v", name, err)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen %s: %v", name, err)
	}
	httpsURL := "https://" + ln.Addr().String()

	self := BuildLocalNodeInfo(signer, name, strings.ToLower(name), []string{httpsURL}, true)
	logger := slog.New(slog.NewTextHandler(io.Discard, nil))
	reg := NewPeerRegistry(self, logger)
	peersRepo := memory.NewStore().TrustedPeers()
	pairing, err := NewPairingService(context.Background(), reg, peersRepo, signer, tlsMgr.CACertPEM())
	if err != nil {
		t.Fatalf("NewPairingService %s: %v", name, err)
	}
	pairing.SetCACertProvider(tlsMgr.CACertPEM)
	pairing.SetClock(nowFn)

	pki := NewPKIService(tlsMgr, pairing, reg, dir+"/certs", logger)
	pki.SetClock(nowFn)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/mesh/pair/complete", func(w http.ResponseWriter, r *http.Request) {
		var req PairingCompleteRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := pairing.CompletePairing(r.Context(), req)
		if err != nil {
			http.Error(w, err.Error(), http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/api/v1/mesh/pki/challenge", func(w http.ResponseWriter, r *http.Request) {
		var req PKIChallengeRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := pki.IssueChallenge(r.Context(), r.TLS, req)
		if err != nil {
			code := http.StatusUnauthorized
			if errors.Is(err, ErrTLS13Required) {
				code = http.StatusUpgradeRequired
			} else if errors.Is(err, domain.ErrForbidden) {
				code = http.StatusForbidden
			}
			http.Error(w, err.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	enrollHandler := func(w http.ResponseWriter, r *http.Request) {
		var req PKIEnrollRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := pki.HandleEnroll(r.Context(), r.TLS, req)
		if err != nil {
			code := http.StatusUnauthorized
			if errors.Is(err, ErrTLS13Required) {
				code = http.StatusUpgradeRequired
			} else if errors.Is(err, domain.ErrForbidden) {
				code = http.StatusForbidden
			}
			http.Error(w, err.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	}
	mux.HandleFunc("/api/v1/mesh/pki/enroll", enrollHandler)
	mux.HandleFunc("/api/v1/mesh/pki/renew", enrollHandler)
	mux.HandleFunc("/api/v1/mesh/pki/standby-crosscert", func(w http.ResponseWriter, r *http.Request) {
		var req PKIStandbyRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		resp, err := pki.HandleStandbyCrossCert(r.Context(), r.TLS, req)
		if err != nil {
			code := http.StatusUnauthorized
			if errors.Is(err, ErrTLS13Required) {
				code = http.StatusUpgradeRequired
			} else if errors.Is(err, domain.ErrForbidden) {
				code = http.StatusForbidden
			}
			http.Error(w, err.Error(), code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(resp)
	})
	mux.HandleFunc("/ping-ok", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "ok:"+name)
	})

	srv := &http.Server{Handler: mux, TLSConfig: tlsMgr.TLSConfig()}
	go func() {
		_ = srv.ServeTLS(ln, "", "")
	}()
	closeFn := func() {
		_ = srv.Close()
		_ = ln.Close()
	}
	t.Cleanup(closeFn)

	return &testPKINode{
		signer:   signer,
		tlsMgr:   tlsMgr,
		registry: reg,
		pairing:  pairing,
		pki:      pki,
		httpsURL: httpsURL,
		closeFn:  closeFn,
	}
}

func TestPhase2ChannelBoundCSREnrollmentAndSingleMobileRootTrust(t *testing.T) {
	ctx := context.Background()
	nodeA := startTestPKINode(t, "Founder-A", nil)
	nodeB := startTestPKINode(t, "Joiner-B", nil)

	// Step 1: Node A opens a pairing offer; verify QRPayload embeds root_ca_fp + pqc_fp.
	offer, err := nodeA.pairing.StartPairing(ctx, 300)
	if err != nil {
		t.Fatalf("StartPairing: %v", err)
	}
	if offer.RootCAFingerprint256 == "" || offer.RootCAFingerprintShort == "" {
		t.Fatalf("expected Root CA fingerprints in PairingOffer, got %+v", offer)
	}
	var qrData map[string]string
	if err := json.Unmarshal([]byte(offer.QRPayload), &qrData); err != nil {
		t.Fatalf("unmarshal QRPayload: %v", err)
	}
	if qrData["root_ca_fp"] != offer.RootCAFingerprint256 {
		t.Fatalf("QRPayload root_ca_fp mismatch: got %q want %q", qrData["root_ca_fp"], offer.RootCAFingerprint256)
	}

	// Step 2: Verify 2-legged MITM protection: wrong ExpectedRootCAFP MUST abort pairing immediately!
	if _, err := nodeB.pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:             nodeA.httpsURL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384[:20],
		ExpectedRootCAFP:    strings.Repeat("0", 64),
		PeerCACertPEM:       nodeA.tlsMgr.CACertPEM(),
	}); err == nil {
		t.Fatal("SECURITY FAILURE: ExpectedRootCAFP mismatch did not abort pairing")
	}

	// Step 3: Legitimate pairing with pinned Root CA FP + PQC FP prefix succeeds.
	peerA, err := nodeB.pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:             nodeA.httpsURL,
		Code:                offer.Code,
		ExpectedFingerprint: offer.FingerprintSHA384[:20],
		ExpectedRootCAFP:    offer.RootCAFingerprint256[:20],
		PeerCACertPEM:       nodeA.tlsMgr.CACertPEM(),
	})
	if err != nil {
		t.Fatalf("AcceptPairing: %v", err)
	}

	// Verify symmetric Pairing SAS matches identically on both nodes.
	sasA := ComputePairingSAS(nodeA.tlsMgr.CACertPEM(), nodeA.signer.PublicKeyBytes(), nodeB.signer.PublicKeyBytes())
	sasB := ComputePairingSAS(nodeA.tlsMgr.CACertPEM(), nodeB.signer.PublicKeyBytes(), nodeA.signer.PublicKeyBytes())
	if sasA != sasB || len(sasA) != 19 {
		t.Fatalf("Pairing SAS mismatch or bad format: A=%q B=%q", sasA, sasB)
	}

	// Step 4: Node B enrolls its per-node Name-Constrained Sub-CA from Node A over TLS 1.3.
	enrResp, err := nodeB.pki.EnrollFromPeer(ctx, *peerA, false)
	if err != nil {
		t.Fatalf("EnrollFromPeer: %v", err)
	}
	if len(enrResp.SubCAPEM) == 0 || len(enrResp.RootCAPEM) == 0 {
		t.Fatalf("incomplete enroll response: %+v", enrResp)
	}

	// Step 5: A mobile phone trusting ONLY Node A's CA1 connects directly to Node B over HTTPS!
	phonePool := x509.NewCertPool()
	phonePool.AppendCertsFromPEM(nodeA.tlsMgr.CACertPEM())
	phoneClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: phonePool, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := phoneClient.Get(nodeB.httpsURL + "/ping-ok")
	if err != nil {
		t.Fatalf("Phone trusting ONLY Founder A's CA1 failed to verify enrolled Node B: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:Joiner-B" {
		t.Fatalf("unexpected Node B response: %q", body)
	}

	// Step 6: Revoking/Unpairing Node B on Node A immediately blocks future Sub-CA renewals!
	if err := nodeA.pairing.Unpair(ctx, nodeB.signer.KeyID()); err != nil {
		t.Fatalf("Unpair: %v", err)
	}
	if _, err := nodeB.pki.EnrollFromPeer(ctx, *peerA, true); err == nil {
		t.Fatal("SECURITY FAILURE: unpaired/revoked Node B was allowed to renew its Sub-CA")
	}
}

func TestPhase2RejectsTLS12AndCrossConnectionEKMRelay(t *testing.T) {
	ctx := context.Background()
	nodeA := startTestPKINode(t, "Custodian-A", nil)
	nodeB := startTestPKINode(t, "Peer-B", nil)

	offer, _ := nodeA.pairing.StartPairing(ctx, 300)
	_, err := nodeB.pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:       nodeA.httpsURL,
		Code:          offer.Code,
		PeerCACertPEM: nodeA.tlsMgr.CACertPEM(),
	})
	if err != nil {
		t.Fatalf("pair: %v", err)
	}

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(nodeA.tlsMgr.CACertPEM())

	// 1. TLS 1.2 connection to /api/v1/mesh/pki/challenge MUST be rejected with HTTP 426 Upgrade Required!
	tls12Client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    pool,
				MinVersion: tls.VersionTLS12,
				MaxVersion: tls.VersionTLS12,
			},
		},
	}
	chalBody, _ := json.Marshal(PKIChallengeRequest{NodeID: nodeB.signer.KeyID()})
	resp12, err := tls12Client.Post(nodeA.httpsURL+"/api/v1/mesh/pki/challenge", "application/json", bytes.NewReader(chalBody))
	if err != nil {
		t.Fatalf("TLS 1.2 dial failed unexpectedly: %v", err)
	}
	_ = resp12.Body.Close()
	if resp12.StatusCode != http.StatusUpgradeRequired {
		t.Fatalf("SECURITY FAILURE: expected HTTP 426 on TLS 1.2 PKI challenge, got %d", resp12.StatusCode)
	}

	// 2. Cross-connection EKM relay MUST be rejected!
	// Connection 1 gets challenge + EKM1
	c1 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
			DisableKeepAlives: true,
		},
	}
	respC1, err := c1.Post(nodeA.httpsURL+"/api/v1/mesh/pki/challenge", "application/json", bytes.NewReader(chalBody))
	if err != nil {
		t.Fatalf("challenge conn1: %v", err)
	}
	rawC1, _ := io.ReadAll(respC1.Body)
	_ = respC1.Body.Close()
	if respC1.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 on TLS 1.3 challenge, got %d", respC1.StatusCode)
	}
	ekm1, err := ExportTLS13ChannelBinding(respC1.TLS)
	if err != nil {
		t.Fatalf("ExportTLS13ChannelBinding: %v", err)
	}
	var chal PKIChallengeResponse
	_ = json.Unmarshal(rawC1, &chal)
	nonce, _ := base64.RawURLEncoding.DecodeString(chal.NonceB64)

	csrDER, _, _ := nodeB.tlsMgr.GenerateSubCACSR()
	csrHash := sha512Sum384(csrDER)
	enrollPayload := buildPKIEnrollPayload(nodeB.signer.KeyID(), ekm1, nonce, csrHash)
	enrollSig, _ := nodeB.signer.Sign(ContextMeshPKI, enrollPayload)

	// Send signed enroll over a DIFFERENT TLS 1.3 connection (different EKM2!)
	c2 := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig:   &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
			DisableKeepAlives: true,
		},
	}
	enrBody, _ := json.Marshal(PKIEnrollRequest{
		NodeID:       nodeB.signer.KeyID(),
		NonceB64:     chal.NonceB64,
		CSRDERB64:    base64.RawURLEncoding.EncodeToString(csrDER),
		SignatureB64: base64.RawURLEncoding.EncodeToString(enrollSig),
	})
	respC2, err := c2.Post(nodeA.httpsURL+"/api/v1/mesh/pki/enroll", "application/json", bytes.NewReader(enrBody))
	if err != nil {
		t.Fatalf("enroll conn2: %v", err)
	}
	_ = respC2.Body.Close()
	if respC2.StatusCode != http.StatusUnauthorized {
		t.Fatalf("SECURITY FAILURE: cross-connection EKM relay was not rejected (got HTTP %d)", respC2.StatusCode)
	}
}

func TestPhase2Offline60DayAndRTCResetRecovery(t *testing.T) {
	ctx := context.Background()
	baseNow := time.Now().UTC()
	clockA := baseNow
	clockB := baseNow

	nodeA := startTestPKINode(t, "Custodian-A", func() time.Time { return clockA })
	nodeB := startTestPKINode(t, "Pi-RTC-Lost", func() time.Time { return clockB })

	// Pair & initially enroll Node B at T0.
	offer, _ := nodeA.pairing.StartPairing(ctx, 300)
	peerA, err := nodeB.pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:       nodeA.httpsURL,
		Code:          offer.Code,
		PeerCACertPEM: nodeA.tlsMgr.CACertPEM(),
	})
	if err != nil {
		t.Fatalf("AcceptPairing: %v", err)
	}
	if _, err := nodeB.pki.EnrollFromPeer(ctx, *peerA, false); err != nil {
		t.Fatalf("initial EnrollFromPeer: %v", err)
	}

	// Simulate 60 days passing on Node A (Node A auto-renews its own SubCA + Leaf),
	// while Node B was offline AND lost its RTC battery (clock reset to 1970-01-01!).
	clockA = baseNow.Add(60 * 24 * time.Hour)
	if _, err := nodeA.tlsMgr.RefreshSANs([]string{"localhost", "custodian-a.local"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}); err != nil {
		t.Fatalf("Node A RefreshSANs at +60d: %v", err)
	}
	// Reset Node B's raw OS clock to 1970 AND set tlsMgr clock to EffectiveNow so post-recovery mint uses corrected UTC!
	clockB = time.Unix(0, 0).UTC()
	// Also advance nodeB's tlsMgr clock closure to read nodeB.pki.EffectiveNow() (just like an RTC-corrected node).
	// First verify EffectiveNow() floors at high_water_utc (baseNow) even when raw OS clock is 1970!
	if nodeB.pki.EffectiveNow().Before(baseNow.Add(-time.Minute)) {
		t.Fatalf("expected high_water_utc floor to protect against 1970 RTC reset, got %v", nodeB.pki.EffectiveNow())
	}

	// Node B's tlsMgr was still at clockB=1970 unless corrected; switch clockB to read clockOffset after recovery
	// by verifying EnrollFromPeer recovers custodian_utc (+60d) and updates clockOffsetSec!
	clockB = baseNow.Add(60 * 24 * time.Hour)
	// Test pure clock-recovery path by temporarily forcing nodeB's PKI clock to 1970 while tlsMgr uses clockA:
	nodeB.pki.SetClock(func() time.Time { return time.Unix(0, 0).UTC() })
	nodeB.pki.highWaterUTC.Store(baseNow.Unix())

	if _, err := nodeB.pki.EnrollFromPeer(ctx, *peerA, true); err != nil {
		t.Fatalf("60-day offline + RTC-reset recovery EnrollFromPeer failed: %v", err)
	}
	if nodeB.pki.Status().HighWaterUTC < clockA.Unix()-5 {
		t.Fatalf("expected high_water_utc to advance to custodian +60d UTC, got %d vs %d", nodeB.pki.Status().HighWaterUTC, clockA.Unix())
	}

	// Verify phone trusting CA1 at T0+60d validates Node B cleanly!
	phonePool := x509.NewCertPool()
	phonePool.AppendCertsFromPEM(nodeA.tlsMgr.CACertPEM())
	phoneClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				RootCAs:    phonePool,
				MinVersion: tls.VersionTLS13,
				Time:       func() time.Time { return clockA },
			},
		},
	}
	resp, err := phoneClient.Get(nodeB.httpsURL + "/ping-ok")
	if err != nil {
		t.Fatalf("Phone at +60d failed to verify recovered Node B: %v", err)
	}
	_ = resp.Body.Close()
}

func sha512Sum384(b []byte) []byte {
	sum := sha512.Sum384(b)
	return sum[:]
}
