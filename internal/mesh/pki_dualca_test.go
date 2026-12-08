package mesh

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"testing"
)

func TestPhase3DualCAStandbyFailoverWithFounderOffline(t *testing.T) {
	ctx := context.Background()
	nodeA := startTestPKINode(t, "Founder-A", nil)
	nodeB := startTestPKINode(t, "Standby-B", nil)
	nodeC := startTestPKINode(t, "Joiner-C", nil)

	ca1PEM := nodeA.tlsMgr.CACertPEM()

	// Step 1: Pair Standby B -> Founder A, enroll SubCA_B, and promote B to Dual-CA Standby (CA2).
	offerA, err := nodeA.pairing.StartPairing(ctx, 300)
	if err != nil {
		t.Fatalf("StartPairing A: %v", err)
	}
	peerAFromB, err := nodeB.pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:          nodeA.httpsURL,
		Code:             offerA.Code,
		ExpectedRootCAFP: offerA.RootCAFingerprint256,
		PeerCACertPEM:    ca1PEM,
	})
	if err != nil {
		t.Fatalf("B AcceptPairing A: %v", err)
	}
	if _, err := nodeB.pki.EnrollFromPeer(ctx, *peerAFromB, false); err != nil {
		t.Fatalf("B EnrollFromPeer A: %v", err)
	}
	if _, err := nodeB.pki.PromoteToStandbyFromPeer(ctx, *peerAFromB); err != nil {
		t.Fatalf("B PromoteToStandbyFromPeer A: %v", err)
	}
	stB := nodeB.pki.Status()
	if stB.Role != PKIRoleStandby || !stB.HasStandbyCrossCert || !stB.CanSignSubCA {
		t.Fatalf("expected Standby B active custodian state, got %+v", stB)
	}

	// Step 2: POWER OFF Founder A completely!
	nodeA.closeFn()

	// Step 3: While Founder A is offline, Node C pairs with Standby B and enrolls its Sub-CA!
	offerB, err := nodeB.pairing.StartPairing(ctx, 300)
	if err != nil {
		t.Fatalf("StartPairing B: %v", err)
	}
	// Notice B advertises CA1 (the Mesh Root CA), NOT its local CA2!
	if offerB.RootCAFingerprint256 != offerA.RootCAFingerprint256 {
		t.Fatalf("Standby B must advertise Mesh Root CA1, got %q vs %q", offerB.RootCAFingerprint256, offerA.RootCAFingerprint256)
	}
	peerBFromC, err := nodeC.pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:          nodeB.httpsURL,
		Code:             offerB.Code,
		ExpectedRootCAFP: offerB.RootCAFingerprint256,
		PeerCACertPEM:    ca1PEM,
	})
	if err != nil {
		t.Fatalf("C AcceptPairing B: %v", err)
	}
	enrC, err := nodeC.pki.EnrollFromPeer(ctx, *peerBFromC, false)
	if err != nil {
		t.Fatalf("C failover EnrollFromPeer via Standby B failed: %v", err)
	}
	if !bytes.Equal(bytes.TrimSpace(enrC.RootCAPEM), bytes.TrimSpace(ca1PEM)) {
		t.Fatal("expected Node C RootCAPEM to be Founder CA1")
	}
	if len(enrC.CrossCertPEM) == 0 {
		t.Fatal("expected Standby B to attach CrossCert(CA2 by CA1) to Node C's failover enrollment")
	}

	// Step 4: Phone trusting ONLY Founder A's CA1 connects to Node C over TLS 1.3 HTTPS!
	phonePool := x509.NewCertPool()
	phonePool.AppendCertsFromPEM(ca1PEM)
	phoneClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: phonePool, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := phoneClient.Get(nodeC.httpsURL + "/ping-ok")
	if err != nil {
		t.Fatalf("Phone trusting ONLY CA1 failed to verify failover Node C while Founder A was offline: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "ok:Joiner-C" {
		t.Fatalf("unexpected Node C response: %q", body)
	}
	if len(resp.TLS.PeerCertificates) != 3 {
		t.Fatalf("expected 3 wire certs [Leaf_C, SubCA_C, CrossCert(CA2 by CA1)], got %d", len(resp.TLS.PeerCertificates))
	}
}

func TestPhase3UnpairedStandbyRefusedRefresh(t *testing.T) {
	ctx := context.Background()
	nodeA := startTestPKINode(t, "Founder-A", nil)
	nodeB := startTestPKINode(t, "Standby-B", nil)

	offerA, _ := nodeA.pairing.StartPairing(ctx, 300)
	peerA, err := nodeB.pairing.AcceptPairing(ctx, AcceptPairingInput{
		PeerURL:       nodeA.httpsURL,
		Code:          offerA.Code,
		PeerCACertPEM: nodeA.tlsMgr.CACertPEM(),
	})
	if err != nil {
		t.Fatalf("pair: %v", err)
	}
	if _, err := nodeB.pki.PromoteToStandbyFromPeer(ctx, *peerA); err != nil {
		t.Fatalf("initial standby promotion: %v", err)
	}

	// Unpair Standby B on Founder A -> subsequent CrossCert refresh MUST be rejected!
	if err := nodeA.pairing.Unpair(ctx, nodeB.signer.KeyID()); err != nil {
		t.Fatalf("Unpair: %v", err)
	}
	if _, err := nodeB.pki.PromoteToStandbyFromPeer(ctx, *peerA); err == nil {
		t.Fatal("SECURITY FAILURE: unpaired Standby B was allowed to refresh its CrossCert")
	}
}

func TestPhase3SplitBrainElectionAndSingleHopBridgeDepthGuard(t *testing.T) {
	// 1. Higher paired peer count wins.
	a := MeshElectionCandidate{PairedPeerCount: 3, CACreatedUnix: 2000, RootCAFingerprintSHA256: "bbbb"}
	b := MeshElectionCandidate{PairedPeerCount: 1, CACreatedUnix: 1000, RootCAFingerprintSHA256: "aaaa"}
	if got := ElectMeshWinner(a, b); got != 1 {
		t.Fatalf("expected higher peer count to win, got %d", got)
	}

	// 2. Tie on peer count -> older CA (smaller CACreatedUnix) wins.
	a = MeshElectionCandidate{PairedPeerCount: 2, CACreatedUnix: 1000, RootCAFingerprintSHA256: "ffff"}
	b = MeshElectionCandidate{PairedPeerCount: 2, CACreatedUnix: 2000, RootCAFingerprintSHA256: "0000"}
	if got := ElectMeshWinner(a, b); got != 1 {
		t.Fatalf("expected older CA to win tie, got %d", got)
	}

	// 3. Tie on peer count & timestamp -> lexicographically smaller SHA-256 wins.
	a = MeshElectionCandidate{PairedPeerCount: 2, CACreatedUnix: 1000, RootCAFingerprintSHA256: "0001"}
	b = MeshElectionCandidate{PairedPeerCount: 2, CACreatedUnix: 1000, RootCAFingerprintSHA256: "0002"}
	if got := ElectMeshWinner(a, b); got != 1 {
		t.Fatalf("expected lexicographically smaller SHA-256 to win tie, got %d", got)
	}

	// 4. Bridge CrossCert guard: refused if never exported OR if winner already has an active bridge (depth <= 4).
	loser := startTestPKINode(t, "Split-Loser", nil)
	winner := startTestPKINode(t, "Split-Winner", nil)
	proofWinner, err := winner.tlsMgr.GenerateLocalRootProofCSR()
	if err != nil {
		t.Fatalf("GenerateLocalRootProofCSR: %v", err)
	}

	// Never exported -> MUST refuse bridge
	if _, err := loser.pki.IssueSplitBrainBridge(winner.tlsMgr.LocalRootCAPEM(), proofWinner, false); err == nil {
		t.Fatal("expected bridge to be skipped when CAExportedAt == 0")
	}

	// Mark exported, then test winnerHasActiveBridge=true -> MUST refuse (hard depth <= 4 guard)
	loser.pki.RecordCAExported()
	if CanIssueSplitBrainBridge(loser.pki.ElectionCandidate(context.Background()), MeshElectionCandidate{HasActiveBridge: true}) {
		t.Fatal("CanIssueSplitBrainBridge must return false when winner already has an active bridge")
	}
	if _, err := loser.pki.IssueSplitBrainBridge(winner.tlsMgr.LocalRootCAPEM(), proofWinner, true); err == nil {
		t.Fatal("expected IssueSplitBrainBridge to reject double-hop bridge")
	}

	// Mark exported + winner has no bridge -> valid 90-day Name-Constrained bridge CrossCert!
	bridgePEM, err := loser.pki.IssueSplitBrainBridge(winner.tlsMgr.LocalRootCAPEM(), proofWinner, false)
	if err != nil {
		t.Fatalf("IssueSplitBrainBridge: %v", err)
	}
	bridgeCert, err := parseOneCert(bridgePEM)
	if err != nil || !bridgeCert.IsCA || bridgeCert.MaxPathLen != 1 || !bridgeCert.PermittedDNSDomainsCritical {
		t.Fatalf("invalid bridge CrossCert: err=%v cert=%+v", err, bridgeCert)
	}
}

func TestPhase3BootNonceCloneDetector(t *testing.T) {
	nodeA := startTestPKINode(t, "Original-A", nil)
	detected := false
	nodeA.registry.SetOnCloneDetected(func(remote NodeInfo) {
		detected = true
		nodeA.pki.RecordCloneDetected(remote)
	})

	// Re-announcing self with identical BootNonce must NOT trigger clone alert.
	self := nodeA.registry.Self()
	nodeA.registry.UpsertDiscovered(self)
	if detected || nodeA.pki.Status().ClonedNodeDetected {
		t.Fatal("self announcement with matching BootNonce falsely triggered clone detector")
	}

	// Announcing same NodeID with a DIFFERENT BootNonce (cloned VM / copied signing key) MUST alert!
	cloneInfo := self
	cloneInfo.BootNonce = "deadbeef01234567deadbeef01234567"
	nodeA.registry.UpsertDiscovered(cloneInfo)
	if !detected || !nodeA.pki.Status().ClonedNodeDetected {
		t.Fatal("expected clone detector to flag duplicate NodeID with different BootNonce")
	}
}

func TestPhase3ZeroDowntimeRootCARotationOnRawIP(t *testing.T) {
	ctx := context.Background()
	nodeA := startTestPKINode(t, "Founder-Rotate", nil)
	oldCA1PEM := nodeA.tlsMgr.CACertPEM()

	res, err := nodeA.pki.RotateRootCA(ctx)
	if err != nil {
		t.Fatalf("RotateRootCA: %v", err)
	}
	if !res.HasTransitionCross || res.OldFingerprintSHA256 == res.NewFingerprintSHA256 {
		t.Fatalf("expected transition CrossCert and new Root CA fingerprint, got %+v", res)
	}
	newCANextPEM := nodeA.tlsMgr.CACertPEM()

	// Phone #1 trusting ONLY OLD CA1 connects to raw IP 127.0.0.1 (no SNI!) -> MUST validate green!
	oldPool := x509.NewCertPool()
	oldPool.AppendCertsFromPEM(oldCA1PEM)
	oldPhone := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: oldPool, MinVersion: tls.VersionTLS13},
		},
	}
	respOld, err := oldPhone.Get(nodeA.httpsURL + "/ping-ok")
	if err != nil {
		t.Fatalf("Phone trusting OLD CA1 failed during zero-downtime root rotation: %v", err)
	}
	_ = respOld.Body.Close()

	// Phone #2 trusting ONLY NEW CA_next connects to the EXACT SAME raw IP -> MUST ALSO validate green!
	newPool := x509.NewCertPool()
	newPool.AppendCertsFromPEM(newCANextPEM)
	newPhone := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: newPool, MinVersion: tls.VersionTLS13},
		},
	}
	respNew, err := newPhone.Get(nodeA.httpsURL + "/ping-ok")
	if err != nil {
		t.Fatalf("Phone trusting NEW CA_next failed during zero-downtime root rotation: %v", err)
	}
	_ = respNew.Body.Close()
}
