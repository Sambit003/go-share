package mesh

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/tlsutil"
)

const (
	PKIRoleFounder = "founder"
	PKIRoleStandby = "standby"
	PKIRoleMember  = "member"
)

// PKIStandbyRequest is sent by a Standby CA2 candidate over TLS 1.3 to POST /api/v1/mesh/pki/standby-crosscert.
type PKIStandbyRequest struct {
	NodeID         string `json:"node_id"`
	NonceB64       string `json:"nonce_b64"`
	StandbyRootPEM []byte `json:"standby_root_pem"`
	ProofCSRDERB64 string `json:"proof_csr_der_b64"`
	SignatureB64   string `json:"signature_b64"`
}

// PKIStandbyResponse is returned by Founder CA1 containing the rolling 90-day Name-Constrained
// CrossCert(CA2 by CA1, MaxPathLen: 1), authenticated with Founder CA1's ML-DSA-87 signature.
type PKIStandbyResponse struct {
	MeshID              string `json:"mesh_id"`
	Epoch               uint64 `json:"epoch"`
	FounderNodeID       string `json:"founder_node_id"`
	CustodianUTC        int64  `json:"custodian_utc"`
	RootCAPEM           []byte `json:"root_ca_pem"`
	StandbyCrossCertPEM []byte `json:"standby_cross_cert_pem"`
	SignatureB64        string `json:"signature_b64"`
}

// MeshElectionCandidate holds deterministic inputs for split-brain mesh merge winner election.
type MeshElectionCandidate struct {
	NodeID                  string `json:"node_id"`
	MeshID                  string `json:"mesh_id"`
	PairedPeerCount         int    `json:"paired_peer_count"`
	CACreatedUnix           int64  `json:"ca_created_unix"`
	RootCAFingerprintSHA256 string `json:"root_ca_fingerprint_sha256"`
	CAExportedAt            int64  `json:"ca_exported_at"`
	HasActiveBridge         bool   `json:"has_active_bridge"`
}

// ElectMeshWinner deterministically selects the surviving Mesh Root CA when two independent
// meshes merge (split-brain resolution). Returns 1 if a wins, -1 if b wins, 0 if identical CA.
// Tie-break order:
//  1. Higher PairedPeerCount wins (fewer phones/nodes need to migrate)
//  2. Older CA (smaller positive CACreatedUnix) wins
//  3. Lexicographically smaller RootCAFingerprintSHA256 wins
func ElectMeshWinner(a, b MeshElectionCandidate) int {
	fpA := strings.ToLower(strings.TrimSpace(a.RootCAFingerprintSHA256))
	fpB := strings.ToLower(strings.TrimSpace(b.RootCAFingerprintSHA256))
	if fpA != "" && fpA == fpB {
		return 0
	}
	if a.PairedPeerCount != b.PairedPeerCount {
		if a.PairedPeerCount > b.PairedPeerCount {
			return 1
		}
		return -1
	}
	if a.CACreatedUnix != b.CACreatedUnix && a.CACreatedUnix > 0 && b.CACreatedUnix > 0 {
		if a.CACreatedUnix < b.CACreatedUnix {
			return 1
		}
		return -1
	}
	if fpA < fpB {
		return 1
	}
	if fpA > fpB {
		return -1
	}
	return 0
}

// CanIssueSplitBrainBridge reports whether a single-hop 90-day bridge CrossCert should be issued
// from loser's Root CA to winner's Root CA. It returns true ONLY if at least one client exported
// loser's CA (CAExportedAt > 0) AND winner does not already carry an active bridge (enforcing
// hard RFC 5280 chain depth <= 4).
func CanIssueSplitBrainBridge(loser, winner MeshElectionCandidate) bool {
	if loser.CAExportedAt <= 0 {
		return false
	}
	if winner.HasActiveBridge {
		return false
	}
	return true
}

// ElectionCandidate returns this node's local deterministic split-brain election candidate.
func (s *PKIService) ElectionCandidate(ctx context.Context) MeshElectionCandidate {
	peerCount := 0
	if s.pairing != nil && s.pairing.Peers() != nil {
		if list, err := s.pairing.Peers().List(ctx); err == nil {
			peerCount = len(list)
		}
	}
	s.mu.Lock()
	meshID := s.meshID
	caExported := s.caExportedAt
	hasBridge := s.activeBridgeMeshID != ""
	s.mu.Unlock()

	var nodeID, fp string
	var created int64
	if s.pairing != nil && s.pairing.Signer() != nil {
		nodeID = s.pairing.Signer().KeyID()
	}
	if s.tlsMgr != nil {
		fp = s.tlsMgr.Info().CAFingerprintSHA256
		created = s.tlsMgr.RootCreatedUnix()
	}
	return MeshElectionCandidate{
		NodeID:                  nodeID,
		MeshID:                  meshID,
		PairedPeerCount:         peerCount,
		CACreatedUnix:           created,
		RootCAFingerprintSHA256: fp,
		CAExportedAt:            caExported,
		HasActiveBridge:         hasBridge,
	}
}

// IssueSplitBrainBridge signs a single-hop 90-day Name-Constrained bridge CrossCert(winnerCA by localCA, MaxPathLen: 1)
// when this node is the losing mesh in a split-brain merge whose CA was previously exported to mobile devices.
// Refuses if winner already has an active bridge (enforcing hard chain depth <= 4) or if local CA was never exported.
func (s *PKIService) IssueSplitBrainBridge(winnerRootPEM, winnerProofCSRDER []byte, winnerHasActiveBridge bool) ([]byte, error) {
	if s.tlsMgr == nil {
		return nil, errors.New("TLS manager is required to issue split-brain bridge")
	}
	s.mu.Lock()
	exported := s.caExportedAt
	s.mu.Unlock()
	if exported <= 0 {
		return nil, errors.New("split-brain bridge skipped: local CA was never exported to clients")
	}
	if winnerHasActiveBridge {
		return nil, errors.New("split-brain bridge refused: winner mesh already carries an active bridge (hard chain depth <= 4)")
	}
	crossPEM, _, err := s.tlsMgr.SignStandbyCrossCert(winnerRootPEM, winnerProofCSRDER, tlsutil.DefaultCrossCertValidFor)
	if err != nil {
		return nil, fmt.Errorf("sign split-brain bridge CrossCert: %w", err)
	}
	return crossPEM, nil
}

// RecordCAExported records the timestamp when a client downloaded /ca.crt or /ca.mobileconfig
// so split-brain merges know whether mobile trust stores depend on this node's Root CA.
func (s *PKIService) RecordCAExported() {
	now := s.EffectiveNow().Unix()
	s.mu.Lock()
	if s.caExportedAt == 0 || now > s.caExportedAt {
		s.caExportedAt = now
		s.saveClockStateLocked()
	}
	s.mu.Unlock()
}

// RecordCloneDetected marks that a duplicate NodeID with a different ephemeral BootNonce was observed.
func (s *PKIService) RecordCloneDetected(remote NodeInfo) {
	s.mu.Lock()
	s.clonedNodeDetected = true
	s.mu.Unlock()
	s.logger.Error("mesh PKI flagged duplicate NodeID clone detection",
		"node_id", remote.NodeID,
		"remote_boot_nonce", remote.BootNonce,
	)
}

// RotateRootCA performs zero-downtime Root CA rotation (CA1 -> CA_next with 90-day transition
// CrossCert(CA_next by CA1, MaxPathLen: 1)), or upgrades a legacy v1 Root CA in-place to v2.
func (s *PKIService) RotateRootCA(ctx context.Context) (*tlsutil.RotateRootResult, error) {
	if s.tlsMgr == nil {
		return nil, errors.New("TLS manager is required to rotate Root CA")
	}
	res, err := s.tlsMgr.RotateRootCA("", tlsutil.DefaultCrossCertValidFor)
	if err != nil {
		return nil, err
	}

	s.mu.Lock()
	s.epoch++
	if len(res.NewFingerprintSHA256) >= 16 {
		s.meshID = res.NewFingerprintSHA256[:16]
	}
	s.role = PKIRoleFounder
	if s.pairing != nil && s.pairing.Signer() != nil {
		s.primaryNodeID = s.pairing.Signer().KeyID()
	}
	s.standbyNodeID = ""
	s.standbyCrossCert = nil
	s.standbyCrossPEM = nil
	s.activeBridgeMeshID = ""
	_ = os.Remove(s.standbyCrossCertPath())
	s.saveClockStateLocked()
	epoch := s.epoch
	s.mu.Unlock()

	s.logger.Info("rotated Mesh Root CA",
		"epoch", epoch,
		"old_fp", res.OldFingerprintSHA256,
		"new_fp", res.NewFingerprintSHA256,
		"has_transition_cross_cert", res.HasTransitionCross,
		"upgraded_from_v1", res.UpgradedFromV1,
	)
	return res, nil
}

// HandleStandbyCrossCert handles POST /api/v1/mesh/pki/standby-crosscert on Founder CA1.
// Enforces TLS 1.3 channel binding, single-use challenge nonce, ML-DSA-87 peer authentication,
// paired-peer authorization (immediately rejecting unpaired nodes), and Proof-of-Possession on CA2.
func (s *PKIService) HandleStandbyCrossCert(ctx context.Context, cs *tls.ConnectionState, req PKIStandbyRequest) (*PKIStandbyResponse, error) {
	if s.tlsMgr == nil || s.pairing == nil || s.pairing.Peers() == nil || s.pairing.Signer() == nil {
		return nil, errors.New("mesh PKI service is not configured")
	}
	ekm, err := ExportTLS13ChannelBinding(cs)
	if err != nil {
		return nil, err
	}
	nodeID := strings.ToLower(strings.TrimSpace(req.NodeID))
	if nodeID == "" {
		return nil, domain.NewValidationError("node_id", "is required")
	}
	peer, err := s.pairing.Peers().GetByNodeID(ctx, nodeID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrForbidden
		}
		return nil, err
	}

	nonce, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.NonceB64))
	if err != nil || len(nonce) != 32 {
		return nil, domain.NewValidationError("nonce_b64", "invalid challenge nonce")
	}
	proofCSRDER, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.ProofCSRDERB64))
	if err != nil || len(proofCSRDER) == 0 || len(proofCSRDER) > 32<<10 {
		return nil, domain.NewValidationError("proof_csr_der_b64", "invalid proof CSR payload")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.SignatureB64))
	if err != nil || len(sig) == 0 {
		return nil, domain.ErrUnauthorized
	}

	// Atomically consume the single-use challenge bound to this TLS 1.3 EKM.
	now := s.EffectiveNow()
	nonceKey := strings.ToLower(peer.NodeID) + ":" + hex.EncodeToString(nonce)
	s.mu.Lock()
	s.sweepExpiredChallengesLocked(now)
	chal, ok := s.challenges[nonceKey]
	if ok {
		delete(s.challenges, nonceKey)
	}
	role := s.role
	meshID := s.meshID
	epoch := s.epoch
	currentStandby := s.standbyNodeID
	s.mu.Unlock()

	if !ok || now.After(chal.expiresAt) || subtle.ConstantTimeCompare(chal.ekm, ekm) != 1 {
		return nil, domain.ErrUnauthorized
	}

	alg, err := crypto.ParseSignAlgorithm(peer.SigningAlgorithm)
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	payload := buildPKIStandbyReqPayload(peer.NodeID, ekm, nonce, req.StandbyRootPEM, proofCSRDER)
	if err := crypto.VerifyMLDSA(alg, peer.SigningPublicKey, ContextMeshPKI, payload, sig); err != nil {
		return nil, domain.ErrUnauthorized
	}

	if role != PKIRoleFounder || !s.tlsMgr.CanSignCrossCert() {
		return nil, domain.ErrForbidden
	}

	// Enforce single elected Standby CA2 unless the previous standby was unpaired.
	if currentStandby != "" && !strings.EqualFold(currentStandby, peer.NodeID) {
		if _, pErr := s.pairing.Peers().GetByNodeID(ctx, currentStandby); pErr == nil {
			return nil, domain.NewValidationError("standby", "another paired standby CA2 is already elected")
		}
	}

	crossPEM, _, err := s.tlsMgr.SignStandbyCrossCert(req.StandbyRootPEM, proofCSRDER, tlsutil.DefaultCrossCertValidFor)
	if err != nil {
		return nil, domain.NewValidationError("standby_root_pem", err.Error())
	}

	s.mu.Lock()
	s.standbyNodeID = peer.NodeID
	s.saveClockStateLocked()
	s.mu.Unlock()

	rootPEM := s.tlsMgr.CACertPEM()
	founderID := s.pairing.Signer().KeyID()
	custodianUTC := now.Unix()
	respPayload := buildPKIStandbyRespPayload(peer.NodeID, founderID, ekm, nonce, meshID, epoch, custodianUTC, rootPEM, crossPEM)
	respSig, err := s.pairing.Signer().Sign(ContextMeshPKI, respPayload)
	if err != nil {
		return nil, fmt.Errorf("sign standby CrossCert response: %w", err)
	}

	s.logger.Info("issued 90-day Name-Constrained Standby CA2 CrossCert",
		"standby_node_id", peer.NodeID,
		"mesh_id", meshID,
		"epoch", epoch,
	)

	return &PKIStandbyResponse{
		MeshID:              meshID,
		Epoch:               epoch,
		FounderNodeID:       founderID,
		CustodianUTC:        custodianUTC,
		RootCAPEM:           rootPEM,
		StandbyCrossCertPEM: crossPEM,
		SignatureB64:        base64.RawURLEncoding.EncodeToString(respSig),
	}, nil
}

// PromoteToStandbyFromPeer requests (or refreshes) a rolling 90-day Name-Constrained
// CrossCert(CA2 by CA1, MaxPathLen: 1) from Founder CA1 over a single TLS 1.3 connection.
// Once installed, this node becomes Standby CA2 and can issue CA1-trusted failover Sub-CAs
// to new or renewing mesh nodes even while Founder CA1 is offline!
func (s *PKIService) PromoteToStandbyFromPeer(ctx context.Context, founderPeer domain.TrustedPeer) (*PKIStandbyResponse, error) {
	if s.tlsMgr == nil || s.pairing == nil || s.pairing.Signer() == nil {
		return nil, errors.New("mesh PKI service is not configured")
	}
	if !s.tlsMgr.CanSignSubCA() {
		return nil, errors.New("local Root CA must be v2 (MaxPathLen >= 1) to act as Standby CA2")
	}
	var signerID string
	if s.pairing != nil && s.pairing.Signer() != nil {
		signerID = s.pairing.Signer().KeyID()
	}
	allowLoopback := (s.registry != nil && s.registry.allowLoopback()) || isLoopbackTestAllowed(signerID, founderPeer.NodeID)
	dialURLs := orderedHTTPSDialURLsWithLoopback(founderPeer.BaseURLs, allowLoopback)
	if len(dialURLs) == 0 {
		return nil, fmt.Errorf("founder peer %s has no HTTPS endpoints", founderPeer.NodeID)
	}

	pool := x509.NewCertPool()
	if len(founderPeer.CACertPEM) > 0 {
		pool.AppendCertsFromPEM(founderPeer.CACertPEM)
	}
	if localCA := s.tlsMgr.CACertPEM(); len(localCA) > 0 {
		pool.AppendCertsFromPEM(localCA)
	}

	var lastErr error
	for _, baseURL := range dialURLs {
		resp, err := s.promoteStandbySingleURL(ctx, founderPeer, baseURL, pool)
		if err != nil {
			lastErr = err
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no reachable HTTPS founder peer")
	}
	return nil, lastErr
}

func (s *PKIService) promoteStandbySingleURL(
	ctx context.Context,
	founderPeer domain.TrustedPeer,
	baseURL string,
	pool *x509.CertPool,
) (*PKIStandbyResponse, error) {
	var signerID string
	if s.pairing != nil && s.pairing.Signer() != nil {
		signerID = s.pairing.Signer().KeyID()
	}
	allowLoopback := (s.registry != nil && s.registry.allowLoopback()) || isLoopbackTestAllowed(signerID, founderPeer.NodeID)
	tr := &http.Transport{
		Proxy:       nil,
		DialContext: newSafePeerDialContext(allowLoopback),
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			Time:       s.EffectiveNow,
		},
		MaxConnsPerHost:     1,
		MaxIdleConnsPerHost: 1,
		DisableKeepAlives:   false,
		ForceAttemptHTTP2:   true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport:     tr,
		Timeout:       20 * time.Second,
		CheckRedirect: refusePeerRedirects,
	}

	selfID := s.pairing.Signer().KeyID()
	chalBody, _ := json.Marshal(PKIChallengeRequest{NodeID: selfID})
	chalReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/mesh/pki/challenge", bytes.NewReader(chalBody))
	if err != nil {
		return nil, err
	}
	chalReq.Header.Set("Content-Type", "application/json")

	chalResp, err := client.Do(chalReq)
	if err != nil {
		return nil, fmt.Errorf("standby challenge request failed: %w", err)
	}
	rawChal, readErr := io.ReadAll(io.LimitReader(chalResp.Body, 256<<10))
	_ = chalResp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if chalResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("standby challenge rejected (HTTP %d): %s", chalResp.StatusCode, strings.TrimSpace(string(rawChal)))
	}

	ekm, err := ExportTLS13ChannelBinding(chalResp.TLS)
	if err != nil {
		return nil, err
	}
	var chal PKIChallengeResponse
	if err := json.Unmarshal(rawChal, &chal); err != nil {
		return nil, err
	}
	nonce, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(chal.NonceB64))
	if err != nil || len(nonce) != 32 {
		return nil, errors.New("invalid standby challenge nonce")
	}
	chalSig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(chal.SignatureB64))
	if err != nil || len(chalSig) == 0 {
		return nil, errors.New("invalid standby challenge signature")
	}
	peerAlg, err := crypto.ParseSignAlgorithm(founderPeer.SigningAlgorithm)
	if err != nil {
		return nil, err
	}
	expChal := buildPKIChallengePayload(selfID, chal.CustodianNodeID, ekm, nonce, chal.CustodianUTC, chal.MeshID, chal.Epoch, chal.CanSignSubCA)
	if err := crypto.VerifyMLDSA(peerAlg, founderPeer.SigningPublicKey, ContextMeshPKI, expChal, chalSig); err != nil {
		return nil, fmt.Errorf("founder ML-DSA-87 challenge signature invalid: %w", err)
	}
	s.applyAuthenticatedCustodianClock(chal.CustodianUTC)

	localRootPEM := s.tlsMgr.LocalRootCAPEM()
	proofCSRDER, err := s.tlsMgr.GenerateLocalRootProofCSR()
	if err != nil {
		return nil, err
	}
	reqPayload := buildPKIStandbyReqPayload(selfID, ekm, nonce, localRootPEM, proofCSRDER)
	reqSig, err := s.pairing.Signer().Sign(ContextMeshPKI, reqPayload)
	if err != nil {
		return nil, err
	}

	stBody, _ := json.Marshal(PKIStandbyRequest{
		NodeID:         selfID,
		NonceB64:       chal.NonceB64,
		StandbyRootPEM: localRootPEM,
		ProofCSRDERB64: base64.RawURLEncoding.EncodeToString(proofCSRDER),
		SignatureB64:   base64.RawURLEncoding.EncodeToString(reqSig),
	})
	stReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/api/v1/mesh/pki/standby-crosscert", bytes.NewReader(stBody))
	if err != nil {
		return nil, err
	}
	stReq.Header.Set("Content-Type", "application/json")

	stResp, err := client.Do(stReq)
	if err != nil {
		return nil, fmt.Errorf("standby CrossCert request failed: %w", err)
	}
	rawSt, readErr := io.ReadAll(io.LimitReader(stResp.Body, 512<<10))
	_ = stResp.Body.Close()
	if readErr != nil {
		return nil, readErr
	}
	if stResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("standby CrossCert rejected (HTTP %d): %s", stResp.StatusCode, strings.TrimSpace(string(rawSt)))
	}

	var out PKIStandbyResponse
	if err := json.Unmarshal(rawSt, &out); err != nil {
		return nil, err
	}
	respSig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(out.SignatureB64))
	if err != nil || len(respSig) == 0 {
		return nil, errors.New("invalid standby CrossCert response signature")
	}
	expResp := buildPKIStandbyRespPayload(selfID, out.FounderNodeID, ekm, nonce, out.MeshID, out.Epoch, out.CustodianUTC, out.RootCAPEM, out.StandbyCrossCertPEM)
	if err := crypto.VerifyMLDSA(peerAlg, founderPeer.SigningPublicKey, ContextMeshPKI, expResp, respSig); err != nil {
		return nil, fmt.Errorf("founder ML-DSA-87 standby CrossCert response signature invalid: %w", err)
	}

	// Cryptographically verify CrossCert(CA2 by CA1) against CA1 before persisting!
	rootCert, err := parseOneCert(out.RootCAPEM)
	if err != nil {
		return nil, fmt.Errorf("parse founder Root CA: %w", err)
	}
	crossCert, err := parseOneCert(out.StandbyCrossCertPEM)
	if err != nil {
		return nil, fmt.Errorf("parse Standby CrossCert: %w", err)
	}
	if err := crossCert.CheckSignatureFrom(rootCert); err != nil {
		return nil, fmt.Errorf("Standby CrossCert does not verify under Founder CA1: %w", err)
	}
	if !crossCert.IsCA || crossCert.MaxPathLen < 1 {
		return nil, errors.New("Standby CrossCert missing IsCA or MaxPathLen >= 1")
	}

	// Persist standby_crosscert.crt atomically and update role -> standby.
	if p := s.standbyCrossCertPath(); p != "" {
		_ = writeMeshAtomicFile(p, out.StandbyCrossCertPEM, 0o644)
	}

	s.mu.Lock()
	s.role = PKIRoleStandby
	s.primaryNodeID = out.FounderNodeID
	s.standbyNodeID = selfID
	if out.MeshID != "" {
		s.meshID = out.MeshID
	}
	if out.Epoch > s.epoch {
		s.epoch = out.Epoch
	}
	s.standbyCrossCert = crossCert
	s.standbyCrossPEM = append([]byte(nil), out.StandbyCrossCertPEM...)
	s.saveClockStateLocked()
	s.mu.Unlock()

	s.logger.Info("promoted node to Dual-CA Standby (CA2) with 90-day CrossCert from Founder CA1",
		"founder_node_id", out.FounderNodeID,
		"expires_at", crossCert.NotAfter.UTC().Format(time.RFC3339),
	)
	return &out, nil
}

// StandbyNeedsRefresh reports whether this Standby CA2 node's CrossCert has <= 30 days remaining.
func (s *PKIService) StandbyNeedsRefresh() bool {
	s.mu.Lock()
	role := s.role
	cert := s.standbyCrossCert
	s.mu.Unlock()
	if role != PKIRoleStandby {
		return false
	}
	if cert == nil {
		return true
	}
	now := s.EffectiveNow()
	return !now.Before(cert.NotAfter.Add(-tlsutil.DefaultCrossCertRenewBefore))
}

func (s *PKIService) canActAsSubCACustodian() bool {
	if s.tlsMgr == nil || !s.tlsMgr.CanSignSubCA() {
		return false
	}
	// Case 1: Active Founder CA1 (local Root CA IS the active Mesh Root CA).
	if bytes.Equal(bytes.TrimSpace(s.tlsMgr.CACertPEM()), bytes.TrimSpace(s.tlsMgr.LocalRootCAPEM())) {
		return true
	}
	// Case 2: Active Standby CA2 with a valid, non-expired CrossCert(CA2 by CA1).
	return len(s.activeStandbyCrossCertPEM(s.EffectiveNow())) > 0
}

func (s *PKIService) activeStandbyCrossCertPEM(now time.Time) []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.standbyCrossCert == nil || len(s.standbyCrossPEM) == 0 {
		return nil
	}
	if now.Before(s.standbyCrossCert.NotBefore) || now.After(s.standbyCrossCert.NotAfter) {
		return nil
	}
	return append([]byte(nil), s.standbyCrossPEM...)
}

func (s *PKIService) orderCustodianPeers(peers []domain.TrustedPeer) []domain.TrustedPeer {
	s.mu.Lock()
	primaryID := s.primaryNodeID
	standbyID := s.standbyNodeID
	s.mu.Unlock()

	var primary, standby, rest []domain.TrustedPeer
	for _, p := range peers {
		switch {
		case primaryID != "" && strings.EqualFold(p.NodeID, primaryID):
			primary = append(primary, p)
		case standbyID != "" && strings.EqualFold(p.NodeID, standbyID):
			standby = append(standby, p)
		default:
			rest = append(rest, p)
		}
	}
	out := make([]domain.TrustedPeer, 0, len(peers))
	out = append(out, primary...)
	out = append(out, standby...)
	out = append(out, rest...)
	return out
}

func (s *PKIService) standbyCrossCertPath() string {
	if s.certsDir == "" {
		return ""
	}
	return filepath.Join(s.certsDir, "standby_crosscert.crt")
}

func (s *PKIService) loadStandbyCrossCert() {
	p := s.standbyCrossCertPath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	cert, err := parseOneCert(raw)
	if err != nil || !cert.IsCA || cert.MaxPathLen < 1 {
		return
	}
	s.standbyCrossCert = cert
	s.standbyCrossPEM = raw
}

func parseOneCert(rawPEM []byte) (*x509.Certificate, error) {
	block, rest := pem.Decode(bytes.TrimSpace(rawPEM))
	if block == nil || block.Type != "CERTIFICATE" || len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("invalid single X.509 PEM certificate")
	}
	return x509.ParseCertificate(block.Bytes)
}

func buildPKIStandbyReqPayload(nodeID string, ekm, nonce, standbyRootPEM, proofCSRDER []byte) []byte {
	rSum := sha512.Sum384(bytes.TrimSpace(standbyRootPEM))
	cSum := sha512.Sum384(proofCSRDER)
	return []byte(fmt.Sprintf("standby-req\n%s\n%s\n%s\n%s\n%s",
		strings.ToLower(strings.TrimSpace(nodeID)),
		hex.EncodeToString(ekm),
		hex.EncodeToString(nonce),
		hex.EncodeToString(rSum[:]),
		hex.EncodeToString(cSum[:]),
	))
}

func buildPKIStandbyRespPayload(nodeID, founderID string, ekm, nonce []byte, meshID string, epoch uint64, custodianUTC int64, rootPEM, crossPEM []byte) []byte {
	rSum := sha512.Sum384(bytes.TrimSpace(rootPEM))
	xSum := sha512.Sum384(bytes.TrimSpace(crossPEM))
	return []byte(fmt.Sprintf("standby-resp\n%s\n%s\n%s\n%s\n%s\n%d\n%d\n%s\n%s",
		strings.ToLower(strings.TrimSpace(nodeID)),
		strings.ToLower(strings.TrimSpace(founderID)),
		hex.EncodeToString(ekm),
		hex.EncodeToString(nonce),
		meshID,
		epoch,
		custodianUTC,
		hex.EncodeToString(rSum[:]),
		hex.EncodeToString(xSum[:]),
	))
}
