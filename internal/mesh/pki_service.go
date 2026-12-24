package mesh

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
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
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/tlsutil"
)

const (
	// PKIExporterLabel is the RFC 8446 TLS 1.3 keying material exporter label for channel binding.
	PKIExporterLabel = "EXPORTER-go-share-pki-v1"

	// PKIExporterLength is the 256-bit (32-byte) exported channel-binding secret length.
	PKIExporterLength = 32

	// ContextMeshPKI is the FIPS 204 ML-DSA-87 domain-separation context for mesh PKI operations.
	ContextMeshPKI = "go-share-pki-v1"

	pkiChallengeTTL       = 2 * time.Minute
	pkiMaxPendingChals    = 256
	defaultPKIRenewTicker = 1 * time.Hour
)

// ErrTLS13Required is returned when a PKI endpoint is invoked without a TLS 1.3 connection.
var ErrTLS13Required = errors.New("mesh PKI endpoints require TLS 1.3 for channel binding")

// ErrPKIRateLimited is returned when the in-memory pending PKI challenge table is saturated.
var ErrPKIRateLimited = errors.New("too many pending PKI enrollment challenges; try again shortly")

// PKIChallengeRequest is sent by a paired node to POST /api/v1/mesh/pki/challenge.
type PKIChallengeRequest struct {
	NodeID string `json:"node_id"`
}

// PKIChallengeResponse is returned by a CA custodian with a single-use nonce and ML-DSA-87 signed UTC clock.
type PKIChallengeResponse struct {
	NonceB64        string `json:"nonce_b64"`
	CustodianUTC    int64  `json:"custodian_utc"`
	CustodianNodeID string `json:"custodian_node_id"`
	MeshID          string `json:"mesh_id"`
	Epoch           uint64 `json:"epoch"`
	CanSignSubCA    bool   `json:"can_sign_subca"`
	SignatureB64    string `json:"signature_b64"`
}

// PKIEnrollRequest is sent to POST /api/v1/mesh/pki/enroll or /api/v1/mesh/pki/renew over the same TLS 1.3 socket.
type PKIEnrollRequest struct {
	NodeID       string `json:"node_id"`
	NonceB64     string `json:"nonce_b64"`
	CSRDERB64    string `json:"csr_der_b64"`
	SignatureB64 string `json:"signature_b64"`
}

// PKIEnrollResponse carries the newly minted 30-day Name-Constrained Sub-CA and active Mesh Root CA.
type PKIEnrollResponse struct {
	MeshID          string `json:"mesh_id"`
	Epoch           uint64 `json:"epoch"`
	CustodianNodeID string `json:"custodian_node_id"`
	CustodianUTC    int64  `json:"custodian_utc"`
	RootCAPEM       []byte `json:"root_ca_pem"`
	SubCAPEM        []byte `json:"sub_ca_pem"`
	CrossCertPEM    []byte `json:"cross_cert_pem,omitempty"`
	SignatureB64    string `json:"signature_b64"`
}

// PKIStatus summarizes local Mesh PKI hierarchy, Dual-CA role, renewal readiness, and clock-skew state.
type PKIStatus struct {
	MeshID               string            `json:"mesh_id"`
	Epoch                uint64            `json:"epoch"`
	Role                 string            `json:"role"`
	PrimaryNodeID        string            `json:"primary_node_id,omitempty"`
	StandbyNodeID        string            `json:"standby_node_id,omitempty"`
	HasStandbyCrossCert  bool              `json:"has_standby_cross_cert,omitempty"`
	StandbyCrossNotAfter *time.Time        `json:"standby_cross_not_after,omitempty"`
	CAExportedAt         int64             `json:"ca_exported_at,omitempty"`
	ActiveBridgeMeshID   string            `json:"active_bridge_mesh_id,omitempty"`
	ClonedNodeDetected   bool              `json:"cloned_node_detected,omitempty"`
	HierarchyVersion     int               `json:"hierarchy_version"`
	CanSignSubCA         bool              `json:"can_sign_subca"`
	CanSignCrossCert     bool              `json:"can_sign_cross_cert"`
	NeedsRenewal         bool              `json:"needs_renewal"`
	ClockOffsetSec       int64             `json:"clock_offset_sec"`
	HighWaterUTC         int64             `json:"high_water_utc"`
	CertInfo             *tlsutil.CertInfo `json:"cert_info,omitempty"`
}

type pendingPKIChallenge struct {
	nodeID       string
	nonce        []byte
	ekm          []byte
	custodianUTC int64
	expiresAt    time.Time
}

type persistedClockState struct {
	HighWaterUTC       int64  `json:"high_water_utc"`
	MeshID             string `json:"mesh_id,omitempty"`
	Epoch              uint64 `json:"epoch,omitempty"`
	Role               string `json:"role,omitempty"`
	PrimaryNodeID      string `json:"primary_node_id,omitempty"`
	StandbyNodeID      string `json:"standby_node_id,omitempty"`
	CAExportedAt       int64  `json:"ca_exported_at,omitempty"`
	ActiveBridgeMeshID string `json:"active_bridge_mesh_id,omitempty"`
}

// PKIService orchestrates TLS 1.3 channel-bound CSR enrollment, ML-DSA-87 challenge-response,
// Dual-CA Active-Standby (CA1 + CA2 CrossCert), split-brain merging, silent 15-day Sub-CA
// auto-renewal, root rotation, and RTC-less clock-offset recovery across paired mesh nodes.
type PKIService struct {
	tlsMgr   *tlsutil.Manager
	pairing  *PairingService
	registry *PeerRegistry
	certsDir string
	logger   *slog.Logger

	mu                 sync.Mutex
	challenges         map[string]pendingPKIChallenge
	meshID             string
	epoch              uint64
	role               string
	primaryNodeID      string
	standbyNodeID      string
	caExportedAt       int64
	activeBridgeMeshID string
	standbyCrossCert   *x509.Certificate
	standbyCrossPEM    []byte
	clonedNodeDetected bool
	nowFn              func() time.Time

	clockOffsetSec atomic.Int64
	highWaterUTC   atomic.Int64
}

// NewPKIService initializes a PKIService backed by tlsMgr and pairing.
func NewPKIService(
	tlsMgr *tlsutil.Manager,
	pairing *PairingService,
	registry *PeerRegistry,
	certsDir string,
	logger *slog.Logger,
) *PKIService {
	if logger == nil {
		logger = slog.Default()
	}
	s := &PKIService{
		tlsMgr:     tlsMgr,
		pairing:    pairing,
		registry:   registry,
		certsDir:   strings.TrimSpace(certsDir),
		logger:     logger,
		challenges: make(map[string]pendingPKIChallenge),
		epoch:      1,
		nowFn:      time.Now,
	}
	s.loadClockState()
	s.loadStandbyCrossCert()
	if s.meshID == "" && tlsMgr != nil {
		info := tlsMgr.Info()
		if len(info.CAFingerprintSHA256) >= 16 {
			s.meshID = info.CAFingerprintSHA256[:16]
		}
	}
	if s.role == "" {
		if tlsMgr != nil && bytes.Equal(bytes.TrimSpace(tlsMgr.CACertPEM()), bytes.TrimSpace(tlsMgr.LocalRootCAPEM())) {
			s.role = PKIRoleFounder
			if pairing != nil && pairing.Signer() != nil {
				s.primaryNodeID = pairing.Signer().KeyID()
			}
		} else {
			s.role = PKIRoleMember
		}
	}
	// Advance high-water mark if local wall clock is sane (> 2024-01-01).
	nowUnix := s.rawNow().Unix()
	if nowUnix > 1704067200 && nowUnix > s.highWaterUTC.Load() {
		s.highWaterUTC.Store(nowUnix)
		s.saveClockStateLocked()
	}
	return s
}

// SetClock overrides the base clock (intended for deterministic tests).
func (s *PKIService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.nowFn = fn
		s.mu.Unlock()
	}
}

func (s *PKIService) rawNow() time.Time {
	s.mu.Lock()
	fn := s.nowFn
	s.mu.Unlock()
	return fn().UTC()
}

// EffectiveNow returns UTC wall time adjusted by any authenticated custodian clock offset
// and floored at the persisted monotonic high_water_utc for RTC-less devices.
func (s *PKIService) EffectiveNow() time.Time {
	t := s.rawNow().Add(time.Duration(s.clockOffsetSec.Load()) * time.Second)
	if hw := s.highWaterUTC.Load(); hw > 0 && t.Unix() < hw {
		return time.Unix(hw, 0).UTC()
	}
	return t
}

// Status returns non-sensitive PKI status metadata for GET /api/v1/mesh/pki/status.
func (s *PKIService) Status() PKIStatus {
	s.mu.Lock()
	meshID := s.meshID
	epoch := s.epoch
	role := s.role
	primaryID := s.primaryNodeID
	standbyID := s.standbyNodeID
	caExportedAt := s.caExportedAt
	bridgeMesh := s.activeBridgeMeshID
	cloned := s.clonedNodeDetected
	standbyCert := s.standbyCrossCert
	s.mu.Unlock()

	st := PKIStatus{
		MeshID:             meshID,
		Epoch:              epoch,
		Role:               role,
		PrimaryNodeID:      primaryID,
		StandbyNodeID:      standbyID,
		CAExportedAt:       caExportedAt,
		ActiveBridgeMeshID: bridgeMesh,
		ClonedNodeDetected: cloned,
		ClockOffsetSec:     s.clockOffsetSec.Load(),
		HighWaterUTC:       s.highWaterUTC.Load(),
	}
	if standbyCert != nil {
		st.HasStandbyCrossCert = true
		t := standbyCert.NotAfter.UTC()
		st.StandbyCrossNotAfter = &t
	}
	if s.tlsMgr != nil {
		info := s.tlsMgr.Info()
		st.CertInfo = &info
		st.HierarchyVersion = info.HierarchyVersion
		st.CanSignSubCA = s.canActAsSubCACustodian()
		st.CanSignCrossCert = s.role == PKIRoleFounder && s.tlsMgr.CanSignCrossCert()
		st.NeedsRenewal = s.tlsMgr.SubCANeedsRenewal()
	}
	return st
}

// ExportTLS13ChannelBinding enforces TLS 1.3 and exports a 32-byte RFC 8446 channel-binding token.
func ExportTLS13ChannelBinding(cs *tls.ConnectionState) ([]byte, error) {
	if cs == nil || cs.Version != tls.VersionTLS13 {
		return nil, ErrTLS13Required
	}
	ekm, err := cs.ExportKeyingMaterial(PKIExporterLabel, nil, PKIExporterLength)
	if err != nil {
		return nil, fmt.Errorf("export TLS 1.3 keying material: %w", err)
	}
	if len(ekm) != PKIExporterLength {
		return nil, errors.New("unexpected TLS 1.3 exported keying material length")
	}
	return ekm, nil
}

// IssueChallenge handles POST /api/v1/mesh/pki/challenge.
// It enforces TLS 1.3 channel binding, verifies the caller is a currently paired peer,
// stores a single-use 32-byte nonce bound to (nodeID, ekm), and returns an ML-DSA-87 signed
// challenge including the custodian's authoritative UTC timestamp.
func (s *PKIService) IssueChallenge(ctx context.Context, cs *tls.ConnectionState, req PKIChallengeRequest) (*PKIChallengeResponse, error) {
	if s.pairing == nil || s.pairing.Peers() == nil || s.pairing.Signer() == nil {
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

	nonce := make([]byte, 32)
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate PKI challenge nonce: %w", err)
	}

	now := s.EffectiveNow()
	custodianUTC := now.Unix()
	nonceKey := peer.NodeID + ":" + hex.EncodeToString(nonce)

	s.mu.Lock()
	s.sweepExpiredChallengesLocked(now)
	if len(s.challenges) >= pkiMaxPendingChals {
		s.mu.Unlock()
		return nil, ErrPKIRateLimited
	}
	s.challenges[nonceKey] = pendingPKIChallenge{
		nodeID:       strings.ToLower(peer.NodeID),
		nonce:        append([]byte(nil), nonce...),
		ekm:          append([]byte(nil), ekm...),
		custodianUTC: custodianUTC,
		expiresAt:    now.Add(pkiChallengeTTL),
	}
	meshID := s.meshID
	epoch := s.epoch
	s.mu.Unlock()

	canSign := s.canActAsSubCACustodian()
	custodianID := s.pairing.Signer().KeyID()
	payload := buildPKIChallengePayload(peer.NodeID, custodianID, ekm, nonce, custodianUTC, meshID, epoch, canSign)
	sig, err := s.pairing.Signer().Sign(ContextMeshPKI, payload)
	if err != nil {
		return nil, fmt.Errorf("sign PKI challenge: %w", err)
	}

	return &PKIChallengeResponse{
		NonceB64:        base64.RawURLEncoding.EncodeToString(nonce),
		CustodianUTC:    custodianUTC,
		CustodianNodeID: custodianID,
		MeshID:          meshID,
		Epoch:           epoch,
		CanSignSubCA:    canSign,
		SignatureB64:    base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

// HandleEnroll handles POST /api/v1/mesh/pki/enroll and POST /api/v1/mesh/pki/renew.
// It enforces TLS 1.3 channel binding, atomically consumes the single-use challenge nonce,
// verifies the requestor's ML-DSA-87 signature over (ekm || nonce || sha384(csrDER)),
// performs zero-trust Sub-CA CSR signing, and signs the response with the custodian's ML-DSA-87 key.
func (s *PKIService) HandleEnroll(ctx context.Context, cs *tls.ConnectionState, req PKIEnrollRequest) (*PKIEnrollResponse, error) {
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
	csrDER, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.CSRDERB64))
	if err != nil || len(csrDER) == 0 || len(csrDER) > 32<<10 {
		return nil, domain.NewValidationError("csr_der_b64", "invalid CSR payload")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(req.SignatureB64))
	if err != nil || len(sig) == 0 {
		return nil, domain.ErrUnauthorized
	}

	// Atomically consume the single-use challenge (prevents replay & cross-connection relay).
	now := s.EffectiveNow()
	nonceKey := strings.ToLower(peer.NodeID) + ":" + hex.EncodeToString(nonce)
	s.mu.Lock()
	s.sweepExpiredChallengesLocked(now)
	chal, ok := s.challenges[nonceKey]
	if ok {
		delete(s.challenges, nonceKey)
	}
	meshID := s.meshID
	epoch := s.epoch
	s.mu.Unlock()

	if !ok || now.After(chal.expiresAt) {
		return nil, domain.ErrUnauthorized
	}
	if subtle.ConstantTimeCompare(chal.ekm, ekm) != 1 {
		return nil, domain.ErrUnauthorized
	}

	alg, err := crypto.ParseSignAlgorithm(peer.SigningAlgorithm)
	if err != nil {
		return nil, domain.ErrUnauthorized
	}
	csrHash := sha512.Sum384(csrDER)
	enrollPayload := buildPKIEnrollPayload(peer.NodeID, ekm, nonce, csrHash[:])
	if err := crypto.VerifyMLDSA(alg, peer.SigningPublicKey, ContextMeshPKI, enrollPayload, sig); err != nil {
		return nil, domain.ErrUnauthorized
	}

	if !s.canActAsSubCACustodian() {
		return nil, domain.NewValidationError("pki", "custodian cannot sign Sub-CAs")
	}

	subCAPEM, _, err := s.tlsMgr.SignNodeSubCACSR(csrDER, peer.NodeID, tlsutil.DefaultSubCAValidFor)
	if err != nil {
		return nil, domain.NewValidationError("csr_der_b64", err.Error())
	}

	rootPEM := s.tlsMgr.CACertPEM()
	crossPEM := s.tlsMgr.CrossCertPEM()
	// When operating as Standby CA2 custodian (signing with local CA2 while Mesh Root is CA1),
	// attach our valid CrossCert(CA2 by CA1) so the enrolled peer serves [Leaf, SubCA, CrossCert]
	// and validates green on phones trusting ONLY CA1!
	if standbyCross := s.activeStandbyCrossCertPEM(now); len(standbyCross) > 0 && !bytes.Equal(bytes.TrimSpace(rootPEM), bytes.TrimSpace(s.tlsMgr.LocalRootCAPEM())) {
		crossPEM = standbyCross
	}
	custodianUTC := now.Unix()
	custodianID := s.pairing.Signer().KeyID()

	respPayload := buildPKIEnrollResponsePayload(
		peer.NodeID, custodianID, ekm, nonce, meshID, epoch, custodianUTC, rootPEM, subCAPEM, crossPEM,
	)
	respSig, err := s.pairing.Signer().Sign(ContextMeshPKI, respPayload)
	if err != nil {
		return nil, fmt.Errorf("sign PKI enroll response: %w", err)
	}

	return &PKIEnrollResponse{
		MeshID:          meshID,
		Epoch:           epoch,
		CustodianNodeID: custodianID,
		CustodianUTC:    custodianUTC,
		RootCAPEM:       rootPEM,
		SubCAPEM:        subCAPEM,
		CrossCertPEM:    crossPEM,
		SignatureB64:    base64.RawURLEncoding.EncodeToString(respSig),
	}, nil
}

// EnrollFromPeer performs the full TLS 1.3 channel-bound challenge + zero-trust CSR enrollment
// (or renewal) against a paired custodian peer over a single pinned TLS 1.3 connection.
// On success, it atomically installs the Mesh Root CA + per-node Sub-CA (+ optional CrossCert)
// and hot-swaps the server's live TLS certificate without dropping active connections.
func (s *PKIService) EnrollFromPeer(ctx context.Context, peer domain.TrustedPeer, isRenewal bool) (*PKIEnrollResponse, error) {
	if s.tlsMgr == nil || s.pairing == nil || s.pairing.Signer() == nil {
		return nil, errors.New("mesh PKI service is not configured")
	}
	var signerID string
	if s.pairing != nil && s.pairing.Signer() != nil {
		signerID = s.pairing.Signer().KeyID()
	}
	allowLoopback := (s.registry != nil && s.registry.allowLoopback()) || isLoopbackTestAllowed(signerID, peer.NodeID)
	dialURLs := orderedHTTPSDialURLsWithLoopback(peer.BaseURLs, allowLoopback)
	if len(dialURLs) == 0 {
		return nil, fmt.Errorf("peer %s has no HTTPS endpoints for TLS 1.3 PKI enrollment", peer.NodeID)
	}

	pool := x509.NewCertPool()
	if len(peer.CACertPEM) > 0 {
		pool.AppendCertsFromPEM(peer.CACertPEM)
	}
	if localCA := s.tlsMgr.CACertPEM(); len(localCA) > 0 {
		pool.AppendCertsFromPEM(localCA)
	}

	var lastErr error
	for _, baseURL := range dialURLs {
		resp, err := s.enrollFromSingleBaseURL(ctx, peer, baseURL, pool, isRenewal, false)
		if err != nil && isCertTimeValidityError(err) && len(peer.CACertPEM) > 0 && len(peer.SigningPublicKey) > 0 {
			// RTC-less / heavily drifted clock recovery path: only enabled for already-paired peers
			// with pinned CA + ML-DSA-87 public key. Enforces pinned Root CA + hostname verification
			// AND ML-DSA-87 verification of custodian_utc, then strictly re-verifies against custodian_utc.
			resp, err = s.enrollFromSingleBaseURL(ctx, peer, baseURL, pool, isRenewal, true)
		}
		if err != nil {
			lastErr = err
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no reachable HTTPS custodian peer")
	}
	return nil, lastErr
}

func (s *PKIService) enrollFromSingleBaseURL(
	ctx context.Context,
	peer domain.TrustedPeer,
	baseURL string,
	pool *x509.CertPool,
	isRenewal bool,
	clockRecoveryMode bool,
) (*PKIEnrollResponse, error) {
	parsedURL, err := url.Parse(baseURL)
	if err != nil || parsedURL.Hostname() == "" {
		return nil, fmt.Errorf("invalid peer HTTPS URL %q", baseURL)
	}
	serverName := parsedURL.Hostname()

	var tlsCfg *tls.Config
	if !clockRecoveryMode {
		tlsCfg = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
			Time:       s.EffectiveNow,
		}
	} else {
		// Strict pinned-CA verification tolerant ONLY of clock skew during bootstrap,
		// followed immediately below by ML-DSA-87 authenticated custodian_utc + strict chain check.
		tlsCfg = &tls.Config{
			MinVersion:         tls.VersionTLS13,
			InsecureSkipVerify: true, // Custom VerifyConnection strictly validates chain against pinned pool below.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if cs.Version != tls.VersionTLS13 {
					return ErrTLS13Required
				}
				if len(cs.PeerCertificates) == 0 {
					return errors.New("peer presented no TLS certificates")
				}
				leaf := cs.PeerCertificates[0]
				ints := x509.NewCertPool()
				for _, c := range cs.PeerCertificates[1:] {
					ints.AddCert(c)
				}
				// Verify chain cryptographically using a timestamp inside the leaf's NotBefore..NotAfter
				// window; full wall-clock validity is verified against ML-DSA-87 signed custodian_utc below!
				probeTime := leaf.NotBefore.Add(24 * time.Hour)
				if probeTime.After(leaf.NotAfter) {
					probeTime = leaf.NotBefore.Add(time.Minute)
				}
				_, vErr := leaf.Verify(x509.VerifyOptions{
					DNSName:       serverName,
					Roots:         pool,
					Intermediates: ints,
					CurrentTime:   probeTime,
					KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
				})
				return vErr
			},
		}
	}

	var signerID string
	if s.pairing != nil && s.pairing.Signer() != nil {
		signerID = s.pairing.Signer().KeyID()
	}
	allowLoopback := (s.registry != nil && s.registry.allowLoopback()) || isLoopbackTestAllowed(signerID, peer.NodeID)

	// Single keep-alive connection guarantees /challenge and /enroll share identical TLS 1.3 EKM.
	tr := &http.Transport{
		Proxy:               nil,
		DialContext:         newSafePeerDialContext(allowLoopback),
		TLSClientConfig:     tlsCfg,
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
		return nil, fmt.Errorf("PKI challenge request failed: %w", err)
	}
	rawChal, readErr := io.ReadAll(io.LimitReader(chalResp.Body, 256<<10))
	_ = chalResp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read PKI challenge response: %w", readErr)
	}
	if chalResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PKI challenge rejected (HTTP %d): %s", chalResp.StatusCode, strings.TrimSpace(string(rawChal)))
	}

	ekm, err := ExportTLS13ChannelBinding(chalResp.TLS)
	if err != nil {
		return nil, err
	}

	var chal PKIChallengeResponse
	if err := json.Unmarshal(rawChal, &chal); err != nil {
		return nil, fmt.Errorf("decode PKI challenge: %w", err)
	}
	if !strings.EqualFold(chal.CustodianNodeID, peer.NodeID) {
		return nil, errors.New("PKI challenge custodian_node_id mismatch")
	}
	nonce, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(chal.NonceB64))
	if err != nil || len(nonce) != 32 {
		return nil, errors.New("invalid PKI challenge nonce")
	}
	chalSig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(chal.SignatureB64))
	if err != nil || len(chalSig) == 0 {
		return nil, errors.New("invalid PKI challenge signature encoding")
	}
	peerAlg, err := crypto.ParseSignAlgorithm(peer.SigningAlgorithm)
	if err != nil {
		return nil, err
	}
	expectedChalPayload := buildPKIChallengePayload(
		selfID, chal.CustodianNodeID, ekm, nonce, chal.CustodianUTC, chal.MeshID, chal.Epoch, chal.CanSignSubCA,
	)
	if err := crypto.VerifyMLDSA(peerAlg, peer.SigningPublicKey, ContextMeshPKI, expectedChalPayload, chalSig); err != nil {
		return nil, fmt.Errorf("custodian ML-DSA-87 challenge signature invalid: %w", err)
	}

	// Authenticate clock offset & strictly re-verify peer TLS chain if clockRecoveryMode was used!
	s.applyAuthenticatedCustodianClock(chal.CustodianUTC)
	if clockRecoveryMode && chalResp.TLS != nil && len(chalResp.TLS.PeerCertificates) > 0 {
		leaf := chalResp.TLS.PeerCertificates[0]
		ints := x509.NewCertPool()
		for _, c := range chalResp.TLS.PeerCertificates[1:] {
			ints.AddCert(c)
		}
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       serverName,
			Roots:         pool,
			Intermediates: ints,
			CurrentTime:   time.Unix(chal.CustodianUTC, 0).UTC(),
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			return nil, fmt.Errorf("peer TLS chain failed strict validation against authenticated custodian UTC: %w", err)
		}
	}

	if !chal.CanSignSubCA {
		return nil, errors.New("custodian peer cannot sign Sub-CAs (legacy v1 root)")
	}

	// Step 2: Generate fresh ECDSA P-384 Sub-CA keypair & CSR, sign with ML-DSA-87 over EKM + nonce + CSR digest.
	csrDER, subCAKey, err := s.tlsMgr.GenerateSubCACSR()
	if err != nil {
		return nil, err
	}
	csrHash := sha512.Sum384(csrDER)
	enrollPayload := buildPKIEnrollPayload(selfID, ekm, nonce, csrHash[:])
	enrollSig, err := s.pairing.Signer().Sign(ContextMeshPKI, enrollPayload)
	if err != nil {
		return nil, fmt.Errorf("sign PKI enroll request: %w", err)
	}

	endpoint := "/api/v1/mesh/pki/enroll"
	if isRenewal {
		endpoint = "/api/v1/mesh/pki/renew"
	}
	enrBody, _ := json.Marshal(PKIEnrollRequest{
		NodeID:       selfID,
		NonceB64:     chal.NonceB64,
		CSRDERB64:    base64.RawURLEncoding.EncodeToString(csrDER),
		SignatureB64: base64.RawURLEncoding.EncodeToString(enrollSig),
	})
	enrReq, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+endpoint, bytes.NewReader(enrBody))
	if err != nil {
		return nil, err
	}
	enrReq.Header.Set("Content-Type", "application/json")

	enrResp, err := client.Do(enrReq)
	if err != nil {
		return nil, fmt.Errorf("PKI enroll request failed: %w", err)
	}
	rawEnr, readErr := io.ReadAll(io.LimitReader(enrResp.Body, 512<<10))
	_ = enrResp.Body.Close()
	if readErr != nil {
		return nil, fmt.Errorf("read PKI enroll response: %w", readErr)
	}
	if enrResp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("PKI enroll rejected (HTTP %d): %s", enrResp.StatusCode, strings.TrimSpace(string(rawEnr)))
	}

	var out PKIEnrollResponse
	if err := json.Unmarshal(rawEnr, &out); err != nil {
		return nil, fmt.Errorf("decode PKI enroll response: %w", err)
	}
	respSig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(out.SignatureB64))
	if err != nil || len(respSig) == 0 {
		return nil, errors.New("invalid PKI enroll response signature encoding")
	}
	expectedRespPayload := buildPKIEnrollResponsePayload(
		selfID, out.CustodianNodeID, ekm, nonce, out.MeshID, out.Epoch, out.CustodianUTC,
		out.RootCAPEM, out.SubCAPEM, out.CrossCertPEM,
	)
	if err := crypto.VerifyMLDSA(peerAlg, peer.SigningPublicKey, ContextMeshPKI, expectedRespPayload, respSig); err != nil {
		return nil, fmt.Errorf("custodian ML-DSA-87 enroll response signature invalid: %w", err)
	}

	// Atomically validate chain, persist ca.crt/subca.*/crosscert.crt, and hot-swap live server TLS leaf!
	if err := s.tlsMgr.InstallMeshCredentials(out.RootCAPEM, out.SubCAPEM, out.CrossCertPEM, subCAKey); err != nil {
		return nil, fmt.Errorf("install enrolled mesh credentials: %w", err)
	}

	s.mu.Lock()
	if out.MeshID != "" {
		s.meshID = out.MeshID
	}
	if out.Epoch > s.epoch {
		s.epoch = out.Epoch
	}
	if s.role == PKIRoleFounder && !bytes.Equal(bytes.TrimSpace(out.RootCAPEM), bytes.TrimSpace(s.tlsMgr.LocalRootCAPEM())) {
		s.role = PKIRoleMember
	}
	// If we enrolled directly from the Mesh Root Founder (no standby CrossCert), remember primaryNodeID.
	if len(out.CrossCertPEM) == 0 && out.CustodianNodeID != "" {
		s.primaryNodeID = out.CustodianNodeID
	}
	s.saveClockStateLocked()
	s.mu.Unlock()

	// Update stored peer Root CA if it upgraded or changed to the shared Mesh Root CA.
	if s.pairing.Peers() != nil && len(out.RootCAPEM) > 0 && !bytes.Equal(bytes.TrimSpace(peer.CACertPEM), bytes.TrimSpace(out.RootCAPEM)) {
		updated := peer.Clone()
		updated.CACertPEM = append([]byte(nil), out.RootCAPEM...)
		_ = s.pairing.Peers().Upsert(ctx, &updated)
		if s.registry != nil {
			s.registry.MarkTrustedPeer(updated)
		}
	}

	s.logger.Info("enrolled per-node Sub-CA from mesh custodian",
		"custodian_node_id", out.CustodianNodeID,
		"mesh_id", out.MeshID,
		"epoch", out.Epoch,
		"renewal", isRenewal,
		"has_cross_cert", len(out.CrossCertPEM) > 0,
	)
	return &out, nil
}

// RenewIfNeeded checks whether this node's Sub-CA is within its 15-day renewal window (or expired),
// whether a Standby CA2 CrossCert needs its 30-day refresh, or whether a failover 4-cert chain can
// collapse back to a direct 3-cert CA1 chain now that Founder CA1 is reachable again.
func (s *PKIService) RenewIfNeeded(ctx context.Context) bool {
	if s.tlsMgr == nil || s.pairing == nil || s.pairing.Peers() == nil {
		return false
	}

	peers, err := s.pairing.Peers().List(ctx)
	if err != nil || len(peers) == 0 {
		return false
	}

	// 1. If this node is Standby CA2 and its rolling 90-day CrossCert has <= 30d remaining, refresh from Founder CA1.
	if s.StandbyNeedsRefresh() {
		for _, p := range s.orderCustodianPeers(peers) {
			if ctx.Err() != nil {
				return false
			}
			if _, err := s.PromoteToStandbyFromPeer(ctx, p); err == nil {
				break
			}
		}
	}

	// Standalone/founder node with local active root renews its own Sub-CA locally via RefreshSANs.
	if bytes.Equal(bytes.TrimSpace(s.tlsMgr.CACertPEM()), bytes.TrimSpace(s.tlsMgr.LocalRootCAPEM())) && s.tlsMgr.CanSignSubCA() {
		return false
	}

	needsSubCARenew := s.tlsMgr.SubCANeedsRenewal()
	hasFailoverCross := s.tlsMgr.Info().HasCrossCert
	if !needsSubCARenew && !hasFailoverCross {
		return false
	}

	orderedPeers := s.orderCustodianPeers(peers)
	if !needsSubCARenew && hasFailoverCross {
		// Collapse depth-4 failover chain back to depth-3 ONLY if the direct Primary Founder CA1 is reachable.
		s.mu.Lock()
		primaryID := s.primaryNodeID
		s.mu.Unlock()
		for _, p := range orderedPeers {
			if primaryID != "" && !strings.EqualFold(p.NodeID, primaryID) {
				continue
			}
			if resp, err := s.EnrollFromPeer(ctx, p, true); err == nil && len(resp.CrossCertPEM) == 0 {
				return true
			}
		}
		return false
	}

	for _, p := range orderedPeers {
		if ctx.Err() != nil {
			return false
		}
		if _, err := s.EnrollFromPeer(ctx, p, true); err == nil {
			return true
		}
	}
	return false
}

// StartRenewalLoop runs a background loop that silently renews the node's 30-day Sub-CA
// once <= 15 days remain (or recovers automatically after extended offline periods).
func (s *PKIService) StartRenewalLoop(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultPKIRenewTicker
	}
	go func() {
		// Immediate startup check for nodes returning after extended offline periods.
		s.RenewIfNeeded(ctx)

		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.RenewIfNeeded(ctx)
			}
		}
	}()
}

func (s *PKIService) applyAuthenticatedCustodianClock(custodianUTC int64) {
	if custodianUTC <= 1704067200 { // ignore implausible pre-2024 timestamps
		return
	}
	// Anti-rollback floor: never let a compromised/drifted custodian drag high_water_utc backward.
	hw := s.highWaterUTC.Load()
	if hw > 0 && custodianUTC < hw-300 {
		s.logger.Warn("ignored custodian UTC older than persisted high_water_utc",
			"custodian_utc", custodianUTC,
			"high_water_utc", hw,
		)
		return
	}
	localUnix := s.rawNow().Unix()
	diff := custodianUTC - localUnix
	if diff > 30 || diff < -30 {
		s.clockOffsetSec.Store(diff)
		s.logger.Info("adjusted in-memory PKI clock offset from ML-DSA-87 authenticated custodian",
			"clock_offset_sec", diff,
			"custodian_utc", custodianUTC,
		)
	}
	if custodianUTC > hw {
		s.highWaterUTC.Store(custodianUTC)
		s.mu.Lock()
		s.saveClockStateLocked()
		s.mu.Unlock()
	}
}

func (s *PKIService) sweepExpiredChallengesLocked(now time.Time) {
	for k, c := range s.challenges {
		if now.After(c.expiresAt) {
			delete(s.challenges, k)
		}
	}
}

func (s *PKIService) clockStatePath() string {
	if s.certsDir == "" {
		return ""
	}
	return filepath.Join(s.certsDir, "pki_state.json")
}

func (s *PKIService) loadClockState() {
	p := s.clockStatePath()
	if p == "" {
		return
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return
	}
	var st persistedClockState
	if err := json.Unmarshal(raw, &st); err != nil {
		return
	}
	if st.HighWaterUTC > 0 {
		s.highWaterUTC.Store(st.HighWaterUTC)
	}
	if st.MeshID != "" {
		s.meshID = st.MeshID
	}
	if st.Epoch > 0 {
		s.epoch = st.Epoch
	}
	if st.Role != "" {
		s.role = st.Role
	}
	s.primaryNodeID = st.PrimaryNodeID
	s.standbyNodeID = st.StandbyNodeID
	s.caExportedAt = st.CAExportedAt
	s.activeBridgeMeshID = st.ActiveBridgeMeshID
}

func writeMeshAtomicFile(dstPath string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(dstPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpPath := f.Name()
	closed := false
	cleanup := true
	defer func() {
		if !closed {
			_ = f.Close()
		}
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()
	if perm == 0 {
		perm = 0o600
	}
	if runtime.GOOS != "windows" {
		if err := f.Chmod(perm); err != nil {
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	closed = true
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dstPath, perm)
	}
	cleanup = false
	return nil
}

func (s *PKIService) saveClockStateLocked() {
	p := s.clockStatePath()
	if p == "" {
		return
	}
	st := persistedClockState{
		HighWaterUTC:       s.highWaterUTC.Load(),
		MeshID:             s.meshID,
		Epoch:              s.epoch,
		Role:               s.role,
		PrimaryNodeID:      s.primaryNodeID,
		StandbyNodeID:      s.standbyNodeID,
		CAExportedAt:       s.caExportedAt,
		ActiveBridgeMeshID: s.activeBridgeMeshID,
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = writeMeshAtomicFile(p, data, 0o600)
}

func buildPKIChallengePayload(nodeID, custodianID string, ekm, nonce []byte, custodianUTC int64, meshID string, epoch uint64, canSign bool) []byte {
	return []byte(fmt.Sprintf("challenge\n%s\n%s\n%s\n%s\n%d\n%s\n%d\n%t",
		strings.ToLower(strings.TrimSpace(nodeID)),
		strings.ToLower(strings.TrimSpace(custodianID)),
		hex.EncodeToString(ekm),
		hex.EncodeToString(nonce),
		custodianUTC,
		meshID,
		epoch,
		canSign,
	))
}

func buildPKIEnrollPayload(nodeID string, ekm, nonce, csrSHA384 []byte) []byte {
	return []byte(fmt.Sprintf("enroll\n%s\n%s\n%s\n%s",
		strings.ToLower(strings.TrimSpace(nodeID)),
		hex.EncodeToString(ekm),
		hex.EncodeToString(nonce),
		hex.EncodeToString(csrSHA384),
	))
}

func buildPKIEnrollResponsePayload(
	nodeID, custodianID string,
	ekm, nonce []byte,
	meshID string,
	epoch uint64,
	custodianUTC int64,
	rootPEM, subCAPEM, crossPEM []byte,
) []byte {
	rSum := sha512.Sum384(bytes.TrimSpace(rootPEM))
	sSum := sha512.Sum384(bytes.TrimSpace(subCAPEM))
	cSum := sha512.Sum384(bytes.TrimSpace(crossPEM))
	return []byte(fmt.Sprintf("enroll-resp\n%s\n%s\n%s\n%s\n%s\n%d\n%d\n%s\n%s\n%s",
		strings.ToLower(strings.TrimSpace(nodeID)),
		strings.ToLower(strings.TrimSpace(custodianID)),
		hex.EncodeToString(ekm),
		hex.EncodeToString(nonce),
		meshID,
		epoch,
		custodianUTC,
		hex.EncodeToString(rSum[:]),
		hex.EncodeToString(sSum[:]),
		hex.EncodeToString(cSum[:]),
	))
}

// ComputePairingSAS computes a symmetric 64-bit visual Short Authentication String
// ("XXXX-XXXX-XXXX-XXXX") bound to the Mesh Root CA and both nodes' ML-DSA-87 public keys.
// Users performing manual non-QR pairing on shared Wi-Fi can compare this string visually
// to defeat 2-legged MITM attacks.
func ComputePairingSAS(caCertPEM, pubKeyA, pubKeyB []byte) string {
	a := pubKeyA
	b := pubKeyB
	if bytes.Compare(a, b) > 0 {
		a, b = b, a
	}
	h := sha256.New()
	h.Write([]byte("go-share-pairing-sas-v1\n"))
	h.Write(bytes.TrimSpace(caCertPEM))
	h.Write([]byte("\n"))
	h.Write(a)
	h.Write([]byte("\n"))
	h.Write(b)
	sum := h.Sum(nil)
	hexStr := strings.ToUpper(hex.EncodeToString(sum[:8]))
	return fmt.Sprintf("%s-%s-%s-%s", hexStr[0:4], hexStr[4:8], hexStr[8:12], hexStr[12:16])
}

func orderedHTTPSDialURLs(urls []string) []string {
	return orderedHTTPSDialURLsWithLoopback(urls, isLoopbackTestAllowed())
}

func orderedHTTPSDialURLsWithLoopback(urls []string, allowLoopback bool) []string {
	ordered := orderedDialURLsWithLoopback(urls, allowLoopback)
	out := make([]string, 0, len(ordered))
	for _, u := range ordered {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
			out = append(out, strings.TrimRight(strings.TrimSpace(u), "/"))
		}
	}
	return out
}

func isCertTimeValidityError(err error) bool {
	if err == nil {
		return false
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) && certInvalid.Reason == x509.Expired {
		return true
	}
	// Also inspect net.OpError / url.Error wrappers
	var netErr *net.OpError
	if errors.As(err, &netErr) && netErr.Err != nil {
		return isCertTimeValidityError(netErr.Err)
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "expired or is not yet valid")
}

// certPEMSHA256Hex returns the lowercase SHA-256 hex digest of a PEM-encoded X.509 certificate's DER bytes.
func certPEMSHA256Hex(rawPEM []byte) string {
	trimmed := bytes.TrimSpace(rawPEM)
	if len(trimmed) == 0 {
		return ""
	}
	block, _ := pem.Decode(trimmed)
	if block == nil || block.Type != "CERTIFICATE" {
		return ""
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return hex.EncodeToString(sum[:])
}

// normalizeFingerprintInput strips colons/spaces and lowercases a user-supplied hex fingerprint.
func normalizeFingerprintInput(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.ReplaceAll(s, ":", "")
	s = strings.ReplaceAll(s, " ", "")
	s = strings.ReplaceAll(s, "-", "")
	return strings.ToLower(s)
}

// VerifyExpectedRootCAFP validates that a certificate's DER SHA-256 matches expected (full 64-hex or >=16-hex prefix).
func VerifyExpectedRootCAFP(caPEM []byte, expected string) error {
	norm := normalizeFingerprintInput(expected)
	if norm == "" {
		return nil
	}
	if len(norm) < 16 {
		return domain.NewValidationError("expected_root_ca_fp", "must be at least 16 hex characters")
	}
	actual := certPEMSHA256Hex(caPEM)
	if actual == "" {
		return domain.NewValidationError("expected_root_ca_fp", "peer did not present a valid Root CA certificate to verify against pin")
	}
	if len(norm) == len(actual) {
		if subtle.ConstantTimeCompare([]byte(actual), []byte(norm)) != 1 {
			return domain.NewValidationError("expected_root_ca_fp", "peer Root CA SHA-256 mismatch (possible Wi-Fi MITM attack)")
		}
		return nil
	}
	if !strings.HasPrefix(actual, norm) {
		return domain.NewValidationError("expected_root_ca_fp", "peer Root CA SHA-256 prefix mismatch (possible Wi-Fi MITM attack)")
	}
	return nil
}

// VerifyExpectedPQCFP validates a peer's ML-DSA-87 SHA-384 fingerprint (full 96-hex or >=16-hex prefix).
func VerifyExpectedPQCFP(actualFP, expected string) error {
	norm := normalizeFingerprintInput(expected)
	if norm == "" {
		return nil
	}
	if len(norm) < 16 {
		return domain.NewValidationError("expected_fingerprint", "must be at least 16 hex characters")
	}
	actual := strings.ToLower(strings.TrimSpace(actualFP))
	if len(norm) == len(actual) {
		if subtle.ConstantTimeCompare([]byte(actual), []byte(norm)) != 1 {
			return domain.NewValidationError("expected_fingerprint", "peer ML-DSA-87 fingerprint mismatch")
		}
		return nil
	}
	if !strings.HasPrefix(actual, norm) {
		return domain.NewValidationError("expected_fingerprint", "peer ML-DSA-87 fingerprint prefix mismatch")
	}
	return nil
}

// parseInt64Safe avoids unused strconv lint while keeping formatting crisp.
var _ = strconv.FormatInt
