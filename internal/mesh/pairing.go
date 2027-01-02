package mesh

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/qr"
	"go-share/internal/repository"
	"go-share/internal/tlsutil"
)

const (
	DefaultPairingTTL      = 5 * time.Minute
	MaxPairingTTL          = 15 * time.Minute
	PairingFailedLimit     = 5
)

// ErrPairingLockedOut is returned when too many invalid pairing codes are submitted.
var ErrPairingLockedOut = errors.New("node pairing code locked after too many failed attempts")

// PairingOffer is returned by Node A when initiating a time-boxed pairing window.
type PairingOffer struct {
	Code                  string    `json:"code"`
	NodeID                string    `json:"node_id"`
	Name                  string    `json:"name"`
	URL                   string    `json:"url"`
	FingerprintSHA384     string    `json:"fingerprint_sha384"`
	RootCAFingerprint256  string    `json:"root_ca_fingerprint_sha256,omitempty"`
	RootCAFingerprintShort string   `json:"root_ca_fingerprint_short,omitempty"`
	ExpiresAt             time.Time `json:"expires_at"`
	QRPayload             string    `json:"qr_payload"`
	QRSVG                 string    `json:"qr_svg,omitempty"`
}

// AcceptPairingInput is sent by an authenticated user on Node B to pair with Node A.
type AcceptPairingInput struct {
	PeerURL             string `json:"peer_url"`
	Code                string `json:"code"`
	ExpectedFingerprint string `json:"expected_fingerprint,omitempty"`
	ExpectedRootCAFP    string `json:"expected_root_ca_fp,omitempty"`
	PeerCACertPEM       []byte `json:"peer_ca_cert_pem,omitempty"`
}

// PairingCompleteRequest is sent from Node B to Node A's /api/v1/mesh/pair/complete endpoint.
type PairingCompleteRequest struct {
	Code             string   `json:"code"`
	Node             NodeInfo `json:"node"`
	SigningAlgorithm string   `json:"signing_algorithm"`
	SigningPublicKey []byte   `json:"signing_public_key"`
	CACertPEM        []byte   `json:"ca_cert_pem,omitempty"`
}

// PairingCompleteResponse is returned by Node A upon successful mutual pairing.
type PairingCompleteResponse struct {
	Node             NodeInfo `json:"node"`
	SigningAlgorithm string   `json:"signing_algorithm"`
	SigningPublicKey []byte   `json:"signing_public_key"`
	CACertPEM        []byte   `json:"ca_cert_pem,omitempty"`
}

type activePairingOffer struct {
	salt           [16]byte
	codeHash       [32]byte
	expiresAt      time.Time
	failedAttempts int
	locked         bool
}

// PairingService orchestrates zero-cloud mutual ML-DSA-87 node pairing and trusted peer management.
type PairingService struct {
	mu                  sync.Mutex
	registry            *PeerRegistry
	peers               repository.TrustedPeerRepository
	signer              crypto.Signer
	caCertPEM           []byte
	caCertProvider      func() []byte
	caBootstrapPort     string
	now                 func() time.Time
	offer               *activePairingOffer
	onPairedHooks       []func(domain.TrustedPeer)
	onAcceptPairedHooks []func(domain.TrustedPeer)
	onUnpairedHooks     []func(nodeID string)
}

// NewPairingService constructs a PairingService and hydrates the PeerRegistry with existing paired peers.
func NewPairingService(
	ctx context.Context,
	registry *PeerRegistry,
	peers repository.TrustedPeerRepository,
	signer crypto.Signer,
	caCertPEM []byte,
) (*PairingService, error) {
	ps := &PairingService{
		registry:  registry,
		peers:     peers,
		signer:    signer,
		caCertPEM: append([]byte(nil), caCertPEM...),
		now:       time.Now,
	}
	if peers != nil && registry != nil {
		registry.SetTrustedPeerLister(peers.List)
		registry.SetTrustedPeerUpserter(peers.Upsert)
		if existing, err := peers.List(ctx); err == nil {
			registry.LoadTrustedPeers(existing)
		}
	}
	return ps, nil
}

// SetCACertProvider registers a dynamic callback returning the live active Mesh Root CA PEM
// so hot-swapping credentials (CSR enrollment / root rotation) immediately propagates to pairing & attestations.
func (s *PairingService) SetCACertProvider(fn func() []byte) {
	s.mu.Lock()
	s.caCertProvider = fn
	s.mu.Unlock()
}

// CACertPEM returns a copy of this node's active HTTPS Mesh Root CA certificate PEM (if enabled and valid).
func (s *PairingService) CACertPEM() []byte {
	s.mu.Lock()
	provider := s.caCertProvider
	fallback := s.caCertPEM
	s.mu.Unlock()
	if provider != nil {
		if live := provider(); isValidCertPEM(live) {
			return append([]byte(nil), live...)
		}
	}
	if !isValidCertPEM(fallback) {
		return nil
	}
	return append([]byte(nil), fallback...)
}

func (s *PairingService) allowLoopback() bool {
	var signerID string
	if s.signer != nil {
		signerID = s.signer.KeyID()
	}
	if s.registry != nil && s.registry.allowLoopback() {
		return true
	}
	return isLoopbackTestAllowed(signerID)
}

func (s *PairingService) isSafePeerURL(raw string) bool {
	return isSafePeerBaseURLWithLoopback(raw, s.allowLoopback())
}

// SetCABootstrapPort overrides the plain-HTTP /ca.crt bootstrap port used during HTTPS peer pairing (intended for tests).
func (s *PairingService) SetCABootstrapPort(port string) {
	s.mu.Lock()
	s.caBootstrapPort = strings.TrimSpace(port)
	s.mu.Unlock()
}

// SetClock overrides the time source (intended for deterministic tests).
func (s *PairingService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.now = fn
		s.mu.Unlock()
	}
}

// SetHooks appends optional callbacks invoked whenever a peer is paired or unpaired.
func (s *PairingService) SetHooks(onPaired func(domain.TrustedPeer), onUnpaired func(nodeID string)) {
	s.mu.Lock()
	if onPaired != nil {
		s.onPairedHooks = append(s.onPairedHooks, onPaired)
	}
	if onUnpaired != nil {
		s.onUnpairedHooks = append(s.onUnpairedHooks, onUnpaired)
	}
	s.mu.Unlock()
}

// SetOnAcceptPaired appends a callback invoked specifically when this node initiates and
// completes AcceptPairing against a remote host (used to auto-enroll a per-node Sub-CA).
func (s *PairingService) SetOnAcceptPaired(fn func(domain.TrustedPeer)) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.onAcceptPairedHooks = append(s.onAcceptPairedHooks, fn)
	s.mu.Unlock()
}
func (s *PairingService) Signer() crypto.Signer { return s.signer }

// Peers returns the backing TrustedPeerRepository.
func (s *PairingService) Peers() repository.TrustedPeerRepository { return s.peers }

// Now returns the current UTC timestamp using the service's clock.
func (s *PairingService) Now() time.Time {
	s.mu.Lock()
	fn := s.now
	s.mu.Unlock()
	return fn().UTC()
}

// CancelPairing immediately invalidates any active 6-digit pairing offer on this node.
// Returns true if an active offer was present and cleared.
func (s *PairingService) CancelPairing() bool {
	s.mu.Lock()
	had := s.offer != nil
	s.offer = nil
	s.mu.Unlock()
	return had
}

// StartPairing opens a short-lived 6-digit pairing window on this node.
func (s *PairingService) StartPairing(ctx context.Context, ttlSeconds int64) (*PairingOffer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.signer == nil || s.registry == nil {
		return nil, errors.New("mesh pairing requires ML-DSA-87 signer and peer registry")
	}

	ttl := DefaultPairingTTL
	if ttlSeconds > 0 {
		ttl = time.Duration(ttlSeconds) * time.Second
		if ttl > MaxPairingTTL {
			return nil, domain.NewValidationError("ttl_seconds", "must be at most 900 seconds (15 minutes)")
		}
	} else if ttlSeconds < 0 {
		return nil, domain.NewValidationError("ttl_seconds", "must be positive")
	}

	code, err := generateSixDigitCode()
	if err != nil {
		return nil, err
	}
	var salt [16]byte
	if _, err := io.ReadFull(rand.Reader, salt[:]); err != nil {
		return nil, fmt.Errorf("generate pairing salt: %w", err)
	}

	s.mu.Lock()
	now := s.now().UTC()
	exp := now.Add(ttl)
	s.offer = &activePairingOffer{
		salt:      salt,
		codeHash:  hashPairingCode(code, salt[:]),
		expiresAt: exp,
	}
	s.mu.Unlock()

	self := s.registry.Self()
	allowLoop := s.allowLoopback()
	primaryURL := ""
	if dial := orderedDialURLsWithLoopback(self.URLs, allowLoop); len(dial) > 0 {
		primaryURL = dial[0]
	} else if len(self.URLs) > 0 {
		primaryURL = self.URLs[0]
	}
	rootCAFP := certPEMSHA256Hex(s.CACertPEM())
	rootCAShort := ""
	if rootCAFP != "" {
		rootCAShort = tlsutil.FormatShortFingerprint(rootCAFP)
	}
	qrMap := map[string]string{
		"node_id": self.NodeID,
		"url":     primaryURL,
		"code":    code,
		"pqc_fp":  self.SigningKeyFP,
	}
	if rootCAFP != "" {
		qrMap["root_ca_fp"] = rootCAFP
	}
	qrBytes, _ := json.Marshal(qrMap)

	qrPayload := string(qrBytes)
	qrSVG := ""
	if sym, err := qr.Encode(qrPayload, qr.Medium); err == nil {
		qrSVG = sym.RenderSVG(6, 3)
	}

	return &PairingOffer{
		Code:                   code,
		NodeID:                 self.NodeID,
		Name:                   self.Name,
		URL:                    primaryURL,
		FingerprintSHA384:      self.SigningKeyFP,
		RootCAFingerprint256:   rootCAFP,
		RootCAFingerprintShort: rootCAShort,
		ExpiresAt:              exp,
		QRPayload:              qrPayload,
		QRSVG:                  qrSVG,
	}, nil
}

// CompletePairing handles an incoming pairing handshake from a remote peer (Node B -> Node A).
func (s *PairingService) CompletePairing(ctx context.Context, req PairingCompleteRequest) (*PairingCompleteResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.signer == nil || s.peers == nil || s.registry == nil {
		return nil, errors.New("mesh pairing is not configured")
	}

	code := strings.TrimSpace(req.Code)
	s.mu.Lock()
	now := s.now().UTC()
	if s.offer == nil || !now.Before(s.offer.expiresAt) {
		s.offer = nil
		s.mu.Unlock()
		return nil, domain.ErrInvalidPassphrase
	}
	if s.offer.locked {
		s.mu.Unlock()
		return nil, ErrPairingLockedOut
	}
	h := hashPairingCode(code, s.offer.salt[:])
	if subtle.ConstantTimeCompare(h[:], s.offer.codeHash[:]) != 1 {
		s.offer.failedAttempts++
		locked := s.offer.failedAttempts >= PairingFailedLimit
		if locked {
			s.offer.locked = true
		}
		s.mu.Unlock()
		if locked {
			return nil, ErrPairingLockedOut
		}
		return nil, domain.ErrInvalidPassphrase
	}
	// Consume one-time pairing offer before persisting
	s.offer = nil
	s.mu.Unlock()

	peer, err := validateAndBuildTrustedPeer(req.Node, req.SigningAlgorithm, req.SigningPublicKey, req.CACertPEM, "", now, s.allowLoopback())
	if err != nil {
		return nil, err
	}
	self := s.registry.Self()
	if strings.EqualFold(peer.NodeID, self.NodeID) {
		return nil, domain.NewValidationError("node_id", "cannot pair a node with itself")
	}

	if err := s.peers.Upsert(ctx, peer); err != nil {
		return nil, err
	}
	s.registry.MarkTrustedPeer(*peer)
	s.firePaired(*peer)

	return &PairingCompleteResponse{
		Node:             self,
		SigningAlgorithm: string(s.signer.Algorithm()),
		SigningPublicKey: s.signer.PublicKeyBytes(),
		CACertPEM:        s.CACertPEM(),
	}, nil
}

func isSixDigitsASCII(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// AcceptPairing initiates outbound mutual pairing from Node B to Node A using Node A's URL and 6-digit code.
func (s *PairingService) AcceptPairing(ctx context.Context, in AcceptPairingInput) (*domain.TrustedPeer, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.signer == nil || s.peers == nil || s.registry == nil {
		return nil, errors.New("mesh pairing is not configured")
	}
	peerURL := strings.TrimRight(strings.TrimSpace(in.PeerURL), "/")
	if peerURL == "" {
		return nil, domain.NewValidationError("peer_url", "is required")
	}
	allowLoop := s.allowLoopback()
	if !isSafePeerBaseURLWithLoopback(peerURL, allowLoop) {
		return nil, domain.NewValidationError("peer_url", "must be a valid LAN http:// or https:// base URL (loopback and link-local addresses are rejected)")
	}
	code := strings.TrimSpace(in.Code)
	if !isSixDigitsASCII(code) {
		return nil, domain.NewValidationError("code", "must be a 6-digit pairing code")
	}

	expectedRootCAFP := strings.TrimSpace(in.ExpectedRootCAFP)
	if expectedRootCAFP != "" {
		if !strings.HasPrefix(strings.ToLower(peerURL), "https://") {
			return nil, domain.NewValidationError("peer_url", "must use https:// when expected_root_ca_fp is provided")
		}
		if len(normalizeFingerprintInput(expectedRootCAFP)) < 16 {
			return nil, domain.NewValidationError("expected_root_ca_fp", "must be at least 16 hex characters")
		}
	}

	if len(bytes.TrimSpace(in.PeerCACertPEM)) > 0 && !isValidCertPEM(in.PeerCACertPEM) {
		return nil, domain.NewValidationError("peer_ca_cert_pem", "must be a valid X.509 CA certificate PEM")
	}
	// If PeerCACertPEM and ExpectedRootCAFP are both supplied, verify pin before dialing!
	if len(bytes.TrimSpace(in.PeerCACertPEM)) > 0 && expectedRootCAFP != "" {
		if err := VerifyExpectedRootCAFP(in.PeerCACertPEM, expectedRootCAFP); err != nil {
			return nil, err
		}
	}

	self := s.registry.Self()
	reqBody, err := json.Marshal(PairingCompleteRequest{
		Code:             code,
		Node:             self,
		SigningAlgorithm: string(s.signer.Algorithm()),
		SigningPublicKey: s.signer.PublicKeyBytes(),
		CACertPEM:        s.CACertPEM(),
	})
	if err != nil {
		return nil, err
	}

	doPairRequest := func(caPEM []byte) (*http.Response, error) {
		client := newPeerHTTPClientWithLoopback(caPEM, 15*time.Second, allowLoop)
		httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, peerURL+"/api/v1/mesh/pair/complete", bytes.NewReader(reqBody))
		if err != nil {
			return nil, err
		}
		httpReq.Header.Set("Content-Type", "application/json")
		return client.Do(httpReq)
	}

	var (
		bootstrappedCA  []byte
		bootstrappedAtt *CAAttestation
		resp            *http.Response
	)
	if expectedRootCAFP != "" && len(bytes.TrimSpace(in.PeerCACertPEM)) == 0 {
		// M1: When ExpectedRootCAFP is supplied without PeerCACertPEM, bootstrap and pin-verify
		// the peer's Root CA BEFORE dialing /api/v1/mesh/pair/complete, and NEVER call
		// doPairRequest(nil) (which would trust OS system CAs and leak the 6-digit code to a MITM).
		s.mu.Lock()
		bootstrapPort := s.caBootstrapPort
		s.mu.Unlock()
		caPEM, att, sigFP, caErr := fetchBootstrapCAWithAttestation(ctx, peerURL, bootstrapPort, 5*time.Second, allowLoop)
		if caErr != nil {
			if errors.Is(caErr, context.Canceled) || errors.Is(caErr, context.DeadlineExceeded) {
				return nil, domain.NewValidationError("peer_url", fmt.Sprintf("timed out contacting peer %s", peerURL))
			}
			return nil, domain.NewValidationError("peer_url", fmt.Sprintf("could not bootstrap Root CA from peer %s: %v", peerURL, caErr))
		}
		if !isValidCertPEM(caPEM) {
			return nil, domain.NewValidationError("expected_root_ca_fp", "peer did not present a valid Root CA certificate to verify against pin")
		}
		if pinErr := VerifyExpectedRootCAFP(caPEM, expectedRootCAFP); pinErr != nil {
			return nil, pinErr
		}
		if strings.TrimSpace(in.ExpectedFingerprint) != "" && sigFP != "" {
			if fpErr := VerifyExpectedPQCFP(sigFP, in.ExpectedFingerprint); fpErr != nil {
				return nil, fpErr
			}
		}
		bootstrappedCA = caPEM
		bootstrappedAtt = att
		resp, err = doPairRequest(bootstrappedCA)
	} else {
		resp, err = doPairRequest(in.PeerCACertPEM)
		if err != nil && len(bytes.TrimSpace(in.PeerCACertPEM)) == 0 && isUnknownAuthorityError(err) {
			s.mu.Lock()
			bootstrapPort := s.caBootstrapPort
			s.mu.Unlock()
			caPEM, att, sigFP, caErr := fetchBootstrapCAWithAttestation(ctx, peerURL, bootstrapPort, 5*time.Second, allowLoop)
			if caErr == nil {
				// Pin checks BEFORE sending the 6-digit pairing code over TLS: defeats 2-legged hostel Wi-Fi MITM!
				if expectedRootCAFP != "" {
					if pinErr := VerifyExpectedRootCAFP(caPEM, expectedRootCAFP); pinErr != nil {
						return nil, pinErr
					}
				}
				if strings.TrimSpace(in.ExpectedFingerprint) != "" && sigFP != "" {
					if fpErr := VerifyExpectedPQCFP(sigFP, in.ExpectedFingerprint); fpErr != nil {
						return nil, fpErr
					}
				}
				bootstrappedCA = caPEM
				bootstrappedAtt = att
				resp, err = doPairRequest(bootstrappedCA)
			}
		}
	}
	if err != nil {
		if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
			return nil, domain.NewValidationError("peer_url", fmt.Sprintf("timed out contacting peer %s", peerURL))
		}
		return nil, domain.NewValidationError("peer_url", fmt.Sprintf("could not verify or connect to peer %s: %v", peerURL, err))
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusTooManyRequests {
		return nil, ErrPairingLockedOut
	}
	if resp.StatusCode == http.StatusUnauthorized {
		return nil, domain.ErrInvalidPassphrase
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return nil, domain.NewValidationError("peer_url", fmt.Sprintf("peer returned unexpected HTTP redirect (%d); enter the peer's direct HTTPS URL", resp.StatusCode))
	}
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, domain.NewValidationError("peer_url", fmt.Sprintf("peer pairing rejected (HTTP %d)", resp.StatusCode))
	}

	var pairResp PairingCompleteResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&pairResp); err != nil {
		return nil, domain.NewValidationError("peer_url", "invalid pairing response from peer")
	}

	pairResp.Node.URLs = prependUniqueURL(peerURL, pairResp.Node.URLs)

	pinnedCA := pairResp.CACertPEM
	if len(bytes.TrimSpace(pinnedCA)) > 0 && !isValidCertPEM(pinnedCA) {
		pinnedCA = nil
	}
	if len(pinnedCA) == 0 && len(bootstrappedCA) > 0 {
		pinnedCA = bootstrappedCA
	}
	if len(bytes.TrimSpace(in.PeerCACertPEM)) > 0 {
		if len(pinnedCA) > 0 && !bytes.Equal(bytes.TrimSpace(pinnedCA), bytes.TrimSpace(in.PeerCACertPEM)) {
			return nil, domain.NewValidationError("peer_ca_cert_pem", "peer Root CA mismatch between pinned certificate and handshake response")
		}
		pinnedCA = in.PeerCACertPEM
	}
	if len(bootstrappedCA) > 0 && len(pinnedCA) > 0 && !bytes.Equal(bytes.TrimSpace(pinnedCA), bytes.TrimSpace(bootstrappedCA)) {
		return nil, domain.NewValidationError("peer_url", "peer pairing Root CA mismatch between TLS handshake and pairing response (possible MITM attack)")
	}
	if strings.TrimSpace(in.ExpectedRootCAFP) != "" {
		if err := VerifyExpectedRootCAFP(pinnedCA, in.ExpectedRootCAFP); err != nil {
			return nil, err
		}
	}

	now := s.Now()
	peer, err := validateAndBuildTrustedPeer(
		pairResp.Node,
		pairResp.SigningAlgorithm,
		pairResp.SigningPublicKey,
		pinnedCA,
		strings.TrimSpace(in.ExpectedFingerprint),
		now,
		allowLoop,
	)
	if err != nil {
		return nil, err
	}
	if strings.EqualFold(peer.NodeID, self.NodeID) {
		return nil, domain.NewValidationError("peer_url", "cannot pair a node with itself")
	}
	if bootstrappedAtt != nil && len(pinnedCA) > 0 {
		if attErr := VerifyCAAttestation(peer, bootstrappedAtt, pinnedCA, now); attErr != nil {
			return nil, domain.NewValidationError("peer_url", fmt.Sprintf("peer ML-DSA-87 Root CA attestation failed: %v", attErr))
		}
	}

	if err := s.peers.Upsert(ctx, peer); err != nil {
		return nil, err
	}
	s.registry.MarkTrustedPeer(*peer)
	s.firePaired(*peer)
	s.fireAcceptPaired(*peer)
	return peer, nil
}

// Unpair revokes local trust for nodeID immediately.
func (s *PairingService) Unpair(ctx context.Context, nodeID string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.peers == nil {
		return domain.ErrNotFound
	}
	if err := s.peers.Delete(ctx, nodeID); err != nil {
		return err
	}
	if s.registry != nil {
		s.registry.SetPaired(nodeID, false)
	}
	s.mu.Lock()
	hooks := make([]func(string), len(s.onUnpairedHooks))
	copy(hooks, s.onUnpairedHooks)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn(nodeID)
	}
	return nil
}

// PingPeer sends a signed ML-DSA-87 RPC ping to a paired peer and verifies its response.
func (s *PairingService) PingPeer(ctx context.Context, nodeID string) (*NodeInfo, error) {
	if s.peers == nil {
		return nil, domain.ErrNotFound
	}
	peer, err := s.peers.GetByNodeID(ctx, nodeID)
	if err != nil {
		return nil, err
	}
	resp, err := DoSignedPeerJSON(ctx, s.signer, *peer, http.MethodPost, "/api/v1/mesh/rpc/ping", []byte(`{"ping":true}`), s.Now())
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("peer ping failed with HTTP %d", resp.StatusCode)
	}
	var out struct {
		Node NodeInfo `json:"node"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return nil, err
	}
	return &out.Node, nil
}

func (s *PairingService) firePaired(peer domain.TrustedPeer) {
	s.mu.Lock()
	hooks := make([]func(domain.TrustedPeer), len(s.onPairedHooks))
	copy(hooks, s.onPairedHooks)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn(peer.Clone())
	}
}

func (s *PairingService) fireAcceptPaired(peer domain.TrustedPeer) {
	s.mu.Lock()
	hooks := make([]func(domain.TrustedPeer), len(s.onAcceptPairedHooks))
	copy(hooks, s.onAcceptPairedHooks)
	s.mu.Unlock()
	for _, fn := range hooks {
		fn(peer.Clone())
	}
}

// VerifyPeerEndpoint cryptographically verifies that candidateURL belongs to the already-paired peer
// before allowing an unauthenticated mDNS discovery event to add candidateURL to TrustedPeer.BaseURLs.
// Enforces TLS non-downgrade (rejecting http:// when peerRequiresHTTPS(peer)), pinned TLS 1.3 Root CA,
// signed ML-DSA-87 RPC ping, and ML-DSA-87 CAAttestation verification when peer.CACertPEM is present.
func (s *PairingService) VerifyPeerEndpoint(ctx context.Context, peer domain.TrustedPeer, candidateURL string) error {
	if s.signer == nil {
		return errors.New("ML-DSA signer is required")
	}
	u := strings.TrimRight(strings.TrimSpace(candidateURL), "/")
	allowLoop := s.allowLoopback()
	if !isSafePeerBaseURLWithLoopback(u, allowLoop) {
		return fmt.Errorf("unsafe candidate peer URL %q", u)
	}
	if peerRequiresHTTPS(peer) && !strings.HasPrefix(strings.ToLower(u), "https://") {
		return fmt.Errorf("refusing cleartext HTTP candidate URL %q for TLS-paired peer %s", u, peer.NodeID)
	}

	body := []byte(`{"ping":true}`)
	now := s.Now()
	pctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	req, err := http.NewRequestWithContext(pctx, http.MethodPost, u+"/api/v1/mesh/rpc/ping", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := SignPeerRequest(s.signer, req, body, now); err != nil {
		return err
	}

	client := newPeerHTTPClientWithLoopback(peer.CACertPEM, 3*time.Second, allowLoop)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("candidate endpoint ping failed with HTTP %d", resp.StatusCode)
	}

	var out struct {
		Caller string   `json:"caller"`
		Node   NodeInfo `json:"node"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(out.Node.NodeID), strings.TrimSpace(peer.NodeID)) {
		return fmt.Errorf("candidate endpoint node_id %q does not match paired peer %q", out.Node.NodeID, peer.NodeID)
	}
	if peer.FingerprintSHA384 != "" && out.Node.SigningKeyFP != "" && !strings.EqualFold(out.Node.SigningKeyFP, peer.FingerprintSHA384) {
		return errors.New("candidate endpoint ML-DSA-87 fingerprint mismatch")
	}
	if len(bytes.TrimSpace(peer.CACertPEM)) > 0 {
		if err := VerifyCAAttestation(&peer, out.Node.CAAttestation, peer.CACertPEM, s.Now()); err != nil {
			return fmt.Errorf("candidate endpoint failed ML-DSA-87 CA attestation: %w", err)
		}
	}
	return nil
}

func validateAndBuildTrustedPeer(
	node NodeInfo,
	algRaw string,
	pubKey []byte,
	caPEM []byte,
	expectedFP string,
	now time.Time,
	allowLoopback bool,
) (*domain.TrustedPeer, error) {
	alg, err := crypto.ParseSignAlgorithm(algRaw)
	if err != nil {
		return nil, domain.NewValidationError("signing_algorithm", err.Error())
	}
	var params mldsa.Parameters
	switch alg {
	case crypto.SignMLDSA87:
		params = mldsa.MLDSA87()
	case crypto.SignMLDSA65:
		params = mldsa.MLDSA65()
	default:
		return nil, domain.NewValidationError("signing_algorithm", "unsupported signing algorithm")
	}
	if _, err := mldsa.NewPublicKey(params, pubKey); err != nil {
		return nil, domain.NewValidationError("signing_public_key", "invalid ML-DSA public key")
	}

	sum := sha512.Sum384(pubKey)
	fp := hex.EncodeToString(sum[:])
	derivedNodeID := hex.EncodeToString(sum[:8])
	if err := VerifyExpectedPQCFP(fp, expectedFP); err != nil {
		return nil, err
	}
	if node.NodeID != "" && !strings.EqualFold(node.NodeID, derivedNodeID) {
		return nil, domain.NewValidationError("node_id", "node_id does not match ML-DSA public key")
	}

	validCA := caPEM
	if len(bytes.TrimSpace(validCA)) > 0 && !isValidCertPEM(validCA) {
		validCA = nil
	}
	requireHTTPS := len(bytes.TrimSpace(validCA)) > 0
	if !requireHTTPS {
		for _, u := range node.URLs {
			if strings.HasPrefix(strings.ToLower(strings.TrimSpace(u)), "https://") {
				requireHTTPS = true
				break
			}
		}
	}
	cleanURLs := filterPeerURLsForTLS(filterRemotePeerURLsWithLoopback(node.URLs, allowLoopback), requireHTTPS)

	name := strings.TrimSpace(node.Name)
	if name == "" {
		name = derivedNodeID
	}
	return &domain.TrustedPeer{
		NodeID:            derivedNodeID,
		Name:              name,
		Hostname:          node.Hostname,
		OS:                node.OS,
		Arch:              node.Arch,
		BaseURLs:          cleanURLs,
		SigningAlgorithm:  string(alg),
		SigningPublicKey:  append([]byte(nil), pubKey...),
		FingerprintSHA384: fp,
		CACertPEM:         append([]byte(nil), validCA...),
		PairedAt:          now.UTC(),
	}, nil
}

func prependUniqueURL(first string, rest []string) []string {
	out := []string{first}
	for _, u := range rest {
		u = strings.TrimRight(strings.TrimSpace(u), "/")
		if u != "" && !strings.EqualFold(u, first) {
			out = append(out, u)
		}
	}
	return out
}

func generateSixDigitCode() (string, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(1_000_000))
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("%06d", n.Int64()), nil
}

func hashPairingCode(code string, salt []byte) [32]byte {
	h := sha256.New()
	h.Write([]byte(code))
	h.Write(salt)
	var sum [32]byte
	copy(sum[:], h.Sum(nil))
	return sum
}
