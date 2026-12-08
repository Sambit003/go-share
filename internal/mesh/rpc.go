package mesh

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
)

const (
	// ContextMeshRPC is the FIPS 204 domain-separation context for node-to-node RPC signatures.
	ContextMeshRPC = "go-share-mesh-rpc-v1"

	HeaderNodeID      = "X-GoShare-Node-ID"
	HeaderTimestamp   = "X-GoShare-Timestamp"
	HeaderSignature   = "X-GoShare-Signature"
	HeaderBodySHA384  = "X-GoShare-Body-SHA384"
	HeaderActorID     = "X-GoShare-Actor-ID"
	HeaderBlobMeta    = "X-GoShare-Blob-Meta"

	// MaxRPCTimestampSkew limits replay attacks on signed peer-to-peer requests.
	MaxRPCTimestampSkew = 60 * time.Second
)

// BuildRPCSigningPayload constructs the canonical message signed by a mesh peer.
func BuildRPCSigningPayload(method, pathWithQuery string, unixTS int64, body []byte) []byte {
	sum := sha512.Sum384(body)
	return BuildRPCSigningPayloadHash(method, pathWithQuery, unixTS, hex.EncodeToString(sum[:]))
}

// BuildRPCSigningPayloadHash builds the canonical RPC signing message from a precomputed SHA-384 hex digest.
func BuildRPCSigningPayloadHash(method, pathWithQuery string, unixTS int64, bodySHA384Hex string) []byte {
	return []byte(fmt.Sprintf("%s\n%s\n%d\n%s",
		strings.ToUpper(method),
		pathWithQuery,
		unixTS,
		strings.ToLower(bodySHA384Hex),
	))
}

func buildRPCSigningPayloadWithHeaders(method, pathWithQuery string, unixTS int64, bodySHA384Hex string, h http.Header) []byte {
	base := BuildRPCSigningPayloadHash(method, pathWithQuery, unixTS, bodySHA384Hex)
	var actorID, blobMeta string
	if h != nil {
		actorID = strings.TrimSpace(h.Get(HeaderActorID))
		blobMeta = strings.TrimSpace(h.Get(HeaderBlobMeta))
	}
	if actorID == "" && blobMeta == "" {
		return base
	}
	metaHash := ""
	if blobMeta != "" {
		sum := sha512.Sum384([]byte(blobMeta))
		metaHash = hex.EncodeToString(sum[:])
	}
	return append(base, fmt.Sprintf("\nactor_id=%s\nblob_meta_sha384=%s", actorID, metaHash)...)
}

// SignPeerRequestHash signs an outbound streaming peer RPC using a precomputed SHA-384 digest of the body.
func SignPeerRequestHash(signer crypto.Signer, req *http.Request, bodySHA384Hex string, now time.Time) error {
	if signer == nil {
		return errors.New("ML-DSA signer is required for peer RPC")
	}
	ts := now.UTC().Unix()
	payload := buildRPCSigningPayloadWithHeaders(req.Method, req.URL.RequestURI(), ts, bodySHA384Hex, req.Header)
	sig, err := signer.Sign(ContextMeshRPC, payload)
	if err != nil {
		return fmt.Errorf("sign peer RPC request: %w", err)
	}
	req.Header.Set(HeaderNodeID, signer.KeyID())
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderBodySHA384, strings.ToLower(bodySHA384Hex))
	req.Header.Set(HeaderSignature, base64.RawURLEncoding.EncodeToString(sig))
	return nil
}

// VerifyPeerRequestHash validates ML-DSA-87 headers against a precomputed body SHA-384 digest.
func VerifyPeerRequestHash(peer *domain.TrustedPeer, r *http.Request, bodySHA384Hex string, now time.Time) error {
	if peer == nil {
		return domain.ErrUnauthorized
	}
	nodeID := strings.TrimSpace(r.Header.Get(HeaderNodeID))
	if nodeID == "" || !strings.EqualFold(nodeID, peer.NodeID) {
		return domain.ErrUnauthorized
	}
	tsRaw := strings.TrimSpace(r.Header.Get(HeaderTimestamp))
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return domain.ErrUnauthorized
	}
	skew := now.UTC().Sub(time.Unix(ts, 0).UTC())
	if skew < -MaxRPCTimestampSkew || skew > MaxRPCTimestampSkew {
		return domain.ErrUnauthorized
	}
	sigRaw := strings.TrimSpace(r.Header.Get(HeaderSignature))
	if sigRaw == "" {
		return domain.ErrUnauthorized
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigRaw)
	if err != nil {
		return domain.ErrUnauthorized
	}
	alg, err := crypto.ParseSignAlgorithm(peer.SigningAlgorithm)
	if err != nil {
		return domain.ErrUnauthorized
	}
	payload := buildRPCSigningPayloadWithHeaders(r.Method, r.URL.RequestURI(), ts, bodySHA384Hex, r.Header)
	if err := crypto.VerifyMLDSA(alg, peer.SigningPublicKey, ContextMeshRPC, payload, sig); err != nil {
		return domain.ErrUnauthorized
	}
	return nil
}

// SignPeerRequest attaches ML-DSA-87 authentication headers to an outbound peer RPC request.
func SignPeerRequest(signer crypto.Signer, req *http.Request, body []byte, now time.Time) error {
	if signer == nil {
		return errors.New("ML-DSA signer is required for peer RPC")
	}
	ts := now.UTC().Unix()
	sum := sha512.Sum384(body)
	payload := buildRPCSigningPayloadWithHeaders(req.Method, req.URL.RequestURI(), ts, hex.EncodeToString(sum[:]), req.Header)
	sig, err := signer.Sign(ContextMeshRPC, payload)
	if err != nil {
		return fmt.Errorf("sign peer RPC request: %w", err)
	}
	req.Header.Set(HeaderNodeID, signer.KeyID())
	req.Header.Set(HeaderTimestamp, strconv.FormatInt(ts, 10))
	req.Header.Set(HeaderSignature, base64.RawURLEncoding.EncodeToString(sig))
	return nil
}

// VerifyPeerRequest validates ML-DSA-87 headers, timestamp replay window, and body digest
// against a paired TrustedPeer's pinned public key.
func VerifyPeerRequest(peer *domain.TrustedPeer, r *http.Request, body []byte, now time.Time) error {
	if peer == nil {
		return domain.ErrUnauthorized
	}
	nodeID := strings.TrimSpace(r.Header.Get(HeaderNodeID))
	if nodeID == "" || !strings.EqualFold(nodeID, peer.NodeID) {
		return domain.ErrUnauthorized
	}
	tsRaw := strings.TrimSpace(r.Header.Get(HeaderTimestamp))
	ts, err := strconv.ParseInt(tsRaw, 10, 64)
	if err != nil {
		return domain.ErrUnauthorized
	}
	skew := now.UTC().Sub(time.Unix(ts, 0).UTC())
	if skew < -MaxRPCTimestampSkew || skew > MaxRPCTimestampSkew {
		return domain.ErrUnauthorized
	}
	sigRaw := strings.TrimSpace(r.Header.Get(HeaderSignature))
	if sigRaw == "" {
		return domain.ErrUnauthorized
	}
	sig, err := base64.RawURLEncoding.DecodeString(sigRaw)
	if err != nil {
		return domain.ErrUnauthorized
	}

	alg, err := crypto.ParseSignAlgorithm(peer.SigningAlgorithm)
	if err != nil {
		return domain.ErrUnauthorized
	}
	sum := sha512.Sum384(body)
	payload := buildRPCSigningPayloadWithHeaders(r.Method, r.URL.RequestURI(), ts, hex.EncodeToString(sum[:]), r.Header)
	if err := crypto.VerifyMLDSA(alg, peer.SigningPublicKey, ContextMeshRPC, payload, sig); err != nil {
		return domain.ErrUnauthorized
	}
	return nil
}

// NewPeerHTTPClient builds an HTTP client configured with optional pinned peer Root CA PEM
// and Hybrid PQC TLS 1.3 preferences (strict TLS verification, never InsecureSkipVerify).
func NewPeerHTTPClient(caCertPEM []byte, timeout time.Duration) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy: nil, // Direct LAN peer-to-peer communication bypasses corporate/system HTTP proxies.
	}
	if len(caCertPEM) > 0 {
		pool := x509.NewCertPool()
		if pool.AppendCertsFromPEM(caCertPEM) {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
			}
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
	}
}

// DoSignedPeerJSON sends a signed JSON POST/GET RPC to a paired peer, trying each BaseURL until one responds.
func DoSignedPeerJSON(
	ctx context.Context,
	signer crypto.Signer,
	peer domain.TrustedPeer,
	method string,
	endpointPath string,
	body []byte,
	now time.Time,
) (*http.Response, error) {
	dialURLs := orderedDialURLs(peer.BaseURLs)
	if len(dialURLs) == 0 {
		return nil, fmt.Errorf("peer %s has no reachable URLs", peer.NodeID)
	}
	client := NewPeerHTTPClient(peer.CACertPEM, 15*time.Second)

	var lastErr error
	for _, base := range dialURLs {
		target := strings.TrimRight(base, "/") + endpointPath
		req, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
		if err != nil {
			lastErr = err
			continue
		}
		if len(body) > 0 {
			req.Header.Set("Content-Type", "application/json")
		}
		if err := SignPeerRequest(signer, req, body, now); err != nil {
			return nil, err
		}
		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		return resp, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no peer endpoints available")
	}
	return nil, lastErr
}

// ReadLimitedBody reads an HTTP request body up to maxBytes for signature verification.
func ReadLimitedBody(r *http.Request, maxBytes int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	if maxBytes <= 0 {
		maxBytes = 2 << 20
	}
	data, err := io.ReadAll(io.LimitReader(r.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, domain.ErrTooLarge
	}
	return data, nil
}
