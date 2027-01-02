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
	"net"
	"net/http"
	"net/netip"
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

func refusePeerRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}

func newSafePeerDialContext(allowLoopback bool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	dialer := &net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, fmt.Errorf("invalid peer dial address %q: %w", addr, err)
		}
		cleanHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
		if cleanHost == "" {
			return nil, errors.New("empty peer dial host")
		}
		if !allowLoopback && (cleanHost == "localhost" || strings.HasSuffix(cleanHost, ".localhost")) {
			return nil, fmt.Errorf("mesh SSRF guard blocked loopback hostname %q", host)
		}
		if ip, err := netip.ParseAddr(cleanHost); err == nil {
			if !isSafePeerResolvedIP(ip, allowLoopback) {
				return nil, fmt.Errorf("mesh SSRF guard blocked unsafe peer IP %s", ip)
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		}

		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", cleanHost)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("no IP addresses resolved for peer %q", host)
		}
		for _, ip := range ips {
			if !isSafePeerResolvedIP(ip, allowLoopback) {
				return nil, fmt.Errorf("mesh SSRF guard blocked peer %q resolving to unsafe IP %s", host, ip)
			}
		}
		var lastErr error
		for _, ip := range ips {
			conn, dErr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
			if dErr == nil {
				return conn, nil
			}
			lastErr = dErr
		}
		if lastErr == nil {
			lastErr = fmt.Errorf("failed to dial resolved addresses for %q", host)
		}
		return nil, lastErr
	}
}

type httpsEnforcingRoundTripper struct {
	base    http.RoundTripper
	validCA bool
}

func (rt *httpsEnforcingRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	if req == nil || req.URL == nil || !strings.EqualFold(req.URL.Scheme, "https") {
		return nil, errors.New("refusing cleartext HTTP request for TLS-pinned mesh peer")
	}
	if !rt.validCA {
		return nil, errors.New("invalid pinned peer Root CA PEM")
	}
	return rt.base.RoundTrip(req)
}

// NewPeerHTTPClient builds an HTTP client configured with optional pinned peer Root CA PEM,
// DNS-rebinding/SSRF IP dial guards, redirect refusal, and strict HTTPS enforcement when caCertPEM is present.
func NewPeerHTTPClient(caCertPEM []byte, timeout time.Duration) *http.Client {
	return newPeerHTTPClientWithLoopback(caCertPEM, timeout, isLoopbackTestAllowed())
}

func newPeerHTTPClientWithLoopback(caCertPEM []byte, timeout time.Duration, allowLoopback bool) *http.Client {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	tr := &http.Transport{
		Proxy:       nil, // Direct LAN peer-to-peer communication bypasses corporate/system HTTP proxies.
		DialContext: newSafePeerDialContext(allowLoopback),
	}
	var rt http.RoundTripper = tr
	if len(bytes.TrimSpace(caCertPEM)) > 0 {
		pool := x509.NewCertPool()
		validCA := pool.AppendCertsFromPEM(caCertPEM)
		if validCA {
			tr.TLSClientConfig = &tls.Config{
				MinVersion: tls.VersionTLS13,
				RootCAs:    pool,
			}
		}
		rt = &httpsEnforcingRoundTripper{
			base:    tr,
			validCA: validCA,
		}
	}
	return &http.Client{
		Transport:     rt,
		Timeout:       timeout,
		CheckRedirect: refusePeerRedirects,
	}
}

// DoSignedPeerJSON sends a signed JSON POST/GET RPC to a paired peer, trying each BaseURL until one responds.
// When peer has a pinned Root CA or established HTTPS URL, cleartext http:// URLs are strictly rejected.
func DoSignedPeerJSON(
	ctx context.Context,
	signer crypto.Signer,
	peer domain.TrustedPeer,
	method string,
	endpointPath string,
	body []byte,
	now time.Time,
) (*http.Response, error) {
	var signerID string
	if signer != nil {
		signerID = signer.KeyID()
	}
	allowLoopback := isLoopbackTestAllowed(signerID, peer.NodeID)
	requireHTTPS := peerRequiresHTTPS(peer)
	dialURLs := orderedDialURLsForPeer(peer, allowLoopback)
	if len(dialURLs) == 0 {
		if requireHTTPS {
			return nil, fmt.Errorf("peer %s requires HTTPS (pinned TLS/CA) and has no valid https:// URLs", peer.NodeID)
		}
		return nil, fmt.Errorf("peer %s has no reachable URLs", peer.NodeID)
	}
	client := newPeerHTTPClientWithLoopback(peer.CACertPEM, 15*time.Second, allowLoopback)

	var lastErr error
	for _, base := range dialURLs {
		if requireHTTPS && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(base)), "https://") {
			continue
		}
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
