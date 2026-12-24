package mesh

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
)

const (
	// ContextCAAttestation is the FIPS 204 domain-separation context for peer Root CA attestations.
	ContextCAAttestation = "go-share-ca-attestation-v1"

	// DefaultCABootstrapPort is the default plain-HTTP onboarding/redirect port serving /ca.crt.
	DefaultCABootstrapPort = "8080"
)

// CAAttestation is a post-quantum ML-DSA-87 signature binding a node's identity to its local HTTPS Root CA.
// Already-paired peers verify this signature against the pinned ML-DSA-87 SigningPublicKey before accepting
// a new or upgraded TLS Root CA certificate, preventing LAN MITM CA injection.
type CAAttestation struct {
	NodeID    string `json:"node_id"`
	CACertPEM []byte `json:"ca_cert_pem"`
	Timestamp int64  `json:"timestamp"`
	Signature string `json:"signature"`
}

func buildCAAttestationPayload(nodeID string, caCertPEM []byte, unixTS int64) []byte {
	sum := sha512.Sum384(bytes.TrimSpace(caCertPEM))
	return []byte(fmt.Sprintf("%s\n%s\n%d",
		strings.ToLower(strings.TrimSpace(nodeID)),
		hex.EncodeToString(sum[:]),
		unixTS,
	))
}

// SignCAAttestation signs a node's local HTTPS Root CA certificate with its ML-DSA-87 identity key.
func SignCAAttestation(signer crypto.Signer, nodeID string, caCertPEM []byte, now time.Time) (*CAAttestation, error) {
	if signer == nil {
		return nil, errors.New("ML-DSA signer is required for CA attestation")
	}
	trimmed := bytes.TrimSpace(caCertPEM)
	if !isValidCertPEM(trimmed) {
		return nil, errors.New("invalid Root CA PEM certificate")
	}
	ts := now.UTC().Unix()
	payload := buildCAAttestationPayload(nodeID, trimmed, ts)
	sig, err := signer.Sign(ContextCAAttestation, payload)
	if err != nil {
		return nil, fmt.Errorf("sign CA attestation: %w", err)
	}
	return &CAAttestation{
		NodeID:    strings.TrimSpace(nodeID),
		CACertPEM: append(append([]byte(nil), trimmed...), '\n'),
		Timestamp: ts,
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}, nil
}

// VerifyCAAttestation verifies that a paired peer's ML-DSA-87 identity key signed the supplied Root CA PEM.
func VerifyCAAttestation(peer *domain.TrustedPeer, att *CAAttestation, expectedCACertPEM []byte, now time.Time) error {
	if peer == nil || len(peer.SigningPublicKey) == 0 {
		return domain.ErrUnauthorized
	}
	if att == nil {
		return errors.New("missing ML-DSA-87 CA attestation")
	}
	if !strings.EqualFold(strings.TrimSpace(att.NodeID), strings.TrimSpace(peer.NodeID)) {
		return errors.New("CA attestation node_id mismatch")
	}
	attCA := bytes.TrimSpace(att.CACertPEM)
	expCA := bytes.TrimSpace(expectedCACertPEM)
	if len(attCA) == 0 || !bytes.Equal(attCA, expCA) {
		return errors.New("CA attestation certificate mismatch")
	}
	if !isValidCertPEM(attCA) {
		return errors.New("CA attestation contains invalid X.509 PEM")
	}
	skew := now.UTC().Sub(time.Unix(att.Timestamp, 0).UTC())
	if skew < -MaxRPCTimestampSkew || skew > MaxRPCTimestampSkew {
		return errors.New("CA attestation timestamp expired")
	}
	sig, err := base64.RawURLEncoding.DecodeString(strings.TrimSpace(att.Signature))
	if err != nil || len(sig) == 0 {
		return errors.New("invalid CA attestation signature encoding")
	}
	alg, err := crypto.ParseSignAlgorithm(peer.SigningAlgorithm)
	if err != nil {
		return fmt.Errorf("invalid peer signing algorithm: %w", err)
	}
	payload := buildCAAttestationPayload(att.NodeID, attCA, att.Timestamp)
	if err := crypto.VerifyMLDSA(alg, peer.SigningPublicKey, ContextCAAttestation, payload, sig); err != nil {
		return fmt.Errorf("ML-DSA CA attestation signature invalid: %w", err)
	}
	return nil
}

// isValidCertPEM checks that raw contains a single valid PEM-encoded X.509 CA certificate.
func isValidCertPEM(raw []byte) bool {
	trimmed := bytes.TrimSpace(raw)
	block, rest := pem.Decode(trimmed)
	if block == nil || block.Type != "CERTIFICATE" {
		return false
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return false
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return false
	}
	return cert.IsCA && cert.BasicConstraintsValid
}

// isUnknownAuthorityError returns true when an HTTP/TLS dial failed because the peer's
// local Root CA is not yet trusted by the client's root pool.
func isUnknownAuthorityError(err error) bool {
	if err == nil {
		return false
	}
	var ua x509.UnknownAuthorityError
	if errors.As(err, &ua) {
		return true
	}

	// On macOS (darwin), crypto/x509 delegates system-root verification to Security.framework's
	// SecTrustEvaluateWithError. For multi-tier chains (Leaf -> Node Sub-CA -> untrusted Mesh
	// Root CA), Security.framework returns an OSStatus other than errSecNotTrusted, which Go's
	// root_darwin.go formats as a plain, potentially localized fmt.Errorf("x509: %s", err)
	// wrapped in *tls.CertificateVerificationError instead of x509.UnknownAuthorityError.
	//
	// Re-checking the server's presented chain against an empty RootCAs pool runs Go's pure-Go
	// verifier (locale- and OS-independent): if the leaf and intermediates are structurally valid
	// and fail solely with x509.UnknownAuthorityError, the root cause is an untrusted Root CA.
	var certErr *tls.CertificateVerificationError
	if errors.As(err, &certErr) && len(certErr.UnverifiedCertificates) > 0 {
		var (
			hostErr    x509.HostnameError
			invalidErr x509.CertificateInvalidError
			constrErr  x509.ConstraintViolationError
			insecErr   x509.InsecureAlgorithmError
			critErr    x509.UnhandledCriticalExtension
		)
		if errors.As(certErr.Err, &hostErr) ||
			errors.As(certErr.Err, &invalidErr) ||
			errors.As(certErr.Err, &constrErr) ||
			errors.As(certErr.Err, &insecErr) ||
			errors.As(certErr.Err, &critErr) {
			return false
		}

		intermediates := x509.NewCertPool()
		for _, ic := range certErr.UnverifiedCertificates[1:] {
			intermediates.AddCert(ic)
		}
		_, vErr := certErr.UnverifiedCertificates[0].Verify(x509.VerifyOptions{
			Roots:         x509.NewCertPool(),
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		})
		var pureUA x509.UnknownAuthorityError
		return errors.As(vErr, &pureUA)
	}
	return false
}

// fetchBootstrapCA downloads a peer's public Root CA from its HTTPS endpoint or plain-HTTP /ca.crt onboarding endpoint.
// Callers MUST still authenticate the peer cryptographically (6-digit pairing code for new peers,
// or VerifyCAAttestation against the pinned ML-DSA-87 public key for already-paired peers).
func fetchBootstrapCA(ctx context.Context, rawPeerURL, fallbackHTTPPort string, timeout time.Duration) ([]byte, error) {
	caPEM, _, _, err := fetchBootstrapCAWithAttestation(ctx, rawPeerURL, fallbackHTTPPort, timeout, isLoopbackTestAllowed())
	return caPEM, err
}

func verifyPeerTLSChainAgainstCA(cs *tls.ConnectionState, caPEM []byte, serverName string) error {
	if cs == nil || len(cs.PeerCertificates) == 0 {
		return errors.New("peer presented no TLS certificates")
	}
	if !isValidCertPEM(caPEM) {
		return errors.New("invalid peer Root CA PEM")
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return errors.New("failed to parse peer Root CA PEM")
	}
	ints := x509.NewCertPool()
	for _, ic := range cs.PeerCertificates[1:] {
		ints.AddCert(ic)
	}
	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{
		DNSName:       serverName,
		Roots:         pool,
		Intermediates: ints,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	return err
}

func fetchBootstrapCAOverTLS(ctx context.Context, origin, host string, timeout time.Duration, allowLoopback bool) ([]byte, *CAAttestation, string, error) {
	tr := &http.Transport{
		Proxy:       nil,
		DialContext: newSafePeerDialContext(allowLoopback),
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS13,
			ServerName:         host,
			InsecureSkipVerify: true, // Strictly read-only discovery GET; verified immediately against returned Root CA + SAN below before any pairing code is sent.
			VerifyConnection: func(cs tls.ConnectionState) error {
				if cs.Version != tls.VersionTLS13 {
					return errors.New("peer TLS 1.3 required for CA bootstrap")
				}
				if len(cs.PeerCertificates) == 0 {
					return errors.New("peer presented no TLS certificates")
				}
				return cs.PeerCertificates[0].VerifyHostname(host)
			},
		},
	}
	defer tr.CloseIdleConnections()

	client := &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: refusePeerRedirects,
	}

	// 1. Prefer GET /api/v1/mesh/self which provides ML-DSA-87 signed CAAttestation without firing /ca.crt export side effects.
	selfCtx, selfCancel := context.WithTimeout(ctx, timeout)
	selfReq, err := http.NewRequestWithContext(selfCtx, http.MethodGet, origin+"/api/v1/mesh/self", nil)
	if err == nil {
		resp, doErr := client.Do(selfReq)
		if doErr == nil {
			var info NodeInfo
			decErr := json.NewDecoder(io.LimitReader(resp.Body, 512<<10)).Decode(&info)
			tlsState := resp.TLS
			_ = resp.Body.Close()
			selfCancel()
			if resp.StatusCode == http.StatusOK && decErr == nil && info.CAAttestation != nil && isValidCertPEM(info.CAAttestation.CACertPEM) {
				if vErr := verifyPeerTLSChainAgainstCA(tlsState, info.CAAttestation.CACertPEM, host); vErr == nil {
					return append([]byte(nil), bytes.TrimSpace(info.CAAttestation.CACertPEM)...), info.CAAttestation, strings.TrimSpace(info.SigningKeyFP), nil
				}
			}
		} else {
			selfCancel()
		}
	} else {
		selfCancel()
	}

	// 2. Fallback to GET /ca.crt on the same HTTPS port (verifying the live TLS 1.3 chain against the returned Root CA).
	caCtx, caCancel := context.WithTimeout(ctx, timeout)
	defer caCancel()
	caReq, err := http.NewRequestWithContext(caCtx, http.MethodGet, origin+"/ca.crt", nil)
	if err != nil {
		return nil, nil, "", err
	}
	caResp, err := client.Do(caReq)
	if err != nil {
		return nil, nil, "", err
	}
	caBytes, readErr := io.ReadAll(io.LimitReader(caResp.Body, 128<<10))
	tlsState := caResp.TLS
	_ = caResp.Body.Close()
	if readErr != nil || caResp.StatusCode != http.StatusOK || !isValidCertPEM(caBytes) {
		return nil, nil, "", fmt.Errorf("HTTPS CA bootstrap from %s returned HTTP %d", origin, caResp.StatusCode)
	}
	if err := verifyPeerTLSChainAgainstCA(tlsState, caBytes, host); err != nil {
		return nil, nil, "", fmt.Errorf("peer TLS chain did not validate against %s/ca.crt: %w", origin, err)
	}
	return append([]byte(nil), bytes.TrimSpace(caBytes)...), nil, "", nil
}

func fetchBootstrapCAWithAttestation(
	ctx context.Context,
	rawPeerURL string,
	fallbackHTTPPort string,
	timeout time.Duration,
	allowLoopback bool,
) ([]byte, *CAAttestation, string, error) {
	cleanURL := strings.TrimRight(strings.TrimSpace(rawPeerURL), "/")
	if !isSafePeerBaseURLWithLoopback(cleanURL, allowLoopback) {
		return nil, nil, "", fmt.Errorf("unsafe peer URL for CA bootstrap: %q", rawPeerURL)
	}
	parsed, err := url.Parse(cleanURL)
	if err != nil || parsed.Hostname() == "" {
		return nil, nil, "", fmt.Errorf("invalid peer URL for CA bootstrap: %q", rawPeerURL)
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	host := parsed.Hostname()

	// Try direct TLS 1.3 bootstrap on the peer's exact HTTPS port first (works on any custom HTTPS port without :8080).
	if strings.EqualFold(parsed.Scheme, "https") {
		if caPEM, att, sigFP, tlsErr := fetchBootstrapCAOverTLS(ctx, cleanURL, host, timeout, allowLoopback); tlsErr == nil && len(caPEM) > 0 {
			return caPEM, att, sigFP, nil
		}
	}

	port := strings.TrimSpace(fallbackHTTPPort)
	if parsed.Scheme == "http" && parsed.Port() != "" {
		port = parsed.Port()
	}
	if port == "" {
		port = DefaultCABootstrapPort
	}
	targetOrigin := "http://" + net.JoinHostPort(host, port)
	if !isSafePeerBaseURLWithLoopback(targetOrigin, allowLoopback) {
		return nil, nil, "", fmt.Errorf("unsafe HTTP bootstrap origin %q", targetOrigin)
	}
	target := targetOrigin + "/ca.crt"

	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	tr := &http.Transport{
		Proxy:       nil,
		DialContext: newSafePeerDialContext(allowLoopback),
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: refusePeerRedirects,
	}
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, nil, "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, "", fmt.Errorf("fetch peer CA from %s: %w", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, "", fmt.Errorf("fetch peer CA from %s: HTTP %d", target, resp.StatusCode)
	}
	caPEM, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return nil, nil, "", err
	}
	if !isValidCertPEM(caPEM) {
		return nil, nil, "", fmt.Errorf("invalid X.509 PEM returned by %s", target)
	}
	return caPEM, nil, "", nil
}
