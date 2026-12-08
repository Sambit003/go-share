package mesh

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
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

// fetchBootstrapCA downloads a peer's public Root CA from its plain-HTTP /ca.crt onboarding endpoint.
// Callers MUST still authenticate the peer cryptographically (6-digit pairing code for new peers,
// or VerifyCAAttestation against the pinned ML-DSA-87 public key for already-paired peers).
func fetchBootstrapCA(ctx context.Context, rawPeerURL, fallbackHTTPPort string, timeout time.Duration) ([]byte, error) {
	parsed, err := url.Parse(strings.TrimSpace(rawPeerURL))
	if err != nil || parsed.Hostname() == "" {
		return nil, fmt.Errorf("invalid peer URL for CA bootstrap: %q", rawPeerURL)
	}
	host := parsed.Hostname()
	port := strings.TrimSpace(fallbackHTTPPort)
	if parsed.Scheme == "http" && parsed.Port() != "" {
		port = parsed.Port()
	}
	if port == "" {
		port = DefaultCABootstrapPort
	}
	target := "http://" + net.JoinHostPort(host, port) + "/ca.crt"

	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	client := &http.Client{
		Timeout: timeout,
		Transport: &http.Transport{
			Proxy: nil,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch peer CA from %s: %w", target, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch peer CA from %s: HTTP %d", target, resp.StatusCode)
	}
	caPEM, err := io.ReadAll(io.LimitReader(resp.Body, 128<<10))
	if err != nil {
		return nil, err
	}
	if !isValidCertPEM(caPEM) {
		return nil, fmt.Errorf("invalid X.509 PEM returned by %s", target)
	}
	return caPEM, nil
}
