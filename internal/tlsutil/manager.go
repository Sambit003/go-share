package tlsutil

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go-share/internal/crypto"
)

// Mode selects how transport security is configured.
type Mode string

const (
	ModeOff    Mode = "off"    // Plain HTTP (e.g. behind a reverse proxy)
	ModeAuto   Mode = "auto"   // Managed ECDSA P-384 Mesh Root CA + Sub-CA + dynamic LAN SAN leaf cert
	ModeCustom Mode = "custom" // Operator-provided TLS_CERT_FILE / TLS_KEY_FILE
)

// ParseMode normalizes and validates a TLS_MODE value.
func ParseMode(raw string) (Mode, error) {
	m := Mode(strings.ToLower(strings.TrimSpace(raw)))
	if m == "" {
		return ModeOff, nil
	}
	switch m {
	case ModeOff, ModeAuto, ModeCustom:
		return m, nil
	default:
		return "", fmt.Errorf("unsupported TLS_MODE %q (expected off, auto, or custom)", raw)
	}
}

// ManagerOptions configures automatic Mesh Root CA, per-node Name-Constrained Sub-CA,
// dynamic LAN SAN leaf cert issuance, and PQC TLS preferences.
type ManagerOptions struct {
	CertsDir         string                 // e.g. <DATA_DIR>/certs
	NodeID           string                 // unique node identifier for Sub-CA Subject CN
	MeshID           string                 // optional mesh identifier for Root CA Subject CN
	Hostnames        []string               // e.g. ["localhost", "goshare.local"]
	IPs              []netip.Addr           // Discovered LAN IPs + loopback
	AllowCGNAT       bool                   // opt-in RFC 6598 100.64.0.0/10 Name Constraint (default false)
	AllowOverlay     bool                   // opt-in --wan=overlay: enables CGNAT 100.64.0.0/10 + .internal/.ts.net DNS constraints (default false)
	OverlayDomains   []string               // optional extra validated non-public overlay DNS suffixes (used when AllowOverlay is true)
	PQCProfile       crypto.SecurityProfile // hybrid (default) | cnsa2 (strict TLS 1.3 + SecP384r1MLKEM1024)
	CAValidFor       time.Duration          // default 10 years
	SubCAValidFor    time.Duration          // default 30 days
	SubCARenewBefore time.Duration          // default 15 days
	LeafValidFor     time.Duration          // default 30 days
	RenewBefore      time.Duration          // default 7 days
	Now              func() time.Time       // optional clock override for tests
}

// CertInfo exposes non-sensitive certificate, PKI hierarchy, and PQC TLS policy metadata.
type CertInfo struct {
	CAFingerprintSHA256 string     `json:"ca_fingerprint_sha256"`
	CAFingerprintSHA384 string     `json:"ca_fingerprint_sha384"`
	CAFingerprintShort  string     `json:"ca_fingerprint_short,omitempty"`
	HierarchyVersion    int        `json:"hierarchy_version"`
	LegacyV1Root        bool       `json:"legacy_v1_root,omitempty"`
	SubCASubjectCN      string     `json:"subca_subject_cn,omitempty"`
	SubCANotAfter       *time.Time `json:"subca_not_after,omitempty"`
	HasCrossCert        bool       `json:"has_cross_cert,omitempty"`
	CrossCertNotAfter   *time.Time `json:"cross_cert_not_after,omitempty"`
	AllowCGNAT          bool       `json:"allow_cgnat,omitempty"`
	AllowOverlay        bool       `json:"allow_overlay,omitempty"`
	OverlayDomains      []string   `json:"overlay_domains,omitempty"`
	SANHostnames        []string   `json:"san_hostnames"`
	SANIPs              []string   `json:"san_ips"`
	PreferredGroups     []string   `json:"preferred_groups"`
	NotAfter            time.Time  `json:"not_after"`
}

// Manager manages the v2 3-tier Mesh PKI (Mesh Root CA -> per-node Name-Constrained Sub-CA
// -> short-lived dynamic LAN SAN leaf certificates), optional CrossCert chains, and
// atomic hot-reloadable hybrid PQC TLS 1.3 configuration.
type Manager struct {
	mu               sync.Mutex
	certsDir         string
	nodeID           string
	meshID           string
	allowCGNAT       bool
	allowOverlay     bool
	overlayDomains   []string
	profile          crypto.SecurityProfile
	caValidFor       time.Duration
	subCAValidFor    time.Duration
	subCARenewBefore time.Duration
	leafValidFor     time.Duration
	renewBefore      time.Duration
	now              func() time.Time

	// localCACert / localCAKey is always this node's own self-signed Root CA keypair
	// (active as CA1 on founder/standalone nodes, or standby CA2 candidate on joined nodes).
	localCACert    *x509.Certificate
	localCAKey     *ecdsa.PrivateKey
	localCACertPEM []byte

	// meshRootCert / meshRootPEM is the active Mesh Root CA trusted by mobile clients (ca.crt).
	// For founder/standalone nodes it equals localCACert; for joined nodes it is CA1.
	meshRootCert *x509.Certificate
	meshRootPEM  []byte

	// subCACert / subCAKey is this node's per-node Name-Constrained Sub-CA (MaxPathLen: 0).
	// Nil only when running on a legacy v1 Root CA (MaxPathLenZero: true).
	subCACert *x509.Certificate
	subCAKey  *ecdsa.PrivateKey
	subCAPEM  []byte

	// crossCert is an optional CrossCert (MaxPathLen: 1, e.g. CrossCert(CA2 by CA1))
	// bundled after subCA on the TLS wire so clients trusting CA1 validate failover chains.
	crossCert    *x509.Certificate
	crossCertPEM []byte

	legacyV1Root bool
	lastHosts    []string
	lastIPs      []netip.Addr

	leafCert atomic.Pointer[tls.Certificate]
	info     CertInfo
}

// NewManager initializes the persistent v2 3-tier PKI (or seamlessly loads an existing v1/v2 store)
// and ensures a valid LAN SAN leaf certificate.
func NewManager(opts ManagerOptions) (*Manager, error) {
	if strings.TrimSpace(opts.CertsDir) == "" {
		return nil, errors.New("TLS certs directory must not be empty")
	}
	absDir, err := filepath.Abs(opts.CertsDir)
	if err != nil {
		return nil, fmt.Errorf("resolve certs directory: %w", err)
	}
	if err := os.MkdirAll(absDir, 0o700); err != nil {
		return nil, fmt.Errorf("create certs directory: %w", err)
	}

	profile := opts.PQCProfile
	if !profile.IsValid() {
		profile = crypto.ProfileHybrid
	}
	caValid := opts.CAValidFor
	if caValid <= 0 {
		caValid = DefaultRootCAValidFor
	}
	subCAValid := opts.SubCAValidFor
	if subCAValid <= 0 {
		subCAValid = DefaultSubCAValidFor
	}
	subCARenew := opts.SubCARenewBefore
	if subCARenew <= 0 {
		subCARenew = DefaultSubCARenewBefore
	}
	leafValid := opts.LeafValidFor
	if leafValid <= 0 {
		leafValid = DefaultLeafValidFor
	}
	renewBefore := opts.RenewBefore
	if renewBefore <= 0 {
		renewBefore = DefaultLeafRenewBefore
	}
	clock := opts.Now
	if clock == nil {
		clock = time.Now
	}

	nodeID := sanitizeSubjectID(opts.NodeID)
	if nodeID == "" {
		if id, err := randomHexID(6); err == nil {
			nodeID = id
		} else {
			nodeID = "node"
		}
	}
	meshID := sanitizeSubjectID(opts.MeshID)

	m := &Manager{
		certsDir:         absDir,
		nodeID:           nodeID,
		meshID:           meshID,
		allowCGNAT:       opts.AllowCGNAT,
		allowOverlay:     opts.AllowOverlay,
		overlayDomains:   append([]string(nil), opts.OverlayDomains...),
		profile:          profile,
		caValidFor:       caValid,
		subCAValidFor:    subCAValid,
		subCARenewBefore: subCARenew,
		leafValidFor:     leafValid,
		renewBefore:      renewBefore,
		now:              clock,
	}

	if err := m.loadOrCreateRoots(); err != nil {
		return nil, err
	}
	if err := m.loadOrCreateSubCA(); err != nil {
		return nil, err
	}
	if _, err := m.RefreshSANs(opts.Hostnames, opts.IPs); err != nil {
		return nil, err
	}
	return m, nil
}

// TLSConfig returns a hardened *tls.Config configured with hybrid ML-KEM key exchange
// and atomic GetCertificate hot-reload for zero-downtime SAN and Sub-CA rotation.
func (m *Manager) TLSConfig() *tls.Config {
	cfg := buildHardenedTLSConfig(m.profile)
	cfg.GetCertificate = func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		cert := m.leafCert.Load()
		if cert == nil {
			return nil, errors.New("no active server TLS certificate loaded")
		}
		return cert, nil
	}
	return cfg
}

// NewCustomTLSConfig loads operator-provided cert/key files with hardened PQC TLS settings.
func NewCustomTLSConfig(certFile, keyFile string, profile crypto.SecurityProfile) (*tls.Config, error) {
	if strings.TrimSpace(certFile) == "" || strings.TrimSpace(keyFile) == "" {
		return nil, errors.New("TLS_CERT_FILE and TLS_KEY_FILE are required when TLS_MODE=custom")
	}
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load custom TLS keypair: %w", err)
	}
	if !profile.IsValid() {
		profile = crypto.ProfileHybrid
	}
	cfg := buildHardenedTLSConfig(profile)
	cfg.Certificates = []tls.Certificate{cert}
	return cfg, nil
}

func buildHardenedTLSConfig(profile crypto.SecurityProfile) *tls.Config {
	if profile == crypto.ProfileCNSA2 {
		return &tls.Config{
			MinVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{
				tls.SecP384r1MLKEM1024,
			},
		}
	}
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{
			tls.X25519MLKEM768,
			tls.SecP384r1MLKEM1024,
			tls.SecP256r1MLKEM768,
			tls.X25519,
			tls.CurveP384,
			tls.CurveP256,
		},
		CipherSuites: []uint16{
			tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
			tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			// Required by RFC 9113 / Go net/http http2.ConfigureServer when MinVersion < TLS 1.3.
			tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
	}
}

func preferredGroupNames(profile crypto.SecurityProfile) []string {
	cfg := buildHardenedTLSConfig(profile)
	names := make([]string, 0, len(cfg.CurvePreferences))
	for _, c := range cfg.CurvePreferences {
		names = append(names, c.String())
	}
	return names
}

// RefreshSANs checks whether the current (or on-disk) leaf certificate covers all
// requested permitted hostnames and IPs and is not nearing expiry. On standalone/founder
// v2 nodes it also silently renews the local Sub-CA when entering its renewal window.
// If renewal or SAN update is needed, it atomically reissues and hot-swaps the leaf.
func (m *Manager) RefreshSANs(hostnames []string, ips []netip.Addr) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	m.lastHosts = append([]string(nil), hostnames...)
	m.lastIPs = append([]netip.Addr(nil), ips...)

	// If this node holds the active v2 Mesh Root CA key, auto-renew its own Sub-CA when nearing expiry.
	subCARenewed := false
	if m.canSelfRenewSubCALocked() && (m.subCACert == nil || !now.Before(m.subCACert.NotAfter.Add(-m.subCARenewBefore))) {
		if err := m.selfIssueSubCALocked(now); err != nil {
			return false, err
		}
		subCARenewed = true
	}

	signingCA, _ := m.signingCALocked()
	normHosts := filterHostnamesForCA(normalizeHostnames(hostnames), signingCA)
	normIPs := filterIPsForCA(normalizeIPs(ips), signingCA)

	// Try reusing in-memory or on-disk leaf cert if it satisfies SANs, active chain, and renewal window.
	if !subCARenewed {
		if existing, x509Leaf, ok := m.loadValidLeafLocked(normHosts, normIPs, now); ok {
			m.leafCert.Store(existing)
			m.updateInfoLocked(x509Leaf)
			return false, nil
		}
	}

	tlsCert, x509Leaf, err := m.issueLeafLocked(normHosts, normIPs, now)
	if err != nil {
		return false, err
	}
	m.leafCert.Store(tlsCert)
	m.updateInfoLocked(x509Leaf)
	return true, nil
}

// CACertPEM returns a copy of the active Mesh Root CA PEM bytes safe for GET /ca.crt distribution.
func (m *Manager) CACertPEM() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.meshRootPEM...)
}

// LocalRootCAPEM returns a copy of this node's own local self-signed Root CA PEM bytes.
func (m *Manager) LocalRootCAPEM() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.localCACertPEM...)
}

// SubCACertPEM returns a copy of this node's active Sub-CA PEM bytes (nil if legacy v1).
func (m *Manager) SubCACertPEM() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.subCAPEM...)
}

// CrossCertPEM returns a copy of this node's active CrossCert PEM bytes (nil if none).
func (m *Manager) CrossCertPEM() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.crossCertPEM...)
}

// CanSignSubCA reports whether this node holds an active v2 Root CA private key capable of
// signing per-node Sub-CA CSRs (MaxPathLen >= 1).
func (m *Manager) CanSignSubCA() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.canSignSubCALocked(m.now().UTC())
}

// CanSignCrossCert reports whether this node holds a v2 Root CA private key capable of
// signing a MaxPathLen: 1 Standby/Bridge CrossCert (requires Root MaxPathLen >= 2).
func (m *Manager) CanSignCrossCert() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.canSignCrossCertLocked(m.now().UTC())
}

// SubCANeedsRenewal reports whether this node's Sub-CA is absent or within its renewal window.
func (m *Manager) SubCANeedsRenewal() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.legacyV1Root {
		return false
	}
	if m.subCACert == nil {
		return true
	}
	now := m.now().UTC()
	return !now.Before(m.subCACert.NotAfter.Add(-m.subCARenewBefore))
}

// NeedsOverlayRootRotation reports whether the active Mesh Root CA lacks overlay Name Constraints
// (RFC 6598 CGNAT 100.64.0.0/10 or .internal/.ts.net/extra overlay DNS suffixes) and must be
// rotated (e.g. via `go-share tls rotate-root --overlay`) before issuing overlay leaf SANs.
func (m *Manager) NeedsOverlayRootRotation() bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return certLacksOverlayConstraints(m.meshRootCert, m.overlayDomains)
}

func (m *Manager) effectiveAllowCGNAT() bool {
	return m.allowCGNAT || m.allowOverlay
}

func (m *Manager) permittedDNSDomains() []string {
	if m.allowOverlay {
		return OverlayPermittedDNSDomains(m.overlayDomains)
	}
	return LANPermittedDNSDomains()
}

func (m *Manager) permittedIPRanges() []*net.IPNet {
	return LANPermittedIPRanges(m.effectiveAllowCGNAT())
}

// Info returns non-sensitive certificate, PKI hierarchy, and TLS policy metadata.
func (m *Manager) Info() CertInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.info
	cp.SANHostnames = append([]string(nil), m.info.SANHostnames...)
	cp.SANIPs = append([]string(nil), m.info.SANIPs...)
	cp.PreferredGroups = append([]string(nil), m.info.PreferredGroups...)
	if len(m.info.OverlayDomains) > 0 {
		cp.OverlayDomains = append([]string(nil), m.info.OverlayDomains...)
	}
	if m.info.SubCANotAfter != nil {
		t := *m.info.SubCANotAfter
		cp.SubCANotAfter = &t
	}
	if m.info.CrossCertNotAfter != nil {
		t := *m.info.CrossCertNotAfter
		cp.CrossCertNotAfter = &t
	}
	return cp
}

// GenerateSubCACSR generates a fresh ECDSA P-384 keypair and minimal Proof-of-Possession CSR
// for requesting a per-node Name-Constrained Sub-CA from a mesh CA custodian.
func (m *Manager) GenerateSubCACSR() ([]byte, *ecdsa.PrivateKey, error) {
	m.mu.Lock()
	nodeID := m.nodeID
	m.mu.Unlock()

	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate Sub-CA key: %w", err)
	}
	csrTmpl := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("Go-Share Node Sub-CA (%s)", nodeID),
			Organization: []string{"Go-Share Mesh PKI"},
		},
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create Sub-CA CSR: %w", err)
	}
	return csrDER, privKey, nil
}

// GenerateLocalRootProofCSR creates a Proof-of-Possession CSR signed by this node's own
// local Root CA private key (used when requesting a Standby CA2 CrossCert from CA1).
func (m *Manager) GenerateLocalRootProofCSR() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.localCACert == nil || m.localCAKey == nil {
		return nil, errors.New("local Root CA keypair is not available")
	}
	csrTmpl := &x509.CertificateRequest{
		Subject:            m.localCACert.Subject,
		SignatureAlgorithm: x509.ECDSAWithSHA384,
	}
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, csrTmpl, m.localCAKey)
	if err != nil {
		return nil, fmt.Errorf("create local Root CA proof CSR: %w", err)
	}
	return csrDER, nil
}

// SignNodeSubCACSR performs zero-trust CSR signing for a paired mesh node.
// It verifies the CSR Proof-of-Possession signature and ECDSA key strength, DISCARDS all
// CSR-supplied extensions, SANs, Subject, and BasicConstraints, and stamps a hardcoded
// MaxPathLen: 0, Critical LAN Name-Constrained, KeyID-only AKI Sub-CA certificate.
func (m *Manager) SignNodeSubCACSR(csrDER []byte, nodeID string, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	if !m.canSignSubCALocked(now) {
		return nil, nil, errors.New("this node cannot sign Sub-CAs (requires active v2 Root CA with MaxPathLen >= 1)")
	}
	cleanNodeID := sanitizeSubjectID(nodeID)
	if cleanNodeID == "" {
		return nil, nil, errors.New("node_id is required to sign a Sub-CA CSR")
	}
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse Sub-CA CSR: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("verify Sub-CA CSR proof-of-possession: %w", err)
	}
	ecPub, err := validateAllowedSubCAPublicKey(csr.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if ttl <= 0 || ttl > MaxSubCAValidFor {
		ttl = DefaultSubCAValidFor
	}
	if ttl < time.Hour {
		ttl = time.Hour
	}

	cert, certPEM, err := m.signSubCAPublicKeyLocked(ecPub, cleanNodeID, now, ttl)
	if err != nil {
		return nil, nil, err
	}
	return certPEM, cert, nil
}

// SignStandbyCrossCert signs a rolling 90-day Name-Constrained CrossCert (MaxPathLen: 1)
// for a paired Standby CA2 (or split-brain bridge CA). It verifies Proof-of-Possession via
// proofCSRDER against standbyRootPEM's public key and preserves the standby CA's exact
// Subject, PublicKey, and 160-bit SKI while enforcing Critical LAN Name Constraints.
func (m *Manager) SignStandbyCrossCert(standbyRootPEM, proofCSRDER []byte, ttl time.Duration) ([]byte, *x509.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	if !m.canSignCrossCertLocked(now) {
		return nil, nil, errors.New("this node cannot sign CrossCerts (requires active v2 Root CA with MaxPathLen >= 2)")
	}
	standbyRoot, _, err := parseSingleCertPEM(standbyRootPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("parse standby root CA: %w", err)
	}
	if !IsSelfSignedCA(standbyRoot) {
		return nil, nil, errors.New("standby certificate must be a valid self-signed Root CA")
	}
	if IsLegacyV1Root(standbyRoot) {
		return nil, nil, errors.New("standby Root CA uses legacy v1 MaxPathLenZero and cannot issue Sub-CAs")
	}
	if bytes.Equal(standbyRoot.RawSubject, m.localCACert.RawSubject) {
		return nil, nil, errors.New("standby Root CA Subject must be globally distinct from signer Root CA Subject")
	}
	if !strings.HasPrefix(standbyRoot.Subject.CommonName, "Go-Share ") {
		return nil, nil, errors.New("standby Root CA Subject CommonName must carry Go-Share prefix")
	}

	proofCSR, err := x509.ParseCertificateRequest(proofCSRDER)
	if err != nil {
		return nil, nil, fmt.Errorf("parse standby proof CSR: %w", err)
	}
	if err := proofCSR.CheckSignature(); err != nil {
		return nil, nil, fmt.Errorf("verify standby proof CSR signature: %w", err)
	}
	ecPub, err := validateAllowedSubCAPublicKey(standbyRoot.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	if !publicKeysEqual(proofCSR.PublicKey, ecPub) {
		return nil, nil, errors.New("standby proof CSR public key does not match standby Root CA public key")
	}

	ski, err := ComputeSubjectKeyID(ecPub)
	if err != nil {
		return nil, nil, err
	}
	if len(standbyRoot.SubjectKeyId) > 0 {
		ski = append([]byte(nil), standbyRoot.SubjectKeyId...)
	}

	if ttl <= 0 || ttl > MaxCrossCertValidFor {
		ttl = DefaultCrossCertValidFor
	}
	if ttl < time.Hour {
		ttl = time.Hour
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	notAfter := now.Add(ttl)
	if notAfter.After(m.localCACert.NotAfter) {
		notAfter = m.localCACert.NotAfter
	}

	tmpl := &x509.Certificate{
		SerialNumber:                serial,
		Subject:                     standbyRoot.Subject,
		NotBefore:                   now.Add(-ClockSkewBackdate),
		NotAfter:                    notAfter,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  1,
		MaxPathLenZero:              false,
		SubjectKeyId:                ski,
		AuthorityKeyId:              append([]byte(nil), m.localCACert.SubjectKeyId...),
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         m.permittedDNSDomains(),
		PermittedIPRanges:           m.permittedIPRanges(),
		SignatureAlgorithm:          x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.localCACert, ecPub, m.localCAKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create standby CrossCert: %w", err)
	}
	crossCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse standby CrossCert: %w", err)
	}
	crossPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return crossPEM, crossCert, nil
}

// InstallMeshCredentials atomically verifies and installs a Mesh Root CA (CA1), per-node Sub-CA,
// optional CrossCert, and Sub-CA private key, then immediately re-issues and hot-swaps the active
// server leaf certificate without dropping connections.
// If subCAKey is nil, the currently loaded m.subCAKey is reused (must match subCAPEM's public key).
func (m *Manager) InstallMeshCredentials(meshRootPEM, subCAPEM, crossCertPEM []byte, subCAKey *ecdsa.PrivateKey) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	meshRoot, canonRootPEM, err := parseSingleCertPEM(meshRootPEM)
	if err != nil {
		return fmt.Errorf("parse mesh root CA: %w", err)
	}
	if !IsSelfSignedCA(meshRoot) {
		return errors.New("mesh root certificate must be a valid self-signed CA")
	}

	subCA, canonSubCAPEM, err := parseSingleCertPEM(subCAPEM)
	if err != nil {
		return fmt.Errorf("parse node Sub-CA: %w", err)
	}
	if !subCA.IsCA || !subCA.BasicConstraintsValid {
		return errors.New("node Sub-CA must have BasicConstraints IsCA=true")
	}
	if !subCA.MaxPathLenZero && subCA.MaxPathLen != 0 {
		return errors.New("node Sub-CA must enforce MaxPathLen=0")
	}

	activeKey := subCAKey
	if activeKey == nil {
		activeKey = m.subCAKey
	}
	if activeKey == nil {
		return errors.New("Sub-CA private key is required")
	}
	if !publicKeysEqual(&activeKey.PublicKey, subCA.PublicKey) {
		return errors.New("Sub-CA private key does not match Sub-CA certificate public key")
	}

	var crossCert *x509.Certificate
	var canonCrossPEM []byte
	if len(bytes.TrimSpace(crossCertPEM)) > 0 {
		crossCert, canonCrossPEM, err = parseSingleCertPEM(crossCertPEM)
		if err != nil {
			return fmt.Errorf("parse CrossCert: %w", err)
		}
		if !crossCert.IsCA || !crossCert.BasicConstraintsValid {
			return errors.New("CrossCert must be a valid CA certificate")
		}
		if crossCert.MaxPathLen < 1 {
			return errors.New("CrossCert must have MaxPathLen >= 1 to sign a node Sub-CA")
		}
	}

	// Verify the cryptographic chain [SubCA (, CrossCert)] -> MeshRoot before persisting!
	if err := verifySubCAChain(subCA, crossCert, meshRoot, now); err != nil {
		return fmt.Errorf("verify mesh PKI chain: %w", err)
	}

	// Persist Sub-CA key & cert, optional CrossCert, and active Mesh Root CA (ca.crt).
	keyDER, err := x509.MarshalECPrivateKey(activeKey)
	if err != nil {
		return fmt.Errorf("marshal Sub-CA key: %w", err)
	}
	subKeyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := writeAtomic(filepath.Join(m.certsDir, "subca.key"), subKeyPEM, 0o600); err != nil {
		return fmt.Errorf("write subca.key: %w", err)
	}
	if err := writeAtomic(filepath.Join(m.certsDir, "subca.crt"), canonSubCAPEM, 0o644); err != nil {
		return fmt.Errorf("write subca.crt: %w", err)
	}
	crossPath := filepath.Join(m.certsDir, "crosscert.crt")
	if len(canonCrossPEM) > 0 {
		if err := writeAtomic(crossPath, canonCrossPEM, 0o644); err != nil {
			return fmt.Errorf("write crosscert.crt: %w", err)
		}
	} else {
		_ = os.Remove(crossPath)
	}
	if err := writeAtomic(filepath.Join(m.certsDir, "ca.crt"), canonRootPEM, 0o644); err != nil {
		return fmt.Errorf("write ca.crt: %w", err)
	}

	m.meshRootCert = meshRoot
	m.meshRootPEM = canonRootPEM
	m.subCACert = subCA
	m.subCAKey = activeKey
	m.subCAPEM = canonSubCAPEM
	m.crossCert = crossCert
	m.crossCertPEM = canonCrossPEM
	m.legacyV1Root = false

	// Immediately mint and hot-swap a fresh leaf certificate chained to the new Sub-CA.
	normHosts := filterHostnamesForCA(normalizeHostnames(m.lastHosts), m.subCACert)
	normIPs := filterIPsForCA(normalizeIPs(m.lastIPs), m.subCACert)
	tlsCert, x509Leaf, err := m.issueLeafLocked(normHosts, normIPs, now)
	if err != nil {
		return fmt.Errorf("reissue server leaf after mesh credential install: %w", err)
	}
	m.leafCert.Store(tlsCert)
	m.updateInfoLocked(x509Leaf)
	return nil
}

// RootCreatedUnix returns the UTC Unix timestamp of the active Mesh Root CA's NotBefore,
// used as a deterministic tie-breaker in split-brain mesh elections.
func (m *Manager) RootCreatedUnix() int64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.meshRootCert == nil {
		return 0
	}
	return m.meshRootCert.NotBefore.UTC().Unix()
}

// RotateRootResult describes the outcome of a zero-downtime Root CA rotation (or legacy v1->v2 upgrade).
type RotateRootResult struct {
	OldFingerprintSHA256 string `json:"old_fingerprint_sha256"`
	NewFingerprintSHA256 string `json:"new_fingerprint_sha256"`
	NewFingerprintShort  string `json:"new_fingerprint_short"`
	HasTransitionCross   bool   `json:"has_transition_cross_cert"`
	UpgradedFromV1       bool   `json:"upgraded_from_v1"`
	BackupDir            string `json:"backup_dir,omitempty"`
}

// RotateRootCA generates a brand-new v2 ECDSA P-384 Mesh Root CA (CA_next, MaxPathLen: 2)
// and hot-swaps the active hierarchy. When rotating from an existing v2 Root CA (MaxPathLen >= 2),
// it signs a 90-day Name-Constrained transition CrossCert(CA_next by old_CA, MaxPathLen: 1) so
// existing mobile devices trusting old_CA keep validating this node over raw LAN IPs with zero downtime.
// When rotating from a legacy v1 Root CA (MaxPathLenZero=true), it performs a clean in-place upgrade to v2.
func (m *Manager) RotateRootCA(newMeshID string, transitionTTL time.Duration) (*RotateRootResult, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	now := m.now().UTC()
	oldRoot := m.localCACert
	oldKey := m.localCAKey
	wasV1 := m.legacyV1Root
	var oldFP string
	if m.meshRootCert != nil {
		sum := sha256.Sum256(m.meshRootCert.Raw)
		oldFP = hex.EncodeToString(sum[:])
	}

	// Generate fresh unique mesh ID for the new Root CA Subject CN.
	m.meshID = sanitizeSubjectID(newMeshID)
	if m.meshID == "" {
		id, err := randomHexID(6)
		if err != nil {
			return nil, err
		}
		m.meshID = id
	}

	newRoot, newKey, newRootPEM, newKeyPEM, err := m.generateV2RootCA(now)
	if err != nil {
		return nil, err
	}

	// If rotating from a valid v2 root with MaxPathLen >= 2, mint a 90-day transition
	// CrossCert(CA_next by oldRoot, MaxPathLen: 1) so phones trusting oldRoot stay green!
	var transitionCross *x509.Certificate
	var transitionCrossPEM []byte
	if oldRoot != nil && oldKey != nil && !IsLegacyV1Root(oldRoot) && oldRoot.MaxPathLen >= 2 && now.Before(oldRoot.NotAfter) {
		if transitionTTL <= 0 || transitionTTL > MaxCrossCertValidFor {
			transitionTTL = DefaultCrossCertValidFor
		}
		serial, sErr := randomSerial()
		if sErr != nil {
			return nil, sErr
		}
		notAfter := now.Add(transitionTTL)
		if notAfter.After(oldRoot.NotAfter) {
			notAfter = oldRoot.NotAfter
		}
		aki := oldRoot.SubjectKeyId
		if len(aki) == 0 {
			aki, _ = ComputeSubjectKeyID(oldRoot.PublicKey)
		}
		crossTmpl := &x509.Certificate{
			SerialNumber:                serial,
			Subject:                     newRoot.Subject,
			NotBefore:                   now.Add(-ClockSkewBackdate),
			NotAfter:                    notAfter,
			KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
			ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid:       true,
			IsCA:                        true,
			MaxPathLen:                  1,
			MaxPathLenZero:              false,
			SubjectKeyId:                append([]byte(nil), newRoot.SubjectKeyId...),
			AuthorityKeyId:              append([]byte(nil), aki...),
			PermittedDNSDomainsCritical: true,
			PermittedDNSDomains:         m.permittedDNSDomains(),
			PermittedIPRanges:           m.permittedIPRanges(),
			SignatureAlgorithm:          x509.ECDSAWithSHA384,
		}
		cDER, cErr := x509.CreateCertificate(rand.Reader, crossTmpl, oldRoot, &newKey.PublicKey, oldKey)
		if cErr != nil {
			return nil, fmt.Errorf("create root rotation transition CrossCert: %w", cErr)
		}
		parsedCross, pErr := x509.ParseCertificate(cDER)
		if pErr != nil {
			return nil, fmt.Errorf("parse transition CrossCert: %w", pErr)
		}
		transitionCross = parsedCross
		transitionCrossPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cDER})
	}

	// Back up prior PKI artifacts before overwriting so rotations (including --wan=overlay migrations)
	// remain cleanly recoverable if needed.
	backupDir, err := m.backupExistingCertsLocked(now)
	if err != nil {
		return nil, fmt.Errorf("backup existing certs before root rotation: %w", err)
	}

	// Persist new Root CA keys & certs atomically.
	if err := writeAtomic(filepath.Join(m.certsDir, "local_ca.key"), newKeyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write rotated local_ca.key: %w", err)
	}
	if err := writeAtomic(filepath.Join(m.certsDir, "local_ca.crt"), newRootPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write rotated local_ca.crt: %w", err)
	}
	if err := writeAtomic(filepath.Join(m.certsDir, "ca.key"), newKeyPEM, 0o600); err != nil {
		return nil, fmt.Errorf("write rotated ca.key: %w", err)
	}
	if err := writeAtomic(filepath.Join(m.certsDir, "ca.crt"), newRootPEM, 0o644); err != nil {
		return nil, fmt.Errorf("write rotated ca.crt: %w", err)
	}

	m.localCACert = newRoot
	m.localCAKey = newKey
	m.localCACertPEM = newRootPEM
	m.meshRootCert = newRoot
	m.meshRootPEM = newRootPEM
	m.legacyV1Root = false

	// Issue fresh per-node Sub-CA signed by CA_next.
	if err := m.selfIssueSubCALocked(now); err != nil {
		return nil, err
	}

	// Attach transition CrossCert(CA_next by oldRoot) to server wire chain so both
	// phones trusting oldRoot (via CrossCert) AND phones trusting CA_next (directly) validate green!
	crossPath := filepath.Join(m.certsDir, "crosscert.crt")
	if transitionCross != nil {
		if err := writeAtomic(crossPath, transitionCrossPEM, 0o644); err != nil {
			return nil, fmt.Errorf("write transition crosscert.crt: %w", err)
		}
		m.crossCert = transitionCross
		m.crossCertPEM = transitionCrossPEM
	} else {
		_ = os.Remove(crossPath)
		m.crossCert = nil
		m.crossCertPEM = nil
	}

	// Reissue leaf cert immediately and hot-swap atomically.
	normHosts := filterHostnamesForCA(normalizeHostnames(m.lastHosts), m.subCACert)
	normIPs := filterIPsForCA(normalizeIPs(m.lastIPs), m.subCACert)
	tlsCert, x509Leaf, err := m.issueLeafLocked(normHosts, normIPs, now)
	if err != nil {
		return nil, fmt.Errorf("reissue leaf after root rotation: %w", err)
	}
	m.leafCert.Store(tlsCert)
	m.updateInfoLocked(x509Leaf)

	newSum := sha256.Sum256(newRoot.Raw)
	newFP := hex.EncodeToString(newSum[:])
	return &RotateRootResult{
		OldFingerprintSHA256: oldFP,
		NewFingerprintSHA256: newFP,
		NewFingerprintShort:  FormatShortFingerprint(newFP),
		HasTransitionCross:   transitionCross != nil,
		UpgradedFromV1:       wasV1,
		BackupDir:            backupDir,
	}, nil
}

func (m *Manager) backupExistingCertsLocked(now time.Time) (string, error) {
	files := []struct {
		name string
		perm os.FileMode
	}{
		{"ca.crt", 0o644},
		{"ca.key", 0o600},
		{"local_ca.crt", 0o644},
		{"local_ca.key", 0o600},
		{"subca.crt", 0o644},
		{"subca.key", 0o600},
		{"crosscert.crt", 0o644},
		{"server.crt", 0o644},
		{"server.key", 0o600},
	}

	type pendingCopy struct {
		name string
		perm os.FileMode
		data []byte
	}
	var existing []pendingCopy
	for _, f := range files {
		raw, err := os.ReadFile(filepath.Join(m.certsDir, f.name))
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				continue
			}
			return "", err
		}
		existing = append(existing, pendingCopy{name: f.name, perm: f.perm, data: raw})
	}
	if len(existing) == 0 {
		return "", nil
	}

	backupDir := filepath.Join(m.certsDir, "backup-"+now.UTC().Format("20060102T150405Z"))
	if _, err := os.Stat(backupDir); err == nil {
		if suffix, rErr := randomHexID(3); rErr == nil {
			backupDir = backupDir + "-" + suffix
		}
	}
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return "", err
	}
	for _, f := range existing {
		if err := writeAtomic(filepath.Join(backupDir, f.name), f.data, f.perm); err != nil {
			return "", err
		}
	}
	return backupDir, nil
}

// loadOrCreateRoots loads or provisions the persistent Root CA pair.
func (m *Manager) loadOrCreateRoots() error {
	localCertPath := filepath.Join(m.certsDir, "local_ca.crt")
	localKeyPath := filepath.Join(m.certsDir, "local_ca.key")
	caCertPath := filepath.Join(m.certsDir, "ca.crt")
	caKeyPath := filepath.Join(m.certsDir, "ca.key")

	now := m.now().UTC()

	// 1. Load this node's own local Root CA keypair (prefer local_ca.*, fallback to ca.*).
	if certPEM, keyPEM, ok := readCertAndKeyPair(localCertPath, localKeyPath); ok {
		if cert, key, err := parseECDSACertAndKey(certPEM, keyPEM); err == nil && cert.IsCA && now.Before(cert.NotAfter.Add(-m.renewBefore)) {
			m.localCACert = cert
			m.localCAKey = key
			m.localCACertPEM = certPEM
		}
	}
	if m.localCACert == nil {
		if certPEM, keyPEM, ok := readCertAndKeyPair(caCertPath, caKeyPath); ok {
			if cert, key, err := parseECDSACertAndKey(certPEM, keyPEM); err == nil && cert.IsCA && now.Before(cert.NotAfter.Add(-m.renewBefore)) {
				m.localCACert = cert
				m.localCAKey = key
				m.localCACertPEM = certPEM
				// Mirror to local_ca.* so joining a mesh later preserves this node's standby root key.
				_ = writeAtomic(localKeyPath, keyPEM, 0o600)
				_ = writeAtomic(localCertPath, certPEM, 0o644)
			}
		}
	}

	// 2. If no valid local Root CA exists, generate a fresh v2 Mesh Root CA (MaxPathLen: 2).
	if m.localCACert == nil {
		cert, key, certBytes, keyBytes, err := m.generateV2RootCA(now)
		if err != nil {
			return err
		}
		if err := writeAtomic(localKeyPath, keyBytes, 0o600); err != nil {
			return fmt.Errorf("write local_ca.key: %w", err)
		}
		if err := writeAtomic(localCertPath, certBytes, 0o644); err != nil {
			return fmt.Errorf("write local_ca.crt: %w", err)
		}
		if err := writeAtomic(caKeyPath, keyBytes, 0o600); err != nil {
			return fmt.Errorf("write ca.key: %w", err)
		}
		if err := writeAtomic(caCertPath, certBytes, 0o644); err != nil {
			return fmt.Errorf("write ca.crt: %w", err)
		}
		m.localCACert = cert
		m.localCAKey = key
		m.localCACertPEM = certBytes
	}

	// 3. Load active Mesh Root CA from ca.crt (may be external CA1 if joined to a mesh).
	if rawRoot, err := os.ReadFile(caCertPath); err == nil {
		if rootCert, canonPEM, pErr := parseSingleCertPEM(rawRoot); pErr == nil && rootCert.IsCA {
			m.meshRootCert = rootCert
			m.meshRootPEM = canonPEM
		}
	}
	if m.meshRootCert == nil {
		m.meshRootCert = m.localCACert
		m.meshRootPEM = m.localCACertPEM
		if err := writeAtomic(caCertPath, m.meshRootPEM, 0o644); err != nil {
			return fmt.Errorf("write ca.crt: %w", err)
		}
	}

	m.legacyV1Root = IsLegacyV1Root(m.meshRootCert)
	return nil
}

func (m *Manager) generateV2RootCA(now time.Time) (*x509.Certificate, *ecdsa.PrivateKey, []byte, []byte, error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("generate Root CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	ski, err := ComputeSubjectKeyID(&privKey.PublicKey)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	meshID := m.meshID
	if meshID == "" {
		meshID, err = randomHexID(6)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		m.meshID = meshID
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("Go-Share Mesh Root CA (%s)", meshID),
			Organization: []string{"Go-Share Mesh PKI"},
		},
		NotBefore:                   now.Add(-ClockSkewBackdate),
		NotAfter:                    now.Add(m.caValidFor),
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  2,
		MaxPathLenZero:              false,
		SubjectKeyId:                ski,
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         m.permittedDNSDomains(),
		PermittedIPRanges:           m.permittedIPRanges(),
		SignatureAlgorithm:          x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("create v2 Root CA certificate: %w", err)
	}
	parsedCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("parse v2 Root CA certificate: %w", err)
	}

	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, nil, nil, nil, fmt.Errorf("marshal Root CA key: %w", err)
	}
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return parsedCert, privKey, certBytes, keyBytes, nil
}

func (m *Manager) loadOrCreateSubCA() error {
	if m.legacyV1Root {
		// Legacy v1 Root CA has MaxPathLenZero=true and cannot sign Sub-CAs;
		// preserve full backward compatibility by signing leaves directly until upgraded.
		return nil
	}

	now := m.now().UTC()
	subCertPath := filepath.Join(m.certsDir, "subca.crt")
	subKeyPath := filepath.Join(m.certsDir, "subca.key")
	crossPath := filepath.Join(m.certsDir, "crosscert.crt")

	var crossCert *x509.Certificate
	var crossPEM []byte
	if rawCross, err := os.ReadFile(crossPath); err == nil {
		if c, canon, pErr := parseSingleCertPEM(rawCross); pErr == nil && c.IsCA {
			crossCert = c
			crossPEM = canon
		}
	}

	if certPEM, keyPEM, ok := readCertAndKeyPair(subCertPath, subKeyPath); ok {
		if subCert, subKey, err := parseECDSACertAndKey(certPEM, keyPEM); err == nil && subCert.IsCA {
			if err := verifySubCAChain(subCert, crossCert, m.meshRootCert, now); err == nil {
				// Reuse existing valid Sub-CA (for enrolled nodes keep using even inside renewal window
				// until background renewal contacts CA1/CA2; for local founders renew if nearing expiry
				// or if Root CA already has overlay constraints while Sub-CA does not).
				subCANeedsOverlay := m.allowOverlay && !certLacksOverlayConstraints(m.meshRootCert, m.overlayDomains) && certLacksOverlayConstraints(subCert, m.overlayDomains)
				if !subCANeedsOverlay && (!m.canSelfRenewSubCALocked() || now.Before(subCert.NotAfter.Add(-m.subCARenewBefore))) {
					m.subCACert = subCert
					m.subCAKey = subKey
					m.subCAPEM = certPEM
					m.crossCert = crossCert
					m.crossCertPEM = crossPEM
					return nil
				}
			}
		}
	}

	if m.canSelfRenewSubCALocked() {
		return m.selfIssueSubCALocked(now)
	}

	// Enrolled node whose external Sub-CA is missing or expired: fall back safely to local v2 Root
	// until background renewal re-enrolls with CA1/CA2, rather than refusing to boot TLS.
	if m.localCACert != nil && m.localCAKey != nil && !IsLegacyV1Root(m.localCACert) {
		m.meshRootCert = m.localCACert
		m.meshRootPEM = m.localCACertPEM
		m.crossCert = nil
		m.crossCertPEM = nil
		_ = os.Remove(crossPath)
		_ = writeAtomic(filepath.Join(m.certsDir, "ca.crt"), m.meshRootPEM, 0o644)
		return m.selfIssueSubCALocked(now)
	}
	return nil
}

func (m *Manager) canSelfRenewSubCALocked() bool {
	if m.localCACert == nil || m.localCAKey == nil || m.meshRootCert == nil {
		return false
	}
	if IsLegacyV1Root(m.localCACert) {
		return false
	}
	return bytes.Equal(m.localCACert.Raw, m.meshRootCert.Raw)
}

func (m *Manager) canSignSubCALocked(now time.Time) bool {
	if m.localCACert == nil || m.localCAKey == nil {
		return false
	}
	if IsLegacyV1Root(m.localCACert) {
		return false
	}
	return now.After(m.localCACert.NotBefore) && now.Before(m.localCACert.NotAfter)
}

func (m *Manager) canSignCrossCertLocked(now time.Time) bool {
	if !m.canSignSubCALocked(now) {
		return false
	}
	return m.localCACert.MaxPathLen >= 2
}

func (m *Manager) selfIssueSubCALocked(now time.Time) error {
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate Sub-CA key: %w", err)
	}
	subCert, subPEM, err := m.signSubCAPublicKeyLocked(&privKey.PublicKey, m.nodeID, now, m.subCAValidFor)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("marshal Sub-CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := writeAtomic(filepath.Join(m.certsDir, "subca.key"), keyPEM, 0o600); err != nil {
		return fmt.Errorf("write subca.key: %w", err)
	}
	if err := writeAtomic(filepath.Join(m.certsDir, "subca.crt"), subPEM, 0o644); err != nil {
		return fmt.Errorf("write subca.crt: %w", err)
	}
	_ = os.Remove(filepath.Join(m.certsDir, "crosscert.crt"))

	m.subCACert = subCert
	m.subCAKey = privKey
	m.subCAPEM = subPEM
	m.crossCert = nil
	m.crossCertPEM = nil
	return nil
}

func (m *Manager) signSubCAPublicKeyLocked(pub *ecdsa.PublicKey, nodeID string, now time.Time, ttl time.Duration) (*x509.Certificate, []byte, error) {
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := ComputeSubjectKeyID(pub)
	if err != nil {
		return nil, nil, err
	}
	aki := m.localCACert.SubjectKeyId
	if len(aki) == 0 {
		aki, _ = ComputeSubjectKeyID(m.localCACert.PublicKey)
	}
	notAfter := now.Add(ttl)
	if notAfter.After(m.localCACert.NotAfter) {
		notAfter = m.localCACert.NotAfter
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("Go-Share Node Sub-CA (%s)", nodeID),
			Organization: []string{"Go-Share Mesh PKI"},
		},
		NotBefore:                   now.Add(-ClockSkewBackdate),
		NotAfter:                    notAfter,
		KeyUsage:                    x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		ExtKeyUsage:                 []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid:       true,
		IsCA:                        true,
		MaxPathLen:                  0,
		MaxPathLenZero:              true,
		SubjectKeyId:                ski,
		AuthorityKeyId:              append([]byte(nil), aki...),
		PermittedDNSDomainsCritical: true,
		PermittedDNSDomains:         m.permittedDNSDomains(),
		PermittedIPRanges:           m.permittedIPRanges(),
		SignatureAlgorithm:          x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.localCACert, pub, m.localCAKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create node Sub-CA certificate: %w", err)
	}
	parsed, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse node Sub-CA certificate: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	return parsed, certPEM, nil
}

func (m *Manager) signingCALocked() (*x509.Certificate, *ecdsa.PrivateKey) {
	if m.subCACert != nil && m.subCAKey != nil {
		return m.subCACert, m.subCAKey
	}
	return m.localCACert, m.localCAKey
}

func (m *Manager) expectedIntermediatesLocked() [][]byte {
	var chain [][]byte
	if m.subCACert != nil {
		chain = append(chain, m.subCACert.Raw)
		if m.crossCert != nil {
			chain = append(chain, m.crossCert.Raw)
		}
	}
	return chain
}

func (m *Manager) loadValidLeafLocked(wantHosts []string, wantIPs []netip.Addr, now time.Time) (*tls.Certificate, *x509.Certificate, bool) {
	leafCertPath := filepath.Join(m.certsDir, "server.crt")
	leafKeyPath := filepath.Join(m.certsDir, "server.key")

	certPEM, err1 := os.ReadFile(leafCertPath)
	keyPEM, err2 := os.ReadFile(leafKeyPath)
	if err1 != nil || err2 != nil {
		return nil, nil, false
	}

	tlsPair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil || len(tlsPair.Certificate) == 0 {
		return nil, nil, false
	}
	leaf, err := x509.ParseCertificate(tlsPair.Certificate[0])
	if err != nil {
		return nil, nil, false
	}
	tlsPair.Leaf = leaf

	// Ensure wire chain intermediates match active [SubCA (, CrossCert)] exactly.
	wantIntermediates := m.expectedIntermediatesLocked()
	if len(tlsPair.Certificate)-1 != len(wantIntermediates) {
		return nil, nil, false
	}
	for i, wantDER := range wantIntermediates {
		if !bytes.Equal(tlsPair.Certificate[i+1], wantDER) {
			return nil, nil, false
		}
	}

	// Verify signed by active signing CA (SubCA in v2, local Root in v1) and not nearing expiry.
	signingCA, _ := m.signingCALocked()
	if signingCA == nil {
		return nil, nil, false
	}
	if err := leaf.CheckSignatureFrom(signingCA); err != nil {
		return nil, nil, false
	}
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter.Add(-m.renewBefore)) {
		return nil, nil, false
	}

	roots := x509.NewCertPool()
	roots.AddCert(m.meshRootCert)
	intermediates := x509.NewCertPool()
	if m.subCACert != nil {
		intermediates.AddCert(m.subCACert)
	}
	if m.crossCert != nil {
		intermediates.AddCert(m.crossCert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: intermediates,
		CurrentTime:   now,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, nil, false
	}

	// Ensure all requested permitted SAN hostnames and IPs are present.
	if !sanMatches(leaf, wantHosts, wantIPs) {
		return nil, nil, false
	}
	return &tlsPair, leaf, true
}

func (m *Manager) issueLeafLocked(hosts []string, ips []netip.Addr, now time.Time) (*tls.Certificate, *x509.Certificate, error) {
	signingCA, signingKey := m.signingCALocked()
	if signingCA == nil || signingKey == nil {
		return nil, nil, errors.New("no signing CA keypair available to mint leaf certificate")
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}
	ski, err := ComputeSubjectKeyID(&privKey.PublicKey)
	if err != nil {
		return nil, nil, err
	}
	aki := signingCA.SubjectKeyId
	if len(aki) == 0 {
		aki, _ = ComputeSubjectKeyID(signingCA.PublicKey)
	}

	netIPs := make([]net.IP, 0, len(ips))
	for _, a := range ips {
		netIPs = append(netIPs, net.IP(a.AsSlice()))
	}

	// Choose a clean DNS CN (.local preferred, then overlay domain, fallback localhost — never a raw IP).
	cn := "localhost"
	for _, h := range hosts {
		if strings.HasSuffix(h, ".local") {
			cn = h
			break
		}
	}
	if cn == "localhost" {
		for _, h := range hosts {
			if h != "localhost" {
				cn = h
				break
			}
		}
	}

	notAfter := now.Add(m.leafValidFor)
	if notAfter.After(signingCA.NotAfter) {
		notAfter = signingCA.NotAfter
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Go-Share Local Appliance"},
		},
		NotBefore:             now.Add(-ClockSkewBackdate),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		SubjectKeyId:          ski,
		AuthorityKeyId:        append([]byte(nil), aki...),
		DNSNames:              hosts,
		IPAddresses:           netIPs,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, signingCA, &privKey.PublicKey, signingKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create server certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse server certificate: %w", err)
	}

	// Ordered wire chain: [Leaf, SubCA (, CrossCert)] — never send self-signed Root CA on wire.
	var certBuf bytes.Buffer
	certBuf.Write(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	if len(m.subCAPEM) > 0 {
		certBuf.Write(m.subCAPEM)
		if len(m.crossCertPEM) > 0 {
			certBuf.Write(m.crossCertPEM)
		}
	}
	certPEM := certBuf.Bytes()

	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return nil, nil, fmt.Errorf("marshal leaf key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := writeAtomic(filepath.Join(m.certsDir, "server.key"), keyPEM, 0o600); err != nil {
		return nil, nil, fmt.Errorf("write server.key: %w", err)
	}
	if err := writeAtomic(filepath.Join(m.certsDir, "server.crt"), certPEM, 0o644); err != nil {
		return nil, nil, fmt.Errorf("write server.crt: %w", err)
	}

	tlsPair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("load issued keypair: %w", err)
	}
	tlsPair.Leaf = leaf
	return &tlsPair, leaf, nil
}

func (m *Manager) updateInfoLocked(leaf *x509.Certificate) {
	sum256 := sha256.Sum256(m.meshRootCert.Raw)
	sum384 := sha512.Sum384(m.meshRootCert.Raw)
	fp256 := hex.EncodeToString(sum256[:])
	sanIPs := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		sanIPs = append(sanIPs, ip.String())
	}
	sort.Strings(sanIPs)
	sanHosts := append([]string(nil), leaf.DNSNames...)
	sort.Strings(sanHosts)

	hierarchyVer := 2
	if m.legacyV1Root {
		hierarchyVer = 1
	}

	info := CertInfo{
		CAFingerprintSHA256: fp256,
		CAFingerprintSHA384: hex.EncodeToString(sum384[:]),
		CAFingerprintShort:  FormatShortFingerprint(fp256),
		HierarchyVersion:    hierarchyVer,
		LegacyV1Root:        m.legacyV1Root,
		AllowCGNAT:          m.effectiveAllowCGNAT(),
		AllowOverlay:        m.allowOverlay,
		SANHostnames:        sanHosts,
		SANIPs:              sanIPs,
		PreferredGroups:     preferredGroupNames(m.profile),
		NotAfter:            leaf.NotAfter.UTC(),
	}
	if m.allowOverlay {
		info.OverlayDomains = OverlayPermittedDNSDomains(m.overlayDomains)
	}
	if m.subCACert != nil {
		info.SubCASubjectCN = m.subCACert.Subject.CommonName
		t := m.subCACert.NotAfter.UTC()
		info.SubCANotAfter = &t
	}
	if m.crossCert != nil {
		info.HasCrossCert = true
		t := m.crossCert.NotAfter.UTC()
		info.CrossCertNotAfter = &t
	}
	m.info = info
}

func verifySubCAChain(subCA, crossCert, meshRoot *x509.Certificate, now time.Time) error {
	if subCA == nil || meshRoot == nil {
		return errors.New("subCA and meshRoot are required")
	}
	if now.Before(subCA.NotBefore) || now.After(subCA.NotAfter) {
		return errors.New("Sub-CA certificate is outside its validity window")
	}
	if crossCert != nil {
		if now.Before(crossCert.NotBefore) || now.After(crossCert.NotAfter) {
			return errors.New("CrossCert is outside its validity window")
		}
		// Case A: Root rotation transition CrossCert(CA_next by old_CA) where SubCA is signed directly
		// by meshRoot (CA_next) and crossCert carries CA_next's public key for legacy old_CA clients.
		if publicKeysEqual(crossCert.PublicKey, meshRoot.PublicKey) && subCA.CheckSignatureFrom(meshRoot) == nil {
			return nil
		}
		// Case B: Standby CA2 failover chain: SubCA(signed by CA2) -> CrossCert(CA2 by CA1) -> CA1 (meshRoot).
		if err := subCA.CheckSignatureFrom(crossCert); err != nil {
			return fmt.Errorf("Sub-CA signature does not verify under CrossCert: %w", err)
		}
		if err := crossCert.CheckSignatureFrom(meshRoot); err != nil {
			return fmt.Errorf("CrossCert signature does not verify under Mesh Root CA: %w", err)
		}
		if meshRoot.MaxPathLen < 2 && !meshRoot.MaxPathLenZero && meshRoot.MaxPathLen != -1 {
			return fmt.Errorf("Mesh Root CA MaxPathLen=%d cannot authorize CrossCert -> Sub-CA chain", meshRoot.MaxPathLen)
		}
	} else {
		if err := subCA.CheckSignatureFrom(meshRoot); err != nil {
			return fmt.Errorf("Sub-CA signature does not verify under Mesh Root CA: %w", err)
		}
	}
	return nil
}

func filterHostnamesForCA(hosts []string, ca *x509.Certificate) []string {
	if ca == nil || len(ca.PermittedDNSDomains) == 0 {
		return hosts
	}
	out := make([]string, 0, len(hosts))
	for _, h := range hosts {
		if isHostPermittedByCA(ca, h) {
			out = append(out, h)
		}
	}
	if len(out) == 0 {
		out = []string{"localhost"}
	}
	return out
}

func filterIPsForCA(ips []netip.Addr, ca *x509.Certificate) []netip.Addr {
	if ca == nil || len(ca.PermittedIPRanges) == 0 {
		return ips
	}
	out := make([]netip.Addr, 0, len(ips))
	for _, a := range ips {
		if isIPPermittedByCA(ca, a) {
			out = append(out, a)
		}
	}
	return out
}

func readCertAndKeyPair(certPath, keyPath string) ([]byte, []byte, bool) {
	certPEM, err1 := os.ReadFile(certPath)
	keyPEM, err2 := os.ReadFile(keyPath)
	if err1 != nil || err2 != nil {
		return nil, nil, false
	}
	return certPEM, keyPEM, true
}

func normalizeHostnames(in []string) []string {
	seen := map[string]struct{}{"localhost": {}}
	out := []string{"localhost"}
	for _, h := range in {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" {
			continue
		}
		if _, ok := seen[h]; !ok {
			seen[h] = struct{}{}
			out = append(out, h)
		}
	}
	sort.Strings(out)
	return out
}

func normalizeIPs(in []netip.Addr) []netip.Addr {
	v4Loop := netip.MustParseAddr("127.0.0.1")
	v6Loop := netip.MustParseAddr("::1")
	seen := map[netip.Addr]struct{}{v4Loop: {}, v6Loop: {}}
	out := []netip.Addr{v4Loop, v6Loop}
	for _, a := range in {
		a = a.Unmap()
		if !a.IsValid() || a.IsUnspecified() {
			continue
		}
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Less(out[j]) })
	return out
}

func sanMatches(leaf *x509.Certificate, wantHosts []string, wantIPs []netip.Addr) bool {
	gotHosts := make(map[string]struct{}, len(leaf.DNSNames))
	for _, h := range leaf.DNSNames {
		lower := strings.ToLower(h)
		if !isValidRFC1035DNSName(lower) {
			return false
		}
		gotHosts[lower] = struct{}{}
	}
	if len(gotHosts) != len(wantHosts) {
		return false
	}
	for _, h := range wantHosts {
		if _, ok := gotHosts[h]; !ok {
			return false
		}
	}
	gotIPs := make(map[netip.Addr]struct{}, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		if a, ok := netip.AddrFromSlice(ip); ok {
			gotIPs[a.Unmap()] = struct{}{}
		}
	}
	if len(gotIPs) != len(wantIPs) {
		return false
	}
	for _, a := range wantIPs {
		if _, ok := gotIPs[a]; !ok {
			return false
		}
	}
	return true
}

func parseECDSACertAndKey(certPEM, keyPEM []byte) (*x509.Certificate, *ecdsa.PrivateKey, error) {
	cBlock, _ := pem.Decode(certPEM)
	if cBlock == nil {
		return nil, nil, errors.New("invalid certificate PEM")
	}
	cert, err := x509.ParseCertificate(cBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kBlock, _ := pem.Decode(keyPEM)
	if kBlock == nil {
		return nil, nil, errors.New("invalid private key PEM")
	}
	key, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, key, nil
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate serial number: %w", err)
	}
	if n.Sign() == 0 {
		n.SetInt64(1)
	}
	return n, nil
}

func writeAtomic(dstPath string, data []byte, perm os.FileMode) error {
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
