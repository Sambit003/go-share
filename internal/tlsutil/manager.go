package tlsutil

import (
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
	ModeAuto   Mode = "auto"   // Managed ECDSA P-384 local Root CA + dynamic LAN SAN leaf cert
	ModeCustom Mode = "custom" // Operator-provided TLS_CERT_FILE / TLS_KEY_FILE
)

const (
	defaultCAValidFor   = 10 * 365 * 24 * time.Hour
	defaultLeafValidFor = 365 * 24 * time.Hour // <= 398 days for Apple/Chrome compliance
	defaultRenewBefore  = 30 * 24 * time.Hour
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

// ManagerOptions configures automatic local Root CA, LAN SAN leaf cert issuance, and PQC TLS preferences.
type ManagerOptions struct {
	CertsDir     string                 // e.g. <DATA_DIR>/certs
	Hostnames    []string               // e.g. ["localhost", "goshare.local"]
	IPs          []netip.Addr           // Discovered LAN IPs + loopback
	PQCProfile   crypto.SecurityProfile // hybrid (default) | cnsa2 (strict TLS 1.3 + SecP384r1MLKEM1024)
	CAValidFor   time.Duration          // default 10 years
	LeafValidFor time.Duration          // default 365 days
	RenewBefore  time.Duration          // default 30 days
	Now          func() time.Time       // optional clock override for tests
}

// CertInfo exposes non-sensitive certificate and PQC TLS policy metadata.
type CertInfo struct {
	CAFingerprintSHA256 string    `json:"ca_fingerprint_sha256"`
	CAFingerprintSHA384 string    `json:"ca_fingerprint_sha384"`
	SANHostnames        []string  `json:"san_hostnames"`
	SANIPs              []string  `json:"san_ips"`
	PreferredGroups     []string  `json:"preferred_groups"`
	NotAfter            time.Time `json:"not_after"`
}

// Manager manages persistent local Root CA, dynamic LAN SAN leaf certificates,
// and atomic hot-reloadable hybrid PQC TLS 1.3 configuration.
type Manager struct {
	mu           sync.Mutex
	certsDir     string
	profile      crypto.SecurityProfile
	caValidFor   time.Duration
	leafValidFor time.Duration
	renewBefore  time.Duration
	now          func() time.Time

	caCert    *x509.Certificate
	caKey     *ecdsa.PrivateKey
	caCertPEM []byte

	leafCert atomic.Pointer[tls.Certificate]
	info     CertInfo
}

// NewManager initializes the persistent local Root CA and ensures a valid LAN SAN leaf certificate.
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
		caValid = defaultCAValidFor
	}
	leafValid := opts.LeafValidFor
	if leafValid <= 0 {
		leafValid = defaultLeafValidFor
	}
	renewBefore := opts.RenewBefore
	if renewBefore <= 0 {
		renewBefore = defaultRenewBefore
	}
	clock := opts.Now
	if clock == nil {
		clock = time.Now
	}

	m := &Manager{
		certsDir:     absDir,
		profile:      profile,
		caValidFor:   caValid,
		leafValidFor: leafValid,
		renewBefore:  renewBefore,
		now:          clock,
	}

	if err := m.loadOrCreateCA(); err != nil {
		return nil, err
	}
	if _, err := m.RefreshSANs(opts.Hostnames, opts.IPs); err != nil {
		return nil, err
	}
	return m, nil
}

// TLSConfig returns a hardened *tls.Config configured with hybrid ML-KEM key exchange
// and atomic GetCertificate hot-reload for zero-downtime SAN rotation.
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
// requested hostnames and IPs and is not nearing expiry. If not, it atomically
// issues a new leaf cert signed by the local Root CA and hot-swaps it.
func (m *Manager) RefreshSANs(hostnames []string, ips []netip.Addr) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	normHosts := normalizeHostnames(hostnames)
	normIPs := normalizeIPs(ips)
	now := m.now().UTC()

	// Try reusing in-memory or on-disk leaf cert if it satisfies SANs, CA chain, and renewal window.
	if existing, x509Leaf, ok := m.loadValidLeafLocked(normHosts, normIPs, now); ok {
		m.leafCert.Store(existing)
		m.updateInfoLocked(x509Leaf)
		return false, nil
	}

	tlsCert, x509Leaf, err := m.issueLeafLocked(normHosts, normIPs, now)
	if err != nil {
		return false, err
	}
	m.leafCert.Store(tlsCert)
	m.updateInfoLocked(x509Leaf)
	return true, nil
}

// CACertPEM returns a copy of the public Root CA PEM bytes safe for GET /ca.crt distribution.
func (m *Manager) CACertPEM() []byte {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]byte(nil), m.caCertPEM...)
}

// Info returns non-sensitive certificate and TLS policy metadata.
func (m *Manager) Info() CertInfo {
	m.mu.Lock()
	defer m.mu.Unlock()
	cp := m.info
	cp.SANHostnames = append([]string(nil), m.info.SANHostnames...)
	cp.SANIPs = append([]string(nil), m.info.SANIPs...)
	cp.PreferredGroups = append([]string(nil), m.info.PreferredGroups...)
	return cp
}

func (m *Manager) loadOrCreateCA() error {
	caCertPath := filepath.Join(m.certsDir, "ca.crt")
	caKeyPath := filepath.Join(m.certsDir, "ca.key")

	certPEM, certErr := os.ReadFile(caCertPath)
	keyPEM, keyErr := os.ReadFile(caKeyPath)
	if certErr == nil && keyErr == nil {
		cert, key, err := parseECDSACertAndKey(certPEM, keyPEM)
		if err == nil && cert.IsCA && m.now().UTC().Before(cert.NotAfter.Add(-m.renewBefore)) {
			m.caCert = cert
			m.caKey = key
			m.caCertPEM = certPEM
			return nil
		}
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return fmt.Errorf("generate CA key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return err
	}
	now := m.now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Go-Share Local Network Root CA",
			Organization: []string{"Go-Share Local Appliance"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(m.caValidFor),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return fmt.Errorf("create Root CA certificate: %w", err)
	}
	parsedCert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("parse Root CA certificate: %w", err)
	}

	certBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(privKey)
	if err != nil {
		return fmt.Errorf("marshal CA key: %w", err)
	}
	keyBytes := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := writeAtomic(caKeyPath, keyBytes, 0o600); err != nil {
		return fmt.Errorf("write ca.key: %w", err)
	}
	if err := writeAtomic(caCertPath, certBytes, 0o644); err != nil {
		return fmt.Errorf("write ca.crt: %w", err)
	}

	m.caCert = parsedCert
	m.caKey = privKey
	m.caCertPEM = certBytes
	return nil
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

	// Verify signed by active Root CA and not nearing expiry
	if now.Before(leaf.NotBefore) || !now.Before(leaf.NotAfter.Add(-m.renewBefore)) {
		return nil, nil, false
	}
	pool := x509.NewCertPool()
	pool.AddCert(m.caCert)
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:       pool,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}); err != nil {
		return nil, nil, false
	}

	// Ensure all requested SAN hostnames and IPs are present
	if !sanMatches(leaf, wantHosts, wantIPs) {
		return nil, nil, false
	}
	return &tlsPair, leaf, true
}

func (m *Manager) issueLeafLocked(hosts []string, ips []netip.Addr, now time.Time) (*tls.Certificate, *x509.Certificate, error) {
	privKey, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("generate leaf key: %w", err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, nil, err
	}

	netIPs := make([]net.IP, 0, len(ips))
	for _, a := range ips {
		netIPs = append(netIPs, net.IP(a.AsSlice()))
	}

	cn := "localhost"
	if len(hosts) > 0 {
		cn = hosts[0]
	}

	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"Go-Share Local Appliance"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(m.leafValidFor),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              hosts,
		IPAddresses:           netIPs,
		SignatureAlgorithm:    x509.ECDSAWithSHA384,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, m.caCert, &privKey.PublicKey, m.caKey)
	if err != nil {
		return nil, nil, fmt.Errorf("create server certificate: %w", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, fmt.Errorf("parse server certificate: %w", err)
	}

	// Bundle leaf + CA cert chain in server.crt so clients receive full chain during TLS handshake.
	certPEM := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), m.caCertPEM...)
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
	sum256 := sha256.Sum256(m.caCert.Raw)
	sum384 := sha512.Sum384(m.caCert.Raw)
	sanIPs := make([]string, 0, len(leaf.IPAddresses))
	for _, ip := range leaf.IPAddresses {
		sanIPs = append(sanIPs, ip.String())
	}
	sort.Strings(sanIPs)
	sanHosts := append([]string(nil), leaf.DNSNames...)
	sort.Strings(sanHosts)

	m.info = CertInfo{
		CAFingerprintSHA256: hex.EncodeToString(sum256[:]),
		CAFingerprintSHA384: hex.EncodeToString(sum384[:]),
		SANHostnames:        sanHosts,
		SANIPs:              sanIPs,
		PreferredGroups:     preferredGroupNames(m.profile),
		NotAfter:            leaf.NotAfter.UTC(),
	}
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
		gotHosts[strings.ToLower(h)] = struct{}{}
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
	tmpPath := dstPath + ".tmp"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, perm)
	if err != nil {
		return err
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpPath)
		}
	}()
	if _, err := f.Write(data); err != nil {
		return err
	}
	if err := f.Sync(); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	_ = os.Remove(dstPath)
	if err := os.Rename(tmpPath, dstPath); err != nil {
		return err
	}
	cleanup = false
	return nil
}
