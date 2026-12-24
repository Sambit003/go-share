package tlsutil

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestV2ThreeTierHierarchyAndWireChain(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(ManagerOptions{
		CertsDir:  dir,
		NodeID:    "node-alpha-01",
		MeshID:    "mesh-alpha-99",
		Hostnames: []string{"localhost", "goshare-alpha.local", "BARE_OS_HOST", "sambit_avb_s14o.local", "evil.example.com"},
		IPs: []netip.Addr{
			netip.MustParseAddr("192.168.0.129"),
			netip.MustParseAddr("100.64.0.42"), // CGNAT excluded by default
			netip.MustParseAddr("8.8.8.8"),     // public IP must be filtered
		},
	})
	if err != nil {
		t.Fatalf("NewManager v2: %v", err)
	}

	info := mgr.Info()
	if info.HierarchyVersion != 2 || info.LegacyV1Root {
		t.Fatalf("expected v2 hierarchy, got ver=%d legacy=%v", info.HierarchyVersion, info.LegacyV1Root)
	}
	if info.CAFingerprintShort != FormatShortFingerprint(info.CAFingerprintSHA256) {
		t.Fatalf("short fingerprint mismatch: got %q", info.CAFingerprintShort)
	}
	if !strings.Contains(info.SubCASubjectCN, "node-alpha-01") {
		t.Fatalf("expected node ID in Sub-CA CN, got %q", info.SubCASubjectCN)
	}
	if !mgr.CanSignSubCA() || !mgr.CanSignCrossCert() {
		t.Fatal("fresh v2 founder must be able to sign both Sub-CAs and CrossCerts")
	}

	// Verify unsafe hostnames and public/CGNAT IPs were filtered out of leaf SANs so Name Constraints pass.
	for _, h := range info.SANHostnames {
		if h == "bare_os_host" || h == "sambit_avb_s14o.local" || h == "evil.example.com" {
			t.Fatalf("unpermitted or non-LDH hostname leaked into leaf SANs: %v", info.SANHostnames)
		}
	}
	for _, ip := range info.SANIPs {
		if ip == "8.8.8.8" || ip == "100.64.0.42" {
			t.Fatalf("unpermitted IP leaked into leaf SANs: %v", info.SANIPs)
		}
	}

	// Verify Root CA properties: MaxPathLen=2, 160-bit SKI, 48h clock-skew backdate.
	rootCert, _, err := parseSingleCertPEM(mgr.CACertPEM())
	if err != nil {
		t.Fatalf("parse root CA: %v", err)
	}
	if rootCert.MaxPathLen != 2 || rootCert.MaxPathLenZero {
		t.Fatalf("expected Root CA MaxPathLen=2, got MaxPathLen=%d MaxPathLenZero=%v", rootCert.MaxPathLen, rootCert.MaxPathLenZero)
	}
	if len(rootCert.SubjectKeyId) != 20 {
		t.Fatalf("expected 160-bit (20B) Root SKI, got %d bytes", len(rootCert.SubjectKeyId))
	}
	if time.Since(rootCert.NotBefore) < 47*time.Hour {
		t.Fatalf("expected 48h clock-skew backdate on Root NotBefore, got %v", rootCert.NotBefore)
	}

	// Verify Sub-CA properties: MaxPathLen=0, MaxPathLenZero=true, Critical LAN Name Constraints, KeyID-only AKI.
	subCert, _, err := parseSingleCertPEM(mgr.SubCACertPEM())
	if err != nil {
		t.Fatalf("parse Sub-CA: %v", err)
	}
	if !subCert.IsCA || !subCert.MaxPathLenZero || subCert.MaxPathLen != 0 {
		t.Fatalf("expected Sub-CA MaxPathLen=0/Zero=true, got IsCA=%v MaxPathLen=%d Zero=%v", subCert.IsCA, subCert.MaxPathLen, subCert.MaxPathLenZero)
	}
	if !subCert.PermittedDNSDomainsCritical {
		t.Fatal("Sub-CA Name Constraints must be marked critical")
	}
	if len(subCert.AuthorityKeyId) != 20 {
		t.Fatalf("expected KeyID-only 20B AKI on Sub-CA, got %d bytes", len(subCert.AuthorityKeyId))
	}

	// Verify live TLS handshake sends ordered [Leaf, SubCA] and does NOT send self-signed Root CA.
	srvURL := startTLSServer(t, mgr.TLSConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(mgr.CACertPEM())
	client := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := client.Get(srvURL)
	if err != nil {
		t.Fatalf("TLS handshake against v2 3-tier chain failed: %v", err)
	}
	_ = resp.Body.Close()
	if len(resp.TLS.PeerCertificates) != 2 {
		t.Fatalf("expected wire chain [Leaf, SubCA] (len=2, no self-signed root), got len=%d", len(resp.TLS.PeerCertificates))
	}
	if resp.TLS.PeerCertificates[0].IsCA || !resp.TLS.PeerCertificates[1].IsCA {
		t.Fatalf("unexpected wire chain order: [0].IsCA=%v [1].IsCA=%v", resp.TLS.PeerCertificates[0].IsCA, resp.TLS.PeerCertificates[1].IsCA)
	}
}

func TestCriticalLANNameConstraintsBlockInternetAndCGNATByDefault(t *testing.T) {
	dir := t.TempDir()
	mgr, err := NewManager(ManagerOptions{
		CertsDir:   dir,
		NodeID:     "stolen-laptop",
		AllowCGNAT: false,
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	rootCert, _, _ := parseSingleCertPEM(mgr.CACertPEM())
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(mgr.subCACert)

	mintRogueLeaf := func(dnsNames []string, ips []net.IP) *x509.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		serial, _ := randomSerial()
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "rogue.local"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              dnsNames,
			IPAddresses:           ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, mgr.subCACert, &k.PublicKey, mgr.subCAKey)
		if err != nil {
			t.Fatalf("mintRogueLeaf: %v", err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}

	// Must REJECT public domains, public IPs, and default-excluded CGNAT 100.64.0.1
	blockedCases := []struct {
		name string
		dns  []string
		ips  []net.IP
		host string
	}{
		{"public domain google.com", []string{"google.com"}, nil, "google.com"},
		{"public IP 8.8.8.8", nil, []net.IP{net.ParseIP("8.8.8.8")}, "8.8.8.8"},
		{"ISP CGNAT 100.64.0.1 excluded by default", nil, []net.IP{net.ParseIP("100.64.0.1")}, "100.64.0.1"},
	}
	for _, tc := range blockedCases {
		leaf := mintRogueLeaf(tc.dns, tc.ips)
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       tc.host,
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			t.Fatalf("SECURITY FAILURE: Name Constraints failed to block %s", tc.name)
		}
	}

	// Must ALLOW RFC 1918, loopback, link-local, ULA, .local, localhost
	allowedCases := []struct {
		dns  []string
		ips  []net.IP
		host string
	}{
		{[]string{"goshare.local"}, nil, "goshare.local"},
		{[]string{"localhost"}, nil, "localhost"},
		{nil, []net.IP{net.ParseIP("192.168.0.129")}, "192.168.0.129"},
		{nil, []net.IP{net.ParseIP("10.0.0.5")}, "10.0.0.5"},
		{nil, []net.IP{net.ParseIP("172.16.1.1")}, "172.16.1.1"},
		{nil, []net.IP{net.ParseIP("127.0.0.1")}, "127.0.0.1"},
		{nil, []net.IP{net.ParseIP("fd00::1")}, "fd00::1"},
	}
	for _, tc := range allowedCases {
		leaf := mintRogueLeaf(tc.dns, tc.ips)
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       tc.host,
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("expected LAN target %s to pass Name Constraints: %v", tc.host, err)
		}
	}

	// With AllowCGNAT: true, 100.64.0.1 MUST pass while 8.8.8.8 still fails.
	cgnatMgr, err := NewManager(ManagerOptions{
		CertsDir:   t.TempDir(),
		NodeID:     "tailscale-node",
		AllowCGNAT: true,
		IPs:        []netip.Addr{netip.MustParseAddr("100.64.0.1")},
	})
	if err != nil {
		t.Fatalf("NewManager AllowCGNAT: %v", err)
	}
	foundCGNAT := false
	for _, ip := range cgnatMgr.Info().SANIPs {
		if ip == "100.64.0.1" {
			foundCGNAT = true
		}
	}
	if !foundCGNAT {
		t.Fatalf("expected 100.64.0.1 in SANIPs when AllowCGNAT=true, got %v", cgnatMgr.Info().SANIPs)
	}
}

func TestZeroTrustCSRSigningDiscardsAttackerExtensions(t *testing.T) {
	caMgr, err := NewManager(ManagerOptions{
		CertsDir: t.TempDir(),
		NodeID:   "founder-a",
		MeshID:   "mesh-01",
	})
	if err != nil {
		t.Fatalf("NewManager founder: %v", err)
	}

	// 1. Adversarial CSR trying to inject google.com SAN, BasicConstraints MaxPathLen=5, and bogus CN
	attackerKey, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	bcVal, _ := asn1.Marshal(struct {
		IsCA       bool `asn1:"optional"`
		MaxPathLen int  `asn1:"optional,default:-1"`
	}{IsCA: true, MaxPathLen: 5})
	maliciousCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:     pkix.Name{CommonName: "Global Trust Root CA"},
		DNSNames:    []string{"google.com", "bank.example.com"},
		IPAddresses: []net.IP{net.ParseIP("8.8.8.8")},
		ExtraExtensions: []pkix.Extension{{
			Id:       asn1.ObjectIdentifier{2, 5, 29, 19},
			Critical: true,
			Value:    bcVal,
		}},
	}, attackerKey)
	if err != nil {
		t.Fatalf("CreateCertificateRequest: %v", err)
	}

	subPEM, subCert, err := caMgr.SignNodeSubCACSR(maliciousCSR, "peer-node-b", 365*24*time.Hour)
	if err != nil {
		t.Fatalf("SignNodeSubCACSR: %v", err)
	}
	if len(subPEM) == 0 {
		t.Fatal("empty Sub-CA PEM")
	}
	if subCert.Subject.CommonName != "Go-Share Node Sub-CA (peer-node-b)" {
		t.Fatalf("CSR Subject was not overwritten: got %q", subCert.Subject.CommonName)
	}
	if len(subCert.DNSNames) != 0 || len(subCert.IPAddresses) != 0 {
		t.Fatalf("CSR SANs leaked into signed Sub-CA: dns=%v ips=%v", subCert.DNSNames, subCert.IPAddresses)
	}
	if !subCert.MaxPathLenZero || subCert.MaxPathLen != 0 {
		t.Fatalf("CSR MaxPathLen injection succeeded! got MaxPathLen=%d Zero=%v", subCert.MaxPathLen, subCert.MaxPathLenZero)
	}
	if !subCert.PermittedDNSDomainsCritical {
		t.Fatal("signed Sub-CA missing critical LAN Name Constraints")
	}
	// TTL must be clamped to MaxSubCAValidFor (30 days)
	if subCert.NotAfter.Sub(time.Now()) > MaxSubCAValidFor+time.Minute {
		t.Fatalf("Sub-CA TTL was not clamped to 30d: NotAfter=%v", subCert.NotAfter)
	}

	// 2. Corrupted PoP signature MUST be rejected
	corrupted := append([]byte(nil), maliciousCSR...)
	corrupted[len(corrupted)-1] ^= 0xff
	if _, _, err := caMgr.SignNodeSubCACSR(corrupted, "peer-node-b", DefaultSubCAValidFor); err == nil {
		t.Fatal("expected corrupted CSR PoP signature to be rejected")
	}

	// 3. Non-ECDSA (RSA) key MUST be rejected
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaCSR, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "rsa-peer"},
	}, rsaKey)
	if _, _, err := caMgr.SignNodeSubCACSR(rsaCSR, "rsa-peer", DefaultSubCAValidFor); err == nil {
		t.Fatal("expected non-ECDSA CSR key to be rejected")
	}
}

func TestFourCertDualCAFailoverCrossCertChain(t *testing.T) {
	// Node A = Founder CA1
	mgrA, err := NewManager(ManagerOptions{CertsDir: t.TempDir(), NodeID: "node-a", MeshID: "mesh-a"})
	if err != nil {
		t.Fatalf("mgrA: %v", err)
	}
	// Node B = Standby CA2
	mgrB, err := NewManager(ManagerOptions{CertsDir: t.TempDir(), NodeID: "node-b", MeshID: "mesh-b"})
	if err != nil {
		t.Fatalf("mgrB: %v", err)
	}
	// Node C = New joiner enrolling via Standby B while Founder A is offline
	mgrC, err := NewManager(ManagerOptions{CertsDir: t.TempDir(), NodeID: "node-c", MeshID: "mesh-c"})
	if err != nil {
		t.Fatalf("mgrC: %v", err)
	}

	// Step 1: While A and B are online, A issues 90-day CrossCert(CA2 by CA1, MaxPathLen: 1) for B.
	proofCSRB, err := mgrB.GenerateLocalRootProofCSR()
	if err != nil {
		t.Fatalf("GenerateLocalRootProofCSR: %v", err)
	}
	crossCertPEM, crossCert, err := mgrA.SignStandbyCrossCert(mgrB.LocalRootCAPEM(), proofCSRB, DefaultCrossCertValidFor)
	if err != nil {
		t.Fatalf("SignStandbyCrossCert: %v", err)
	}
	if crossCert.MaxPathLen != 1 || !crossCert.PermittedDNSDomainsCritical {
		t.Fatalf("unexpected CrossCert constraints: MaxPathLen=%d Critical=%v", crossCert.MaxPathLen, crossCert.PermittedDNSDomainsCritical)
	}

	// Step 2: Founder A goes offline. Node C sends CSR to Standby B (CA2). B signs SubCA_C.
	csrC, keyC, err := mgrC.GenerateSubCACSR()
	if err != nil {
		t.Fatalf("GenerateSubCACSR: %v", err)
	}
	subCAPEMC, _, err := mgrB.SignNodeSubCACSR(csrC, "node-c", DefaultSubCAValidFor)
	if err != nil {
		t.Fatalf("Standby B SignNodeSubCACSR: %v", err)
	}

	// Step 3: Node C installs MeshRoot=CA1, SubCA_C (signed by CA2), and CrossCert(CA2 by CA1).
	if err := mgrC.InstallMeshCredentials(mgrA.CACertPEM(), subCAPEMC, crossCertPEM, keyC); err != nil {
		t.Fatalf("Node C InstallMeshCredentials: %v", err)
	}
	if !mgrC.Info().HasCrossCert {
		t.Fatal("expected Node C CertInfo.HasCrossCert=true")
	}

	// Step 4: Phone client trusting ONLY CA1 connects to Node C over real TLS 1.3 HTTPS!
	srvURL := startTLSServer(t, mgrC.TLSConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "failover-green")
	}))
	phonePool := x509.NewCertPool()
	if !phonePool.AppendCertsFromPEM(mgrA.CACertPEM()) {
		t.Fatal("load CA1 into phone pool")
	}
	phoneClient := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: phonePool, MinVersion: tls.VersionTLS13},
		},
	}
	resp, err := phoneClient.Get(srvURL)
	if err != nil {
		t.Fatalf("Phone trusting ONLY CA1 failed to verify failover Node C: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if string(body) != "failover-green" {
		t.Fatalf("unexpected body: %q", body)
	}
	// Wire chain must be [Leaf_C, SubCA_C, CrossCert] (3 certs, NO self-signed root).
	if len(resp.TLS.PeerCertificates) != 3 {
		t.Fatalf("expected 3 wire certs [Leaf, SubCA, CrossCert], got %d", len(resp.TLS.PeerCertificates))
	}

	// Step 5: Verify BuildMobileConfig REJECTS a non-self-signed Sub-CA.
	if _, err := BuildMobileConfig("Node-C", mgrC.SubCACertPEM(), nil); err == nil {
		t.Fatal("BuildMobileConfig must reject non-self-signed Sub-CA certificates")
	}
}

func TestLegacyV1RootBackwardCompatibilityAndUpgrade(t *testing.T) {
	dir := t.TempDir()
	// Create a legacy v1 Root CA (MaxPathLenZero=true, old CN) on disk before opening Manager.
	priv, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	serial, _ := randomSerial()
	now := time.Now().UTC()
	v1Tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Go-Share Local Network Root CA"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(5 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
	}
	der, _ := x509.CreateCertificate(rand.Reader, v1Tmpl, v1Tmpl, &priv.PublicKey, priv)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, _ := x509.MarshalECPrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	_ = writeAtomic(dir+"/ca.crt", certPEM, 0o644)
	_ = writeAtomic(dir+"/ca.key", keyPEM, 0o600)

	mgr, err := NewManager(ManagerOptions{CertsDir: dir, Hostnames: []string{"localhost"}})
	if err != nil {
		t.Fatalf("NewManager on legacy v1 store: %v", err)
	}
	if !mgr.Info().LegacyV1Root || mgr.Info().HierarchyVersion != 1 {
		t.Fatalf("expected LegacyV1Root=true HierarchyVersion=1, got %+v", mgr.Info())
	}
	if mgr.CanSignSubCA() {
		t.Fatal("legacy v1 root with MaxPathLenZero=true must report CanSignSubCA()=false")
	}

	// Verify legacy v1 node still serves valid HTTPS!
	srvURL := startTLSServer(t, mgr.TLSConfig(), http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(mgr.CACertPEM())
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}}
	resp, err := client.Get(srvURL)
	if err != nil {
		t.Fatalf("legacy v1 HTTPS failed: %v", err)
	}
	_ = resp.Body.Close()

	// Joining a v2 founder seamlessly upgrades the legacy node in-place!
	v2Founder, err := NewManager(ManagerOptions{CertsDir: t.TempDir(), NodeID: "v2-founder"})
	if err != nil {
		t.Fatalf("v2Founder: %v", err)
	}
	csr, subKey, err := mgr.GenerateSubCACSR()
	if err != nil {
		t.Fatalf("GenerateSubCACSR: %v", err)
	}
	subPEM, _, err := v2Founder.SignNodeSubCACSR(csr, "upgraded-v1-node", DefaultSubCAValidFor)
	if err != nil {
		t.Fatalf("SignNodeSubCACSR: %v", err)
	}
	if err := mgr.InstallMeshCredentials(v2Founder.CACertPEM(), subPEM, nil, subKey); err != nil {
		t.Fatalf("InstallMeshCredentials upgrade: %v", err)
	}
	if mgr.Info().LegacyV1Root || mgr.Info().HierarchyVersion != 2 {
		t.Fatalf("expected upgraded v2 hierarchy after InstallMeshCredentials, got %+v", mgr.Info())
	}
}

func TestFormatShortFingerprint(t *testing.T) {
	got := FormatShortFingerprint("6f304503d74d40196a774244abcdef0123456789abcdef01234567899a1c8e2b")
	want := "6F30 4503 … 9A1C 8E2B"
	if got != want {
		t.Fatalf("FormatShortFingerprint: got %q, want %q", got, want)
	}
}

func TestOverlayPermittedDNSDomainsAndValidation(t *testing.T) {
	// Pure-LAN MUST remain strictly ["local", "localhost"] (Invariant #3)
	lanDomains := LANPermittedDNSDomains()
	if len(lanDomains) != 2 || lanDomains[0] != "local" || lanDomains[1] != "localhost" {
		t.Fatalf("LANPermittedDNSDomains changed unexpectedly: %v", lanDomains)
	}
	if IsPermittedLANDNS("studio.tailnet.ts.net") || IsPermittedLANDNS("nas.internal") {
		t.Fatal("IsPermittedLANDNS must reject .ts.net and .internal under --wan=off")
	}

	// Overlay default includes local, localhost, internal, ts.net and filters out arbitrary public domains
	overlayDomains := OverlayPermittedDNSDomains([]string{
		".home.arpa.",
		"office.lan",
		"example.com",
		"evil.com",
		"com",
		"net",
		"google.com",
		"bad_label.internal",
		"*.internal",
		"ts.net", // duplicate
	})
	wantSet := map[string]bool{
		"local":      true,
		"localhost":  true,
		"internal":   true,
		"ts.net":     true,
		"home.arpa":  true,
		"office.lan": true,
	}
	if len(overlayDomains) != len(wantSet) {
		t.Fatalf("unexpected OverlayPermittedDNSDomains: got %v", overlayDomains)
	}
	for _, d := range overlayDomains {
		if !wantSet[d] {
			t.Fatalf("unexpected domain %q in OverlayPermittedDNSDomains: %v", d, overlayDomains)
		}
	}

	// Positive overlay DNS checks
	for _, host := range []string{
		"localhost",
		"goshare.local",
		"studio.internal",
		"node.tail1234.ts.net",
		"nas.home.arpa",
		"box.office.lan",
	} {
		if !IsPermittedOverlayDNS(host, []string{"home.arpa", "office.lan"}) {
			t.Fatalf("expected IsPermittedOverlayDNS(%q) = true", host)
		}
	}

	// Negative checks: arbitrary public domains MUST ALWAYS be rejected even if passed in extra!
	for _, blocked := range []string{
		"example.com",
		"sub.example.com",
		"evil.com",
		"google.com",
		"not-ts.net",
		"bad_host.ts.net",
		"",
	} {
		if IsPermittedOverlayDNS(blocked, []string{"example.com", "evil.com", "google.com"}) {
			t.Fatalf("SECURITY FAILURE: IsPermittedOverlayDNS allowed %q", blocked)
		}
	}
}

func TestOverlayPKINameConstraintsAndRootRotationDetection(t *testing.T) {
	// 1. Fresh --wan=overlay manager embeds CGNAT + .internal/.ts.net Name Constraints
	// and permits overlay SANs while rejecting public domains & public IPs.
	overlayDir := t.TempDir()
	overlayMgr, err := NewManager(ManagerOptions{
		CertsDir:       overlayDir,
		NodeID:         "overlay-node-01",
		AllowOverlay:   true,
		OverlayDomains: []string{"home.arpa", "evil.com"},
		Hostnames: []string{
			"localhost",
			"studio.local",
			"studio.tail1234.ts.net",
			"vault.internal",
			"nas.home.arpa",
			"example.com",
			"evil.com",
		},
		IPs: []netip.Addr{
			netip.MustParseAddr("192.168.1.42"),
			netip.MustParseAddr("100.64.0.10"),
			netip.MustParseAddr("fd7a:115c:a1e0::1"),
			netip.MustParseAddr("203.0.113.5"),
		},
	})
	if err != nil {
		t.Fatalf("NewManager overlay: %v", err)
	}
	if overlayMgr.NeedsOverlayRootRotation() {
		t.Fatal("fresh overlay Manager should report NeedsOverlayRootRotation() == false")
	}

	info := overlayMgr.Info()
	if !info.AllowOverlay || !info.AllowCGNAT {
		t.Fatalf("expected AllowOverlay=true & AllowCGNAT=true in CertInfo, got %+v", info)
	}

	hasHost := func(list []string, target string) bool {
		for _, v := range list {
			if v == target {
				return true
			}
		}
		return false
	}
	for _, wantHost := range []string{"localhost", "studio.local", "studio.tail1234.ts.net", "vault.internal", "nas.home.arpa"} {
		if !hasHost(info.SANHostnames, wantHost) {
			t.Fatalf("missing expected overlay SAN hostname %q in %v", wantHost, info.SANHostnames)
		}
	}
	for _, badHost := range []string{"example.com", "evil.com"} {
		if hasHost(info.SANHostnames, badHost) {
			t.Fatalf("SECURITY FAILURE: public domain %q leaked into overlay leaf SANs: %v", badHost, info.SANHostnames)
		}
	}
	for _, wantIP := range []string{"192.168.1.42", "100.64.0.10", "fd7a:115c:a1e0::1"} {
		if !hasHost(info.SANIPs, wantIP) {
			t.Fatalf("missing expected overlay SAN IP %q in %v", wantIP, info.SANIPs)
		}
	}
	if hasHost(info.SANIPs, "203.0.113.5") {
		t.Fatalf("SECURITY FAILURE: public IP 203.0.113.5 leaked into overlay leaf SANs: %v", info.SANIPs)
	}

	// Cryptographically verify X.509 Name Constraints allow .ts.net/.internal/CGNAT and reject evil.com/203.0.113.5
	rootCert, _, _ := parseSingleCertPEM(overlayMgr.CACertPEM())
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	intermediates := x509.NewCertPool()
	intermediates.AddCert(overlayMgr.subCACert)

	mintLeaf := func(dns []string, ips []net.IP) *x509.Certificate {
		k, _ := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		serial, _ := randomSerial()
		tmpl := &x509.Certificate{
			SerialNumber:          serial,
			Subject:               pkix.Name{CommonName: "overlay.internal"},
			NotBefore:             time.Now().Add(-time.Hour),
			NotAfter:              time.Now().Add(24 * time.Hour),
			KeyUsage:              x509.KeyUsageDigitalSignature,
			ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			BasicConstraintsValid: true,
			DNSNames:              dns,
			IPAddresses:           ips,
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, overlayMgr.subCACert, &k.PublicKey, overlayMgr.subCAKey)
		if err != nil {
			t.Fatalf("mintLeaf: %v", err)
		}
		c, _ := x509.ParseCertificate(der)
		return c
	}

	for _, tc := range []struct {
		dns  []string
		ips  []net.IP
		host string
	}{
		{[]string{"studio.tail1234.ts.net"}, nil, "studio.tail1234.ts.net"},
		{[]string{"vault.internal"}, nil, "vault.internal"},
		{[]string{"nas.home.arpa"}, nil, "nas.home.arpa"},
		{nil, []net.IP{net.ParseIP("100.64.0.10")}, "100.64.0.10"},
		{nil, []net.IP{net.ParseIP("fd7a:115c:a1e0::1")}, "fd7a:115c:a1e0::1"},
	} {
		leaf := mintLeaf(tc.dns, tc.ips)
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       tc.host,
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err != nil {
			t.Fatalf("expected overlay target %s to pass Name Constraints: %v", tc.host, err)
		}
	}

	for _, tc := range []struct {
		dns  []string
		ips  []net.IP
		host string
	}{
		{[]string{"example.com"}, nil, "example.com"},
		{[]string{"evil.com"}, nil, "evil.com"},
		{nil, []net.IP{net.ParseIP("203.0.113.5")}, "203.0.113.5"},
	} {
		leaf := mintLeaf(tc.dns, tc.ips)
		if _, err := leaf.Verify(x509.VerifyOptions{
			DNSName:       tc.host,
			Roots:         roots,
			Intermediates: intermediates,
			KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}); err == nil {
			t.Fatalf("SECURITY FAILURE: overlay Name Constraints failed to block %s", tc.host)
		}
	}

	// 2. Existing pure-LAN Root CA migrated to --wan=overlay MUST be detected by NeedsOverlayRootRotation()
	// and cleanly migrated via RotateRootCA with automatic cert backup!
	migrateDir := t.TempDir()
	lanMgr, err := NewManager(ManagerOptions{
		CertsDir:  migrateDir,
		NodeID:    "migrate-node",
		Hostnames: []string{"localhost", "box.local"},
		IPs:       []netip.Addr{netip.MustParseAddr("192.168.1.20")},
	})
	if err != nil {
		t.Fatalf("NewManager pure-LAN: %v", err)
	}
	if !lanMgr.NeedsOverlayRootRotation() {
		t.Fatal("pure-LAN Root CA must report NeedsOverlayRootRotation() == true")
	}

	// Re-open existing pure-LAN directory with AllowOverlay: true -> must detect rotation needed
	reopened, err := NewManager(ManagerOptions{
		CertsDir:     migrateDir,
		NodeID:       "migrate-node",
		AllowOverlay: true,
		Hostnames:    []string{"localhost", "box.local", "box.tail1234.ts.net", "box.internal"},
		IPs:          []netip.Addr{netip.MustParseAddr("192.168.1.20"), netip.MustParseAddr("100.88.1.5")},
	})
	if err != nil {
		t.Fatalf("reopen pure-LAN dir with AllowOverlay: %v", err)
	}
	if !reopened.NeedsOverlayRootRotation() {
		t.Fatal("existing pure-LAN Root CA opened with AllowOverlay=true must report NeedsOverlayRootRotation() == true")
	}

	// Rotate Root CA -> backs up prior certs, embeds overlay constraints, reissues leaf with overlay SANs!
	rotRes, err := reopened.RotateRootCA("", DefaultCrossCertValidFor)
	if err != nil {
		t.Fatalf("RotateRootCA overlay migration: %v", err)
	}
	if rotRes.BackupDir == "" {
		t.Fatal("expected RotateRootCA to back up prior certs and populate BackupDir")
	}
	if _, err := os.Stat(filepath.Join(rotRes.BackupDir, "ca.crt")); err != nil {
		t.Fatalf("expected ca.crt in backup dir %s: %v", rotRes.BackupDir, err)
	}
	if fi, err := os.Stat(filepath.Join(rotRes.BackupDir, "ca.key")); err != nil {
		t.Fatalf("expected ca.key in backup dir %s: %v", rotRes.BackupDir, err)
	} else if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 perm on backed-up ca.key, got %04o", fi.Mode().Perm())
	}
	if reopened.NeedsOverlayRootRotation() {
		t.Fatal("after RotateRootCA with AllowOverlay=true, NeedsOverlayRootRotation() must be false")
	}
	postInfo := reopened.Info()
	if !hasHost(postInfo.SANHostnames, "box.tail1234.ts.net") || !hasHost(postInfo.SANHostnames, "box.internal") {
		t.Fatalf("expected overlay hostnames in SANs after rotation, got %v", postInfo.SANHostnames)
	}
	if !hasHost(postInfo.SANIPs, "100.88.1.5") {
		t.Fatalf("expected CGNAT IP 100.88.1.5 in SANs after rotation, got %v", postInfo.SANIPs)
	}

	// 3. Legacy AllowCGNAT-only Root CA (has 100.64.0.0/10 but lacks .ts.net/.internal) MUST also trigger rotation
	cgnatOnlyDir := t.TempDir()
	cgnatOnlyMgr, err := NewManager(ManagerOptions{
		CertsDir:   cgnatOnlyDir,
		NodeID:     "cgnat-only",
		AllowCGNAT: true,
	})
	if err != nil {
		t.Fatalf("NewManager cgnatOnly: %v", err)
	}
	if !cgnatOnlyMgr.NeedsOverlayRootRotation() {
		t.Fatal("CGNAT-only Root CA lacking .ts.net/.internal DNS constraints must report NeedsOverlayRootRotation() == true")
	}
}
