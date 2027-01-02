package mesh

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
)

type testCertBundle struct {
	caCert   *x509.Certificate
	caPEM    []byte
	leafCert *x509.Certificate
	tlsCert  tls.Certificate
}

func makeTestCertBundle(t *testing.T, dnsName string) testCertBundle {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test CA " + dnsName},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA cert: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA cert: %v", err)
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: dnsName},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf cert: %v", err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf cert: %v", err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalECPrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal leaf key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	tlsCert, err := tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatalf("X509KeyPair: %v", err)
	}
	return testCertBundle{
		caCert:   caCert,
		caPEM:    caPEM,
		leafCert: leafCert,
		tlsCert:  tlsCert,
	}
}

func startTaggedEchoServer(t *testing.T, tag string) (addr string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen %s: %v", tag, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.WriteString(conn, tag)
			}(c)
		}
	}()
	return ln.Addr().String()
}

func startTaggedTLSServer(t *testing.T, bundle testCertBundle, tag string) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("net.Listen TLS %s: %v", tag, err)
	}
	srv := &http.Server{
		TLSConfig: &tls.Config{
			MinVersion:   tls.VersionTLS13,
			Certificates: []tls.Certificate{bundle.tlsCert},
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, tag)
		}),
	}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() {
		_ = srv.Close()
		_ = ln.Close()
	})
	return ln.Addr().String()
}

func TestLocalFirstResolverSelectsLANWithin50ms(t *testing.T) {
	lanListener := startTaggedEchoServer(t, "LAN_OK")
	ovListener := startTaggedEchoServer(t, "OVERLAY_OK")
	const (
		lanAddr = "192.168.10.10:8443"
		ovAddr  = "100.80.10.10:8443"
	)

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	store := NewPeerDirectoryStore("")
	_ = store.PinPeerKey(signer.KeyID(), signer.PublicKeyBytes())
	rec := PeerDirectoryRecord{
		NodeID:       signer.KeyID(),
		LocalAlias:   "goshare-studio.local",
		LANAddrs:     []string{lanAddr},
		OverlayAddrs: []string{ovAddr},
		IssuedAt:     time.Now().UTC(),
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}
	if err := SignPeerDirectoryRecord(signer, &rec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	rawDialer := &net.Dialer{Timeout: 2 * time.Second}
	resolver := NewLocalFirstResolver(
		store,
		WithLANTimeout(150*time.Millisecond),
		WithOverlayTimeout(2*time.Second),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == lanAddr {
				// Simulate 10ms gigabit LAN RTT.
				timer := time.NewTimer(10 * time.Millisecond)
				defer timer.Stop()
				select {
				case <-timer.C:
					return rawDialer.DialContext(ctx, network, lanListener)
				case <-ctx.Done():
					return nil, ctx.Err()
				}
			}
			if addr == ovAddr {
				return rawDialer.DialContext(ctx, network, ovListener)
			}
			return rawDialer.DialContext(ctx, network, addr)
		}),
	)

	start := time.Now()
	conn, err := resolver.DialContext(context.Background(), "tcp", "goshare-studio.local:8443")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DialContext failed: %v", err)
	}
	defer conn.Close()

	body, _ := io.ReadAll(conn)
	if string(body) != "LAN_OK" {
		t.Fatalf("got response %q, want LAN_OK", string(body))
	}
	if resolver.LastPath() != PathLAN || resolver.LastPathFor("goshare-studio.local") != PathLAN {
		t.Fatalf("LastPath=%q LastPathFor=%q, want %q", resolver.LastPath(), resolver.LastPathFor("goshare-studio.local"), PathLAN)
	}
	if elapsed >= 100*time.Millisecond {
		t.Fatalf("LAN fast-path took too long: %s (expected <100ms, target ~10-50ms)", elapsed)
	}
}

func TestLocalFirstResolverFailsOverToOverlayAt150msWhenLANBlackholes(t *testing.T) {
	ovListener := startTaggedEchoServer(t, "OVERLAY_OK")
	const (
		ovAddr        = "100.80.10.20:8443"
		blackholeLAN1 = "192.168.99.10:8443"
		blackholeLAN2 = "192.168.99.11:8443"
	)

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	store := NewPeerDirectoryStore("")
	_ = store.PinPeerKey(signer.KeyID(), signer.PublicKeyBytes())
	rec := PeerDirectoryRecord{
		NodeID:       signer.KeyID(),
		LocalAlias:   "goshare-studio.local",
		LANAddrs:     []string{blackholeLAN1, blackholeLAN2},
		OverlayAddrs: []string{ovAddr},
		IssuedAt:     time.Now().UTC(),
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}
	if err := SignPeerDirectoryRecord(signer, &rec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	rawDialer := &net.Dialer{Timeout: 2 * time.Second}
	resolver := NewLocalFirstResolver(
		store,
		WithLANTimeout(150*time.Millisecond),
		WithOverlayTimeout(2*time.Second),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == blackholeLAN1 || addr == blackholeLAN2 {
				// Simulate L2 blackhole: stall until the 150ms LAN context deadline fires.
				<-ctx.Done()
				return nil, ctx.Err()
			}
			if addr == ovAddr {
				return rawDialer.DialContext(ctx, network, ovListener)
			}
			return rawDialer.DialContext(ctx, network, addr)
		}),
	)

	start := time.Now()
	conn, err := resolver.DialContext(context.Background(), "tcp", "goshare-studio.local:8443")
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("DialContext failover failed: %v", err)
	}
	defer conn.Close()

	body, _ := io.ReadAll(conn)
	if string(body) != "OVERLAY_OK" {
		t.Fatalf("got response %q, want OVERLAY_OK", string(body))
	}
	if resolver.LastPath() != PathOverlay || resolver.LastPathFor("goshare-studio.local") != PathOverlay {
		t.Fatalf("LastPath=%q LastPathFor=%q, want %q", resolver.LastPath(), resolver.LastPathFor("goshare-studio.local"), PathOverlay)
	}
	if elapsed < 130*time.Millisecond || elapsed > 600*time.Millisecond {
		t.Fatalf("expected failover around ~150ms, took %s", elapsed)
	}
}

func TestLocalFirstResolverCertPinningBothPaths(t *testing.T) {
	const alias = "goshare-studio.local"
	legit := makeTestCertBundle(t, alias)
	rogue := makeTestCertBundle(t, alias)

	legitLANListener := startTaggedTLSServer(t, legit, "LEGIT_LAN")
	legitOverlayListener := startTaggedTLSServer(t, legit, "LEGIT_OVERLAY")
	rogueLANListener := startTaggedTLSServer(t, rogue, "ROGUE_LAN")
	rogueOverlayListener := startTaggedTLSServer(t, rogue, "ROGUE_OVERLAY")

	const (
		legitLANAddr     = "192.168.10.21:8443"
		legitOverlayAddr = "100.80.10.21:8443"
		rogueLANAddr     = "192.168.10.22:8443"
		rogueOverlayAddr = "100.80.10.22:8443"
		blackholeLANAddr = "192.168.10.99:8443"
	)
	addrMap := map[string]string{
		legitLANAddr:     legitLANListener,
		legitOverlayAddr: legitOverlayListener,
		rogueLANAddr:     rogueLANListener,
		rogueOverlayAddr: rogueOverlayListener,
	}

	// Trust BOTH CAs in RootCAs so standard x509 verification alone would accept rogue!
	// Only LocalFirstResolver's CertSHA256 pin blocks the rogue server.
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(legit.caPEM)
	roots.AppendCertsFromPEM(rogue.caPEM)

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}

	makeClient := func(t *testing.T, lanAddrs, ovAddrs []string, pinSHA256 string, blackholeLAN bool) (*http.Client, *LocalFirstResolver) {
		t.Helper()
		store := NewPeerDirectoryStore("")
		_ = store.PinPeerKey(signer.KeyID(), signer.PublicKeyBytes())
		rec := PeerDirectoryRecord{
			NodeID:       signer.KeyID(),
			LocalAlias:   alias,
			LANAddrs:     lanAddrs,
			OverlayAddrs: ovAddrs,
			CertSHA256:   pinSHA256,
			IssuedAt:     time.Now().UTC(),
			ExpiresAt:    time.Now().UTC().Add(time.Hour),
		}
		if err := SignPeerDirectoryRecord(signer, &rec); err != nil {
			t.Fatalf("SignPeerDirectoryRecord: %v", err)
		}
		if err := store.Upsert(rec); err != nil {
			t.Fatalf("Upsert: %v", err)
		}

		rawDialer := &net.Dialer{Timeout: 2 * time.Second}
		opts := []ResolverOption{
			WithLANTimeout(80 * time.Millisecond),
			WithOverlayTimeout(2 * time.Second),
			WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
				if blackholeLAN {
					for _, la := range lanAddrs {
						if addr == la {
							<-ctx.Done()
							return nil, ctx.Err()
						}
					}
				}
				if target, ok := addrMap[addr]; ok {
					return rawDialer.DialContext(ctx, network, target)
				}
				return rawDialer.DialContext(ctx, network, addr)
			}),
		}
		resolver := NewLocalFirstResolver(store, opts...)
		tr := &http.Transport{
			DialContext:     resolver.DialContext,
			TLSClientConfig: resolver.TLSConfig(&tls.Config{RootCAs: roots}),
		}
		t.Cleanup(tr.CloseIdleConnections)
		return &http.Client{Transport: tr, Timeout: 3 * time.Second}, resolver
	}

	// Test pinning both the Root CA SHA-256 and the Leaf Cert SHA-256.
	pins := []struct {
		label string
		hash  string
	}{
		{"ca_pin", CertSHA256FromDER(legit.caCert.Raw)},
		{"leaf_pin", CertSHA256FromDER(legit.leafCert.Raw)},
	}

	for _, p := range pins {
		t.Run(p.label, func(t *testing.T) {
			// 1. Legit LAN passes.
			client, resolver := makeClient(t, []string{legitLANAddr}, []string{legitOverlayAddr}, p.hash, false)
			resp, err := client.Get("https://" + alias + ":8443/ping")
			if err != nil {
				t.Fatalf("legit LAN GET failed: %v", err)
			}
			body, _ := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "LEGIT_LAN" || resolver.LastPath() != PathLAN {
				t.Fatalf("legit LAN got body=%q path=%q", string(body), resolver.LastPath())
			}

			// 2. Rogue LAN fails with ErrCertPinMismatch.
			rogueLANClient, _ := makeClient(t, []string{rogueLANAddr}, []string{legitOverlayAddr}, p.hash, false)
			if _, err := rogueLANClient.Get("https://" + alias + ":8443/ping"); !errors.Is(err, ErrCertPinMismatch) {
				t.Fatalf("expected ErrCertPinMismatch on rogue LAN cert, got %v", err)
			}

			// 3. Legit WAN overlay (with LAN blackholed) passes.
			ovClient, ovResolver := makeClient(t, []string{blackholeLANAddr}, []string{legitOverlayAddr}, p.hash, true)
			resp, err = ovClient.Get("https://" + alias + ":8443/ping")
			if err != nil {
				t.Fatalf("legit overlay GET failed: %v", err)
			}
			body, _ = io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if string(body) != "LEGIT_OVERLAY" || ovResolver.LastPath() != PathOverlay {
				t.Fatalf("legit overlay got body=%q path=%q", string(body), ovResolver.LastPath())
			}

			// 4. Rogue WAN overlay fails with ErrCertPinMismatch.
			rogueOvClient, _ := makeClient(t, []string{blackholeLANAddr}, []string{rogueOverlayAddr}, p.hash, true)
			if _, err := rogueOvClient.Get("https://" + alias + ":8443/ping"); !errors.Is(err, ErrCertPinMismatch) {
				t.Fatalf("expected ErrCertPinMismatch on rogue overlay cert, got %v", err)
			}
		})
	}
}

func TestLocalFirstResolverMDNSFallbackAndNonLocalPassthrough(t *testing.T) {
	directAddr := startTaggedEchoServer(t, "DIRECT_OK")
	mdnsListener := startTaggedEchoServer(t, "MDNS_LAN_OK")
	_, mdnsPortStr, _ := net.SplitHostPort(mdnsListener)
	var mdnsPort uint16
	_, _ = fmt.Sscanf(mdnsPortStr, "%d", &mdnsPort)
	mdnsLANTarget := net.JoinHostPort("192.168.10.55", mdnsPortStr)
	rawDialer := &net.Dialer{Timeout: 2 * time.Second}

	resolver := NewLocalFirstResolver(
		NewPeerDirectoryStore(""),
		WithLANTimeout(150*time.Millisecond),
		WithMDNSFallback(true),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == mdnsLANTarget {
				return rawDialer.DialContext(ctx, network, mdnsListener)
			}
			return rawDialer.DialContext(ctx, network, addr)
		}),
		WithBrowseFunc(func(ctx context.Context, serviceType string, timeout time.Duration) ([]mdns.DiscoveredPeer, error) {
			return []mdns.DiscoveredPeer{{
				InstanceName: "studio",
				Hostname:     "goshare-mdns.local",
				Port:         mdnsPort,
				Addrs:        []netip.Addr{netip.MustParseAddr("192.168.10.55")},
			}}, nil
		}),
	)

	// Non-.local passes through transparently to standard net.Dialer.
	c1, err := resolver.DialContext(context.Background(), "tcp", directAddr)
	if err != nil {
		t.Fatalf("non-.local passthrough failed: %v", err)
	}
	b1, _ := io.ReadAll(c1)
	_ = c1.Close()
	if string(b1) != "DIRECT_OK" || resolver.LastPath() != PathDirect {
		t.Fatalf("non-.local got body=%q path=%q", string(b1), resolver.LastPath())
	}

	// .local peer with live mDNS probe resolves directly via LAN.
	c2, err := resolver.DialContext(context.Background(), "tcp", "goshare-mdns.local:"+mdnsPortStr)
	if err != nil {
		t.Fatalf("mDNS LAN fallback failed: %v", err)
	}
	b2, _ := io.ReadAll(c2)
	_ = c2.Close()
	if string(b2) != "MDNS_LAN_OK" || resolver.LastPath() != PathLAN {
		t.Fatalf("mDNS LAN got body=%q path=%q", string(b2), resolver.LastPath())
	}

	// Unknown .local host without OS fallback fails with ErrPeerNotFound (never consults OS DNS).
	if _, err := resolver.DialContext(context.Background(), "tcp", "goshare-unknown.local:8443"); !errors.Is(err, ErrPeerNotFound) {
		t.Fatalf("expected ErrPeerNotFound for unknown .local host, got %v", err)
	}
}

func TestLocalFirstResolverConcurrentDialsRace(t *testing.T) {
	lanListener := startTaggedEchoServer(t, "LAN_RACE_OK")
	ovListener := startTaggedEchoServer(t, "OV_RACE_OK")
	const (
		deadLAN = "192.168.10.1:8443"
		lanAddr = "192.168.10.2:8443"
		ovAddr  = "100.80.10.2:8443"
	)
	rawDialer := &net.Dialer{Timeout: 2 * time.Second}

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	store := NewPeerDirectoryStore("")
	_ = store.PinPeerKey(signer.KeyID(), signer.PublicKeyBytes())
	rec := PeerDirectoryRecord{
		NodeID:       signer.KeyID(),
		LocalAlias:   "goshare-race.local",
		LANAddrs:     []string{deadLAN, lanAddr}, // one refused + one healthy raced concurrently
		OverlayAddrs: []string{ovAddr},
		IssuedAt:     time.Now().UTC(),
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}
	if err := SignPeerDirectoryRecord(signer, &rec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	resolver := NewLocalFirstResolver(
		store,
		WithLANTimeout(150*time.Millisecond),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			switch addr {
			case deadLAN:
				return rawDialer.DialContext(ctx, network, "127.0.0.1:1")
			case lanAddr:
				return rawDialer.DialContext(ctx, network, lanListener)
			case ovAddr:
				return rawDialer.DialContext(ctx, network, ovListener)
			default:
				return rawDialer.DialContext(ctx, network, addr)
			}
		}),
	)

	var wg sync.WaitGroup
	for i := 0; i < 12; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			conn, err := resolver.DialContext(context.Background(), "tcp", "goshare-race.local:8443")
			if err != nil {
				t.Errorf("concurrent DialContext failed: %v", err)
				return
			}
			body, _ := io.ReadAll(conn)
			_ = conn.Close()
			if string(body) != "LAN_RACE_OK" {
				t.Errorf("got %q, want LAN_RACE_OK", string(body))
			}
			_ = resolver.LastPath()
			_ = resolver.LastPathFor("goshare-race.local")
		}()
	}
	wg.Wait()
}

func TestLocalFirstResolverRejectsUnverifiedPeerCert1CAPinInjection(t *testing.T) {
	const alias = "goshare-studio.local"
	legit := makeTestCertBundle(t, alias)
	rogue := makeTestCertBundle(t, alias)

	// Attacker presents a rogue leaf cert signed by a CA in RootCAs, PLUS appends
	// the victim's public caCert DER bytes as an extra handshake cert (peerCerts[1]).
	injectedCert := rogue.tlsCert
	injectedCert.Certificate = append(append([][]byte(nil), rogue.tlsCert.Certificate...), legit.caCert.Raw)
	injectedBundle := testCertBundle{
		caCert:   rogue.caCert,
		caPEM:    rogue.caPEM,
		leafCert: rogue.leafCert,
		tlsCert:  injectedCert,
	}
	attackerListener := startTaggedTLSServer(t, injectedBundle, "ATTACKER_MITM")
	const attackerAddr = "192.168.10.66:8443"
	rawDialer := &net.Dialer{Timeout: 2 * time.Second}

	// Standard x509 chain verification trusts rogue.caPEM (simulating a system CA).
	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(legit.caPEM)
	roots.AppendCertsFromPEM(rogue.caPEM)

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	store := NewPeerDirectoryStore("")
	_ = store.PinPeerKey(signer.KeyID(), signer.PublicKeyBytes())
	rec := PeerDirectoryRecord{
		NodeID:       signer.KeyID(),
		LocalAlias:   alias,
		LANAddrs:     []string{attackerAddr},
		CertSHA256:   CertSHA256FromDER(legit.caCert.Raw),
		IssuedAt:     time.Now().UTC(),
		ExpiresAt:    time.Now().UTC().Add(time.Hour),
	}
	if err := SignPeerDirectoryRecord(signer, &rec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	resolver := NewLocalFirstResolver(
		store,
		WithLANTimeout(150*time.Millisecond),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == attackerAddr {
				return rawDialer.DialContext(ctx, network, attackerListener)
			}
			return rawDialer.DialContext(ctx, network, addr)
		}),
	)
	tr := &http.Transport{
		DialContext:     resolver.DialContext,
		TLSClientConfig: resolver.TLSConfig(&tls.Config{RootCAs: roots}),
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	if _, err := client.Get("https://" + alias + ":8443/secret"); !errors.Is(err, ErrCertPinMismatch) {
		t.Fatalf("expected ErrCertPinMismatch when attacker injects legit CA into peerCerts[1], got %v", err)
	}

	// Direct unit check on verifyCertPin: unverified peerCerts[1] MUST NOT match,
	// whereas verifiedChains CA pin and peerCerts[0] leaf pin MUST match.
	caPin := CertSHA256FromDER(legit.caCert.Raw)
	if err := verifyCertPin(caPin, [][]*x509.Certificate{{rogue.leafCert, rogue.caCert}}, []*x509.Certificate{rogue.leafCert, legit.caCert}); !errors.Is(err, ErrCertPinMismatch) {
		t.Fatalf("verifyCertPin accepted unverified peerCerts[1]: got %v, want ErrCertPinMismatch", err)
	}
	if err := verifyCertPin(caPin, [][]*x509.Certificate{{legit.leafCert, legit.caCert}}, []*x509.Certificate{legit.leafCert}); err != nil {
		t.Fatalf("verifyCertPin rejected verified CA chain: %v", err)
	}
	leafPin := CertSHA256FromDER(legit.leafCert.Raw)
	if err := verifyCertPin(leafPin, nil, []*x509.Certificate{legit.leafCert}); err != nil {
		t.Fatalf("verifyCertPin rejected matching leaf peerCerts[0]: %v", err)
	}
	if err := verifyCertPin("", [][]*x509.Certificate{{legit.leafCert, legit.caCert}}, []*x509.Certificate{legit.leafCert}); !errors.Is(err, ErrCertPinMismatch) {
		t.Fatalf("verifyCertPin with empty pin must fail closed: got %v, want ErrCertPinMismatch", err)
	}
}

func TestLocalFirstResolverEmptyCertSHA256FailsClosed(t *testing.T) {
	const alias = "goshare-empty-pin.local"
	legit := makeTestCertBundle(t, alias)
	lanListener := startTaggedTLSServer(t, legit, "SHOULD_FAIL_CLOSED")
	const lanAddr = "192.168.10.77:8443"
	rawDialer := &net.Dialer{Timeout: 2 * time.Second}

	roots := x509.NewCertPool()
	roots.AppendCertsFromPEM(legit.caPEM)

	signer, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner: %v", err)
	}
	store := NewPeerDirectoryStore("")
	_ = store.PinPeerKey(signer.KeyID(), signer.PublicKeyBytes())
	rec := PeerDirectoryRecord{
		NodeID:     signer.KeyID(),
		LocalAlias: alias,
		LANAddrs:   []string{lanAddr},
		CertSHA256: "", // empty pin must fail closed
		IssuedAt:   time.Now().UTC(),
		ExpiresAt:  time.Now().UTC().Add(time.Hour),
	}
	if err := SignPeerDirectoryRecord(signer, &rec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord: %v", err)
	}
	if err := store.Upsert(rec); err != nil {
		t.Fatalf("Upsert: %v", err)
	}

	resolver := NewLocalFirstResolver(
		store,
		WithLANTimeout(150*time.Millisecond),
		WithDialFunc(func(ctx context.Context, network, addr string) (net.Conn, error) {
			if addr == lanAddr {
				return rawDialer.DialContext(ctx, network, lanListener)
			}
			return rawDialer.DialContext(ctx, network, addr)
		}),
	)
	tr := &http.Transport{
		DialContext:     resolver.DialContext,
		TLSClientConfig: resolver.TLSConfig(&tls.Config{RootCAs: roots}),
	}
	t.Cleanup(tr.CloseIdleConnections)
	client := &http.Client{Transport: tr, Timeout: 3 * time.Second}

	if _, err := client.Get("https://" + alias + ":8443/ping"); !errors.Is(err, ErrCertPinMismatch) {
		t.Fatalf("expected ErrCertPinMismatch for empty cert_sha256, got %v", err)
	}
}
