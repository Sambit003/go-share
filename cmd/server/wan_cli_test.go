package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/config"
	"go-share/internal/crypto"
	"go-share/internal/mesh"
	"go-share/internal/wan"
)

func TestWANCLIFlagValidationAndQuickFailFast(t *testing.T) {
	// All four WAN modes accepted without --quick.
	for _, mode := range []string{"off", "overlay", "tsnet", "guest-funnel"} {
		if err := validateQuickAndWANFlags(false, mode, config.Config{LANOnly: true}); err != nil {
			t.Fatalf("expected --wan=%s without --quick to be valid, got %v", mode, err)
		}
	}

	// Unsupported WAN mode rejected.
	if err := validateQuickAndWANFlags(false, "public", config.Config{LANOnly: true}); err == nil {
		t.Fatal("expected unsupported --wan=public to fail")
	}

	// --quick MUST reject every non-off WAN mode (both CLI flag and config WAN_MODE).
	for _, mode := range []string{"overlay", "tsnet", "guest-funnel"} {
		if err := validateQuickAndWANFlags(true, mode, config.Config{LANOnly: true}); err == nil {
			t.Fatalf("expected --quick --wan=%s to fail fast", mode)
		}
		if err := validateQuickAndWANFlags(true, "", config.Config{LANOnly: true, WANMode: mode}); err == nil {
			t.Fatalf("expected --quick with WAN_MODE=%s to fail fast", mode)
		}
	}

	// On default zero-dep build (!tsnet), --wan=tsnet and --wan=guest-funnel fail fast with ErrTSNetNotBuilt.
	if !wan.TSNetBuildEnabled() {
		t.Setenv("XDG_CONFIG_HOME", t.TempDir())
		t.Setenv("DB_DRIVER", "memory")
		t.Setenv("TLS_MODE", "off")
		t.Setenv("JWT_ALG", "MLDSA87")
		t.Setenv("HTTP_ADDR", "127.0.0.1:0")

		for _, mode := range []string{"tsnet", "guest-funnel"} {
			var out, errOut bytes.Buffer
			err := runServe([]string{"--auto-init=false", "--wan=" + mode}, &out, &errOut)
			if !errors.Is(err, wan.ErrTSNetNotBuilt) {
				t.Fatalf("runServe --wan=%s: expected ErrTSNetNotBuilt, got %v", mode, err)
			}
			for _, hint := range []string{"make build-wan", "-tags tsnet", "go-share-wan"} {
				if !strings.Contains(err.Error(), hint) {
					t.Fatalf("runServe --wan=%s error missing hint %q: %v", mode, hint, err)
				}
			}
		}
	}

	// Help text documents all WAN modes.
	var out, errOut bytes.Buffer
	if err := runCLI([]string{"help"}, strings.NewReader(""), &out, &errOut); err != nil {
		t.Fatalf("help failed: %v", err)
	}
	if !strings.Contains(out.String(), "--wan off|overlay|tsnet|guest-funnel") {
		t.Fatalf("expected help text to document --wan off|overlay|tsnet|guest-funnel")
	}
}

func TestRenderTSNetAuthQR(t *testing.T) {
	var buf bytes.Buffer
	renderTSNetAuthQR(&buf, "https://login.tailscale.com/a/test12345", false, false, false)
	out := buf.String()
	if !strings.Contains(out, "https://login.tailscale.com/a/test12345") {
		t.Fatalf("expected auth URL in output, got %q", out)
	}
	if strings.Contains(out, "38;2;") || strings.Contains(out, "48;2;") {
		t.Fatal("renderTSNetAuthQR must not emit 24-bit TrueColor escapes")
	}

	// Quiet or detached suppresses output.
	buf.Reset()
	renderTSNetAuthQR(&buf, "https://login.tailscale.com/a/test12345", false, true, false)
	if buf.Len() != 0 {
		t.Fatalf("expected detached mode to suppress QR output, got %q", buf.String())
	}
}

func TestRefreshCLIPeerDirectorySkipsTOFUOverPlainHTTPAndPinsOverHTTPS(t *testing.T) {
	dir := t.TempDir()
	cachePath := filepath.Join(dir, "peer-directory.json")
	t.Setenv(mesh.EnvPeerDirectoryFile, cachePath)

	prePinnedSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner prePinned: %v", err)
	}
	unpinnedSigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner unpinned: %v", err)
	}
	thirdPartySigner, err := crypto.GenerateMLDSASigner(crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("GenerateMLDSASigner thirdParty: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	prePinnedRec := mesh.PeerDirectoryRecord{
		NodeID:     prePinnedSigner.KeyID(),
		LocalAlias: "goshare-pinned.local",
		LANAddrs:   []string{"192.168.1.40:8443"},
		CertSHA256: strings.Repeat("11", 32),
		IssuedAt:   now,
		ExpiresAt:  now.Add(24 * time.Hour),
	}
	if err := mesh.SignPeerDirectoryRecord(prePinnedSigner, &prePinnedRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord prePinned: %v", err)
	}
	// Direct origin node matches the queried server host (192.168.10.20).
	unpinnedRec := mesh.PeerDirectoryRecord{
		NodeID:     unpinnedSigner.KeyID(),
		LocalAlias: "goshare-unpinned.local",
		LANAddrs:   []string{"192.168.10.20:8443"},
		CertSHA256: strings.Repeat("22", 32),
		IssuedAt:   now,
		ExpiresAt:  now.Add(24 * time.Hour),
	}
	if err := mesh.SignPeerDirectoryRecord(unpinnedSigner, &unpinnedRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord unpinned: %v", err)
	}
	// Third-party node does NOT match the queried server host and must NEVER be transitively TOFU-pinned.
	thirdPartyRec := mesh.PeerDirectoryRecord{
		NodeID:     thirdPartySigner.KeyID(),
		LocalAlias: "goshare-thirdparty.local",
		LANAddrs:   []string{"192.168.1.99:8443"},
		CertSHA256: strings.Repeat("33", 32),
		IssuedAt:   now,
		ExpiresAt:  now.Add(24 * time.Hour),
	}
	if err := mesh.SignPeerDirectoryRecord(thirdPartySigner, &thirdPartyRec); err != nil {
		t.Fatalf("SignPeerDirectoryRecord thirdParty: %v", err)
	}

	// Pre-pin ONLY prePinnedSigner in the CLI pinned keys file.
	keysPath := cliPinnedKeysPath(cachePath)
	if err := saveCLIPinnedKeys(keysPath, map[string][]byte{
		strings.ToLower(prePinnedSigner.KeyID()): prePinnedSigner.PublicKeyBytes(),
	}); err != nil {
		t.Fatalf("saveCLIPinnedKeys: %v", err)
	}

	dirHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/v1/mesh/directory" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"records": []mesh.PeerDirectoryRecord{prePinnedRec, unpinnedRec, thirdPartyRec},
			"public_keys": map[string]crypto.PublicKeyRecord{
				strings.ToLower(prePinnedSigner.KeyID()):  crypto.PublicKeyRecordFromSigner(prePinnedSigner),
				strings.ToLower(unpinnedSigner.KeyID()):   crypto.PublicKeyRecordFromSigner(unpinnedSigner),
				strings.ToLower(thirdPartySigner.KeyID()): crypto.PublicKeyRecordFromSigner(thirdPartySigner),
			},
		})
	})

	// 1. Plain http:// MUST NOT TOFU-pin unpinnedSigner, while still accepting already-pinned prePinnedSigner.
	httpSrv := httptest.NewServer(dirHandler)
	t.Cleanup(httpSrv.Close)

	httpTransport := httpSrv.Client().Transport.(*http.Transport).Clone()
	httpTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, httpSrv.Listener.Addr().String())
	}
	httpClient := &http.Client{Transport: httpTransport}

	if err := refreshCLIPeerDirectory(context.Background(), httpClient, "http://192.168.10.20:8080", "test-token"); err != nil {
		t.Fatalf("refreshCLIPeerDirectory over http: %v", err)
	}
	keysAfterHTTP := loadCLIPinnedKeys(keysPath)
	if _, leaked := keysAfterHTTP[strings.ToLower(unpinnedSigner.KeyID())]; leaked {
		t.Fatal("plain HTTP refreshCLIPeerDirectory must NOT TOFU-pin unpinned public keys")
	}
	storeAfterHTTP := loadCLIPeerDirectoryStore()
	if _, ok := storeAfterHTTP.LookupByAlias("goshare-unpinned.local"); ok {
		t.Fatal("plain HTTP refreshCLIPeerDirectory must NOT persist unpinned peer record")
	}
	if got, ok := storeAfterHTTP.LookupByAlias("goshare-pinned.local"); !ok || got.NodeID != prePinnedSigner.KeyID() {
		t.Fatalf("plain HTTP refreshCLIPeerDirectory should still verify already-pinned peer: ok=%v got=%+v", ok, got)
	}

	// 2. HTTPS (https://) MAY TOFU-pin the direct origin node (unpinnedSigner),
	//    but MUST NOT transitively TOFU-pin arbitrary third-party nodes (thirdPartySigner).
	httpsSrv := httptest.NewTLSServer(dirHandler)
	t.Cleanup(httpsSrv.Close)

	httpsTransport := httpsSrv.Client().Transport.(*http.Transport).Clone()
	httpsTransport.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, httpsSrv.Listener.Addr().String())
	}
	httpsTransport.TLSClientConfig = httpsTransport.TLSClientConfig.Clone()
	httpsTransport.TLSClientConfig.ServerName = "example.com"
	httpsClient := &http.Client{Transport: httpsTransport}

	if err := refreshCLIPeerDirectory(context.Background(), httpsClient, "https://192.168.10.20:8443", "test-token"); err != nil {
		t.Fatalf("refreshCLIPeerDirectory over https: %v", err)
	}
	keysAfterHTTPS := loadCLIPinnedKeys(keysPath)
	if _, pinned := keysAfterHTTPS[strings.ToLower(unpinnedSigner.KeyID())]; !pinned {
		t.Fatal("HTTPS refreshCLIPeerDirectory should TOFU-pin verified direct-origin peer key")
	}
	if _, leakedThirdParty := keysAfterHTTPS[strings.ToLower(thirdPartySigner.KeyID())]; leakedThirdParty {
		t.Fatal("HTTPS refreshCLIPeerDirectory must NOT transitively TOFU-pin third-party peer keys")
	}
	storeAfterHTTPS := loadCLIPeerDirectoryStore()
	if got, ok := storeAfterHTTPS.LookupByAlias("goshare-unpinned.local"); !ok || got.NodeID != unpinnedSigner.KeyID() {
		t.Fatalf("HTTPS refreshCLIPeerDirectory did not store verified direct-origin peer record: ok=%v got=%+v", ok, got)
	}
	if _, leakedRec := storeAfterHTTPS.LookupByAlias("goshare-thirdparty.local"); leakedRec {
		t.Fatal("HTTPS refreshCLIPeerDirectory must NOT persist unpinned third-party peer record")
	}
}

func TestGoShareSpecificEnvKeysIncludesWANAndLocalSendKeys(t *testing.T) {
	keys := []string{
		"TS_AUTHKEY",
		"COMPAT_LOCALSEND",
		"LOCALSEND_PORT",
		"LOCALSEND_ALIAS",
		"LOCALSEND_PIN",
		"LOCALSEND_AUTO_ACCEPT",
		"LOCALSEND_TARGET_FOLDER",
	}
	dir := t.TempDir()
	for _, k := range keys {
		p := filepath.Join(dir, k+".env")
		if err := os.WriteFile(p, []byte(k+"=1\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", p, err)
		}
		if !looksLikeGoShareEnvFile(p) {
			t.Errorf("looksLikeGoShareEnvFile(%s) = false, want true", k)
		}
	}
}
