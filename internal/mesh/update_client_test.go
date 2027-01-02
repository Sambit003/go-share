package mesh

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
	"go-share/internal/updater"
)

func setupUpdateClientTestPair(t *testing.T, peerHandler http.Handler) (*UpdatePeerClient, *PeerRegistry, *PairingService, crypto.Signer, domain.TrustedPeer, *httptest.Server) {
	t.Helper()
	restore := SetAllowLoopbackPeersForTest(true)
	t.Cleanup(restore)

	coordSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "coord.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("coord signer: %v", err)
	}
	peerSigner, err := crypto.LoadOrCreateMLDSASigner(filepath.Join(t.TempDir(), "peer.key"), crypto.SignMLDSA87)
	if err != nil {
		t.Fatalf("peer signer: %v", err)
	}

	srv := httptest.NewTLSServer(peerHandler)
	t.Cleanup(srv.Close)

	// Export test TLS server certificate as pinned Root CA PEM.
	caPEM := encodeCertPEM(t, srv.Certificate().Raw)

	mem := memory.NewStore()
	selfInfo := BuildLocalNodeInfo(coordSigner, "Coordinator", "coord.local", []string{"https://127.0.0.1:8443"}, true)
	reg := NewPeerRegistry(selfInfo, nil)
	reg.SetAllowLoopbackForTest(true)

	pairing, err := NewPairingService(t.Context(), reg, mem.TrustedPeers(), coordSigner, caPEM)
	if err != nil {
		t.Fatalf("NewPairingService: %v", err)
	}

	peerFP := sha512.Sum384(peerSigner.PublicKeyBytes())
	tp := domain.TrustedPeer{
		NodeID:            peerSigner.KeyID(),
		Name:              "Peer-Alpha",
		Hostname:          "peer-alpha.local",
		OS:                "linux",
		Arch:              "amd64",
		SigningAlgorithm:  string(peerSigner.Algorithm()),
		SigningPublicKey:  peerSigner.PublicKeyBytes(),
		FingerprintSHA384: hex.EncodeToString(peerFP[:]),
		CACertPEM:         caPEM,
		BaseURLs:          []string{srv.URL},
		PairedAt:          time.Now().UTC(),
	}
	if err := mem.TrustedPeers().Upsert(t.Context(), &tp); err != nil {
		t.Fatalf("upsert trusted peer: %v", err)
	}
	// Mark paired & online in registry.
	reg.mu.Lock()
	reg.peers[tp.NodeID] = &NodeInfo{
		NodeID:   tp.NodeID,
		Name:     tp.Name,
		Hostname: tp.Hostname,
		OS:       tp.OS,
		Arch:     tp.Arch,
		URLs:     tp.BaseURLs,
		TLS:      true,
		Paired:   true,
		Online:   true,
	}
	reg.mu.Unlock()

	client := NewUpdatePeerClient(reg, pairing, nil)
	return client, reg, pairing, coordSigner, tp, srv
}

func encodeCertPEM(t *testing.T, der []byte) []byte {
	t.Helper()
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestUpdatePeerClientListStatusAndRelayApply(t *testing.T) {
	var coordTrustedPeer *domain.TrustedPeer
	var receivedTag, receivedAsset, receivedForce string
	var receivedSums, receivedManifest, receivedArchive []byte
	var verifiedSig bool

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/mesh/update/status", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if err := VerifyPeerRequestHash(coordTrustedPeer, r, emptyBodySHA384Hex, time.Now().UTC()); err != nil {
			http.Error(w, "bad sig", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(updater.PeerUpdateStatus{
			NodeID:          "peer-1",
			Name:            "Peer-Alpha",
			Version:         "v0.4.0",
			GOOS:            "linux",
			GOARCH:          "amd64",
			CanSelfUpdate:   true,
			AllowMesh:       true,
			HasPinnedKey:    true,
			ActiveTransfers: 2,
		})
	})
	mux.HandleFunc("/api/v1/mesh/update/apply", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		bodySHA := strings.TrimSpace(r.Header.Get(HeaderBodySHA384))
		if err := VerifyPeerRequestHash(coordTrustedPeer, r, bodySHA, time.Now().UTC()); err != nil {
			http.Error(w, "invalid signature: "+err.Error(), http.StatusUnauthorized)
			return
		}
		rawBody, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "read body", http.StatusBadRequest)
			return
		}
		actualSum := sha512.Sum384(rawBody)
		if !strings.EqualFold(hex.EncodeToString(actualSum[:]), bodySHA) {
			http.Error(w, "body sha384 mismatch", http.StatusUnauthorized)
			return
		}
		verifiedSig = true

		_, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if err != nil {
			http.Error(w, "bad content-type", http.StatusBadRequest)
			return
		}
		mr := multipart.NewReader(bytes.NewReader(rawBody), params["boundary"])
		for {
			part, pErr := mr.NextPart()
			if pErr == io.EOF {
				break
			}
			if pErr != nil {
				http.Error(w, "multipart parse", http.StatusBadRequest)
				return
			}
			data, _ := io.ReadAll(part)
			switch part.FormName() {
			case "tag":
				receivedTag = string(data)
			case "asset_name":
				receivedAsset = string(data)
			case "force":
				receivedForce = string(data)
			case "sums":
				receivedSums = data
			case "manifest":
				receivedManifest = data
			case "archive":
				receivedArchive = data
			}
			_ = part.Close()
		}
		w.WriteHeader(http.StatusAccepted)
		_, _ = w.Write([]byte(`{"status":"accepted"}`))
	})

	client, reg, _, coordSigner, tp, _ := setupUpdateClientTestPair(t, mux)
	coordFP := sha512.Sum384(coordSigner.PublicKeyBytes())
	coordTrustedPeer = &domain.TrustedPeer{
		NodeID:            coordSigner.KeyID(),
		Name:              "Coordinator",
		SigningAlgorithm:  string(coordSigner.Algorithm()),
		SigningPublicKey:  coordSigner.PublicKeyBytes(),
		FingerprintSHA384: hex.EncodeToString(coordFP[:]),
	}

	// Add an unpaired/offline peer to ensure ListOnlinePeers filters properly.
	reg.mu.Lock()
	reg.peers["offline-unpaired"] = &NodeInfo{NodeID: "offline-unpaired", Name: "Offline", Paired: false, Online: false}
	reg.peers["online-unpaired"] = &NodeInfo{NodeID: "online-unpaired", Name: "Unpaired", Paired: false, Online: true}
	reg.mu.Unlock()

	peers, err := client.ListOnlinePeers(t.Context())
	if err != nil {
		t.Fatalf("ListOnlinePeers: %v", err)
	}
	if len(peers) != 1 || peers[0].NodeID != tp.NodeID || peers[0].Name != "Peer-Alpha" {
		t.Fatalf("unexpected online peers: %+v", peers)
	}

	// GetPeerUpdateStatus over pinned TLS + ML-DSA-87 signature.
	st, err := client.GetPeerUpdateStatus(t.Context(), tp.NodeID)
	if err != nil {
		t.Fatalf("GetPeerUpdateStatus: %v", err)
	}
	if st.Version != "v0.4.0" || !st.CanSelfUpdate || !st.AllowMesh || st.ActiveTransfers != 2 {
		t.Fatalf("unexpected peer status: %+v", st)
	}

	// RelayApply streams multipart from temp file with signed SHA-384 digest.
	archiveData := bytes.Repeat([]byte("go-share-update-binary-payload-"), 2048)
	archivePath := filepath.Join(t.TempDir(), "go-share_v0.4.1_linux_amd64.tar.gz")
	if err := os.WriteFile(archivePath, archiveData, 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}
	sumsData := []byte("deadbeef  go-share_v0.4.1_linux_amd64.tar.gz\n")
	manifestData := []byte(`{"version":1,"name":"SHA384SUMS.txt"}`)

	err = client.RelayApply(t.Context(), tp.NodeID, updater.RelayPayload{
		TargetVersion: "v0.4.1",
		AssetName:     "go-share_v0.4.1_linux_amd64.tar.gz",
		ArchivePath:   archivePath,
		SumsBytes:     sumsData,
		ManifestBytes: manifestData,
		Force:         true,
	})
	if err != nil {
		t.Fatalf("RelayApply: %v", err)
	}
	if !verifiedSig {
		t.Fatal("expected ML-DSA-87 signature and SHA-384 body digest verified on peer")
	}
	if receivedTag != "v0.4.1" || receivedAsset != "go-share_v0.4.1_linux_amd64.tar.gz" || receivedForce != "true" {
		t.Fatalf("unexpected multipart fields: tag=%q asset=%q force=%q", receivedTag, receivedAsset, receivedForce)
	}
	if !bytes.Equal(receivedSums, sumsData) || !bytes.Equal(receivedManifest, manifestData) || !bytes.Equal(receivedArchive, archiveData) {
		t.Fatal("relayed multipart content mismatch")
	}
}

func TestUpdatePeerClientRelayApplyRejectsPeerError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/v1/mesh/update/apply", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"error":"mesh-orchestrated updates are disabled on this node","code":"mesh_update_disabled"}`))
	})

	client, _, _, _, tp, _ := setupUpdateClientTestPair(t, mux)
	archivePath := filepath.Join(t.TempDir(), "go-share_v0.4.1_linux_amd64.tar.gz")
	if err := os.WriteFile(archivePath, []byte("archive-bytes"), 0o600); err != nil {
		t.Fatalf("write archive: %v", err)
	}

	err := client.RelayApply(t.Context(), tp.NodeID, updater.RelayPayload{
		TargetVersion: "v0.4.1",
		AssetName:     "go-share_v0.4.1_linux_amd64.tar.gz",
		ArchivePath:   archivePath,
		SumsBytes:     []byte("abc  go-share_v0.4.1_linux_amd64.tar.gz\n"),
	})
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") || !strings.Contains(err.Error(), "disabled") {
		t.Fatalf("expected HTTP 403 peer rejection error, got: %v", err)
	}
}
