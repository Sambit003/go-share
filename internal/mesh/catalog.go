package mesh

import (
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"os"
	"path"
	"sort"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository"
	"go-share/internal/service"
)

const (
	maxCatalogTombstones = 4096
	tombstoneRetention   = 7 * 24 * time.Hour
	proxyDownloadCSP     = "default-src 'none'; sandbox"
)

func (s *CatalogService) allowLoopback() bool {
	if s.pairing != nil && s.pairing.allowLoopback() {
		return true
	}
	if s.registry != nil && s.registry.allowLoopback() {
		return true
	}
	return isLoopbackTestAllowed()
}

func stripMeshControlChars(raw string, maxLen int) string {
	var b strings.Builder
	b.Grow(len(raw))
	for _, r := range raw {
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	out := strings.TrimSpace(b.String())
	if maxLen > 0 && len(out) > maxLen {
		out = out[:maxLen]
	}
	return out
}

func sanitizeMeshFilename(raw, fallback string) string {
	s := strings.ReplaceAll(raw, "\\", "/")
	s = stripMeshControlChars(s, 0)
	// Extract final POSIX segment so Windows/POSIX separators and leading '/' or '..' never survive.
	parts := strings.Split(s, "/")
	base := ""
	for i := len(parts) - 1; i >= 0; i-- {
		seg := strings.TrimSpace(parts[i])
		if seg == "" || seg == "." || seg == ".." {
			continue
		}
		base = seg
		break
	}
	base = strings.ReplaceAll(base, "..", "")
	clean := domain.SanitizeFilename(base)
	if clean == "" || clean == "." || clean == ".." || strings.ContainsAny(clean, `/\`) {
		return fallback
	}
	return clean
}

func sanitizeMeshFolderPath(raw string) string {
	s := strings.ReplaceAll(raw, "\\", "/")
	s = stripMeshControlChars(s, 0)
	s = strings.Trim(s, "/")
	if s == "" {
		return ""
	}
	parts := strings.Split(s, "/")
	cleanSegs := make([]string, 0, len(parts))
	for _, seg := range parts {
		seg = strings.TrimSpace(seg)
		if seg == "" || seg == "." || seg == ".." || strings.Contains(seg, "..") || strings.ContainsRune(seg, ':') {
			continue
		}
		if len(seg) > 128 {
			seg = seg[:128]
		}
		cleanSegs = append(cleanSegs, seg)
		if len(cleanSegs) >= 32 {
			break
		}
	}
	candidate := strings.Join(cleanSegs, "/")
	if len(candidate) > 512 {
		candidate = strings.Trim(candidate[:512], "/")
	}
	validated, err := domain.SanitizeFolderPath(candidate)
	if err != nil {
		return ""
	}
	return validated
}

func parseBaseMIMEType(raw string) string {
	ct := strings.ToLower(strings.TrimSpace(raw))
	if semi := strings.IndexByte(ct, ';'); semi >= 0 {
		ct = strings.TrimSpace(ct[:semi])
	}
	return ct
}

func isForbiddenActiveMIME(raw string) bool {
	ct := parseBaseMIMEType(raw)
	if ct == "" {
		return false
	}
	switch ct {
	case "text/html",
		"image/svg+xml",
		"application/xhtml+xml",
		"text/xml",
		"application/xml",
		"text/javascript",
		"application/javascript",
		"application/x-javascript",
		"text/ecmascript",
		"application/ecmascript",
		"text/xsl",
		"application/xslt+xml",
		"application/x-shockwave-flash",
		"multipart/x-mixed-replace":
		return true
	}
	if strings.Contains(ct, "html") || strings.Contains(ct, "svg") || strings.Contains(ct, "script") || strings.HasSuffix(ct, "+xml") || strings.HasSuffix(ct, "/xml") {
		return true
	}
	return false
}

func safePassiveProxyMIME(upstreamCT, catalogCT, safeName string) (string, bool) {
	if isForbiddenActiveMIME(upstreamCT) || isForbiddenActiveMIME(catalogCT) {
		return "", false
	}
	switch strings.ToLower(path.Ext(safeName)) {
	case ".html", ".htm", ".xhtml", ".svg", ".svgz", ".xml", ".xsl", ".xslt", ".js", ".mjs":
		return "", false
	}

	// Require an explicit allowlisted passive MIME from the upstream peer response itself;
	// never fall back to catalog metadata when upstream omits Content-Type or serves octet-stream.
	ct := parseBaseMIMEType(upstreamCT)

	switch ct {
	case "image/png", "image/jpeg", "image/gif", "image/webp", "image/avif":
		return ct, true
	case "video/mp4", "video/webm", "video/quicktime", "video/ogg", "video/x-matroska", "video/x-m4v":
		return ct, true
	case "audio/mpeg", "audio/wav", "audio/x-wav", "audio/ogg", "audio/mp4", "audio/flac", "audio/aac", "audio/webm":
		return ct, true
	case "application/pdf":
		return "application/pdf", true
	case "text/plain", "text/markdown", "text/csv", "application/json":
		return "text/plain; charset=utf-8", true
	}
	return "", false
}

// CatalogDeleteTombstone propagates file deletions across paired LAN nodes.
type CatalogDeleteTombstone struct {
	FileID    string    `json:"file_id"`
	DeletedAt time.Time `json:"deleted_at"`
}

// CatalogSyncPayload is exchanged bidirectionally on POST /api/v1/mesh/sync/catalog.
type CatalogSyncPayload struct {
	Files      []domain.File            `json:"files"`
	Tombstones []CatalogDeleteTombstone `json:"tombstones,omitempty"`
}

// ReceiveBlobMeta carries file metadata and optional ML-KEM-1024 HPKE wrapped DEK
// alongside an encrypted GSHR v2 blob streamed between paired peers.
type ReceiveBlobMeta struct {
	File          domain.File                 `json:"file"`
	HPKEWrapped   *crypto.WrappedRecipientDEK `json:"hpke_wrapped_dek,omitempty"`
	PassphraseDEK []byte                      `json:"passphrase_wrapped_dek,omitempty"`
}

// CatalogService coordinates unified cross-node file metadata gossip, transparent remote
// downloads, and encrypted node-to-node blob pushing using ML-KEM-1024 HPKE DEK re-wrapping.
type CatalogService struct {
	mu         sync.RWMutex
	pairing    *PairingService
	registry   *PeerRegistry
	files      repository.FileRepository
	fileSvc    *service.FileService
	kemPair    *crypto.RecipientKeyPair
	tombstones map[string]time.Time
	logger     *slog.Logger
}

// NewCatalogService constructs a CatalogService with a fresh ML-KEM-1024 node transfer keypair
// and hooks into PairingService for automatic catalog synchronization on pairing.
func NewCatalogService(
	pairing *PairingService,
	registry *PeerRegistry,
	files repository.FileRepository,
	fileSvc *service.FileService,
	logger *slog.Logger,
) (*CatalogService, error) {
	kp, err := crypto.GenerateRecipientKeyPair(crypto.KEM_MLKEM1024)
	if err != nil {
		return nil, fmt.Errorf("generate node ML-KEM-1024 transfer key: %w", err)
	}

	svc := &CatalogService{
		pairing:    pairing,
		registry:   registry,
		files:      files,
		fileSvc:    fileSvc,
		kemPair:    kp,
		tombstones: make(map[string]time.Time),
		logger:     logger,
	}

	if pairing != nil {
		pairing.SetHooks(func(peer domain.TrustedPeer) {
			syncCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			if err := svc.SyncCatalogWithPeer(syncCtx, peer); err != nil && svc.logger != nil {
				svc.logger.Warn("initial mesh catalog sync after pairing failed", "peer_id", peer.NodeID, "error", err)
			}
		}, nil)
	}
	return svc, nil
}

// TransferKEMPublicKey returns this node's ML-KEM-1024 public encapsulation key for peer DEK wrapping.
func (s *CatalogService) TransferKEMPublicKey() (crypto.KEMAlgorithm, []byte) {
	return s.kemPair.Algorithm, append([]byte(nil), s.kemPair.EncapsulationKey...)
}

// HandleSyncCatalog merges incoming peer file metadata & tombstones and returns this node's catalog.
func (s *CatalogService) HandleSyncCatalog(ctx context.Context, incoming CatalogSyncPayload) (CatalogSyncPayload, error) {
	if err := s.applyPayload(ctx, incoming); err != nil {
		return CatalogSyncPayload{}, err
	}
	return s.exportLocalPayload(ctx)
}

// SyncCatalogWithPeer performs a signed ML-DSA-87 bidirectional catalog sync with a paired peer.
func (s *CatalogService) SyncCatalogWithPeer(ctx context.Context, peer domain.TrustedPeer) error {
	if s.pairing == nil || s.pairing.Signer() == nil {
		return nil
	}
	localPayload, err := s.exportLocalPayload(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(localPayload)
	if err != nil {
		return err
	}
	resp, err := DoSignedPeerJSON(ctx, s.pairing.Signer(), peer, http.MethodPost, "/api/v1/mesh/sync/catalog", body, s.pairing.Now())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("peer catalog sync returned HTTP %d", resp.StatusCode)
	}
	var peerPayload CatalogSyncPayload
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&peerPayload); err != nil {
		return fmt.Errorf("decode peer catalog sync: %w", err)
	}
	return s.applyPayload(ctx, peerPayload)
}

// BroadcastFile pushes a file metadata update to all paired peers.
func (s *CatalogService) BroadcastFile(ctx context.Context, file domain.File) {
	if s.pairing == nil || s.pairing.Peers() == nil {
		return
	}
	peers, err := s.pairing.Peers().List(ctx)
	if err != nil || len(peers) == 0 {
		return
	}
	body, err := json.Marshal(CatalogSyncPayload{Files: []domain.File{file}})
	if err != nil {
		return
	}
	for _, peer := range peers {
		resp, err := DoSignedPeerJSON(ctx, s.pairing.Signer(), peer, http.MethodPost, "/api/v1/mesh/sync/catalog", body, s.pairing.Now())
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

// BroadcastDelete records a deletion tombstone and propagates it to all paired peers.
func (s *CatalogService) BroadcastDelete(ctx context.Context, fileID string) {
	now := time.Now().UTC()
	if s.pairing != nil {
		now = s.pairing.Now()
	}
	s.mu.Lock()
	s.tombstones[fileID] = now
	s.pruneTombstonesLocked(now)
	s.mu.Unlock()

	if s.pairing == nil || s.pairing.Peers() == nil {
		return
	}
	peers, err := s.pairing.Peers().List(ctx)
	if err != nil || len(peers) == 0 {
		return
	}
	body, err := json.Marshal(CatalogSyncPayload{
		Tombstones: []CatalogDeleteTombstone{{FileID: fileID, DeletedAt: now}},
	})
	if err != nil {
		return
	}
	for _, peer := range peers {
		resp, err := DoSignedPeerJSON(ctx, s.pairing.Signer(), peer, http.MethodPost, "/api/v1/mesh/sync/catalog", body, s.pairing.Now())
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

// PushFileToPeer streams an encrypted file blob from this node to a paired target peer,
// re-wrapping managed DEKs with the target peer's ML-KEM-1024 transfer key so plaintext never leaves disk.
func (s *CatalogService) PushFileToPeer(ctx context.Context, ownerID, fileID, targetNodeID string) (*domain.File, error) {
	if s.pairing == nil || s.pairing.Peers() == nil || s.fileSvc == nil {
		return nil, errors.New("mesh catalog service not configured")
	}
	file, err := s.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	if file.StorageKey == "" {
		return nil, domain.NewValidationError("file_id", "file blob is not stored locally on this node")
	}
	peer, err := s.pairing.Peers().GetByNodeID(ctx, targetNodeID)
	if err != nil {
		return nil, err
	}

	// 1. Prepare key envelope for target peer (zero plaintext leaves this node!)
	meta := ReceiveBlobMeta{File: *file}
	switch file.EncryptionMode {
	case domain.EncryptionManaged:
		env := s.fileSvc.Envelope()
		if env == nil || !env.HasMasterKey() {
			return nil, domain.ErrEncryptionDisabled
		}
		peerAlg, peerPubKey, err := s.fetchPeerKEMKey(ctx, *peer)
		if err != nil {
			return nil, fmt.Errorf("fetch target peer ML-KEM key: %w", err)
		}
		dek, err := env.UnwrapManaged(file.WrappedDEK, []byte(file.ID))
		if err != nil {
			return nil, fmt.Errorf("unwrap local managed DEK: %w", err)
		}
		aad := crypto.BuildRecipientEnvelopeAAD(file.ID, peer.NodeID, peerAlg)
		wrapped, err := crypto.EncapsulateDEK(peerAlg, peerPubKey, dek, aad)
		for i := range dek {
			dek[i] = 0
		}
		if err != nil {
			return nil, fmt.Errorf("ML-KEM encapsulate DEK for peer: %w", err)
		}
		meta.HPKEWrapped = wrapped
	case domain.EncryptionPassphrase:
		meta.PassphraseDEK = append([]byte(nil), file.WrappedDEK...)
	}

	metaBytes, err := json.Marshal(meta)
	if err != nil {
		return nil, err
	}

	// 2. Hash raw ciphertext blob to sign the streaming transfer in O(1) RAM
	raw1, err := s.fileSvc.Storage().Get(ctx, file.StorageKey)
	if err != nil {
		return nil, err
	}
	h384 := sha512.New384()
	blobSize, err := io.Copy(h384, raw1)
	_ = raw1.Close()
	if err != nil {
		return nil, fmt.Errorf("hash encrypted blob for push: %w", err)
	}
	bodySHA384 := hex.EncodeToString(h384.Sum(nil))

	// 3. Stream raw ciphertext blob to peer over ML-DSA-87 signed RPC
	allowLoop := s.allowLoopback()
	dialURLs := orderedDialURLsForPeer(*peer, allowLoop)
	if len(dialURLs) == 0 && peerRequiresHTTPS(*peer) {
		return nil, fmt.Errorf("peer %s requires HTTPS (pinned TLS/CA) and has no valid https:// URLs", peer.NodeID)
	}
	client := newPeerHTTPClientWithLoopback(peer.CACertPEM, 5*time.Minute, allowLoop)
	var lastErr error
	for _, base := range dialURLs {
		blobStream, err := s.fileSvc.Storage().Get(ctx, file.StorageKey)
		if err != nil {
			return nil, err
		}
		target := strings.TrimRight(base, "/") + "/api/v1/mesh/rpc/receive-blob"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, blobStream)
		if err != nil {
			_ = blobStream.Close()
			lastErr = err
			continue
		}
		req.ContentLength = blobSize
		req.Header.Set("Content-Type", "application/octet-stream")
		req.Header.Set(HeaderBlobMeta, base64.RawURLEncoding.EncodeToString(metaBytes))
		if err := SignPeerRequestHash(s.pairing.Signer(), req, bodySHA384, s.pairing.Now()); err != nil {
			_ = blobStream.Close()
			return nil, err
		}

		resp, err := client.Do(req)
		_ = blobStream.Close()
		if err != nil {
			lastErr = err
			continue
		}

		if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusCreated {
			errMsg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			_ = resp.Body.Close()
			return nil, fmt.Errorf("peer receive-blob failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(errMsg)))
		}
		var updated domain.File
		decErr := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&updated)
		_ = resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("decode peer receive-blob response: %w", decErr)
		}
		// Record new replica locally and gossip to remaining peers
		file.Replicas = domain.MergeReplicas(file.Replicas, updated.Replicas)
		if err := s.files.UpsertMeshMetadata(ctx, file); err != nil {
			return nil, err
		}
		s.BroadcastFile(ctx, *file)
		return file, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no reachable URLs for target peer")
	}
	return nil, lastErr
}

// ReceiveBlob verifies an incoming ML-DSA-87 signed encrypted blob stream, decapsulates any
// ML-KEM-1024 HPKE wrapped DEK, verifies SHA-256/SHA-384 integrity, re-wraps under this node's
// STORAGE_MASTER_KEY, stores the blob locally, and updates mesh replica metadata.
func (s *CatalogService) ReceiveBlob(ctx context.Context, meta ReceiveBlobMeta, expectedBodySHA384 string, body io.Reader) (*domain.File, error) {
	if s.fileSvc == nil || s.registry == nil {
		return nil, errors.New("mesh catalog service not configured")
	}
	f := meta.File
	if !domain.IsValidUUID(f.ID) || !domain.IsValidUUID(f.OwnerID) {
		return nil, domain.NewValidationError("file", "invalid file or owner UUID")
	}
	f.Name = sanitizeMeshFilename(f.Name, "")
	if f.Name == "" {
		return nil, domain.NewValidationError("name", "must be a valid non-empty filename")
	}
	f.FolderPath = sanitizeMeshFolderPath(f.FolderPath)
	f.ContentType = stripMeshControlChars(f.ContentType, 255)
	f.Description = stripMeshControlChars(f.Description, 2000)
	if f.Size < 0 {
		return nil, domain.NewValidationError("size", "must be non-negative")
	}
	if f.Size > (1 << 40) {
		return nil, domain.ErrTooLarge
	}
	maxCipherBytes := f.Size + (f.Size/1024+4)*64 + (1 << 20)
	if f.Size > 0 {
		if err := s.fileSvc.CheckQuota(ctx, f.OwnerID, f.Size); err != nil {
			return nil, err
		}
	}

	// Spool incoming stream to a temp file while checking exact signed ciphertext SHA-384.
	tmp, err := os.CreateTemp("", "goshare-mesh-recv-*.blob")
	if err != nil {
		return nil, fmt.Errorf("create temp receive file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	bodyHasher := sha512.New384()
	written, err := io.Copy(io.MultiWriter(tmp, bodyHasher), io.LimitReader(body, maxCipherBytes+1))
	if err != nil {
		return nil, fmt.Errorf("receive blob stream: %w", err)
	}
	if written > maxCipherBytes {
		return nil, domain.ErrTooLarge
	}
	if !strings.EqualFold(hex.EncodeToString(bodyHasher.Sum(nil)), expectedBodySHA384) {
		return nil, domain.ErrUnauthorized
	}

	selfNodeID := s.registry.Self().NodeID
	var localWrappedDEK []byte

	switch f.EncryptionMode {
	case domain.EncryptionManaged:
		if meta.HPKEWrapped == nil {
			return nil, domain.NewValidationError("hpke_wrapped_dek", "required for managed file transfer")
		}
		env := s.fileSvc.Envelope()
		if env == nil || !env.HasMasterKey() {
			return nil, domain.ErrEncryptionDisabled
		}
		aad := crypto.BuildRecipientEnvelopeAAD(f.ID, selfNodeID, meta.HPKEWrapped.Algorithm)
		dek, err := crypto.DecapsulateDEK(s.kemPair.DecapsulationKey, meta.HPKEWrapped, aad)
		if err != nil {
			return nil, fmt.Errorf("ML-KEM decapsulate transferred DEK: %w", err)
		}
		defer func() {
			for i := range dek {
				dek[i] = 0
			}
		}()

		// Verify ciphertext decrypts cleanly and matches exact plaintext SHA-256 & SHA-384!
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		decR, err := crypto.NewDecryptReader(tmp, dek)
		if err != nil {
			return nil, fmt.Errorf("verify transferred GSHR stream: %w", err)
		}
		h256 := sha256.New()
		h384 := sha512.New384()
		plainN, err := io.Copy(io.MultiWriter(h256, h384), decR)
		if err != nil {
			return nil, fmt.Errorf("authenticate transferred GSHR stream: %w", err)
		}
		if plainN != f.Size ||
			(f.SHA256 != "" && !strings.EqualFold(hex.EncodeToString(h256.Sum(nil)), f.SHA256)) ||
			(f.SHA384 != "" && !strings.EqualFold(hex.EncodeToString(h384.Sum(nil)), f.SHA384)) {
			return nil, domain.NewValidationError("file", "transferred plaintext integrity digest mismatch")
		}

		localWrappedDEK, err = env.WrapManaged(dek, []byte(f.ID))
		if err != nil {
			return nil, fmt.Errorf("re-wrap managed DEK locally: %w", err)
		}
	case domain.EncryptionPassphrase:
		localWrappedDEK = append([]byte(nil), meta.PassphraseDEK...)
	case "", domain.EncryptionNone:
		if _, err := tmp.Seek(0, io.SeekStart); err != nil {
			return nil, err
		}
		h256 := sha256.New()
		h384 := sha512.New384()
		plainN, err := io.Copy(io.MultiWriter(h256, h384), tmp)
		if err != nil {
			return nil, err
		}
		if plainN != f.Size || (f.SHA256 != "" && !strings.EqualFold(hex.EncodeToString(h256.Sum(nil)), f.SHA256)) {
			return nil, domain.NewValidationError("file", "transferred plaintext digest mismatch")
		}
	}

	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	storageKey := f.OwnerID + "/" + f.ID
	if _, err := s.fileSvc.Storage().Put(ctx, storageKey, tmp); err != nil {
		return nil, fmt.Errorf("store transferred blob: %w", err)
	}

	f.StorageKey = storageKey
	f.WrappedDEK = localWrappedDEK
	f.Replicas = domain.MergeReplicas(f.Replicas, []string{selfNodeID})
	if err := s.files.UpsertMeshMetadata(ctx, &f); err != nil {
		_ = s.fileSvc.Storage().Delete(ctx, storageKey)
		return nil, err
	}
	return &f, nil
}

// ProxyDownload transparently streams a remote peer's file (preserving HTTP Range / 206 / 416)
// when the file's metadata exists locally via mesh catalog but the blob resides on a paired peer.
// Enforces TLS non-downgrade, refuses redirects, strips active Content-Type/Content-Disposition from peers,
// and forces nosniff + sandbox CSP to prevent cross-node Stored XSS.
func (s *CatalogService) ProxyDownload(ctx context.Context, w http.ResponseWriter, r *http.Request, actorID string, file *domain.File) error {
	if s.pairing == nil || s.pairing.Peers() == nil || s.registry == nil || file == nil {
		return domain.ErrNotFound
	}
	allowLoop := s.allowLoopback()
	selfID := s.registry.Self().NodeID

	safeName := sanitizeMeshFilename(file.Name, "")
	if safeName == "" {
		if domain.IsValidUUID(file.ID) {
			safeName = file.ID
		} else {
			safeName = "download.bin"
		}
	}
	wantsInline := r != nil && r.URL != nil && r.URL.Query().Get("download") != "1" &&
		(strings.HasPrefix(r.URL.Path, "/api/v1/stream/") || r.URL.Query().Get("preview") == "1")

	for _, repNodeID := range file.Replicas {
		if repNodeID == "" || strings.EqualFold(repNodeID, selfID) {
			continue
		}
		peer, err := s.pairing.Peers().GetByNodeID(ctx, repNodeID)
		if err != nil {
			continue
		}
		dialURLs := orderedDialURLsForPeer(*peer, allowLoop)
		if len(dialURLs) == 0 {
			continue
		}
		client := newPeerHTTPClientWithLoopback(peer.CACertPEM, 5*time.Minute, allowLoop)
		for _, base := range dialURLs {
			target := strings.TrimRight(base, "/") + "/api/v1/mesh/rpc/files/" + file.ID + "/download"
			method := http.MethodGet
			if r != nil && r.Method == http.MethodHead {
				method = http.MethodHead
			}
			req, err := http.NewRequestWithContext(ctx, method, target, nil)
			if err != nil {
				continue
			}
			req.Header.Set(HeaderActorID, actorID)
			if r != nil {
				for _, hdr := range []string{"Range", "If-Range", "X-File-Passphrase", "X-PQC-Decap-Key"} {
					if v := r.Header.Get(hdr); v != "" {
						req.Header.Set(hdr, v)
					}
				}
			}
			if err := SignPeerRequest(s.pairing.Signer(), req, nil, s.pairing.Now()); err != nil {
				return err
			}
			resp, err := client.Do(req)
			if err != nil {
				continue
			}
			// Never proxy or follow 3xx redirect responses from peers (prevents SSRF & open-redirect leaks).
			if resp.StatusCode >= 300 && resp.StatusCode < 400 && resp.StatusCode != http.StatusNotModified {
				_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
				_ = resp.Body.Close()
				continue
			}
			defer resp.Body.Close()

			for _, hdr := range []string{"Content-Length", "Content-Range", "Accept-Ranges", "ETag"} {
				if v := stripMeshControlChars(resp.Header.Get(hdr), 512); v != "" {
					w.Header().Set(hdr, v)
				}
			}

			dispType := "attachment"
			outCT := "application/octet-stream"
			if safeCT, ok := safePassiveProxyMIME(resp.Header.Get("Content-Type"), file.ContentType, safeName); ok {
				outCT = safeCT
				if wantsInline {
					dispType = "inline"
				}
			}
			disp := mime.FormatMediaType(dispType, map[string]string{"filename": safeName})
			if disp == "" {
				disp = "attachment"
			}
			w.Header().Set("Content-Type", outCT)
			w.Header().Set("Content-Disposition", disp)
			w.Header().Set("Content-Security-Policy", proxyDownloadCSP)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", "no-store")
			w.Header().Set("X-GoShare-Served-By", peer.NodeID)
			w.WriteHeader(resp.StatusCode)
			if method != http.MethodHead {
				_, _ = io.Copy(w, resp.Body)
			}
			return nil
		}
	}
	return domain.ErrNotFound
}

func (s *CatalogService) fetchPeerKEMKey(ctx context.Context, peer domain.TrustedPeer) (crypto.KEMAlgorithm, []byte, error) {
	resp, err := DoSignedPeerJSON(ctx, s.pairing.Signer(), peer, http.MethodPost, "/api/v1/mesh/rpc/kem-key", nil, s.pairing.Now())
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", nil, fmt.Errorf("peer kem-key returned HTTP %d", resp.StatusCode)
	}
	var out struct {
		Algorithm string `json:"algorithm"`
		PublicKey []byte `json:"public_key"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", nil, err
	}
	alg, err := crypto.ParseKEMAlgorithm(out.Algorithm)
	if err != nil {
		return "", nil, err
	}
	if err := crypto.ValidateRecipientPublicKey(alg, out.PublicKey); err != nil {
		return "", nil, err
	}
	return alg, out.PublicKey, nil
}

func (s *CatalogService) exportLocalPayload(ctx context.Context) (CatalogSyncPayload, error) {
	allFiles, err := s.files.ListAll(ctx)
	if err != nil {
		return CatalogSyncPayload{}, err
	}
	s.mu.RLock()
	tombs := make([]CatalogDeleteTombstone, 0, len(s.tombstones))
	for id, ts := range s.tombstones {
		tombs = append(tombs, CatalogDeleteTombstone{FileID: id, DeletedAt: ts})
	}
	s.mu.RUnlock()

	// Never leak local StorageKey or WrappedDEK in catalog gossip.
	sanitized := make([]domain.File, 0, len(allFiles))
	for _, f := range allFiles {
		f.StorageKey = ""
		f.WrappedDEK = nil
		sanitized = append(sanitized, f)
	}
	return CatalogSyncPayload{Files: sanitized, Tombstones: tombs}, nil
}

func (s *CatalogService) applyPayload(ctx context.Context, payload CatalogSyncPayload) error {
	now := time.Now().UTC()
	if s.pairing != nil {
		now = s.pairing.Now()
	}

	s.mu.Lock()
	for _, t := range payload.Tombstones {
		if !domain.IsValidUUID(t.FileID) || t.DeletedAt.IsZero() {
			continue
		}
		if prev, ok := s.tombstones[t.FileID]; !ok || t.DeletedAt.After(prev) {
			s.tombstones[t.FileID] = t.DeletedAt
		}
	}
	s.pruneTombstonesLocked(now)
	s.mu.Unlock()

	for _, t := range payload.Tombstones {
		if !domain.IsValidUUID(t.FileID) || t.DeletedAt.IsZero() {
			continue
		}
		if f, err := s.files.GetByID(ctx, t.FileID); err == nil {
			if !f.UpdatedAt.After(t.DeletedAt) {
				_ = s.files.Delete(ctx, f.ID)
				if f.StorageKey != "" && s.fileSvc != nil {
					_ = s.fileSvc.Storage().Delete(ctx, f.StorageKey)
				}
			}
		}
	}

	for _, f := range payload.Files {
		if !domain.IsValidUUID(f.ID) || !domain.IsValidUUID(f.OwnerID) {
			continue
		}
		s.mu.RLock()
		deletedAt, deleted := s.tombstones[f.ID]
		s.mu.RUnlock()
		if deleted && !f.UpdatedAt.After(deletedAt) {
			continue
		}
		// Never trust StorageKey/WrappedDEK or unsanitized path/filename fields from remote metadata gossip.
		f.StorageKey = ""
		f.WrappedDEK = nil
		f.Name = sanitizeMeshFilename(f.Name, f.ID)
		f.FolderPath = sanitizeMeshFolderPath(f.FolderPath)
		f.ContentType = stripMeshControlChars(f.ContentType, 255)
		f.Description = stripMeshControlChars(f.Description, 2000)
		if err := s.files.UpsertMeshMetadata(ctx, &f); err != nil {
			return err
		}
	}
	return nil
}

func (s *CatalogService) pruneTombstonesLocked(now time.Time) {
	cutoff := now.Add(-tombstoneRetention)
	for id, ts := range s.tombstones {
		if ts.Before(cutoff) {
			delete(s.tombstones, id)
		}
	}
	if len(s.tombstones) <= maxCatalogTombstones {
		return
	}
	type tombstoneEntry struct {
		id string
		ts time.Time
	}
	entries := make([]tombstoneEntry, 0, len(s.tombstones))
	for id, ts := range s.tombstones {
		entries = append(entries, tombstoneEntry{id: id, ts: ts})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].ts.Equal(entries[j].ts) {
			return entries[i].id < entries[j].id
		}
		return entries[i].ts.Before(entries[j].ts)
	})
	excess := len(s.tombstones) - maxCatalogTombstones
	for i := 0; i < excess; i++ {
		delete(s.tombstones, entries[i].id)
	}
}
