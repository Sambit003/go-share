package mesh

import (
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-share/internal/domain"
	"go-share/internal/updater"
)

const (
	defaultUpdateStatusTimeout = 15 * time.Second
	defaultUpdateRelayTimeout  = 5 * time.Minute
	maxPeerStatusResponseBytes = 256 << 10
	maxPeerErrorResponseBytes  = 8 << 10
)

var emptyBodySHA384Hex = func() string {
	sum := sha512.Sum384(nil)
	return hex.EncodeToString(sum[:])
}()

var _ updater.PeerClient = (*UpdatePeerClient)(nil)

// UpdatePeerClient implements updater.PeerClient over ML-DSA-87 signed, pinned-CA mTLS/HTTPS
// mesh peer RPCs (/api/v1/mesh/update/status and /api/v1/mesh/update/apply).
type UpdatePeerClient struct {
	registry      *PeerRegistry
	pairing       *PairingService
	resolver      *LocalFirstResolver
	statusTimeout time.Duration
	relayTimeout  time.Duration
}

// NewUpdatePeerClient constructs a peer client for orchestrated rolling mesh updates.
func NewUpdatePeerClient(registry *PeerRegistry, pairing *PairingService, resolver *LocalFirstResolver) *UpdatePeerClient {
	return &UpdatePeerClient{
		registry:      registry,
		pairing:       pairing,
		resolver:      resolver,
		statusTimeout: defaultUpdateStatusTimeout,
		relayTimeout:  defaultUpdateRelayTimeout,
	}
}

func (c *UpdatePeerClient) allowLoopback(nodeIDs ...string) bool {
	if c.pairing != nil && c.pairing.allowLoopback() {
		return true
	}
	if c.registry != nil && c.registry.allowLoopback() {
		return true
	}
	return isLoopbackTestAllowed(nodeIDs...)
}

func (c *UpdatePeerClient) dialClientForPeer(peer domain.TrustedPeer, timeout time.Duration, allowLoop bool) *http.Client {
	client := newPeerHTTPClientWithLoopback(peer.CACertPEM, timeout, allowLoop)
	if c.resolver == nil {
		return client
	}
	var tr *http.Transport
	switch rt := client.Transport.(type) {
	case *http.Transport:
		tr = rt
	case *httpsEnforcingRoundTripper:
		tr, _ = rt.base.(*http.Transport)
	}
	if tr == nil {
		return client
	}
	safeDial := tr.DialContext
	tr.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
		if host, _, err := net.SplitHostPort(addr); err == nil && IsLocalAlias(host) {
			return c.resolver.DialContext(ctx, network, addr)
		}
		return safeDial(ctx, network, addr)
	}
	if tr.TLSClientConfig != nil {
		tr.TLSClientConfig = c.resolver.TLSConfig(tr.TLSClientConfig)
	}
	return client
}

// ListOnlinePeers queries PeerRegistry and returns paired, currently online peers
// (excluding self), cross-checked against TrustedPeerRepository when available.
func (c *UpdatePeerClient) ListOnlinePeers(ctx context.Context) ([]updater.PeerDescriptor, error) {
	if c.registry == nil {
		return nil, nil
	}
	selfID := strings.ToLower(strings.TrimSpace(c.registry.Self().NodeID))

	var trustedSet map[string]domain.TrustedPeer
	if c.pairing != nil && c.pairing.Peers() != nil {
		trusted, err := c.pairing.Peers().List(ctx)
		if err != nil {
			return nil, fmt.Errorf("list trusted mesh peers: %w", err)
		}
		trustedSet = make(map[string]domain.TrustedPeer, len(trusted))
		for _, tp := range trusted {
			id := strings.ToLower(strings.TrimSpace(tp.NodeID))
			if id != "" {
				trustedSet[id] = tp
			}
		}
	}

	rawPeers := c.registry.ListPeers()
	out := make([]updater.PeerDescriptor, 0, len(rawPeers))
	for _, p := range rawPeers {
		id := strings.TrimSpace(p.NodeID)
		if id == "" || strings.EqualFold(id, selfID) {
			continue
		}
		if !p.Paired || !p.Online {
			continue
		}
		if trustedSet != nil {
			tp, ok := trustedSet[strings.ToLower(id)]
			if !ok {
				continue
			}
			if strings.TrimSpace(p.Name) == "" {
				p.Name = tp.Name
			}
		}
		out = append(out, updater.PeerDescriptor{
			NodeID: id,
			Name:   strings.TrimSpace(p.Name),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		ni, nj := strings.ToLower(out[i].Name), strings.ToLower(out[j].Name)
		if ni != nj {
			return ni < nj
		}
		return out[i].NodeID < out[j].NodeID
	})
	return out, nil
}

// GetPeerUpdateStatus sends an ML-DSA-87 signed GET /api/v1/mesh/update/status RPC to nodeID.
func (c *UpdatePeerClient) GetPeerUpdateStatus(ctx context.Context, nodeID string) (*updater.PeerUpdateStatus, error) {
	if c.pairing == nil || c.pairing.Peers() == nil || c.pairing.Signer() == nil {
		return nil, errors.New("mesh pairing service is not configured")
	}
	peer, err := c.pairing.Peers().GetByNodeID(ctx, strings.TrimSpace(nodeID))
	if err != nil {
		return nil, fmt.Errorf("lookup paired peer %s: %w", nodeID, err)
	}

	allowLoop := c.allowLoopback(c.pairing.Signer().KeyID(), peer.NodeID)
	requireHTTPS := peerRequiresHTTPS(*peer)
	dialURLs := orderedDialURLsForPeer(*peer, allowLoop)
	if len(dialURLs) == 0 {
		if requireHTTPS {
			return nil, fmt.Errorf("peer %s requires HTTPS (pinned TLS/CA) and has no valid https:// URLs", peer.NodeID)
		}
		return nil, fmt.Errorf("peer %s has no reachable URLs", peer.NodeID)
	}

	timeout := c.statusTimeout
	if timeout <= 0 {
		timeout = defaultUpdateStatusTimeout
	}
	client := c.dialClientForPeer(*peer, timeout, allowLoop)

	var lastErr error
	for _, base := range dialURLs {
		if requireHTTPS && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(base)), "https://") {
			continue
		}
		target := strings.TrimRight(base, "/") + "/api/v1/mesh/update/status"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			lastErr = err
			continue
		}
		if err := SignPeerRequestHash(c.pairing.Signer(), req, emptyBodySHA384Hex, c.pairing.Now()); err != nil {
			return nil, err
		}

		resp, err := client.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		if resp.StatusCode != http.StatusOK {
			errBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxPeerErrorResponseBytes))
			_ = resp.Body.Close()
			return nil, formatPeerHTTPError("peer update status", resp.StatusCode, errBody)
		}

		var st updater.PeerUpdateStatus
		decErr := json.NewDecoder(io.LimitReader(resp.Body, maxPeerStatusResponseBytes)).Decode(&st)
		_ = resp.Body.Close()
		if decErr != nil {
			return nil, fmt.Errorf("decode peer update status from %s: %w", peer.NodeID, decErr)
		}
		return &st, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no reachable endpoints for peer %s", peer.NodeID)
	}
	return nil, lastErr
}

// RelayApply streams a coordinator-verified release archive and checksums/manifest to nodeID via
// POST /api/v1/mesh/update/apply. The multipart body is assembled into a bounded temp file so its
// exact SHA-384 digest can be ML-DSA-87 signed without buffering large archives in RAM.
func (c *UpdatePeerClient) RelayApply(ctx context.Context, nodeID string, payload updater.RelayPayload) error {
	if c.pairing == nil || c.pairing.Peers() == nil || c.pairing.Signer() == nil {
		return errors.New("mesh pairing service is not configured")
	}
	tag := strings.TrimSpace(payload.TargetVersion)
	assetName := strings.TrimSpace(payload.AssetName)
	archivePath := strings.TrimSpace(payload.ArchivePath)
	if tag == "" || assetName == "" || archivePath == "" {
		return errors.New("relay payload requires target_version, asset_name, and archive_path")
	}

	peer, err := c.pairing.Peers().GetByNodeID(ctx, strings.TrimSpace(nodeID))
	if err != nil {
		return fmt.Errorf("lookup paired peer %s: %w", nodeID, err)
	}

	allowLoop := c.allowLoopback(c.pairing.Signer().KeyID(), peer.NodeID)
	requireHTTPS := peerRequiresHTTPS(*peer)
	dialURLs := orderedDialURLsForPeer(*peer, allowLoop)
	if len(dialURLs) == 0 {
		if requireHTTPS {
			return fmt.Errorf("peer %s requires HTTPS (pinned TLS/CA) and has no valid https:// URLs", peer.NodeID)
		}
		return fmt.Errorf("peer %s has no reachable URLs", peer.NodeID)
	}

	tmpPath, contentType, bodySize, bodySHA384, err := buildRelayedMultipartFile(payload)
	if err != nil {
		return err
	}
	defer os.Remove(tmpPath)

	timeout := c.relayTimeout
	if timeout <= 0 {
		timeout = defaultUpdateRelayTimeout
	}
	client := c.dialClientForPeer(*peer, timeout, allowLoop)

	var lastErr error
	for _, base := range dialURLs {
		if requireHTTPS && !strings.HasPrefix(strings.ToLower(strings.TrimSpace(base)), "https://") {
			continue
		}
		bodyFile, err := os.Open(tmpPath)
		if err != nil {
			return fmt.Errorf("open multipart relay payload: %w", err)
		}
		target := strings.TrimRight(base, "/") + "/api/v1/mesh/update/apply"
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bodyFile)
		if err != nil {
			_ = bodyFile.Close()
			lastErr = err
			continue
		}
		req.ContentLength = bodySize
		req.Header.Set("Content-Type", contentType)
		if err := SignPeerRequestHash(c.pairing.Signer(), req, bodySHA384, c.pairing.Now()); err != nil {
			_ = bodyFile.Close()
			return err
		}

		resp, err := client.Do(req)
		_ = bodyFile.Close()
		if err != nil {
			lastErr = err
			continue
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, maxPeerErrorResponseBytes))
		_ = resp.Body.Close()

		if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK {
			return nil
		}
		return formatPeerHTTPError("peer relay apply", resp.StatusCode, respBody)
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("no reachable endpoints for peer %s", peer.NodeID)
	}
	return lastErr
}

type countingWriter struct {
	w io.Writer
	n int64
}

func (cw *countingWriter) Write(p []byte) (int, error) {
	n, err := cw.w.Write(p)
	cw.n += int64(n)
	return n, err
}

func buildRelayedMultipartFile(payload updater.RelayPayload) (tmpPath, contentType string, bodySize int64, bodySHA384 string, err error) {
	srcFile, err := os.Open(payload.ArchivePath)
	if err != nil {
		return "", "", 0, "", fmt.Errorf("open release archive %s: %w", payload.ArchivePath, err)
	}
	defer srcFile.Close()

	fi, err := srcFile.Stat()
	if err != nil {
		return "", "", 0, "", fmt.Errorf("stat release archive: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return "", "", 0, "", errors.New("refusing non-regular release archive file")
	}
	if fi.Size() <= 0 || fi.Size() > updater.MaxUpdateArchiveSize {
		return "", "", 0, "", fmt.Errorf("release archive size %d is out of bounds (max %d)", fi.Size(), updater.MaxUpdateArchiveSize)
	}
	if len(payload.SumsBytes) > updater.MaxUpdateMetadataSize {
		return "", "", 0, "", fmt.Errorf("SHA384SUMS.txt exceeds %d byte cap", updater.MaxUpdateMetadataSize)
	}
	if len(payload.ManifestBytes) > updater.MaxUpdateMetadataSize {
		return "", "", 0, "", fmt.Errorf("SHA384SUMS.manifest.json exceeds %d byte cap", updater.MaxUpdateMetadataSize)
	}

	tmp, err := os.CreateTemp("", "goshare-update-relay-*.multipart")
	if err != nil {
		return "", "", 0, "", fmt.Errorf("create relay multipart temp file: %w", err)
	}
	tmpPath = tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h384 := sha512.New384()
	cw := &countingWriter{w: io.MultiWriter(tmp, h384)}
	mw := multipart.NewWriter(cw)

	writeField := func(name, val string) error {
		return mw.WriteField(name, val)
	}
	if err := writeField("tag", strings.TrimSpace(payload.TargetVersion)); err != nil {
		_ = tmp.Close()
		return "", "", 0, "", err
	}
	if err := writeField("asset_name", strings.TrimSpace(payload.AssetName)); err != nil {
		_ = tmp.Close()
		return "", "", 0, "", err
	}
	if err := writeField("force", strconv.FormatBool(payload.Force)); err != nil {
		_ = tmp.Close()
		return "", "", 0, "", err
	}
	if len(payload.SumsBytes) > 0 {
		if err := writeField("sums", string(payload.SumsBytes)); err != nil {
			_ = tmp.Close()
			return "", "", 0, "", err
		}
	}
	if len(payload.ManifestBytes) > 0 {
		if err := writeField("manifest", string(payload.ManifestBytes)); err != nil {
			_ = tmp.Close()
			return "", "", 0, "", err
		}
	}

	part, err := mw.CreateFormFile("archive", filepath.Base(payload.AssetName))
	if err != nil {
		_ = tmp.Close()
		return "", "", 0, "", err
	}
	copied, err := io.Copy(part, io.LimitReader(srcFile, updater.MaxUpdateArchiveSize+1))
	if err != nil {
		_ = tmp.Close()
		return "", "", 0, "", fmt.Errorf("write archive into relay payload: %w", err)
	}
	if copied > updater.MaxUpdateArchiveSize {
		_ = tmp.Close()
		return "", "", 0, "", fmt.Errorf("release archive exceeds %d MiB limit", updater.MaxUpdateArchiveSize>>20)
	}
	if err := mw.Close(); err != nil {
		_ = tmp.Close()
		return "", "", 0, "", err
	}
	if err := tmp.Close(); err != nil {
		return "", "", 0, "", err
	}

	cleanup = false
	return tmpPath, mw.FormDataContentType(), cw.n, hex.EncodeToString(h384.Sum(nil)), nil
}

func formatPeerHTTPError(op string, statusCode int, body []byte) error {
	var apiErr struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if json.Unmarshal(body, &apiErr) == nil && strings.TrimSpace(apiErr.Error) != "" {
		return fmt.Errorf("%s failed (HTTP %d): %s", op, statusCode, strings.TrimSpace(apiErr.Error))
	}
	msg := strings.TrimSpace(string(body))
	if msg != "" {
		return fmt.Errorf("%s failed (HTTP %d): %s", op, statusCode, msg)
	}
	return fmt.Errorf("%s failed (HTTP %d)", op, statusCode)
}
