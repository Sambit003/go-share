package mesh

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/lan"
)

const (
	// ContextPeerDirectory is the FIPS 204 domain-separation context for ML-DSA-87 peer directory records.
	ContextPeerDirectory = "goshare-peer-dir-v1"

	// EnvPeerDirectoryFile overrides the default on-disk peer-directory.json cache path (intended for tests and custom configs).
	EnvPeerDirectoryFile = "GOSHARE_PEER_DIRECTORY_FILE"

	// DefaultPeerDirectoryTTL is the default validity lifetime for a signed PeerDirectoryRecord.
	DefaultPeerDirectoryTTL = 24 * time.Hour

	// MaxPeerDirectoryTTL is the hard maximum validity lifetime permitted on any PeerDirectoryRecord.
	MaxPeerDirectoryTTL = 24 * time.Hour

	// MaxPeerDirectoryClockSkew bounds future IssuedAt drift when verifying peer directory records.
	MaxPeerDirectoryClockSkew = 5 * time.Minute

	peerDirectoryFileVersion = 1
)

var (
	// ErrInvalidPeerSignature is returned when a PeerDirectoryRecord fails ML-DSA-87 signature verification
	// or carries malformed signature/key material.
	ErrInvalidPeerSignature = errors.New("invalid ML-DSA-87 peer directory signature")

	// ErrPeerRecordExpired is returned when a cryptographically valid PeerDirectoryRecord is expired
	// or has an invalid validity window.
	ErrPeerRecordExpired = errors.New("peer directory record has expired")

	// ErrUntrustedPeer is returned when a PeerDirectoryRecord references a node with no pinned ML-DSA-87 public key.
	ErrUntrustedPeer = errors.New("untrusted peer node: no pinned ML-DSA-87 public key")

	// ErrPeerKeyMismatch is returned when an attempt is made to replace an already-pinned peer key with a different key.
	ErrPeerKeyMismatch = errors.New("pinned ML-DSA-87 public key mismatch for peer node")

	// ErrStalePeerRecord is returned when a newer signed PeerDirectoryRecord for the same node is already cached.
	ErrStalePeerRecord = errors.New("stale peer directory record (older issued_at than cached record)")

	// ErrPeerAliasConflict is returned when a peer attempts to claim a .local alias
	// already bound to a different pinned node whose directory record has not expired.
	ErrPeerAliasConflict = errors.New("peer local alias conflict: already claimed by another unexpired peer")
)

// PeerDirectoryRecord is an ML-DSA-87 signed endpoint advertisement binding a paired Go-Share node's
// `.local` alias to its direct LAN addresses, WAN overlay addresses/FQDN, and TLS certificate SHA-256 pin.
type PeerDirectoryRecord struct {
	NodeID           string    `json:"node_id"`
	LocalAlias       string    `json:"local_alias"`
	LANAddrs         []string  `json:"lan_addrs"`
	OverlayAddrs     []string  `json:"overlay_addrs"`
	OverlayFQDN      string    `json:"overlay_fqdn,omitempty"`
	CertSHA256       string    `json:"cert_sha256,omitempty"`
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"`
	SignatureMLDSA87 string    `json:"signature_mldsa87"`
}

// Clone returns a deep copy of PeerDirectoryRecord.
func (r PeerDirectoryRecord) Clone() PeerDirectoryRecord {
	cp := r
	if r.LANAddrs != nil {
		cp.LANAddrs = append([]string(nil), r.LANAddrs...)
	} else {
		cp.LANAddrs = []string{}
	}
	if r.OverlayAddrs != nil {
		cp.OverlayAddrs = append([]string(nil), r.OverlayAddrs...)
	} else {
		cp.OverlayAddrs = []string{}
	}
	return cp
}

// NormalizeLocalAlias lowercases, trims whitespace, and strips any trailing DNS root dot
// from a local alias or hostname (e.g. "GoShare-Studio.LOCAL." -> "goshare-studio.local").
func NormalizeLocalAlias(raw string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(raw), "."))
}

// IsLocalAlias reports whether host ends with the RFC 6762 ".local" pseudo-TLD.
func IsLocalAlias(host string) bool {
	norm := NormalizeLocalAlias(host)
	return strings.HasSuffix(norm, ".local") && len(norm) > len(".local") && !strings.HasPrefix(norm, ".")
}

// IsOverlayHostname reports whether host belongs to a recognized private WAN overlay DNS suffix
// such as Tailscale MagicDNS (".ts.net") or RFC 9476 private-use (".internal").
func IsOverlayHostname(host string) bool {
	norm := NormalizeLocalAlias(host)
	if norm == "" || strings.HasPrefix(norm, ".") {
		return false
	}
	return (strings.HasSuffix(norm, ".ts.net") && len(norm) > len(".ts.net")) ||
		(strings.HasSuffix(norm, ".internal") && len(norm) > len(".internal"))
}

// CertSHA256FromDER computes the lowercase hex SHA-256 fingerprint of a raw DER-encoded X.509 certificate.
func CertSHA256FromDER(der []byte) string {
	if len(der) == 0 {
		return ""
	}
	sum := sha256.Sum256(der)
	return hex.EncodeToString(sum[:])
}

// CertSHA256FromPEM parses the first CERTIFICATE block in pemData and returns its lowercase hex SHA-256 fingerprint.
func CertSHA256FromPEM(pemData []byte) string {
	rest := bytes.TrimSpace(pemData)
	for len(rest) > 0 {
		block, next := pem.Decode(rest)
		if block == nil {
			return ""
		}
		if block.Type == "CERTIFICATE" && len(block.Bytes) > 0 {
			return CertSHA256FromDER(block.Bytes)
		}
		rest = next
	}
	return ""
}

// SplitPeerEndpoints partitions a node's advertised URLs into sorted direct LAN host:port endpoints,
// sorted WAN overlay host:port endpoints (matched against lan.OverlayCIDRs()), and an optional
// overlay FQDN (e.g. "goshare-studio.tailnet.ts.net"). Loopback and ".local" URLs are omitted.
func SplitPeerEndpoints(urls []string, defaultPort string) (lanAddrs []string, overlayAddrs []string, overlayFQDN string) {
	lanSet := make(map[string]struct{})
	ovSet := make(map[string]struct{})
	var fqdnCandidates []string

	defPort := strings.TrimSpace(defaultPort)
	for _, raw := range urls {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		host, port := parseEndpointHostPort(s, defPort)
		if host == "" {
			continue
		}
		normHost := NormalizeLocalAlias(host)
		if normHost == "" || normHost == "localhost" || IsLocalAlias(normHost) {
			continue
		}
		if addr, err := netip.ParseAddr(normHost); err == nil {
			addr = addr.Unmap()
			if addr.IsLoopback() || addr.IsUnspecified() || addr.IsMulticast() || addr.IsLinkLocalUnicast() || addr.IsLinkLocalMulticast() {
				continue
			}
			hp := addr.String()
			if port != "" {
				hp = net.JoinHostPort(addr.String(), port)
			}
			if lan.ContainsAddr(lan.OverlayCIDRs(), addr) {
				ovSet[hp] = struct{}{}
			} else if addr.IsPrivate() {
				lanSet[hp] = struct{}{}
			}
			continue
		}
		if IsOverlayHostname(normHost) {
			fqdnCandidates = append(fqdnCandidates, normHost)
		}
	}

	lanAddrs = sortedKeys(lanSet)
	overlayAddrs = sortedKeys(ovSet)
	if len(fqdnCandidates) > 0 {
		sort.Strings(fqdnCandidates)
		overlayFQDN = fqdnCandidates[0]
	}
	return lanAddrs, overlayAddrs, overlayFQDN
}

func parseEndpointHostPort(raw, defaultPort string) (host, port string) {
	if strings.Contains(raw, "://") {
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			return "", ""
		}
		host = u.Hostname()
		port = u.Port()
		if port == "" {
			switch strings.ToLower(u.Scheme) {
			case "https":
				port = "443"
			case "http":
				port = "80"
			default:
				port = defaultPort
			}
		}
		return host, port
	}
	if h, p, err := net.SplitHostPort(raw); err == nil {
		return h, p
	}
	return raw, defaultPort
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func canonicalSortedStrings(in []string) []string {
	if len(in) == 0 {
		return []string{}
	}
	seen := make(map[string]struct{}, len(in))
	out := make([]string, 0, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if _, dup := seen[s]; dup {
			continue
		}
		seen[s] = struct{}{}
		out = append(out, s)
	}
	sort.Strings(out)
	return out
}

func hasForbiddenCanonicalChars(s string) bool {
	return strings.ContainsAny(s, "\r\n,")
}

func deriveNodeIDFromMLDSA87PubKey(pubKeyBytes []byte) (string, error) {
	if _, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pubKeyBytes); err != nil {
		return "", err
	}
	sum := sha512.Sum384(pubKeyBytes)
	return hex.EncodeToString(sum[:8]), nil
}

func parsePeerEndpointAddr(raw string) (netip.Addr, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return netip.Addr{}, errors.New("endpoint address must not be empty")
	}
	if hasForbiddenCanonicalChars(s) {
		return netip.Addr{}, errors.New("endpoint address contains forbidden canonical characters")
	}
	host, portStr, err := net.SplitHostPort(s)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("endpoint address %q must be host:port: %w", s, err)
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("endpoint address %q host must be a valid IP literal: %w", s, err)
	}
	unmapped := addr.Unmap()
	if !unmapped.IsValid() || unmapped.IsUnspecified() || unmapped.IsMulticast() {
		return netip.Addr{}, fmt.Errorf("endpoint address %q must not be unspecified or multicast", s)
	}
	if unmapped.IsLoopback() {
		return netip.Addr{}, fmt.Errorf("endpoint address %q must not be a loopback address", s)
	}
	if unmapped.IsLinkLocalUnicast() || unmapped.IsLinkLocalMulticast() {
		return netip.Addr{}, fmt.Errorf("endpoint address %q must not be link-local or cloud metadata", s)
	}
	if unmapped.Is4() {
		b := unmapped.As4()
		if b[0] == 0 || b == [4]byte{255, 255, 255, 255} {
			return netip.Addr{}, fmt.Errorf("endpoint address %q must not be zero-network or broadcast", s)
		}
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return netip.Addr{}, fmt.Errorf("endpoint address %q must have a valid numeric port (1..65535)", s)
	}
	return unmapped, nil
}

func validatePeerLANEndpointAddr(raw string) error {
	addr, err := parsePeerEndpointAddr(raw)
	if err != nil {
		return err
	}
	if !addr.IsPrivate() || lan.ContainsAddr(lan.OverlayCIDRs(), addr) {
		return fmt.Errorf("LAN endpoint %q must be a private RFC 1918 or RFC 4193 LAN address", strings.TrimSpace(raw))
	}
	return nil
}

func validatePeerOverlayEndpointAddr(raw string) error {
	addr, err := parsePeerEndpointAddr(raw)
	if err != nil {
		return err
	}
	if !lan.ContainsAddr(lan.OverlayCIDRs(), addr) && !(addr.Is6() && addr.IsPrivate()) {
		return fmt.Errorf("overlay endpoint %q must be a valid WAN overlay (CGNAT/ULA) address", strings.TrimSpace(raw))
	}
	return nil
}

func validatePeerDirectoryFields(rec PeerDirectoryRecord) error {
	if strings.TrimSpace(rec.NodeID) == "" {
		return errors.New("node_id is required")
	}
	if hasForbiddenCanonicalChars(rec.NodeID) ||
		hasForbiddenCanonicalChars(rec.LocalAlias) ||
		hasForbiddenCanonicalChars(rec.OverlayFQDN) ||
		hasForbiddenCanonicalChars(rec.CertSHA256) {
		return errors.New("peer directory record field contains forbidden canonical characters")
	}
	if !IsLocalAlias(rec.LocalAlias) {
		return errors.New("local_alias must be a valid .local hostname")
	}
	if strings.TrimSpace(rec.OverlayFQDN) != "" && !IsOverlayHostname(rec.OverlayFQDN) {
		return errors.New("overlay_fqdn must be a valid .ts.net or .internal hostname")
	}
	for _, a := range rec.LANAddrs {
		if err := validatePeerLANEndpointAddr(a); err != nil {
			return fmt.Errorf("invalid lan_addrs entry: %w", err)
		}
	}
	for _, a := range rec.OverlayAddrs {
		if err := validatePeerOverlayEndpointAddr(a); err != nil {
			return fmt.Errorf("invalid overlay_addrs entry: %w", err)
		}
	}
	if fp := strings.TrimSpace(rec.CertSHA256); fp != "" {
		if len(fp) != 64 {
			return errors.New("cert_sha256 must be a 64-character hex SHA-256 digest")
		}
		if _, err := hex.DecodeString(fp); err != nil {
			return errors.New("cert_sha256 must be valid hexadecimal")
		}
	}
	return nil
}

// CanonicalPeerDirectoryPayload builds the deterministic domain-separated signing message
// ("goshare-peer-dir-v1\n...") with sorted address slices and UTC RFC3339 timestamps.
// Raw JSON is never signed directly.
func CanonicalPeerDirectoryPayload(rec PeerDirectoryRecord) []byte {
	nodeID := strings.ToLower(strings.TrimSpace(rec.NodeID))
	localAlias := NormalizeLocalAlias(rec.LocalAlias)
	lanAddrs := canonicalSortedStrings(rec.LANAddrs)
	overlayAddrs := canonicalSortedStrings(rec.OverlayAddrs)
	overlayFQDN := NormalizeLocalAlias(rec.OverlayFQDN)
	certSHA256 := strings.ToLower(strings.TrimSpace(rec.CertSHA256))

	var issuedStr, expiresStr string
	if !rec.IssuedAt.IsZero() {
		issuedStr = rec.IssuedAt.UTC().Truncate(time.Second).Format(time.RFC3339)
	}
	if !rec.ExpiresAt.IsZero() {
		expiresStr = rec.ExpiresAt.UTC().Truncate(time.Second).Format(time.RFC3339)
	}

	var b strings.Builder
	b.Grow(256)
	b.WriteString(ContextPeerDirectory)
	b.WriteByte('\n')
	b.WriteString("node_id=")
	b.WriteString(nodeID)
	b.WriteByte('\n')
	b.WriteString("local_alias=")
	b.WriteString(localAlias)
	b.WriteByte('\n')
	b.WriteString("lan_addrs=")
	b.WriteString(strings.Join(lanAddrs, ","))
	b.WriteByte('\n')
	b.WriteString("overlay_addrs=")
	b.WriteString(strings.Join(overlayAddrs, ","))
	b.WriteByte('\n')
	b.WriteString("overlay_fqdn=")
	b.WriteString(overlayFQDN)
	b.WriteByte('\n')
	b.WriteString("cert_sha256=")
	b.WriteString(certSHA256)
	b.WriteByte('\n')
	b.WriteString("issued_at=")
	b.WriteString(issuedStr)
	b.WriteByte('\n')
	b.WriteString("expires_at=")
	b.WriteString(expiresStr)
	b.WriteByte('\n')
	return []byte(b.String())
}

// SignPeerDirectoryRecord normalizes rec and signs its canonical payload using the node's
// stdlib crypto/mldsa ML-DSA-87 identity signer.
func SignPeerDirectoryRecord(signer crypto.Signer, rec *PeerDirectoryRecord) error {
	if signer == nil {
		return errors.New("ML-DSA-87 signer is required")
	}
	if signer.Algorithm() != crypto.SignMLDSA87 {
		return fmt.Errorf("peer directory requires %s signer, got %s", crypto.SignMLDSA87, signer.Algorithm())
	}
	if rec == nil {
		return errors.New("peer directory record is required")
	}

	if strings.TrimSpace(rec.NodeID) == "" {
		rec.NodeID = signer.KeyID()
	} else if !strings.EqualFold(strings.TrimSpace(rec.NodeID), signer.KeyID()) {
		return fmt.Errorf("record node_id %q does not match signer key_id %q", rec.NodeID, signer.KeyID())
	} else {
		rec.NodeID = strings.ToLower(strings.TrimSpace(rec.NodeID))
	}

	rec.LocalAlias = NormalizeLocalAlias(rec.LocalAlias)
	rec.LANAddrs = canonicalSortedStrings(rec.LANAddrs)
	rec.OverlayAddrs = canonicalSortedStrings(rec.OverlayAddrs)
	rec.OverlayFQDN = NormalizeLocalAlias(rec.OverlayFQDN)
	rec.CertSHA256 = strings.ToLower(strings.TrimSpace(rec.CertSHA256))

	if rec.IssuedAt.IsZero() {
		rec.IssuedAt = time.Now().UTC()
	}
	rec.IssuedAt = rec.IssuedAt.UTC().Truncate(time.Second)
	if rec.ExpiresAt.IsZero() {
		rec.ExpiresAt = rec.IssuedAt.Add(DefaultPeerDirectoryTTL)
	}
	rec.ExpiresAt = rec.ExpiresAt.UTC().Truncate(time.Second)
	if !rec.ExpiresAt.After(rec.IssuedAt) {
		return errors.New("expires_at must be after issued_at")
	}
	if rec.ExpiresAt.Sub(rec.IssuedAt) > MaxPeerDirectoryTTL {
		return fmt.Errorf("expires_at exceeds maximum allowed TTL (%s)", MaxPeerDirectoryTTL)
	}
	if err := validatePeerDirectoryFields(*rec); err != nil {
		return err
	}

	payload := CanonicalPeerDirectoryPayload(*rec)
	sig, err := signer.Sign(ContextPeerDirectory, payload)
	if err != nil {
		return fmt.Errorf("sign peer directory record: %w", err)
	}
	rec.SignatureMLDSA87 = base64.StdEncoding.EncodeToString(sig)
	return nil
}

func decodeBase64Signature(raw string) ([]byte, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return nil, errors.New("empty signature")
	}
	if sig, err := base64.StdEncoding.DecodeString(s); err == nil && len(sig) > 0 {
		return sig, nil
	}
	if sig, err := base64.RawStdEncoding.DecodeString(s); err == nil && len(sig) > 0 {
		return sig, nil
	}
	if sig, err := base64.RawURLEncoding.DecodeString(s); err == nil && len(sig) > 0 {
		return sig, nil
	}
	return nil, errors.New("invalid base64 signature encoding")
}

// VerifyPeerDirectoryRecord verifies the ML-DSA-87 signature on rec against the pinned raw ML-DSA-87
// public key bytes and checks its expiration window against now.
// Returns ErrInvalidPeerSignature on any cryptographic or tampering failure, and ErrPeerRecordExpired
// on an expired or invalid timestamp window.
func VerifyPeerDirectoryRecord(rec PeerDirectoryRecord, pubKeyBytes []byte, now time.Time) error {
	if len(pubKeyBytes) == 0 {
		return fmt.Errorf("%w: empty public key", ErrInvalidPeerSignature)
	}
	derivedID, err := deriveNodeIDFromMLDSA87PubKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPeerSignature, err)
	}
	if !strings.EqualFold(strings.TrimSpace(rec.NodeID), derivedID) {
		return fmt.Errorf("%w: record node_id %q does not match ML-DSA-87 public key ID %q", ErrInvalidPeerSignature, rec.NodeID, derivedID)
	}
	if err := validatePeerDirectoryFields(rec); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPeerSignature, err)
	}
	sig, err := decodeBase64Signature(rec.SignatureMLDSA87)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPeerSignature, err)
	}

	payload := CanonicalPeerDirectoryPayload(rec)
	if err := crypto.VerifyMLDSA(crypto.SignMLDSA87, pubKeyBytes, ContextPeerDirectory, payload, sig); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidPeerSignature, err)
	}

	if now.IsZero() {
		now = time.Now().UTC()
	} else {
		now = now.UTC()
	}
	if rec.IssuedAt.IsZero() || rec.ExpiresAt.IsZero() || !rec.ExpiresAt.After(rec.IssuedAt) {
		return ErrPeerRecordExpired
	}
	if !now.Before(rec.ExpiresAt.UTC()) {
		return ErrPeerRecordExpired
	}
	if rec.IssuedAt.UTC().After(now.Add(MaxPeerDirectoryClockSkew)) {
		return fmt.Errorf("%w: issued_at is in the future", ErrPeerRecordExpired)
	}
	if rec.ExpiresAt.UTC().Sub(rec.IssuedAt.UTC()) > MaxPeerDirectoryTTL {
		return fmt.Errorf("%w: record lifetime exceeds maximum %s", ErrPeerRecordExpired, MaxPeerDirectoryTTL)
	}
	if rec.ExpiresAt.UTC().After(now.Add(MaxPeerDirectoryTTL + MaxPeerDirectoryClockSkew)) {
		return fmt.Errorf("%w: expires_at exceeds maximum %s window from now", ErrPeerRecordExpired, MaxPeerDirectoryTTL)
	}
	return nil
}

// VerifyPeerDirectoryRecordForPeer verifies rec against a paired TrustedPeer's pinned ML-DSA-87 key
// and enforces NodeID equality.
func VerifyPeerDirectoryRecordForPeer(peer *domain.TrustedPeer, rec PeerDirectoryRecord, now time.Time) error {
	if peer == nil || len(peer.SigningPublicKey) == 0 {
		return ErrUntrustedPeer
	}
	if !strings.EqualFold(strings.TrimSpace(peer.NodeID), strings.TrimSpace(rec.NodeID)) {
		return fmt.Errorf("%w: node_id mismatch", ErrInvalidPeerSignature)
	}
	return VerifyPeerDirectoryRecord(rec, peer.SigningPublicKey, now)
}

// PeerDirectoryPath resolves the default on-disk peer directory cache path:
// GOSHARE_PEER_DIRECTORY_FILE if set, otherwise <os.UserConfigDir()>/go-share/peer-directory.json.
func PeerDirectoryPath() (string, error) {
	if override := strings.TrimSpace(os.Getenv(EnvPeerDirectoryFile)); override != "" {
		return filepath.Clean(override), nil
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "go-share", "peer-directory.json"), nil
}

type peerDirectoryDiskFile struct {
	Version int                   `json:"version"`
	Records []PeerDirectoryRecord `json:"records"`
}

// PeerDirectoryStore is a thread-safe in-memory and atomic-0600 disk cache of ML-DSA-87 signed
// PeerDirectoryRecord entries, indexed by normalized local_alias and node_id.
// Untrusted, tampered, or expired records are rejected on both Upsert and Load.
type PeerDirectoryStore struct {
	mu         sync.RWMutex
	path       string
	now        func() time.Time
	pinnedKeys map[string][]byte              // lower(node_id) -> raw ML-DSA-87 public key
	byNodeID   map[string]PeerDirectoryRecord // lower(node_id) -> verified record
	byAlias    map[string]string              // NormalizeLocalAlias(local_alias) -> lower(node_id)
}

// NewPeerDirectoryStore constructs a PeerDirectoryStore backed by path (or memory-only if path is empty).
func NewPeerDirectoryStore(path string) *PeerDirectoryStore {
	clean := strings.TrimSpace(path)
	if clean != "" {
		clean = filepath.Clean(clean)
	}
	return &PeerDirectoryStore{
		path:       clean,
		now:        time.Now,
		pinnedKeys: make(map[string][]byte),
		byNodeID:   make(map[string]PeerDirectoryRecord),
		byAlias:    make(map[string]string),
	}
}

// DefaultPeerDirectoryStore resolves the default peer-directory.json path (honoring GOSHARE_PEER_DIRECTORY_FILE)
// and returns a new PeerDirectoryStore backed by it.
func DefaultPeerDirectoryStore() (*PeerDirectoryStore, error) {
	p, err := PeerDirectoryPath()
	if err != nil {
		return nil, err
	}
	return NewPeerDirectoryStore(p), nil
}

// Path returns the backing filesystem path (empty if in-memory only).
func (s *PeerDirectoryStore) Path() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.path
}

// SetClock overrides the time source (intended for deterministic tests).
func (s *PeerDirectoryStore) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	s.mu.Lock()
	s.now = fn
	s.mu.Unlock()
}

// PinPeerKey registers a trusted peer's raw ML-DSA-87 public key for signature verification,
// strictly enforcing self-certifying NodeID == hex(SHA-384(pubKey)[:8]).
func (s *PeerDirectoryStore) PinPeerKey(nodeID string, pubKeyBytes []byte) error {
	id := strings.ToLower(strings.TrimSpace(nodeID))
	if id == "" {
		return errors.New("node_id is required")
	}
	derivedID, err := deriveNodeIDFromMLDSA87PubKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("invalid ML-DSA-87 public key for %s: %w", id, err)
	}
	if id != derivedID {
		return fmt.Errorf("%w: node_id %q does not match ML-DSA-87 public key ID %q", ErrInvalidPeerSignature, id, derivedID)
	}
	s.mu.Lock()
	s.pinnedKeys[id] = append([]byte(nil), pubKeyBytes...)
	s.mu.Unlock()
	return nil
}

// PinPeerKeyIfAbsent registers a peer's ML-DSA-87 public key only if no key is pinned yet for nodeID,
// strictly enforcing NodeID == hex(SHA-384(pubKey)[:8]).
// If a different key is already pinned for nodeID, ErrPeerKeyMismatch is returned.
func (s *PeerDirectoryStore) PinPeerKeyIfAbsent(nodeID string, pubKeyBytes []byte) error {
	id := strings.ToLower(strings.TrimSpace(nodeID))
	if id == "" {
		return errors.New("node_id is required")
	}
	derivedID, err := deriveNodeIDFromMLDSA87PubKey(pubKeyBytes)
	if err != nil {
		return fmt.Errorf("invalid ML-DSA-87 public key for %s: %w", id, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if existing, ok := s.pinnedKeys[id]; ok {
		if subtle.ConstantTimeCompare(existing, pubKeyBytes) != 1 {
			return ErrPeerKeyMismatch
		}
		return nil
	}
	if id != derivedID {
		return fmt.Errorf("%w: node_id %q does not match ML-DSA-87 public key ID %q", ErrInvalidPeerSignature, id, derivedID)
	}
	s.pinnedKeys[id] = append([]byte(nil), pubKeyBytes...)
	return nil
}

// PinTrustedPeer pins a paired domain.TrustedPeer's ML-DSA-87 public key.
func (s *PeerDirectoryStore) PinTrustedPeer(peer domain.TrustedPeer) error {
	return s.PinPeerKey(peer.NodeID, peer.SigningPublicKey)
}

// PinTrustedPeers pins all valid ML-DSA-87 keys from peers.
func (s *PeerDirectoryStore) PinTrustedPeers(peers []domain.TrustedPeer) {
	for _, p := range peers {
		_ = s.PinTrustedPeer(p)
	}
}

// UnpinPeerKey revokes a peer's pinned key and evicts any cached directory record for that node.
func (s *PeerDirectoryStore) UnpinPeerKey(nodeID string) {
	id := strings.ToLower(strings.TrimSpace(nodeID))
	if id == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.pinnedKeys, id)
	s.removeNodeLocked(id)
}

// PinnedKey returns a copy of the pinned ML-DSA-87 public key for nodeID.
func (s *PeerDirectoryStore) PinnedKey(nodeID string) ([]byte, bool) {
	id := strings.ToLower(strings.TrimSpace(nodeID))
	s.mu.RLock()
	defer s.mu.RUnlock()
	k, ok := s.pinnedKeys[id]
	if !ok {
		return nil, false
	}
	return append([]byte(nil), k...), true
}

func (s *PeerDirectoryStore) removeNodeLocked(lowerNodeID string) {
	if existing, ok := s.byNodeID[lowerNodeID]; ok {
		oldAlias := NormalizeLocalAlias(existing.LocalAlias)
		if oldAlias != "" && s.byAlias[oldAlias] == lowerNodeID {
			delete(s.byAlias, oldAlias)
		}
		delete(s.byNodeID, lowerNodeID)
	}
}

// Upsert verifies rec against the store's pinned ML-DSA-87 public key for rec.NodeID and,
// if valid and unexpired, indexes it by node_id and normalized local_alias.
func (s *PeerDirectoryStore) Upsert(rec PeerDirectoryRecord) error {
	id := strings.ToLower(strings.TrimSpace(rec.NodeID))
	if id == "" {
		return fmt.Errorf("%w: empty node_id", ErrInvalidPeerSignature)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	pubKey, ok := s.pinnedKeys[id]
	if !ok || len(pubKey) == 0 {
		return ErrUntrustedPeer
	}
	now := s.now().UTC()
	if err := VerifyPeerDirectoryRecord(rec, pubKey, now); err != nil {
		return err
	}
	if existing, has := s.byNodeID[id]; has && !existing.IssuedAt.IsZero() && rec.IssuedAt.UTC().Before(existing.IssuedAt.UTC()) {
		return ErrStalePeerRecord
	}
	if err := s.checkAliasConflictLocked(id, rec, now); err != nil {
		return err
	}

	s.insertVerifiedLocked(id, rec)
	return nil
}

func (s *PeerDirectoryStore) checkAliasConflictLocked(lowerNodeID string, rec PeerDirectoryRecord, now time.Time) error {
	normAlias := NormalizeLocalAlias(rec.LocalAlias)
	if normAlias == "" {
		return nil
	}
	if ownerID, exists := s.byAlias[normAlias]; exists && ownerID != lowerNodeID {
		if existing, ok := s.byNodeID[ownerID]; ok && now.Before(existing.ExpiresAt.UTC()) {
			return fmt.Errorf("%w: %s is owned by %s", ErrPeerAliasConflict, normAlias, ownerID)
		}
	}
	return nil
}

// UpsertWithKey pins pubKeyBytes if absent (rejecting key substitution) and verifies & stores rec.
func (s *PeerDirectoryStore) UpsertWithKey(rec PeerDirectoryRecord, pubKeyBytes []byte) error {
	if err := s.PinPeerKeyIfAbsent(rec.NodeID, pubKeyBytes); err != nil {
		return err
	}
	return s.Upsert(rec)
}

func (s *PeerDirectoryStore) insertVerifiedLocked(lowerNodeID string, rec PeerDirectoryRecord) {
	cp := rec.Clone()
	cp.NodeID = lowerNodeID
	cp.LocalAlias = NormalizeLocalAlias(cp.LocalAlias)
	cp.LANAddrs = canonicalSortedStrings(cp.LANAddrs)
	cp.OverlayAddrs = canonicalSortedStrings(cp.OverlayAddrs)
	cp.OverlayFQDN = NormalizeLocalAlias(cp.OverlayFQDN)
	cp.CertSHA256 = strings.ToLower(strings.TrimSpace(cp.CertSHA256))
	cp.IssuedAt = cp.IssuedAt.UTC().Truncate(time.Second)
	cp.ExpiresAt = cp.ExpiresAt.UTC().Truncate(time.Second)

	// Clean up stale alias index if this node changed its local alias.
	if prev, ok := s.byNodeID[lowerNodeID]; ok {
		prevAlias := NormalizeLocalAlias(prev.LocalAlias)
		if prevAlias != "" && prevAlias != cp.LocalAlias && s.byAlias[prevAlias] == lowerNodeID {
			delete(s.byAlias, prevAlias)
		}
	}

	s.byNodeID[lowerNodeID] = cp
	if cp.LocalAlias != "" {
		s.byAlias[cp.LocalAlias] = lowerNodeID
	}
}

// LookupByAlias returns the verified, non-expired PeerDirectoryRecord matching alias
// (case-insensitive, stripping trailing dot).
func (s *PeerDirectoryStore) LookupByAlias(alias string) (PeerDirectoryRecord, bool) {
	norm := NormalizeLocalAlias(alias)
	if norm == "" {
		return PeerDirectoryRecord{}, false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	nodeID, ok := s.byAlias[norm]
	if !ok && !strings.HasSuffix(norm, ".local") {
		nodeID, ok = s.byAlias[norm+".local"]
	}
	if !ok {
		return PeerDirectoryRecord{}, false
	}
	rec, ok := s.byNodeID[nodeID]
	if !ok {
		return PeerDirectoryRecord{}, false
	}
	if !s.now().UTC().Before(rec.ExpiresAt.UTC()) {
		return PeerDirectoryRecord{}, false
	}
	return rec.Clone(), true
}

// LookupByNodeID returns the verified, non-expired PeerDirectoryRecord for nodeID.
func (s *PeerDirectoryStore) LookupByNodeID(nodeID string) (PeerDirectoryRecord, bool) {
	id := strings.ToLower(strings.TrimSpace(nodeID))
	if id == "" {
		return PeerDirectoryRecord{}, false
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	rec, ok := s.byNodeID[id]
	if !ok {
		return PeerDirectoryRecord{}, false
	}
	if !s.now().UTC().Before(rec.ExpiresAt.UTC()) {
		return PeerDirectoryRecord{}, false
	}
	return rec.Clone(), true
}

// List returns deep copies of all currently valid (unexpired) verified records sorted by node_id.
func (s *PeerDirectoryStore) List() []PeerDirectoryRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()

	now := s.now().UTC()
	out := make([]PeerDirectoryRecord, 0, len(s.byNodeID))
	for _, rec := range s.byNodeID {
		if !now.Before(rec.ExpiresAt.UTC()) {
			continue
		}
		out = append(out, rec.Clone())
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].NodeID < out[j].NodeID
	})
	return out
}

// Count returns the number of currently valid (unexpired) verified records in memory.
func (s *PeerDirectoryStore) Count() int {
	return len(s.List())
}

// PruneExpired removes expired records from memory and returns the number removed.
func (s *PeerDirectoryStore) PruneExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	removed := 0
	for id, rec := range s.byNodeID {
		if !now.Before(rec.ExpiresAt.UTC()) {
			s.removeNodeLocked(id)
			removed++
		}
	}
	return removed
}

// Load reads records from the backing file and loads ONLY records that pass ML-DSA-87 signature
// and expiry verification against the store's pinned keys. Missing files are treated as empty.
func (s *PeerDirectoryStore) Load() error {
	_, _, err := s.LoadVerified()
	return err
}

// LoadVerified reads records from disk, verifies each record against pinned ML-DSA-87 keys,
// stores only valid unexpired records, and returns (loadedCount, rejectedCount, err).
func (s *PeerDirectoryStore) LoadVerified() (loaded int, rejected int, err error) {
	s.mu.Lock()
	path := s.path
	s.mu.Unlock()

	if path == "" {
		return 0, 0, nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return 0, 0, nil
		}
		return 0, 0, fmt.Errorf("read peer directory %s: %w", path, err)
	}
	if len(bytes.TrimSpace(raw)) == 0 {
		return 0, 0, nil
	}

	var disk peerDirectoryDiskFile
	if err := json.Unmarshal(raw, &disk); err != nil {
		return 0, 0, fmt.Errorf("parse peer directory %s: %w", path, err)
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	for _, rec := range disk.Records {
		id := strings.ToLower(strings.TrimSpace(rec.NodeID))
		pubKey, ok := s.pinnedKeys[id]
		if !ok || len(pubKey) == 0 {
			rejected++
			continue
		}
		if vErr := VerifyPeerDirectoryRecord(rec, pubKey, now); vErr != nil {
			rejected++
			continue
		}
		if existing, has := s.byNodeID[id]; has && !existing.IssuedAt.IsZero() && rec.IssuedAt.UTC().Before(existing.IssuedAt.UTC()) {
			rejected++
			continue
		}
		if err := s.checkAliasConflictLocked(id, rec, now); err != nil {
			rejected++
			continue
		}
		s.insertVerifiedLocked(id, rec)
		loaded++
	}
	return loaded, rejected, nil
}

// Save atomically persists all currently valid verified records to disk with strict 0600 permissions.
func (s *PeerDirectoryStore) Save() error {
	s.mu.RLock()
	path := s.path
	now := s.now().UTC()
	records := make([]PeerDirectoryRecord, 0, len(s.byNodeID))
	for _, rec := range s.byNodeID {
		if !now.Before(rec.ExpiresAt.UTC()) {
			continue
		}
		records = append(records, rec.Clone())
	}
	s.mu.RUnlock()

	if path == "" {
		return errors.New("peer directory store has no backing file path")
	}
	sort.Slice(records, func(i, j int) bool {
		return records[i].NodeID < records[j].NodeID
	})

	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create peer directory folder %s: %w", dir, err)
	}
	if runtime.GOOS != "windows" && filepath.Base(dir) == "go-share" && filepath.Clean(dir) != filepath.Clean(os.TempDir()) {
		_ = os.Chmod(dir, 0o700)
	}

	raw, err := json.MarshalIndent(peerDirectoryDiskFile{
		Version: peerDirectoryFileVersion,
		Records: records,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal peer directory: %w", err)
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(dir, ".peer-directory-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp peer directory file: %w", err)
	}
	tmpName := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpName)
		}
	}()

	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return fmt.Errorf("chmod temp peer directory file: %w", err)
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp peer directory file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp peer directory file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp peer directory file: %w", err)
	}

	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace peer directory file %s: %w", path, err)
	}
	keepTmp = true

	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0o600); err != nil {
			return fmt.Errorf("chmod peer directory file %s: %w", path, err)
		}
	}
	return nil
}
