package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
)

const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
	TokenTypeSudo    = "sudo"

	AlgHS256   = "HS256"
	AlgHS384   = "HS384"
	AlgMLDSA87 = "MLDSA87"

	defaultDeviceRevocationTTL = 7*24*time.Hour + 5*time.Minute
	maxRevokedDevices          = 16384
	maxRevokedTokens           = 32768
)

// Claims represents validated JWT claims.
type Claims struct {
	Subject   string `json:"sub"`
	Email     string `json:"email,omitempty"`
	Role      string `json:"role,omitempty"`
	DeviceID  string `json:"did,omitempty"`
	SessionID string `json:"sid,omitempty"`
	Issuer    string `json:"iss"`
	TokenID   string `json:"jti"`
	TokenType string `json:"typ"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

// TokenPair bundles an access token and refresh token.
type TokenPair struct {
	AccessToken  string `json:"access_token"`
	RefreshToken string `json:"refresh_token"`
	TokenType    string `json:"token_type"`
	ExpiresIn    int64  `json:"expires_in"`
}

// DeviceRevocationList tracks revoked device IDs ("did" JWT claims) with TTL >= refresh TTL
// so signing out a mobile device immediately invalidates both active access JWTs and refresh tokens.
type DeviceRevocationList struct {
	mu         sync.RWMutex
	defaultTTL time.Duration
	maxEntries int
	entries    map[string]time.Time
	now        func() time.Time
}

// NewDeviceRevocationList constructs a thread-safe revocation list with a minimum TTL of
// defaultTTL (falling back to 7d+5m when <= 0).
func NewDeviceRevocationList(defaultTTL time.Duration) *DeviceRevocationList {
	return newRevocationList(defaultTTL, maxRevokedDevices)
}

func newRevocationList(defaultTTL time.Duration, maxEntries int) *DeviceRevocationList {
	if defaultTTL <= 0 {
		defaultTTL = defaultDeviceRevocationTTL
	}
	if maxEntries <= 0 {
		maxEntries = maxRevokedDevices
	}
	return &DeviceRevocationList{
		defaultTTL: defaultTTL,
		maxEntries: maxEntries,
		entries:    make(map[string]time.Time),
		now:        time.Now,
	}
}

// SetClock overrides the time source (intended for deterministic tests).
func (l *DeviceRevocationList) SetClock(fn func() time.Time) {
	if fn == nil {
		return
	}
	l.mu.Lock()
	l.now = fn
	l.mu.Unlock()
}

// Revoke adds deviceID to the revocation list until now + ttl (or defaultTTL if ttl <= 0).
func (l *DeviceRevocationList) Revoke(deviceID string, ttl time.Duration) {
	did := strings.TrimSpace(deviceID)
	if did == "" {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now().UTC()
	l.pruneLocked(now)
	if ttl <= 0 {
		ttl = l.defaultTTL
	}
	exp := now.Add(ttl)
	if existing, ok := l.entries[did]; ok && existing.After(exp) {
		return
	}
	l.evictIfFullLocked()
	l.entries[did] = exp
}

// TryRevoke atomically checks whether key is currently unrevoked and marks it revoked
// for ttl. Returns false if key was already actively revoked (preventing replay/race).
func (l *DeviceRevocationList) TryRevoke(key string, ttl time.Duration) bool {
	k := strings.TrimSpace(key)
	if k == "" {
		return false
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	now := l.now().UTC()
	l.pruneLocked(now)
	if existing, ok := l.entries[k]; ok && now.Before(existing) {
		return false
	}
	if ttl <= 0 {
		ttl = l.defaultTTL
	}
	l.evictIfFullLocked()
	l.entries[k] = now.Add(ttl)
	return true
}

func (l *DeviceRevocationList) evictIfFullLocked() {
	limit := l.maxEntries
	if limit <= 0 {
		limit = maxRevokedDevices
	}
	if len(l.entries) >= limit {
		// Evict the entry expiring soonest to bound memory under abuse.
		var oldestKey string
		var oldestExp time.Time
		for k, v := range l.entries {
			if oldestKey == "" || v.Before(oldestExp) {
				oldestKey = k
				oldestExp = v
			}
		}
		if oldestKey != "" {
			delete(l.entries, oldestKey)
		}
	}
}

// IsRevoked reports whether deviceID is currently revoked.
func (l *DeviceRevocationList) IsRevoked(deviceID string) bool {
	if l == nil {
		return false
	}
	did := strings.TrimSpace(deviceID)
	if did == "" {
		return false
	}
	l.mu.RLock()
	exp, ok := l.entries[did]
	now := l.now().UTC()
	l.mu.RUnlock()
	if !ok {
		return false
	}
	return now.Before(exp)
}

// Prune removes expired device revocation records.
func (l *DeviceRevocationList) Prune() {
	if l == nil {
		return
	}
	l.mu.Lock()
	l.pruneLocked(l.now().UTC())
	l.mu.Unlock()
}

// Count returns the number of currently active (non-expired) revoked device IDs.
func (l *DeviceRevocationList) Count() int {
	if l == nil {
		return 0
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	now := l.now().UTC()
	n := 0
	for _, exp := range l.entries {
		if now.Before(exp) {
			n++
		}
	}
	return n
}

func (l *DeviceRevocationList) pruneLocked(now time.Time) {
	for k, exp := range l.entries {
		if !now.Before(exp) {
			delete(l.entries, k)
		}
	}
}

// TokenManagerOptions configures algorithm-agile JWT signing (HS256, HS384, or MLDSA87).
type TokenManagerOptions struct {
	Algorithm        string                // HS256, HS384, or MLDSA87 (default: HS256 when omitted)
	Secret           []byte                // Required (>=32 bytes) for HS256 / HS384
	Signer           crypto.Signer         // Required for MLDSA87 (active signing key)
	VerifyKeys       []crypto.Signer       // Optional additional verification keys for zero-downtime rotation
	Issuer           string
	AccessTTL        time.Duration
	RefreshTTL       time.Duration
	DeviceRevocation *DeviceRevocationList // Optional shared revocation list; auto-created when nil
}

type peerVerifyKey struct {
	alg    crypto.SignAlgorithm
	pubKey []byte
}

// TokenManager issues and verifies JWTs using the configured pinned algorithm.
type TokenManager struct {
	mu              sync.RWMutex
	alg             string
	secret          []byte
	signer          crypto.Signer
	verifyKeys      map[string]crypto.Signer
	peerKeys        map[string]peerVerifyKey
	issuer          string
	accessTTL       time.Duration
	refreshTTL      time.Duration
	revokedDevices  *DeviceRevocationList
	revokedSessions *DeviceRevocationList
	revokedTokens   *DeviceRevocationList
	ownsRevocation  bool
	now             func() time.Time
}

// NewTokenManager constructs an HS256 TokenManager with strict secret validation.
func NewTokenManager(secret []byte, issuer string, accessTTL, refreshTTL time.Duration) (*TokenManager, error) {
	return NewTokenManagerWithOptions(TokenManagerOptions{
		Algorithm:  AlgHS256,
		Secret:     secret,
		Issuer:     issuer,
		AccessTTL:  accessTTL,
		RefreshTTL: refreshTTL,
	})
}

// NewTokenManagerWithOptions constructs a TokenManager supporting HS256, HS384, or MLDSA87.
func NewTokenManagerWithOptions(opts TokenManagerOptions) (*TokenManager, error) {
	alg := strings.ToUpper(strings.TrimSpace(opts.Algorithm))
	if alg == "" {
		alg = AlgHS256
	}
	issuer := opts.Issuer
	if issuer == "" {
		issuer = "go-share"
	}

	revTTL := opts.RefreshTTL + 5*time.Minute
	if revTTL < defaultDeviceRevocationTTL {
		revTTL = defaultDeviceRevocationTTL
	}
	revList := opts.DeviceRevocation
	ownsRev := false
	if revList == nil {
		revList = NewDeviceRevocationList(revTTL)
		ownsRev = true
	}

	tm := &TokenManager{
		alg:             alg,
		issuer:          issuer,
		accessTTL:       opts.AccessTTL,
		refreshTTL:      opts.RefreshTTL,
		revokedDevices:  revList,
		revokedSessions: newRevocationList(revTTL, maxRevokedDevices),
		revokedTokens:   newRevocationList(revTTL, maxRevokedTokens),
		ownsRevocation:  ownsRev,
		now:             time.Now,
	}

	switch alg {
	case AlgHS256, AlgHS384:
		if len(opts.Secret) < 32 {
			return nil, errors.New("JWT secret must be at least 32 bytes")
		}
		tm.secret = append([]byte(nil), opts.Secret...)
	case AlgMLDSA87:
		if opts.Signer == nil {
			return nil, errors.New("ML-DSA-87 signer is required when JWT_ALG=MLDSA87")
		}
		if opts.Signer.Algorithm() != crypto.SignMLDSA87 {
			return nil, fmt.Errorf("JWT_ALG=MLDSA87 requires ML-DSA-87 signer, got %s", opts.Signer.Algorithm())
		}
		tm.signer = opts.Signer
		tm.verifyKeys = make(map[string]crypto.Signer, 1+len(opts.VerifyKeys))
		tm.peerKeys = make(map[string]peerVerifyKey)
		tm.verifyKeys[opts.Signer.KeyID()] = opts.Signer
		for _, vk := range opts.VerifyKeys {
			if vk != nil && vk.Algorithm() == crypto.SignMLDSA87 {
				tm.verifyKeys[vk.KeyID()] = vk
			}
		}
	default:
		return nil, fmt.Errorf("unsupported JWT algorithm %q (expected HS256, HS384, or MLDSA87)", opts.Algorithm)
	}

	return tm, nil
}

// Algorithm returns the active pinned JWT signing algorithm.
func (m *TokenManager) Algorithm() string {
	return m.alg
}

// AddMLDSAPublicKey dynamically registers a trusted peer node's ML-DSA-87 public key
// so JWTs signed by that paired peer validate on this node (thread-safe).
func (m *TokenManager) AddMLDSAPublicKey(kid string, alg crypto.SignAlgorithm, pubKeyBytes []byte) error {
	if kid == "" || len(pubKeyBytes) == 0 {
		return errors.New("kid and public key bytes are required")
	}
	if alg != crypto.SignMLDSA87 {
		return fmt.Errorf("federated JWT verification requires ML-DSA-87, got %s", alg)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.peerKeys == nil {
		m.peerKeys = make(map[string]peerVerifyKey)
	}
	m.peerKeys[kid] = peerVerifyKey{
		alg:    alg,
		pubKey: append([]byte(nil), pubKeyBytes...),
	}
	return nil
}

// RemoveVerifyKey revokes a dynamically registered peer verification key immediately.
func (m *TokenManager) RemoveVerifyKey(kid string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.peerKeys, kid)
}

// SetClock overrides the time source (intended for deterministic tests).
func (m *TokenManager) SetClock(fn func() time.Time) {
	if fn != nil {
		m.mu.Lock()
		m.now = fn
		if m.ownsRevocation && m.revokedDevices != nil {
			m.revokedDevices.SetClock(fn)
		}
		if m.revokedSessions != nil {
			m.revokedSessions.SetClock(fn)
		}
		if m.revokedTokens != nil {
			m.revokedTokens.SetClock(fn)
		}
		m.mu.Unlock()
	}
}

// SetDeviceRevocationList replaces the active device revocation list.
func (m *TokenManager) SetDeviceRevocationList(list *DeviceRevocationList) {
	m.mu.Lock()
	m.revokedDevices = list
	m.ownsRevocation = false
	m.mu.Unlock()
}

// DeviceRevocationList returns the active device revocation list.
func (m *TokenManager) DeviceRevocationList() *DeviceRevocationList {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.revokedDevices
}

// RevokeDevice marks deviceID ("did" claim) as revoked for at least the refresh token TTL,
// immediately invalidating both 15m access JWTs and 7d refresh tokens bound to that device.
func (m *TokenManager) RevokeDevice(deviceID string) {
	m.mu.RLock()
	rev := m.revokedDevices
	ttl := m.refreshTTL + 5*time.Minute
	if ttl < defaultDeviceRevocationTTL {
		ttl = defaultDeviceRevocationTTL
	}
	m.mu.RUnlock()
	if rev != nil {
		rev.Revoke(deviceID, ttl)
	}
}

// IsDeviceRevoked reports whether deviceID has been revoked.
func (m *TokenManager) IsDeviceRevoked(deviceID string) bool {
	m.mu.RLock()
	rev := m.revokedDevices
	m.mu.RUnlock()
	return rev != nil && rev.IsRevoked(deviceID)
}

func scopedUserDeviceKey(userID, deviceID string) string {
	uid := strings.TrimSpace(userID)
	did := strings.TrimSpace(deviceID)
	if uid == "" || did == "" {
		return ""
	}
	return "uid:" + uid + ":did:" + did
}

// RevokeUserDevice marks (userID, deviceID) as revoked without affecting any other user's devices.
func (m *TokenManager) RevokeUserDevice(userID, deviceID string) {
	key := scopedUserDeviceKey(userID, deviceID)
	if key == "" {
		return
	}
	m.mu.RLock()
	rev := m.revokedDevices
	ttl := m.refreshTTL + 5*time.Minute
	if ttl < defaultDeviceRevocationTTL {
		ttl = defaultDeviceRevocationTTL
	}
	m.mu.RUnlock()
	if rev != nil {
		rev.Revoke(key, ttl)
	}
}

// IsUserDeviceRevoked reports whether (userID, deviceID) has been revoked.
func (m *TokenManager) IsUserDeviceRevoked(userID, deviceID string) bool {
	key := scopedUserDeviceKey(userID, deviceID)
	if key == "" {
		return false
	}
	m.mu.RLock()
	rev := m.revokedDevices
	m.mu.RUnlock()
	return rev != nil && rev.IsRevoked(key)
}

// RevokeTokenID revokes a specific JWT jti until expiresAt (plus clock-skew margin).
func (m *TokenManager) RevokeTokenID(jti string, expiresAt time.Time) {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return
	}
	m.mu.RLock()
	rev := m.revokedTokens
	now := m.now().UTC()
	fallbackTTL := m.refreshTTL + 5*time.Minute
	m.mu.RUnlock()
	if rev == nil {
		return
	}
	ttl := fallbackTTL
	if !expiresAt.IsZero() {
		ttl = expiresAt.UTC().Sub(now) + time.Minute
	}
	if ttl <= 0 {
		return
	}
	rev.Revoke(jti, ttl)
}

// ConsumeTokenID atomically marks a refresh token's jti as consumed so replay or concurrent reuse fails.
func (m *TokenManager) ConsumeTokenID(jti string, expiresAt time.Time) bool {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return false
	}
	m.mu.RLock()
	rev := m.revokedTokens
	now := m.now().UTC()
	fallbackTTL := m.refreshTTL + 5*time.Minute
	m.mu.RUnlock()
	if rev == nil {
		return true
	}
	ttl := fallbackTTL
	if !expiresAt.IsZero() {
		ttl = expiresAt.UTC().Sub(now) + time.Minute
	}
	if ttl <= 0 {
		return false
	}
	return rev.TryRevoke(jti, ttl)
}

// IsTokenRevoked reports whether a JWT jti has been revoked or consumed.
func (m *TokenManager) IsTokenRevoked(jti string) bool {
	jti = strings.TrimSpace(jti)
	if jti == "" {
		return false
	}
	m.mu.RLock()
	rev := m.revokedTokens
	m.mu.RUnlock()
	return rev != nil && rev.IsRevoked(jti)
}

// RevokeSession marks a login session ID ("sid" claim shared across paired access & refresh JWTs)
// as revoked for at least the refresh token TTL, so revoking either token on logout invalidates both.
func (m *TokenManager) RevokeSession(sessionID string) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return
	}
	m.mu.RLock()
	rev := m.revokedSessions
	ttl := m.refreshTTL + 5*time.Minute
	if ttl < defaultDeviceRevocationTTL {
		ttl = defaultDeviceRevocationTTL
	}
	m.mu.RUnlock()
	if rev != nil {
		rev.Revoke(sid, ttl)
	}
}

// IsSessionRevoked reports whether sessionID ("sid" claim) has been revoked.
func (m *TokenManager) IsSessionRevoked(sessionID string) bool {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		return false
	}
	m.mu.RLock()
	rev := m.revokedSessions
	m.mu.RUnlock()
	return rev != nil && rev.IsRevoked(sid)
}

// AccessTTL returns the configured access token lifetime.
func (m *TokenManager) AccessTTL() time.Duration {
	return m.accessTTL
}

// RefreshTTL returns the configured refresh token lifetime.
func (m *TokenManager) RefreshTTL() time.Duration {
	return m.refreshTTL
}

// IssueSudo creates a short-lived step-up verification token after password re-authentication.
// An optional role may be supplied as the fourth argument.
func (m *TokenManager) IssueSudo(userID, email string, ttl time.Duration, role ...string) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = 3 * time.Minute
	}
	userRole := ""
	if len(role) > 0 {
		userRole = strings.TrimSpace(role[0])
	}
	m.mu.RLock()
	nowFn := m.now
	m.mu.RUnlock()
	expiresAt := nowFn().UTC().Add(ttl)
	tok, err := m.sign(userID, email, userRole, "", "", TokenTypeSudo, ttl)
	if err != nil {
		return "", time.Time{}, err
	}
	return tok, expiresAt, nil
}

// IssuePair creates a fresh access and refresh token pair for a user.
// An optional role may be supplied as the third argument.
func (m *TokenManager) IssuePair(userID, email string, role ...string) (TokenPair, error) {
	userRole := ""
	if len(role) > 0 {
		userRole = strings.TrimSpace(role[0])
	}
	return m.IssuePairForDevice(userID, email, userRole, "")
}

// IssuePairForDevice creates a fresh access and refresh token pair stamped with role and device ID ("did").
func (m *TokenManager) IssuePairForDevice(userID, email, role, deviceID string) (TokenPair, error) {
	return m.IssuePairForSession(userID, email, role, deviceID, "")
}

// IssuePairForSession creates a fresh access and refresh token pair sharing a common session ID ("sid")
// (generating a new UUID when sessionID is empty) while preserving any device ID ("did").
func (m *TokenManager) IssuePairForSession(userID, email, role, deviceID, sessionID string) (TokenPair, error) {
	sid := strings.TrimSpace(sessionID)
	if sid == "" {
		var err error
		sid, err = domain.NewUUID()
		if err != nil {
			return TokenPair{}, err
		}
	}
	access, err := m.sign(userID, email, role, deviceID, sid, TokenTypeAccess, m.accessTTL)
	if err != nil {
		return TokenPair{}, err
	}
	refresh, err := m.sign(userID, email, role, deviceID, sid, TokenTypeRefresh, m.refreshTTL)
	if err != nil {
		return TokenPair{}, err
	}
	return TokenPair{
		AccessToken:  access,
		RefreshToken: refresh,
		TokenType:    "Bearer",
		ExpiresIn:    int64(m.accessTTL.Seconds()),
	}, nil
}

// Parse is an alias for Verify that validates tokenString against expectedType and device revocation.
func (m *TokenManager) Parse(tokenString, expectedType string) (*Claims, error) {
	return m.Verify(tokenString, expectedType)
}

func (m *TokenManager) verifySignatureAndClaims(tokenString, expectedType string) (*Claims, error) {
	parts := strings.Split(tokenString, ".")
	if len(parts) != 3 {
		return nil, domain.ErrInvalidToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	var header struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
		Kid string `json:"kid,omitempty"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, domain.ErrInvalidToken
	}
	// Strict algorithm pinning defeats alg=none and HS/asymmetric confusion attacks.
	if header.Alg != m.alg || header.Typ != "JWT" {
		return nil, domain.ErrInvalidToken
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	signingInput := parts[0] + "." + parts[1]

	switch m.alg {
	case AlgHS256, AlgHS384:
		expectedSig := m.computeHMAC(signingInput)
		if !hmac.Equal(sigBytes, expectedSig) {
			return nil, domain.ErrInvalidToken
		}
	case AlgMLDSA87:
		if header.Kid == "" {
			return nil, domain.ErrInvalidToken
		}
		m.mu.RLock()
		vk, okSigner := m.verifyKeys[header.Kid]
		pk, okPeer := m.peerKeys[header.Kid]
		m.mu.RUnlock()

		verified := false
		if okSigner {
			verified = vk.Verify(crypto.ContextJWT, []byte(signingInput), sigBytes)
		} else if okPeer {
			verified = crypto.VerifyMLDSA(pk.alg, pk.pubKey, crypto.ContextJWT, []byte(signingInput), sigBytes) == nil
		}
		if !verified {
			return nil, domain.ErrInvalidToken
		}
	default:
		return nil, domain.ErrInvalidToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	var claims Claims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, domain.ErrInvalidToken
	}

	m.mu.RLock()
	now := m.now().Unix()
	m.mu.RUnlock()

	if claims.Subject == "" || claims.Issuer != m.issuer {
		return nil, domain.ErrInvalidToken
	}
	if expectedType != "" && claims.TokenType != expectedType {
		return nil, domain.ErrInvalidToken
	}
	if claims.ExpiresAt <= now {
		return nil, domain.ErrInvalidToken
	}
	return &claims, nil
}

// VerifyForRevocation cryptographically authenticates a non-expired JWT without short-circuiting
// on existing jti/sid/did revocation state, ensuring logout handlers can deterministically extract
// and revoke every presented token's jti, session ID, and device ID.
func (m *TokenManager) VerifyForRevocation(tokenString string) (*Claims, error) {
	return m.verifySignatureAndClaims(tokenString, "")
}

// Verify parses and validates a JWT against the manager's pinned algorithm, expected token type,
// expiration, token/session revocation lists, and device revocation list.
func (m *TokenManager) Verify(tokenString, expectedType string) (*Claims, error) {
	claims, err := m.verifySignatureAndClaims(tokenString, expectedType)
	if err != nil {
		return nil, err
	}
	if claims.TokenID != "" && m.IsTokenRevoked(claims.TokenID) {
		return nil, fmt.Errorf("%w: %w", domain.ErrInvalidToken, domain.ErrRevoked)
	}
	if claims.SessionID != "" && m.IsSessionRevoked(claims.SessionID) {
		return nil, fmt.Errorf("%w: %w", domain.ErrInvalidToken, domain.ErrRevoked)
	}
	if claims.DeviceID != "" && (m.IsDeviceRevoked(claims.DeviceID) || m.IsUserDeviceRevoked(claims.Subject, claims.DeviceID)) {
		return nil, fmt.Errorf("%w: %w", domain.ErrInvalidToken, domain.ErrRevoked)
	}
	return claims, nil
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

func (m *TokenManager) sign(userID, email, role, deviceID, sessionID, tokenType string, ttl time.Duration) (string, error) {
	jti, err := domain.NewUUID()
	if err != nil {
		return "", err
	}
	m.mu.RLock()
	now := m.now().UTC()
	m.mu.RUnlock()
	hdr := jwtHeader{Alg: m.alg, Typ: "JWT"}
	if m.alg == AlgMLDSA87 {
		hdr.Kid = m.signer.KeyID()
	}
	headerJSON, err := json.Marshal(hdr)
	if err != nil {
		return "", fmt.Errorf("marshal jwt header: %w", err)
	}
	claims := Claims{
		Subject:   userID,
		Email:     email,
		Role:      strings.TrimSpace(role),
		DeviceID:  strings.TrimSpace(deviceID),
		SessionID: strings.TrimSpace(sessionID),
		Issuer:    m.issuer,
		TokenID:   jti,
		TokenType: tokenType,
		IssuedAt:  now.Unix(),
		ExpiresAt: now.Add(ttl).Unix(),
	}
	payloadJSON, err := json.Marshal(claims)
	if err != nil {
		return "", fmt.Errorf("marshal jwt claims: %w", err)
	}

	h := base64.RawURLEncoding.EncodeToString(headerJSON)
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := h + "." + p

	var sigBytes []byte
	switch m.alg {
	case AlgHS256, AlgHS384:
		sigBytes = m.computeHMAC(signingInput)
	case AlgMLDSA87:
		sigBytes, err = m.signer.Sign(crypto.ContextJWT, []byte(signingInput))
		if err != nil {
			return "", fmt.Errorf("sign jwt with ML-DSA-87: %w", err)
		}
	default:
		return "", fmt.Errorf("unsupported jwt algorithm %q", m.alg)
	}

	sig := base64.RawURLEncoding.EncodeToString(sigBytes)
	return signingInput + "." + sig, nil
}

func (m *TokenManager) computeHMAC(input string) []byte {
	var newHash func() hash.Hash
	if m.alg == AlgHS384 {
		newHash = sha512.New384
	} else {
		newHash = sha256.New
	}
	mac := hmac.New(newHash, m.secret)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}
