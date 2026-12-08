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
)

// Claims represents validated JWT claims.
type Claims struct {
	Subject   string `json:"sub"`
	Email     string `json:"email,omitempty"`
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

// TokenManagerOptions configures algorithm-agile JWT signing (HS256, HS384, or MLDSA87).
type TokenManagerOptions struct {
	Algorithm  string          // HS256, HS384, or MLDSA87 (default: HS256 when omitted)
	Secret     []byte          // Required (>=32 bytes) for HS256 / HS384
	Signer     crypto.Signer   // Required for MLDSA87 (active signing key)
	VerifyKeys []crypto.Signer // Optional additional verification keys for zero-downtime rotation
	Issuer     string
	AccessTTL  time.Duration
	RefreshTTL time.Duration
}

type peerVerifyKey struct {
	alg    crypto.SignAlgorithm
	pubKey []byte
}

// TokenManager issues and verifies JWTs using the configured pinned algorithm.
type TokenManager struct {
	mu         sync.RWMutex
	alg        string
	secret     []byte
	signer     crypto.Signer
	verifyKeys map[string]crypto.Signer
	peerKeys   map[string]peerVerifyKey
	issuer     string
	accessTTL  time.Duration
	refreshTTL time.Duration
	now        func() time.Time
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

	tm := &TokenManager{
		alg:        alg,
		issuer:     issuer,
		accessTTL:  opts.AccessTTL,
		refreshTTL: opts.RefreshTTL,
		now:        time.Now,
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
		m.now = fn
	}
}

// RefreshTTL returns the configured refresh token lifetime.
func (m *TokenManager) RefreshTTL() time.Duration {
	return m.refreshTTL
}

// IssueSudo creates a short-lived step-up verification token after password re-authentication.
func (m *TokenManager) IssueSudo(userID, email string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = 3 * time.Minute
	}
	expiresAt := m.now().UTC().Add(ttl)
	tok, err := m.sign(userID, email, TokenTypeSudo, ttl)
	if err != nil {
		return "", time.Time{}, err
	}
	return tok, expiresAt, nil
}

// IssuePair creates a fresh access and refresh token pair for a user.
func (m *TokenManager) IssuePair(userID, email string) (TokenPair, error) {
	access, err := m.sign(userID, email, TokenTypeAccess, m.accessTTL)
	if err != nil {
		return TokenPair{}, err
	}
	refresh, err := m.sign(userID, email, TokenTypeRefresh, m.refreshTTL)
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

// Verify parses and validates a JWT against the manager's pinned algorithm and expected token type.
func (m *TokenManager) Verify(tokenString, expectedType string) (*Claims, error) {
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

	now := m.now().Unix()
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

type jwtHeader struct {
	Alg string `json:"alg"`
	Typ string `json:"typ"`
	Kid string `json:"kid,omitempty"`
}

func (m *TokenManager) sign(userID, email, tokenType string, ttl time.Duration) (string, error) {
	jti, err := domain.NewUUID()
	if err != nil {
		return "", err
	}
	now := m.now().UTC()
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
