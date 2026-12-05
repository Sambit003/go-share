package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"go-share/internal/domain"
)

const (
	TokenTypeAccess  = "access"
	TokenTypeRefresh = "refresh"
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

// TokenManager issues and verifies HS256 JWTs.
type TokenManager struct {
	secret     []byte
	issuer     string
	accessTTL  time.Duration
	refreshTTL time.Duration
	now        func() time.Time
}

// NewTokenManager constructs a TokenManager with strict secret validation.
func NewTokenManager(secret []byte, issuer string, accessTTL, refreshTTL time.Duration) (*TokenManager, error) {
	if len(secret) < 32 {
		return nil, errors.New("JWT secret must be at least 32 bytes")
	}
	if issuer == "" {
		issuer = "go-share"
	}
	return &TokenManager{
		secret:     append([]byte(nil), secret...),
		issuer:     issuer,
		accessTTL:  accessTTL,
		refreshTTL: refreshTTL,
		now:        time.Now,
	}, nil
}

// SetClock overrides the time source (intended for deterministic tests).
func (m *TokenManager) SetClock(fn func() time.Time) {
	if fn != nil {
		m.now = fn
	}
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

// Verify parses and validates an HS256 JWT and verifies its expected token type.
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
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, domain.ErrInvalidToken
	}
	if header.Alg != "HS256" || header.Typ != "JWT" {
		return nil, domain.ErrInvalidToken
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	signingInput := parts[0] + "." + parts[1]
	expectedSig := m.computeHMAC(signingInput)
	if !hmac.Equal(sigBytes, expectedSig) {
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

func (m *TokenManager) sign(userID, email, tokenType string, ttl time.Duration) (string, error) {
	jti, err := domain.NewUUID()
	if err != nil {
		return "", err
	}
	now := m.now().UTC()
	headerJSON := `{"alg":"HS256","typ":"JWT"}`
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

	h := base64.RawURLEncoding.EncodeToString([]byte(headerJSON))
	p := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := h + "." + p
	sig := base64.RawURLEncoding.EncodeToString(m.computeHMAC(signingInput))
	return signingInput + "." + sig, nil
}

func (m *TokenManager) computeHMAC(input string) []byte {
	mac := hmac.New(sha256.New, m.secret)
	mac.Write([]byte(input))
	return mac.Sum(nil)
}
