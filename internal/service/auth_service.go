package service

import (
	"context"
	"errors"
	"strings"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository"
)

// RegisterInput carries account registration fields.
type RegisterInput struct {
	Email    string `json:"email"`
	Name     string `json:"name"`
	Password string `json:"password"`
}

// LoginInput carries credential login fields.
type LoginInput struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// AuthResult is returned after successful registration or login.
type AuthResult struct {
	User   domain.User    `json:"user"`
	Tokens auth.TokenPair `json:"tokens"`
}

// SudoResult is returned after password re-verification for step-up actions.
type SudoResult struct {
	Verified  bool      `json:"verified"`
	SudoToken string    `json:"sudo_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AuthService coordinates user registration, login, and token refresh.
type AuthService struct {
	users            repository.UserRepository
	hasher           *crypto.PasswordHasher
	tokens           *auth.TokenManager
	dummyHash        string
	now              func() time.Time
	onUserRegistered func(domain.User)
}

// SetOnUserRegistered attaches an optional callback fired after a new user account is created
// (used by mesh identity gossip to replicate accounts across paired LAN nodes).
func (s *AuthService) SetOnUserRegistered(fn func(domain.User)) {
	s.onUserRegistered = fn
}

// NewAuthService constructs an AuthService.
func NewAuthService(users repository.UserRepository, hasher *crypto.PasswordHasher, tokens *auth.TokenManager) *AuthService {
	// Precompute a dummy hash so unknown-user logins expend comparable CPU time.
	dummy, _ := hasher.Hash("dummy-timing-equalization-password")
	return &AuthService{
		users:     users,
		hasher:    hasher,
		tokens:    tokens,
		dummyHash: dummy,
		now:       time.Now,
	}
}

// Register validates input, hashes the password, creates the user, and issues tokens.
func (s *AuthService) Register(ctx context.Context, in RegisterInput) (*AuthResult, error) {
	if err := domain.ValidateEmail(in.Email); err != nil {
		return nil, err
	}
	if err := domain.ValidatePassword(in.Password); err != nil {
		return nil, err
	}
	name := strings.TrimSpace(in.Name)
	if len(name) > 100 {
		return nil, domain.NewValidationError("name", "must be at most 100 characters")
	}

	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}

	now := s.now().UTC()
	user := &domain.User{
		ID:           id,
		Email:        domain.NormalizeEmail(in.Email),
		Name:         name,
		PasswordHash: hash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.users.Create(ctx, user); err != nil {
		return nil, err
	}
	if s.onUserRegistered != nil {
		s.onUserRegistered(*user)
	}

	pair, err := s.tokens.IssuePair(user.ID, user.Email)
	if err != nil {
		return nil, err
	}
	return &AuthResult{User: *user, Tokens: pair}, nil
}

// Login authenticates a user by email and password without leaking whether the email exists.
func (s *AuthService) Login(ctx context.Context, in LoginInput) (*AuthResult, error) {
	email := domain.NormalizeEmail(in.Email)
	if email == "" || in.Password == "" {
		return nil, domain.ErrInvalidCredentials
	}

	user, err := s.users.GetByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			if s.dummyHash != "" {
				_ = s.hasher.Verify(s.dummyHash, in.Password)
			}
			return nil, domain.ErrInvalidCredentials
		}
		return nil, err
	}

	if !s.hasher.Verify(user.PasswordHash, in.Password) {
		return nil, domain.ErrInvalidCredentials
	}

	pair, err := s.tokens.IssuePair(user.ID, user.Email)
	if err != nil {
		return nil, err
	}
	return &AuthResult{User: *user, Tokens: pair}, nil
}

// Refresh validates a refresh token and issues a new token pair.
func (s *AuthService) Refresh(ctx context.Context, refreshToken string) (*auth.TokenPair, error) {
	claims, err := s.tokens.Verify(refreshToken, auth.TokenTypeRefresh)
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	user, err := s.users.GetByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrInvalidToken
		}
		return nil, err
	}
	pair, err := s.tokens.IssuePair(user.ID, user.Email)
	if err != nil {
		return nil, err
	}
	return &pair, nil
}

// GetProfile returns the authenticated user's profile.
func (s *AuthService) GetProfile(ctx context.Context, userID string) (*domain.User, error) {
	return s.users.GetByID(ctx, userID)
}

// RefreshTTL returns the configured refresh token duration (defaults to 7 days when unset).
func (s *AuthService) RefreshTTL() time.Duration {
	if s.tokens != nil && s.tokens.RefreshTTL() > 0 {
		return s.tokens.RefreshTTL()
	}
	return 7 * 24 * time.Hour
}

// VerifyPassword re-authenticates an already signed-in user and issues a short-lived sudo token.
func (s *AuthService) VerifyPassword(ctx context.Context, userID, password string, ttl time.Duration) (*SudoResult, error) {
	if strings.TrimSpace(userID) == "" || password == "" {
		return nil, domain.ErrInvalidCredentials
	}
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			if s.dummyHash != "" {
				_ = s.hasher.Verify(s.dummyHash, password)
			}
			return nil, domain.ErrInvalidCredentials
		}
		return nil, err
	}
	if !s.hasher.Verify(user.PasswordHash, password) {
		return nil, domain.ErrInvalidCredentials
	}
	if ttl <= 0 {
		ttl = 3 * time.Minute
	}
	sudoTok, exp, err := s.tokens.IssueSudo(user.ID, user.Email, ttl)
	if err != nil {
		return nil, err
	}
	return &SudoResult{
		Verified:  true,
		SudoToken: sudoTok,
		ExpiresAt: exp,
	}, nil
}
