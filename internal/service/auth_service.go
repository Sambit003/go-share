package service

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository"
)

const (
	RegistrationModeFirstUser = "first-user"
	RegistrationModeOpen      = "open"
	RegistrationModeClosed    = "closed"

	DefaultLoginSudoGraceTTL = 5 * time.Minute
	MaxLoginPasswordBytes    = 1024
)

// firstAdminCreator is an optional atomic multi-replica bootstrap extension implemented by
// SQL-backed UserRepository implementations (e.g., PostgreSQL via pg_advisory_xact_lock) so
// concurrent replicas racing on an empty database can never both create RoleAdmin accounts.
type firstAdminCreator interface {
	CreateFirstAdmin(ctx context.Context, user *domain.User) error
}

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

// AuthResult is returned after successful registration, login, or mobile QR claim.
type AuthResult struct {
	User          domain.User    `json:"user"`
	Tokens        auth.TokenPair `json:"tokens"`
	SudoToken     string         `json:"sudo_token,omitempty"`
	SudoExpiresAt *time.Time     `json:"sudo_expires_at,omitempty"`
}

// SudoResult is returned after password re-verification for step-up actions.
type SudoResult struct {
	Verified  bool      `json:"verified"`
	SudoToken string    `json:"sudo_token"`
	ExpiresAt time.Time `json:"expires_at"`
}

// AuthService coordinates user registration, RBAC admin bootstrap, login, and token refresh.
type AuthService struct {
	users             repository.UserRepository
	hasher            *crypto.PasswordHasher
	tokens            *auth.TokenManager
	dummyHash         string
	now               func() time.Time
	onUserRegistered  func(domain.User)
	regMu             sync.Mutex
	registrationMode  string
	loginSudoGraceTTL time.Duration
}

// SetOnUserRegistered attaches an optional callback fired after a new user account is created
// (used by mesh identity gossip and clipboard bridge auto-binding).
func (s *AuthService) SetOnUserRegistered(fn func(domain.User)) {
	s.regMu.Lock()
	s.onUserRegistered = fn
	s.regMu.Unlock()
}

// SetClock overrides the time source (intended for deterministic tests).
func (s *AuthService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.regMu.Lock()
		s.now = fn
		s.regMu.Unlock()
	}
}

// SetRegistrationMode configures account signup policy ("first-user", "open", or "closed").
func (s *AuthService) SetRegistrationMode(mode string) {
	s.regMu.Lock()
	s.registrationMode = normalizeRegistrationMode(mode)
	s.regMu.Unlock()
}

// RegistrationMode returns the active registration policy.
func (s *AuthService) RegistrationMode() string {
	s.regMu.Lock()
	defer s.regMu.Unlock()
	return s.registrationMode
}

// SetLoginSudoGraceTTL overrides the short-lived sudo grace token duration issued on fresh Register/Login.
func (s *AuthService) SetLoginSudoGraceTTL(ttl time.Duration) {
	s.regMu.Lock()
	if ttl > 0 {
		s.loginSudoGraceTTL = ttl
	}
	s.regMu.Unlock()
}

func normalizeRegistrationMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case RegistrationModeOpen:
		return RegistrationModeOpen
	case RegistrationModeClosed:
		return RegistrationModeClosed
	default:
		return RegistrationModeFirstUser
	}
}

// NewAuthService constructs an AuthService defaulting to REGISTRATION_MODE=first-user
// and a 5-minute login sudo grace window.
func NewAuthService(users repository.UserRepository, hasher *crypto.PasswordHasher, tokens *auth.TokenManager) *AuthService {
	// Precompute a dummy hash so unknown-user logins expend comparable CPU time.
	dummy, _ := hasher.Hash("dummy-timing-equalization-password")
	return &AuthService{
		users:             users,
		hasher:            hasher,
		tokens:            tokens,
		dummyHash:         dummy,
		now:               time.Now,
		registrationMode:  RegistrationModeFirstUser,
		loginSudoGraceTTL: DefaultLoginSudoGraceTTL,
	}
}

// CountUsers returns the total number of registered user accounts.
func (s *AuthService) CountUsers(ctx context.Context) (int, error) {
	return s.users.CountUsers(ctx)
}

// ListUsers returns all registered users ordered by creation time.
func (s *AuthService) ListUsers(ctx context.Context) ([]*domain.User, error) {
	return s.users.ListUsers(ctx)
}

// UpdateUserRole updates a user's RBAC role ("admin" or "member").
func (s *AuthService) UpdateUserRole(ctx context.Context, userID, role string) error {
	role = strings.ToLower(strings.TrimSpace(role))
	if !domain.IsValidRole(role) {
		return domain.NewValidationError("role", "must be admin or member")
	}
	return s.users.UpdateUserRole(ctx, userID, role)
}

// IsRegistrationOpen reports whether initial setup is needed (0 users) and whether public signup is currently allowed.
func (s *AuthService) IsRegistrationOpen(ctx context.Context) (needsSetup bool, registrationOpen bool, err error) {
	count, err := s.users.CountUsers(ctx)
	if err != nil {
		return false, false, err
	}
	mode := s.RegistrationMode()
	needsSetup = count == 0
	registrationOpen = needsSetup || mode == RegistrationModeOpen
	return needsSetup, registrationOpen, nil
}

// Register validates input, enforces registration policy atomically under lock, assigns RoleAdmin
// to the very first user regardless of RegistrationMode, creates the account, and issues tokens
// plus a 5-minute sudo grace token.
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

	// Fast-fail before PBKDF2 work if registration is already closed.
	if count, err := s.users.CountUsers(ctx); err != nil {
		return nil, err
	} else if count > 0 && s.RegistrationMode() != RegistrationModeOpen {
		return nil, domain.ErrRegistrationClosed
	}

	hash, err := s.hasher.Hash(in.Password)
	if err != nil {
		return nil, err
	}
	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}

	s.regMu.Lock()
	count, err := s.users.CountUsers(ctx)
	if err != nil {
		s.regMu.Unlock()
		return nil, err
	}
	var role string
	if count == 0 {
		// First user is always promoted to admin regardless of RegistrationMode.
		role = domain.RoleAdmin
	} else {
		if s.registrationMode != RegistrationModeOpen {
			s.regMu.Unlock()
			return nil, domain.ErrRegistrationClosed
		}
		role = domain.RoleMember
	}

	now := s.now().UTC()
	user := &domain.User{
		ID:           id,
		Email:        domain.NormalizeEmail(in.Email),
		Name:         name,
		Role:         role,
		PasswordHash: hash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	var createErr error
	if count == 0 {
		if fac, ok := s.users.(firstAdminCreator); ok {
			createErr = fac.CreateFirstAdmin(ctx, user)
			if errors.Is(createErr, domain.ErrConflict) {
				if s.registrationMode != RegistrationModeOpen {
					s.regMu.Unlock()
					return nil, fmt.Errorf("%w: %w: %w", domain.ErrRegistrationClosed, domain.ErrForbidden, domain.ErrConflict)
				}
				// Under open registration, another replica just claimed the sole initial admin slot;
				// downgrade cleanly to RoleMember so public signup never mints two RoleAdmin users.
				role = domain.RoleMember
				user.Role = domain.RoleMember
				createErr = s.users.CreateUserWithRole(ctx, user, role)
			}
		} else {
			createErr = s.users.CreateUserWithRole(ctx, user, role)
		}
	} else {
		createErr = s.users.CreateUserWithRole(ctx, user, role)
	}
	if createErr != nil {
		s.regMu.Unlock()
		return nil, createErr
	}
	cb := s.onUserRegistered
	graceTTL := s.loginSudoGraceTTL
	s.regMu.Unlock()

	if cb != nil {
		cb(*user)
	}

	pair, err := s.tokens.IssuePair(user.ID, user.Email, user.Role)
	if err != nil {
		return nil, err
	}
	sudoTok, sudoExp, err := s.tokens.IssueSudo(user.ID, user.Email, graceTTL, user.Role)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:          *user,
		Tokens:        pair,
		SudoToken:     sudoTok,
		SudoExpiresAt: &sudoExp,
	}, nil
}

// BootstrapAdmin idempotently creates the initial admin user ONLY if CountUsers() == 0.
// Returns (user, true, nil) when created, or (nil, false, nil) when at least one user already exists.
func (s *AuthService) BootstrapAdmin(ctx context.Context, email, password string) (*domain.User, bool, error) {
	if err := domain.ValidateEmail(email); err != nil {
		return nil, false, err
	}
	if err := domain.ValidatePassword(password); err != nil {
		return nil, false, err
	}

	s.regMu.Lock()
	count, err := s.users.CountUsers(ctx)
	if err != nil {
		s.regMu.Unlock()
		return nil, false, err
	}
	if count > 0 {
		s.regMu.Unlock()
		return nil, false, nil
	}

	hash, err := s.hasher.Hash(password)
	if err != nil {
		s.regMu.Unlock()
		return nil, false, err
	}
	id, err := domain.NewUUID()
	if err != nil {
		s.regMu.Unlock()
		return nil, false, err
	}
	now := s.now().UTC()
	normEmail := domain.NormalizeEmail(email)
	name := defaultNameFromEmail(normEmail)
	user := &domain.User{
		ID:           id,
		Email:        normEmail,
		Name:         name,
		Role:         domain.RoleAdmin,
		PasswordHash: hash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if fac, ok := s.users.(firstAdminCreator); ok {
		if err := fac.CreateFirstAdmin(ctx, user); err != nil {
			s.regMu.Unlock()
			if errors.Is(err, domain.ErrConflict) {
				return nil, false, nil
			}
			return nil, false, err
		}
	} else if err := s.users.CreateUserWithRole(ctx, user, domain.RoleAdmin); err != nil {
		s.regMu.Unlock()
		return nil, false, err
	}
	cb := s.onUserRegistered
	s.regMu.Unlock()

	if cb != nil {
		cb(*user)
	}
	return user, true, nil
}

// CreateUserByAdmin creates a new user with the requested role, bypassing public RegistrationMode restrictions.
func (s *AuthService) CreateUserByAdmin(ctx context.Context, email, name, password, role string) (*domain.User, error) {
	if err := domain.ValidateEmail(email); err != nil {
		return nil, err
	}
	if err := domain.ValidatePassword(password); err != nil {
		return nil, err
	}
	cleanName := strings.TrimSpace(name)
	if len(cleanName) > 100 {
		return nil, domain.NewValidationError("name", "must be at most 100 characters")
	}
	role = strings.ToLower(strings.TrimSpace(role))
	if role == "" {
		role = domain.RoleMember
	}
	if !domain.IsValidRole(role) {
		return nil, domain.NewValidationError("role", "must be admin or member")
	}

	hash, err := s.hasher.Hash(password)
	if err != nil {
		return nil, err
	}
	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}

	s.regMu.Lock()
	now := s.now().UTC()
	normEmail := domain.NormalizeEmail(email)
	if cleanName == "" {
		cleanName = defaultNameFromEmail(normEmail)
	}
	user := &domain.User{
		ID:           id,
		Email:        normEmail,
		Name:         cleanName,
		Role:         role,
		PasswordHash: hash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := s.users.CreateUserWithRole(ctx, user, role); err != nil {
		s.regMu.Unlock()
		return nil, err
	}
	cb := s.onUserRegistered
	s.regMu.Unlock()

	if cb != nil {
		cb(*user)
	}
	return user, nil
}

// Login authenticates a user by email and password without leaking whether the email exists,
// returning JWT tokens and a 5-minute sudo grace token.
func (s *AuthService) Login(ctx context.Context, in LoginInput) (*AuthResult, error) {
	if len(in.Password) > MaxLoginPasswordBytes {
		return nil, domain.NewValidationError("password", "must be at most 1024 bytes")
	}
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

	role := domain.NormalizeRole(user.Role)
	user.Role = role

	pair, err := s.tokens.IssuePair(user.ID, user.Email, role)
	if err != nil {
		return nil, err
	}
	s.regMu.Lock()
	graceTTL := s.loginSudoGraceTTL
	s.regMu.Unlock()
	sudoTok, sudoExp, err := s.tokens.IssueSudo(user.ID, user.Email, graceTTL, role)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:          *user,
		Tokens:        pair,
		SudoToken:     sudoTok,
		SudoExpiresAt: &sudoExp,
	}, nil
}

// IssueTokensForUser mints a device-bound token pair (stamping "did" into JWTs) for mobile QR sign-in.
// Intentionally NEVER issues a SudoToken without explicit password step-up.
func (s *AuthService) IssueTokensForUser(ctx context.Context, userID, deviceID string) (*AuthResult, error) {
	did := strings.TrimSpace(deviceID)
	if did != "" && (s.tokens.IsDeviceRevoked(did) || s.tokens.IsUserDeviceRevoked(userID, did)) {
		return nil, domain.ErrRevoked
	}
	user, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	role := domain.NormalizeRole(user.Role)
	user.Role = role
	pair, err := s.tokens.IssuePairForDevice(user.ID, user.Email, role, did)
	if err != nil {
		return nil, err
	}
	return &AuthResult{
		User:   *user,
		Tokens: pair,
	}, nil
}

// Refresh validates a refresh token (rejecting revoked devices or replayed jtis), atomically
// rotates the consumed refresh token jti, and issues a new token pair preserving the device ID ("did")
// claim and refreshing the user's current role.
func (s *AuthService) Refresh(ctx context.Context, refreshToken string) (*auth.TokenPair, error) {
	claims, err := s.tokens.Verify(refreshToken, auth.TokenTypeRefresh)
	if err != nil {
		return nil, domain.ErrInvalidToken
	}
	if claims.DeviceID != "" && (s.tokens.IsDeviceRevoked(claims.DeviceID) || s.tokens.IsUserDeviceRevoked(claims.Subject, claims.DeviceID)) {
		return nil, domain.ErrInvalidToken
	}
	user, err := s.users.GetByID(ctx, claims.Subject)
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			return nil, domain.ErrInvalidToken
		}
		return nil, err
	}
	if claims.TokenID != "" && !s.tokens.ConsumeTokenID(claims.TokenID, time.Unix(claims.ExpiresAt, 0)) {
		return nil, domain.ErrInvalidToken
	}
	role := domain.NormalizeRole(user.Role)
	pair, err := s.tokens.IssuePairForSession(user.ID, user.Email, role, claims.DeviceID, claims.SessionID)
	if err != nil {
		return nil, err
	}
	return &pair, nil
}

// GetProfile returns the authenticated user's profile.
func (s *AuthService) GetProfile(ctx context.Context, userID string) (*domain.User, error) {
	u, err := s.users.GetByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	u.Role = domain.NormalizeRole(u.Role)
	return u, nil
}

// ResolveLiveUser resolves a JWT caller's current user record and live RBAC role by ID,
// falling back to normalized email if federated mesh identity sync canonicalized the account's UUID.
func (s *AuthService) ResolveLiveUser(ctx context.Context, userID, email string) (*domain.User, error) {
	u, err := s.users.GetByID(ctx, userID)
	if errors.Is(err, domain.ErrNotFound) && strings.TrimSpace(email) != "" {
		u, err = s.users.GetByEmail(ctx, domain.NormalizeEmail(email))
	}
	if err != nil {
		return nil, err
	}
	u.Role = domain.NormalizeRole(u.Role)
	return u, nil
}

// AccessTTL returns the configured access token duration (defaults to 15 minutes when unset).
func (s *AuthService) AccessTTL() time.Duration {
	if s.tokens != nil && s.tokens.AccessTTL() > 0 {
		return s.tokens.AccessTTL()
	}
	return 15 * time.Minute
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
	if len(password) > MaxLoginPasswordBytes {
		return nil, domain.NewValidationError("password", "must be at most 1024 bytes")
	}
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
	sudoTok, exp, err := s.tokens.IssueSudo(user.ID, user.Email, ttl, domain.NormalizeRole(user.Role))
	if err != nil {
		return nil, err
	}
	return &SudoResult{
		Verified:  true,
		SudoToken: sudoTok,
		ExpiresAt: exp,
	}, nil
}

func defaultNameFromEmail(email string) string {
	local, _, ok := strings.Cut(email, "@")
	if !ok {
		return ""
	}
	local = strings.TrimSpace(local)
	if len(local) > 100 {
		local = local[:100]
	}
	return local
}
