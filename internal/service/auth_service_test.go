package service

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
)

func newTestAuthService(t *testing.T, now time.Time) (*AuthService, *auth.TokenManager, *memory.Store) {
	t.Helper()
	store := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000)
	tokens, err := auth.NewTokenManager(bytes.Repeat([]byte("k"), 32), "go-share-test", 15*time.Minute, 7*24*time.Hour)
	if err != nil {
		t.Fatalf("NewTokenManager: %v", err)
	}
	tokens.SetClock(func() time.Time { return now })
	svc := NewAuthService(store.Users(), hasher, tokens)
	svc.SetClock(func() time.Time { return now })
	return svc, tokens, store
}

func TestAuthServiceFirstUserAdminAndRegistrationModes(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, tokens, _ := newTestAuthService(t, now)

	// Default mode is first-user
	if got := svc.RegistrationMode(); got != RegistrationModeFirstUser {
		t.Fatalf("default RegistrationMode = %q, want %q", got, RegistrationModeFirstUser)
	}
	needsSetup, regOpen, err := svc.IsRegistrationOpen(ctx)
	if err != nil || !needsSetup || !regOpen {
		t.Fatalf("IsRegistrationOpen(0 users): needsSetup=%v regOpen=%v err=%v", needsSetup, regOpen, err)
	}

	// 1st signup becomes admin and receives 5-min sudo grace token
	res1, err := svc.Register(ctx, RegisterInput{
		Email: "owner@lan.local", Name: "Owner", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("1st Register: %v", err)
	}
	if res1.User.Role != domain.RoleAdmin {
		t.Fatalf("1st user role = %q, want %q", res1.User.Role, domain.RoleAdmin)
	}
	claims, err := tokens.Verify(res1.Tokens.AccessToken, auth.TokenTypeAccess)
	if err != nil || claims.Role != domain.RoleAdmin {
		t.Fatalf("access token role claim mismatch: claims=%+v err=%v", claims, err)
	}
	if res1.SudoToken == "" || res1.SudoExpiresAt == nil {
		t.Fatal("expected 5-min SudoToken on fresh Register")
	}
	sudoClaims, err := tokens.Verify(res1.SudoToken, auth.TokenTypeSudo)
	if err != nil || sudoClaims.Subject != res1.User.ID {
		t.Fatalf("fresh Register SudoToken invalid: claims=%+v err=%v", sudoClaims, err)
	}
	if diff := res1.SudoExpiresAt.Sub(now); diff != DefaultLoginSudoGraceTTL {
		t.Fatalf("SudoExpiresAt diff = %v, want %v", diff, DefaultLoginSudoGraceTTL)
	}

	// Now setup is complete and public signup is closed under first-user
	needsSetup, regOpen, err = svc.IsRegistrationOpen(ctx)
	if err != nil || needsSetup || regOpen {
		t.Fatalf("IsRegistrationOpen(1 user, first-user): needsSetup=%v regOpen=%v err=%v", needsSetup, regOpen, err)
	}

	// 2nd signup is blocked with ErrRegistrationClosed
	if _, err := svc.Register(ctx, RegisterInput{
		Email: "second@lan.local", Name: "Second", Password: "StrongPassword123!",
	}); !errors.Is(err, domain.ErrRegistrationClosed) {
		t.Fatalf("expected ErrRegistrationClosed on 2nd signup under first-user, got %v", err)
	}

	// Switching to RegistrationModeOpen allows 2nd signup as member
	svc.SetRegistrationMode(RegistrationModeOpen)
	res2, err := svc.Register(ctx, RegisterInput{
		Email: "member@lan.local", Name: "Member", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("2nd Register under open mode: %v", err)
	}
	if res2.User.Role != domain.RoleMember {
		t.Fatalf("2nd user role = %q, want %q", res2.User.Role, domain.RoleMember)
	}

	// RegistrationModeClosed still allows first user on an empty store
	closedSvc, _, _ := newTestAuthService(t, now)
	closedSvc.SetRegistrationMode(RegistrationModeClosed)
	firstClosed, err := closedSvc.Register(ctx, RegisterInput{
		Email: "first@lan.local", Name: "First", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("1st Register under closed mode (0 users) should succeed as admin: %v", err)
	}
	if firstClosed.User.Role != domain.RoleAdmin {
		t.Fatalf("1st user under closed mode role = %q, want admin", firstClosed.User.Role)
	}
	if _, err := closedSvc.Register(ctx, RegisterInput{
		Email: "second@lan.local", Name: "Second", Password: "StrongPassword123!",
	}); !errors.Is(err, domain.ErrRegistrationClosed) {
		t.Fatalf("expected ErrRegistrationClosed on 2nd signup under closed mode, got %v", err)
	}
}

func TestAuthServiceConcurrentFirstUserRegistrationRace(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, _, _ := newTestAuthService(t, now)

	const workers = 10
	var succeeded atomic.Int32
	var closedCount atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			res, err := svc.Register(ctx, RegisterInput{
				Email:    fmt.Sprintf("user%d@lan.local", idx),
				Name:     fmt.Sprintf("User %d", idx),
				Password: "StrongPassword123!",
			})
			if err == nil {
				if res.User.Role != domain.RoleAdmin {
					t.Errorf("winner got role %q, want admin", res.User.Role)
				}
				succeeded.Add(1)
				return
			}
			if errors.Is(err, domain.ErrRegistrationClosed) {
				closedCount.Add(1)
				return
			}
			t.Errorf("unexpected error from concurrent Register: %v", err)
		}(i)
	}
	close(start)
	wg.Wait()

	if succeeded.Load() != 1 || closedCount.Load() != workers-1 {
		t.Fatalf("expected exactly 1 admin winner and %d closed, got succeeded=%d closed=%d", workers-1, succeeded.Load(), closedCount.Load())
	}
}

func TestAuthServiceBootstrapAdminAndCreateUserByAdmin(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, _, _ := newTestAuthService(t, now)

	admin, created, err := svc.BootstrapAdmin(ctx, "boot@lan.local", "StrongPassword123!")
	if err != nil || !created || admin == nil || admin.Role != domain.RoleAdmin {
		t.Fatalf("BootstrapAdmin(empty): admin=%+v created=%v err=%v", admin, created, err)
	}

	// Second BootstrapAdmin is an idempotent no-op
	admin2, created2, err := svc.BootstrapAdmin(ctx, "other@lan.local", "StrongPassword123!")
	if err != nil || created2 || admin2 != nil {
		t.Fatalf("BootstrapAdmin(non-empty): admin=%+v created=%v err=%v", admin2, created2, err)
	}

	// CreateUserByAdmin bypasses RegistrationModeFirstUser and preserves explicit Name
	member, err := svc.CreateUserByAdmin(ctx, "team@lan.local", "  Team Member  ", "StrongPassword123!", domain.RoleMember)
	if err != nil || member.Role != domain.RoleMember || member.Name != "Team Member" {
		t.Fatalf("CreateUserByAdmin(member): user=%+v err=%v", member, err)
	}
	// Empty/whitespace Name falls back to email prefix
	fallbackUser, err := svc.CreateUserByAdmin(ctx, "designer@lan.local", "   ", "StrongPassword123!", domain.RoleMember)
	if err != nil || fallbackUser.Name != "designer" {
		t.Fatalf("CreateUserByAdmin(empty name fallback): user=%+v err=%v", fallbackUser, err)
	}
	if _, err := svc.CreateUserByAdmin(ctx, "bad@lan.local", "Bad", "StrongPassword123!", "root"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for invalid role, got %v", err)
	}
}

func TestAuthServiceLoginSudoGraceAndDeviceRevocation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, tokens, _ := newTestAuthService(t, now)

	reg, err := svc.Register(ctx, RegisterInput{
		Email: "alice@lan.local", Name: "Alice", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// Fresh Login issues a 5-min SudoToken
	loginRes, err := svc.Login(ctx, LoginInput{
		Email: "alice@lan.local", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("Login: %v", err)
	}
	if loginRes.SudoToken == "" {
		t.Fatal("expected 5-min SudoToken on fresh Login")
	}
	if _, err := tokens.Verify(loginRes.SudoToken, auth.TokenTypeSudo); err != nil {
		t.Fatalf("verify login SudoToken: %v", err)
	}
	// Expires after 5 minutes
	tokens.SetClock(func() time.Time { return now.Add(5*time.Minute + time.Second) })
	if _, err := tokens.Verify(loginRes.SudoToken, auth.TokenTypeSudo); err == nil {
		t.Fatal("expected login SudoToken to expire after 5 minutes")
	}
	tokens.SetClock(func() time.Time { return now })

	// IssueTokensForUser (mobile QR claim) stamps did and NEVER issues SudoToken
	mobileRes, err := svc.IssueTokensForUser(ctx, reg.User.ID, "iphone-uuid-42")
	if err != nil {
		t.Fatalf("IssueTokensForUser: %v", err)
	}
	if mobileRes.SudoToken != "" {
		t.Fatal("IssueTokensForUser must NEVER grant a SudoToken")
	}
	accClaims, err := tokens.Verify(mobileRes.Tokens.AccessToken, auth.TokenTypeAccess)
	if err != nil || accClaims.DeviceID != "iphone-uuid-42" || accClaims.Role != domain.RoleAdmin {
		t.Fatalf("mobile access claims mismatch: %+v err=%v", accClaims, err)
	}

	// Refresh preserves DeviceID ("did")
	refreshed, err := svc.Refresh(ctx, mobileRes.Tokens.RefreshToken)
	if err != nil {
		t.Fatalf("Refresh before revocation: %v", err)
	}
	refAccClaims, err := tokens.Verify(refreshed.AccessToken, auth.TokenTypeAccess)
	if err != nil || refAccClaims.DeviceID != "iphone-uuid-42" {
		t.Fatalf("refreshed token lost DeviceID claim: %+v err=%v", refAccClaims, err)
	}

	// Revoking the device immediately rejects access JWTs, refresh tokens, and new issuance
	tokens.RevokeDevice("iphone-uuid-42")
	if _, err := tokens.Verify(refreshed.AccessToken, auth.TokenTypeAccess); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected revoked access token rejection, got %v", err)
	}
	if _, err := svc.Refresh(ctx, refreshed.RefreshToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("expected Refresh to reject revoked device token, got %v", err)
	}
	if _, err := svc.IssueTokensForUser(ctx, reg.User.ID, "iphone-uuid-42"); !errors.Is(err, domain.ErrRevoked) {
		t.Fatalf("expected IssueTokensForUser to reject revoked device, got %v", err)
	}
}

func TestAuthServiceRefreshTokenSingleUseRotationAndMaxPasswordLength(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC)
	svc, _, _ := newTestAuthService(t, now)

	reg, err := svc.Register(ctx, RegisterInput{
		Email: "rotate@lan.local", Name: "Rotate", Password: "StrongPassword123!",
	})
	if err != nil {
		t.Fatalf("Register: %v", err)
	}

	// 1. F-08: First Refresh succeeds and rotates refresh jti; replaying old refresh token MUST fail!
	pair1, err := svc.Refresh(ctx, reg.Tokens.RefreshToken)
	if err != nil {
		t.Fatalf("1st Refresh: %v", err)
	}
	if pair1.RefreshToken == reg.Tokens.RefreshToken {
		t.Fatal("expected rotated refresh token string to differ from consumed token")
	}
	if _, err := svc.Refresh(ctx, reg.Tokens.RefreshToken); !errors.Is(err, domain.ErrInvalidToken) {
		t.Fatalf("SECURITY FAILURE (F-08): replayed refresh token was accepted (err=%v)", err)
	}
	// New rotated refresh token works once.
	if _, err := svc.Refresh(ctx, pair1.RefreshToken); err != nil {
		t.Fatalf("Refresh with rotated token failed: %v", err)
	}

	// 2. F-09: Passwords > 1024 bytes are rejected before PBKDF2 work on both Login and VerifyPassword.
	hugePass := strings.Repeat("A", MaxLoginPasswordBytes+1)
	if _, err := svc.Login(ctx, LoginInput{Email: "rotate@lan.local", Password: hugePass}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for >1024-byte Login password, got %v", err)
	}
	if _, err := svc.VerifyPassword(ctx, reg.User.ID, hugePass, time.Minute); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for >1024-byte VerifyPassword password, got %v", err)
	}
}

type advisoryLockedUserRepo struct {
	*memory.Store
	advisoryMu  sync.Mutex
	beforeLock  func()
}

func (r *advisoryLockedUserRepo) CreateFirstAdmin(ctx context.Context, user *domain.User) error {
	if r.beforeLock != nil {
		r.beforeLock()
	}
	r.advisoryMu.Lock()
	defer r.advisoryMu.Unlock()
	cnt, err := r.Store.Users().CountUsers(ctx)
	if err != nil {
		return err
	}
	if cnt > 0 {
		return domain.ErrConflict
	}
	return r.Store.Users().CreateUserWithRole(ctx, user, domain.RoleAdmin)
}

func TestL1_MultiReplicaPostgresFirstAdminLockAcrossAuthServiceInstances(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 24, 19, 0, 0, 0, time.UTC)
	hasher := crypto.NewPasswordHasher(1000)

	newReplicas := func(mode string, n int) ([]*AuthService, *advisoryLockedUserRepo) {
		sharedRepo := &advisoryLockedUserRepo{Store: memory.NewStore()}
		replicas := make([]*AuthService, n)
		for i := 0; i < n; i++ {
			tm, err := auth.NewTokenManager(bytes.Repeat([]byte("m"), 32), "go-share-multi", 15*time.Minute, 7*24*time.Hour)
			if err != nil {
				t.Fatalf("NewTokenManager: %v", err)
			}
			tm.SetClock(func() time.Time { return now })
			svc := NewAuthService(sharedRepo, hasher, tm)
			svc.SetClock(func() time.Time { return now })
			svc.SetRegistrationMode(mode)
			replicas[i] = svc
		}
		return replicas, sharedRepo
	}

	// 1a. Synchronized barrier race: force all 4 independent AuthService replicas past CountUsers == 0
	// into CreateFirstAdmin simultaneously so the DB-level advisory lock alone decides the winner.
	barrierReplicas, barrierRepo := newReplicas(RegistrationModeFirstUser, 4)
	var entered atomic.Int32
	allAtCreate := make(chan struct{})
	barrierRepo.beforeLock = func() {
		if entered.Add(1) == int32(len(barrierReplicas)) {
			close(allAtCreate)
		}
		<-allAtCreate
	}
	var (
		bWins   atomic.Int32
		bLosers atomic.Int32
		bWG     sync.WaitGroup
	)
	for i := 0; i < len(barrierReplicas); i++ {
		bWG.Add(1)
		go func(idx int) {
			defer bWG.Done()
			res, err := barrierReplicas[idx].Register(ctx, RegisterInput{
				Email:    fmt.Sprintf("barrier-%d@lan.local", idx),
				Name:     fmt.Sprintf("Barrier %d", idx),
				Password: "StrongPassword123!",
			})
			if err == nil {
				if res.User.Role != domain.RoleAdmin {
					t.Errorf("barrier winner got role %q, want admin", res.User.Role)
				}
				bWins.Add(1)
				return
			}
			if errors.Is(err, domain.ErrRegistrationClosed) && errors.Is(err, domain.ErrForbidden) && errors.Is(err, domain.ErrConflict) {
				bLosers.Add(1)
				return
			}
			t.Errorf("unexpected barrier Register error: %v", err)
		}(i)
	}
	bWG.Wait()
	if bWins.Load() != 1 || bLosers.Load() != int32(len(barrierReplicas)-1) {
		t.Fatalf("SECURITY FAILURE (L1 barrier): expected 1 admin winner and %d losers, got wins=%d losers=%d",
			len(barrierReplicas)-1, bWins.Load(), bLosers.Load())
	}

	// 1b. Multi-replica race under RegistrationModeFirstUser: 12 concurrent requests across 4 independent AuthService replicas!
	replicas, sharedRepo := newReplicas(RegistrationModeFirstUser, 4)
	const workers = 12
	var (
		wins   atomic.Int32
		losers atomic.Int32
		wg     sync.WaitGroup
	)
	start := make(chan struct{})
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			svc := replicas[idx%len(replicas)]
			res, err := svc.Register(ctx, RegisterInput{
				Email:    fmt.Sprintf("pod-user-%d@lan.local", idx),
				Name:     fmt.Sprintf("Pod User %d", idx),
				Password: "StrongPassword123!",
			})
			if err == nil {
				if res.User.Role != domain.RoleAdmin {
					t.Errorf("winner got role %q, want admin", res.User.Role)
				}
				wins.Add(1)
				return
			}
			if errors.Is(err, domain.ErrRegistrationClosed) {
				losers.Add(1)
				return
			}
			t.Errorf("unexpected multi-replica Register error: %v", err)
		}(i)
	}
	close(start)
	wg.Wait()

	if wins.Load() != 1 || losers.Load() != workers-1 {
		t.Fatalf("SECURITY FAILURE (L1 first-user): expected 1 admin winner and %d losers, got wins=%d losers=%d",
			workers-1, wins.Load(), losers.Load())
	}
	if cnt, _ := sharedRepo.CountUsers(ctx); cnt != 1 {
		t.Fatalf("expected CountUsers == 1, got %d", cnt)
	}

	// 2. Multi-replica race under RegistrationModeOpen: 8 concurrent requests across 4 replicas -> 1 admin + 7 members (NEVER 2 admins!).
	openReplicas, openRepo := newReplicas(RegistrationModeOpen, 4)
	const openWorkers = 8
	var (
		adminCount  atomic.Int32
		memberCount atomic.Int32
		wgOpen      sync.WaitGroup
	)
	startOpen := make(chan struct{})
	for i := 0; i < openWorkers; i++ {
		wgOpen.Add(1)
		go func(idx int) {
			defer wgOpen.Done()
			<-startOpen
			svc := openReplicas[idx%len(openReplicas)]
			res, err := svc.Register(ctx, RegisterInput{
				Email:    fmt.Sprintf("open-user-%d@lan.local", idx),
				Name:     fmt.Sprintf("Open User %d", idx),
				Password: "StrongPassword123!",
			})
			if err != nil {
				t.Errorf("unexpected Register error in open mode: %v", err)
				return
			}
			switch res.User.Role {
			case domain.RoleAdmin:
				adminCount.Add(1)
			case domain.RoleMember:
				memberCount.Add(1)
			default:
				t.Errorf("unexpected role %q", res.User.Role)
			}
		}(i)
	}
	close(startOpen)
	wgOpen.Wait()

	if adminCount.Load() != 1 || memberCount.Load() != openWorkers-1 {
		t.Fatalf("SECURITY FAILURE (L1 open mode): expected 1 admin and %d members, got admins=%d members=%d",
			openWorkers-1, adminCount.Load(), memberCount.Load())
	}
	allOpen, _ := openRepo.ListUsers(ctx)
	if len(allOpen) != openWorkers {
		t.Fatalf("expected %d total users, got %d", openWorkers, len(allOpen))
	}

	// 3. Multi-replica BootstrapAdmin race across 4 replicas on an empty DB -> 1 created, 3 idempotent no-ops.
	bootReplicas, bootRepo := newReplicas(RegistrationModeFirstUser, 4)
	var (
		bootCreated atomic.Int32
		bootNoop    atomic.Int32
		wgBoot      sync.WaitGroup
	)
	startBoot := make(chan struct{})
	for i := 0; i < len(bootReplicas); i++ {
		wgBoot.Add(1)
		go func(idx int) {
			defer wgBoot.Done()
			<-startBoot
			u, created, err := bootReplicas[idx].BootstrapAdmin(ctx, "bootstrap@lan.local", "StrongPassword123!")
			if err != nil {
				t.Errorf("BootstrapAdmin error: %v", err)
				return
			}
			if created && u != nil && u.Role == domain.RoleAdmin {
				bootCreated.Add(1)
			} else if !created && u == nil {
				bootNoop.Add(1)
			} else {
				t.Errorf("unexpected BootstrapAdmin result: u=%+v created=%v", u, created)
			}
		}(i)
	}
	close(startBoot)
	wgBoot.Wait()
	if bootCreated.Load() != 1 || bootNoop.Load() != int32(len(bootReplicas)-1) {
		t.Fatalf("expected 1 BootstrapAdmin winner and %d no-ops, got created=%d noop=%d",
			len(bootReplicas)-1, bootCreated.Load(), bootNoop.Load())
	}
	if cnt, _ := bootRepo.CountUsers(ctx); cnt != 1 {
		t.Fatalf("expected 1 bootstrapped admin user, got %d", cnt)
	}
}
