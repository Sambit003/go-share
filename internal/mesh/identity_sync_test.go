package mesh

import (
	"context"
	"testing"
	"time"

	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository/memory"
)

func TestIdentitySyncNeverEscalatesUserRoleToAdmin(t *testing.T) {
	ctx := context.Background()
	store := memory.NewStore()
	hasher := crypto.NewPasswordHasher(1000)
	pwHash, err := hasher.Hash("StrongPassword123!")
	if err != nil {
		t.Fatalf("hash password: %v", err)
	}

	now := time.Date(2026, 12, 24, 10, 0, 0, 0, time.UTC)
	localAdminID := "11111111-1111-4111-8111-111111111111"
	localMemberID := "22222222-2222-4222-8222-222222222222"
	remoteNewID := "33333333-3333-4333-8333-333333333333"

	if err := store.Users().CreateUserWithRole(ctx, &domain.User{
		ID: localAdminID, Email: "owner@lan.local", Name: "Owner", PasswordHash: pwHash, CreatedAt: now, UpdatedAt: now,
	}, domain.RoleAdmin); err != nil {
		t.Fatalf("create local admin: %v", err)
	}
	if err := store.Users().CreateUserWithRole(ctx, &domain.User{
		ID: localMemberID, Email: "member@lan.local", Name: "Member", PasswordHash: pwHash, CreatedAt: now.Add(time.Minute), UpdatedAt: now.Add(time.Minute),
	}, domain.RoleMember); err != nil {
		t.Fatalf("create local member: %v", err)
	}

	syncSvc := NewIdentitySyncService(ctx, nil, store.Users(), store.PQCKeys(), nil, nil)

	// Malicious or admin-tagged remote sync attempts to:
	// 1) Escalate existing local member to admin
	// 2) Insert brand-new remote user with admin role
	// 3) Demote existing local admin to member
	incoming := []UserSyncRecord{
		{
			ID:           localMemberID,
			Email:        "member@lan.local",
			Name:         "Member Updated",
			Role:         domain.RoleAdmin,
			PasswordHash: pwHash,
			CreatedAt:    now.Add(time.Minute),
			UpdatedAt:    now.Add(2 * time.Minute),
		},
		{
			ID:           remoteNewID,
			Email:        "remote-admin@lan.local",
			Name:         "Remote Admin",
			Role:         domain.RoleAdmin,
			PasswordHash: pwHash,
			CreatedAt:    now.Add(2 * time.Minute),
			UpdatedAt:    now.Add(2 * time.Minute),
		},
		{
			ID:           localAdminID,
			Email:        "owner@lan.local",
			Name:         "Owner Updated",
			Role:         domain.RoleMember,
			PasswordHash: pwHash,
			CreatedAt:    now,
			UpdatedAt:    now.Add(2 * time.Minute),
		},
	}

	if _, err := syncSvc.HandleSyncUsers(ctx, incoming); err != nil {
		t.Fatalf("HandleSyncUsers: %v", err)
	}

	gotMember, err := store.Users().GetByEmail(ctx, "member@lan.local")
	if err != nil {
		t.Fatalf("GetByEmail member: %v", err)
	}
	if gotMember.Role != domain.RoleMember {
		t.Fatalf("existing local member was escalated to %q via mesh sync!", gotMember.Role)
	}

	gotRemote, err := store.Users().GetByEmail(ctx, "remote-admin@lan.local")
	if err != nil {
		t.Fatalf("GetByEmail remote-admin: %v", err)
	}
	if gotRemote.Role != domain.RoleMember {
		t.Fatalf("newly synced remote user received role %q, want %q", gotRemote.Role, domain.RoleMember)
	}

	gotAdmin, err := store.Users().GetByEmail(ctx, "owner@lan.local")
	if err != nil {
		t.Fatalf("GetByEmail owner: %v", err)
	}
	if gotAdmin.Role != domain.RoleAdmin {
		t.Fatalf("existing local admin role was altered to %q via mesh sync!", gotAdmin.Role)
	}
}
