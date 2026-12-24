package domain

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestUserRolesAndHelpers(t *testing.T) {
	admin := User{ID: "u1", Email: "admin@example.com", Role: RoleAdmin}
	member := User{ID: "u2", Email: "member@example.com", Role: RoleMember}
	empty := User{ID: "u3", Email: "empty@example.com"}

	if !admin.IsAdmin() {
		t.Fatal("expected admin.IsAdmin() == true")
	}
	if member.IsAdmin() || empty.IsAdmin() {
		t.Fatal("expected non-admin IsAdmin() == false")
	}

	if !IsValidRole(RoleAdmin) || !IsValidRole(RoleMember) {
		t.Fatal("expected admin and member to be valid roles")
	}
	if IsValidRole("") || IsValidRole("superadmin") || IsValidRole("ADMIN") {
		t.Fatal("expected invalid roles to be rejected by IsValidRole")
	}

	if got := NormalizeRole(" ADMIN "); got != RoleAdmin {
		t.Fatalf("NormalizeRole(ADMIN) = %q, want %q", got, RoleAdmin)
	}
	if got := NormalizeRole(""); got != RoleMember {
		t.Fatalf("NormalizeRole(\"\") = %q, want %q", got, RoleMember)
	}
	if got := NormalizeRole("unknown"); got != RoleMember {
		t.Fatalf("NormalizeRole(unknown) = %q, want %q", got, RoleMember)
	}
}

func TestShareLinkJSONRedaction(t *testing.T) {
	link := ShareLink{
		ID:             "l1",
		FileID:         "f1",
		CreatedBy:      "u1",
		TokenHash:      "secret-hash",
		EncryptedToken: "secret-ciphertext",
		PasswordHash:   "secret-pwhash",
		Token:          "raw-owner-token",
		CreatedAt:      time.Now().UTC(),
	}
	raw, err := json.Marshal(link)
	if err != nil {
		t.Fatalf("json.Marshal: %v", err)
	}
	s := string(raw)
	for _, forbidden := range []string{"secret-hash", "secret-ciphertext", "secret-pwhash", "encrypted_token", "token_hash"} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("ShareLink JSON leaked %q: %s", forbidden, s)
		}
	}
	if !strings.Contains(s, `"token":"raw-owner-token"`) {
		t.Fatalf("expected owner token in JSON when populated, got: %s", s)
	}

	link.Token = ""
	raw2, err := json.Marshal(link)
	if err != nil {
		t.Fatalf("json.Marshal(empty token): %v", err)
	}
	if strings.Contains(string(raw2), `"token"`) {
		t.Fatalf("expected empty token to be omitted from JSON, got: %s", string(raw2))
	}
}
