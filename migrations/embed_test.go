package migrations

import (
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

type migrationFile struct {
	num  int
	name string
}

func TestAllUpEmbedsAllUpMigrationsInOrder(t *testing.T) {
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatalf("read migrations directory: %v", err)
	}

	var upFiles []migrationFile
	seenNums := make(map[int]string)

	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasSuffix(name, ".up.sql") {
			continue
		}

		prefix, _, ok := strings.Cut(name, "_")
		if !ok {
			t.Fatalf("migration file %q does not have numeric prefix before '_'", name)
		}
		num, err := strconv.Atoi(prefix)
		if err != nil {
			t.Fatalf("migration file %q has non-numeric prefix %q: %v", name, prefix, err)
		}
		if prev, dup := seenNums[num]; dup {
			t.Fatalf("duplicate migration sequence number %d for %q and %q", num, prev, name)
		}
		seenNums[num] = name
		upFiles = append(upFiles, migrationFile{num: num, name: name})
	}

	if len(upFiles) == 0 {
		t.Fatal("expected at least one *.up.sql migration file on disk")
	}

	sort.Slice(upFiles, func(i, j int) bool {
		return upFiles[i].num < upFiles[j].num
	})

	embedded := AllUp()
	if len(embedded) != len(upFiles) {
		var names []string
		for _, f := range upFiles {
			names = append(names, f.name)
		}
		t.Fatalf("AllUp() returned %d migrations, but %d *.up.sql files exist on disk (%v)", len(embedded), len(upFiles), names)
	}

	for i, f := range upFiles {
		raw, err := os.ReadFile(f.name)
		if err != nil {
			t.Fatalf("read %s: %v", f.name, err)
		}
		diskSQL := string(raw)
		if strings.TrimSpace(diskSQL) == "" {
			t.Fatalf("migration %s on disk is empty", f.name)
		}
		if embedded[i] != diskSQL {
			t.Fatalf("AllUp()[%d] does not match %s on disk (missing embed or out-of-order migration)", i, f.name)
		}
	}
}

func TestMigrations009And010Contents(t *testing.T) {
	if !strings.Contains(UserRolesUp, "ADD COLUMN IF NOT EXISTS role") {
		t.Fatalf("009_user_roles.up.sql missing idempotent role column addition: %s", UserRolesUp)
	}
	if !strings.Contains(UserRolesUp, "SET role = 'admin'") || !strings.Contains(UserRolesUp, "NOT EXISTS") {
		t.Fatalf("009_user_roles.up.sql missing idempotent earliest-user admin promotion: %s", UserRolesUp)
	}
	if !strings.Contains(ShareLinkEncryptedTokenUp, "ADD COLUMN IF NOT EXISTS encrypted_token") {
		t.Fatalf("010_share_link_encrypted_token.up.sql missing encrypted_token column addition: %s", ShareLinkEncryptedTokenUp)
	}
}
