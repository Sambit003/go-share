package postgres

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"

	"go-share/internal/domain"
)

// Minimal fake database/sql/driver to test PostgreSQL repository SQL construction and error mapping locally.
type fakeDriver struct {
	mu         sync.Mutex
	advisoryMu sync.Mutex
	execFn     func(query string, args []driver.NamedValue) (driver.Result, error)
	queryFn    func(query string, args []driver.NamedValue) (driver.Rows, error)
	queries    []string
}

func (d *fakeDriver) Open(string) (driver.Conn, error) { return &fakeConn{d: d}, nil }

type fakeConn struct {
	d            *fakeDriver
	heldAdvisory bool
}

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *fakeConn) Close() error {
	if c.heldAdvisory {
		c.heldAdvisory = false
		c.d.advisoryMu.Unlock()
	}
	return nil
}
func (c *fakeConn) Begin() (driver.Tx, error) {
	return c.BeginTx(context.Background(), driver.TxOptions{})
}
func (c *fakeConn) BeginTx(_ context.Context, _ driver.TxOptions) (driver.Tx, error) {
	c.d.mu.Lock()
	c.d.queries = append(c.d.queries, "BEGIN")
	c.d.mu.Unlock()
	return &fakeTx{c: c}, nil
}

type fakeTx struct{ c *fakeConn }

func (tx *fakeTx) Commit() error {
	tx.c.d.mu.Lock()
	tx.c.d.queries = append(tx.c.d.queries, "COMMIT")
	tx.c.d.mu.Unlock()
	if tx.c.heldAdvisory {
		tx.c.heldAdvisory = false
		tx.c.d.advisoryMu.Unlock()
	}
	return nil
}

func (tx *fakeTx) Rollback() error {
	tx.c.d.mu.Lock()
	tx.c.d.queries = append(tx.c.d.queries, "ROLLBACK")
	tx.c.d.mu.Unlock()
	if tx.c.heldAdvisory {
		tx.c.heldAdvisory = false
		tx.c.d.advisoryMu.Unlock()
	}
	return nil
}

func (c *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if strings.Contains(query, "pg_advisory_xact_lock") && !c.heldAdvisory {
		c.d.advisoryMu.Lock()
		c.heldAdvisory = true
	}
	c.d.mu.Lock()
	c.d.queries = append(c.d.queries, query)
	fn := c.d.execFn
	c.d.mu.Unlock()
	if fn != nil {
		return fn(query, args)
	}
	return driver.RowsAffected(1), nil
}

func (c *fakeConn) QueryContext(_ context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	c.d.mu.Lock()
	c.d.queries = append(c.d.queries, query)
	fn := c.d.queryFn
	c.d.mu.Unlock()
	if fn != nil {
		return fn(query, args)
	}
	return &fakeRows{}, nil
}

type fakeRows struct {
	cols []string
	data [][]driver.Value
	idx  int
}

func (r *fakeRows) Columns() []string { return r.cols }
func (r *fakeRows) Close() error      { return nil }
func (r *fakeRows) Next(dest []driver.Value) error {
	if r.idx >= len(r.data) {
		return io.EOF
	}
	copy(dest, r.data[r.idx])
	r.idx++
	return nil
}

var (
	regOnce sync.Once
	drv     = &fakeDriver{}
)

func openFakeDB(t *testing.T) *Store {
	t.Helper()
	regOnce.Do(func() {
		sql.Register("goshare_fake_pg", drv)
	})
	drv.mu.Lock()
	drv.execFn = nil
	drv.queryFn = nil
	drv.queries = nil
	drv.mu.Unlock()

	db, err := sql.Open("goshare_fake_pg", "")
	if err != nil {
		t.Fatalf("sql.Open: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return NewStore(db)
}

func TestPostgresUserRepoConflictAndNotFound(t *testing.T) {
	ctx := context.Background()
	store := openFakeDB(t)

	drv.execFn = func(query string, args []driver.NamedValue) (driver.Result, error) {
		if !strings.Contains(query, "INSERT INTO users") || !strings.Contains(query, "role") {
			t.Fatalf("unexpected query: %s", query)
		}
		return nil, errors.New("ERROR: duplicate key value violates unique constraint (SQLSTATE 23505)")
	}
	err := store.Users().Create(ctx, &domain.User{
		ID: "u1", Email: "alice@example.com", PasswordHash: "h", CreatedAt: time.Now(), UpdatedAt: time.Now(),
	})
	if !errors.Is(err, domain.ErrConflict) {
		t.Fatalf("expected ErrConflict on 23505, got %v", err)
	}

	drv.queryFn = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		return &fakeRows{cols: []string{"id", "email", "name", "role", "password_hash", "created_at", "updated_at"}}, nil
	}
	if _, err := store.Users().GetByEmail(ctx, "missing@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestPostgresUserRolesCountListAndSyncNonEscalation(t *testing.T) {
	ctx := context.Background()
	store := openFakeDB(t)
	now := time.Now().UTC()

	// CreateUserWithRole validates role and passes it into INSERT
	if err := store.Users().CreateUserWithRole(ctx, &domain.User{ID: "u1", Email: "a@ex.com", PasswordHash: "h", CreatedAt: now, UpdatedAt: now}, "superadmin"); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected ErrValidation for invalid role, got %v", err)
	}

	var gotRoleArg any
	drv.execFn = func(query string, args []driver.NamedValue) (driver.Result, error) {
		gotRoleArg = args[3].Value
		return driver.RowsAffected(1), nil
	}
	u := &domain.User{ID: "u1", Email: "admin@ex.com", Name: "Admin", PasswordHash: "h", CreatedAt: now, UpdatedAt: now}
	if err := store.Users().CreateUserWithRole(ctx, u, domain.RoleAdmin); err != nil {
		t.Fatalf("CreateUserWithRole: %v", err)
	}
	if gotRoleArg != domain.RoleAdmin || u.Role != domain.RoleAdmin {
		t.Fatalf("expected role=%q, got arg=%v user.Role=%q", domain.RoleAdmin, gotRoleArg, u.Role)
	}

	// UpdateUserRole
	drv.execFn = func(query string, args []driver.NamedValue) (driver.Result, error) {
		if !strings.Contains(query, "UPDATE users SET role = $1") {
			t.Fatalf("unexpected UpdateUserRole query: %s", query)
		}
		return driver.RowsAffected(1), nil
	}
	if err := store.Users().UpdateUserRole(ctx, "u1", domain.RoleMember); err != nil {
		t.Fatalf("UpdateUserRole: %v", err)
	}
	drv.execFn = func(string, []driver.NamedValue) (driver.Result, error) {
		return driver.RowsAffected(0), nil
	}
	if err := store.Users().UpdateUserRole(ctx, "missing", domain.RoleAdmin); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound on missing user, got %v", err)
	}

	// UpsertSynced must always insert 'member' and never update role on conflict
	drv.execFn = func(query string, args []driver.NamedValue) (driver.Result, error) {
		if !strings.Contains(query, "'member'") {
			t.Fatalf("expected UpsertSynced to force 'member' on insert: %s", query)
		}
		if strings.Contains(strings.Split(query, "DO UPDATE SET")[1], "role") {
			t.Fatalf("UpsertSynced must never overwrite role on conflict: %s", query)
		}
		return driver.RowsAffected(1), nil
	}
	if err := store.Users().UpsertSynced(ctx, &domain.User{
		ID: "u2", Email: "peer@ex.com", Name: "Peer", Role: domain.RoleAdmin, PasswordHash: "h", CreatedAt: now, UpdatedAt: now,
	}); err != nil {
		t.Fatalf("UpsertSynced: %v", err)
	}

	// CountUsers & ListUsers
	drv.queryFn = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "COUNT(*)") {
			return &fakeRows{cols: []string{"count"}, data: [][]driver.Value{{int64(2)}}}, nil
		}
		return &fakeRows{
			cols: []string{"id", "email", "name", "role", "password_hash", "created_at", "updated_at"},
			data: [][]driver.Value{
				{"u1", "admin@ex.com", "Admin", "admin", "h", now, now},
				{"u2", "peer@ex.com", "Peer", "", "h", now.Add(time.Minute), now.Add(time.Minute)},
			},
		}, nil
	}
	cnt, err := store.Users().CountUsers(ctx)
	if err != nil || cnt != 2 {
		t.Fatalf("CountUsers: cnt=%d err=%v", cnt, err)
	}
	users, err := store.Users().ListUsers(ctx)
	if err != nil || len(users) != 2 {
		t.Fatalf("ListUsers: len=%d err=%v", len(users), err)
	}
	if users[0].Role != domain.RoleAdmin || users[1].Role != domain.RoleMember {
		t.Fatalf("unexpected roles: %+v %+v", users[0], users[1])
	}
}

func TestPostgresConsumeLinkDownloadAtomicAndEncryptedToken(t *testing.T) {
	ctx := context.Background()
	store := openFakeDB(t)

	// CreateLink persists encrypted_token column
	var sawEncryptedToken bool
	drv.execFn = func(query string, args []driver.NamedValue) (driver.Result, error) {
		if strings.Contains(query, "encrypted_token") && args[4].Value == "enc-blob-v1" {
			sawEncryptedToken = true
		}
		return driver.RowsAffected(1), nil
	}
	if err := store.Shares().CreateLink(ctx, &domain.ShareLink{
		ID: "link-enc", FileID: "file-1", CreatedBy: "user-1",
		TokenHash: "hash-enc", EncryptedToken: "enc-blob-v1", CreatedAt: time.Now(),
	}); err != nil {
		t.Fatalf("CreateLink: %v", err)
	}
	if !sawEncryptedToken {
		t.Fatal("expected CreateLink to persist encrypted_token")
	}

	// Atomic update succeeds
	drv.execFn = func(query string, args []driver.NamedValue) (driver.Result, error) {
		if !strings.Contains(query, "download_count = download_count + 1") {
			t.Fatalf("expected atomic increment query, got: %s", query)
		}
		return driver.RowsAffected(1), nil
	}
	if err := store.Shares().ConsumeLinkDownload(ctx, "link-1", time.Now()); err != nil {
		t.Fatalf("ConsumeLinkDownload success path failed: %v", err)
	}

	// Atomic update affects 0 rows -> inspects link and returns ErrDownloadLimitReached
	drv.execFn = func(string, []driver.NamedValue) (driver.Result, error) {
		return driver.RowsAffected(0), nil
	}
	drv.queryFn = func(string, []driver.NamedValue) (driver.Rows, error) {
		return &fakeRows{
			cols: []string{"id", "file_id", "created_by", "token_hash", "encrypted_token", "password_hash", "expires_at", "max_downloads", "download_count", "revoked_at", "created_at"},
			data: [][]driver.Value{{
				"link-1", "file-1", "user-1", "hash", "enc-blob-v1", "", nil, int64(1), int64(1), nil, time.Now(),
			}},
		}, nil
	}
	if err := store.Shares().ConsumeLinkDownload(ctx, "link-1", time.Now()); !errors.Is(err, domain.ErrDownloadLimitReached) {
		t.Fatalf("expected ErrDownloadLimitReached, got %v", err)
	}
}

func TestL1_PostgresCreateFirstAdminAdvisoryLockMultiReplicaRace(t *testing.T) {
	ctx := context.Background()
	store := openFakeDB(t)
	now := time.Now().UTC()

	var (
		stateMu       sync.Mutex
		insertedUsers []domain.User
		lockAcquires  int
	)

	drv.execFn = func(query string, args []driver.NamedValue) (driver.Result, error) {
		if strings.Contains(query, "pg_advisory_xact_lock") {
			if len(args) != 1 || args[0].Value != firstAdminAdvisoryLockKey {
				t.Errorf("unexpected advisory lock key args: %+v", args)
			}
			stateMu.Lock()
			lockAcquires++
			stateMu.Unlock()
			return driver.RowsAffected(1), nil
		}
		if strings.Contains(query, "INSERT INTO users") {
			stateMu.Lock()
			insertedUsers = append(insertedUsers, domain.User{
				ID:    args[0].Value.(string),
				Email: args[1].Value.(string),
				Name:  args[2].Value.(string),
				Role:  args[3].Value.(string),
			})
			stateMu.Unlock()
			return driver.RowsAffected(1), nil
		}
		return driver.RowsAffected(1), nil
	}
	drv.queryFn = func(query string, args []driver.NamedValue) (driver.Rows, error) {
		if strings.Contains(query, "SELECT COUNT(*) FROM users") {
			stateMu.Lock()
			n := int64(len(insertedUsers))
			stateMu.Unlock()
			return &fakeRows{cols: []string{"count"}, data: [][]driver.Value{{n}}}, nil
		}
		return &fakeRows{}, nil
	}

	const replicas = 12
	var (
		wins      int
		conflicts int
		resMu     sync.Mutex
		wg        sync.WaitGroup
	)
	start := make(chan struct{})
	for i := 0; i < replicas; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			<-start
			u := &domain.User{
				ID:           "00000000-0000-4000-8000-" + strings.Repeat("a", 11) + string(rune('a'+idx)),
				Email:        "replica-" + string(rune('a'+idx)) + "@lan.local",
				Name:         "Replica",
				PasswordHash: "hash",
				CreatedAt:    now,
				UpdatedAt:    now,
			}
			err := store.CreateFirstAdmin(ctx, u)
			resMu.Lock()
			defer resMu.Unlock()
			if err == nil {
				if u.Role != domain.RoleAdmin {
					t.Errorf("winner Role = %q, want admin", u.Role)
				}
				wins++
			} else if errors.Is(err, domain.ErrConflict) {
				conflicts++
			} else {
				t.Errorf("unexpected CreateFirstAdmin error: %v", err)
			}
		}(i)
	}
	close(start)
	wg.Wait()

	if wins != 1 || conflicts != replicas-1 {
		t.Fatalf("SECURITY FAILURE (L1): expected 1 admin winner and %d ErrConflict losers, got wins=%d conflicts=%d",
			replicas-1, wins, conflicts)
	}
	stateMu.Lock()
	gotInserted := len(insertedUsers)
	gotLocks := lockAcquires
	var gotRole string
	if gotInserted == 1 {
		gotRole = insertedUsers[0].Role
	}
	stateMu.Unlock()
	if gotLocks != replicas || gotInserted != 1 || gotRole != domain.RoleAdmin {
		t.Fatalf("expected %d advisory lock checks and 1 admin row, got locks=%d rows=%d role=%q",
			replicas, gotLocks, gotInserted, gotRole)
	}
}
