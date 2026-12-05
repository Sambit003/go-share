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
	mu       sync.Mutex
	execFn   func(query string, args []driver.NamedValue) (driver.Result, error)
	queryFn  func(query string, args []driver.NamedValue) (driver.Rows, error)
	queries  []string
}

func (d *fakeDriver) Open(string) (driver.Conn, error) { return &fakeConn{d: d}, nil }

type fakeConn struct{ d *fakeDriver }

func (c *fakeConn) Prepare(string) (driver.Stmt, error) { return nil, errors.New("not implemented") }
func (c *fakeConn) Close() error                        { return nil }
func (c *fakeConn) Begin() (driver.Tx, error)           { return nil, errors.New("not implemented") }

func (c *fakeConn) ExecContext(_ context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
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
		if !strings.Contains(query, "INSERT INTO users") {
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
		return &fakeRows{cols: []string{"id", "email", "name", "password_hash", "created_at", "updated_at"}}, nil
	}
	if _, err := store.Users().GetByEmail(ctx, "missing@example.com"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestPostgresConsumeLinkDownloadAtomic(t *testing.T) {
	ctx := context.Background()
	store := openFakeDB(t)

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
			cols: []string{"id", "file_id", "created_by", "token_hash", "password_hash", "expires_at", "max_downloads", "download_count", "revoked_at", "created_at"},
			data: [][]driver.Value{{
				"link-1", "file-1", "user-1", "hash", "", nil, int64(1), int64(1), nil, time.Now(),
			}},
		}, nil
	}
	if err := store.Shares().ConsumeLinkDownload(ctx, "link-1", time.Now()); !errors.Is(err, domain.ErrDownloadLimitReached) {
		t.Fatalf("expected ErrDownloadLimitReached, got %v", err)
	}
}
