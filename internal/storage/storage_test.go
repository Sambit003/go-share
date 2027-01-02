package storage

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"go-share/internal/domain"
)

func TestLocalStorageCRUDAndPathSafety(t *testing.T) {
	ctx := context.Background()
	st, err := NewLocalStorage(t.TempDir())
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}
	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	payload := []byte("hello encrypted storage world")
	n, err := st.Put(ctx, "user-1/file-1", bytes.NewReader(payload))
	if err != nil {
		t.Fatalf("Put: %v", err)
	}
	if n != int64(len(payload)) {
		t.Fatalf("expected %d bytes written, got %d", len(payload), n)
	}

	// Overwrite should succeed atomically (including on Windows)
	payload2 := []byte("updated blob contents")
	if _, err := st.Put(ctx, "user-1/file-1", bytes.NewReader(payload2)); err != nil {
		t.Fatalf("Put overwrite: %v", err)
	}

	info, err := st.Stat(ctx, "user-1/file-1")
	if err != nil {
		t.Fatalf("Stat: %v", err)
	}
	if info.Size != int64(len(payload2)) {
		t.Fatalf("expected stat size %d, got %d", len(payload2), info.Size)
	}

	rc, err := st.Get(ctx, "user-1/file-1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if !bytes.Equal(got, payload2) {
		t.Fatalf("Get content mismatch: got %q, want %q", got, payload2)
	}

	if err := st.Delete(ctx, "user-1/file-1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	// Delete is idempotent
	if err := st.Delete(ctx, "user-1/file-1"); err != nil {
		t.Fatalf("second Delete should be idempotent: %v", err)
	}
	if _, err := st.Get(ctx, "user-1/file-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after delete, got %v", err)
	}

	// Path traversal attempts must all be rejected
	badKeys := []string{
		"",
		"../escape",
		"user-1/../../escape",
		"/etc/passwd",
		`\Windows\win.ini`,
		`C:\Windows\win.ini`,
		"user-1/\x00bad",
	}
	for _, k := range badKeys {
		if _, err := st.Put(ctx, k, strings.NewReader("x")); err == nil {
			t.Fatalf("expected traversal key %q to be rejected", k)
		}
	}
}

func TestLocalStorageOpenTempWriterCommitAbortAndSafety(t *testing.T) {
	ctx := context.Background()
	baseDir := t.TempDir()
	st, err := NewLocalStorage(baseDir)
	if err != nil {
		t.Fatalf("NewLocalStorage: %v", err)
	}

	// Normal OpenTempWriter -> Write -> Commit -> defer Abort()
	tw, err := st.OpenTempWriter(ctx, "user-1/streamed-blob")
	if err != nil {
		t.Fatalf("OpenTempWriter: %v", err)
	}
	payload := bytes.Repeat([]byte("zero-copy-temp-writer-"), 100000) // ~2.2 MB
	half := len(payload) / 2
	if n, err := tw.Write(payload[:half]); err != nil || n != half {
		t.Fatalf("Write part 1: n=%d err=%v", n, err)
	}
	if n, err := tw.Write(payload[half:]); err != nil || n != len(payload)-half {
		t.Fatalf("Write part 2: n=%d err=%v", n, err)
	}
	if tw.BytesWritten() != int64(len(payload)) {
		t.Fatalf("BytesWritten=%d want %d", tw.BytesWritten(), len(payload))
	}
	if tw.Key() != "user-1/streamed-blob" {
		t.Fatalf("Key=%q want user-1/streamed-blob", tw.Key())
	}
	if err := tw.Commit(); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	// Abort after Commit must be a safe no-op.
	if err := tw.Abort(); err != nil {
		t.Fatalf("Abort after Commit: %v", err)
	}
	// Double Commit and Write after Commit must fail.
	if err := tw.Commit(); err == nil {
		t.Fatal("expected second Commit to fail")
	}
	if _, err := tw.Write([]byte("x")); err == nil {
		t.Fatal("expected Write after Commit to fail")
	}

	// Verify stored contents and permissions (non-Windows)
	rc, err := st.Get(ctx, "user-1/streamed-blob")
	if err != nil {
		t.Fatalf("Get committed: %v", err)
	}
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("committed content mismatch: err=%v len=%d", err, len(got))
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Stat(filepath.Join(baseDir, "user-1", "streamed-blob"))
		if err != nil {
			t.Fatalf("stat committed: %v", err)
		}
		if fi.Mode().Perm() != 0o640 {
			t.Fatalf("expected perm 0640, got %04o", fi.Mode().Perm())
		}
	}

	// Overwrite via OpenTempWriter + Commit
	tw2, err := st.OpenTempWriter(ctx, "user-1/streamed-blob")
	if err != nil {
		t.Fatalf("OpenTempWriter overwrite: %v", err)
	}
	if _, err := tw2.Write([]byte("overwritten")); err != nil {
		t.Fatalf("Write overwrite: %v", err)
	}
	if err := tw2.Commit(); err != nil {
		t.Fatalf("Commit overwrite: %v", err)
	}
	rc2, err := st.Get(ctx, "user-1/streamed-blob")
	if err != nil {
		t.Fatalf("Get overwritten: %v", err)
	}
	got2, _ := io.ReadAll(rc2)
	_ = rc2.Close()
	if string(got2) != "overwritten" {
		t.Fatalf("overwrite mismatch: got %q", got2)
	}

	// Abort cleans up temp file and leaves no destination file
	twAbort, err := st.OpenTempWriter(ctx, "user-1/aborted-blob")
	if err != nil {
		t.Fatalf("OpenTempWriter abort: %v", err)
	}
	if _, err := twAbort.Write([]byte("partial-data")); err != nil {
		t.Fatalf("Write before abort: %v", err)
	}
	if err := twAbort.Abort(); err != nil {
		t.Fatalf("Abort: %v", err)
	}
	if err := twAbort.Abort(); err != nil {
		t.Fatalf("second Abort: %v", err)
	}
	if err := twAbort.Commit(); err == nil {
		t.Fatal("expected Commit after Abort to fail")
	}
	if _, err := twAbort.Write([]byte("x")); err == nil {
		t.Fatal("expected Write after Abort to fail")
	}
	if _, err := st.Get(ctx, "user-1/aborted-blob"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound for aborted blob, got %v", err)
	}

	// Verify no stray .upload-*.tmp files remain
	entries, err := os.ReadDir(filepath.Join(baseDir, "user-1"))
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".upload-") {
			t.Fatalf("found leaked temp file %q", e.Name())
		}
	}

	// Cancelled context must fail immediately
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := st.OpenTempWriter(cctx, "user-1/canceled"); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}

	// Path traversal keys must all be rejected by OpenTempWriter
	badKeys := []string{
		"",
		"../escape",
		"user-1/../../escape",
		"/etc/passwd",
		`\Windows\win.ini`,
		`C:\Windows\win.ini`,
		"user-1/\x00bad",
	}
	for _, k := range badKeys {
		if _, err := st.OpenTempWriter(ctx, k); err == nil {
			t.Fatalf("expected OpenTempWriter to reject traversal key %q", k)
		}
	}

	// Symlink traversal inside basePath must be rejected
	if runtime.GOOS != "windows" {
		outsideDir := t.TempDir()
		linkPath := filepath.Join(baseDir, "sym-escape")
		if err := os.Symlink(outsideDir, linkPath); err != nil {
			t.Fatalf("os.Symlink: %v", err)
		}
		if _, err := st.OpenTempWriter(ctx, "sym-escape/pwned"); err == nil {
			t.Fatal("expected OpenTempWriter to reject symlink escape")
		}
		if _, err := st.Put(ctx, "sym-escape/pwned", strings.NewReader("x")); err == nil {
			t.Fatal("expected Put to reject symlink escape")
		}
	}
}

func BenchmarkLocalStoragePut16M(b *testing.B) {
	ctx := context.Background()
	st, err := NewLocalStorage(b.TempDir())
	if err != nil {
		b.Fatal(err)
	}
	payload := make([]byte, 16<<20)
	b.SetBytes(int64(len(payload)))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := st.Put(ctx, "bench/blob", bytes.NewReader(payload)); err != nil {
			b.Fatal(err)
		}
	}
}

func TestS3StorageSigV4AndOperations(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		authHdr := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHdr, "AWS4-HMAC-SHA256 Credential=testkey/") {
			http.Error(w, "missing sigv4 auth", http.StatusForbidden)
			return
		}
		if r.Header.Get("X-Amz-Date") == "" || r.Header.Get("X-Amz-Content-Sha256") == "" {
			http.Error(w, "missing amz headers", http.StatusBadRequest)
			return
		}

		// Bucket ping
		if r.Method == http.MethodHead && r.URL.Path == "/test-bucket" {
			w.WriteHeader(http.StatusOK)
			return
		}

		key := strings.TrimPrefix(r.URL.Path, "/test-bucket/")
		mu.Lock()
		defer mu.Unlock()

		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			sum := sha256.Sum256(body)
			if got := r.Header.Get("X-Amz-Content-Sha256"); got != hex.EncodeToString(sum[:]) {
				http.Error(w, "payload hash mismatch", http.StatusBadRequest)
				return
			}
			objects[key] = body
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			data, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			_, _ = w.Write(data)
		case http.MethodHead:
			data, ok := objects[key]
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", "11")
			_ = data
			w.WriteHeader(http.StatusOK)
		case http.MethodDelete:
			delete(objects, key)
			w.WriteHeader(http.StatusNoContent)
		}
	}))
	defer srv.Close()

	st, err := NewS3Storage(S3Config{
		Endpoint:     srv.URL,
		Region:       "us-east-1",
		Bucket:       "test-bucket",
		AccessKey:    "testkey",
		SecretKey:    "testsecret",
		UsePathStyle: true,
		HTTPClient:   srv.Client(),
	})
	if err != nil {
		t.Fatalf("NewS3Storage: %v", err)
	}

	ctx := context.Background()
	if err := st.Ping(ctx); err != nil {
		t.Fatalf("Ping: %v", err)
	}

	if _, err := st.Put(ctx, "u1/obj1", strings.NewReader("hello s3!!!")); err != nil {
		t.Fatalf("Put: %v", err)
	}
	info, err := st.Stat(ctx, "u1/obj1")
	if err != nil || info.Size != 11 {
		t.Fatalf("Stat: info=%+v err=%v", info, err)
	}

	rc, err := st.Get(ctx, "u1/obj1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	got, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(got) != "hello s3!!!" {
		t.Fatalf("unexpected body %q", got)
	}

	if err := st.Delete(ctx, "u1/obj1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := st.Get(ctx, "u1/obj1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound, got %v", err)
	}
}

func TestH2_PutLocalCopyBufScrubsBytes(t *testing.T) {
	bp := localCopyBufPool.Get().(*[]byte)
	full := (*bp)[:cap(*bp)]
	for i := range full {
		full[i] = 0xD3
	}
	*bp = (*bp)[:19]
	putLocalCopyBuf(bp)
	for i, b := range full {
		if b != 0 {
			t.Fatalf("putLocalCopyBuf failed to zero byte %d (got 0x%02x)", i, b)
		}
	}
}
