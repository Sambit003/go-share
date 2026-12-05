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
