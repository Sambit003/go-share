package clipboard

import (
	"bytes"
	"errors"
	"strings"
	"testing"
	"time"

	"go-share/internal/domain"
)

func TestClipboardEncryptDecryptExpiryAndSizeLimit(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Date(2026, 12, 7, 0, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })

	secretText := "ssh -i ~/.ssh/lan_ed25519 sambit@192.168.0.129"
	snip, err := st.Set("user-1", secretText, 2*time.Minute, "node-win")
	if err != nil {
		t.Fatalf("Set: %v", err)
	}
	if snip.Size != len(secretText) || snip.OriginNodeID != "node-win" {
		t.Fatalf("unexpected snippet: %+v", snip)
	}

	// Verify stored RAM buffer does NOT contain plaintext
	st.mu.RLock()
	rawCT := st.entries["user-1"].ciphertext
	st.mu.RUnlock()
	if bytes.Contains(rawCT, []byte("sambit@192.168.0.129")) {
		t.Fatal("plaintext leaked into encrypted RAM clipboard buffer")
	}

	got, err := st.Get("user-1")
	if err != nil || got.Text != secretText {
		t.Fatalf("Get failed: got=%+v err=%v", got, err)
	}

	// Exceeding 64 KiB rejected
	tooBig := strings.Repeat("A", MaxSnippetBytes+1)
	if _, err := st.Set("user-1", tooBig, time.Minute, "node-win"); err == nil {
		t.Fatal("expected validation error for >64 KiB clipboard text")
	}

	// Advance clock past TTL -> automatically wiped and returns ErrNotFound
	now = now.Add(2*time.Minute + time.Second)
	if _, err := st.Get("user-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after TTL expiry, got %v", err)
	}

	// Delete wipes immediately
	if _, err := st.Set("user-1", "temp", time.Minute, "node-win"); err != nil {
		t.Fatalf("Set 2: %v", err)
	}
	st.Delete("user-1")
	if _, err := st.Get("user-1"); !errors.Is(err, domain.ErrNotFound) {
		t.Fatalf("expected ErrNotFound after Delete, got %v", err)
	}
}
