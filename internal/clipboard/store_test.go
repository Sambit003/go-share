package clipboard

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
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
	if snip.Size != len(secretText) || snip.OriginNodeID != "node-win" || snip.Kind != KindText {
		t.Fatalf("unexpected snippet: %+v", snip)
	}

	// Verify stored RAM buffer does NOT contain plaintext
	st.mu.RLock()
	rawCT := st.buckets["user-1"].items[0].ciphertext
	st.mu.RUnlock()
	if bytes.Contains(rawCT, []byte("sambit@192.168.0.129")) {
		t.Fatal("plaintext leaked into encrypted RAM clipboard buffer")
	}

	got, err := st.Get("user-1")
	if err != nil || got.Text != secretText {
		t.Fatalf("Get failed: got=%+v err=%v", got, err)
	}

	// Exceeding 128 KiB rejected
	tooBig := strings.Repeat("A", MaxSnippetBytes+1)
	if _, err := st.Set("user-1", tooBig, time.Minute, "node-win"); err == nil {
		t.Fatal("expected validation error for >128 KiB clipboard text")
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

func TestClipboardHistoryImagesPinClassifyAndWipeTombstone(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })

	// 1. Secret auto-detection gets shorter default TTL & CategorySecret
	awsSnip, err := st.Set("u1", "AKIAIOSFODNN7EXAMPLE", 0, "node-a")
	if err != nil {
		t.Fatalf("Set secret: %v", err)
	}
	if !awsSnip.Sensitive || awsSnip.Category != CategorySecret {
		t.Fatalf("expected AWS key classified as secret, got %+v", awsSnip)
	}
	if awsSnip.ExpiresAt.Sub(awsSnip.CreatedAt) != SecretDefaultTTL {
		t.Fatalf("expected %v TTL for secret, got %v", SecretDefaultTTL, awsSnip.ExpiresAt.Sub(awsSnip.CreatedAt))
	}

	// 2. Link & color classification
	linkSnip, _ := st.Set("u1", "https://192.168.0.129:8443/room/ABC", 5*time.Minute, "node-a")
	if linkSnip.Category != CategoryLink {
		t.Fatalf("expected link category, got %q", linkSnip.Category)
	}
	colorSnip, _ := st.Set("u1", "#0ea5e9", 5*time.Minute, "node-a")
	if colorSnip.Category != CategoryColor {
		t.Fatalf("expected color category, got %q", colorSnip.Category)
	}

	// 3. Dedup promotes existing item without duplicating
	dup, deduped, err := st.SetItem("u1", SetInput{Kind: KindText, Text: "https://192.168.0.129:8443/room/ABC", TTL: 5 * time.Minute})
	if err != nil || !deduped || dup.ID != linkSnip.ID {
		t.Fatalf("expected dedup promotion, got deduped=%v id=%q want=%q err=%v", deduped, dup.ID, linkSnip.ID, err)
	}

	// 4. Image storage (PNG valid, SVG rejected)
	if _, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: []byte("<svg><script>alert(1)</script></svg>")}); err == nil {
		t.Fatal("expected SVG rejected from clipboard image store")
	}
	pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', 0, 0, 0, 13, 'I', 'H', 'D', 'R'}
	imgSnip, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: pngBytes, TTL: 5 * time.Minute, OriginNodeID: "node-win"})
	if err != nil {
		t.Fatalf("SetItem image: %v", err)
	}
	if imgSnip.MimeType != "image/png" || imgSnip.Category != CategoryImage {
		t.Fatalf("unexpected image snippet: %+v", imgSnip)
	}
	content, err := st.GetItemContent("u1", imgSnip.ID)
	if err != nil || !bytes.Equal(content.Data, pngBytes) {
		t.Fatalf("GetItemContent mismatch: err=%v len=%d", err, len(content.Data))
	}

	// 5. Pin survives TTL expiry
	if _, err := st.SetPinned("u1", colorSnip.ID, true); err != nil {
		t.Fatalf("SetPinned: %v", err)
	}
	now = now.Add(10 * time.Minute)
	list, err := st.List("u1")
	if err != nil || len(list) != 1 || list[0].ID != colorSnip.ID {
		t.Fatalf("expected only pinned color item after expiry, got %+v (err=%v)", list, err)
	}

	// 6. Mesh wipe tombstone rejects stale in-flight gossip
	wipedMs := st.Delete("u1")
	staleSnip, ignored, err := st.SetItem("u1", SetInput{
		Kind:        KindText,
		Text:        "stale-inflight",
		UpdatedAtMs: wipedMs - 1000,
	})
	if err != nil || !ignored || staleSnip != nil {
		t.Fatalf("expected stale gossip dropped after wipe tombstone, got snip=%+v ignored=%v err=%v", staleSnip, ignored, err)
	}
}

func TestClipboardOriginDeviceNamePreservedAcrossOperations(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })

	snip, err := st.SetWithOrigin("u1", "copied from mac", 5*time.Minute, "node-mac", "MacBook Pro")
	if err != nil {
		t.Fatalf("SetWithOrigin: %v", err)
	}
	if snip.OriginNodeID != "node-mac" || snip.OriginDeviceName != "MacBook Pro" {
		t.Fatalf("unexpected origin metadata on SetWithOrigin: %+v", snip)
	}

	got, err := st.Get("u1")
	if err != nil || got.OriginDeviceName != "MacBook Pro" {
		t.Fatalf("Get lost OriginDeviceName: got=%+v err=%v", got, err)
	}

	items, err := st.List("u1")
	if err != nil || len(items) != 1 || items[0].OriginDeviceName != "MacBook Pro" {
		t.Fatalf("List lost OriginDeviceName: items=%+v err=%v", items, err)
	}

	// Dedup promotion with newer timestamp updates OriginDeviceName
	now = now.Add(10 * time.Second)
	promoted, deduped, err := st.SetItem("u1", SetInput{
		Kind:             KindText,
		Text:             "copied from mac",
		TTL:              5 * time.Minute,
		OriginNodeID:     "node-mac",
		OriginDeviceName: "iPhone · Safari",
		UpdatedAtMs:      now.UnixMilli(),
	})
	if err != nil || !deduped || promoted.OriginDeviceName != "iPhone · Safari" {
		t.Fatalf("dedup promotion did not update OriginDeviceName: promoted=%+v deduped=%v err=%v", promoted, deduped, err)
	}
}

func TestFinding11_ShortcutTokenStoreAtomicPersistIgnoresPredictableTmpSymlink(t *testing.T) {
	dir := t.TempDir()
	canary := filepath.Join(dir, "canary.txt")
	if err := os.WriteFile(canary, []byte("UNTOUCHED"), 0o600); err != nil {
		t.Fatalf("write canary: %v", err)
	}

	tokenFile := filepath.Join(dir, "clip-tokens.json")
	predictableTmp := tokenFile + ".tmp"
	if err := os.Symlink(canary, predictableTmp); err != nil && runtime.GOOS != "windows" {
		t.Fatalf("symlink predictable .tmp: %v", err)
	}

	store := NewShortcutTokenStore(tokenFile)
	meta, rawTok, err := store.Create("owner-1", "iPhone Action", time.Hour)
	if err != nil {
		t.Fatalf("Create shortcut token: %v", err)
	}

	gotCanary, err := os.ReadFile(canary)
	if err != nil || string(gotCanary) != "UNTOUCHED" {
		t.Fatalf("canary clobbered via predictable .tmp symlink: err=%v got=%q", err, gotCanary)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(tokenFile)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 on %s, got err=%v mode=%v", tokenFile, err, fi.Mode())
		}
	}

	reloaded := NewShortcutTokenStore(tokenFile)
	ownerID, tokID, ok := reloaded.Verify(rawTok)
	if !ok || ownerID != "owner-1" || tokID != meta.ID {
		t.Fatalf("Verify after reload failed: ok=%v owner=%q id=%q", ok, ownerID, tokID)
	}
	if !reloaded.Revoke("owner-1", meta.ID) {
		t.Fatal("expected Revoke to succeed")
	}

	_ = os.Remove(predictableTmp)
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".tmp-") {
			t.Fatalf("leftover temp file %s", e.Name())
		}
	}
}

func TestClipboardStoreCanonicalizesCRLFAndAdvancesSeqOnPromotion(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	now := time.Date(2026, 12, 10, 10, 0, 0, 0, time.UTC)
	st.SetClock(func() time.Time { return now })

	s1, dedup1, err := st.SetItem("u1", SetInput{
		Kind:         KindText,
		Text:         "alpha\nline2",
		OriginNodeID: "node-linux",
	})
	if err != nil || dedup1 {
		t.Fatalf("initial SetItem: err=%v dedup=%v", err, dedup1)
	}

	// Second distinct item pushes alpha to index 1.
	if _, _, err := st.SetItem("u1", SetInput{Kind: KindText, Text: "beta", OriginNodeID: "node-linux"}); err != nil {
		t.Fatalf("SetItem beta: %v", err)
	}

	// Windows CRLF copy of the same text must deduplicate, promote to index 0, and advance Seq!
	now = now.Add(5 * time.Second)
	s2, dedup2, err := st.SetItem("u1", SetInput{
		Kind:         KindText,
		Text:         "alpha\r\nline2",
		OriginNodeID: "node-win",
		UpdatedAtMs:  now.UnixMilli(),
	})
	if err != nil || !dedup2 {
		t.Fatalf("expected CRLF==LF dedup, got err=%v dedup=%v", err, dedup2)
	}
	if s2.ID != s1.ID || s2.SHA256 != s1.SHA256 {
		t.Fatalf("expected same item promoted: s1=%+v s2=%+v", s1, s2)
	}
	if s2.Seq <= s1.Seq {
		t.Fatalf("expected Seq advanced on promotion: old=%d new=%d", s1.Seq, s2.Seq)
	}
	items, err := st.List("u1")
	if err != nil || len(items) != 2 || items[0].ID != s1.ID {
		t.Fatalf("expected 2 items with promoted alpha at index 0, got %+v (err=%v)", items, err)
	}
}
