package clipboard

import (
	"bytes"
	"compress/zlib"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/png"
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

func buildValidCompressedBombPNG(t *testing.T, width, height uint32) []byte {
	t.Helper()
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})

	writeChunk := func(typ string, payload []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
		out.Write(lenBuf[:])
		out.WriteString(typ)
		out.Write(payload)
		crc := crc32.NewIEEE()
		crc.Write([]byte(typ))
		crc.Write(payload)
		var crcBuf [4]byte
		binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
		out.Write(crcBuf[:])
	}

	// 1-bit grayscale IHDR (valid spec-compliant PNG that png.Decode expands to width*height Gray pixels).
	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 1 // bit depth = 1
	ihdr[9] = 0 // color type = grayscale
	writeChunk("IHDR", ihdr[:])

	var idat bytes.Buffer
	zw, err := zlib.NewWriterLevel(&idat, zlib.BestSpeed)
	if err != nil {
		t.Fatalf("zlib.NewWriterLevel: %v", err)
	}
	rowBytes := 1 + (int(width)+7)/8
	totalZeroBytes := rowBytes * int(height)
	var zeroChunk [4096]byte
	for rem := totalZeroBytes; rem > 0; {
		n := len(zeroChunk)
		if rem < n {
			n = rem
		}
		if _, err := zw.Write(zeroChunk[:n]); err != nil {
			t.Fatalf("zlib write: %v", err)
		}
		rem -= n
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close: %v", err)
	}
	writeChunk("IDAT", idat.Bytes())
	writeChunk("IEND", nil)
	return out.Bytes()
}

func buildHeaderOnlyPNG(width, height uint32) []byte {
	var out bytes.Buffer
	out.Write([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'})
	writeChunk := func(typ string, payload []byte) {
		var lenBuf [4]byte
		binary.BigEndian.PutUint32(lenBuf[:], uint32(len(payload)))
		out.Write(lenBuf[:])
		out.WriteString(typ)
		out.Write(payload)
		crc := crc32.NewIEEE()
		crc.Write([]byte(typ))
		crc.Write(payload)
		var crcBuf [4]byte
		binary.BigEndian.PutUint32(crcBuf[:], crc.Sum32())
		out.Write(crcBuf[:])
	}
	var ihdr [13]byte
	binary.BigEndian.PutUint32(ihdr[0:4], width)
	binary.BigEndian.PutUint32(ihdr[4:8], height)
	ihdr[8] = 8
	ihdr[9] = 6 // RGBA
	writeChunk("IHDR", ihdr[:])
	writeChunk("IEND", nil)
	return out.Bytes()
}

func TestSetItemRejectsImageDecompressionBombs(t *testing.T) {
	st, err := NewStore()
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	// 1. Construct a tiny (<20 KB) valid compressed 10000x10000 PNG with full IDAT stream.
	bomb10k := buildValidCompressedBombPNG(t, 10000, 10000)
	if len(bomb10k) > 64<<10 {
		t.Fatalf("expected compressed 10000x10000 PNG < 64 KiB, got %d bytes", len(bomb10k))
	}

	runtime.GC()
	var mBefore, mAfter runtime.MemStats
	runtime.ReadMemStats(&mBefore)
	if _, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: bomb10k}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected validation error for 10000x10000 PNG bomb, got %v", err)
	}
	runtime.ReadMemStats(&mAfter)
	if allocDelta := mAfter.TotalAlloc - mBefore.TotalAlloc; allocDelta > 2<<20 {
		t.Fatalf("unexpectedly large allocation rejecting 10000x10000 PNG bomb: %d bytes", allocDelta)
	}

	// 2. Reject 9000x9000 PNG header (> 8192 per side) and 8192x8192 PNG header (> 33,554,432 pixels).
	for _, dims := range [][2]uint32{{9000, 9000}, {8192, 8192}, {0, 100}} {
		hdr := buildHeaderOnlyPNG(dims[0], dims[1])
		if _, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: hdr}); !errors.Is(err, domain.ErrValidation) {
			t.Fatalf("expected validation error for %dx%d PNG header, got %v", dims[0], dims[1], err)
		}
	}

	// 3. Reject 9000x9000 JPEG SOF0+SOS header verified parseable by stdlib image.DecodeConfig.
	jpegBomb := []byte{
		0xff, 0xd8, // SOI
		0xff, 0xc0, 0x00, 0x11, // SOF0, length 17
		0x08,       // 8-bit precision
		0x23, 0x28, // height = 9000
		0x23, 0x28, // width  = 9000
		0x03,             // 3 components
		0x01, 0x11, 0x00, // Y
		0x02, 0x11, 0x00, // Cb
		0x03, 0x11, 0x00, // Cr
		0xff, 0xda, 0x00, 0x0c, // SOS, length 12
		0x03, 0x01, 0x00, 0x02, 0x11, 0x03, 0x11, 0x00, 0x3f, 0x00,
		0xff, 0xd9, // EOI
	}
	if cfg, _, cfgErr := image.DecodeConfig(bytes.NewReader(jpegBomb)); cfgErr != nil || cfg.Width != 9000 || cfg.Height != 9000 {
		t.Fatalf("expected valid 9000x9000 JPEG config fixture, got cfg=%+v err=%v", cfg, cfgErr)
	}
	if _, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: jpegBomb}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected validation error for 9000x9000 JPEG bomb, got %v", err)
	}

	// 4. Reject 10000x10000 WebP VP8X header.
	webpBomb := make([]byte, 30)
	copy(webpBomb[0:4], "RIFF")
	binary.LittleEndian.PutUint32(webpBomb[4:8], 22)
	copy(webpBomb[8:12], "WEBP")
	copy(webpBomb[12:16], "VP8X")
	binary.LittleEndian.PutUint32(webpBomb[16:20], 10)
	wMinus1 := uint32(10000 - 1)
	hMinus1 := uint32(10000 - 1)
	webpBomb[24], webpBomb[25], webpBomb[26] = byte(wMinus1), byte(wMinus1>>8), byte(wMinus1>>16)
	webpBomb[27], webpBomb[28], webpBomb[29] = byte(hMinus1), byte(hMinus1>>8), byte(hMinus1>>16)
	if _, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: webpBomb}); !errors.Is(err, domain.ErrValidation) {
		t.Fatalf("expected validation error for 10000x10000 WebP bomb, got %v", err)
	}

	// 5. Valid real 32x32 PNG and exact 8192x4096 (33,554,432 px) boundary succeed cleanly.
	img := image.NewNRGBA(image.Rect(0, 0, 32, 32))
	img.SetNRGBA(0, 0, color.NRGBA{R: 12, G: 34, B: 56, A: 255})
	var validPNG bytes.Buffer
	if err := png.Encode(&validPNG, img); err != nil {
		t.Fatalf("png.Encode: %v", err)
	}
	if snip, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: validPNG.Bytes()}); err != nil || snip == nil {
		t.Fatalf("expected valid 32x32 PNG accepted, got snip=%+v err=%v", snip, err)
	}
	boundaryHdr := buildHeaderOnlyPNG(8192, 4096)
	if snip, _, err := st.SetItem("u1", SetInput{Kind: KindImage, Data: boundaryHdr}); err != nil || snip == nil {
		t.Fatalf("expected 8192x4096 boundary PNG accepted, got snip=%+v err=%v", snip, err)
	}
}
