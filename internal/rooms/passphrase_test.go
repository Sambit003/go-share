package rooms

import (
	"bytes"
	"errors"
	"testing"
	"time"
)

func TestRoomPassphraseUnlockAndBruteForceLockout(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	snap, err := mgr.CreateRoomWithPassphrase("host-1", "Secret Room", time.Hour, true, "lan-secret-2026")
	if err != nil {
		t.Fatalf("CreateRoomWithPassphrase: %v", err)
	}
	if !snap.HasPassphrase {
		t.Fatal("expected HasPassphrase=true")
	}

	// Host is authorized without passing passphrase
	if ok, err := mgr.AuthorizeAccess(snap.Code, "host-1", "", ""); err != nil || !ok {
		t.Fatalf("expected host access without passphrase, got ok=%v err=%v", ok, err)
	}
	// Guest without passphrase or token is denied
	if ok, err := mgr.AuthorizeAccess(snap.Code, "", "", ""); err != nil || ok {
		t.Fatalf("SECURITY FAILURE: guest allowed without passphrase (ok=%v err=%v)", ok, err)
	}
	// Guest unlocks with correct passphrase -> gets opaque session token
	unlocked, tok, err := mgr.UnlockRoom(snap.Code, "lan-secret-2026")
	if err != nil || tok == "" || unlocked.Code != snap.Code {
		t.Fatalf("UnlockRoom failed: err=%v tok=%q", err, tok)
	}
	if ok, err := mgr.AuthorizeAccess(snap.Code, "", "", tok); err != nil || !ok {
		t.Fatalf("expected opaque room token to authorize guest, got ok=%v err=%v", ok, err)
	}

	// Wrong passphrase 10 times triggers brute-force lockout!
	var lastErr error
	for i := 0; i < MaxPassphraseFails; i++ {
		_, _, lastErr = mgr.UnlockRoom(snap.Code, "wrong-guess")
	}
	if !errors.Is(lastErr, ErrRoomLockedOut) {
		t.Fatalf("SECURITY FAILURE: expected ErrRoomLockedOut after %d failed attempts, got %v", MaxPassphraseFails, lastErr)
	}
}

func TestRoomPerIPLockoutIsolationAuthorizeAccessAndStorageCaps(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	now := time.Date(2026, 12, 24, 16, 0, 0, 0, time.UTC)
	mgr.SetClock(func() time.Time { return now })

	snap, err := mgr.CreateRoomWithPassphrase("host-1", "Projector Room", time.Hour, true, "correct-horse")
	if err != nil {
		t.Fatalf("CreateRoomWithPassphrase: %v", err)
	}

	// 1. F-04a: Attacker brute-forcing via AuthorizeAccessFromIP (X-Room-Passphrase) hits lockout after MaxPassphraseFails!
	var authErr error
	for i := 0; i < MaxPassphraseFails; i++ {
		_, authErr = mgr.AuthorizeAccessFromIP(snap.Code, "", "bad-pass", "", "192.168.1.250")
	}
	if !errors.Is(authErr, ErrRoomLockedOut) {
		t.Fatalf("SECURITY FAILURE (F-04): expected AuthorizeAccessFromIP to lock out after %d attempts, got %v", MaxPassphraseFails, authErr)
	}
	// Even presenting the right passphrase from the locked attacker IP fails while locked out.
	if ok, err := mgr.AuthorizeAccessFromIP(snap.Code, "", "correct-horse", "", "192.168.1.250"); ok || !errors.Is(err, ErrRoomLockedOut) {
		t.Fatalf("expected locked attacker IP to remain blocked, got ok=%v err=%v", ok, err)
	}

	// 2. F-04b: Innocent participant on another IP is NOT locked out (no global room lockout DoS!).
	if _, tok, err := mgr.UnlockRoomFromIP(snap.Code, "correct-horse", "192.168.1.42"); err != nil || tok == "" {
		t.Fatalf("SECURITY FAILURE (F-04 DoS): legitimate client IP locked out by attacker IP: err=%v tok=%q", err, tok)
	}

	// 3. Exponential backoff: after 1m cooldown expires, 10 more failures from attacker IP lock out for 2m.
	now = now.Add(61 * time.Second)
	for i := 0; i < MaxPassphraseFails; i++ {
		_, _, authErr = mgr.UnlockRoomFromIP(snap.Code, "bad-pass-2", "192.168.1.250")
	}
	if !errors.Is(authErr, ErrRoomLockedOut) {
		t.Fatalf("expected 2nd-tier lockout, got %v", authErr)
	}
	now = now.Add(90 * time.Second) // >1m but <2m
	if _, _, err := mgr.UnlockRoomFromIP(snap.Code, "correct-horse", "192.168.1.250"); !errors.Is(err, ErrRoomLockedOut) {
		t.Fatalf("expected 2m exponential lockout still active at +90s, got %v", err)
	}

	// 4. F-09: Per-room and global ephemeral disk caps enforced on PostFile and reclaimed on CloseRoom.
	mgr.SetStorageLimits(1024, 1500, 2000) // maxFile=1024B, maxRoom=1500B, maxGlobal=2000B

	if _, err := mgr.PostFile(snap.Code, "host-1", "Host", "a.bin", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("A"), 1000))); err != nil {
		t.Fatalf("1st room file within budget failed: %v", err)
	}
	if _, err := mgr.PostFile(snap.Code, "host-1", "Host", "b.bin", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("B"), 600))); !errors.Is(err, ErrRoomStorageFull) {
		t.Fatalf("expected per-room ErrRoomStorageFull (1000+600 > 1500), got %v", err)
	}

	room2, err := mgr.CreateRoom("host-1", "Second Room", time.Hour, true)
	if err != nil {
		t.Fatalf("CreateRoom 2: %v", err)
	}
	if _, err := mgr.PostFile(room2.Code, "host-1", "Host", "c.bin", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("C"), 900))); err != nil {
		t.Fatalf("2nd room file within global budget failed: %v", err)
	}
	if _, err := mgr.PostFile(room2.Code, "host-1", "Host", "d.bin", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("D"), 200))); !errors.Is(err, ErrRoomStorageFull) {
		t.Fatalf("expected global ErrRoomStorageFull (1000+900+200 > 2000), got %v", err)
	}

	// Closing room 1 frees its 1000 bytes from the global budget immediately.
	if err := mgr.CloseRoom("host-1", snap.Code); err != nil {
		t.Fatalf("CloseRoom 1: %v", err)
	}
	if mgr.TotalUsedBytes() != 900 {
		t.Fatalf("expected TotalUsedBytes=900 after closing room 1, got %d", mgr.TotalUsedBytes())
	}
	if _, err := mgr.PostFile(room2.Code, "host-1", "Host", "d.bin", "application/octet-stream", bytes.NewReader(bytes.Repeat([]byte("D"), 200))); err != nil {
		t.Fatalf("expected upload to succeed after room 1 freed global quota: %v", err)
	}
}
