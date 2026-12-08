package rooms

import (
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
