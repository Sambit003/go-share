package rooms

import (
	"bytes"
	"io"
	"os"
	"testing"
	"time"
)

func TestBroadcastRoomLifecycleSSEAndEphemeralFiles(t *testing.T) {
	mgr, err := NewManager(t.TempDir())
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}
	defer mgr.Close()

	now := time.Now().UTC()
	mgr.SetClock(func() time.Time { return now })

	room, err := mgr.CreateRoom("host-1", "Team Demo", 30*time.Minute, false)
	if err != nil {
		t.Fatalf("CreateRoom: %v", err)
	}
	if len(room.Code) != codeLength {
		t.Fatalf("expected 6-char room code, got %q", room.Code)
	}

	subCh, unsub, err := mgr.Subscribe(room.Code)
	if err != nil {
		t.Fatalf("Subscribe: %v", err)
	}
	defer unsub()

	// Drain initial participant count event
	select {
	case ev := <-subCh:
		if ev.Type != "room.participants" {
			t.Fatalf("expected room.participants, got %s", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for room.participants")
	}

	// Guest posting blocked when allowGuestPost=false
	if _, err := mgr.PostMessage(room.Code, "", "Guest", "hi", ""); err != ErrGuestPostDisabled {
		t.Fatalf("expected ErrGuestPostDisabled, got %v", err)
	}

	// Host posts a link + file drop
	msg, err := mgr.PostMessage(room.Code, "host-1", "", "Slides", "https://example.com/slides")
	if err != nil || !msg.IsHost || msg.URL != "https://example.com/slides" {
		t.Fatalf("PostMessage failed: msg=%+v err=%v", msg, err)
	}
	select {
	case ev := <-subCh:
		if ev.Type != "room.item" {
			t.Fatalf("expected room.item, got %s", ev.Type)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for message SSE")
	}

	payload := []byte("ephemeral-room-file-payload")
	fileItem, err := mgr.PostFile(room.Code, "host-1", "", "deck.pdf", "application/pdf", bytes.NewReader(payload))
	if err != nil || fileItem.Size != int64(len(payload)) || fileItem.SHA384 == "" {
		t.Fatalf("PostFile failed: item=%+v err=%v", fileItem, err)
	}

	gotItem, f, err := mgr.OpenItemFile(room.Code, fileItem.ID)
	if err != nil {
		t.Fatalf("OpenItemFile: %v", err)
	}
	gotBytes, _ := io.ReadAll(f)
	_ = f.Close()
	if !bytes.Equal(gotBytes, payload) || gotItem.FileName != "deck.pdf" {
		t.Fatalf("downloaded file mismatch: name=%q len=%d", gotItem.FileName, len(gotBytes))
	}
	blobPath := gotItem.filePath

	// CloseRoom wipes files from disk and closes room
	if err := mgr.CloseRoom("host-1", room.Code); err != nil {
		t.Fatalf("CloseRoom: %v", err)
	}
	if _, err := os.Stat(blobPath); !os.IsNotExist(err) {
		t.Fatalf("expected ephemeral room blob to be deleted on close, stat err=%v", err)
	}
	if _, err := mgr.GetRoom(room.Code); err != ErrRoomNotFound {
		t.Fatalf("expected ErrRoomNotFound after close, got %v", err)
	}
}
