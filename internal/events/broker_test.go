package events

import (
	"testing"
	"time"
)

func TestBrokerPublishSubscribeFilteringAndCleanup(t *testing.T) {
	b := NewBroker()

	aliceCh, aliceCancel := b.Subscribe("user-alice")
	bobCh, bobCancel := b.Subscribe("user-bob")
	if b.SubscriberCount() != 2 {
		t.Fatalf("expected 2 subscribers, got %d", b.SubscriberCount())
	}

	// Targeted event reaches Alice only
	b.Publish(Event{Type: TypeFileCreated, UserID: "user-alice", Data: map[string]string{"name": "notes.pdf"}})
	select {
	case ev := <-aliceCh:
		if ev.Type != TypeFileCreated || ev.ID == "" {
			t.Fatalf("unexpected alice event: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for alice event")
	}
	select {
	case ev := <-bobCh:
		t.Fatalf("bob should not receive alice's targeted event: %+v", ev)
	default:
	}

	// Broadcast event (UserID == "") reaches both Alice and Bob
	b.Publish(Event{Type: TypeMeshPeerOnline, Data: map[string]string{"node_id": "node-linux"}})
	for name, ch := range map[string]<-chan Event{"alice": aliceCh, "bob": bobCh} {
		select {
		case ev := <-ch:
			if ev.Type != TypeMeshPeerOnline {
				t.Fatalf("%s got unexpected event: %+v", name, ev)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for broadcast on %s", name)
		}
	}

	// Unsubscribe cleans up safely (idempotent)
	aliceCancel()
	aliceCancel()
	bobCancel()
	if b.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after cancel, got %d", b.SubscriberCount())
	}
}
