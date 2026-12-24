package events

import (
	"errors"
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

func TestBrokerCloseDrainsSubscribersSafely(t *testing.T) {
	b := NewBroker()
	ch1, cancel1 := b.Subscribe("alice")
	ch2, cancel2 := b.Subscribe("bob")

	b.Close()
	b.Close() // idempotent

	if b.SubscriberCount() != 0 {
		t.Fatalf("expected 0 subscribers after Close, got %d", b.SubscriberCount())
	}
	if _, open := <-ch1; open {
		t.Fatal("expected ch1 to be closed after Broker.Close")
	}
	if _, open := <-ch2; open {
		t.Fatal("expected ch2 to be closed after Broker.Close")
	}

	// Deferred cancels and post-close publish/subscribe must never panic.
	cancel1()
	cancel2()
	b.Publish(Event{Type: TypeFileCreated})
	ch3, cancel3 := b.Subscribe("charlie")
	if _, open := <-ch3; open {
		t.Fatal("expected post-close Subscribe channel to be closed immediately")
	}
	cancel3()
}

func TestBrokerPresenceAndMeshEventTypes(t *testing.T) {
	wantTypes := map[string]string{
		"TypeDeviceConnected":       TypeDeviceConnected,
		"TypeDeviceDisconnected":    TypeDeviceDisconnected,
		"TypeDeviceUpdated":         TypeDeviceUpdated,
		"TypeDeviceFileOffer":       TypeDeviceFileOffer,
		"TypeMeshPeerOffline":       TypeMeshPeerOffline,
		"TypeMeshPeerUpdated":       TypeMeshPeerUpdated,
		"TypeDropUploading":         TypeDropUploading,
		"TypeLocalSendIncoming":     TypeLocalSendIncoming,
		"TypeLocalSendCompleted":    TypeLocalSendCompleted,
		"TypeLocalSendPeersUpdated": TypeLocalSendPeersUpdated,
	}
	expected := map[string]string{
		"TypeDeviceConnected":       "device.connected",
		"TypeDeviceDisconnected":    "device.disconnected",
		"TypeDeviceUpdated":         "device.updated",
		"TypeDeviceFileOffer":       "device.file_offer",
		"TypeMeshPeerOffline":       "mesh.peer_offline",
		"TypeMeshPeerUpdated":       "mesh.peer_updated",
		"TypeDropUploading":         "drop.uploading",
		"TypeLocalSendIncoming":     "localsend.incoming",
		"TypeLocalSendCompleted":    "localsend.completed",
		"TypeLocalSendPeersUpdated": "localsend.peers_updated",
	}
	for k, want := range expected {
		if got := wantTypes[k]; got != want {
			t.Fatalf("%s = %q, want %q", k, got, want)
		}
	}

	b := NewBroker()
	defer b.Close()
	ch, cancel := b.Subscribe("u1")
	defer cancel()

	for _, evType := range []string{TypeDeviceConnected, TypeDeviceFileOffer, TypeMeshPeerOffline, TypeMeshPeerUpdated, TypeDropUploading} {
		b.Publish(Event{Type: evType, UserID: "u1"})
		select {
		case got := <-ch:
			if got.Type != evType {
				t.Fatalf("got event %q, want %q", got.Type, evType)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for event %q", evType)
		}
	}
}

func TestBrokerPublishToDeviceTargetsOnlyMatchingDeviceStream(t *testing.T) {
	b := NewBroker()
	defer b.Close()

	phoneCh, phoneCancel := b.SubscribeDevice("alice", "iphone-15")
	defer phoneCancel()
	laptopCh, laptopCancel := b.SubscribeDevice("alice", "macbook-pro")
	defer laptopCancel()
	untaggedCh, untaggedCancel := b.Subscribe("alice")
	defer untaggedCancel()
	bobPhoneCh, bobPhoneCancel := b.SubscribeDevice("bob", "iphone-15")
	defer bobPhoneCancel()

	b.PublishToDevice("alice", "iphone-15", Event{
		Type: TypeDeviceFileOffer,
		Data: map[string]any{"download_url": "/api/v1/stream/single-use-tok"},
	})

	// Target device receives the event.
	select {
	case ev := <-phoneCh:
		if ev.Type != TypeDeviceFileOffer {
			t.Fatalf("unexpected event type on target device: %+v", ev)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for PublishToDevice on target device")
	}

	// Non-target devices of the same user, untagged subscribers, and other users with the same deviceID MUST NOT receive it.
	for name, ch := range map[string]<-chan Event{
		"alice-laptop":   laptopCh,
		"alice-untagged": untaggedCh,
		"bob-same-devid": bobPhoneCh,
	} {
		select {
		case ev := <-ch:
			t.Fatalf("%s unexpectedly received targeted device event: %+v", name, ev)
		default:
		}
	}

	// Non-targeted Publish for alice still reaches all of alice's devices (including untagged).
	b.Publish(Event{Type: TypeClipboardUpdated, UserID: "alice"})
	for name, ch := range map[string]<-chan Event{
		"alice-phone":    phoneCh,
		"alice-laptop":   laptopCh,
		"alice-untagged": untaggedCh,
	} {
		select {
		case ev := <-ch:
			if ev.Type != TypeClipboardUpdated {
				t.Fatalf("%s got %q, want %q", name, ev.Type, TypeClipboardUpdated)
			}
		case <-time.After(time.Second):
			t.Fatalf("timed out waiting for user-wide event on %s", name)
		}
	}
	select {
	case ev := <-bobPhoneCh:
		t.Fatalf("bob unexpectedly received alice's user-wide event: %+v", ev)
	default:
	}
}

func TestBrokerPerUserAndGlobalSubscriberCaps(t *testing.T) {
	b := NewBroker()
	defer b.Close()
	b.SetLimits(2, 3)

	_, c1, err := b.TrySubscribeDevice("alice", "dev-1")
	if err != nil {
		t.Fatalf("alice sub 1: %v", err)
	}
	defer c1()

	_, c2, err := b.TrySubscribeDevice("alice", "dev-2")
	if err != nil {
		t.Fatalf("alice sub 2: %v", err)
	}
	defer c2()

	// 3rd concurrent subscription for alice exceeds maxPerUser=2.
	if _, _, err := b.TrySubscribeDevice("alice", "dev-3"); !errors.Is(err, ErrSubscriberLimitReached) {
		t.Fatalf("expected per-user ErrSubscriberLimitReached, got %v", err)
	}

	// Bob can still subscribe (total=3 == maxTotal).
	_, cBob, err := b.TrySubscribeDevice("bob", "dev-b1")
	if err != nil {
		t.Fatalf("bob sub 1: %v", err)
	}
	defer cBob()

	// Charlie hits global cap maxTotal=3.
	if _, _, err := b.TrySubscribeDevice("charlie", "dev-c1"); !errors.Is(err, ErrSubscriberLimitReached) {
		t.Fatalf("expected global ErrSubscriberLimitReached, got %v", err)
	}

	// Canceling alice's 1st stream frees both per-user and global capacity.
	c1()
	_, c3, err := b.TrySubscribeDevice("alice", "dev-3")
	if err != nil {
		t.Fatalf("expected alice sub 3 to succeed after c1 cancel: %v", err)
	}
	c3()
}
