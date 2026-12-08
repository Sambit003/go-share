package clipbridge

import (
	"context"
	"sync"
	"testing"
	"time"

	"go-share/internal/clipboard"
)

type fakeAdapter struct {
	mu        sync.Mutex
	seq       uint32
	concealed bool
	payload   *Payload
	writes    []Payload
}

func (f *fakeAdapter) Name() string { return "Fake OS" }

func (f *fakeAdapter) SequenceNumber() (uint32, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.seq, true
}

func (f *fakeAdapter) Read(context.Context) (*Payload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.concealed {
		return nil, ErrConcealed
	}
	if f.payload == nil {
		return nil, ErrEmpty
	}
	cp := *f.payload
	return &cp, nil
}

func (f *fakeAdapter) Write(_ context.Context, p Payload) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	cp := p
	f.payload = &cp
	f.seq++
	f.writes = append(f.writes, cp)
	return nil
}

func (f *fakeAdapter) setLocal(p *Payload, concealed bool) {
	f.mu.Lock()
	f.payload = p
	f.concealed = concealed
	f.seq++
	f.mu.Unlock()
}

func TestBridgeSkipsConcealedAndPreventsEchoLoops(t *testing.T) {
	initP := &Payload{Kind: clipboard.KindText, Text: "already-in-clipboard"}
	initP.ComputeHash()
	adapter := &fakeAdapter{seq: 1, payload: initP}

	var (
		mu       sync.Mutex
		outbound []Payload
	)
	bridge := NewBridge(adapter, 20*time.Millisecond, func(_ context.Context, p Payload) error {
		mu.Lock()
		outbound = append(outbound, p)
		mu.Unlock()
		return nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()

	time.Sleep(50 * time.Millisecond)

	// 1. Concealed password-manager copy must NEVER be broadcast!
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "bitwarden-secret"}, true)
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	if len(outbound) != 0 {
		mu.Unlock()
		t.Fatalf("concealed password leaked to outbound sync: %+v", outbound)
	}
	mu.Unlock()
	if st := bridge.Status(); st.SkippedConcealed == 0 {
		t.Fatalf("expected SkippedConcealed > 0, got %+v", st)
	}

	// 2. Normal local copy broadcasts once
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "hello-lan"}, false)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(outbound)
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	mu.Lock()
	if len(outbound) != 1 || outbound[0].Text != "hello-lan" {
		mu.Unlock()
		t.Fatalf("expected 1 outbound copy, got %+v", outbound)
	}
	mu.Unlock()

	// 3. ApplyRemote writes to OS clipboard without echoing back outbound!
	applied, err := bridge.ApplyRemote(ctx, Payload{Kind: clipboard.KindText, Text: "from-macbook"})
	if err != nil || !applied {
		t.Fatalf("ApplyRemote failed: applied=%v err=%v", applied, err)
	}
	time.Sleep(80 * time.Millisecond)

	mu.Lock()
	finalOut := len(outbound)
	mu.Unlock()
	if finalOut != 1 {
		t.Fatalf("echo loop detected! expected 1 outbound push, got %d", finalOut)
	}

	// 4. Pause stops syncing until resumed
	bridge.SetPaused(true)
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "while-paused"}, false)
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	pausedOut := len(outbound)
	mu.Unlock()
	if pausedOut != 1 {
		t.Fatalf("expected no sync while paused, got %d", pausedOut)
	}

	cancel()
	<-done
}
