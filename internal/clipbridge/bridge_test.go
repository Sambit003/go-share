package clipbridge

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go-share/internal/clipboard"
)

type fakeAdapter struct {
	mu           sync.Mutex
	seq          uint32
	hasSeq       bool
	concealed    bool
	available    bool
	passwordSafe bool
	warning      string
	reason       string
	payload      *Payload
	readErr      error
	writeErr     error
	reencodeOnWr bool
	writeDelay   time.Duration
	writes       []Payload
}

func newFakeAdapter(seq uint32, initial *Payload) *fakeAdapter {
	return &fakeAdapter{
		seq:          seq,
		hasSeq:       true,
		available:    true,
		passwordSafe: true,
		payload:      initial,
	}
}

func (f *fakeAdapter) Name() string { return "Fake OS" }

func (f *fakeAdapter) Available() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.available
}

func (f *fakeAdapter) SafetyStatus() (bool, string, string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.passwordSafe, f.warning, f.reason
}

func (f *fakeAdapter) SequenceNumber() (uint32, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.hasSeq {
		return 0, false
	}
	return f.seq, true
}

func (f *fakeAdapter) Read(context.Context) (*Payload, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.readErr != nil {
		return nil, f.readErr
	}
	if f.concealed {
		return nil, ErrConcealed
	}
	if f.payload == nil {
		return nil, ErrEmpty
	}
	cp := *f.payload
	cp.SHA256 = ""
	return &cp, nil
}

func (f *fakeAdapter) Write(_ context.Context, p Payload) error {
	f.mu.Lock()
	delay := f.writeDelay
	wErr := f.writeErr
	reencode := f.reencodeOnWr
	f.mu.Unlock()

	if delay > 0 {
		time.Sleep(delay)
	}

	f.mu.Lock()
	defer f.mu.Unlock()
	if wErr != nil {
		return wErr
	}
	cp := p
	if reencode && cp.Kind == clipboard.KindImage {
		// Simulate macOS TIFF/Windows DIB re-encoding producing slightly different bytes on read-back.
		cp.Data = append(append([]byte(nil), cp.Data...), 0x00, 0x01)
		cp.SHA256 = ""
	}
	f.payload = &cp
	f.concealed = false
	f.seq++
	f.writes = append(f.writes, p)
	return nil
}

func (f *fakeAdapter) setLocal(p *Payload, concealed bool) {
	f.mu.Lock()
	f.payload = p
	f.concealed = concealed
	f.readErr = nil
	f.seq++
	f.mu.Unlock()
}

func TestBridgeSkipsConcealedAndPreventsEchoLoops(t *testing.T) {
	initP := &Payload{Kind: clipboard.KindText, Text: "already-in-clipboard"}
	initP.ComputeHash()
	adapter := newFakeAdapter(1, initP)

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
	if st := bridge.Status(); st.SkippedConcealed != 1 {
		t.Fatalf("expected SkippedConcealed == 1, got %+v", st)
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
	applied, err := bridge.ApplyRemote(ctx, Payload{Kind: clipboard.KindText, Text: "from-macbook", Origin: "MacBook Pro"})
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
	st := bridge.Status()
	if st.LastDirection != "applied" || st.LastPeer != "MacBook Pro" || st.AppliedCount != 1 || st.PushedCount != 1 || !st.Enabled || !st.DefaultOn || st.LastSyncedAt == nil {
		t.Fatalf("unexpected telemetry status: %+v", st)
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

func TestBridgeABARecopyWorksLocalAndRemote(t *testing.T) {
	adapter := newFakeAdapter(1, &Payload{Kind: clipboard.KindText, Text: "init"})
	var (
		mu       sync.Mutex
		outbound []string
	)
	bridge := NewBridge(adapter, 15*time.Millisecond, func(_ context.Context, p Payload) error {
		mu.Lock()
		outbound = append(outbound, p.Text)
		mu.Unlock()
		return nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(40 * time.Millisecond)

	waitOut := func(want int) {
		t.Helper()
		deadline := time.Now().Add(time.Second)
		for time.Now().Before(deadline) {
			mu.Lock()
			n := len(outbound)
			mu.Unlock()
			if n >= want {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("timed out waiting for %d outbound items, got %v", want, outbound)
	}

	// Local A -> B -> A must emit all three!
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "alpha"}, false)
	waitOut(1)
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "beta"}, false)
	waitOut(2)
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "alpha"}, false)
	waitOut(3)

	mu.Lock()
	got := append([]string(nil), outbound...)
	mu.Unlock()
	if len(got) != 3 || got[0] != "alpha" || got[1] != "beta" || got[2] != "alpha" {
		t.Fatalf("expected local A->B->A [alpha beta alpha], got %v", got)
	}

	// Remote A -> B -> A must also apply cleanly!
	for _, txt := range []string{"remote-A", "remote-B", "remote-A"} {
		applied, err := bridge.ApplyRemote(ctx, Payload{Kind: clipboard.KindText, Text: txt})
		if err != nil || !applied {
			t.Fatalf("ApplyRemote(%q) failed: applied=%v err=%v", txt, applied, err)
		}
	}
	// Duplicate consecutive ApplyRemote("remote-A") is deduped.
	if applied, err := bridge.ApplyRemote(ctx, Payload{Kind: clipboard.KindText, Text: "remote-A"}); err != nil || applied {
		t.Fatalf("expected duplicate remote-A deduped, got applied=%v err=%v", applied, err)
	}
}

func TestBridgeFailedWriteAndCallbackDoNotPoisonDedup(t *testing.T) {
	adapter := newFakeAdapter(1, &Payload{Kind: clipboard.KindText, Text: "start"})

	var failCallback atomic.Bool
	failCallback.Store(true)
	var (
		mu       sync.Mutex
		outbound []string
	)
	bridge := NewBridge(adapter, 15*time.Millisecond, func(_ context.Context, p Payload) error {
		if failCallback.Load() {
			return errors.New("transient store push error")
		}
		mu.Lock()
		outbound = append(outbound, p.Text)
		mu.Unlock()
		return nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(35 * time.Millisecond)

	// 1. Failed onLocal must NOT poison lastObservedHash or lastSeq.
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "retry-me"}, false)
	time.Sleep(50 * time.Millisecond)
	if st := bridge.Status(); st.LastError == "" {
		t.Fatalf("expected LastError populated on callback failure, got %+v", st)
	}

	failCallback.Store(false)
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
	if len(outbound) != 1 || outbound[0] != "retry-me" {
		mu.Unlock()
		t.Fatalf("expected retry-me pushed after transient failure recovered, got %v", outbound)
	}
	mu.Unlock()
	if st := bridge.Status(); st.LastError != "" {
		t.Fatalf("expected LastError cleared after recovery, got %q", st.LastError)
	}

	// 2. Failed adapter.Write must NOT poison ApplyRemote dedup.
	adapter.mu.Lock()
	adapter.writeErr = errors.New("clipboard busy")
	adapter.mu.Unlock()

	if applied, err := bridge.ApplyRemote(ctx, Payload{Kind: clipboard.KindText, Text: "remote-retry"}); err == nil || applied {
		t.Fatalf("expected ApplyRemote failure, got applied=%v err=%v", applied, err)
	}
	if st := bridge.Status(); st.LastError == "" {
		t.Fatalf("expected LastError after failed write")
	}

	adapter.mu.Lock()
	adapter.writeErr = nil
	adapter.mu.Unlock()

	if applied, err := bridge.ApplyRemote(ctx, Payload{Kind: clipboard.KindText, Text: "remote-retry"}); err != nil || !applied {
		t.Fatalf("expected ApplyRemote retry to succeed (unpoisoned), got applied=%v err=%v", applied, err)
	}
	if st := bridge.Status(); st.LastError != "" || st.AppliedCount != 1 {
		t.Fatalf("expected clean state after retry, got %+v", st)
	}
}

func TestBridgeCanonicalCRLFHashDedup(t *testing.T) {
	pWin := Payload{Kind: clipboard.KindText, Text: "line1\r\nline2\r\n"}
	pUnix := Payload{Kind: clipboard.KindText, Text: "line1\nline2\n"}
	pCR := Payload{Kind: clipboard.KindText, Text: "line1\rline2\r"}

	if pWin.ComputeHash() != pUnix.ComputeHash() || pUnix.ComputeHash() != pCR.ComputeHash() {
		t.Fatalf("expected identical canonical hashes: win=%s unix=%s cr=%s", pWin.SHA256, pUnix.SHA256, pCR.SHA256)
	}

	adapter := newFakeAdapter(1, &Payload{Kind: clipboard.KindText, Text: "line1\nline2\n"})
	bridge := NewBridge(adapter, 20*time.Millisecond, nil)
	bridge.seedInitial(t.Context())

	// Remote Windows CRLF copy matching local LF clipboard must NOT rewrite or echo.
	applied, err := bridge.ApplyRemote(t.Context(), Payload{Kind: clipboard.KindText, Text: "line1\r\nline2\r\n"})
	if err != nil || applied {
		t.Fatalf("expected CRLF==LF dedup, got applied=%v err=%v", applied, err)
	}
}

func TestBridgeResumeReseedAndConcealedDedupOnSeqlessLinux(t *testing.T) {
	adapter := newFakeAdapter(0, &Payload{Kind: clipboard.KindText, Text: "initial"})
	adapter.hasSeq = false // simulate Linux X11/Wayland (no SequenceNumber)

	var (
		mu       sync.Mutex
		outbound []string
	)
	bridge := NewBridge(adapter, 15*time.Millisecond, func(_ context.Context, p Payload) error {
		mu.Lock()
		outbound = append(outbound, p.Text)
		mu.Unlock()
		return nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(40 * time.Millisecond)

	// 1. Repeated concealed polls on seq-less adapter must count ONLY ONCE (no spam!).
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "secret-1"}, true)
	time.Sleep(100 * time.Millisecond)
	if st := bridge.Status(); st.SkippedConcealed != 1 {
		t.Fatalf("expected SkippedConcealed == 1 across repeated seq-less polls, got %d", st.SkippedConcealed)
	}

	// 2. Pause -> copy item while paused -> resume -> pre-resume item MUST NOT broadcast!
	bridge.SetPaused(true)
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "copied-while-paused"}, false)
	time.Sleep(45 * time.Millisecond)

	bridge.SetPaused(false)
	time.Sleep(60 * time.Millisecond)
	mu.Lock()
	if len(outbound) != 0 {
		mu.Unlock()
		t.Fatalf("item copied while paused leaked on resume: %v", outbound)
	}
	mu.Unlock()

	// 3. New copy AFTER resume broadcasts normally!
	adapter.setLocal(&Payload{Kind: clipboard.KindText, Text: "copied-after-resume"}, false)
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
	if len(outbound) != 1 || outbound[0] != "copied-after-resume" {
		mu.Unlock()
		t.Fatalf("expected copied-after-resume broadcast, got %v", outbound)
	}
	mu.Unlock()

	// 4. Transient non-concealed Read error surfaces in Status().LastError and clears on recovery.
	adapter.mu.Lock()
	adapter.readErr = errors.New("x11 display disconnected")
	adapter.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if st := bridge.Status(); st.LastError != "x11 display disconnected" {
		t.Fatalf("expected Read error surfaced in LastError, got %q", st.LastError)
	}

	adapter.mu.Lock()
	adapter.readErr = nil
	adapter.mu.Unlock()
	time.Sleep(50 * time.Millisecond)
	if st := bridge.Status(); st.LastError != "" {
		t.Fatalf("expected LastError cleared on recovery, got %q", st.LastError)
	}
}

func TestBridgeConcurrentApplyRemoteReencodedImageNoEchoRace(t *testing.T) {
	adapter := newFakeAdapter(1, &Payload{Kind: clipboard.KindText, Text: "seed"})
	adapter.reencodeOnWr = true
	adapter.writeDelay = 25 * time.Millisecond

	var echoCount atomic.Int32
	bridge := NewBridge(adapter, 5*time.Millisecond, func(_ context.Context, _ Payload) error {
		echoCount.Add(1)
		return nil
	})

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- bridge.Run(ctx) }()
	defer func() {
		cancel()
		<-done
	}()
	time.Sleep(25 * time.Millisecond)

	// Concurrently apply 5 re-encoded PNGs while pollOnce ticks rapidly every 5ms.
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func(idx int) {
			defer wg.Done()
			pngBytes := []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n', byte(idx + 1)}
			_, _ = bridge.ApplyRemote(ctx, Payload{
				Kind:     clipboard.KindImage,
				MimeType: "image/png",
				Data:     pngBytes,
			})
		}(i)
	}
	wg.Wait()
	time.Sleep(60 * time.Millisecond)

	if got := echoCount.Load(); got != 0 {
		t.Fatalf("echo loop detected during concurrent re-encoded image ApplyRemote: echoes=%d", got)
	}
}

func TestPrefStoreAtomic0600AndSymlinkSafe(t *testing.T) {
	dir := t.TempDir()
	prefPath := filepath.Join(dir, SyncPrefFilename)
	store := NewPrefStore(prefPath)

	// Missing file returns found=false, err=nil.
	if _, found, err := store.Load(); err != nil || found {
		t.Fatalf("expected missing pref to return found=false err=nil, got found=%v err=%v", found, err)
	}

	// Plant a predictable .tmp symlink pointing at a canary file; Save must ignore it.
	canary := filepath.Join(dir, "canary.txt")
	if err := os.WriteFile(canary, []byte("SAFE"), 0o600); err != nil {
		t.Fatalf("write canary: %v", err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Symlink(canary, prefPath+".tmp")
	}

	if err := store.Save(SyncPref{Enabled: false, OwnerID: "admin-1"}); err != nil {
		t.Fatalf("Save: %v", err)
	}
	if gotCanary, _ := os.ReadFile(canary); string(gotCanary) != "SAFE" {
		t.Fatalf("canary clobbered via predictable .tmp symlink: %q", gotCanary)
	}
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(prefPath)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 permissions on %s, got err=%v mode=%v", prefPath, err, fi.Mode())
		}
	}

	loaded, found, err := store.Load()
	if err != nil || !found || loaded.Enabled != false || loaded.OwnerID != "admin-1" {
		t.Fatalf("unexpected loaded pref: pref=%+v found=%v err=%v", loaded, found, err)
	}

	// Refuse symlink target on Load & Save.
	if runtime.GOOS != "windows" {
		symPath := filepath.Join(dir, "sym-pref.json")
		if err := os.Symlink(canary, symPath); err != nil {
			t.Fatalf("symlink: %v", err)
		}
		symStore := NewPrefStore(symPath)
		if _, _, err := symStore.Load(); err == nil {
			t.Fatal("expected Load to reject symlink target")
		}
		if err := symStore.Save(SyncPref{Enabled: true}); err == nil {
			t.Fatal("expected Save to reject symlink target")
		}
	}
}
