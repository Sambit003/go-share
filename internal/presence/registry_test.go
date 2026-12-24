package presence

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestRegistryMultiTabRefCountAndGraceTimerReload(t *testing.T) {
	reg := NewRegistry(80 * time.Millisecond)
	defer reg.Close()

	var (
		mu          sync.Mutex
		connected   []Device
		disconnected []Device
	)
	reg.SetOnConnect(func(_ string, dev Device) {
		mu.Lock()
		connected = append(connected, dev)
		mu.Unlock()
	})
	reg.SetOnDisconnect(func(_ string, dev Device) {
		mu.Lock()
		disconnected = append(disconnected, dev)
		mu.Unlock()
	})

	// Tab 1 connects -> firstConnect=true
	c1, dev1, first1 := reg.Connect("u1", "iphone-1", "", "", "192.168.1.50",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", nil)
	if !first1 || dev1.TabCount != 1 || dev1.DeviceName != "iPhone · Safari" || dev1.Platform != "ios" {
		t.Fatalf("unexpected first connect: dev=%+v first=%v", dev1, first1)
	}

	// Tab 2 connects for same device -> firstConnect=false, TabCount=2
	c2, dev2, first2 := reg.Connect("u1", "iphone-1", "", "", "192.168.1.50",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", nil)
	if first2 || dev2.TabCount != 2 {
		t.Fatalf("expected second tab ref-count=2, got dev=%+v first=%v", dev2, first2)
	}

	// Closing tab 1 leaves device connected with TabCount=1 (no disconnect)
	reg.Disconnect("u1", "iphone-1", c1)
	got, ok := reg.Get("u1", "iphone-1")
	if !ok || got.TabCount != 1 {
		t.Fatalf("expected TabCount=1 after closing tab 1, got %+v ok=%v", got, ok)
	}

	// Closing tab 2 starts grace timer; reconnecting within grace window cancels timer (zero flap!)
	reg.Disconnect("u1", "iphone-1", c2)
	time.Sleep(25 * time.Millisecond)

	c3, dev3, first3 := reg.Connect("u1", "iphone-1", "", "", "192.168.1.50",
		"Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1", nil)
	if first3 || dev3.TabCount != 1 {
		t.Fatalf("reconnect within grace should not re-trigger firstConnect: dev=%+v first=%v", dev3, first3)
	}

	// Wait past original grace window to confirm cancelled timer never fired.
	time.Sleep(110 * time.Millisecond)
	mu.Lock()
	connCount := len(connected)
	discCount := len(disconnected)
	mu.Unlock()
	if connCount != 1 || discCount != 0 {
		t.Fatalf("expected zero flap (connected=1 disconnected=0), got connected=%d disconnected=%d", connCount, discCount)
	}

	// Now truly disconnect and wait past grace period -> evicted & onDisconnect fired once.
	reg.Disconnect("u1", "iphone-1", c3)
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		mu.Lock()
		n := len(disconnected)
		mu.Unlock()
		if n == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	mu.Lock()
	discCount = len(disconnected)
	mu.Unlock()
	if discCount != 1 {
		t.Fatalf("expected 1 onDisconnect after grace expiry, got %d", discCount)
	}
	if list := reg.List("u1"); len(list) != 0 {
		t.Fatalf("expected empty device list after grace eviction, got %+v", list)
	}
}

func TestRegistryForceDisconnectCancelsAllContextsImmediately(t *testing.T) {
	reg := NewRegistry(5 * time.Second)
	defer reg.Close()

	var discFired atomic.Int32
	reg.SetOnDisconnect(func(_ string, _ Device) {
		discFired.Add(1)
	})

	ctx1, cancel1 := context.WithCancel(context.Background())
	ctx2, cancel2 := context.WithCancel(context.Background())

	c1, _, _ := reg.Connect("u1", "phone-a", "My Pixel", "android", "192.168.1.20", "", cancel1)
	c2, _, _ := reg.Connect("u1", "phone-a", "My Pixel", "android", "192.168.1.20", "", cancel2)
	_, _, _ = reg.Connect("u2", "phone-a", "Other User Phone", "ios", "192.168.1.21", "", nil)

	// ForceDisconnect must not affect u2's device with same deviceID.
	if !reg.ForceDisconnect("u1", "phone-a") {
		t.Fatal("expected ForceDisconnect to return true")
	}
	if reg.ForceDisconnect("u1", "phone-a") {
		t.Fatal("expected second ForceDisconnect to return false")
	}

	select {
	case <-ctx1.Done():
	default:
		t.Fatal("expected tab 1 SSE context to be cancelled immediately")
	}
	select {
	case <-ctx2.Done():
	default:
		t.Fatal("expected tab 2 SSE context to be cancelled immediately")
	}

	// Late Disconnect calls from cancelled handlers must be safe no-ops.
	reg.Disconnect("u1", "phone-a", c1)
	reg.Disconnect("u1", "phone-a", c2)

	if discFired.Load() != 1 {
		t.Fatalf("expected onDisconnect fired once, got %d", discFired.Load())
	}
	if len(reg.List("u1")) != 0 {
		t.Fatalf("expected u1 device list empty, got %+v", reg.List("u1"))
	}
	if len(reg.List("u2")) != 1 {
		t.Fatalf("expected u2 device untouched, got %+v", reg.List("u2"))
	}
}

func TestParseDeviceLabel(t *testing.T) {
	tests := []struct {
		ua       string
		wantName string
		wantPlat string
	}{
		{
			ua:       "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1",
			wantName: "iPhone · Safari",
			wantPlat: "ios",
		},
		{
			ua:       "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/131.0.0.0 Mobile/15E148 Safari/604.1",
			wantName: "iPhone · Chrome",
			wantPlat: "ios",
		},
		{
			ua:       "Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36",
			wantName: "Android · Chrome",
			wantPlat: "android",
		},
		{
			ua:       "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Safari/605.1.15",
			wantName: "macOS · Safari",
			wantPlat: "macos",
		},
		{
			ua:       "Mozilla/5.0 (X11; Linux x86_64; rv:132.0) Gecko/20100101 Firefox/132.0",
			wantName: "Linux · Firefox",
			wantPlat: "linux",
		},
		{
			ua:       "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36 Edg/131.0.0.0",
			wantName: "Windows · Edge",
			wantPlat: "windows",
		},
		{
			ua:       "go-share/0.4.0",
			wantName: "Go-Share CLI",
			wantPlat: "cli",
		},
		{
			ua:       "",
			wantName: "Unknown Device",
			wantPlat: "unknown",
		},
	}

	for _, tc := range tests {
		name, plat := ParseDeviceLabel(tc.ua)
		if name != tc.wantName || plat != tc.wantPlat {
			t.Errorf("ParseDeviceLabel(%q) = (%q, %q), want (%q, %q)", tc.ua, name, plat, tc.wantName, tc.wantPlat)
		}
	}
}

func TestRegistryConcurrentRaceStress(t *testing.T) {
	reg := NewRegistry(15 * time.Millisecond)
	defer reg.Close()

	reg.SetOnConnect(func(userID string, _ Device) {
		_ = reg.List(userID)
	})
	reg.SetOnDisconnect(func(userID string, _ Device) {
		_ = reg.List(userID)
	})

	var wg sync.WaitGroup
	for g := 0; g < 16; g++ {
		wg.Add(1)
		go func(id int) {
			defer wg.Done()
			userID := fmt.Sprintf("user-%d", id%3)
			devID := fmt.Sprintf("dev-%d", id%4)
			for i := 0; i < 20; i++ {
				_, cancel := context.WithCancel(context.Background())
				connID, _, _ := reg.Connect(userID, devID, "", "", "10.0.0.1", "Mozilla/5.0 (iPhone) Safari/604.1", cancel)
				_ = reg.List(userID)
				if i%5 == 0 {
					reg.ForceDisconnect(userID, devID)
				} else {
					reg.Disconnect(userID, devID, connID)
				}
			}
		}(g)
	}
	wg.Wait()
	time.Sleep(40 * time.Millisecond)
}
