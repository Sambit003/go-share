package presence

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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

func TestParseClientHintModelAndSanitizeDeviceLabel(t *testing.T) {
	modelCases := []struct {
		in   string
		want string
	}{
		{`"Pixel 9 Pro"`, "Pixel 9 Pro"},
		{`"  RMX3851  "`, "RMX3851"},
		{`SM-S928B`, "SM-S928B"},
		{`"Galaxy S24 Ultra (SM-S928B)"`, "Galaxy S24 Ultra (SM-S928B)"},
		{`"K"`, ""},
		{`K`, ""},
		{`""`, ""},
		{`"   "`, ""},
		{`"Pixel 9`, ""},
		{`"Pixel \n 9"`, ""},
		{"\"Pixel\r\n9\"", ""},
		{"\"Pixel\x009\"", ""},
		{"\"Pixel\u202e9\"", ""},
		{`"<script>alert(1)</script>"`, ""},
		{`"Pixel' onload=alert(1)"`, ""},
		{`"Pixel \"9\""`, ""},
		{`"Android"`, ""},
		{`"` + strings.Repeat("M", 80) + `"`, strings.Repeat("M", 64)},
	}
	for _, tc := range modelCases {
		if got := ParseClientHintModel(tc.in); got != tc.want {
			t.Errorf("ParseClientHintModel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	labelCases := []struct {
		in   string
		want string
	}{
		{"  Sambit's Phone  ", "Sambit's Phone"},
		{"iPhone · Safari", "iPhone · Safari"},
		{"My\x00\r\nPhone", "MyPhone"},
		{"<script>alert(1)</script>", "scriptalert(1)/script"},
		{"\x00\r\n\t   ", ""},
		{"<>", ""},
		{strings.Repeat("A", 80), strings.Repeat("A", 64)},
	}
	for _, tc := range labelCases {
		if got := SanitizeDeviceLabel(tc.in); got != tc.want {
			t.Errorf("SanitizeDeviceLabel(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}

	uaCases := []struct {
		ua   string
		want string
	}{
		{"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", ""},
		{"Mozilla/5.0 (Linux; Android 14; RMX3851 Build/UKQ1.230924.001) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/128.0.0.0 Mobile Safari/537.36", "RMX3851"},
		{"Mozilla/5.0 (Linux; Android 15; Pixel 9) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36", "Pixel 9"},
		{"Mozilla/5.0 (Linux; U; Android 11; en-us; Pixel 5 Build/RQ3A.210805.001.A1) AppleWebKit/537.36 Mobile Safari/537.36", "Pixel 5"},
		{"Mozilla/5.0 (Android 14; Mobile; rv:132.0) Gecko/132.0 Firefox/132.0", ""},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Safari/604.1", ""},
	}
	for _, tc := range uaCases {
		if got := ExtractUADeviceModel(tc.ua); got != tc.want {
			t.Errorf("ExtractUADeviceModel(%q) = %q, want %q", tc.ua, got, tc.want)
		}
	}
}

func TestRegistryDeviceModelUpgradeAndRename(t *testing.T) {
	reg := NewRegistry(60 * time.Millisecond)
	defer reg.Close()

	var (
		mu      sync.Mutex
		updates []Device
	)
	reg.SetOnUpdate(func(_ string, dev Device) {
		mu.Lock()
		updates = append(updates, dev)
		mu.Unlock()
	})

	// 1. Generic "Android · Chrome" + real model upgrades DeviceName to "Pixel 9 Pro".
	_, dev, first := reg.ConnectWithInput(ConnectInput{
		UserID:      "u1",
		DeviceID:    "phone-1",
		DeviceName:  "Android · Chrome",
		DeviceModel: `"Pixel 9 Pro"`,
		Platform:    "android",
		IP:          "192.168.1.50",
		UserAgent:   "Mozilla/5.0 (Linux; Android 10; K) Chrome/131.0.0.0 Mobile Safari/537.36",
	})
	if !first || dev.DeviceName != "Pixel 9 Pro" || dev.DeviceModel != "Pixel 9 Pro" {
		t.Fatalf("unexpected upgraded device: %+v first=%v", dev, first)
	}

	// 2. Reduced UA "K" is ignored and does not replace generic name.
	_, devK, _ := reg.ConnectWithInput(ConnectInput{
		UserID:      "u1",
		DeviceID:    "phone-k",
		DeviceName:  "Android · Chrome",
		DeviceModel: `"K"`,
		Platform:    "android",
		IP:          "192.168.1.51",
		UserAgent:   "Mozilla/5.0 (Linux; Android 10; K) Chrome/131.0.0.0 Mobile Safari/537.36",
	})
	if devK.DeviceName != "Android · Chrome" || devK.DeviceModel != "" {
		t.Fatalf("expected K to be ignored, got %+v", devK)
	}

	// 3. Owner Rename updates DeviceName, preserves DeviceModel, and fires onUpdate.
	renamed, ok := reg.Rename("u1", "phone-1", "  Sambit's Phone  ")
	if !ok || renamed == nil || renamed.DeviceName != "Sambit's Phone" || renamed.DeviceModel != "Pixel 9 Pro" {
		t.Fatalf("Rename failed: dev=%+v ok=%v", renamed, ok)
	}

	// 4. Another user cannot rename u1's device, and empty/control names fail.
	if other, ok := reg.Rename("u2", "phone-1", "Hijacked"); ok || other != nil {
		t.Fatalf("expected cross-user Rename to fail, got %+v ok=%v", other, ok)
	}
	if bad, ok := reg.Rename("u1", "phone-1", "\x00\r\n   "); ok || bad != nil {
		t.Fatalf("expected blank/control Rename to fail, got %+v ok=%v", bad, ok)
	}

	// 5. Reconnecting with generic "Android · Chrome" or raw model must NOT clobber custom Rename.
	_, reDev, _ := reg.ConnectWithInput(ConnectInput{
		UserID:      "u1",
		DeviceID:    "phone-1",
		DeviceName:  "Android · Chrome",
		DeviceModel: "Pixel 9 Pro",
		Platform:    "android",
		IP:          "192.168.1.50",
		UserAgent:   "Mozilla/5.0 (Linux; Android 10; K) Chrome/131.0.0.0 Mobile Safari/537.36",
	})
	if reDev.DeviceName != "Sambit's Phone" || reDev.DeviceModel != "Pixel 9 Pro" {
		t.Fatalf("custom rename was overwritten on reconnect: %+v", reDev)
	}

	mu.Lock()
	updCount := len(updates)
	mu.Unlock()
	if updCount < 1 {
		t.Fatalf("expected at least 1 onUpdate callback, got %d", updCount)
	}

	// 6. RememberHint (from mobile-claim) populates DeviceModel on subsequent SSE Connect.
	reg.RememberHint("u1", "phone-hint", "Android · Chrome", `"RMX3851"`, "android")
	_, hintedDev, _ := reg.ConnectWithInput(ConnectInput{
		UserID:     "u1",
		DeviceID:   "phone-hint",
		DeviceName: "Android · Chrome",
		Platform:   "android",
		IP:         "192.168.1.52",
		UserAgent:  "Mozilla/5.0 (Linux; Android 10; K) Chrome/131.0.0.0 Mobile Safari/537.36",
	})
	if hintedDev.DeviceName != "RMX3851" || hintedDev.DeviceModel != "RMX3851" {
		t.Fatalf("expected RememberHint to upgrade device to RMX3851, got %+v", hintedDev)
	}
}

func TestRegistryNameStorePersistenceReconnectAndSymlinkRefusal(t *testing.T) {
	storeDir := t.TempDir()
	storePath := filepath.Join(storeDir, "device-names.json")

	reg1 := NewRegistry(40 * time.Millisecond)
	if err := reg1.SetNameStorePath(storePath); err != nil {
		t.Fatalf("SetNameStorePath (absent file): %v", err)
	}

	// Connect an iPhone (UA-derived label "iPhone · Safari") and an Android phone with model.
	_, devIOS, _ := reg1.ConnectWithInput(ConnectInput{
		UserID:     "u1",
		DeviceID:   "ios-1",
		DeviceName: "iPhone · Safari",
		Platform:   "ios",
		IP:         "192.168.1.40",
		UserAgent:  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1",
	})
	if devIOS.DeviceName != "iPhone · Safari" {
		t.Fatalf("unexpected initial iOS name: %+v", devIOS)
	}
	_, _, _ = reg1.ConnectWithInput(ConnectInput{
		UserID:      "u1",
		DeviceID:    "android-1",
		DeviceName:  "Android · Chrome",
		DeviceModel: `"Pixel 9 Pro"`,
		Platform:    "android",
		IP:          "192.168.1.41",
	})

	if renamed, ok := reg1.Rename("u1", "ios-1", "  Sambit's iPhone 16  "); !ok || renamed.DeviceName != "Sambit's iPhone 16" {
		t.Fatalf("Rename ios-1 failed: dev=%+v ok=%v", renamed, ok)
	}
	if renamed, ok := reg1.Rename("u1", "android-1", "Work Pixel"); !ok || renamed.DeviceName != "Work Pixel" {
		t.Fatalf("Rename android-1 failed: dev=%+v ok=%v", renamed, ok)
	}

	// Verify 0600 permissions on persisted file.
	if runtime.GOOS != "windows" {
		fi, err := os.Lstat(storePath)
		if err != nil {
			t.Fatalf("Lstat device-names.json: %v", err)
		}
		if fi.Mode().Perm() != 0o600 {
			t.Fatalf("expected 0600 perms on device-names.json, got %v", fi.Mode().Perm())
		}
	}

	// Second tab connecting on same registry must not clobber custom name even with UA-derived label.
	_, tab2, _ := reg1.ConnectWithInput(ConnectInput{
		UserID:     "u1",
		DeviceID:   "ios-1",
		DeviceName: "iPhone · Safari",
		Platform:   "ios",
		IP:         "192.168.1.40",
		UserAgent:  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1",
	})
	if tab2.DeviceName != "Sambit's iPhone 16" {
		t.Fatalf("second tab overwrote custom name: %+v", tab2)
	}

	// Simulate full server restart: close reg1 and construct a fresh reg2 pointing at same storePath.
	reg1.Close()

	reg2 := NewRegistry(40 * time.Millisecond)
	defer reg2.Close()
	if err := reg2.SetNameStorePath(storePath); err != nil {
		t.Fatalf("SetNameStorePath reload: %v", err)
	}

	// Reconnecting both devices immediately restores their persisted custom names.
	_, reIOS, firstIOS := reg2.ConnectWithInput(ConnectInput{
		UserID:     "u1",
		DeviceID:   "ios-1",
		DeviceName: "iPhone · Safari",
		Platform:   "ios",
		IP:         "192.168.1.40",
		UserAgent:  "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 Version/18.1 Mobile/15E148 Safari/604.1",
	})
	if !firstIOS || reIOS.DeviceName != "Sambit's iPhone 16" {
		t.Fatalf("expected persisted custom iOS name after restart, got %+v first=%v", reIOS, firstIOS)
	}
	_, reAndroid, _ := reg2.ConnectWithInput(ConnectInput{
		UserID:      "u1",
		DeviceID:    "android-1",
		DeviceName:  "Android · Chrome",
		DeviceModel: `"Pixel 9 Pro"`,
		Platform:    "android",
		IP:          "192.168.1.41",
	})
	if reAndroid.DeviceName != "Work Pixel" || reAndroid.DeviceModel != "Pixel 9 Pro" {
		t.Fatalf("expected persisted custom Android name + model after restart, got %+v", reAndroid)
	}

	// ForceDisconnect revokes the device and clears its persisted custom name.
	if !reg2.ForceDisconnect("u1", "android-1") {
		t.Fatal("expected ForceDisconnect to return true")
	}
	reg3 := NewRegistry(40 * time.Millisecond)
	defer reg3.Close()
	if err := reg3.SetNameStorePath(storePath); err != nil {
		t.Fatalf("SetNameStorePath reg3: %v", err)
	}
	_, reAndroidAfterRevoke, _ := reg3.ConnectWithInput(ConnectInput{
		UserID:      "u1",
		DeviceID:    "android-1",
		DeviceName:  "Android · Chrome",
		DeviceModel: `"Pixel 9 Pro"`,
		Platform:    "android",
	})
	if reAndroidAfterRevoke.DeviceName != "Pixel 9 Pro" {
		t.Fatalf("expected revoked device to fall back to hardware model, got %+v", reAndroidAfterRevoke)
	}

	// Symlink refusal on SetNameStorePath load.
	if runtime.GOOS != "windows" {
		canary := filepath.Join(storeDir, "canary.json")
		if err := os.WriteFile(canary, []byte(`{"entries":[{"user_id":"u1","device_id":"d1","device_name":"Evil"}]}`), 0o600); err != nil {
			t.Fatalf("write canary: %v", err)
		}
		symPath := filepath.Join(storeDir, "symlink-device-names.json")
		if err := os.Symlink(canary, symPath); err != nil {
			t.Fatalf("Symlink: %v", err)
		}
		regSym := NewRegistry(40 * time.Millisecond)
		defer regSym.Close()
		if err := regSym.SetNameStorePath(symPath); err == nil {
			t.Fatal("expected SetNameStorePath to refuse symlink")
		}
	}

	// Oversized file (> 64 KiB) refusal.
	bigPath := filepath.Join(storeDir, "oversized-device-names.json")
	if err := os.WriteFile(bigPath, []byte(strings.Repeat(" ", (64<<10)+16)), 0o600); err != nil {
		t.Fatalf("write oversized file: %v", err)
	}
	regBig := NewRegistry(40 * time.Millisecond)
	defer regBig.Close()
	if err := regBig.SetNameStorePath(bigPath); err == nil {
		t.Fatal("expected SetNameStorePath to refuse file > 64 KiB")
	}
}
