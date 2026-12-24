package termui

import (
	"bytes"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"time"
)

func envMap(m map[string]string) func(string) string {
	return func(k string) string {
		return m[k]
	}
}

func TestDetectCapsMatrix(t *testing.T) {
	var buf bytes.Buffer

	t.Run("non-TTY defaults to ProfileNone", func(t *testing.T) {
		caps := DetectWithEnv(&buf, envMap(map[string]string{
			"TERM":      "xterm-256color",
			"COLORTERM": "truecolor",
		}))
		if caps.IsTTY {
			t.Fatal("expected IsTTY=false for bytes.Buffer")
		}
		if caps.Profile != ProfileNone {
			t.Fatalf("expected ProfileNone on non-TTY, got %s", caps.Profile)
		}
		if !caps.Unicode {
			t.Fatal("expected Unicode=true for xterm-256color")
		}
		if caps.Width != 80 {
			t.Fatalf("expected default width 80, got %d", caps.Width)
		}
	})

	t.Run("NO_COLOR overrides TTY and FORCE_COLOR", func(t *testing.T) {
		caps := detectCaps(&buf, true, true, envMap(map[string]string{
			"NO_COLOR":    "1",
			"FORCE_COLOR": "1",
			"COLORTERM":   "truecolor",
			"TERM":        "xterm-256color",
		}))
		if caps.Profile != ProfileNone {
			t.Fatalf("expected NO_COLOR to force ProfileNone, got %s", caps.Profile)
		}
	})

	t.Run("TERM=dumb disables color and Unicode", func(t *testing.T) {
		caps := detectCaps(&buf, true, true, envMap(map[string]string{
			"TERM":        "dumb",
			"FORCE_COLOR": "1",
		}))
		if caps.Profile != ProfileNone || caps.Unicode {
			t.Fatalf("expected TERM=dumb -> ProfileNone & Unicode=false, got %+v", caps)
		}
	})

	t.Run("FORCE_COLOR and CLICOLOR_FORCE enable color on non-TTY", func(t *testing.T) {
		c1 := DetectWithEnv(&buf, envMap(map[string]string{
			"FORCE_COLOR": "1",
			"COLORTERM":   "truecolor",
		}))
		if c1.Profile != ProfileTrueColor {
			t.Fatalf("expected ProfileTrueColor with FORCE_COLOR=1, got %s", c1.Profile)
		}
		c2 := DetectWithEnv(&buf, envMap(map[string]string{
			"CLICOLOR_FORCE": "1",
			"TERM":           "xterm-256color",
		}))
		if c2.Profile != Profile256 {
			t.Fatalf("expected Profile256 with CLICOLOR_FORCE=1, got %s", c2.Profile)
		}
		c0 := DetectWithEnv(&buf, envMap(map[string]string{
			"FORCE_COLOR":    "0",
			"CLICOLOR_FORCE": "0",
			"COLORTERM":      "truecolor",
		}))
		if c0.Profile != ProfileNone {
			t.Fatalf("expected FORCE_COLOR=0 to remain ProfileNone on non-TTY, got %s", c0.Profile)
		}
	})

	t.Run("Apple_Terminal strictly capped at Profile256", func(t *testing.T) {
		env := envMap(map[string]string{
			"TERM_PROGRAM": "Apple_Terminal",
			"COLORTERM":    "truecolor",
			"TERM":         "xterm-256color",
		})
		caps := detectCaps(&buf, true, true, env)
		if !caps.IsAppleTerminal {
			t.Fatal("expected IsAppleTerminal=true")
		}
		if caps.Profile != Profile256 {
			t.Fatalf("expected Apple_Terminal capped at Profile256, got %s", caps.Profile)
		}
		if SupportsTrueColor(env) {
			t.Fatal("SupportsTrueColor must return false on Apple_Terminal")
		}
	})

	t.Run("TrueColor terminals and SupportsTrueColor matrix", func(t *testing.T) {
		for _, tc := range []struct {
			name        string
			env         map[string]string
			wantProfile ColorProfile
			wantTCFn    bool
		}{
			{"colorterm-truecolor", map[string]string{"COLORTERM": "truecolor"}, ProfileTrueColor, true},
			{"colorterm-24bit", map[string]string{"COLORTERM": "24bit"}, ProfileTrueColor, true},
			{"wt-session", map[string]string{"WT_SESSION": "guid-123"}, ProfileTrueColor, false},
			{"ghostty", map[string]string{"TERM_PROGRAM": "ghostty"}, ProfileTrueColor, false},
			{"iterm-unset-colorterm", map[string]string{"TERM_PROGRAM": "iTerm.app"}, ProfileTrueColor, false},
			{"xterm-256color", map[string]string{"TERM": "xterm-256color"}, Profile256, false},
			{"xterm-16", map[string]string{"TERM": "xterm"}, Profile16, false},
		} {
			t.Run(tc.name, func(t *testing.T) {
				env := envMap(tc.env)
				caps := detectCaps(&buf, true, false, env)
				if caps.Profile != tc.wantProfile {
					t.Fatalf("profile = %s, want %s", caps.Profile, tc.wantProfile)
				}
				if got := SupportsTrueColor(env); got != tc.wantTCFn {
					t.Fatalf("SupportsTrueColor = %v, want %v", got, tc.wantTCFn)
				}
			})
		}
	})

	t.Run("COLUMNS fallback and clamping", func(t *testing.T) {
		if w := widthWithEnv(&buf, envMap(map[string]string{"COLUMNS": "120"})); w != 120 {
			t.Fatalf("width = %d, want 120", w)
		}
		if w := widthWithEnv(&buf, envMap(map[string]string{"COLUMNS": "12"})); w != 40 {
			t.Fatalf("width = %d, want clamped 40", w)
		}
		if w := widthWithEnv(&buf, envMap(map[string]string{"COLUMNS": "999"})); w != 240 {
			t.Fatalf("width = %d, want clamped 240", w)
		}
		if w := widthWithEnv(&buf, envMap(map[string]string{"COLUMNS": "notanumber"})); w != 80 {
			t.Fatalf("width = %d, want default 80", w)
		}
	})
}

func TestBrandPaletteAndLightTerminalSafety(t *testing.T) {
	// Verify exact Brand Book v0.3.3 escape codes across profiles.
	checks := []struct {
		profile ColorProfile
		tok     ColorToken
		want    string
	}{
		{ProfileTrueColor, TokenSignal, "\x1b[38;2;16;185;129m"},
		{Profile256, TokenSignal, "\x1b[38;5;36m"},
		{Profile16, TokenSignal, "\x1b[32m"},
		{ProfileTrueColor, TokenZinc, "\x1b[38;2;138;143;152m"},
		{Profile256, TokenZinc, "\x1b[38;5;245m"},
		{Profile16, TokenZinc, "\x1b[90m"},
		{ProfileTrueColor, TokenHairline, "\x1b[38;2;78;82;92m"},
		{Profile256, TokenHairline, "\x1b[38;5;240m"},
		{Profile16, TokenHairline, "\x1b[90m"},
		{ProfileTrueColor, TokenAmber, "\x1b[38;2;217;119;6m"},
		{Profile256, TokenAmber, "\x1b[38;5;172m"},
		{Profile16, TokenAmber, "\x1b[33m"},
		{ProfileTrueColor, TokenRed, "\x1b[38;2;220;38;38m"},
		{Profile256, TokenRed, "\x1b[38;5;160m"},
		{Profile16, TokenRed, "\x1b[31m"},
	}
	for _, tc := range checks {
		if got := FG(tc.profile, tc.tok); got != tc.want {
			t.Fatalf("FG(%s, %d) = %q, want %q", tc.profile, tc.tok, got, tc.want)
		}
	}

	// Primary bold text MUST use default foreground (\x1b[1m), never forced white (#FAFAFA).
	rTC := NewWithCaps(io.Discard, Caps{Profile: ProfileTrueColor, Unicode: true, Width: 80})
	bold := rTC.Bold("Go-Share")
	if bold != "\x1b[1mGo-Share\x1b[0m" {
		t.Fatalf("Bold must use light-terminal-safe default foreground, got %q", bold)
	}
	if strings.Contains(bold, "250;250;250") || strings.Contains(bold, "255;255;255") {
		t.Fatalf("Bold must never force white foreground without dark background: %q", bold)
	}

	// Forbidden hues (Cyan/Blue/Violet) must never appear in any token/profile.
	tokens := []ColorToken{TokenDefault, TokenZinc, TokenHairline, TokenSignal, TokenSignalDeep, TokenAmber, TokenRed}
	for _, p := range []ColorProfile{ProfileNone, Profile16, Profile256, ProfileTrueColor} {
		for _, tok := range tokens {
			s := Style(p, tok, true, "sample")
			if p == ProfileNone && strings.Contains(s, "\x1b") {
				t.Fatalf("ProfileNone emitted ANSI: %q", s)
			}
			if (p == Profile256 || p == Profile16) && strings.Contains(s, ";2;") {
				t.Fatalf("%s emitted 24-bit TrueColor escape: %q", p, s)
			}
			for _, forbidden := range []string{"\x1b[36m", "\x1b[1;36m", "\x1b[34m", "\x1b[35m", "\x1b[96m", "\x1b[94m", "\x1b[95m"} {
				if strings.Contains(s, forbidden) {
					t.Fatalf("forbidden ANSI sequence %q emitted for profile=%s tok=%d", forbidden, p, tok)
				}
			}
		}
	}
}

func TestSanitizeStripANSIAndVisibleWidth(t *testing.T) {
	// CSI, OSC (BEL & ST), 8-bit C1 CSI, C0, DEL, carriage-return spoofing.
	malicious := "\x1b[31mred\x1b[0m \x1b]0;pwned-title\x07 \x1b]8;;https://evil.example\x1b\\link\x1b]8;;\x1b\\ \u009b2Jevil.txt\r[OK] safe\x00\x07\x7f"
	clean := Sanitize(malicious)
	if strings.ContainsAny(clean, "\x1b\x00\x07\x7f\r\n") {
		t.Fatalf("Sanitize left control characters behind: %q", clean)
	}
	if strings.Contains(clean, "pwned-title") || strings.Contains(clean, "evil.example") {
		t.Fatalf("Sanitize did not strip OSC payload: %q", clean)
	}
	if !strings.Contains(clean, "red") || !strings.Contains(clean, "link") || !strings.Contains(clean, "evil.txt [OK] safe") {
		t.Fatalf("unexpected sanitized output: %q", clean)
	}

	styled := "\x1b[1m\x1b[38;2;16;185;129m↗ Go-Share\x1b[0m"
	if got := StripANSI(styled); got != "↗ Go-Share" {
		t.Fatalf("StripANSI = %q, want %q", got, "↗ Go-Share")
	}
	if w := VisibleWidth(styled); w != 10 {
		t.Fatalf("VisibleWidth(%q) = %d, want 10", styled, w)
	}
	if w := VisibleWidth("日本語"); w != 6 {
		t.Fatalf("VisibleWidth(CJK) = %d, want 6", w)
	}
	if got := Truncate("abcdefghij", 6, true); got != "abcde…" {
		t.Fatalf("Truncate unicode = %q, want %q", got, "abcde…")
	}
	if got := Truncate("abcdefghij", 6, false); got != "abc..." {
		t.Fatalf("Truncate ascii = %q, want %q", got, "abc...")
	}
}

func TestComponentsInjectionSafetyAndLayout(t *testing.T) {
	var buf bytes.Buffer
	r := NewWithCaps(&buf, Caps{
		IsTTY:   false,
		Unicode: true,
		Profile: ProfileNone,
		Width:   60,
	})

	payload := "\x1b[31mFAKE\x1b[0m\x1b]0;TITLE\x07\rspoof"

	r.Header("Node "+payload, "Sub "+payload)
	r.KV([]KVRow{
		{Key: "Peer", Value: payload},
		{Key: "State", Value: "online", Tone: TokenSignal, Bold: true},
	})
	r.Table([]string{"NODE", "URL"}, [][]string{
		{payload, "https://192.168.0.105:8443/very/long/path/that/should/truncate/cleanly/on/narrow/panes"},
	})
	r.Card("Card "+payload, []string{"Line " + payload})
	r.Hint("Try " + payload)
	r.WarningBox("SECURITY", payload)
	r.ErrorBox(errors.New("boom "+payload), "fix "+payload)
	r.ErrorWithHint(errors.New("boom2 " + payload + "\nhint: try " + payload))

	out := buf.String()
	if strings.Contains(out, "\x1b") {
		t.Fatalf("ProfileNone components leaked ANSI escape sequence:\n%q", out)
	}
	if strings.Contains(out, "\r") || strings.Contains(out, "\x07") || strings.Contains(out, "TITLE") {
		t.Fatalf("components leaked unsanitized control/OSC payload:\n%q", out)
	}
	// Verify every non-empty line starts with 2 unstyled spaces.
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if line != "" && !strings.HasPrefix(line, "  ") {
			t.Fatalf("expected 2-space left pad on line: %q", line)
		}
	}
}

func TestSideBySideQRAutoStackAndLeftPad(t *testing.T) {
	qrLines := []string{
		"\x1b[38;5;16;48;5;231m██████████\x1b[0m",
		"\x1b[38;5;16;48;5;231m██ ▄▄▄▄ ██\x1b[0m",
		"\x1b[38;5;16;48;5;231m██████████\x1b[0m",
	}
	infoLines := []string{
		"Go-Share Smart Connect",
		"QR URL  https://192.168.0.10:8443",
	}

	t.Run("wide terminal renders side by side", func(t *testing.T) {
		var buf bytes.Buffer
		r := NewWithCaps(&buf, Caps{Profile: Profile256, Unicode: true, Width: 100})
		r.SideBySideQR(qrLines, 10, infoLines, true)
		out := buf.String()
		if !strings.Contains(out, "██   Go-Share Smart Connect") && !strings.Contains(out, "\x1b[0m   Go-Share Smart Connect") {
			t.Fatalf("expected side-by-side QR + info on same line, got:\n%s", out)
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.HasPrefix(line, "\x1b[") {
				t.Fatalf("line must start with 2 unstyled spaces, got: %q", line)
			}
			if line != "" && !strings.HasPrefix(line, "  ") {
				t.Fatalf("expected 2-space left pad, got: %q", line)
			}
		}
	})

	t.Run("narrow terminal auto-stacks vertically", func(t *testing.T) {
		var buf bytes.Buffer
		// qrWidth=30 => threshold is 70; width=60 must stack.
		r := NewWithCaps(&buf, Caps{Profile: Profile256, Unicode: true, Width: 60})
		r.SideBySideQR(qrLines, 30, infoLines, true)
		out := buf.String()
		infoPos := strings.Index(out, "Go-Share Smart Connect")
		qrPos := strings.Index(out, "██████████")
		if infoPos < 0 || qrPos < 0 || infoPos > qrPos {
			t.Fatalf("expected infoLines stacked above qrLines on narrow viewport, got:\n%s", out)
		}
		for _, line := range strings.Split(out, "\n") {
			if strings.Contains(line, "Go-Share Smart Connect") && strings.Contains(line, "██") {
				t.Fatalf("narrow viewport must not place QR and info side-by-side: %q", line)
			}
			if line != "" && !strings.HasPrefix(line, "  ") {
				t.Fatalf("expected 2-space left pad, got: %q", line)
			}
		}
	})

	t.Run("wide terminal (120 cols) renders normal info lines side by side", func(t *testing.T) {
		qr33 := []string{
			"\x1b[38;5;16;48;5;231m" + strings.Repeat("█", 33) + "\x1b[0m",
			"\x1b[38;5;16;48;5;231m" + strings.Repeat("▀", 33) + "\x1b[0m",
		}
		normalInfo := []string{
			"Go-Share LAN Portal",
			"QR URL      https://192.168.0.129:8443",
		}
		var buf bytes.Buffer
		r := NewWithCaps(&buf, Caps{Profile: Profile256, Unicode: true, Width: 120})
		r.SideBySideQR(qr33, 33, normalInfo, true)
		out := buf.String()
		if !strings.Contains(out, "\x1b[0m   Go-Share LAN Portal") {
			t.Fatalf("expected side-by-side QR + info on 120-col terminal, got:\n%s", out)
		}
		if !strings.Contains(out, "\x1b[0m   QR URL      https://192.168.0.129:8443") {
			t.Fatalf("expected second info line alongside QR on 120-col terminal, got:\n%s", out)
		}
	})

	t.Run("long Quick Drop URL auto-stacks on 80-col and 100-col terminals without soft-wrapping QR", func(t *testing.T) {
		const qrW = 37
		qrRow := "\x1b[38;5;16;48;5;231m" + strings.Repeat("█", qrW) + "\x1b[0m"
		longQR := []string{qrRow, qrRow, qrRow}
		quickURL := "http://192.168.0.129:8080/quick?s=0123456789abcdef0123456789abcdef"
		// 2 (leftPad) + 37 (qrW) + 3 (gutter) + 78 (VisibleWidth(infoLine)) = 120 > 80 and > 100
		longInfo := []string{
			"Go-Share Quick Drop (Zero-CA)",
			"QR URL      " + quickURL,
		}

		for _, width := range []int{80, 100} {
			var buf bytes.Buffer
			r := NewWithCaps(&buf, Caps{Profile: Profile256, Unicode: true, Width: width})
			r.SideBySideQR(longQR, qrW, longInfo, true)
			out := buf.String()

			// Full untruncated URL must be preserved.
			if !strings.Contains(out, quickURL) {
				t.Fatalf("width=%d: full URL must be preserved without truncation, got:\n%s", width, out)
			}
			// Info must be stacked above the QR matrix.
			infoPos := strings.Index(out, "Go-Share Quick Drop (Zero-CA)")
			qrPos := strings.Index(out, qrRow)
			if infoPos < 0 || qrPos < 0 || infoPos > qrPos {
				t.Fatalf("width=%d: expected stacked layout above QR (infoPos=%d, qrPos=%d):\n%s", width, infoPos, qrPos, out)
			}
			// Zero QR rows may carry trailing info text or exceed terminal width.
			for _, line := range strings.Split(out, "\n") {
				if strings.Contains(line, strings.Repeat("█", qrW)) {
					if strings.Contains(line, "Go-Share") || strings.Contains(line, "QR URL") || strings.Contains(line, "   ") {
						t.Fatalf("width=%d: QR line must not carry trailing info text: %q", width, line)
					}
					if vis := VisibleWidth(line); vis > width {
						t.Fatalf("width=%d: QR row visible width %d exceeds terminal width: %q", width, vis, line)
					}
				}
			}
		}
	})

	t.Run("sanitizes OSC, CSI, and CR payloads in infoLines while preserving Brand SGR", func(t *testing.T) {
		for _, width := range []int{120, 60} {
			var buf bytes.Buffer
			r := NewWithCaps(&buf, Caps{Profile: Profile256, Unicode: true, Width: width})
			styledInfo := []string{
				r.Bold("Go-Share") + " " + r.SignalBold("[VERIFIED]") + "\x1b]0;pwn\x07",
				r.Muted("Node      ") + "peer\x1b[2J\rFAKE_OVERRIDE",
			}
			r.SideBySideQR(qrLines, 10, styledInfo, true)
			out := buf.String()

			// Dangerous OSC, CSI clear-screen, BEL, and CR must be completely stripped.
			if strings.Contains(out, "\x1b]0;") || strings.Contains(out, "pwn") || strings.Contains(out, "\x07") {
				t.Fatalf("width=%d: SideBySideQR leaked OSC payload: %q", width, out)
			}
			if strings.Contains(out, "\x1b[2J") {
				t.Fatalf("width=%d: SideBySideQR leaked CSI payload: %q", width, out)
			}
			if strings.Contains(out, "\r") {
				t.Fatalf("width=%d: SideBySideQR leaked CR byte: %q", width, out)
			}
			// Legitimate Brand Book SGR styles must remain intact.
			if !strings.Contains(out, "\x1b[1mGo-Share\x1b[0m") {
				t.Fatalf("width=%d: SideBySideQR stripped legitimate Bold SGR: %q", width, out)
			}
			if !strings.Contains(out, "\x1b[1m\x1b[38;5;36m[VERIFIED]\x1b[0m") {
				t.Fatalf("width=%d: SideBySideQR stripped legitimate SignalBold SGR: %q", width, out)
			}
			if !strings.Contains(out, "\x1b[38;5;245mNode      \x1b[0m") {
				t.Fatalf("width=%d: SideBySideQR stripped legitimate Muted SGR: %q", width, out)
			}
		}
	})
}

func TestHumanFormatters(t *testing.T) {
	if got := FormatBytes(0); got != "0 B" {
		t.Fatalf("FormatBytes(0) = %q", got)
	}
	if got := FormatBytes(842); got != "842 B" {
		t.Fatalf("FormatBytes(842) = %q", got)
	}
	if got := FormatBytes(14541); got != "14.2 KiB" {
		t.Fatalf("FormatBytes(14541) = %q", got)
	}
	if got := FormatBytes(40 * 1024 * 1024); got != "40.0 MiB" {
		t.Fatalf("FormatBytes(40MiB) = %q", got)
	}
	if got := FormatBytes(2308544922); got != "2.15 GiB" {
		t.Fatalf("FormatBytes(2.15GiB) = %q", got)
	}

	if got := FormatRate(0); got != "0 B/s" {
		t.Fatalf("FormatRate(0) = %q", got)
	}
	if got := FormatRate(112.4 * 1024 * 1024); got != "112.4 MiB/s" {
		t.Fatalf("FormatRate(112.4MiB/s) = %q", got)
	}

	if got := FormatDuration(140 * time.Millisecond); got != "140ms" {
		t.Fatalf("FormatDuration(140ms) = %q", got)
	}
	if got := FormatDuration(3200 * time.Millisecond); got != "3.2s" {
		t.Fatalf("FormatDuration(3.2s) = %q", got)
	}
	if got := FormatDuration(72 * time.Second); got != "1m 12s" {
		t.Fatalf("FormatDuration(72s) = %q", got)
	}
}

func TestProgressBarNonTTYAndTTY(t *testing.T) {
	t.Run("non-TTY Update/Add/Abort are strict no-ops", func(t *testing.T) {
		var buf bytes.Buffer
		r := NewPlain(&buf)
		pb := NewProgressBar(r, "clip.mov\x1b[31m", 1024)
		pb.Update(256)
		pb.Add(256)
		if buf.Len() != 0 {
			t.Fatalf("non-TTY ProgressBar.Update emitted output: %q", buf.String())
		}
		pb.Finish("  [OK] clip.mov (1024 bytes, SHA-384 verified)")
		got := buf.String()
		if strings.Contains(got, "\r") || strings.Contains(got, "\x1b") {
			t.Fatalf("non-TTY ProgressBar.Finish emitted ANSI/CR: %q", got)
		}
		if got != "  [OK] clip.mov (1024 bytes, SHA-384 verified)\n" {
			t.Fatalf("unexpected non-TTY finish line: %q", got)
		}

		// Abort on non-TTY is also silent.
		buf.Reset()
		pb2 := NewProgressBar(r, "abort.bin", 1024)
		pb2.Update(512)
		pb2.Abort()
		if buf.Len() != 0 {
			t.Fatalf("non-TTY Abort emitted output: %q", buf.String())
		}
	})

	t.Run("TTY renders Signal bar and ProgressReader advances it", func(t *testing.T) {
		var buf bytes.Buffer
		r := NewWithCaps(&buf, Caps{
			IsTTY:   true,
			Unicode: true,
			Profile: ProfileTrueColor,
			Width:   100,
		})
		pb := NewProgressBar(r, "clip.mov\x1b]0;evil\x07", 1000)
		now := time.Now()
		pb.start = now.Add(-2 * time.Second)
		pb.minInterval = 0
		pb.nowFn = func() time.Time { return now }

		pr := NewProgressReader(strings.NewReader(strings.Repeat("a", 500)), pb)
		n, err := io.Copy(io.Discard, pr)
		if err != nil || n != 500 {
			t.Fatalf("ProgressReader copy = (%d, %v)", n, err)
		}
		out := buf.String()
		if !strings.Contains(out, "\r\x1b[2K") {
			t.Fatalf("expected TTY line clear sequence, got %q", out)
		}
		if !strings.Contains(out, "\x1b[38;2;16;185;129m") || !strings.Contains(out, "━") {
			t.Fatalf("expected Signal #10B981 bar fill, got %q", out)
		}
		if !strings.Contains(out, "50%") {
			t.Fatalf("expected 50%% progress, got %q", out)
		}
		if strings.Contains(out, "evil") || strings.Contains(out, "\x07") {
			t.Fatalf("ProgressBar leaked unsanitized OSC payload: %q", out)
		}

		pb.Finish("  " + r.Signal("✓") + " clip.mov")
		if !strings.HasSuffix(buf.String(), "clip.mov\n") {
			t.Fatalf("expected Finish to commit summary line, got %q", buf.String())
		}
	})
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.buf.String()
}

func TestSpinnerNonTTYAndTTYRaceFree(t *testing.T) {
	t.Run("non-TTY Start/Stop emit zero bytes", func(t *testing.T) {
		var buf bytes.Buffer
		r := NewPlain(&buf)
		sp := NewSpinner(r, "Starting Go-Share…")
		sp.Start()
		sp.Update("Still starting…")
		sp.Stop()
		if buf.Len() != 0 {
			t.Fatalf("non-TTY Spinner emitted output: %q", buf.String())
		}
		sp.StopWithMessage("  Ready")
		if buf.String() != "  Ready\n" {
			t.Fatalf("StopWithMessage = %q, want %q", buf.String(), "  Ready\n")
		}
	})

	t.Run("TTY Spinner is race-free and joins goroutine on Stop", func(t *testing.T) {
		var buf syncBuffer
		r := NewWithCaps(&buf, Caps{
			IsTTY:   true,
			Unicode: true,
			Profile: Profile256,
			Width:   80,
		})
		sp := NewSpinner(r, "Booting\x1b[31m\x1b]0;bad\x07")
		sp.interval = 5 * time.Millisecond
		sp.Start()
		time.Sleep(25 * time.Millisecond)
		sp.Update("Almost ready")
		time.Sleep(15 * time.Millisecond)
		sp.Stop()
		// Immediate unsynchronized write after Stop must never race with spinner goroutine.
		sp.Stop() // idempotent

		out := buf.String()
		if !strings.Contains(out, "\r\x1b[2K") {
			t.Fatalf("expected TTY spinner line clear, got %q", out)
		}
		if strings.Contains(out, "\x1b[31m") || strings.Contains(out, "bad") {
			t.Fatalf("Spinner leaked unsanitized escape sequence: %q", out)
		}
		if !strings.HasSuffix(out, "\r\x1b[2K") {
			t.Fatalf("expected Stop() to leave TTY line cleared, got %q", out)
		}
	})
}
