package termui

import (
	"io"
	"os"
	"strconv"
	"strings"
)

// ColorProfile represents the maximum ANSI color capability safely supported
// by a terminal output sink.
type ColorProfile uint8

const (
	// ProfileNone emits zero ANSI escape sequences (pipes, redirected files,
	// NO_COLOR, TERM=dumb, or explicit --no-color).
	ProfileNone ColorProfile = iota
	// Profile16 uses standard 16-color SGR codes (30-37, 90-97).
	Profile16
	// Profile256 uses 256-color SGR codes (38;5;N / 48;5;N). This is the strict
	// upper bound on macOS Terminal.app (TERM_PROGRAM=Apple_Terminal).
	Profile256
	// ProfileTrueColor uses 24-bit RGB SGR codes (38;2;R;G;B) on modern
	// terminals (Ghostty, iTerm2, Kitty, WezTerm, VS Code, Windows Terminal).
	ProfileTrueColor
)

// String returns a human-readable profile name.
func (p ColorProfile) String() string {
	switch p {
	case ProfileNone:
		return "none"
	case Profile16:
		return "16"
	case Profile256:
		return "256"
	case ProfileTrueColor:
		return "truecolor"
	default:
		return "unknown"
	}
}

// Caps describes the detected terminal capabilities for an output writer.
type Caps struct {
	IsTTY           bool
	IsAppleTerminal bool
	Unicode         bool // false when TERM=dumb
	Profile         ColorProfile
	Width           int // clamped to [40, 240], default 80
}

const (
	defaultWidth = 80
	minWidth     = 40
	maxWidth     = 240
)

// Detect inspects w (typically *os.File) and the process environment to
// determine safe terminal rendering capabilities.
func Detect(w io.Writer) Caps {
	return DetectWithEnv(w, os.Getenv)
}

// DetectWithEnv inspects w using the supplied environment lookup function.
// Useful for deterministic unit tests.
func DetectWithEnv(w io.Writer, getenv func(string) string) Caps {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}
	isTTY := IsTTY(w)
	vtEnabled := false
	if isTTY && isWindowsPlatform {
		if f, ok := w.(*os.File); ok {
			vtEnabled = enableWindowsVT(f)
		}
	}
	return detectCaps(w, isTTY, vtEnabled, getenv)
}

func detectCaps(w io.Writer, isTTY bool, vtEnabled bool, getenv func(string) string) Caps {
	if getenv == nil {
		getenv = func(string) string { return "" }
	}

	term := strings.TrimSpace(getenv("TERM"))
	isDumb := strings.EqualFold(term, "dumb")
	apple := IsAppleTerminal(getenv)

	caps := Caps{
		IsTTY:           isTTY,
		IsAppleTerminal: apple,
		Unicode:         !isDumb,
		Profile:         ProfileNone,
		Width:           widthWithEnv(w, getenv),
	}

	// 1. NO_COLOR (https://no-color.org/) disables ANSI color unconditionally.
	if getenv("NO_COLOR") != "" {
		return caps
	}
	// 2. TERM=dumb disables both ANSI color and Unicode glyphs.
	if isDumb {
		return caps
	}

	// 3. Explicit color forcing (FORCE_COLOR / CLICOLOR_FORCE != "" && != "0").
	force := strings.TrimSpace(getenv("FORCE_COLOR"))
	if force == "" {
		force = strings.TrimSpace(getenv("CLICOLOR_FORCE"))
	}
	forced := force != "" && force != "0"

	if !isTTY && !forced {
		return caps
	}
	// On legacy Windows consoles without VT processing (and without WT_SESSION or force),
	// keep ProfileNone so raw escape bytes are never printed literally.
	if isTTY && isWindowsPlatform && !vtEnabled && !forced && strings.TrimSpace(getenv("WT_SESSION")) == "" {
		return caps
	}

	// 4. Determine maximum safe color profile.
	// macOS Terminal.app misparses 24-bit TrueColor (;2;) escapes; strictly cap at Profile256.
	if apple {
		caps.Profile = Profile256
		return caps
	}

	if SupportsTrueColor(getenv) || isTrueColorTerminal(getenv) {
		caps.Profile = ProfileTrueColor
		return caps
	}

	if strings.Contains(strings.ToLower(term), "256color") ||
		strings.TrimSpace(getenv("TERM_PROGRAM")) != "" ||
		vtEnabled {
		caps.Profile = Profile256
		return caps
	}

	caps.Profile = Profile16
	return caps
}

// IsTTY reports whether w is backed by an interactive character-device terminal.
func IsTTY(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

// IsAppleTerminal reports whether TERM_PROGRAM indicates macOS Terminal.app.
func IsAppleTerminal(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	return strings.EqualFold(strings.TrimSpace(getenv("TERM_PROGRAM")), "Apple_Terminal")
}

// SupportsTrueColor reports whether COLORTERM explicitly advertises 24-bit
// TrueColor support and the terminal is not macOS Terminal.app.
func SupportsTrueColor(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	if IsAppleTerminal(getenv) {
		return false
	}
	ct := strings.ToLower(strings.TrimSpace(getenv("COLORTERM")))
	return ct == "truecolor" || ct == "24bit"
}

func isTrueColorTerminal(getenv func(string) string) bool {
	if IsAppleTerminal(getenv) {
		return false
	}
	if strings.TrimSpace(getenv("WT_SESSION")) != "" {
		return true
	}
	switch strings.ToLower(strings.TrimSpace(getenv("TERM_PROGRAM"))) {
	case "iterm.app", "wezterm", "vscode", "ghostty", "hyper":
		return true
	default:
		return false
	}
}

// Width returns the terminal column width for w, falling back to $COLUMNS and
// finally 80. The returned width is clamped to [40, 240].
func Width(w io.Writer) int {
	return widthWithEnv(w, os.Getenv)
}

func widthWithEnv(w io.Writer, getenv func(string) string) int {
	if cols, ok := queryTerminalWidth(w); ok && cols > 0 {
		return clampWidth(cols)
	}
	if getenv != nil {
		if raw := strings.TrimSpace(getenv("COLUMNS")); raw != "" {
			if cols, err := strconv.Atoi(raw); err == nil && cols > 0 {
				return clampWidth(cols)
			}
		}
	}
	return defaultWidth
}

func clampWidth(cols int) int {
	if cols < minWidth {
		return minWidth
	}
	if cols > maxWidth {
		return maxWidth
	}
	return cols
}
