package termui

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// ColorToken names a semantic color from Go-Share Brand Book v0.3.3.
// "Mostly monochrome. Rarely green."
// Cyan, Sky, Blue, Violet, and Indigo are intentionally absent.
type ColorToken uint8

const (
	// TokenDefault uses the terminal's native foreground (light-terminal safe).
	TokenDefault ColorToken = iota
	// TokenZinc (#8A8F98) for labels, timestamps, metadata, hints, and offline states.
	TokenZinc
	// TokenHairline (#4E525C) for rules and subtle structural dividers.
	TokenHairline
	// TokenSignal (#10B981) strictly for verified/encrypted/live-ready states,
	// the brand ↗ accent, and active encrypted transfer progress bars.
	TokenSignal
	// TokenSignalDeep (#059669) for secondary Signal contrast.
	TokenSignalDeep
	// TokenAmber (#D97706) strictly for WARN, degraded states, and security notes.
	TokenAmber
	// TokenRed (#DC2626) strictly for ERR, FAIL, fatal errors, and clone alerts.
	TokenRed
)

const (
	ansiReset = "\x1b[0m"
	ansiBold  = "\x1b[1m"
)

// FG returns the ANSI foreground SGR sequence for tok under profile, or "" when
// profile is ProfileNone or tok is TokenDefault.
func FG(profile ColorProfile, tok ColorToken) string {
	if profile == ProfileNone || tok == TokenDefault {
		return ""
	}
	switch tok {
	case TokenZinc:
		switch profile {
		case ProfileTrueColor:
			return "\x1b[38;2;138;143;152m"
		case Profile256:
			return "\x1b[38;5;245m"
		default:
			return "\x1b[90m"
		}
	case TokenHairline:
		switch profile {
		case ProfileTrueColor:
			return "\x1b[38;2;78;82;92m"
		case Profile256:
			return "\x1b[38;5;240m"
		default:
			return "\x1b[90m"
		}
	case TokenSignal:
		switch profile {
		case ProfileTrueColor:
			return "\x1b[38;2;16;185;129m"
		case Profile256:
			return "\x1b[38;5;36m"
		default:
			return "\x1b[32m"
		}
	case TokenSignalDeep:
		switch profile {
		case ProfileTrueColor:
			return "\x1b[38;2;5;150;105m"
		case Profile256:
			return "\x1b[38;5;29m"
		default:
			return "\x1b[32m"
		}
	case TokenAmber:
		switch profile {
		case ProfileTrueColor:
			return "\x1b[38;2;217;119;6m"
		case Profile256:
			return "\x1b[38;5;172m"
		default:
			return "\x1b[33m"
		}
	case TokenRed:
		switch profile {
		case ProfileTrueColor:
			return "\x1b[38;2;220;38;38m"
		case Profile256:
			return "\x1b[38;5;160m"
		default:
			return "\x1b[31m"
		}
	default:
		return ""
	}
}

// Style wraps s in Brand Book v0.3.3 ANSI SGR codes matching profile, tok, and bold.
// Returns s unchanged when profile is ProfileNone, s is empty, or no style is requested.
func Style(profile ColorProfile, tok ColorToken, bold bool, s string) string {
	if profile == ProfileNone || s == "" {
		return s
	}
	fg := FG(profile, tok)
	if fg == "" && !bold {
		return s
	}
	var b strings.Builder
	b.Grow(len(fg) + len(s) + 12)
	if bold {
		b.WriteString(ansiBold)
	}
	if fg != "" {
		b.WriteString(fg)
	}
	b.WriteString(s)
	b.WriteString(ansiReset)
	return b.String()
}

// StripANSI removes ANSI CSI, OSC, and 2-byte ESC escape sequences from s.
func StripANSI(s string) string {
	if !strings.ContainsRune(s, '\x1b') && !strings.ContainsAny(s, "\u009b\u009d") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			i = skipEscapeSeq(s, i)
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		if r == 0x9b { // 8-bit CSI
			i = skipCSIBody(s, i+sz)
			continue
		}
		if r == 0x9d { // 8-bit OSC
			i = skipOSCBody(s, i+sz)
			continue
		}
		b.WriteString(s[i : i+sz])
		i += sz
	}
	return b.String()
}

// Sanitize strips ANSI CSI/OSC/ESC sequences, C0 control characters, DEL (0x7f),
// and C1 control characters (0x80-0x9f) so untrusted peer names, file names,
// URLs, and log fields cannot inject terminal control sequences or spoof lines.
// Whitespace controls (\r, \n, \t) are normalized to a single ASCII space.
func Sanitize(s string) string {
	if s == "" {
		return ""
	}
	stripped := StripANSI(s)
	var b strings.Builder
	b.Grow(len(stripped))
	for _, r := range stripped {
		switch {
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			continue
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// sanitizePreservingSGR removes dangerous terminal control sequences (OSC,
// non-SGR CSI, lone ESC, C0/DEL/C1 controls) while preserving valid SGR color
// sequences (\x1b[...m) emitted by Renderer helpers.
func sanitizePreservingSGR(s string) string {
	if s == "" {
		return ""
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '\x1b' {
			next := skipEscapeSeq(s, i)
			seq := s[i:next]
			if isSafeSGR(seq) {
				b.WriteString(seq)
			}
			i = next
			continue
		}
		r, sz := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == 0x9b:
			i = skipCSIBody(s, i+sz)
			continue
		case r == 0x9d:
			i = skipOSCBody(s, i+sz)
			continue
		case r == '\n' || r == '\r' || r == '\t':
			b.WriteByte(' ')
		case r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f):
			// strip
		default:
			b.WriteRune(r)
		}
		i += sz
	}
	return b.String()
}

func isSafeSGR(seq string) bool {
	if len(seq) < 3 || seq[0] != '\x1b' || seq[1] != '[' || seq[len(seq)-1] != 'm' {
		return false
	}
	for i := 2; i < len(seq)-1; i++ {
		c := seq[i]
		if (c < '0' || c > '9') && c != ';' {
			return false
		}
	}
	return true
}

func skipEscapeSeq(s string, i int) int {
	if i+1 >= len(s) {
		return len(s)
	}
	switch s[i+1] {
	case '[': // CSI: ESC [ params intermediates final
		return skipCSIBody(s, i+2)
	case ']': // OSC: ESC ] ... (BEL | ESC \)
		return skipOSCBody(s, i+2)
	case 'P', 'X', '^', '_': // DCS, SOS, PM, APC terminated by ST (ESC \)
		return skipSTBody(s, i+2)
	default:
		// 2-byte ESC sequence (e.g. ESC M, ESC 7, ESC 8) or charset designation ESC ( B
		if (s[i+1] == '(' || s[i+1] == ')' || s[i+1] == '*' || s[i+1] == '+') && i+2 < len(s) {
			return i + 3
		}
		if s[i+1] >= 0x20 && s[i+1] <= 0x7e {
			return i + 2
		}
		return i + 1
	}
}

func skipCSIBody(s string, j int) int {
	for j < len(s) {
		c := s[j]
		j++
		if c >= 0x40 && c <= 0x7e {
			return j
		}
		if c < 0x20 || c > 0x3f {
			return j
		}
	}
	return j
}

func skipOSCBody(s string, j int) int {
	for j < len(s) {
		if s[j] == '\x07' {
			return j + 1
		}
		if s[j] == '\x1b' && j+1 < len(s) && s[j+1] == '\\' {
			return j + 2
		}
		j++
	}
	return j
}

func skipSTBody(s string, j int) int {
	for j < len(s) {
		if s[j] == '\x1b' && j+1 < len(s) && s[j+1] == '\\' {
			return j + 2
		}
		j++
	}
	return j
}

// VisibleWidth returns the rendered display column width of s, ignoring ANSI
// escape sequences and handling zero-width combining marks and East Asian wide
// runes.
func VisibleWidth(s string) int {
	clean := StripANSI(s)
	width := 0
	for _, r := range clean {
		width += runeDisplayWidth(r)
	}
	return width
}

// Truncate clips s to at most maxWidth visible display columns, appending an
// ellipsis ("…" when useUnicode is true, "..." otherwise) if clipped.
// Input is sanitized before truncation.
func Truncate(s string, maxWidth int, useUnicode bool) string {
	clean := Sanitize(s)
	if maxWidth <= 0 {
		return ""
	}
	if VisibleWidth(clean) <= maxWidth {
		return clean
	}
	ell := "…"
	ellW := 1
	if !useUnicode {
		ell = "..."
		ellW = 3
	}
	if maxWidth <= ellW {
		var b strings.Builder
		w := 0
		for _, r := range clean {
			rw := runeDisplayWidth(r)
			if w+rw > maxWidth {
				break
			}
			b.WriteRune(r)
			w += rw
		}
		return b.String()
	}
	limit := maxWidth - ellW
	var b strings.Builder
	w := 0
	for _, r := range clean {
		rw := runeDisplayWidth(r)
		if w+rw > limit {
			break
		}
		b.WriteRune(r)
		w += rw
	}
	b.WriteString(ell)
	return b.String()
}

func runeDisplayWidth(r rune) int {
	if r < 0x20 || r == 0x7f || (r >= 0x80 && r <= 0x9f) {
		return 0
	}
	if unicode.Is(unicode.Mn, r) || unicode.Is(unicode.Me, r) || unicode.Is(unicode.Cf, r) {
		return 0
	}
	if isWideRune(r) {
		return 2
	}
	return 1
}

// isWideRune covers standard Unicode East Asian Wide and Fullwidth ranges.
func isWideRune(r rune) bool {
	return (r >= 0x1100 && r <= 0x115F) ||
		r == 0x2329 || r == 0x232A ||
		(r >= 0x2E80 && r <= 0x303E) ||
		(r >= 0x3040 && r <= 0xA4CF) ||
		(r >= 0xAC00 && r <= 0xD7A3) ||
		(r >= 0xF900 && r <= 0xFAFF) ||
		(r >= 0xFE10 && r <= 0xFE19) ||
		(r >= 0xFE30 && r <= 0xFE6F) ||
		(r >= 0xFF00 && r <= 0xFF60) ||
		(r >= 0xFFE0 && r <= 0xFFE6) ||
		(r >= 0x1F300 && r <= 0x1FAFF) ||
		(r >= 0x20000 && r <= 0x3FFFD)
}
