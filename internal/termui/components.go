package termui

import (
	"fmt"
	"io"
	"math"
	"strings"
	"time"
)

// Renderer formats Brand Book v0.3.3 terminal components to an io.Writer
// respecting detected (or explicitly overridden) terminal capabilities.
type Renderer struct {
	Out  io.Writer
	Caps Caps
}

// New constructs a Renderer with automatically detected terminal capabilities.
func New(w io.Writer) *Renderer {
	if w == nil {
		w = io.Discard
	}
	return &Renderer{
		Out:  w,
		Caps: Detect(w),
	}
}

// NewWithOptions constructs a Renderer with optional explicit --no-color disable.
func NewWithOptions(w io.Writer, noColor bool) *Renderer {
	r := New(w)
	if noColor {
		r.Caps.Profile = ProfileNone
	}
	return r
}

// NewWithCaps constructs a Renderer with explicit capabilities (useful in tests
// or when an explicit color profile/width is required).
func NewWithCaps(w io.Writer, caps Caps) *Renderer {
	if w == nil {
		w = io.Discard
	}
	if caps.Width <= 0 {
		caps.Width = defaultWidth
	}
	return &Renderer{
		Out:  w,
		Caps: caps,
	}
}

// NewPlain constructs a deterministic non-ANSI Renderer (ProfileNone, Width=80)
// ideal for scripted output and unit tests.
func NewPlain(w io.Writer) *Renderer {
	if w == nil {
		w = io.Discard
	}
	return &Renderer{
		Out: w,
		Caps: Caps{
			IsTTY:   false,
			Unicode: true,
			Profile: ProfileNone,
			Width:   defaultWidth,
		},
	}
}

// Style primitives (strict no-op when Profile == ProfileNone).

func (r *Renderer) Bold(s string) string {
	return Style(r.Caps.Profile, TokenDefault, true, s)
}

func (r *Renderer) Muted(s string) string {
	return Style(r.Caps.Profile, TokenZinc, false, s)
}

func (r *Renderer) Hairline(s string) string {
	return Style(r.Caps.Profile, TokenHairline, false, s)
}

func (r *Renderer) Signal(s string) string {
	return Style(r.Caps.Profile, TokenSignal, false, s)
}

func (r *Renderer) SignalBold(s string) string {
	return Style(r.Caps.Profile, TokenSignal, true, s)
}

func (r *Renderer) Warn(s string) string {
	return Style(r.Caps.Profile, TokenAmber, false, s)
}

func (r *Renderer) WarnBold(s string) string {
	return Style(r.Caps.Profile, TokenAmber, true, s)
}

func (r *Renderer) Danger(s string) string {
	return Style(r.Caps.Profile, TokenRed, false, s)
}

func (r *Renderer) DangerBold(s string) string {
	return Style(r.Caps.Profile, TokenRed, true, s)
}

// Badges: crisp technical text plates, zero rounded-pill or emoji slop.

func (r *Renderer) BadgeSignal(label string) string {
	return r.SignalBold(Sanitize(label))
}

func (r *Renderer) BadgeMuted(label string) string {
	return r.Muted(Sanitize(label))
}

func (r *Renderer) BadgeWarn(label string) string {
	return r.WarnBold(Sanitize(label))
}

func (r *Renderer) BadgeDanger(label string) string {
	return r.DangerBold(Sanitize(label))
}

// BrandMark renders the Go-Share ↗ directional mark in Signal #10B981
// (falling back to "->" when Unicode is unavailable).
func (r *Renderer) BrandMark() string {
	glyph := "↗"
	if !r.Caps.Unicode {
		glyph = "->"
	}
	return r.Signal(glyph)
}

// Rule returns a horizontal hairline divider of the given visible width.
func (r *Renderer) Rule(width int) string {
	if width <= 0 {
		width = r.Caps.Width - 4
		if width < 20 {
			width = 20
		}
	}
	ch := "─"
	if !r.Caps.Unicode {
		ch = "-"
	}
	return r.Hairline(strings.Repeat(ch, width))
}

// Header renders a standard Brand Book v0.3.3 section header with an optional
// subtitle and hairline divider. All lines start with two unstyled spaces.
func (r *Renderer) Header(section, subtitle string) {
	sec := strings.TrimSpace(Sanitize(section))
	sub := strings.TrimSpace(Sanitize(subtitle))

	sep := " · "
	if !r.Caps.Unicode {
		sep = " - "
	}

	var title strings.Builder
	title.WriteString("  ")
	title.WriteString(r.BrandMark())
	title.WriteByte(' ')
	title.WriteString(r.Bold("Go-Share"))
	if sec != "" {
		title.WriteString(r.Muted(sep))
		title.WriteString(r.Bold(sec))
	}
	fmt.Fprintln(r.Out, title.String())

	if sub != "" {
		fmt.Fprintf(r.Out, "  %s\n", r.Muted(sub))
	}

	ruleW := r.Caps.Width - 4
	if ruleW > 68 {
		ruleW = 68
	}
	if ruleW < 24 {
		ruleW = 24
	}
	fmt.Fprintf(r.Out, "  %s\n", r.Rule(ruleW))
}

// KVRow represents a single aligned key-value row for Renderer.KV.
// Untrusted values are sanitized automatically unless TrustedStyled is set
// (in which case only safe SGR color sequences are preserved and all other
// escapes/control characters are stripped).
type KVRow struct {
	Key           string
	Value         string
	Tone          ColorToken
	Bold          bool
	TrustedStyled bool
}

// KV writes aligned key-value rows with muted keys and primary (or toned) values.
// An empty row (empty Key and empty Value) emits a blank separator line.
func (r *Renderer) KV(rows []KVRow) {
	if len(rows) == 0 {
		return
	}
	maxKeyW := 0
	cleanKeys := make([]string, len(rows))
	for i, row := range rows {
		k := Sanitize(row.Key)
		cleanKeys[i] = k
		if w := VisibleWidth(k); w > maxKeyW {
			maxKeyW = w
		}
	}
	for i, row := range rows {
		k := cleanKeys[i]
		if k == "" && row.Value == "" {
			fmt.Fprintln(r.Out)
			continue
		}
		var val string
		if row.TrustedStyled {
			val = sanitizePreservingSGR(row.Value)
		} else {
			val = Sanitize(row.Value)
			if row.Tone != TokenDefault || row.Bold {
				val = Style(r.Caps.Profile, row.Tone, row.Bold, val)
			}
		}
		pad := maxKeyW - VisibleWidth(k) + 2
		if pad < 2 {
			pad = 2
		}
		fmt.Fprintf(r.Out, "  %s%s%s\n", r.Muted(k), strings.Repeat(" ", pad), val)
	}
}

// Cell represents a styled cell for Renderer.TableStyled.
type Cell struct {
	Text          string
	Tone          ColorToken
	Bold          bool
	TrustedStyled bool
}

// Table renders an auto-sized, width-aware table with sanitized plain cells.
func (r *Renderer) Table(headers []string, rows [][]string) {
	styledRows := make([][]Cell, len(rows))
	for i, row := range rows {
		srow := make([]Cell, len(row))
		for j, v := range row {
			srow[j] = Cell{Text: v}
		}
		styledRows[i] = srow
	}
	r.TableStyled(headers, styledRows)
}

// TableStyled renders an auto-sized, width-aware table supporting per-cell
// semantic tones while sanitizing every header and cell against escape injection.
func (r *Renderer) TableStyled(headers []string, rows [][]Cell) {
	cols := len(headers)
	for _, row := range rows {
		if len(row) > cols {
			cols = len(row)
		}
	}
	if cols == 0 {
		return
	}

	cleanHeaders := make([]string, cols)
	colW := make([]int, cols)
	for c := 0; c < cols; c++ {
		if c < len(headers) {
			cleanHeaders[c] = Sanitize(headers[c])
		}
		colW[c] = VisibleWidth(cleanHeaders[c])
		if colW[c] < 1 {
			colW[c] = 1
		}
	}

	cleanCells := make([][]Cell, len(rows))
	for i, row := range rows {
		crow := make([]Cell, cols)
		for c := 0; c < cols; c++ {
			if c < len(row) {
				cell := row[c]
				if cell.TrustedStyled {
					cell.Text = sanitizePreservingSGR(cell.Text)
				} else {
					cell.Text = Sanitize(cell.Text)
				}
				crow[c] = cell
				if w := VisibleWidth(cell.Text); w > colW[c] {
					colW[c] = w
				}
			}
		}
		cleanCells[i] = crow
	}

	// Fit total width within terminal width (2-space left pad + 2-space column gutters).
	const gutter = 2
	avail := r.Caps.Width - 2 - gutter*(cols-1)
	if avail < cols*4 {
		avail = cols * 4
	}
	totalW := 0
	for _, w := range colW {
		totalW += w
	}
	for totalW > avail {
		widest := -1
		for c, w := range colW {
			if w > 4 && (widest < 0 || w > colW[widest]) {
				widest = c
			}
		}
		if widest < 0 {
			break
		}
		colW[widest]--
		totalW--
	}

	// Render header row.
	var hdrLine strings.Builder
	hdrLine.WriteString("  ")
	for c := 0; c < cols; c++ {
		h := Truncate(cleanHeaders[c], colW[c], r.Caps.Unicode)
		hdrLine.WriteString(r.Muted(h))
		if c < cols-1 {
			pad := colW[c] - VisibleWidth(h) + gutter
			if pad < gutter {
				pad = gutter
			}
			hdrLine.WriteString(strings.Repeat(" ", pad))
		}
	}
	fmt.Fprintln(r.Out, hdrLine.String())

	// Render hairline rule matching exact table width.
	ruleW := totalW + gutter*(cols-1)
	if ruleW < 10 {
		ruleW = 10
	}
	fmt.Fprintf(r.Out, "  %s\n", r.Rule(ruleW))

	// Render data rows.
	for _, row := range cleanCells {
		var line strings.Builder
		line.WriteString("  ")
		for c := 0; c < cols; c++ {
			cell := row[c]
			var rendered string
			var visW int
			if cell.TrustedStyled {
				plain := StripANSI(cell.Text)
				if VisibleWidth(plain) > colW[c] {
					rendered = Truncate(plain, colW[c], r.Caps.Unicode)
					visW = VisibleWidth(rendered)
				} else {
					rendered = cell.Text
					visW = VisibleWidth(plain)
				}
			} else {
				clipped := Truncate(cell.Text, colW[c], r.Caps.Unicode)
				visW = VisibleWidth(clipped)
				if cell.Tone != TokenDefault || cell.Bold {
					rendered = Style(r.Caps.Profile, cell.Tone, cell.Bold, clipped)
				} else {
					rendered = clipped
				}
			}
			line.WriteString(rendered)
			if c < cols-1 {
				pad := colW[c] - visW + gutter
				if pad < gutter {
					pad = gutter
				}
				line.WriteString(strings.Repeat(" ", pad))
			}
		}
		fmt.Fprintln(r.Out, line.String())
	}
}

// Card renders a hairline-framed card with a bold title and sanitized body lines.
// Always preserves two unstyled spaces at column 0 and avoids right-side walls
// so terminal URLs and paths copy-paste cleanly.
func (r *Renderer) Card(title string, bodyLines []string) {
	cleanTitle := Sanitize(title)
	maxW := VisibleWidth(cleanTitle)
	cleanBody := make([]string, len(bodyLines))
	for i, l := range bodyLines {
		cl := Sanitize(l)
		cleanBody[i] = cl
		if w := VisibleWidth(cl); w > maxW {
			maxW = w
		}
	}
	ruleW := maxW
	if ruleW < 28 {
		ruleW = 28
	}
	if maxAllowed := r.Caps.Width - 4; ruleW > maxAllowed && maxAllowed >= 20 {
		ruleW = maxAllowed
	}

	if cleanTitle != "" {
		fmt.Fprintf(r.Out, "  %s\n", r.Bold(cleanTitle))
	}
	fmt.Fprintf(r.Out, "  %s\n", r.Rule(ruleW))
	for _, l := range cleanBody {
		if l == "" {
			fmt.Fprintln(r.Out)
		} else {
			fmt.Fprintf(r.Out, "  %s\n", l)
		}
	}
	fmt.Fprintf(r.Out, "  %s\n", r.Rule(ruleW))
}

// Box returns compact hairline-bordered box lines (ideal for high-contrast PIN
// or verification plates inside SideBySideQR). Safe SGR styles in lines are
// preserved while dangerous control sequences are stripped.
func (r *Renderer) Box(lines []string) []string {
	if len(lines) == 0 {
		return nil
	}
	clean := make([]string, len(lines))
	innerW := 0
	for i, l := range lines {
		cl := sanitizePreservingSGR(l)
		clean[i] = cl
		if w := VisibleWidth(cl); w > innerW {
			innerW = w
		}
	}
	innerW += 2 // 1 space padding left & right

	tl, tr, bl, br, h, v := "┌", "┐", "└", "┘", "─", "│"
	if !r.Caps.Unicode {
		tl, tr, bl, br, h, v = "+", "+", "+", "+", "-", "|"
	}
	top := r.Hairline(tl + strings.Repeat(h, innerW) + tr)
	bot := r.Hairline(bl + strings.Repeat(h, innerW) + br)
	vBar := r.Hairline(v)

	out := make([]string, 0, len(clean)+2)
	out = append(out, top)
	for _, l := range clean {
		pad := innerW - 2 - VisibleWidth(l)
		if pad < 0 {
			pad = 0
		}
		out = append(out, vBar+" "+l+strings.Repeat(" ", pad)+" "+vBar)
	}
	out = append(out, bot)
	return out
}

// Hint writes an actionable muted remediation hint line.
func (r *Renderer) Hint(msg string) {
	clean := strings.TrimSpace(Sanitize(msg))
	if clean == "" {
		return
	}
	fmt.Fprintf(r.Out, "  %s\n", r.Muted("hint: "+clean))
}

// WarningBox writes a Brand Book v0.3.3 Amber callout line.
func (r *Renderer) WarningBox(label, msg string) {
	lbl := strings.TrimSpace(Sanitize(label))
	if lbl == "" {
		lbl = "warning"
	}
	body := strings.TrimSpace(Sanitize(msg))
	if body == "" {
		fmt.Fprintf(r.Out, "  %s\n", r.WarnBold("! "+lbl))
		return
	}
	fmt.Fprintf(r.Out, "  %s %s\n", r.WarnBold("! "+lbl+":"), body)
}

// ErrorBox writes a Brand Book v0.3.3 Red error line with an optional Zinc hint.
func (r *Renderer) ErrorBox(err error, hint string) {
	if err == nil {
		return
	}
	cleanErr := strings.TrimSpace(Sanitize(err.Error()))
	fmt.Fprintf(r.Out, "  %s %s\n", r.DangerBold("error:"), cleanErr)
	if h := strings.TrimSpace(Sanitize(hint)); h != "" {
		r.Hint(h)
	}
}

// ErrorWithHint splits an error containing an inline "hint:" suffix, translates
// known technical OS/TLS/HTTP errors into calm plain English via TranslateError,
// or prints the raw error via ErrorBox.
func (r *Renderer) ErrorWithHint(err error) {
	if err == nil {
		return
	}
	msg := err.Error()
	if idx := strings.Index(strings.ToLower(msg), "\nhint:"); idx >= 0 {
		mainMsg := strings.TrimSpace(Sanitize(msg[:idx]))
		hintMsg := strings.TrimSpace(msg[idx+len("\nhint:"):])
		fmt.Fprintf(r.Out, "  %s %s\n", r.DangerBold("error:"), mainMsg)
		r.Hint(hintMsg)
		return
	}
	if fe, ok := TranslateError(err); ok {
		fmt.Fprintf(r.Out, "  %s %s\n", r.DangerBold("error:"), strings.TrimSpace(Sanitize(fe.Summary)))
		if h := strings.TrimSpace(Sanitize(fe.Hint)); h != "" {
			fmt.Fprintf(r.Out, "  %s %s\n", r.Bold("What to do:"), h)
		}
		if d := strings.TrimSpace(Sanitize(fe.Detail)); d != "" {
			fmt.Fprintf(r.Out, "  %s\n", r.Muted("detail: "+d))
		}
		return
	}
	r.ErrorBox(err, "")
}

// SideBySideQR renders a terminal QR matrix alongside infoLines when
// allowSideBySide is true and the terminal is wide enough for both the QR and
// the widest sanitized info line (Width >= max(qrWidth+40, 2+qrWidth+3+maxInfoW)),
// automatically stacking infoLines above qrLines on narrower viewports so the
// QR never soft-wraps or corrupts while keeping full URLs copyable.
// Every info line is sanitized via sanitizePreservingSGR (preserving safe SGR
// brand styling while stripping OSC, non-SGR CSI, and control characters).
// Every non-empty line starts with two unstyled spaces ("  ") to prevent
// column-0 background bleed in terminals such as Windows Terminal.
func (r *Renderer) SideBySideQR(qrLines []string, qrWidth int, infoLines []string, allowSideBySide bool) {
	const (
		leftPad = "  "
		gutter  = "   "
	)

	cleanInfo := make([]string, len(infoLines))
	maxInfoW := 0
	for i, line := range infoLines {
		cl := sanitizePreservingSGR(line)
		cleanInfo[i] = cl
		if w := VisibleWidth(cl); w > maxInfoW {
			maxInfoW = w
		}
	}

	minSideBySide := qrWidth + 40
	if need := len(leftPad) + qrWidth + len(gutter) + maxInfoW; need > minSideBySide {
		minSideBySide = need
	}
	sideBySide := allowSideBySide && qrWidth > 0 && r.Caps.Width >= minSideBySide

	if !sideBySide {
		fmt.Fprintln(r.Out)
		for _, line := range cleanInfo {
			if line == "" {
				fmt.Fprintln(r.Out)
			} else {
				fmt.Fprintf(r.Out, "%s%s\n", leftPad, line)
			}
		}
		fmt.Fprintln(r.Out)
		for _, ql := range qrLines {
			fmt.Fprintf(r.Out, "%s%s\n", leftPad, ql)
		}
		fmt.Fprintln(r.Out)
		return
	}

	fmt.Fprintln(r.Out)
	totalRows := len(qrLines)
	if len(cleanInfo) > totalRows {
		totalRows = len(cleanInfo)
	}
	infoOffset := 0
	if len(qrLines) > len(cleanInfo) {
		infoOffset = (len(qrLines) - len(cleanInfo)) / 2
	}
	blankLeft := strings.Repeat(" ", qrWidth)

	for row := 0; row < totalRows; row++ {
		left := blankLeft
		if row < len(qrLines) {
			left = qrLines[row]
		}
		infoIdx := row - infoOffset
		if infoIdx >= 0 && infoIdx < len(cleanInfo) && cleanInfo[infoIdx] != "" {
			fmt.Fprintf(r.Out, "%s%s%s%s\n", leftPad, left, gutter, cleanInfo[infoIdx])
		} else if row < len(qrLines) {
			fmt.Fprintf(r.Out, "%s%s\n", leftPad, left)
		} else {
			fmt.Fprintln(r.Out)
		}
	}
	fmt.Fprintln(r.Out)
}

// FormatBytes formats a byte count into IEC human-readable units
// (e.g. "0 B", "842 B", "14.2 KiB", "40.0 MiB", "2.15 GiB").
func FormatBytes(n int64) string {
	neg := n < 0
	var v uint64
	if neg {
		v = uint64(-(n + 1)) + 1
	} else {
		v = uint64(n)
	}
	prefix := ""
	if neg {
		prefix = "-"
	}
	const (
		kib = 1024
		mib = 1024 * kib
		gib = 1024 * mib
		tib = 1024 * gib
	)
	switch {
	case v < kib:
		return fmt.Sprintf("%s%d B", prefix, v)
	case v < mib:
		return fmt.Sprintf("%s%.1f KiB", prefix, float64(v)/float64(kib))
	case v < gib:
		return fmt.Sprintf("%s%.1f MiB", prefix, float64(v)/float64(mib))
	case v < tib:
		g := float64(v) / float64(gib)
		if g < 10 {
			return fmt.Sprintf("%s%.2f GiB", prefix, g)
		}
		return fmt.Sprintf("%s%.1f GiB", prefix, g)
	default:
		t := float64(v) / float64(tib)
		if t < 10 {
			return fmt.Sprintf("%s%.2f TiB", prefix, t)
		}
		return fmt.Sprintf("%s%.1f TiB", prefix, t)
	}
}

// FormatRate formats a byte-per-second throughput rate (e.g. "112.4 MiB/s").
func FormatRate(bytesPerSec float64) string {
	if bytesPerSec <= 0 || math.IsNaN(bytesPerSec) || math.IsInf(bytesPerSec, 0) {
		return "0 B/s"
	}
	const (
		kib = 1024.0
		mib = 1024.0 * kib
		gib = 1024.0 * mib
	)
	switch {
	case bytesPerSec < kib:
		return fmt.Sprintf("%.0f B/s", bytesPerSec)
	case bytesPerSec < mib:
		return fmt.Sprintf("%.1f KiB/s", bytesPerSec/kib)
	case bytesPerSec < gib:
		return fmt.Sprintf("%.1f MiB/s", bytesPerSec/mib)
	default:
		return fmt.Sprintf("%.2f GiB/s", bytesPerSec/gib)
	}
}

// FormatDuration formats a duration into a compact human-readable string
// (e.g. "140ms", "3.2s", "1m 12s").
func FormatDuration(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	if d < time.Hour {
		mins := int(d / time.Minute)
		secs := int((d % time.Minute) / time.Second)
		if secs == 0 {
			return fmt.Sprintf("%dm", mins)
		}
		return fmt.Sprintf("%dm %ds", mins, secs)
	}
	hours := int(d / time.Hour)
	mins := int((d % time.Hour) / time.Minute)
	if mins == 0 {
		return fmt.Sprintf("%dh", hours)
	}
	return fmt.Sprintf("%dh %dm", hours, mins)
}
