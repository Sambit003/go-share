package qr

import (
	"errors"
	"fmt"
	"strings"
)

// Level selects ISO/IEC 18004 error-correction capacity.
type Level int

const (
	Low      Level = iota // ~7% recovery
	Medium                // ~15% recovery
	Quartile              // ~25% recovery
	High                  // ~30% recovery
)

// Matrix represents a square ISO/IEC 18004 QR code symbol.
type Matrix struct {
	Version int
	Level   Level
	Size    int
	Bits    []bool // row-major Size x Size (true = dark module)
}

// At reports whether module (x, y) is dark.
func (m *Matrix) At(x, y int) bool {
	if x < 0 || y < 0 || x >= m.Size || y >= m.Size {
		return false
	}
	return m.Bits[y*m.Size+x]
}

// ISO/IEC 18004 version/level block parameters for Versions 1..10.
type versionSpec struct {
	totalCodewords int
	ecPerBlock     int
	g1Blocks       int
	g1Data         int
	g2Blocks       int
	g2Data         int
}

func (s versionSpec) totalDataCodewords() int {
	return s.g1Blocks*s.g1Data + s.g2Blocks*s.g2Data
}

// versionTable[version][level] (1-indexed version 1..10).
var versionTable = [11][4]versionSpec{
	{}, // unused version 0
	// Version 1 (21x21)
	{
		{26, 7, 1, 19, 0, 0},
		{26, 10, 1, 16, 0, 0},
		{26, 13, 1, 13, 0, 0},
		{26, 17, 1, 9, 0, 0},
	},
	// Version 2 (25x25)
	{
		{44, 10, 1, 34, 0, 0},
		{44, 16, 1, 28, 0, 0},
		{44, 22, 1, 22, 0, 0},
		{44, 28, 1, 16, 0, 0},
	},
	// Version 3 (29x29)
	{
		{70, 15, 1, 55, 0, 0},
		{70, 26, 1, 44, 0, 0},
		{70, 18, 2, 17, 0, 0},
		{70, 22, 2, 13, 0, 0},
	},
	// Version 4 (33x33)
	{
		{100, 20, 1, 80, 0, 0},
		{100, 18, 2, 32, 0, 0},
		{100, 26, 2, 24, 0, 0},
		{100, 16, 4, 9, 0, 0},
	},
	// Version 5 (37x37)
	{
		{134, 26, 1, 108, 0, 0},
		{134, 24, 2, 43, 0, 0},
		{134, 18, 2, 15, 2, 16},
		{134, 22, 2, 11, 2, 12},
	},
	// Version 6 (41x41)
	{
		{172, 18, 2, 68, 0, 0},
		{172, 16, 4, 27, 0, 0},
		{172, 24, 4, 19, 0, 0},
		{172, 28, 4, 15, 0, 0},
	},
	// Version 7 (45x45)
	{
		{196, 20, 2, 78, 0, 0},
		{196, 18, 4, 31, 0, 0},
		{196, 18, 2, 14, 4, 15},
		{196, 26, 4, 13, 1, 14},
	},
	// Version 8 (49x49)
	{
		{242, 24, 2, 97, 0, 0},
		{242, 22, 2, 38, 2, 39},
		{242, 22, 4, 18, 2, 19},
		{242, 26, 4, 14, 2, 15},
	},
	// Version 9 (53x53)
	{
		{292, 30, 2, 116, 0, 0},
		{292, 22, 3, 36, 2, 37},
		{292, 20, 4, 16, 4, 17},
		{292, 24, 4, 12, 4, 13},
	},
	// Version 10 (57x57)
	{
		{346, 18, 2, 68, 2, 69},
		{346, 26, 4, 43, 1, 44},
		{346, 24, 6, 19, 2, 20},
		{346, 28, 6, 15, 2, 16},
	},
}

var alignmentCenters = [11][]int{
	nil,
	nil,          // V1
	{6, 18},      // V2
	{6, 22},      // V3
	{6, 26},      // V4
	{6, 30},      // V5
	{6, 34},      // V6
	{6, 22, 38},  // V7
	{6, 24, 42},  // V8
	{6, 26, 46},  // V9
	{6, 28, 50},  // V10
}

// Precomputed GF(256) exp & log tables for primitive polynomial 0x11D.
var (
	gfExp [512]byte
	gfLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		gfExp[i] = byte(x)
		gfLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11D
		}
	}
	for i := 255; i < 512; i++ {
		gfExp[i] = gfExp[i-255]
	}
}

func gfMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return gfExp[int(gfLog[a])+int(gfLog[b])]
}

func rsGeneratorPoly(degree int) []byte {
	poly := []byte{1}
	for i := 0; i < degree; i++ {
		next := make([]byte, len(poly)+1)
		factor := gfExp[i]
		for j := range poly {
			next[j] ^= poly[j]
			next[j+1] ^= gfMul(poly[j], factor)
		}
		poly = next
	}
	return poly
}

func rsRemainder(data []byte, ecLen int) []byte {
	gen := rsGeneratorPoly(ecLen)
	rem := make([]byte, ecLen)
	for _, b := range data {
		factor := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if factor != 0 {
			for j := 0; j < ecLen; j++ {
				rem[j] ^= gfMul(gen[j+1], factor)
			}
		}
	}
	return rem
}

// Encode encodes payload in Byte mode into the smallest ISO/IEC 18004 QR Code (V1..V10)
// meeting error-correction level.
func Encode(payload string, level Level) (*Matrix, error) {
	if len(payload) == 0 {
		return nil, errors.New("qr payload must not be empty")
	}
	if level < Low || level > High {
		return nil, fmt.Errorf("invalid QR error correction level %d", level)
	}

	data := []byte(payload)
	version := 0
	for v := 1; v <= 10; v++ {
		spec := versionTable[v][level]
		countBits := 8
		if v >= 10 {
			countBits = 16
		}
		neededBits := 4 + countBits + len(data)*8
		if neededBits <= spec.totalDataCodewords()*8 {
			version = v
			break
		}
	}
	if version == 0 {
		return nil, fmt.Errorf("qr payload length %d bytes exceeds version 10 capacity at level %d", len(data), level)
	}

	spec := versionTable[version][level]
	codewords := buildCodewords(version, spec, data)

	size := 4*version + 17
	base := make([]bool, size*size)
	isFunc := make([]bool, size*size)

	drawFunctionPatterns(version, size, base, isFunc)
	placeDataBits(size, base, isFunc, codewords)

	// Evaluate all 8 ISO/IEC 18004 masks and pick the lowest penalty score.
	bestMask := 0
	bestPenalty := int(^uint(0) >> 1)
	var bestBits []bool

	for mask := 0; mask < 8; mask++ {
		cand := append([]bool(nil), base...)
		applyMask(size, cand, isFunc, mask)
		drawFormatBits(size, cand, level, mask)
		if version >= 7 {
			drawVersionBits(version, size, cand)
		}
		pen := penaltyScore(size, cand)
		if pen < bestPenalty {
			bestPenalty = pen
			bestMask = mask
			bestBits = cand
		}
	}
	_ = bestMask

	return &Matrix{
		Version: version,
		Level:   level,
		Size:    size,
		Bits:    bestBits,
	}, nil
}

func buildCodewords(version int, spec versionSpec, data []byte) []byte {
	totalDataBytes := spec.totalDataCodewords()
	var bits []bool
	appendBits := func(val, n int) {
		for i := n - 1; i >= 0; i-- {
			bits = append(bits, (val>>i)&1 != 0)
		}
	}

	// Byte mode indicator = 0100
	appendBits(0b0100, 4)
	if version >= 10 {
		appendBits(len(data), 16)
	} else {
		appendBits(len(data), 8)
	}
	for _, b := range data {
		appendBits(int(b), 8)
	}

	// Terminator (up to 4 zero bits)
	capBits := totalDataBytes * 8
	term := capBits - len(bits)
	if term > 4 {
		term = 4
	}
	appendBits(0, term)
	// Pad to byte boundary
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}

	// Convert to data bytes and add alternating pad bytes 0xEC, 0x11
	dataBytes := make([]byte, 0, totalDataBytes)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			b <<= 1
			if bits[i+j] {
				b |= 1
			}
		}
		dataBytes = append(dataBytes, b)
	}
	padBytes := [2]byte{0xEC, 0x11}
	for i := 0; len(dataBytes) < totalDataBytes; i++ {
		dataBytes = append(dataBytes, padBytes[i%2])
	}

	// Split into RS blocks and compute EC codewords
	numBlocks := spec.g1Blocks + spec.g2Blocks
	dataBlocks := make([][]byte, numBlocks)
	ecBlocks := make([][]byte, numBlocks)
	off := 0
	for i := 0; i < spec.g1Blocks; i++ {
		blk := dataBytes[off : off+spec.g1Data]
		off += spec.g1Data
		dataBlocks[i] = blk
		ecBlocks[i] = rsRemainder(blk, spec.ecPerBlock)
	}
	for i := 0; i < spec.g2Blocks; i++ {
		idx := spec.g1Blocks + i
		blk := dataBytes[off : off+spec.g2Data]
		off += spec.g2Data
		dataBlocks[idx] = blk
		ecBlocks[idx] = rsRemainder(blk, spec.ecPerBlock)
	}

	// Interleave data codewords, then EC codewords
	out := make([]byte, 0, spec.totalCodewords)
	maxDataLen := spec.g1Data
	if spec.g2Data > maxDataLen {
		maxDataLen = spec.g2Data
	}
	for col := 0; col < maxDataLen; col++ {
		for b := 0; b < numBlocks; b++ {
			if col < len(dataBlocks[b]) {
				out = append(out, dataBlocks[b][col])
			}
		}
	}
	for col := 0; col < spec.ecPerBlock; col++ {
		for b := 0; b < numBlocks; b++ {
			out = append(out, ecBlocks[b][col])
		}
	}
	return out
}

func drawFunctionPatterns(version, size int, bits, isFunc []bool) {
	setFunc := func(x, y int, dark bool) {
		if x < 0 || y < 0 || x >= size || y >= size {
			return
		}
		bits[y*size+x] = dark
		isFunc[y*size+x] = true
	}

	// Timing patterns
	for i := 0; i < size; i++ {
		setFunc(6, i, i%2 == 0)
		setFunc(i, 6, i%2 == 0)
	}

	// Three 7x7 finder patterns + 1-module light separators
	drawFinder := func(cx, cy int) {
		for dy := -4; dy <= 4; dy++ {
			for dx := -4; dx <= 4; dx++ {
				dist := maxInt(absInt(dx), absInt(dy))
				dark := dist != 2 && dist != 4
				setFunc(cx+dx, cy+dy, dark)
			}
		}
	}
	drawFinder(3, 3)
	drawFinder(size-4, 3)
	drawFinder(3, size-4)

	// Alignment patterns (V2..V10)
	centers := alignmentCenters[version]
	for i, cy := range centers {
		for j, cx := range centers {
			// Skip the three corners occupied by finder patterns
			if (i == 0 && j == 0) || (i == 0 && j == len(centers)-1) || (i == len(centers)-1 && j == 0) {
				continue
			}
			for dy := -2; dy <= 2; dy++ {
				for dx := -2; dx <= 2; dx++ {
					dist := maxInt(absInt(dx), absInt(dy))
					setFunc(cx+dx, cy+dy, dist != 1)
				}
			}
		}
	}

	// Reserve format info strips + fixed dark module
	for i := 0; i <= 8; i++ {
		if i != 6 {
			setFunc(8, i, false)
			setFunc(i, 8, false)
		}
	}
	for i := 0; i < 8; i++ {
		setFunc(size-1-i, 8, false)
	}
	for i := 0; i < 7; i++ {
		setFunc(8, size-1-i, false)
	}
	setFunc(8, size-8, true) // Dark module

	// Reserve version info areas for V7..V10
	if version >= 7 {
		for i := 0; i < 6; i++ {
			for j := 0; j < 3; j++ {
				setFunc(size-11+j, i, false)
				setFunc(i, size-11+j, false)
			}
		}
	}
}

func placeDataBits(size int, bits, isFunc []bool, codewords []byte) {
	bitIdx := 0
	totalBits := len(codewords) * 8
	upward := true

	for right := size - 1; right >= 1; right -= 2 {
		if right == 6 {
			right = 5 // Skip vertical timing column
		}
		for step := 0; step < size; step++ {
			y := step
			if upward {
				y = size - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				x := right - dx
				idx := y*size + x
				if isFunc[idx] {
					continue
				}
				var dark bool
				if bitIdx < totalBits {
					dark = (codewords[bitIdx>>3]>>uint(7-(bitIdx&7)))&1 != 0
					bitIdx++
				}
				bits[idx] = dark
			}
		}
		upward = !upward
	}
}

func applyMask(size int, bits, isFunc []bool, mask int) {
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			idx := y*size + x
			if isFunc[idx] {
				continue
			}
			var invert bool
			switch mask {
			case 0:
				invert = (x+y)%2 == 0
			case 1:
				invert = y%2 == 0
			case 2:
				invert = x%3 == 0
			case 3:
				invert = (x+y)%3 == 0
			case 4:
				invert = (y/2+x/3)%2 == 0
			case 5:
				invert = (x*y)%2+(x*y)%3 == 0
			case 6:
				invert = ((x*y)%2+(x*y)%3)%2 == 0
			case 7:
				invert = ((x+y)%2+(x*y)%3)%2 == 0
			}
			if invert {
				bits[idx] = !bits[idx]
			}
		}
	}
}

func drawFormatBits(size int, bits []bool, level Level, mask int) {
	// ISO/IEC 18004 EC level indicators: L=01, M=00, Q=11, H=10
	ecBits := [4]int{0b01, 0b00, 0b11, 0b10}[level]
	data := (ecBits << 3) | mask
	rem := data
	for i := 0; i < 10; i++ {
		rem = (rem << 1) ^ ((rem >> 9) * 0x537)
	}
	fmtBits := ((data << 10) | rem) ^ 0x5412

	// First copy around top-left finder
	for i := 0; i <= 5; i++ {
		bits[i*size+8] = (fmtBits>>i)&1 != 0
	}
	bits[7*size+8] = (fmtBits>>6)&1 != 0
	bits[8*size+8] = (fmtBits>>7)&1 != 0
	bits[8*size+7] = (fmtBits>>8)&1 != 0
	for i := 9; i < 15; i++ {
		bits[8*size+(14-i)] = (fmtBits>>i)&1 != 0
	}

	// Second copy around top-right and bottom-left finders
	for i := 0; i < 8; i++ {
		bits[8*size+(size-1-i)] = (fmtBits>>i)&1 != 0
	}
	for i := 8; i < 15; i++ {
		bits[(size-15+i)*size+8] = (fmtBits>>i)&1 != 0
	}
	bits[(size-8)*size+8] = true
}

func drawVersionBits(version, size int, bits []bool) {
	rem := version
	for i := 0; i < 12; i++ {
		rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
	}
	verBits := (version << 12) | rem
	for i := 0; i < 18; i++ {
		dark := (verBits>>i)&1 != 0
		a := size - 11 + i%3
		b := i / 3
		bits[b*size+a] = dark
		bits[a*size+b] = dark
	}
}

func penaltyScore(size int, bits []bool) int {
	score := 0

	// Rule 1: 5+ consecutive same-color modules in rows and columns
	for y := 0; y < size; y++ {
		runColor := bits[y*size]
		runLen := 1
		for x := 1; x < size; x++ {
			if bits[y*size+x] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					score += 3 + (runLen - 5)
				}
				runColor = bits[y*size+x]
				runLen = 1
			}
		}
		if runLen >= 5 {
			score += 3 + (runLen - 5)
		}
	}
	for x := 0; x < size; x++ {
		runColor := bits[x]
		runLen := 1
		for y := 1; y < size; y++ {
			if bits[y*size+x] == runColor {
				runLen++
			} else {
				if runLen >= 5 {
					score += 3 + (runLen - 5)
				}
				runColor = bits[y*size+x]
				runLen = 1
			}
		}
		if runLen >= 5 {
			score += 3 + (runLen - 5)
		}
	}

	// Rule 2: 2x2 solid blocks
	for y := 0; y < size-1; y++ {
		for x := 0; x < size-1; x++ {
			c := bits[y*size+x]
			if c == bits[y*size+x+1] && c == bits[(y+1)*size+x] && c == bits[(y+1)*size+x+1] {
				score += 3
			}
		}
	}

	// Rule 3: finder-like 1:1:3:1:1 patterns (with 4 light modules on either side)
	matchFinder := func(get func(i int) bool) {
		for i := 0; i <= size-11; i++ {
			// 10111010000 or 00001011101
			if get(i) && !get(i+1) && get(i+2) && get(i+3) && get(i+4) && !get(i+5) && get(i+6) &&
				!get(i+7) && !get(i+8) && !get(i+9) && !get(i+10) {
				score += 40
			}
			if !get(i) && !get(i+1) && !get(i+2) && !get(i+3) && get(i+4) && !get(i+5) && get(i+6) &&
				get(i+7) && get(i+8) && !get(i+9) && get(i+10) {
				score += 40
			}
		}
	}
	for y := 0; y < size; y++ {
		row := y
		matchFinder(func(i int) bool { return bits[row*size+i] })
	}
	for x := 0; x < size; x++ {
		col := x
		matchFinder(func(i int) bool { return bits[i*size+col] })
	}

	// Rule 4: dark/light balance
	darkCount := 0
	for _, b := range bits {
		if b {
			darkCount++
		}
	}
	total := size * size
	k := absInt(darkCount*20 - total*10)
	score += (k / total) * 10
	return score
}

// RenderSVG renders the QR code as a crisp, self-contained SVG document.
func (m *Matrix) RenderSVG(modulePx, quietZone int) string {
	if modulePx <= 0 {
		modulePx = 8
	}
	if quietZone < 0 {
		quietZone = 4
	}
	dim := (m.Size + 2*quietZone) * modulePx
	var sb strings.Builder
	fmt.Fprintf(&sb, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" shape-rendering="crispEdges">`, dim, dim, dim, dim)
	sb.WriteString(`<rect width="100%" height="100%" fill="#ffffff"/>`)
	sb.WriteString(`<path fill="#000000" d="`)
	for y := 0; y < m.Size; y++ {
		for x := 0; x < m.Size; x++ {
			if m.Bits[y*m.Size+x] {
				px := (x + quietZone) * modulePx
				py := (y + quietZone) * modulePx
				fmt.Fprintf(&sb, "M%d,%dh%dv%dh-%dz", px, py, modulePx, modulePx, modulePx)
			}
		}
	}
	sb.WriteString(`"/></svg>`)
	return sb.String()
}

// TerminalStyle selects how a QR code is rendered to a terminal.
type TerminalStyle string

const (
	// TerminalCompact uses Unicode half-blocks with universal 256-color SGR (#000000 on #FFFFFF)
	// and a symmetric bottom half-row quiet zone.
	TerminalCompact TerminalStyle = "compact"
	// TerminalLarge renders each module as a double-width colored cell ("  ") with zero
	// Unicode glyph seam lines on terminals with custom line-height (e.g. macOS Terminal.app).
	TerminalLarge TerminalStyle = "large"
	// TerminalInvert uses Unicode half-blocks with universal 256-color SGR #FFFFFF modules on #000000.
	TerminalInvert TerminalStyle = "invert"
	// TerminalASCII renders plain ASCII ("##" / "  ") with no ANSI escape codes.
	TerminalASCII TerminalStyle = "ascii"
)

// ParseTerminalStyle parses a user-supplied terminal QR style name.
func ParseTerminalStyle(raw string) (TerminalStyle, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "compact", "half", "default":
		return TerminalCompact, nil
	case "large", "full", "wide":
		return TerminalLarge, nil
	case "invert", "inverted", "dark":
		return TerminalInvert, nil
	case "ascii", "plain":
		return TerminalASCII, nil
	default:
		return "", fmt.Errorf("invalid QR style %q (use compact, large, invert, or ascii)", raw)
	}
}

// TerminalOptions configures terminal QR rendering.
type TerminalOptions struct {
	Style     TerminalStyle
	QuietZone int // default 2 when <= 0 (set NegativeQuietZone=-1 not needed; 0 defaults to 2)
}

// RenderTerminalLines renders the QR code into terminal lines and returns both the
// lines (without trailing newlines) and the visible character-cell width of each line.
func (m *Matrix) RenderTerminalLines(opts TerminalOptions) ([]string, int) {
	qz := opts.QuietZone
	if qz <= 0 {
		qz = 2
	}
	style := opts.Style
	if style == "" {
		style = TerminalCompact
	}

	total := m.Size + 2*qz
	isDark := func(x, y int) bool {
		mx, my := x-qz, y-qz
		if mx < 0 || my < 0 || mx >= m.Size || my >= m.Size {
			return false
		}
		return m.Bits[my*m.Size+mx]
	}

	switch style {
	case TerminalASCII:
		lines := make([]string, 0, total)
		for y := 0; y < total; y++ {
			var sb strings.Builder
			sb.Grow(total * 2)
			for x := 0; x < total; x++ {
				if isDark(x, y) {
					sb.WriteString("##")
				} else {
					sb.WriteString("  ")
				}
			}
			lines = append(lines, sb.String())
		}
		return lines, total * 2

	case TerminalLarge:
		// 256-color SGR indices 16 (#000000) and 231 (#FFFFFF) avoid theme palette
		// remapping and render cleanly on terminals without 24-bit TrueColor (such as
		// macOS Terminal.app, which misparses ";2;" sequences).
		const (
			bgDark  = "\x1b[48;5;16m"
			bgLight = "\x1b[48;5;231m"
		)
		lines := make([]string, 0, total)
		for y := 0; y < total; y++ {
			var sb strings.Builder
			prevDark := false
			sb.WriteString(bgLight)
			for x := 0; x < total; x++ {
				d := isDark(x, y)
				if d != prevDark {
					if d {
						sb.WriteString(bgDark)
					} else {
						sb.WriteString(bgLight)
					}
					prevDark = d
				}
				sb.WriteString("  ")
			}
			sb.WriteString("\x1b[0m")
			lines = append(lines, sb.String())
		}
		return lines, total * 2

	default:
		// Half-block 256-color SGR rendering (compact or invert) with symmetric bottom half-row.
		// Indices 16 (#000000) and 231 (#FFFFFF) work reliably across Apple Terminal, iTerm2,
		// Ghostty, Windows Terminal, tmux, screen, and SSH.
		const (
			pairNormal   = "\x1b[38;5;16;48;5;231m"
			pairInvert   = "\x1b[38;5;231;48;5;16m"
			fgDarkDefBG  = "\x1b[38;5;16;49m"
			fgLightDefBG = "\x1b[38;5;231;49m"
		)
		inverted := style == TerminalInvert
		pairSeq := pairNormal
		oddDarkSeq := fgDarkDefBG
		oddLightSeq := fgLightDefBG
		if inverted {
			pairSeq = pairInvert
			oddDarkSeq = fgLightDefBG
			oddLightSeq = fgDarkDefBG
		}

		lines := make([]string, 0, (total+1)/2)
		for y := 0; y < total; y += 2 {
			var sb strings.Builder
			if y+1 < total {
				sb.WriteString(pairSeq)
				for x := 0; x < total; x++ {
					top := isDark(x, y)
					bot := isDark(x, y+1)
					switch {
					case top && bot:
						sb.WriteRune('█')
					case top && !bot:
						sb.WriteRune('▀')
					case !top && bot:
						sb.WriteRune('▄')
					default:
						sb.WriteRune(' ')
					}
				}
			} else {
				// Trailing odd row: draw only the top half-block against default terminal background
				// so the bottom quiet zone matches the top quiet zone pixel-for-pixel.
				lastMode := -1
				for x := 0; x < total; x++ {
					mode := 0
					if isDark(x, y) {
						mode = 1
					}
					if mode != lastMode {
						if mode == 1 {
							sb.WriteString(oddDarkSeq)
						} else {
							sb.WriteString(oddLightSeq)
						}
						lastMode = mode
					}
					sb.WriteRune('▀')
				}
			}
			sb.WriteString("\x1b[0m")
			lines = append(lines, sb.String())
		}
		return lines, total
	}
}

// RenderTerminal renders the QR code with the given terminal options.
func (m *Matrix) RenderTerminal(opts TerminalOptions) string {
	lines, _ := m.RenderTerminalLines(opts)
	return strings.Join(lines, "\n") + "\n"
}

// RenderTerminalANSI renders the QR code using compact 256-color SGR UTF-8 half-block characters
// with a symmetric white quiet zone so phones can scan directly from any terminal theme.
func (m *Matrix) RenderTerminalANSI() string {
	return m.RenderTerminal(TerminalOptions{Style: TerminalCompact, QuietZone: 2})
}

func absInt(v int) int {
	if v < 0 {
		return -v
	}
	return v
}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
