package main

import (
	"fmt"
	"io"
	"strings"

	"go-share/internal/buildinfo"
)

// brandTileGrid defines the 10x8 rounded monochrome relay mark matching
// web/src/components/brand-logo.tsx:
//   '.' = transparent terminal background (rounded corners)
//   '1' = pure #FFFFFF white badge tile
//   '0' = pure #000000 black ↗ relay cutout
var brandTileGrid = [8]string{
	".11111111.",
	"1110000011",
	"1111110011",
	"1111101011",
	"1111011011",
	"1110111011",
	"1100111111",
	".11111111.",
}

func renderBrandTileRows(trueColor bool) [4]string {
	var (
		whiteFGDefBG = "\x1b[38;5;231;49m"
		whiteFGBlkBG = "\x1b[38;5;231;48;5;16m"
		blkBG        = "\x1b[48;5;16m"
	)
	if trueColor {
		whiteFGDefBG = "\x1b[38;2;255;255;255;49m"
		whiteFGBlkBG = "\x1b[38;2;255;255;255;48;2;0;0;0m"
		blkBG = "\x1b[48;2;0;0;0m"
	}
	const reset = "\x1b[0m"

	var rows [4]string
	for pair := 0; pair < 4; pair++ {
		topRow := brandTileGrid[pair*2]
		botRow := brandTileGrid[pair*2+1]
		var sb strings.Builder
		lastSeq := ""
		emit := func(seq string, r rune) {
			if seq != lastSeq {
				sb.WriteString(seq)
				lastSeq = seq
			}
			sb.WriteRune(r)
		}
		for x := 0; x < len(topRow); x++ {
			t, b := topRow[x], botRow[x]
			switch {
			case t == '1' && b == '1':
				emit(whiteFGDefBG, '█')
			case t == '1' && b == '.':
				emit(whiteFGDefBG, '▀')
			case t == '.' && b == '1':
				emit(whiteFGDefBG, '▄')
			case t == '1' && b == '0':
				emit(whiteFGBlkBG, '▀')
			case t == '0' && b == '1':
				emit(whiteFGBlkBG, '▄')
			case t == '0' && b == '0':
				emit(blkBG, ' ')
			default:
				emit(reset, ' ')
			}
		}
		sb.WriteString(reset)
		rows[pair] = sb.String()
	}
	return rows
}

// renderBrandBanner formats the Go-Share terminal logo and wordmark.
// Every line is prefixed with two unstyled spaces so column 0 always keeps the
// terminal's default background (preventing viewport-padding bleed).
func renderBrandBanner(version string, useColor bool) string {
	return renderBrandBannerWithPalette(version, useColor, supportsTrueColor())
}

func renderBrandBannerWithPalette(version string, useColor, trueColor bool) string {
	ver := strings.TrimSpace(version)
	if ver == "" {
		ver = buildinfo.Version
	}
	subtitle := "Zero-cloud encrypted LAN file mesh · " + ver

	if !useColor {
		lines := []string{
			"  .------.   ___   ___        ___  _  _   __   ___  ___",
			"  |  --> |  / __| / _ \\  ___ / __|| || | /  \\ | _ \\| __|",
			"  | /  | | | (_ || (_) ||___|\\__ \\| __ || /\\ ||   /| _|",
			"  '------'  \\___| \\___/      |___/|_||_||_||_||_|_\\|___|",
			"             Zero-cloud encrypted LAN file mesh - " + ver,
		}
		return "\n" + strings.Join(lines, "\n") + "\n"
	}

	var (
		bright = "\x1b[1;38;5;231m"
		dash   = "\x1b[38;5;103m"
		muted  = "\x1b[38;5;146m"
	)
	if trueColor {
		bright = "\x1b[1;38;2;255;255;255m"
		dash = "\x1b[38;2;122;130;150m"
		muted = "\x1b[38;2;148;163;184m"
	}
	const reset = "\x1b[0m"

	tile := renderBrandTileRows(trueColor)
	lines := []string{
		fmt.Sprintf("  %s   %s▄▀▀▀ ▄▀▀▄     ▄▀▀▀ █  █ ▄▀▀▄ █▀▀▄ █▀▀▀%s", tile[0], bright, reset),
		fmt.Sprintf("  %s   %s█ ▀█ █  █ %s▀▀▀%s %s▀▀▀█ █▀▀█ █▀▀█ █▄▄▀ █▀▀%s", tile[1], bright, dash, reset, bright, reset),
		fmt.Sprintf("  %s   %s▀▄▄▀ ▀▄▄▀     ▄▄▄▀ █  █ █  █ █  █ █▄▄▄%s", tile[2], bright, reset),
		fmt.Sprintf("  %s   %s%s%s", tile[3], muted, subtitle, reset),
	}
	return "\n" + strings.Join(lines, "\n") + "\n"
}

// printBrandBanner prints the Go-Share terminal banner when writing to an
// interactive TTY and banner output is not suppressed.
func printBrandBanner(out io.Writer, noBanner, noColor bool) {
	if out == nil || noBanner || !isInteractiveTTY(out) {
		return
	}
	useColor := !noColor && shouldUseColor(out)
	fmt.Fprint(out, renderBrandBanner(buildinfo.Version, useColor))
}
