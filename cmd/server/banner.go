package main

import (
	"fmt"
	"io"
	"strings"

	"go-share/internal/buildinfo"
	"go-share/internal/termui"
)

const bannerCompactThreshold = 62

// brandTileGrid defines the 10x8 Brand Book v0.3.3 rounded relay mark:
//   '.' = transparent terminal background (rounded corners)
//   'B' = Obsidian (#09090B) tile ground
//   'P' = Porcelain (#FAFAFA) ↗ relay arrow
//   'S' = Signal (#10B981) origin dot
var brandTileGrid = [8]string{
	".BBBBBBBB.",
	"BBBPPPPPBB",
	"BBBBBBPPBB",
	"BBBBBPBPBB",
	"BBBBPBBPBB",
	"BBBPBBBPBB",
	"BBSSBBBBBB",
	".BBBBBBBB.",
}

func tileFGCode(ch byte, trueColor bool) string {
	switch ch {
	case 'B':
		if trueColor {
			return "38;2;9;9;11"
		}
		return "38;5;16"
	case 'P':
		if trueColor {
			return "38;2;250;250;250"
		}
		return "38;5;255"
	case 'S':
		if trueColor {
			return "38;2;16;185;129"
		}
		return "38;5;36"
	default:
		return "39"
	}
}

func tileBGCode(ch byte, trueColor bool) string {
	switch ch {
	case 'B':
		if trueColor {
			return "48;2;9;9;11"
		}
		return "48;5;16"
	case 'P':
		if trueColor {
			return "48;2;250;250;250"
		}
		return "48;5;255"
	case 'S':
		if trueColor {
			return "48;2;16;185;129"
		}
		return "48;5;36"
	default:
		return "49"
	}
}

func renderBrandTileRows(trueColor bool) [4]string {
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
			case t == '.' && b == '.':
				emit(reset, ' ')
			case t == b:
				seq := "\x1b[" + tileFGCode(t, trueColor) + ";49m"
				emit(seq, '█')
			case t != '.' && b == '.':
				seq := "\x1b[" + tileFGCode(t, trueColor) + ";49m"
				emit(seq, '▀')
			case t == '.' && b != '.':
				seq := "\x1b[" + tileFGCode(b, trueColor) + ";49m"
				emit(seq, '▄')
			default:
				seq := "\x1b[" + tileFGCode(t, trueColor) + ";" + tileBGCode(b, trueColor) + "m"
				emit(seq, '▀')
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
	return renderBrandBannerForWidth(version, useColor, trueColor, 80)
}

func renderBrandBannerForWidth(version string, useColor, trueColor bool, width int) string {
	ver := strings.TrimSpace(version)
	if ver == "" {
		ver = buildinfo.Version
	}
	if width <= 0 {
		width = 80
	}

	// Compact 2-line fallback for narrow panes (< 62 cols).
	if width < bannerCompactThreshold {
		if !useColor {
			return fmt.Sprintf("\n  -> GO-SHARE  %s\n  Zero-cloud encrypted LAN file mesh\n", ver)
		}
		profile := termui.Profile256
		if trueColor {
			profile = termui.ProfileTrueColor
		}
		mark := termui.Style(profile, termui.TokenSignal, false, "↗")
		title := termui.Style(profile, termui.TokenDefault, true, "GO-SHARE")
		verStyled := termui.Style(profile, termui.TokenZinc, false, ver)
		subStyled := termui.Style(profile, termui.TokenZinc, false, "Zero-cloud encrypted LAN file mesh")
		return fmt.Sprintf("\n  %s %s  %s\n  %s\n", mark, title, verStyled, subStyled)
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

	profile := termui.Profile256
	if trueColor {
		profile = termui.ProfileTrueColor
	}
	const (
		bold  = "\x1b[1m"
		reset = "\x1b[0m"
	)
	zinc := termui.FG(profile, termui.TokenZinc)
	hairline := termui.FG(profile, termui.TokenHairline)

	tile := renderBrandTileRows(trueColor)
	lines := []string{
		fmt.Sprintf("  %s   %s▄▀▀▀ ▄▀▀▄     ▄▀▀▀ █  █ ▄▀▀▄ █▀▀▄ █▀▀▀%s", tile[0], bold, reset),
		fmt.Sprintf("  %s   %s█ ▀█ █  █ %s▀▀▀%s %s▀▀▀█ █▀▀█ █▀▀█ █▄▄▀ █▀▀%s", tile[1], bold, zinc, reset, bold, reset),
		fmt.Sprintf("  %s   %s▀▄▄▀ ▀▄▄▀     ▄▄▄▀ █  █ █  █ █  █ █▄▄▄%s", tile[2], bold, reset),
		fmt.Sprintf("  %s   %s%s%s", tile[3], zinc, subtitle, reset),
		fmt.Sprintf("  %s%s%s", hairline, strings.Repeat("─", 56), reset),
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
	fmt.Fprint(out, renderBrandBannerForWidth(buildinfo.Version, useColor, supportsTrueColor(), termui.Width(out)))
}
