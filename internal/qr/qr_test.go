package qr

import (
	"strings"
	"testing"
)

func TestEncodeAndRenderFormats(t *testing.T) {
	payloads := []struct {
		name    string
		payload string
		level   Level
		minVer  int
	}{
		{"short-lan-url", "https://goshare.local:8443", Low, 1},
		{"share-link-url", "https://192.168.1.42:8443/s/abcdefghijklmnopqrstuvwxyz0123456789ABCDEF", Medium, 3},
		{"long-url-v7+", "https://goshare.local:8443/s/" + strings.Repeat("a1b2c3d4", 16), Medium, 7},
	}

	for _, tc := range payloads {
		t.Run(tc.name, func(t *testing.T) {
			m, err := Encode(tc.payload, tc.level)
			if err != nil {
				t.Fatalf("Encode(%q): %v", tc.payload, err)
			}
			if m.Version < tc.minVer {
				t.Fatalf("expected version >= %d, got %d", tc.minVer, m.Version)
			}
			wantSize := 4*m.Version + 17
			if m.Size != wantSize || len(m.Bits) != wantSize*wantSize {
				t.Fatalf("unexpected matrix size %d (bits=%d) for version %d", m.Size, len(m.Bits), m.Version)
			}

			// Verify all three 7x7 finder corners have dark outer rings and 3x3 dark centers
			corners := [][2]int{{0, 0}, {m.Size - 7, 0}, {0, m.Size - 7}}
			for _, c := range corners {
				ox, oy := c[0], c[1]
				if !m.At(ox, oy) || !m.At(ox+6, oy+6) || !m.At(ox+3, oy+3) || m.At(ox+1, oy+1) {
					t.Fatalf("finder pattern corrupted at (%d,%d)", ox, oy)
				}
			}

			// Verify dark module at (8, size-8)
			if !m.At(8, m.Size-8) {
				t.Fatal("missing fixed dark module at (8, size-8)")
			}

			// Verify deterministic encoding
			m2, err := Encode(tc.payload, tc.level)
			if err != nil {
				t.Fatalf("second Encode: %v", err)
			}
			for i := range m.Bits {
				if m.Bits[i] != m2.Bits[i] {
					t.Fatalf("non-deterministic bit at index %d", i)
				}
			}

			// Verify SVG rendering
			svg := m.RenderSVG(6, 4)
			if !strings.HasPrefix(svg, "<svg ") || !strings.HasSuffix(svg, "</svg>") || !strings.Contains(svg, `<path fill="#000000"`) {
				t.Fatalf("unexpected SVG output: %s", svg[:min(len(svg), 120)])
			}

			// Verify Terminal ANSI half-block rendering
			ansi := m.RenderTerminalANSI()
			if !strings.Contains(ansi, "\x1b[30;107m") || !strings.ContainsAny(ansi, "█▀▄") {
				t.Fatal("unexpected ANSI terminal QR output")
			}
		})
	}
}

func TestEncodeValidationErrors(t *testing.T) {
	if _, err := Encode("", Low); err == nil {
		t.Fatal("expected error for empty payload")
	}
	if _, err := Encode("hello", Level(99)); err == nil {
		t.Fatal("expected error for invalid level")
	}
	if _, err := Encode(strings.Repeat("x", 500), High); err == nil {
		t.Fatal("expected error for oversized payload")
	}
}
