package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"image"
	"image/color"
	"image/png"
	"math"
)

const appIconSVG = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32" fill="none">
  <rect width="32" height="32" rx="8" fill="#09090b"/>
  <path d="M11.5 11.5H20.5V20.5" stroke="#fafafa" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/>
  <path d="M20.5 11.5L11.5 20.5" stroke="#fafafa" stroke-width="2.5" stroke-linecap="round"/>
  <circle cx="11.5" cy="20.5" r="2" fill="#fafafa"/>
</svg>
`

// renderAppIconImage rasterizes the exact Go-Share vector brand mark (32x32 viewBox)
// with 4x4 supersampled SDF anti-aliasing at any square pixel size.
func renderAppIconImage(size int) *image.NRGBA {
	if size < 16 {
		size = 16
	}
	img := image.NewNRGBA(image.Rect(0, 0, size, size))
	const samples = 4
	const totalSamples = samples * samples

	// Palette matching web/public/icon.svg (#09090b fill, subtle #27272a border for dark-mode menus, #fafafa glyph).
	bgR, bgG, bgB := 9.0, 9.0, 11.0
	rimR, rimG, rimB := 39.0, 39.0, 42.0
	fgR, fgG, fgB := 250.0, 250.0, 250.0

	for py := 0; py < size; py++ {
		for px := 0; px < size; px++ {
			var accR, accG, accB, accA float64
			for sy := 0; sy < samples; sy++ {
				vy := (float64(py) + (float64(sy)+0.5)/samples) * 32.0 / float64(size)
				for sx := 0; sx < samples; sx++ {
					vx := (float64(px) + (float64(sx)+0.5)/samples) * 32.0 / float64(size)

					dRect := sdfRoundedBox(vx-16.0, vy-16.0, 16.0, 16.0, 8.0)
					if dRect > 0 {
						continue // transparent outside rounded square
					}

					// Check white foreground glyph (arrow + anchor dot)
					d1 := sdfSegment(vx, vy, 11.5, 11.5, 20.5, 11.5) - 1.25
					d2 := sdfSegment(vx, vy, 20.5, 11.5, 20.5, 20.5) - 1.25
					d3 := sdfSegment(vx, vy, 20.5, 11.5, 11.5, 20.5) - 1.25
					dDot := math.Hypot(vx-11.5, vy-20.5) - 2.0
					dGlyph := math.Min(math.Min(d1, d2), math.Min(d3, dDot))

					if dGlyph <= 0 {
						accR += fgR
						accG += fgG
						accB += fgB
						accA += 255.0
					} else if dRect >= -0.9 {
						// Subtle 0.9px outer rim so the monochrome icon stays crisp on dark context menus.
						accR += rimR
						accG += rimG
						accB += rimB
						accA += 255.0
					} else {
						accR += bgR
						accG += bgG
						accB += bgB
						accA += 255.0
					}
				}
			}
			if accA <= 0 {
				continue
			}
			alpha := accA / totalSamples
			// Un-premultiply RGB from accumulated visible samples for crisp edges.
			visSamples := accA / 255.0
			img.SetNRGBA(px, py, color.NRGBA{
				R: clampU8(accR / visSamples),
				G: clampU8(accG / visSamples),
				B: clampU8(accB / visSamples),
				A: clampU8(alpha),
			})
		}
	}
	return img
}

func sdfRoundedBox(px, py, bx, by, r float64) float64 {
	qx := math.Abs(px) - (bx - r)
	qy := math.Abs(py) - (by - r)
	outside := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	inside := math.Min(math.Max(qx, qy), 0)
	return outside + inside - r
}

func sdfSegment(px, py, ax, ay, bx, by float64) float64 {
	pax, pay := px-ax, py-ay
	bax, bay := bx-ax, by-ay
	denom := bax*bax + bay*bay
	h := 0.0
	if denom > 0 {
		h = (pax*bax + pay*bay) / denom
		if h < 0 {
			h = 0
		} else if h > 1 {
			h = 1
		}
	}
	return math.Hypot(pax-bax*h, pay-bay*h)
}

func clampU8(v float64) uint8 {
	if v <= 0 {
		return 0
	}
	if v >= 255 {
		return 255
	}
	return uint8(math.Round(v))
}

func buildAppIconPNG(size int) ([]byte, error) {
	var buf bytes.Buffer
	if err := png.Encode(&buf, renderAppIconImage(size)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// buildAppIconICO encodes a standard multi-resolution Windows ICO containing crisp PNG frames
// (16, 24, 32, 48, and 256 px) so Windows 10/11 Explorer renders the Go-Share icon cleanly at any DPI.
func buildAppIconICO() ([]byte, error) {
	sizes := []int{16, 24, 32, 48, 256}
	frames := make([][]byte, len(sizes))
	for i, sz := range sizes {
		b, err := buildAppIconPNG(sz)
		if err != nil {
			return nil, fmt.Errorf("encode %dx%d icon frame: %w", sz, sz, err)
		}
		frames[i] = b
	}

	var out bytes.Buffer
	// ICONDIR (6 bytes): reserved=0, type=1 (ICO), count=len(sizes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(sizes)))

	offset := uint32(6 + 16*len(sizes))
	for i, sz := range sizes {
		dim := byte(sz)
		if sz >= 256 {
			dim = 0 // 0 encodes 256 in ICO directory entries
		}
		out.WriteByte(dim)                                                 // Width
		out.WriteByte(dim)                                                 // Height
		out.WriteByte(0)                                                   // ColorCount
		out.WriteByte(0)                                                   // Reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1))             // Planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32))            // BitCount
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(frames[i]))) // BytesInRes
		_ = binary.Write(&out, binary.LittleEndian, offset)                // ImageOffset
		offset += uint32(len(frames[i]))
	}
	for _, f := range frames {
		out.Write(f)
	}
	return out.Bytes(), nil
}
