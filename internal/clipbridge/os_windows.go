//go:build windows

package clipbridge

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	_ "image/jpeg"
	"image/png"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"go-share/internal/clipboard"
)

const (
	cfUnicodeText = 13
	cfDIB         = 8
	cfHDrop       = 15
	gmemMoveable  = 0x0002
)

var (
	user32                       = syscall.NewLazyDLL("user32.dll")
	kernel32                     = syscall.NewLazyDLL("kernel32.dll")
	procOpenClipboard            = user32.NewProc("OpenClipboard")
	procCloseClipboard           = user32.NewProc("CloseClipboard")
	procEmptyClipboard           = user32.NewProc("EmptyClipboard")
	procGetClipboardData         = user32.NewProc("GetClipboardData")
	procSetClipboardData         = user32.NewProc("SetClipboardData")
	procIsClipboardFormatAvail   = user32.NewProc("IsClipboardFormatAvailable")
	procGetClipboardSequenceNum  = user32.NewProc("GetClipboardSequenceNumber")
	procRegisterClipboardFormatW = user32.NewProc("RegisterClipboardFormatW")
	procGlobalAlloc              = kernel32.NewProc("GlobalAlloc")
	procGlobalFree               = kernel32.NewProc("GlobalFree")
	procGlobalLock               = kernel32.NewProc("GlobalLock")
	procGlobalUnlock             = kernel32.NewProc("GlobalUnlock")
	procGlobalSize               = kernel32.NewProc("GlobalSize")
	procRtlMoveMemory            = kernel32.NewProc("RtlMoveMemory")
)

type windowsAdapter struct {
	mu            sync.Mutex
	fmtOnce       sync.Once
	fmtExcludeMon uint32
	fmtCanHist    uint32
	fmtCanCloud   uint32
	fmtPNG        uint32
	fmtRTF        uint32
}

// DefaultAdapter returns the native zero-subprocess Windows user32.dll clipboard adapter.
func DefaultAdapter() Adapter {
	return &windowsAdapter{}
}

func (a *windowsAdapter) initFormats() {
	a.fmtOnce.Do(func() {
		a.fmtExcludeMon = registerFormat("ExcludeClipboardContentFromMonitorProcessing")
		a.fmtCanHist = registerFormat("CanIncludeInClipboardHistory")
		a.fmtCanCloud = registerFormat("CanUploadToCloudClipboard")
		a.fmtPNG = registerFormat("PNG")
		a.fmtRTF = registerFormat("Rich Text Format")
	})
}

func registerFormat(name string) uint32 {
	p, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0
	}
	r, _, _ := procRegisterClipboardFormatW.Call(uintptr(unsafe.Pointer(p)))
	return uint32(r)
}

func (a *windowsAdapter) Name() string {
	return "Windows native (user32.dll)"
}

func (a *windowsAdapter) Available() bool {
	return true
}

func (a *windowsAdapter) SafetyStatus() (passwordSafe bool, warning string, reason string) {
	return true, "", ""
}

func (a *windowsAdapter) SequenceNumber() (uint32, bool) {
	r, _, _ := procGetClipboardSequenceNum.Call()
	return uint32(r), true
}

func isFormatAvailable(format uint32) bool {
	if format == 0 {
		return false
	}
	r, _, _ := procIsClipboardFormatAvail.Call(uintptr(format))
	return r != 0
}

func openClipboardWithRetry(ctx context.Context) error {
	for i := 0; i < 6; i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		r, _, _ := procOpenClipboard.Call(0)
		if r != 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(15 * time.Millisecond):
		}
	}
	return errors.New("could not open Windows clipboard (busy)")
}

func readHandleBytes(format uint32, maxBytes int) ([]byte, bool) {
	h, _, _ := procGetClipboardData.Call(uintptr(format))
	if h == 0 {
		return nil, false
	}
	sz, _, _ := procGlobalSize.Call(h)
	if sz == 0 {
		return nil, false
	}
	if maxBytes > 0 && uint64(sz) > uint64(maxBytes) {
		return nil, false
	}
	ptr, _, _ := procGlobalLock.Call(h)
	if ptr == 0 {
		return nil, false
	}
	defer procGlobalUnlock.Call(h)
	cp := make([]byte, int(sz))
	procRtlMoveMemory.Call(uintptr(unsafe.Pointer(&cp[0])), ptr, uintptr(len(cp)))
	return cp, true
}

func isZeroDWORDFormat(format uint32) bool {
	if !isFormatAvailable(format) {
		return false
	}
	raw, ok := readHandleBytes(format, 64)
	if !ok || len(raw) < 4 {
		return false
	}
	return binary.LittleEndian.Uint32(raw[:4]) == 0
}

func (a *windowsAdapter) Read(ctx context.Context) (*Payload, error) {
	a.initFormats()
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := openClipboardWithRetry(ctx); err != nil {
		return nil, err
	}
	defer procCloseClipboard.Call()

	// Honor password-manager concealment flags (1Password, Bitwarden, KeePassXC, Windows Cloud Clipboard).
	if isFormatAvailable(a.fmtExcludeMon) || isZeroDWORDFormat(a.fmtCanHist) || isZeroDWORDFormat(a.fmtCanCloud) {
		return nil, ErrConcealed
	}

	// Ignore Windows Explorer file drops (CF_HDROP) so copying files does not sync file paths/icons.
	if isFormatAvailable(cfHDrop) {
		return nil, ErrEmpty
	}

	hasRTF := isFormatAvailable(a.fmtRTF)

	// 1. Prefer native PNG format over CF_UNICODETEXT when both exist (e.g. Chrome/Edge/Firefox Copy Image,
	// Electron, Snipping Tool), while keeping rich-text spreadsheet/document selections as text.
	if !hasRTF && isFormatAvailable(a.fmtPNG) {
		if raw, ok := readHandleBytes(a.fmtPNG, clipboard.MaxImageBytes); ok && len(raw) > 8 {
			if mime, valid := clipboard.DetectImageMIME(raw); valid {
				p := &Payload{
					Kind:     clipboard.KindImage,
					MimeType: mime,
					Data:     raw,
				}
				p.ComputeHash()
				return p, nil
			}
		}
	}

	// 2. UTF-16 text.
	if isFormatAvailable(cfUnicodeText) {
		if raw, ok := readHandleBytes(cfUnicodeText, (clipboard.MaxSnippetBytes+1)*4); ok && len(raw) >= 2 {
			u16 := make([]uint16, len(raw)/2)
			for i := range u16 {
				u16[i] = binary.LittleEndian.Uint16(raw[i*2 : i*2+2])
			}
			text := syscall.UTF16ToString(u16)
			if text != "" {
				if len(text) > clipboard.MaxSnippetBytes {
					return nil, ErrEmpty
				}
				p := &Payload{
					Kind:     clipboard.KindText,
					MimeType: "text/plain; charset=utf-8",
					Text:     text,
				}
				p.ComputeHash()
				return p, nil
			}
		}
	}

	// 3. Windows CF_DIB bitmap -> pure-stdlib PNG encoding (supports Win+Shift+S / PrintScreen).
	if isFormatAvailable(cfDIB) {
		if raw, ok := readHandleBytes(cfDIB, 32<<20); ok && len(raw) >= 40 {
			if pngData, err := dibToPNG(raw); err == nil && len(pngData) > 0 && len(pngData) <= clipboard.MaxImageBytes {
				p := &Payload{
					Kind:     clipboard.KindImage,
					MimeType: "image/png",
					Data:     pngData,
				}
				p.ComputeHash()
				return p, nil
			}
		}
	}

	return nil, ErrEmpty
}

func setGlobalBytes(format uint32, data []byte) error {
	h, _, err := procGlobalAlloc.Call(gmemMoveable, uintptr(len(data)))
	if h == 0 {
		return fmt.Errorf("GlobalAlloc failed: %w", err)
	}
	ptr, _, err := procGlobalLock.Call(h)
	if ptr == 0 {
		procGlobalFree.Call(h)
		return fmt.Errorf("GlobalLock failed: %w", err)
	}
	if len(data) > 0 {
		procRtlMoveMemory.Call(ptr, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)))
	}
	procGlobalUnlock.Call(h)

	r, _, setErr := procSetClipboardData.Call(uintptr(format), h)
	if r == 0 {
		procGlobalFree.Call(h)
		return fmt.Errorf("SetClipboardData(%d) failed: %w", format, setErr)
	}
	// Ownership of h transfers to Windows after SetClipboardData succeeds.
	return nil
}

func (a *windowsAdapter) Write(ctx context.Context, p Payload) error {
	a.initFormats()
	a.mu.Lock()
	defer a.mu.Unlock()

	if err := openClipboardWithRetry(ctx); err != nil {
		return err
	}
	defer procCloseClipboard.Call()

	if r, _, err := procEmptyClipboard.Call(); r == 0 {
		return fmt.Errorf("EmptyClipboard failed: %w", err)
	}

	if p.Kind == clipboard.KindImage && len(p.Data) > 0 {
		pngBytes, dibBytes, err := normalizeImageForWindows(p.Data)
		if err != nil {
			return err
		}
		var (
			pngErr   error
			dibErr   error
			wroteAny bool
		)
		if a.fmtPNG != 0 && len(pngBytes) > 0 {
			if err := setGlobalBytes(a.fmtPNG, pngBytes); err != nil {
				pngErr = err
			} else {
				wroteAny = true
			}
		}
		if len(dibBytes) > 0 {
			if err := setGlobalBytes(cfDIB, dibBytes); err != nil {
				dibErr = err
			} else {
				wroteAny = true
			}
		}
		if !wroteAny {
			if dibErr != nil {
				return dibErr
			}
			if pngErr != nil {
				return pngErr
			}
			return errors.New("failed to encode clipboard image")
		}
		return nil
	}

	// Preserve exact UTF-16 code units with null terminator.
	u16 := utf16.Encode([]rune(p.Text))
	buf := make([]byte, (len(u16)+1)*2)
	for i, v := range u16 {
		binary.LittleEndian.PutUint16(buf[i*2:i*2+2], v)
	}
	return setGlobalBytes(cfUnicodeText, buf)
}

func normalizeImageForWindows(raw []byte) (pngBytes []byte, dibBytes []byte, err error) {
	if cfg, _, cfgErr := image.DecodeConfig(bytes.NewReader(raw)); cfgErr == nil {
		if cfg.Width <= 0 || cfg.Height <= 0 ||
			cfg.Width > clipboard.MaxImageDimension || cfg.Height > clipboard.MaxImageDimension ||
			int64(cfg.Width)*int64(cfg.Height) > clipboard.MaxImagePixels {
			return nil, nil, fmt.Errorf("clipboard image dimensions %dx%d exceed safe decode limit", cfg.Width, cfg.Height)
		}
	}
	if err := clipboard.ValidateImageDimensions(raw); err != nil {
		return nil, nil, err
	}
	img, format, decErr := image.Decode(bytes.NewReader(raw))
	if decErr != nil {
		// If WebP or undecodable by stdlib image, still allow raw PNG if magic matches.
		if mime, ok := clipboard.DetectImageMIME(raw); ok && mime == "image/png" {
			return raw, nil, nil
		}
		return nil, nil, fmt.Errorf("decode clipboard image: %w", decErr)
	}
	if strings.EqualFold(format, "png") {
		pngBytes = raw
	} else {
		var buf bytes.Buffer
		if err := png.Encode(&buf, img); err != nil {
			return nil, nil, err
		}
		pngBytes = buf.Bytes()
	}
	dibBytes = imageToDIB(img)
	return pngBytes, dibBytes, nil
}

// dibToPNG decodes an uncompressed 24-bit or 32-bit Windows BITMAPINFOHEADER DIB into PNG bytes.
func dibToPNG(dib []byte) ([]byte, error) {
	if len(dib) < 40 {
		return nil, errors.New("short DIB header")
	}
	hdrSize := int(binary.LittleEndian.Uint32(dib[0:4]))
	if hdrSize < 40 || hdrSize > len(dib) {
		return nil, errors.New("invalid DIB header size")
	}
	width := int(int32(binary.LittleEndian.Uint32(dib[4:8])))
	heightSigned := int(int32(binary.LittleEndian.Uint32(dib[8:12])))
	planes := binary.LittleEndian.Uint16(dib[12:14])
	bpp := int(binary.LittleEndian.Uint16(dib[14:16]))
	compression := binary.LittleEndian.Uint32(dib[16:20])
	if width <= 0 || heightSigned == 0 || planes != 1 || width > 8192 {
		return nil, errors.New("unsupported DIB geometry")
	}
	topDown := heightSigned < 0
	height := heightSigned
	if topDown {
		height = -height
	}
	if height > clipboard.MaxImageDimension || int64(width)*int64(height) > clipboard.MaxImagePixels {
		return nil, errors.New("DIB dimensions exceed safe decode limit")
	}
	if bpp != 24 && bpp != 32 {
		return nil, fmt.Errorf("unsupported DIB bpp %d", bpp)
	}
	// BI_RGB (0) or BI_BITFIELDS (3) for 32-bit BGRA
	pixelOffset := hdrSize
	if compression == 3 && hdrSize == 40 {
		pixelOffset += 12
	} else if compression != 0 && compression != 3 {
		return nil, fmt.Errorf("unsupported DIB compression %d", compression)
	}
	rowStride := ((width*bpp + 31) / 32) * 4
	if pixelOffset+rowStride*height > len(dib) {
		return nil, errors.New("truncated DIB pixel data")
	}

	rgba := image.NewNRGBA(image.Rect(0, 0, width, height))
	hasAlpha := false
	if bpp == 32 {
		// Detect whether alpha channel is populated; Windows screenshots often set alpha=0 for opaque pixels.
		for y := 0; y < height && !hasAlpha; y++ {
			row := dib[pixelOffset+y*rowStride:]
			for x := 0; x < width; x++ {
				if row[x*4+3] != 0 {
					hasAlpha = true
					break
				}
			}
		}
	}

	for y := 0; y < height; y++ {
		srcY := y
		if !topDown {
			srcY = height - 1 - y
		}
		row := dib[pixelOffset+srcY*rowStride:]
		for x := 0; x < width; x++ {
			if bpp == 32 {
				b := row[x*4+0]
				g := row[x*4+1]
				r := row[x*4+2]
				a := row[x*4+3]
				if !hasAlpha {
					a = 255
				}
				rgba.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: a})
			} else {
				b := row[x*3+0]
				g := row[x*3+1]
				r := row[x*3+2]
				rgba.SetNRGBA(x, y, color.NRGBA{R: r, G: g, B: b, A: 255})
			}
		}
	}

	var out bytes.Buffer
	if err := png.Encode(&out, rgba); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// imageToDIB encodes any Go image into a standard 32-bit bottom-up BGRA Windows CF_DIB.
func imageToDIB(img image.Image) []byte {
	b := img.Bounds()
	w, h := b.Dx(), b.Dy()
	if w <= 0 || h <= 0 || w > clipboard.MaxImageDimension || h > clipboard.MaxImageDimension || int64(w)*int64(h) > clipboard.MaxImagePixels {
		return nil
	}
	rowStride := w * 4
	pixSize := rowStride * h
	buf := make([]byte, 40+pixSize)
	binary.LittleEndian.PutUint32(buf[0:4], 40)
	binary.LittleEndian.PutUint32(buf[4:8], uint32(w))
	binary.LittleEndian.PutUint32(buf[8:12], uint32(h)) // positive = bottom-up
	binary.LittleEndian.PutUint16(buf[12:14], 1)
	binary.LittleEndian.PutUint16(buf[14:16], 32)
	binary.LittleEndian.PutUint32(buf[16:20], 0) // BI_RGB
	binary.LittleEndian.PutUint32(buf[20:24], uint32(pixSize))

	for y := 0; y < h; y++ {
		dstY := h - 1 - y
		row := buf[40+dstY*rowStride:]
		for x := 0; x < w; x++ {
			c := color.NRGBAModel.Convert(img.At(b.Min.X+x, b.Min.Y+y)).(color.NRGBA)
			row[x*4+0] = c.B
			row[x*4+1] = c.G
			row[x*4+2] = c.R
			row[x*4+3] = c.A
		}
	}
	return buf
}
