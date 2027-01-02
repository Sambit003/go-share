//go:build !windows

package clipbridge

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/clipboard"
)

type linuxClipBackend int

const (
	linuxClipNone linuxClipBackend = iota
	linuxClipWayland
	linuxClipXclip
	linuxClipXsel
)

const linuxBackendReprobeCooldown = 10 * time.Second

var (
	linuxBackendMu             sync.Mutex
	linuxBackendCached         linuxClipBackend
	linuxBackendWLDataControl  bool
	linuxBackendProbed         bool
	linuxBackendLastProbe      time.Time
	linuxBackendNow            = time.Now
	linuxDetectBackendOverride func() linuxClipBackend
)

func resetLinuxBackendCacheForTest() {
	linuxBackendMu.Lock()
	linuxBackendCached = linuxClipNone
	linuxBackendWLDataControl = false
	linuxBackendProbed = false
	linuxBackendLastProbe = time.Time{}
	linuxBackendMu.Unlock()
}

// selectLinuxClipboardBackend chooses the safest clipboard backend for the active Linux session.
// On Wayland compositors that lack zwlr_data_control_v1 (such as GNOME Mutter), invoking wl-paste
// spawns a temporary focus-stealing Wayland window on every poll, causing desktop/tray flicker and
// GNOME Shell stack errors. When XWayland (DISPLAY) is available, xclip/xsel reads the bridged
// clipboard silently with zero window creation.
func selectLinuxClipboardBackend(waylandDisplay, x11Display string, hasWlPaste, hasXclip, hasXsel, wlDataControl bool) linuxClipBackend {
	if waylandDisplay != "" && hasWlPaste && wlDataControl {
		return linuxClipWayland
	}
	if x11Display != "" {
		if hasXclip {
			return linuxClipXclip
		}
		if hasXsel {
			return linuxClipXsel
		}
	}
	if waylandDisplay != "" && hasWlPaste {
		return linuxClipWayland
	}
	if hasXclip {
		return linuxClipXclip
	}
	if hasXsel {
		return linuxClipXsel
	}
	return linuxClipNone
}

func probeWLDataControl() bool {
	if !linuxHasCmd("wl-paste") {
		return false
	}
	trueBin, err := exec.LookPath("true")
	if err != nil || trueBin == "" {
		trueBin = "true"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 150*time.Millisecond)
	defer cancel()
	out, err := exec.CommandContext(ctx, "wl-paste", "--watch", trueBin).CombinedOutput()
	if err == nil {
		return true
	}
	msg := strings.ToLower(string(out))
	if strings.Contains(msg, "data-control") || strings.Contains(msg, "watch mode requires") {
		return false
	}
	// If the command stayed running until our short timeout without rejecting watch mode,
	// the compositor supports zwlr_data_control_v1.
	return ctx.Err() != nil
}

func detectLinuxClipboardBackend() linuxClipBackend {
	backend, _ := detectLinuxClipboardBackendWithWatch()
	return backend
}

func detectLinuxClipboardBackendWithWatch() (linuxClipBackend, bool) {
	if linuxDetectBackendOverride != nil {
		return linuxDetectBackendOverride(), false
	}
	linuxBackendMu.Lock()
	defer linuxBackendMu.Unlock()

	// Once a real backend is detected, cache it; if linuxClipNone was seen, re-probe after cooldown
	// so installing wl-clipboard/xclip or attaching a display session recovers automatically.
	if linuxBackendProbed && (linuxBackendCached != linuxClipNone || linuxBackendNow().Sub(linuxBackendLastProbe) < linuxBackendReprobeCooldown) {
		return linuxBackendCached, linuxBackendWLDataControl
	}

	waylandDisplay := strings.TrimSpace(os.Getenv("WAYLAND_DISPLAY"))
	x11Display := strings.TrimSpace(os.Getenv("DISPLAY"))
	hasWlPaste := linuxHasCmd("wl-paste")
	hasXclip := linuxHasCmd("xclip")
	hasXsel := linuxHasCmd("xsel")
	wlDataControl := false
	if waylandDisplay != "" && hasWlPaste {
		wlDataControl = probeWLDataControl()
	}
	linuxBackendCached = selectLinuxClipboardBackend(
		waylandDisplay,
		x11Display,
		hasWlPaste,
		hasXclip,
		hasXsel,
		wlDataControl,
	)
	linuxBackendWLDataControl = wlDataControl && linuxBackendCached == linuxClipWayland
	linuxBackendProbed = true
	linuxBackendLastProbe = linuxBackendNow()
	return linuxBackendCached, linuxBackendWLDataControl
}

const (
	darwinSeqRetryBackoff    = 2 * time.Second
	darwinSeqQueryTimeout    = 1 * time.Second
	darwinSeqRecycleInterval = 50000

	darwinChangeCountScript = `ObjC.import("AppKit");
ObjC.import("Foundation");
var pb = $.NSPasteboard.generalPasteboard;
var stdin = $.NSFileHandle.fileHandleWithStandardInput;
var stdout = $.NSFileHandle.fileHandleWithStandardOutput;
while (true) {
  var chunk = stdin.availableData;
  if (!chunk || chunk.length === 0) { break; }
  var s = String(pb.changeCount) + "\n";
  stdout.writeData($(s).dataUsingEncoding($.NSUTF8StringEncoding));
}`

	darwinListTypesScript = `ObjC.import("AppKit");
var t = $.NSPasteboard.generalPasteboard.types;
var out = [];
if (t && !t.isNil()) {
  for (var i = 0; i < t.count; i++) {
    out.push(ObjC.unwrap(t.objectAtIndex(i)));
  }
}
out.join("\n");`

	darwinReadPNGScript = `ObjC.import("AppKit");
var d = $.NSPasteboard.generalPasteboard.dataForType("public.png");
if (d && !d.isNil()) { ObjC.unwrap(d.base64EncodedStringWithOptions(0)); } else { ""; }`

	darwinReadTIFFAsPNGScript = `ObjC.import("AppKit");
ObjC.import("Foundation");
var d = $.NSPasteboard.generalPasteboard.dataForType("public.tiff");
if (d && !d.isNil()) {
  var rep = $.NSBitmapImageRep.imageRepWithData(d);
  if (rep && !rep.isNil()) {
    var pngType = (typeof $.NSBitmapImageFileTypePNG !== "undefined") ? $.NSBitmapImageFileTypePNG : 4;
    var png = rep.representationUsingTypeProperties(pngType, $.NSDictionary.dictionary);
    if (png && !png.isNil()) { ObjC.unwrap(png.base64EncodedStringWithOptions(0)); } else { ""; }
  } else { ""; }
} else { ""; }`

	darwinWriteImageScript = `ObjC.import("AppKit");
ObjC.import("Foundation");
function run(argv) {
  if (!argv || argv.length === 0) { throw new Error("missing clipboard image path"); }
  var d = $.NSData.dataWithContentsOfFile(argv[0]);
  if (!d || d.isNil()) { throw new Error("failed to read clipboard image file"); }
  var pb = $.NSPasteboard.generalPasteboard;
  pb.clearContents;
  var uti = (argv.length > 1 && argv[1]) ? argv[1] : "public.png";
  if (!pb.setDataForType(d, uti)) { throw new Error("setDataForType failed"); }
}`
)

type darwinSeqLine struct {
	line string
	err  error
}

type darwinSeqProcess struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	kill   func() // terminates child without calling cmd.Wait()
	wait   func() // reaps child strictly after stdout reaches EOF
}

// darwinSeqWatcher maintains a single persistent JXA helper process that reports
// NSPasteboard.generalPasteboard.changeCount on demand over stdin/stdout with ~0% idle CPU.
// On EOF or failure it cleanly restarts with backoff so polling never blocks or spins.
type darwinSeqWatcher struct {
	mu           sync.Mutex
	startFn      func() (darwinSeqProcess, error)
	now          func() time.Time
	queryTimeout time.Duration
	backoff      time.Duration
	maxQueries   uint64

	stdin        io.WriteCloser
	lineCh       chan darwinSeqLine
	killFn       func()
	reapedCh     chan struct{}
	queries      uint64
	backoffUntil time.Time
	closed       bool
}

func newDarwinSeqWatcher() *darwinSeqWatcher {
	return &darwinSeqWatcher{
		startFn:      startDarwinSeqHelper,
		now:          time.Now,
		queryTimeout: darwinSeqQueryTimeout,
		backoff:      darwinSeqRetryBackoff,
		maxQueries:   darwinSeqRecycleInterval,
	}
}

func startDarwinSeqHelper() (darwinSeqProcess, error) {
	if !darwinHasCmd("osascript") {
		return darwinSeqProcess{}, errors.New("osascript not found")
	}
	cmd := exec.Command("osascript", "-l", "JavaScript", "-e", darwinChangeCountScript)
	stdin, err := cmd.StdinPipe()
	if err != nil {
		return darwinSeqProcess{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		_ = stdin.Close()
		return darwinSeqProcess{}, err
	}
	if err := cmd.Start(); err != nil {
		_ = stdin.Close()
		return darwinSeqProcess{}, err
	}
	return darwinSeqProcess{
		stdin:  stdin,
		stdout: stdout,
		kill: func() {
			if cmd.Process != nil {
				_ = cmd.Process.Kill()
			}
		},
		wait: func() {
			_ = cmd.Wait()
		},
	}, nil
}

func (w *darwinSeqWatcher) startLocked() error {
	proc, err := w.startFn()
	if err != nil {
		return err
	}
	lineCh := make(chan darwinSeqLine, 1)
	reapedCh := make(chan struct{})
	go func() {
		defer close(reapedCh)
		defer func() {
			if proc.wait != nil {
				proc.wait()
			}
		}()
		defer close(lineCh)
		br := bufio.NewReader(proc.stdout)
		for {
			line, readErr := br.ReadString('\n')
			if readErr != nil {
				if len(line) > 0 {
					lineCh <- darwinSeqLine{line: line}
				}
				return
			}
			lineCh <- darwinSeqLine{line: line}
		}
	}()
	w.stdin = proc.stdin
	w.lineCh = lineCh
	w.killFn = proc.kill
	w.reapedCh = reapedCh
	w.queries = 0
	return nil
}

func (w *darwinSeqWatcher) stopLocked() {
	stdin := w.stdin
	kill := w.killFn
	reaped := w.reapedCh
	w.stdin = nil
	w.lineCh = nil
	w.killFn = nil
	w.reapedCh = nil
	w.queries = 0

	if stdin != nil {
		_ = stdin.Close()
	}
	if kill != nil {
		kill()
	}
	if reaped != nil {
		<-reaped
	}
}

func (w *darwinSeqWatcher) Query() (uint32, bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return 0, false
	}
	now := w.now()
	if !w.backoffUntil.IsZero() && now.Before(w.backoffUntil) {
		return 0, false
	}

	for attempt := 0; attempt < 2; attempt++ {
		if w.stdin == nil {
			if err := w.startLocked(); err != nil {
				w.backoffUntil = w.now().Add(w.backoff)
				return 0, false
			}
		}
		if _, err := io.WriteString(w.stdin, "\n"); err != nil {
			w.stopLocked()
			if attempt == 0 {
				continue
			}
			w.backoffUntil = w.now().Add(w.backoff)
			return 0, false
		}
		timer := time.NewTimer(w.queryTimeout)
		var (
			res darwinSeqLine
			ok  bool
		)
		select {
		case res, ok = <-w.lineCh:
			timer.Stop()
		case <-timer.C:
			w.stopLocked()
			w.backoffUntil = w.now().Add(w.backoff)
			return 0, false
		}
		if !ok || res.err != nil {
			w.stopLocked()
			if attempt == 0 {
				continue
			}
			w.backoffUntil = w.now().Add(w.backoff)
			return 0, false
		}
		val, parseErr := strconv.ParseInt(strings.TrimSpace(res.line), 10, 64)
		if parseErr != nil {
			w.stopLocked()
			w.backoffUntil = w.now().Add(w.backoff)
			return 0, false
		}
		w.backoffUntil = time.Time{}
		w.queries++
		if w.maxQueries > 0 && w.queries >= w.maxQueries {
			w.stopLocked()
		}
		return uint32(val), true
	}
	return 0, false
}

func (w *darwinSeqWatcher) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.closed = true
	w.stopLocked()
	return nil
}

// Package-level exec hooks allow deterministic unit tests for darwin & linux clipboard helpers on all OSes.
var (
	darwinHasCmd     = hasCmd
	darwinExecOutput = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).Output()
	}
	darwinExecRun = func(ctx context.Context, stdin io.Reader, name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Stdin = stdin
		return cmd.Run()
	}

	linuxHasCmd     = hasCmd
	linuxExecOutput = func(ctx context.Context, name string, args ...string) ([]byte, error) {
		return exec.CommandContext(ctx, name, args...).Output()
	}
	linuxExecRun = func(ctx context.Context, stdin io.Reader, name string, args ...string) error {
		cmd := exec.CommandContext(ctx, name, args...)
		cmd.Stdin = stdin
		return cmd.Run()
	}
)

type unixAdapter struct {
	mu        sync.Mutex
	darwinSeq *darwinSeqWatcher
}

// DefaultAdapter returns the native macOS/Linux clipboard adapter with password-manager exclusion.
func DefaultAdapter() Adapter {
	return &unixAdapter{}
}

func (a *unixAdapter) Name() string {
	if runtime.GOOS == "darwin" {
		return "macOS Pasteboard"
	}
	switch detectLinuxClipboardBackend() {
	case linuxClipWayland:
		return "Linux Wayland (wl-clipboard)"
	case linuxClipXclip:
		return "Linux X11 (xclip)"
	case linuxClipXsel:
		return "Linux X11 (xsel)"
	default:
		return "Unix clipboard (unavailable)"
	}
}

func (a *unixAdapter) Available() bool {
	if runtime.GOOS == "darwin" {
		return darwinHasCmd("osascript") && darwinHasCmd("pbpaste") && darwinHasCmd("pbcopy")
	}
	return detectLinuxClipboardBackend() != linuxClipNone
}

func (a *unixAdapter) SafetyStatus() (passwordSafe bool, warning string, reason string) {
	if runtime.GOOS == "darwin" {
		if !darwinHasCmd("osascript") {
			return false, "osascript unavailable; macOS auto-sync disabled to prevent password-manager leaks", "missing_osascript"
		}
		return true, "", ""
	}
	switch detectLinuxClipboardBackend() {
	case linuxClipWayland, linuxClipXclip:
		return true, "", ""
	case linuxClipXsel:
		return false, "xsel cannot inspect password-manager concealed hints; install xclip or wl-clipboard for secret protection", "xsel_limited"
	default:
		return false, "", "Install wl-clipboard (Wayland) or xclip (X11) on this host to enable clipboard auto-sync"
	}
}

func (a *unixAdapter) SequenceNumber() (uint32, bool) {
	if runtime.GOOS != "darwin" {
		return 0, false
	}
	a.mu.Lock()
	if a.darwinSeq == nil {
		a.darwinSeq = newDarwinSeqWatcher()
	}
	w := a.darwinSeq
	a.mu.Unlock()
	return w.Query()
}

// Watch provides push-based clipboard change wakeups on Wayland compositors supporting
// zwlr_data_control_v1 (via `wl-paste --watch <echo> 1`) with zero shell invocation.
func (a *unixAdapter) Watch(ctx context.Context, onChange func()) error {
	if runtime.GOOS == "darwin" || onChange == nil {
		return ErrWatchUnsupported
	}
	backend, wlDataControl := detectLinuxClipboardBackendWithWatch()
	if backend != linuxClipWayland || !wlDataControl {
		return ErrWatchUnsupported
	}
	echoBin, err := exec.LookPath("echo")
	if err != nil || echoBin == "" {
		return ErrWatchUnsupported
	}
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		cmd := exec.CommandContext(ctx, "wl-paste", "--watch", echoBin, "1")
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			return ErrWatchUnsupported
		}
		if err := cmd.Start(); err != nil {
			return ErrWatchUnsupported
		}
		sc := bufio.NewScanner(stdout)
		for sc.Scan() {
			onChange()
		}
		_ = cmd.Wait()
		// Back off gently before restarting watch subprocess if Wayland compositor restarted.
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(2 * time.Second):
		}
	}
}

// Close releases any persistent OS helper process (e.g., macOS changeCount probe).
func (a *unixAdapter) Close() error {
	a.mu.Lock()
	w := a.darwinSeq
	a.darwinSeq = nil
	a.mu.Unlock()
	if w != nil {
		return w.Close()
	}
	return nil
}

func hasCmd(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}

func (a *unixAdapter) Read(ctx context.Context) (*Payload, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if runtime.GOOS == "darwin" {
		return readDarwin(cctx)
	}
	return readLinux(cctx)
}

func (a *unixAdapter) Write(ctx context.Context, p Payload) error {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()

	if runtime.GOOS == "darwin" {
		return writeDarwin(cctx, p)
	}
	return writeLinux(cctx, p)
}

type darwinPasteboardAction int

const (
	darwinActionText darwinPasteboardAction = iota
	darwinActionConcealed
	darwinActionIgnore
	darwinActionPNG
	darwinActionTIFF
)

func classifyDarwinTypes(typesRaw string) darwinPasteboardAction {
	var (
		hasFileURL   bool
		hasPNG       bool
		hasTIFF      bool
		hasPlainText bool
		hasRTF       bool
		hasWebHint   bool
	)
	for _, line := range strings.Split(typesRaw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		if strings.Contains(t, "org.nspasteboard.ConcealedType") ||
			strings.Contains(t, "org.nspasteboard.TransientType") ||
			strings.Contains(t, "org.nspasteboard.AutoGeneratedType") ||
			strings.Contains(t, "com.agilebits.onepassword") ||
			strings.Contains(t, "de.petermaurer.TransientPasteboardType") {
			return darwinActionConcealed
		}
		switch t {
		case "public.file-url", "NSFilenamesPboardType":
			hasFileURL = true
		case "public.png":
			hasPNG = true
		case "public.tiff", "NeXT TIFF v4.0 pasteboard type", "Apple TIFF pasteboard type":
			hasTIFF = true
		case "public.utf8-plain-text", "NSStringPboardType":
			hasPlainText = true
		case "public.rtf", "NeXT Rich Text Format v1.0 pasteboard type":
			hasRTF = true
		case "public.url", "com.apple.webarchive", "public.html":
			hasWebHint = true
		}
	}
	// Finder file copies attach public.file-url alongside icon TIFF and filename text; ignore them.
	if hasFileURL {
		return darwinActionIgnore
	}
	// Screenshots, Preview/Chrome/Safari image copies (avoiding rich-text editor cells that carry public.rtf).
	if hasPNG && !hasRTF {
		return darwinActionPNG
	}
	if hasTIFF && !hasRTF && (!hasPlainText || hasWebHint) {
		return darwinActionTIFF
	}
	return darwinActionText
}

func darwinImageUTI(mimeType string) string {
	if strings.EqualFold(strings.TrimSpace(mimeType), "image/jpeg") {
		return "public.jpeg"
	}
	return "public.png"
}

func readDarwin(ctx context.Context) (*Payload, error) {
	// FAIL CLOSED: Always inspect NSPasteboard types via osascript/JXA before reading pbpaste
	// so concealed/transient password-manager secrets (1Password, Bitwarden, KeePassXC, Apple Passwords)
	// can NEVER leak if osascript is missing or fails.
	if !darwinHasCmd("osascript") {
		return nil, errors.New("osascript unavailable; refusing raw pbpaste read to protect password-manager secrets")
	}
	typesRaw, err := darwinExecOutput(ctx, "osascript", "-l", "JavaScript", "-e", darwinListTypesScript)
	if err != nil {
		return nil, fmt.Errorf("macOS pasteboard type inspection failed (fail-closed): %w", err)
	}

	switch classifyDarwinTypes(string(typesRaw)) {
	case darwinActionConcealed:
		return nil, ErrConcealed
	case darwinActionIgnore:
		return nil, ErrEmpty
	case darwinActionPNG:
		b64Out, err := darwinExecOutput(ctx, "osascript", "-l", "JavaScript", "-e", darwinReadPNGScript)
		if err != nil {
			return nil, fmt.Errorf("macOS PNG clipboard read failed: %w", err)
		}
		if data, ok := decodeBase64Image(string(b64Out)); ok {
			p := &Payload{Kind: clipboard.KindImage, MimeType: "image/png", Data: data}
			p.ComputeHash()
			return p, nil
		}
		return nil, ErrEmpty
	case darwinActionTIFF:
		b64Out, err := darwinExecOutput(ctx, "osascript", "-l", "JavaScript", "-e", darwinReadTIFFAsPNGScript)
		if err != nil {
			return nil, fmt.Errorf("macOS TIFF clipboard read failed: %w", err)
		}
		if data, ok := decodeBase64Image(string(b64Out)); ok {
			p := &Payload{Kind: clipboard.KindImage, MimeType: "image/png", Data: data}
			p.ComputeHash()
			return p, nil
		}
		return nil, ErrEmpty
	}

	out, err := darwinExecOutput(ctx, "pbpaste")
	if err != nil {
		return nil, err
	}
	// Preserve exact trailing newlines so code snippets stay intact.
	text := string(out)
	if text == "" || len(text) > clipboard.MaxSnippetBytes {
		return nil, ErrEmpty
	}
	p := &Payload{Kind: clipboard.KindText, MimeType: "text/plain; charset=utf-8", Text: text}
	p.ComputeHash()
	return p, nil
}

func writeDarwin(ctx context.Context, p Payload) error {
	if p.Kind == clipboard.KindImage && len(p.Data) > 0 {
		if !darwinHasCmd("osascript") {
			return errors.New("osascript not available for macOS image clipboard write")
		}
		tmp, err := os.CreateTemp("", "go-share-clip-*.img")
		if err != nil {
			return err
		}
		tmpPath := tmp.Name()
		defer func() {
			_ = os.Remove(tmpPath)
		}()
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
		if _, err := tmp.Write(p.Data); err != nil {
			_ = tmp.Close()
			return err
		}
		if err := tmp.Close(); err != nil {
			return err
		}
		return darwinExecRun(ctx, nil, "osascript", "-l", "JavaScript", "-e", darwinWriteImageScript, tmpPath, darwinImageUTI(p.MimeType))
	}
	return darwinExecRun(ctx, strings.NewReader(p.Text), "pbcopy")
}

type linuxPasteboardAction int

const (
	linuxActionText linuxPasteboardAction = iota
	linuxActionCheckPasswordHint
	linuxActionIgnore
	linuxActionImage
)

func classifyLinuxTypes(typesRaw string) (action linuxPasteboardAction, imageMIME string) {
	var (
		hasPasswordHint bool
		hasFileURI      bool
		hasRTF          bool
		hasPNG          bool
		hasJPEG         bool
		hasWebP         bool
	)
	for _, line := range strings.Split(typesRaw, "\n") {
		t := strings.TrimSpace(line)
		if t == "" {
			continue
		}
		lower := strings.ToLower(t)
		switch {
		case t == "x-kde-passwordManagerHint" || lower == "x-kde-passwordmanagerhint":
			hasPasswordHint = true
		case lower == "text/uri-list" ||
			lower == "x-special/gnome-copied-files" ||
			lower == "x-special/kde-cutselection" ||
			lower == "application/x-kde-cutselection":
			hasFileURI = true
		case lower == "text/rtf" || lower == "application/rtf":
			hasRTF = true
		case lower == "image/png":
			hasPNG = true
		case lower == "image/jpeg":
			hasJPEG = true
		case lower == "image/webp":
			hasWebP = true
		}
	}
	if hasPasswordHint {
		return linuxActionCheckPasswordHint, ""
	}
	if hasFileURI {
		return linuxActionIgnore, ""
	}
	// Prioritize raster images (PNG > JPEG > WebP) even when browsers also advertise
	// text/plain, UTF8_STRING, STRING, or text/html alongside a copied image.
	if !hasRTF {
		if hasPNG {
			return linuxActionImage, "image/png"
		}
		if hasJPEG {
			return linuxActionImage, "image/jpeg"
		}
		if hasWebP {
			return linuxActionImage, "image/webp"
		}
	}
	return linuxActionText, ""
}

// sanitizeLinuxImageMIME strictly allowlists raster image MIME types passed to wl-copy / xclip.
func sanitizeLinuxImageMIME(mimeType string) string {
	switch strings.ToLower(strings.TrimSpace(mimeType)) {
	case "image/png":
		return "image/png"
	case "image/jpeg":
		return "image/jpeg"
	case "image/webp":
		return "image/webp"
	default:
		return "image/png"
	}
}

func isLinuxEmptyClipboardErr(err error) bool {
	if err == nil {
		return false
	}
	var exitErr *exec.ExitError
	if errors.As(err, &exitErr) {
		stderr := strings.ToLower(string(exitErr.Stderr))
		// wl-paste prints "Nothing is copied" / "No selection"; xclip prints "Error: target ... not available"
		// or exits 1 with empty stderr when clipboard has no owner.
		if strings.Contains(stderr, "nothing is copied") ||
			strings.Contains(stderr, "no selection") ||
			strings.Contains(stderr, "target") && strings.Contains(stderr, "not available") ||
			strings.TrimSpace(stderr) == "" {
			return true
		}
	}
	return false
}

func readLinux(ctx context.Context) (*Payload, error) {
	switch detectLinuxClipboardBackend() {
	case linuxClipWayland:
		typesRaw, err := linuxExecOutput(ctx, "wl-paste", "--list-types")
		if err != nil {
			if isLinuxEmptyClipboardErr(err) {
				return nil, ErrEmpty
			}
			return nil, fmt.Errorf("wayland clipboard list-types failed: %w", err)
		}
		action, imgMIME := classifyLinuxTypes(string(typesRaw))
		if action == linuxActionCheckPasswordHint {
			hint, hErr := linuxExecOutput(ctx, "wl-paste", "--type", "x-kde-passwordManagerHint")
			// Fail closed if reading the password-manager hint fails or reports secret.
			if hErr != nil || strings.Contains(strings.ToLower(string(hint)), "secret") {
				return nil, ErrConcealed
			}
			// Hint was non-secret; re-classify without password-hint line.
			cleaned := strings.ReplaceAll(string(typesRaw), "x-kde-passwordManagerHint", "")
			action, imgMIME = classifyLinuxTypes(cleaned)
		}
		switch action {
		case linuxActionIgnore:
			return nil, ErrEmpty
		case linuxActionImage:
			img, imgErr := linuxExecOutput(ctx, "wl-paste", "--type", imgMIME)
			if imgErr != nil {
				if isLinuxEmptyClipboardErr(imgErr) {
					return nil, ErrEmpty
				}
				return nil, fmt.Errorf("wayland clipboard image read failed: %w", imgErr)
			}
			if len(img) > 0 && len(img) <= clipboard.MaxImageBytes {
				if mime, ok := clipboard.DetectImageMIME(img); ok {
					p := &Payload{Kind: clipboard.KindImage, MimeType: mime, Data: img}
					p.ComputeHash()
					return p, nil
				}
			}
			return nil, ErrEmpty
		}
		out, err := linuxExecOutput(ctx, "wl-paste", "--no-newline")
		if err != nil {
			if isLinuxEmptyClipboardErr(err) {
				return nil, ErrEmpty
			}
			return nil, fmt.Errorf("wayland clipboard read failed: %w", err)
		}
		text := string(out)
		if text == "" || len(text) > clipboard.MaxSnippetBytes {
			return nil, ErrEmpty
		}
		p := &Payload{Kind: clipboard.KindText, MimeType: "text/plain; charset=utf-8", Text: text}
		p.ComputeHash()
		return p, nil

	case linuxClipXclip:
		targets, err := linuxExecOutput(ctx, "xclip", "-o", "-selection", "clipboard", "-t", "TARGETS")
		if err != nil {
			if isLinuxEmptyClipboardErr(err) {
				return nil, ErrEmpty
			}
			return nil, fmt.Errorf("xclip TARGETS inspection failed: %w", err)
		}
		action, imgMIME := classifyLinuxTypes(string(targets))
		if action == linuxActionCheckPasswordHint {
			hint, hErr := linuxExecOutput(ctx, "xclip", "-o", "-selection", "clipboard", "-t", "x-kde-passwordManagerHint")
			if hErr != nil || strings.Contains(strings.ToLower(string(hint)), "secret") {
				return nil, ErrConcealed
			}
			cleaned := strings.ReplaceAll(string(targets), "x-kde-passwordManagerHint", "")
			action, imgMIME = classifyLinuxTypes(cleaned)
		}
		switch action {
		case linuxActionIgnore:
			return nil, ErrEmpty
		case linuxActionImage:
			img, imgErr := linuxExecOutput(ctx, "xclip", "-o", "-selection", "clipboard", "-t", imgMIME)
			if imgErr != nil {
				if isLinuxEmptyClipboardErr(imgErr) {
					return nil, ErrEmpty
				}
				return nil, fmt.Errorf("xclip image read failed: %w", imgErr)
			}
			if len(img) > 0 && len(img) <= clipboard.MaxImageBytes {
				if mime, ok := clipboard.DetectImageMIME(img); ok {
					p := &Payload{Kind: clipboard.KindImage, MimeType: mime, Data: img}
					p.ComputeHash()
					return p, nil
				}
			}
			return nil, ErrEmpty
		}
		out, err := linuxExecOutput(ctx, "xclip", "-o", "-selection", "clipboard")
		if err != nil {
			if isLinuxEmptyClipboardErr(err) {
				return nil, ErrEmpty
			}
			return nil, fmt.Errorf("xclip read failed: %w", err)
		}
		text := string(out)
		if text == "" || len(text) > clipboard.MaxSnippetBytes {
			return nil, ErrEmpty
		}
		p := &Payload{Kind: clipboard.KindText, MimeType: "text/plain; charset=utf-8", Text: text}
		p.ComputeHash()
		return p, nil

	case linuxClipXsel:
		out, err := linuxExecOutput(ctx, "xsel", "-ob")
		if err != nil {
			if isLinuxEmptyClipboardErr(err) {
				return nil, ErrEmpty
			}
			return nil, fmt.Errorf("xsel read failed: %w", err)
		}
		text := string(out)
		if text == "" || len(text) > clipboard.MaxSnippetBytes {
			return nil, ErrEmpty
		}
		p := &Payload{Kind: clipboard.KindText, MimeType: "text/plain; charset=utf-8", Text: text}
		p.ComputeHash()
		return p, nil

	default:
		return nil, errors.New("no clipboard utility found (install wl-clipboard, xclip, or xsel)")
	}
}

func writeLinux(ctx context.Context, p Payload) error {
	backend := detectLinuxClipboardBackend()
	if p.Kind == clipboard.KindImage && len(p.Data) > 0 {
		safeMIME := sanitizeLinuxImageMIME(p.MimeType)
		if backend == linuxClipWayland && linuxHasCmd("wl-copy") {
			return linuxExecRun(ctx, bytes.NewReader(p.Data), "wl-copy", "--type", safeMIME)
		}
		if linuxHasCmd("xclip") {
			return linuxExecRun(ctx, bytes.NewReader(p.Data), "xclip", "-i", "-selection", "clipboard", "-t", safeMIME)
		}
		if linuxHasCmd("wl-copy") {
			return linuxExecRun(ctx, bytes.NewReader(p.Data), "wl-copy", "--type", safeMIME)
		}
		return errors.New("image clipboard write requires wl-copy or xclip")
	}
	switch backend {
	case linuxClipWayland:
		if linuxHasCmd("wl-copy") {
			return linuxExecRun(ctx, strings.NewReader(p.Text), "wl-copy")
		}
	case linuxClipXclip:
		if linuxHasCmd("xclip") {
			return linuxExecRun(ctx, strings.NewReader(p.Text), "xclip", "-i", "-selection", "clipboard")
		}
	case linuxClipXsel:
		if linuxHasCmd("xsel") {
			return linuxExecRun(ctx, strings.NewReader(p.Text), "xsel", "-ib")
		}
	}
	if linuxHasCmd("xclip") {
		return linuxExecRun(ctx, strings.NewReader(p.Text), "xclip", "-i", "-selection", "clipboard")
	}
	if linuxHasCmd("xsel") {
		return linuxExecRun(ctx, strings.NewReader(p.Text), "xsel", "-ib")
	}
	if linuxHasCmd("wl-copy") {
		return linuxExecRun(ctx, strings.NewReader(p.Text), "wl-copy")
	}
	return errors.New("no clipboard utility found (install wl-clipboard, xclip, or xsel)")
}

func decodeBase64Image(raw string) ([]byte, bool) {
	clean := strings.TrimSpace(raw)
	if clean == "" {
		return nil, false
	}
	data, err := stdBase64Decode(clean)
	if err != nil || len(data) == 0 || len(data) > clipboard.MaxImageBytes {
		return nil, false
	}
	_, ok := clipboard.DetectImageMIME(data)
	return data, ok
}
