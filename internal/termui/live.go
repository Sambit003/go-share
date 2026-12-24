package termui

import (
	"fmt"
	"io"
	"strings"
	"sync"
	"time"
)

const (
	defaultProgressMinInterval = 66 * time.Millisecond // <= 15 Hz
	defaultSpinnerInterval     = 80 * time.Millisecond
	ansiClearLine              = "\r\x1b[2K"
)

// ProgressBar renders a single-line live encrypted transfer progress bar on
// interactive TTYs using Signal #10B981 for the active fill.
// On non-TTY writers, Update/Add/Abort are strict no-ops (zero \r, zero ANSI),
// and Finish simply prints the final summary line.
type ProgressBar struct {
	mu          sync.Mutex
	r           *Renderer
	label       string
	total       int64
	current     int64
	start       time.Time
	lastDraw    time.Time
	minInterval time.Duration
	active      bool
	finished    bool
	nowFn       func() time.Time
}

// NewProgressBar constructs a ProgressBar bound to r. label is sanitized
// against terminal escape injection.
func NewProgressBar(r *Renderer, label string, totalBytes int64) *ProgressBar {
	if r == nil {
		r = NewPlain(io.Discard)
	}
	now := time.Now()
	return &ProgressBar{
		r:           r,
		label:       Sanitize(label),
		total:       totalBytes,
		start:       now,
		minInterval: defaultProgressMinInterval,
		active:      r.Caps.IsTTY,
		nowFn:       time.Now,
	}
}

// Update advances the bar to currentBytes and redraws on TTY (throttled <= 15Hz).
// On non-TTY writers, Update is a strict no-op.
func (p *ProgressBar) Update(currentBytes int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.finished {
		return
	}
	if currentBytes < 0 {
		currentBytes = 0
	}
	p.current = currentBytes
	if !p.active {
		return
	}

	now := p.nowFn()
	if !p.lastDraw.IsZero() && now.Sub(p.lastDraw) < p.minInterval && (p.total <= 0 || currentBytes < p.total) {
		return
	}
	p.lastDraw = now
	p.drawLocked(now)
}

// Add increments the current byte count by delta and updates the bar.
func (p *ProgressBar) Add(delta int64) {
	if p == nil || delta <= 0 {
		return
	}
	p.mu.Lock()
	if p.finished {
		p.mu.Unlock()
		return
	}
	p.current += delta
	cur := p.current
	if !p.active {
		p.mu.Unlock()
		return
	}
	now := p.nowFn()
	if !p.lastDraw.IsZero() && now.Sub(p.lastDraw) < p.minInterval && (p.total <= 0 || cur < p.total) {
		p.mu.Unlock()
		return
	}
	p.lastDraw = now
	p.drawLocked(now)
	p.mu.Unlock()
}

// Finish clears any active TTY bar and writes finalSummaryLine followed by "\n".
// Safe to call multiple times; subsequent calls are no-ops.
func (p *ProgressBar) Finish(finalSummaryLine string) {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.finished {
		return
	}
	p.finished = true
	if p.active {
		_, _ = io.WriteString(p.r.Out, ansiClearLine)
	}
	if finalSummaryLine != "" {
		_, _ = io.WriteString(p.r.Out, sanitizePreservingSGR(finalSummaryLine)+"\n")
	}
}

// Abort clears any partial TTY bar cleanly before printing an error.
// On non-TTY writers, Abort is a strict no-op.
func (p *ProgressBar) Abort() {
	if p == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.finished {
		return
	}
	p.finished = true
	if p.active {
		_, _ = io.WriteString(p.r.Out, ansiClearLine)
	}
}

func (p *ProgressBar) drawLocked(now time.Time) {
	elapsed := now.Sub(p.start).Seconds()
	var bps float64
	if elapsed > 0.05 && p.current > 0 {
		bps = float64(p.current) / elapsed
	}

	barWidth := 24
	maxLabel := 24
	if p.r.Caps.Width < 76 {
		barWidth = 14
		maxLabel = 16
	}
	lbl := Truncate(p.label, maxLabel, p.r.Caps.Unicode)

	var b strings.Builder
	b.WriteString(ansiClearLine)
	b.WriteString("  ")
	b.WriteString(p.r.BrandMark())
	b.WriteByte(' ')
	b.WriteString(p.r.Bold(lbl))
	b.WriteString("  ")

	if p.total > 0 {
		pct := float64(p.current) / float64(p.total)
		if pct < 0 {
			pct = 0
		}
		if pct > 1 {
			pct = 1
		}
		filled := int(pct*float64(barWidth) + 0.5)
		if filled > barWidth {
			filled = barWidth
		}
		empty := barWidth - filled

		fillCh, trackCh := "━", "─"
		if !p.r.Caps.Unicode {
			fillCh, trackCh = "#", "-"
		}
		if filled > 0 {
			b.WriteString(p.r.Signal(strings.Repeat(fillCh, filled)))
		}
		if empty > 0 {
			b.WriteString(p.r.Hairline(strings.Repeat(trackCh, empty)))
		}

		b.WriteString(fmt.Sprintf("  %3d%%  ", int(pct*100+0.5)))
		stats := fmt.Sprintf("%s / %s", FormatBytes(p.current), FormatBytes(p.total))
		if bps > 0 {
			stats += "  " + FormatRate(bps)
			if p.total > p.current {
				etaSec := float64(p.total-p.current) / bps
				eta := time.Duration(etaSec * float64(time.Second))
				if eta < time.Second {
					eta = time.Second
				}
				stats += "  ETA " + FormatDuration(eta.Round(time.Second))
			}
		}
		b.WriteString(p.r.Muted(stats))
	} else {
		stats := FormatBytes(p.current)
		if bps > 0 {
			stats += "  " + FormatRate(bps)
		}
		b.WriteString(p.r.Muted(stats))
	}

	_, _ = io.WriteString(p.r.Out, b.String())
}

// ProgressReader wraps an io.Reader and reports bytes read to a ProgressBar.
// Ideal for streaming downloads (e.g. `go-share update`) or uploads (`send`).
type ProgressReader struct {
	r  io.Reader
	pb *ProgressBar
}

// NewProgressReader wraps r so each Read advances pb.
func NewProgressReader(r io.Reader, pb *ProgressBar) *ProgressReader {
	return &ProgressReader{r: r, pb: pb}
}

// Read implements io.Reader and forwards read byte counts to the ProgressBar.
func (pr *ProgressReader) Read(p []byte) (int, error) {
	n, err := pr.r.Read(p)
	if n > 0 && pr.pb != nil {
		pr.pb.Add(int64(n))
	}
	return n, err
}

var (
	spinnerFramesUnicode = []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
	spinnerFramesASCII   = []string{"|", "/", "-", "\\"}
)

// Spinner renders a monochrome Zinc Braille/ASCII spinner on interactive TTYs
// for indeterminate waits (daemon boot/stop, backup/restore, beam).
// On non-TTY writers, Start and Stop are zero-output no-ops.
type Spinner struct {
	mu       sync.Mutex
	r        *Renderer
	msg      string
	active   bool
	started  bool
	stopped  bool
	stopCh   chan struct{}
	wg       sync.WaitGroup
	interval time.Duration
}

// NewSpinner constructs a Spinner bound to r. msg is sanitized against terminal
// escape injection.
func NewSpinner(r *Renderer, msg string) *Spinner {
	if r == nil {
		r = NewPlain(io.Discard)
	}
	return &Spinner{
		r:        r,
		msg:      Sanitize(msg),
		active:   r.Caps.IsTTY,
		interval: defaultSpinnerInterval,
	}
}

// Start begins animating the spinner on TTY writers. On non-TTY writers, Start
// is a complete no-op.
func (s *Spinner) Start() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if !s.active || s.started || s.stopped {
		s.mu.Unlock()
		return
	}
	s.started = true
	stopCh := make(chan struct{})
	s.stopCh = stopCh
	interval := s.interval
	s.wg.Add(1)
	s.mu.Unlock()

	go func() {
		defer s.wg.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		frame := 0
		s.draw(frame)
		for {
			select {
			case <-stopCh:
				return
			case <-ticker.C:
				frame++
				s.draw(frame)
			}
		}
	}()
}

// Update changes the spinner message safely while running.
func (s *Spinner) Update(msg string) {
	if s == nil {
		return
	}
	s.mu.Lock()
	s.msg = Sanitize(msg)
	s.mu.Unlock()
}

// Stop halts the spinner goroutine, joins it via sync.WaitGroup (guaranteeing
// zero data races with subsequent writes), and clears the TTY line.
// On non-TTY writers, Stop emits zero output. Safe to call multiple times.
func (s *Spinner) Stop() {
	if s == nil {
		return
	}
	s.mu.Lock()
	if s.stopped {
		s.mu.Unlock()
		return
	}
	s.stopped = true
	stopCh := s.stopCh
	started := s.started
	active := s.active
	s.mu.Unlock()

	if started && stopCh != nil {
		close(stopCh)
		s.wg.Wait()
	}
	if active && started {
		s.mu.Lock()
		_, _ = io.WriteString(s.r.Out, ansiClearLine)
		s.mu.Unlock()
	}
}

// StopWithMessage stops the spinner, clears the TTY line, and prints line+"\n"
// (when line is non-empty).
func (s *Spinner) StopWithMessage(line string) {
	if s == nil {
		return
	}
	s.Stop()
	if line != "" {
		s.mu.Lock()
		_, _ = io.WriteString(s.r.Out, sanitizePreservingSGR(line)+"\n")
		s.mu.Unlock()
	}
}

func (s *Spinner) draw(frame int) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || !s.active {
		return
	}
	frames := spinnerFramesUnicode
	if !s.r.Caps.Unicode {
		frames = spinnerFramesASCII
	}
	glyph := frames[frame%len(frames)]
	_, _ = fmt.Fprintf(s.r.Out, "%s  %s %s", ansiClearLine, s.r.Muted(glyph), s.msg)
}
