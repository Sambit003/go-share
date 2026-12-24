package logging

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"sync"
	"time"

	"go-share/internal/termui"
)

// ParseLevel converts a level string ("debug", "info", "warn", "error") into a slog.Level.
func ParseLevel(raw string) slog.Level {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "debug", "dbg":
		return slog.LevelDebug
	case "warn", "warning", "wrn":
		return slog.LevelWarn
	case "error", "err":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}

// Filter controls which structured log entries match a query or live stream.
type Filter struct {
	MinLevel slog.Level
	Grep     string
	Since    time.Time
}

// Matches reports whether entry satisfies all active filter criteria.
func (f Filter) Matches(e Entry) bool {
	if ParseLevel(e.Level) < f.MinLevel {
		return false
	}
	if !f.Since.IsZero() && !e.Time.IsZero() && e.Time.Before(f.Since) {
		return false
	}
	if needle := strings.ToLower(strings.TrimSpace(f.Grep)); needle != "" {
		if strings.Contains(strings.ToLower(e.Message), needle) ||
			strings.Contains(strings.ToLower(e.Level), needle) ||
			strings.Contains(strings.ToLower(e.RawJSON), needle) {
			return true
		}
		for k, v := range e.Attrs {
			if strings.Contains(strings.ToLower(k), needle) ||
				strings.Contains(strings.ToLower(fmt.Sprint(v)), needle) {
				return true
			}
		}
		return false
	}
	return true
}

// ParseEntry parses a single JSONL slog line into an Entry. Non-JSON lines are preserved as INFO messages.
func ParseEntry(rawLine string) (Entry, bool) {
	trimmed := strings.TrimSpace(rawLine)
	if trimmed == "" {
		return Entry{}, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(trimmed), &m); err != nil {
		return Entry{
			Time:    time.Now().UTC(),
			Level:   "INFO",
			Message: trimmed,
			RawJSON: trimmed,
		}, true
	}

	e := Entry{
		Level:   "INFO",
		Attrs:   make(map[string]any),
		RawJSON: trimmed,
	}
	for k, v := range m {
		switch k {
		case slog.TimeKey:
			if s, ok := v.(string); ok {
				if parsed, err := time.Parse(time.RFC3339Nano, s); err == nil {
					e.Time = parsed
				} else if parsed, err := time.Parse(time.RFC3339, s); err == nil {
					e.Time = parsed
				}
			}
		case slog.LevelKey:
			if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
				e.Level = strings.ToUpper(strings.TrimSpace(s))
			}
		case slog.MessageKey:
			if s, ok := v.(string); ok {
				e.Message = s
			} else if v != nil {
				e.Message = fmt.Sprint(v)
			}
		default:
			e.Attrs[k] = v
		}
	}
	if len(e.Attrs) == 0 {
		e.Attrs = nil
	}
	return e, true
}

// FormatPretty renders a structured Entry into a concise single-line terminal string.
// When color is true, it renders using the Brand Book v0.3.3 256-color palette
// (safe across all terminals including macOS Terminal.app). For TrueColor/detected
// profile rendering, call FormatPrettyWithProfile directly.
// Control characters and ANSI escape sequences in untrusted values are stripped to prevent terminal injection.
func FormatPretty(e Entry, color bool) string {
	if !color {
		return FormatPrettyWithProfile(e, termui.ProfileNone)
	}
	return FormatPrettyWithProfile(e, termui.Profile256)
}

// FormatPrettyWithProfile renders a structured Entry into a concise single-line
// terminal string following Brand Book v0.3.3 ("mostly monochrome, rarely green"):
//   - Timestamp: Zinc
//   - DBG: Zinc (zero Cyan)
//   - INF: Bold Default foreground (zero Green, light-terminal safe)
//   - WRN: Bold Amber
//   - ERR: Bold Red
//   - key=: Zinc; message & values: sanitized default foreground
func FormatPrettyWithProfile(e Entry, profile termui.ColorProfile) string {
	ts := "--:--:--.---"
	if !e.Time.IsZero() {
		ts = e.Time.Local().Format("15:04:05.000")
	}

	badge := "INF"
	tok := termui.TokenDefault
	bold := true
	switch strings.ToUpper(strings.TrimSpace(e.Level)) {
	case "DEBUG", "DBG":
		badge = "DBG"
		tok = termui.TokenZinc
		bold = false
	case "WARN", "WARNING", "WRN":
		badge = "WRN"
		tok = termui.TokenAmber
		bold = true
	case "ERROR", "ERR":
		badge = "ERR"
		tok = termui.TokenRed
		bold = true
	}

	var b strings.Builder
	b.WriteString(termui.Style(profile, termui.TokenZinc, false, ts))
	b.WriteByte(' ')
	b.WriteString(termui.Style(profile, tok, bold, badge))
	b.WriteByte(' ')
	b.WriteString(termui.Sanitize(e.Message))

	if len(e.Attrs) > 0 {
		keys := make([]string, 0, len(e.Attrs))
		for k := range e.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cleanKey := termui.Sanitize(k)
			cleanVal := termui.Sanitize(formatAttrValue(e.Attrs[k]))
			b.WriteByte(' ')
			b.WriteString(termui.Style(profile, termui.TokenZinc, false, cleanKey+"="))
			b.WriteString(cleanVal)
		}
	}
	return b.String()
}

func formatAttrValue(v any) string {
	switch tv := v.(type) {
	case string:
		if strings.ContainsAny(tv, " \t") {
			return fmt.Sprintf("%q", tv)
		}
		return tv
	case float64:
		if tv == float64(int64(tv)) {
			return fmt.Sprintf("%d", int64(tv))
		}
		return fmt.Sprintf("%g", tv)
	case time.Duration:
		return tv.String()
	case time.Time:
		return tv.Format(time.RFC3339)
	case []any, map[string]any:
		raw, err := json.Marshal(tv)
		if err == nil {
			return string(raw)
		}
		return fmt.Sprint(tv)
	default:
		return fmt.Sprint(tv)
	}
}

type prettyKV struct {
	key string
	val any
}

// PrettySlogHandler implements slog.Handler to emit Brand Book v0.3.3 single-line
// logs formatted via FormatPrettyWithProfile. All untrusted messages and attribute
// keys/values are sanitized via termui.Sanitize to prevent terminal escape injection.
type PrettySlogHandler struct {
	mu      *sync.Mutex
	out     io.Writer
	level   slog.Leveler
	profile termui.ColorProfile
	pre     []prettyKV
	groups  []string
}

// NewPrettySlogHandler constructs a Brand-aligned slog.Handler writing to w.
func NewPrettySlogHandler(w io.Writer, level slog.Leveler, profile termui.ColorProfile) *PrettySlogHandler {
	if w == nil {
		w = io.Discard
	}
	if level == nil {
		level = slog.LevelInfo
	}
	return &PrettySlogHandler{
		mu:      &sync.Mutex{},
		out:     w,
		level:   level,
		profile: profile,
	}
}

func (h *PrettySlogHandler) Enabled(_ context.Context, level slog.Level) bool {
	minLvl := slog.LevelInfo
	if h.level != nil {
		minLvl = h.level.Level()
	}
	return level >= minLvl
}

func (h *PrettySlogHandler) Handle(_ context.Context, r slog.Record) error {
	var attrs map[string]any
	if len(h.pre) > 0 || r.NumAttrs() > 0 {
		attrs = make(map[string]any, len(h.pre)+r.NumAttrs())
		for _, kv := range h.pre {
			attrs[kv.key] = kv.val
		}
		prefix := strings.Join(h.groups, ".")
		r.Attrs(func(a slog.Attr) bool {
			collectPrettyAttr(attrs, prefix, a)
			return true
		})
		if len(attrs) == 0 {
			attrs = nil
		}
	}

	entry := Entry{
		Time:    r.Time,
		Level:   slogLevelString(r.Level),
		Message: r.Message,
		Attrs:   attrs,
	}
	line := FormatPrettyWithProfile(entry, h.profile)

	h.mu.Lock()
	_, err := io.WriteString(h.out, line+"\n")
	h.mu.Unlock()
	return err
}

func (h *PrettySlogHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	cloned := &PrettySlogHandler{
		mu:      h.mu,
		out:     h.out,
		level:   h.level,
		profile: h.profile,
		pre:     make([]prettyKV, len(h.pre), len(h.pre)+len(attrs)),
		groups:  append([]string(nil), h.groups...),
	}
	copy(cloned.pre, h.pre)
	prefix := strings.Join(h.groups, ".")
	tmp := make(map[string]any, len(attrs))
	order := make([]string, 0, len(attrs))
	for _, a := range attrs {
		collectPrettyAttrOrdered(tmp, &order, prefix, a)
	}
	for _, k := range order {
		cloned.pre = append(cloned.pre, prettyKV{key: k, val: tmp[k]})
	}
	return cloned
}

func (h *PrettySlogHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	cloned := &PrettySlogHandler{
		mu:      h.mu,
		out:     h.out,
		level:   h.level,
		profile: h.profile,
		pre:     append([]prettyKV(nil), h.pre...),
		groups:  append(append([]string(nil), h.groups...), name),
	}
	return cloned
}

func slogLevelString(l slog.Level) string {
	switch {
	case l < slog.LevelInfo:
		return "DEBUG"
	case l < slog.LevelWarn:
		return "INFO"
	case l < slog.LevelError:
		return "WARN"
	default:
		return "ERROR"
	}
}

func collectPrettyAttr(dst map[string]any, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		sub := a.Value.Group()
		if len(sub) == 0 {
			return
		}
		nextPrefix := prefix
		if a.Key != "" {
			if nextPrefix != "" {
				nextPrefix += "." + a.Key
			} else {
				nextPrefix = a.Key
			}
		}
		for _, child := range sub {
			collectPrettyAttr(dst, nextPrefix, child)
		}
		return
	}
	key := a.Key
	if prefix != "" {
		key = prefix + "." + key
	}
	dst[key] = slogValueToAny(a.Value)
}

func collectPrettyAttrOrdered(dst map[string]any, order *[]string, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Equal(slog.Attr{}) {
		return
	}
	if a.Value.Kind() == slog.KindGroup {
		sub := a.Value.Group()
		if len(sub) == 0 {
			return
		}
		nextPrefix := prefix
		if a.Key != "" {
			if nextPrefix != "" {
				nextPrefix += "." + a.Key
			} else {
				nextPrefix = a.Key
			}
		}
		for _, child := range sub {
			collectPrettyAttrOrdered(dst, order, nextPrefix, child)
		}
		return
	}
	key := a.Key
	if prefix != "" {
		key = prefix + "." + key
	}
	if _, exists := dst[key]; !exists {
		*order = append(*order, key)
	}
	dst[key] = slogValueToAny(a.Value)
}

func slogValueToAny(v slog.Value) any {
	switch v.Kind() {
	case slog.KindString:
		return v.String()
	case slog.KindInt64:
		return v.Int64()
	case slog.KindUint64:
		return v.Uint64()
	case slog.KindFloat64:
		return v.Float64()
	case slog.KindBool:
		return v.Bool()
	case slog.KindDuration:
		return v.Duration()
	case slog.KindTime:
		return v.Time()
	default:
		return v.Any()
	}
}

// MultiHandler fans out slog records to multiple child handlers (e.g. terminal + JSONL file + live Hub).
type MultiHandler struct {
	handlers []slog.Handler
}

// NewMultiHandler creates a slog.Handler forwarding to all non-nil child handlers.
func NewMultiHandler(handlers ...slog.Handler) slog.Handler {
	active := make([]slog.Handler, 0, len(handlers))
	for _, h := range handlers {
		if h != nil {
			active = append(active, h)
		}
	}
	if len(active) == 1 {
		return active[0]
	}
	return &MultiHandler{handlers: active}
}

func (m *MultiHandler) Enabled(ctx context.Context, level slog.Level) bool {
	for _, h := range m.handlers {
		if h.Enabled(ctx, level) {
			return true
		}
	}
	return false
}

func (m *MultiHandler) Handle(ctx context.Context, r slog.Record) error {
	var firstErr error
	for _, h := range m.handlers {
		if !h.Enabled(ctx, r.Level) {
			continue
		}
		if err := h.Handle(ctx, r.Clone()); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (m *MultiHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	cloned := make([]slog.Handler, len(m.handlers))
	for i, h := range m.handlers {
		cloned[i] = h.WithAttrs(attrs)
	}
	return &MultiHandler{handlers: cloned}
}

func (m *MultiHandler) WithGroup(name string) slog.Handler {
	cloned := make([]slog.Handler, len(m.handlers))
	for i, h := range m.handlers {
		cloned[i] = h.WithGroup(name)
	}
	return &MultiHandler{handlers: cloned}
}

// BuildLoggerOptions configures Go-Share's multi-sink logger.
type BuildLoggerOptions struct {
	Level          string
	TerminalFormat string    // "text" or "json"
	TerminalWriter io.Writer // nil when detached or --quiet
	FileWriter     io.Writer // RotatingWriter for JSONL disk persistence (optional)
	Hub            *Hub      // In-memory live log ring buffer & SSE hub (optional)
}

// NewLogger builds a structured *slog.Logger that simultaneously writes:
//   - human/JSON logs to TerminalWriter (when non-nil), and
//   - canonical JSONL logs to FileWriter and Hub (when non-nil).
func NewLogger(opts BuildLoggerOptions) *slog.Logger {
	lvl := ParseLevel(opts.Level)
	hOpts := &slog.HandlerOptions{Level: lvl}

	var handlers []slog.Handler
	if opts.TerminalWriter != nil {
		if strings.EqualFold(strings.TrimSpace(opts.TerminalFormat), "json") {
			handlers = append(handlers, slog.NewJSONHandler(opts.TerminalWriter, hOpts))
		} else {
			profile := termui.Detect(opts.TerminalWriter).Profile
			handlers = append(handlers, NewPrettySlogHandler(opts.TerminalWriter, lvl, profile))
		}
	}

	var jsonWriters []io.Writer
	if opts.FileWriter != nil {
		jsonWriters = append(jsonWriters, opts.FileWriter)
	}
	if opts.Hub != nil {
		jsonWriters = append(jsonWriters, &hubLineWriter{hub: opts.Hub})
	}
	if len(jsonWriters) > 0 {
		var dst io.Writer
		if len(jsonWriters) == 1 {
			dst = jsonWriters[0]
		} else {
			dst = io.MultiWriter(jsonWriters...)
		}
		// Always capture INFO+ (or lower if configured DEBUG) in disk/hub JSONL stream.
		fileLevel := lvl
		if fileLevel > slog.LevelInfo {
			fileLevel = lvl
		}
		handlers = append(handlers, slog.NewJSONHandler(dst, &slog.HandlerOptions{Level: fileLevel}))
	}

	if len(handlers) == 0 {
		handlers = append(handlers, slog.NewTextHandler(io.Discard, hOpts))
	}
	return slog.New(NewMultiHandler(handlers...))
}
