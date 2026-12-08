package logging

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"sort"
	"strings"
	"time"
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
// Control characters and ANSI escape sequences in untrusted values are stripped to prevent terminal injection.
func FormatPretty(e Entry, color bool) string {
	const (
		ansiReset  = "\x1b[0m"
		ansiDim    = "\x1b[90m"
		ansiCyan   = "\x1b[36m"
		ansiGreen  = "\x1b[32m"
		ansiYellow = "\x1b[33m"
		ansiRed    = "\x1b[31m"
		ansiBold   = "\x1b[1m"
	)

	ts := "--:--:--.---"
	if !e.Time.IsZero() {
		ts = e.Time.Local().Format("15:04:05.000")
	}

	badge := "INF"
	lvlColor := ansiGreen
	switch strings.ToUpper(strings.TrimSpace(e.Level)) {
	case "DEBUG", "DBG":
		badge = "DBG"
		lvlColor = ansiCyan
	case "WARN", "WARNING", "WRN":
		badge = "WRN"
		lvlColor = ansiYellow
	case "ERROR", "ERR":
		badge = "ERR"
		lvlColor = ansiRed
	}

	var b strings.Builder
	if color {
		b.WriteString(ansiDim)
		b.WriteString(ts)
		b.WriteString(ansiReset)
		b.WriteByte(' ')
		b.WriteString(lvlColor)
		b.WriteString(ansiBold)
		b.WriteString(badge)
		b.WriteString(ansiReset)
		b.WriteByte(' ')
		b.WriteString(sanitizeTerminalText(e.Message))
	} else {
		b.WriteString(ts)
		b.WriteByte(' ')
		b.WriteString(badge)
		b.WriteByte(' ')
		b.WriteString(sanitizeTerminalText(e.Message))
	}

	if len(e.Attrs) > 0 {
		keys := make([]string, 0, len(e.Attrs))
		for k := range e.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			val := formatAttrValue(e.Attrs[k])
			if color {
				b.WriteByte(' ')
				b.WriteString(ansiDim)
				b.WriteString(sanitizeTerminalText(k))
				b.WriteByte('=')
				b.WriteString(ansiReset)
				b.WriteString(sanitizeTerminalText(val))
			} else {
				b.WriteByte(' ')
				b.WriteString(sanitizeTerminalText(k))
				b.WriteByte('=')
				b.WriteString(sanitizeTerminalText(val))
			}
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

// sanitizeTerminalText strips ASCII control characters (including ESC 0x1b) from rendered log output.
func sanitizeTerminalText(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' {
			b.WriteByte(' ')
			continue
		}
		if r < 0x20 || r == 0x7f {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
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
			handlers = append(handlers, slog.NewTextHandler(opts.TerminalWriter, hOpts))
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
