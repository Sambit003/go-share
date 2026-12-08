package httpapi

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"go-share/internal/logging"
)

type logsHandler struct {
	hub    *logging.Hub
	logger *slog.Logger
}

func parseLogQueryFilter(r *http.Request) (tail int, follow bool, filter logging.Filter) {
	q := r.URL.Query()
	tail = 100
	if rawTail := strings.TrimSpace(q.Get("tail")); rawTail != "" {
		if n, err := strconv.Atoi(rawTail); err == nil {
			if n < 0 {
				n = 0
			} else if n > logging.DefaultRingCapacity {
				n = logging.DefaultRingCapacity
			}
			tail = n
		}
	}
	follow = true
	if rawFollow := strings.TrimSpace(q.Get("follow")); rawFollow != "" {
		follow = !(strings.EqualFold(rawFollow, "false") || rawFollow == "0")
	}
	filter = logging.Filter{
		MinLevel: logging.ParseLevel(q.Get("level")),
		Grep:     strings.TrimSpace(q.Get("grep")),
	}
	if rawSince := strings.TrimSpace(q.Get("since")); rawSince != "" {
		if d, err := time.ParseDuration(rawSince); err == nil && d > 0 {
			filter.Since = time.Now().UTC().Add(-d)
		}
	}
	return tail, follow, filter
}

// listLogs serves GET /api/v1/system/logs (Bearer), returning a JSON snapshot of recent structured server logs.
func (h *logsHandler) listLogs(w http.ResponseWriter, r *http.Request) {
	if h.hub == nil {
		writeError(w, r, http.StatusNotImplemented, "logs_unavailable", "live log hub is not configured", "")
		return
	}
	tail, _, filter := parseLogQueryFilter(r)
	items := h.hub.Snapshot(tail, filter)
	if items == nil {
		items = []logging.Entry{}
	}
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusOK, map[string]any{
		"items": items,
		"total": len(items),
	})
}

// streamLogs serves GET /api/v1/system/logs/stream (Bearer) as an authenticated SSE live log stream.
func (h *logsHandler) streamLogs(w http.ResponseWriter, r *http.Request) {
	if h.hub == nil {
		writeError(w, r, http.StatusNotImplemented, "logs_unavailable", "live log hub is not configured", "")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeError(w, r, http.StatusInternalServerError, "streaming_unsupported", "streaming not supported", "")
		return
	}

	tail, follow, filter := parseLogQueryFilter(r)
	history, ch, cancel, err := h.hub.Subscribe(tail, filter)
	if err != nil {
		if errors.Is(err, logging.ErrSubscriberLimitReached) {
			writeError(w, r, http.StatusTooManyRequests, "log_stream_limit_reached", err.Error(), "")
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	defer cancel()

	rc := http.NewResponseController(w)
	_ = rc.SetWriteDeadline(time.Time{})

	w.Header().Set("Content-Type", "text/event-stream; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache, no-store")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	_, _ = io.WriteString(w, "event: connected\ndata: {\"stream\":\"logs\"}\n\n")
	for _, entry := range history {
		if payload, mErr := json.Marshal(entry); mErr == nil {
			_, _ = fmt.Fprintf(w, "id: %d\nevent: log\ndata: %s\n\n", entry.Seq, payload)
		}
	}
	flusher.Flush()

	if !follow {
		return
	}

	keepalive := time.NewTicker(20 * time.Second)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = io.WriteString(w, ": ping\n\n")
			flusher.Flush()
		case entry, open := <-ch:
			if !open {
				return
			}
			payload, mErr := json.Marshal(entry)
			if mErr != nil {
				continue
			}
			_, _ = fmt.Fprintf(w, "id: %d\nevent: log\ndata: %s\n\n", entry.Seq, payload)
			flusher.Flush()
		}
	}
}
