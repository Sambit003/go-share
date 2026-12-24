package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"go-share/internal/logging"
	"go-share/internal/termui"
)

func runLogs(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("logs", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		configPath string
		filePath   string
		remoteURL  string
		follow     bool
		lines      int
		levelStr   string
		grepStr    string
		sinceStr   string
		rawJSON    bool
		noColor    bool
		printPath  bool
		clearFile  bool
		opts       meshCLIOptions
	)
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&filePath, "file", "", "Explicit path to a server.log file")
	fs.StringVar(&remoteURL, "url", "", "Stream live logs from a remote (or local) node via authenticated SSE")
	fs.BoolVar(&follow, "f", false, "Follow live log output continuously (alias for --follow)")
	fs.BoolVar(&follow, "follow", false, "Follow live log output continuously")
	fs.IntVar(&lines, "n", 100, "Number of recent matching log lines to display (alias for --lines)")
	fs.IntVar(&lines, "lines", 100, "Number of recent matching log lines to display")
	fs.StringVar(&levelStr, "level", "debug", "Minimum log level filter (debug, info, warn, error)")
	fs.StringVar(&grepStr, "grep", "", "Case-insensitive substring filter across message and attributes")
	fs.StringVar(&sinceStr, "since", "", "Only display entries newer than duration (e.g. 10m, 1h)")
	fs.BoolVar(&rawJSON, "json", false, "Output raw JSONL log entries (ideal for jq)")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI color formatting")
	fs.BoolVar(&printPath, "path", false, "Print the resolved server log file path and exit")
	fs.BoolVar(&clearFile, "clear", false, "Truncate the local server log file and exit")
	fs.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT token for --url remote streaming")
	fs.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for --url remote streaming")
	fs.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for --url remote streaming")

	if err := fs.Parse(args); err != nil {
		return err
	}
	if lines < 0 {
		lines = 0
	}

	filter := logging.Filter{
		MinLevel: logging.ParseLevel(levelStr),
		Grep:     strings.TrimSpace(grepStr),
	}
	if strings.TrimSpace(sinceStr) != "" {
		d, err := time.ParseDuration(strings.TrimSpace(sinceStr))
		if err != nil || d <= 0 {
			return fmt.Errorf("invalid --since duration %q (example: 15m, 1h)", sinceStr)
		}
		filter.Since = time.Now().UTC().Add(-d)
	}

	useColor := !rawJSON && !noColor && shouldUseColor(out)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	if strings.TrimSpace(remoteURL) != "" {
		baseURL := strings.TrimRight(strings.TrimSpace(remoteURL), "/")
		return streamRemoteLogs(ctx, baseURL, opts, lines, follow, levelStr, grepStr, sinceStr, rawJSON, useColor, out)
	}

	resolvedLog := strings.TrimSpace(filePath)
	if resolvedLog == "" {
		_, _, _, pidFile, cfgLog := resolveDaemonPaths(configPath)
		if st, err := readDaemonState(pidFile); err == nil && strings.TrimSpace(st.LogFile) != "" {
			resolvedLog = st.LogFile
		} else {
			resolvedLog = cfgLog
		}
	}
	if resolvedLog == "" {
		return errors.New("file logging is disabled (LOG_FILE=off); pass --file PATH or --url URL")
	}

	if printPath {
		fmt.Fprintln(out, resolvedLog)
		return nil
	}
	if clearFile {
		if err := os.Truncate(resolvedLog, 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("clear log file %s: %w", resolvedLog, err)
		}
		ui := termui.NewWithOptions(out, noColor)
		if ui.Caps.IsTTY {
			fmt.Fprintf(out, "  %s Cleared log file: %s\n", ui.Signal("✓"), ui.Muted(resolvedLog))
		} else {
			fmt.Fprintf(out, "Cleared log file: %s\n", resolvedLog)
		}
		return nil
	}

	return tailLocalLogFile(ctx, resolvedLog, lines, follow, filter, rawJSON, useColor, out)
}

func isInteractiveTTY(w io.Writer) bool {
	return termui.IsTTY(w)
}

func shouldUseColor(w io.Writer) bool {
	return termui.Detect(w).Profile != termui.ProfileNone
}

func isAppleTerminal() bool {
	return termui.IsAppleTerminal(os.Getenv)
}

// supportsTrueColor reports whether the active terminal safely handles 24-bit
// TrueColor SGR escapes (38;2;... / 48;2;...). macOS Terminal.app
// (TERM_PROGRAM=Apple_Terminal) misparses 24-bit SGR sequences and must fall
// back to universal 256-color SGR escapes.
func supportsTrueColor() bool {
	return termui.SupportsTrueColor(os.Getenv)
}

func renderLogEntry(e logging.Entry, rawJSON, useColor bool, out io.Writer) {
	if rawJSON {
		if e.RawJSON != "" {
			fmt.Fprintln(out, e.RawJSON)
			return
		}
		if b, err := json.Marshal(e); err == nil {
			fmt.Fprintln(out, string(b))
		}
		return
	}
	profile := termui.ProfileNone
	if useColor {
		profile = termui.Detect(out).Profile
		if profile == termui.ProfileNone {
			if supportsTrueColor() {
				profile = termui.ProfileTrueColor
			} else {
				profile = termui.Profile256
			}
		}
	}
	fmt.Fprintln(out, logging.FormatPrettyWithProfile(e, profile))
}

func readLastLines(path string, maxLines int) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	if maxLines <= 0 {
		return nil, nil
	}
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
	ring := make([]string, 0, min(maxLines, 256))
	for sc.Scan() {
		line := sc.Text()
		if len(ring) < maxLines {
			ring = append(ring, line)
		} else {
			copy(ring, ring[1:])
			ring[len(ring)-1] = line
		}
	}
	return ring, sc.Err()
}

// tailLocalLogFile displays the last `tailLines` matching entries from path, and when follow is true,
// streams newly appended lines continuously while seamlessly surviving log file rotations and truncation.
func tailLocalLogFile(
	ctx context.Context,
	path string,
	tailLines int,
	follow bool,
	filter logging.Filter,
	rawJSON bool,
	useColor bool,
	out io.Writer,
) error {
	f, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) && follow {
			// Wait for log file creation if user starts `go-share logs -f` before server startup.
			if isInteractiveTTY(out) && !rawJSON {
				ui := termui.NewWithOptions(out, !useColor)
				ell := "…"
				if !ui.Caps.Unicode {
					ell = "..."
				}
				fmt.Fprintf(out, "  %s\n", ui.Muted("Waiting for "+path+ell))
			}
			for {
				select {
				case <-ctx.Done():
					return nil
				case <-time.After(200 * time.Millisecond):
				}
				f, err = os.Open(path)
				if err == nil {
					break
				}
			}
		} else {
			return fmt.Errorf("open log file %s: %w (tip: start server via `go-share serve` or `go-share start`)", path, err)
		}
	}

	// Read existing file to collect last tailLines matching entries and record current byte offset.
	var matched []logging.Entry
	reader := bufio.NewReaderSize(f, 64<<10)
	var offset int64
	for {
		line, rErr := reader.ReadString('\n')
		if len(line) > 0 {
			offset += int64(len(line))
			if e, ok := logging.ParseEntry(line); ok && filter.Matches(e) {
				if tailLines > 0 {
					if len(matched) < tailLines {
						matched = append(matched, e)
					} else {
						copy(matched, matched[1:])
						matched[len(matched)-1] = e
					}
				}
			}
		}
		if rErr != nil {
			break
		}
	}
	curInfo, _ := f.Stat()
	_ = f.Close()

	for _, e := range matched {
		renderLogEntry(e, rawJSON, useColor, out)
	}
	if !follow {
		return nil
	}

	ticker := time.NewTicker(150 * time.Millisecond)
	defer ticker.Stop()

	const maxPartialLineBytes = 1 << 20 // 1 MiB cap against unbounded newline-free lines
	var partial string
	emitChunk := func(chunk []byte) {
		if len(chunk) == 0 {
			return
		}
		data := partial + string(chunk)
		for {
			idx := strings.IndexByte(data, '\n')
			if idx < 0 {
				if len(data) > maxPartialLineBytes {
					// Flush oversized newline-free segment to keep memory O(1).
					partial = ""
				} else {
					partial = data
				}
				break
			}
			line := data[:idx]
			data = data[idx+1:]
			if e, ok := logging.ParseEntry(line); ok && filter.Matches(e) {
				renderLogEntry(e, rawJSON, useColor, out)
			}
		}
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			st, statErr := os.Stat(path)
			if statErr != nil {
				continue
			}
			// Detect rotation (different file identity) or truncation (smaller size).
			rotated := curInfo == nil || !os.SameFile(curInfo, st) || st.Size() < offset
			if rotated {
				// Drain any final lines written to the just-rotated .1 file before resetting offset to 0.
				if curInfo != nil {
					if st1, err1 := os.Stat(path + ".1"); err1 == nil && os.SameFile(curInfo, st1) && st1.Size() > offset {
						if rf1, oErr := os.Open(path + ".1"); oErr == nil {
							if _, sErr := rf1.Seek(offset, io.SeekStart); sErr == nil {
								tailBytes, _ := io.ReadAll(io.LimitReader(rf1, 4<<20))
								emitChunk(tailBytes)
							}
							_ = rf1.Close()
						}
					}
				}
				offset = 0
				partial = ""
				curInfo = st
			}
			if st.Size() <= offset {
				continue
			}
			rf, openErr := os.Open(path)
			if openErr != nil {
				continue
			}
			if _, sErr := rf.Seek(offset, io.SeekStart); sErr != nil {
				_ = rf.Close()
				continue
			}
			chunk, _ := io.ReadAll(io.LimitReader(rf, 4<<20))
			_ = rf.Close()
			if len(chunk) == 0 {
				continue
			}
			offset += int64(len(chunk))
			emitChunk(chunk)
		}
	}
}

func streamRemoteLogs(
	ctx context.Context,
	baseURL string,
	opts meshCLIOptions,
	tailLines int,
	follow bool,
	levelStr string,
	grepStr string,
	sinceStr string,
	rawJSON bool,
	useColor bool,
	out io.Writer,
) error {
	authClient := newLANHTTPClient(15 * time.Second)
	token, err := resolveAuthToken(ctx, authClient, baseURL, opts)
	if err != nil {
		return err
	}

	qs := url.Values{}
	qs.Set("tail", strconv.Itoa(tailLines))
	qs.Set("follow", strconv.FormatBool(follow))
	if strings.TrimSpace(levelStr) != "" {
		qs.Set("level", strings.TrimSpace(levelStr))
	}
	if strings.TrimSpace(grepStr) != "" {
		qs.Set("grep", strings.TrimSpace(grepStr))
	}
	if strings.TrimSpace(sinceStr) != "" {
		qs.Set("since", strings.TrimSpace(sinceStr))
	}

	endpoint := baseURL + "/api/v1/system/logs/stream?" + qs.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")

	streamClient := newLANHTTPClient(0)
	resp, err := streamClient.Do(req)
	if err != nil {
		return fmt.Errorf("connect to remote log stream %s: %w", baseURL, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("remote log stream rejected (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
	curEvent := ""
	for sc.Scan() {
		line := sc.Text()
		switch {
		case strings.HasPrefix(line, "event:"):
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			if curEvent != "log" {
				continue
			}
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			var e logging.Entry
			if err := json.Unmarshal([]byte(payload), &e); err == nil {
				renderLogEntry(e, rawJSON, useColor, out)
			}
		case line == "":
			curEvent = ""
		}
	}
	if ctx.Err() != nil {
		return nil
	}
	return sc.Err()
}
