package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"
)

const maxClipboardSyncBytes = 64 << 10

type osClipboardAdapter struct {
	read  func(ctx context.Context) (string, error)
	write func(ctx context.Context, text string) error
}

func defaultOSClipboard() osClipboardAdapter {
	return osClipboardAdapter{
		read:  readSystemClipboard,
		write: writeSystemClipboard,
	}
}

func runClip(args []string, in io.Reader, out, errOut io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "Usage: go-share clip <sync|get|set> [flags]")
		return errors.New("expected subcommand: sync, get, or set")
	}
	switch args[0] {
	case "sync":
		return runClipSync(args[1:], out, errOut)
	case "get":
		return runClipGet(args[1:], out, errOut)
	case "set":
		return runClipSet(args[1:], in, out, errOut)
	default:
		fmt.Fprintln(errOut, "Usage: go-share clip <sync|get|set> [flags]")
		return fmt.Errorf("unknown clip subcommand %q", args[0])
	}
}

func runClipGet(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("clip get", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var opts meshCLIOptions
	var configPath string
	fs.StringVar(&opts.target, "url", "", "Go-Share server URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN)")
	fs.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token is not set")
	fs.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login if --token is not set")
	if err := fs.Parse(args); err != nil {
		return err
	}

	baseURL, _ := resolveLocalServerURL(opts.target, configPath)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := newLANHTTPClient(15 * time.Second)
	token, err := resolveAuthToken(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}
	text, found, err := fetchRemoteClipboard(ctx, client, baseURL, token)
	if err != nil {
		return err
	}
	if !found {
		return errors.New("LAN clipboard is empty")
	}
	_, err = io.WriteString(out, text)
	return err
}

func runClipSet(args []string, in io.Reader, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("clip set", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var opts meshCLIOptions
	var configPath string
	var ttlSeconds int64
	var gossip bool
	fs.StringVar(&opts.target, "url", "", "Go-Share server URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN)")
	fs.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token is not set")
	fs.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login if --token is not set")
	fs.Int64Var(&ttlSeconds, "ttl", 900, "Clipboard snippet TTL in seconds")
	fs.BoolVar(&gossip, "gossip", true, "Broadcast snippet to all paired LAN nodes")
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	var text string
	if fs.NArg() > 0 {
		text = strings.Join(fs.Args(), " ")
	} else {
		raw, err := io.ReadAll(io.LimitReader(in, maxClipboardSyncBytes+1))
		if err != nil {
			return err
		}
		if len(raw) > maxClipboardSyncBytes {
			return fmt.Errorf("clipboard text exceeds %d bytes", maxClipboardSyncBytes)
		}
		text = string(raw)
	}
	if strings.TrimSpace(text) == "" {
		return errors.New("clipboard text cannot be empty")
	}

	baseURL, _ := resolveLocalServerURL(opts.target, configPath)
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	client := newLANHTTPClient(15 * time.Second)
	token, err := resolveAuthToken(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}
	if err := pushRemoteClipboard(ctx, client, baseURL, token, text, ttlSeconds, gossip); err != nil {
		return err
	}
	fmt.Fprintf(out, "Updated LAN clipboard (%d bytes, gossip=%v).\n", len(text), gossip)
	return nil
}

func runClipSync(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("clip sync", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var opts meshCLIOptions
	var configPath string
	var interval time.Duration
	var ttlSeconds int64
	fs.StringVar(&opts.target, "url", "", "Go-Share server URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN)")
	fs.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token is not set")
	fs.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login if --token is not set")
	fs.DurationVar(&interval, "interval", 1*time.Second, "Local OS clipboard poll interval")
	fs.Int64Var(&ttlSeconds, "ttl", 1800, "Synced snippet TTL in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if interval < 250*time.Millisecond {
		interval = 250 * time.Millisecond
	}

	baseURL, _ := resolveLocalServerURL(opts.target, configPath)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := newLANHTTPClient(15 * time.Second)
	token, err := resolveAuthToken(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}

	adapter := defaultOSClipboard()
	return runClipboardBridge(ctx, client, baseURL, token, interval, ttlSeconds, adapter, out, errOut)
}

func runClipboardBridge(
	ctx context.Context,
	client *http.Client,
	baseURL, token string,
	interval time.Duration,
	ttlSeconds int64,
	adapter osClipboardAdapter,
	out, errOut io.Writer,
) error {
	var (
		mu       sync.Mutex
		outMu    sync.Mutex
		lastHash string
	)
	logOut := func(format string, args ...any) {
		outMu.Lock()
		fmt.Fprintf(out, format, args...)
		outMu.Unlock()
	}
	logErr := func(format string, args ...any) {
		outMu.Lock()
		fmt.Fprintf(errOut, format, args...)
		outMu.Unlock()
	}

	if initial, err := adapter.read(ctx); err == nil && initial != "" {
		lastHash = sha256Hex(initial)
	}

	applyRemote := func() {
		text, found, err := fetchRemoteClipboard(ctx, client, baseURL, token)
		if err != nil || !found || text == "" {
			return
		}
		h := sha256Hex(text)
		mu.Lock()
		if h == lastHash {
			mu.Unlock()
			return
		}
		lastHash = h
		mu.Unlock()
		if err := adapter.write(ctx, text); err != nil {
			logErr("clip sync write warning: %v\n", err)
			return
		}
		logOut("  [<-] Pulled %d bytes from LAN clipboard\n", len(text))
	}

	// Background SSE listener for instant remote clipboard updates from paired peers.
	sseClient := newLANHTTPClient(0) // No overall timeout on long-lived SSE stream.
	sseDone := make(chan struct{})
	go func() {
		defer close(sseDone)
		for {
			if ctx.Err() != nil {
				return
			}
			_ = listenClipboardSSE(ctx, sseClient, baseURL, token, applyRemote)
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()

	logOut("Live OS clipboard bridge active (%s, interval=%s). Press Ctrl+C to stop.\n", baseURL, interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			<-sseDone
			logOut("Clipboard bridge stopped.\n")
			return nil
		case <-ticker.C:
			text, err := adapter.read(ctx)
			if err != nil || text == "" || len(text) > maxClipboardSyncBytes {
				continue
			}
			h := sha256Hex(text)
			mu.Lock()
			changed := h != lastHash
			if changed {
				lastHash = h
			}
			mu.Unlock()
			if !changed {
				continue
			}
			if err := pushRemoteClipboard(ctx, client, baseURL, token, text, ttlSeconds, true); err != nil {
				logErr("clip sync push warning: %v\n", err)
				continue
			}
			logOut("  [->] Broadcasted %d bytes to LAN clipboard\n", len(text))
		}
	}
}

func listenClipboardSSE(ctx context.Context, client *http.Client, baseURL, token string, onUpdate func()) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/events", nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "text/event-stream")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("SSE HTTP %d", resp.StatusCode)
	}
	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 16<<10), 256<<10)
	curEvent := ""
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "event:") {
			curEvent = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		} else if line == "" {
			if curEvent == "clipboard.updated" {
				onUpdate()
			}
			curEvent = ""
		}
	}
	return scanner.Err()
}

func fetchRemoteClipboard(ctx context.Context, client *http.Client, baseURL, token string) (string, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/clipboard", nil)
	if err != nil {
		return "", false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return "", false, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return "", false, nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", false, fmt.Errorf("get clipboard failed (HTTP %d)", resp.StatusCode)
	}
	var snip struct {
		Text string `json:"text"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&snip); err != nil {
		return "", false, err
	}
	return snip.Text, true, nil
}

func pushRemoteClipboard(ctx context.Context, client *http.Client, baseURL, token, text string, ttlSeconds int64, gossip bool) error {
	body, err := json.Marshal(map[string]any{
		"text":        text,
		"ttl_seconds": ttlSeconds,
		"gossip":      gossip,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/clipboard", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("set clipboard failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	return nil
}

func runBeam(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("beam", flag.ContinueOnError)
	fs.SetOutput(errOut)
	var (
		opts       meshCLIOptions
		configPath string
		serverURL  string
		targetNode string
		title      string
		note       string
		allPeers   bool
	)
	fs.StringVar(&serverURL, "url", "", "Local Go-Share server URL (auto-detected from config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&targetNode, "to", "", "Target paired node ID (defaults to all paired nodes when omitted or --all)")
	fs.BoolVar(&allPeers, "all", false, "Beam to all paired nodes")
	fs.StringVar(&title, "title", "", "Optional display title for the beamed link/note")
	fs.StringVar(&note, "note", "", "Optional note text alongside or instead of a URL")
	fs.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN)")
	fs.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token is not set")
	fs.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login if --token is not set")
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	beamURL := ""
	if fs.NArg() > 0 {
		arg := strings.TrimSpace(fs.Arg(0))
		if strings.HasPrefix(arg, "http://") || strings.HasPrefix(arg, "https://") {
			beamURL = arg
		} else if note == "" {
			note = strings.Join(fs.Args(), " ")
		}
	}
	if beamURL == "" && strings.TrimSpace(note) == "" {
		return errors.New("usage: go-share beam <https://url-or-note> [--to NODE_ID | --all] [--title TITLE]")
	}

	baseURL, _ := resolveLocalServerURL(serverURL, configPath)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	client := newLANHTTPClient(20 * time.Second)
	token, err := resolveAuthToken(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}

	payload, err := json.Marshal(map[string]any{
		"url":            beamURL,
		"title":          title,
		"note":           note,
		"target_node_id": targetNode,
		"all":            allPeers || strings.TrimSpace(targetNode) == "",
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/mesh/beam", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("beam request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("beam failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var res struct {
		TotalPeers int      `json:"total_peers"`
		Delivered  []string `json:"delivered"`
		Failed     []any    `json:"failed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&res); err != nil {
		return err
	}
	fmt.Fprintf(out, "Beamed to %d/%d paired node(s) (failed=%d).\n", len(res.Delivered), res.TotalPeers, len(res.Failed))
	return nil
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func readSystemClipboard(ctx context.Context) (string, error) {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"[Console]::OutputEncoding=[System.Text.Encoding]::UTF8; Get-Clipboard -Raw")
	case "darwin":
		cmd = exec.CommandContext(cctx, "pbpaste")
	default:
		switch {
		case hasCommand("wl-paste"):
			cmd = exec.CommandContext(cctx, "wl-paste", "--no-newline")
		case hasCommand("xclip"):
			cmd = exec.CommandContext(cctx, "xclip", "-o", "-selection", "clipboard")
		case hasCommand("xsel"):
			cmd = exec.CommandContext(cctx, "xsel", "-ob")
		default:
			return "", errors.New("no clipboard utility found (install wl-clipboard, xclip, or xsel)")
		}
	}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(out), "\r\n"), nil
}

func writeSystemClipboard(ctx context.Context, text string) error {
	cctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.CommandContext(cctx, "powershell", "-NoProfile", "-NonInteractive", "-Command",
			"[Console]::InputEncoding=[System.Text.Encoding]::UTF8; [Console]::In.ReadToEnd() | Set-Clipboard")
	case "darwin":
		cmd = exec.CommandContext(cctx, "pbcopy")
	default:
		switch {
		case hasCommand("wl-copy"):
			cmd = exec.CommandContext(cctx, "wl-copy")
		case hasCommand("xclip"):
			cmd = exec.CommandContext(cctx, "xclip", "-i", "-selection", "clipboard")
		case hasCommand("xsel"):
			cmd = exec.CommandContext(cctx, "xsel", "-ib")
		default:
			return errors.New("no clipboard utility found (install wl-clipboard, xclip, or xsel)")
		}
	}
	cmd.Stdin = strings.NewReader(text)
	return cmd.Run()
}

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
