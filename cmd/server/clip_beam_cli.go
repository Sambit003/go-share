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
	"strings"
	"sync"
	"syscall"
	"time"

	"go-share/internal/clipbridge"
	"go-share/internal/clipboard"
)

const maxClipboardSyncBytes = clipboard.MaxSnippetBytes

type osClipboardAdapter struct {
	read         func(ctx context.Context) (string, error)
	write        func(ctx context.Context, text string) error
	readPayload  func(ctx context.Context) (*clipbridge.Payload, error)
	writePayload func(ctx context.Context, p clipbridge.Payload) error
	seqNum       func() (uint32, bool)
	name         string
}

func defaultOSClipboard() osClipboardAdapter {
	native := clipbridge.DefaultAdapter()
	return osClipboardAdapter{
		name:         native.Name(),
		seqNum:       native.SequenceNumber,
		readPayload:  native.Read,
		writePayload: native.Write,
		read: func(ctx context.Context) (string, error) {
			p, err := native.Read(ctx)
			if err != nil || p == nil {
				return "", err
			}
			return p.Text, nil
		},
		write: func(ctx context.Context, text string) error {
			return native.Write(ctx, clipbridge.Payload{Kind: clipboard.KindText, Text: text})
		},
	}
}

type cliTokenSession struct {
	mu           sync.Mutex
	accessToken  string
	refreshToken string
	client       *http.Client
	baseURL      string
}

func (s *cliTokenSession) Token() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.accessToken
}

func (s *cliTokenSession) Refresh(ctx context.Context) (string, error) {
	s.mu.Lock()
	rt := s.refreshToken
	s.mu.Unlock()
	if rt == "" {
		return "", errors.New("no refresh token available to renew expired CLI session")
	}
	body, err := json.Marshal(map[string]string{"refresh_token": rt})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(s.baseURL, "/")+"/api/v1/auth/refresh", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("refresh failed (HTTP %d)", resp.StatusCode)
	}
	var out struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
		} `json:"tokens"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return "", err
	}
	if out.Tokens.AccessToken == "" {
		return "", errors.New("refresh response missing access_token")
	}
	s.mu.Lock()
	s.accessToken = out.Tokens.AccessToken
	if out.Tokens.RefreshToken != "" {
		s.refreshToken = out.Tokens.RefreshToken
	}
	s.mu.Unlock()
	return out.Tokens.AccessToken, nil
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
	fs.DurationVar(&interval, "interval", 200*time.Millisecond, "Local OS clipboard check interval")
	fs.Int64Var(&ttlSeconds, "ttl", 1800, "Synced snippet TTL in seconds")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if interval < 100*time.Millisecond {
		interval = 100 * time.Millisecond
	}

	baseURL, _ := resolveLocalServerURL(opts.target, configPath)
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	client := newLANHTTPClient(15 * time.Second)
	accessTok, refreshTok, err := resolveAuthTokenPair(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}
	sess := &cliTokenSession{
		accessToken:  accessTok,
		refreshToken: refreshTok,
		client:       client,
		baseURL:      baseURL,
	}

	adapter := defaultOSClipboard()
	return runClipboardBridgeWithSession(ctx, client, baseURL, sess, interval, ttlSeconds, adapter, out, errOut)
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
	sess := &cliTokenSession{accessToken: token, client: client, baseURL: baseURL}
	return runClipboardBridgeWithSession(ctx, client, baseURL, sess, interval, ttlSeconds, adapter, out, errOut)
}

func runClipboardBridgeWithSession(
	ctx context.Context,
	client *http.Client,
	baseURL string,
	sess *cliTokenSession,
	interval time.Duration,
	ttlSeconds int64,
	adapter osClipboardAdapter,
	out, errOut io.Writer,
) error {
	var (
		mu         sync.Mutex
		outMu      sync.Mutex
		lastHash   string
		lastSeq    uint32
		hasSeq     bool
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

	readOS := func(c context.Context) (*clipbridge.Payload, error) {
		if adapter.readPayload != nil {
			return adapter.readPayload(c)
		}
		txt, err := adapter.read(c)
		if err != nil {
			return nil, err
		}
		if txt == "" {
			return nil, clipbridge.ErrEmpty
		}
		p := &clipbridge.Payload{Kind: clipboard.KindText, MimeType: "text/plain; charset=utf-8", Text: txt}
		p.ComputeHash()
		return p, nil
	}
	writeOS := func(c context.Context, p clipbridge.Payload) error {
		if adapter.writePayload != nil {
			return adapter.writePayload(c, p)
		}
		if p.Kind != clipboard.KindText {
			return nil
		}
		return adapter.write(c, p.Text)
	}

	if adapter.seqNum != nil {
		if seq, ok := adapter.seqNum(); ok {
			lastSeq = seq
			hasSeq = true
		}
	}
	if initial, err := readOS(ctx); err == nil && initial != nil {
		lastHash = initial.ComputeHash()
	}

	applyRemote := func() {
		p, found, err := fetchRemoteClipboardPayloadWithSession(ctx, client, baseURL, sess)
		if err != nil || !found || p == nil {
			return
		}
		h := p.ComputeHash()
		mu.Lock()
		if h == lastHash {
			mu.Unlock()
			return
		}
		lastHash = h
		mu.Unlock()
		if err := writeOS(ctx, *p); err != nil {
			logErr("clip sync write warning: %v\n", err)
			return
		}
		if adapter.seqNum != nil {
			if seq, ok := adapter.seqNum(); ok {
				mu.Lock()
				lastSeq = seq
				hasSeq = true
				mu.Unlock()
			}
		}
		if p.Kind == clipboard.KindImage {
			logOut("  [<-] Pulled %d-byte %s from LAN clipboard\n", len(p.Data), p.MimeType)
		} else {
			logOut("  [<-] Pulled %d bytes from LAN clipboard\n", len(p.Text))
		}
	}

	// Background SSE listener with automatic JWT refresh on 401 so sync runs indefinitely.
	sseClient := newLANHTTPClient(0)
	sseDone := make(chan struct{})
	go func() {
		defer close(sseDone)
		for {
			if ctx.Err() != nil {
				return
			}
			err := listenClipboardSSE(ctx, sseClient, baseURL, sess.Token(), applyRemote)
			if err != nil && strings.Contains(err.Error(), "HTTP 401") {
				if _, rErr := sess.Refresh(ctx); rErr != nil {
					logErr("clip sync token refresh warning: %v\n", rErr)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()

	// Proactive background token renewal every 10 minutes when a refresh token is held.
	refreshTicker := time.NewTicker(10 * time.Minute)
	defer refreshTicker.Stop()

	adapterName := adapter.name
	if adapterName == "" {
		adapterName = "OS clipboard"
	}
	logOut("Live OS clipboard bridge active (%s · %s, interval=%s). Press Ctrl+C to stop.\n", baseURL, adapterName, interval)
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			<-sseDone
			logOut("Clipboard bridge stopped.\n")
			return nil
		case <-refreshTicker.C:
			_, _ = sess.Refresh(ctx)
		case <-ticker.C:
			if adapter.seqNum != nil {
				if seq, ok := adapter.seqNum(); ok {
					mu.Lock()
					unchanged := hasSeq && seq == lastSeq
					if !unchanged {
						lastSeq = seq
						hasSeq = true
					}
					mu.Unlock()
					if unchanged {
						continue
					}
				}
			}
			p, err := readOS(ctx)
			if err != nil {
				if errors.Is(err, clipbridge.ErrConcealed) {
					logOut("  [skip] Ignored password-manager concealed clipboard entry\n")
				}
				continue
			}
			if p == nil {
				continue
			}
			if p.Kind == clipboard.KindText && (p.Text == "" || len(p.Text) > maxClipboardSyncBytes) {
				continue
			}
			if p.Kind == clipboard.KindImage && (len(p.Data) == 0 || len(p.Data) > clipboard.MaxImageBytes) {
				continue
			}
			h := p.ComputeHash()
			mu.Lock()
			changed := h != lastHash
			if changed {
				lastHash = h
			}
			mu.Unlock()
			if !changed {
				continue
			}
			if err := pushRemoteClipboardPayloadWithSession(ctx, client, baseURL, sess, *p, ttlSeconds, true); err != nil {
				logErr("clip sync push warning: %v\n", err)
				continue
			}
			if p.Kind == clipboard.KindImage {
				logOut("  [->] Broadcasted %d-byte %s to LAN clipboard\n", len(p.Data), p.MimeType)
			} else {
				logOut("  [->] Broadcasted %d bytes to LAN clipboard\n", len(p.Text))
			}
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

func fetchRemoteClipboardPayloadWithSession(ctx context.Context, client *http.Client, baseURL string, sess *cliTokenSession) (*clipbridge.Payload, bool, error) {
	p, found, status, err := fetchRemoteClipboardPayload(ctx, client, baseURL, sess.Token())
	if status == http.StatusUnauthorized {
		if _, rErr := sess.Refresh(ctx); rErr == nil {
			p, found, _, err = fetchRemoteClipboardPayload(ctx, client, baseURL, sess.Token())
		}
	}
	return p, found, err
}

func fetchRemoteClipboardPayload(ctx context.Context, client *http.Client, baseURL, token string) (*clipbridge.Payload, bool, int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/clipboard", nil)
	if err != nil {
		return nil, false, 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return nil, false, 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return nil, false, resp.StatusCode, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, false, resp.StatusCode, fmt.Errorf("get clipboard failed (HTTP %d)", resp.StatusCode)
	}
	var snip struct {
		ID       string `json:"id"`
		Kind     string `json:"kind"`
		MimeType string `json:"mime_type"`
		Text     string `json:"text"`
		SHA256   string `json:"sha256"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&snip); err != nil {
		return nil, false, resp.StatusCode, err
	}
	if snip.Kind == clipboard.KindImage && snip.ID != "" {
		imgReq, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/api/v1/clipboard/items/"+snip.ID+"/content", nil)
		if err != nil {
			return nil, false, 0, err
		}
		imgReq.Header.Set("Authorization", "Bearer "+token)
		imgResp, err := client.Do(imgReq)
		if err != nil {
			return nil, false, 0, err
		}
		defer imgResp.Body.Close()
		if imgResp.StatusCode != http.StatusOK {
			return nil, false, imgResp.StatusCode, fmt.Errorf("get clipboard image failed (HTTP %d)", imgResp.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(imgResp.Body, clipboard.MaxImageBytes+1))
		if err != nil || len(data) == 0 || len(data) > clipboard.MaxImageBytes {
			return nil, false, imgResp.StatusCode, err
		}
		p := &clipbridge.Payload{Kind: clipboard.KindImage, MimeType: snip.MimeType, Data: data, SHA256: snip.SHA256}
		p.ComputeHash()
		return p, true, http.StatusOK, nil
	}
	if snip.Text == "" {
		return nil, false, http.StatusOK, nil
	}
	p := &clipbridge.Payload{Kind: clipboard.KindText, MimeType: "text/plain; charset=utf-8", Text: snip.Text, SHA256: snip.SHA256}
	p.ComputeHash()
	return p, true, http.StatusOK, nil
}

func pushRemoteClipboardPayloadWithSession(ctx context.Context, client *http.Client, baseURL string, sess *cliTokenSession, p clipbridge.Payload, ttlSeconds int64, gossip bool) error {
	status, err := pushRemoteClipboardPayload(ctx, client, baseURL, sess.Token(), p, ttlSeconds, gossip)
	if status == http.StatusUnauthorized {
		if _, rErr := sess.Refresh(ctx); rErr == nil {
			_, err = pushRemoteClipboardPayload(ctx, client, baseURL, sess.Token(), p, ttlSeconds, gossip)
		}
	}
	return err
}

func pushRemoteClipboardPayload(ctx context.Context, client *http.Client, baseURL, token string, p clipbridge.Payload, ttlSeconds int64, gossip bool) (int, error) {
	if p.Kind == clipboard.KindImage && len(p.Data) > 0 {
		u := fmt.Sprintf("%s/api/v1/clipboard/image?ttl_seconds=%d&gossip=%t", strings.TrimRight(baseURL, "/"), ttlSeconds, gossip)
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(p.Data))
		if err != nil {
			return 0, err
		}
		mt := p.MimeType
		if mt == "" {
			mt = "image/png"
		}
		req.Header.Set("Content-Type", mt)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
			msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return resp.StatusCode, fmt.Errorf("set clipboard image failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
		}
		return resp.StatusCode, nil
	}
	err := pushRemoteClipboard(ctx, client, baseURL, token, p.Text, ttlSeconds, gossip)
	if err != nil && strings.Contains(err.Error(), "HTTP 401") {
		return http.StatusUnauthorized, err
	}
	return http.StatusCreated, err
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

func hasCommand(name string) bool {
	_, err := exec.LookPath(name)
	return err == nil
}
