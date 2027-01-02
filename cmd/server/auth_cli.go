package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"go-share/internal/cli"
	"go-share/internal/config"
	"go-share/internal/service"
	"go-share/internal/termui"
)

const (
	cliRefreshCookieName      = "goshare_refresh"
	cliRefreshCookieChunkPref = "goshare_refresh."
	cliRefreshCookieChunkSize = 3000
	cliRefreshCookieMaxChunks = 8
	cliTokenExpiryLeeway      = 30 * time.Second
)

var (
	errLocalSetupRequired   = errors.New("no account created yet")
	errLocalAuthNotLoopback = errors.New("target server URL is not loopback")
	errLocalAuthPortMismatch = errors.New("target server port does not match running local daemon")
	errLocalAuthDisabled    = errors.New("local CLI auto-auth is disabled")
)

// runLogin authenticates with a Go-Share server and persists credentials to credentials.json (0600).
func runLogin(args []string) error {
	return runLoginIO(args, os.Stdin, os.Stdout, os.Stderr)
}

func runLoginIO(args []string, in io.Reader, out, errOut io.Writer) error {
	return runLoginWithUI(args, in, termui.New(out), termui.New(errOut))
}

func runLoginWithUI(args []string, in io.Reader, ui, errUI *termui.Renderer) error {
	if ui == nil {
		ui = termui.NewPlain(io.Discard)
	}
	if errUI == nil {
		errUI = termui.NewPlain(io.Discard)
	}
	fs := flag.NewFlagSet("login", flag.ContinueOnError)
	fs.SetOutput(errUI.Out)

	var (
		baseURL       string
		configPath    string
		email         string
		passwordStdin bool
		caPath        string
		insecure      bool
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from local config if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to local configuration file")
	fs.StringVar(&email, "email", "", "Account email (prompted interactively if omitted)")
	fs.BoolVar(&passwordStdin, "password-stdin", false, "Read account password from stdin without prompting")
	fs.StringVar(&caPath, "ca", "", "Path to Root CA PEM certificate to trust for this server")
	fs.BoolVar(&insecure, "insecure", false, "Skip TLS certificate verification (for local testing only)")

	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	targetURL, _ := resolveLocalServerURL(baseURL, configPath)
	normURL, err := cli.NormalizeServerURL(targetURL)
	if err != nil {
		return err
	}

	effectiveCAPath := strings.TrimSpace(caPath)
	if effectiveCAPath == "" && !insecure {
		if existingStore, lErr := cli.LoadStore(); lErr == nil {
			if prev, ok := existingStore.Get(normURL); ok && prev.CAPath != "" {
				effectiveCAPath = prev.CAPath
			}
		}
	}
	var persistedCAPath string
	if effectiveCAPath != "" && !insecure {
		absCA, caErr := cli.ValidateCAPath(effectiveCAPath)
		if caErr != nil {
			return fmt.Errorf("read CA certificate %s: %w", effectiveCAPath, caErr)
		}
		effectiveCAPath = absCA
		persistedCAPath = absCA
	}

	client, err := newCLIHTTPClient(20*time.Second, effectiveCAPath, insecure, configPath)
	if err != nil {
		return err
	}

	email = strings.TrimSpace(email)
	if email == "" && passwordStdin {
		return errors.New("--email is required when using --password-stdin\nhint: pass --email <account@host> alongside --password-stdin")
	}

	prompting := email == "" || !passwordStdin
	if prompting && errUI.Caps.IsTTY {
		errUI.Header("Sign In", "")
		errUI.KV([]termui.KVRow{
			{Key: "Server", Value: normURL, Bold: true},
		})
		fmt.Fprintln(errUI.Out)
	}

	emailPrompt := "Email: "
	passPrompt := "Password: "
	if errUI.Caps.IsTTY {
		emailPrompt = "  Email: "
		passPrompt = "  Password: "
	}

	if email == "" {
		email, err = cli.ReadLine(in, errUI.Out, emailPrompt)
		if err != nil {
			return fmt.Errorf("read email: %w", err)
		}
		if email == "" {
			return errors.New("email is required")
		}
	}

	var password string
	if passwordStdin {
		password, err = cli.ReadPassword(in, nil, "")
	} else {
		password, err = cli.ReadPassword(in, errUI.Out, passPrompt)
	}
	if err != nil {
		return fmt.Errorf("read password: %w", err)
	}
	if password == "" {
		return errors.New("password is required")
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	entry, err := performCLILogin(ctx, client, normURL, email, password)
	if err != nil {
		return err
	}
	entry.CAPath = persistedCAPath

	store, err := cli.LoadStore()
	if err != nil {
		return fmt.Errorf("load credential store: %w", err)
	}
	if err := store.Set(entry); err != nil {
		return fmt.Errorf("store credentials: %w", err)
	}
	if err := store.Save(); err != nil {
		return fmt.Errorf("save credentials: %w", err)
	}

	safeURL := termui.Sanitize(entry.ServerURL)
	safeEmail := termui.Sanitize(entry.Email)
	safePath := termui.Sanitize(store.Path())
	if ui.Caps.IsTTY {
		check := "✓"
		if !ui.Caps.Unicode {
			check = "OK"
		}
		fmt.Fprintf(ui.Out, "\n  %s Logged in to %s as %s\n",
			ui.Signal(check),
			ui.Bold(safeURL),
			ui.Bold(safeEmail),
		)
		ui.KV([]termui.KVRow{
			{Key: "  Credentials", Value: fmt.Sprintf("%s — private (0600)", safePath), Tone: termui.TokenZinc},
		})
	} else {
		fmt.Fprintf(ui.Out, "Logged in to %s as %s (saved to %s)\n", safeURL, safeEmail, safePath)
	}
	return nil
}

// runLogout calls POST /api/v1/auth/logout best-effort and removes saved credentials from credentials.json.
func runLogout(args []string) error {
	return runLogoutIO(args, os.Stdout, os.Stderr)
}

func runLogoutIO(args []string, out, errOut io.Writer) error {
	return runLogoutWithUI(args, termui.New(out), termui.New(errOut))
}

func runLogoutWithUI(args []string, ui, errUI *termui.Renderer) error {
	if ui == nil {
		ui = termui.NewPlain(io.Discard)
	}
	if errUI == nil {
		errUI = termui.NewPlain(io.Discard)
	}
	fs := flag.NewFlagSet("logout", flag.ContinueOnError)
	fs.SetOutput(errUI.Out)

	var (
		baseURL    string
		logoutAll  bool
		configPath string
		caPath     string
		insecure   bool
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected from local config if omitted)")
	fs.BoolVar(&logoutAll, "all", false, "Log out and remove saved credentials for all servers")
	fs.StringVar(&configPath, "config", "", "Path to local configuration file")
	fs.StringVar(&caPath, "ca", "", "Path to Root CA PEM certificate to trust for this server")
	fs.BoolVar(&insecure, "insecure", false, "Skip TLS certificate verification (for local testing only)")

	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	store, err := cli.LoadStore()
	if err != nil {
		return fmt.Errorf("load credential store: %w", err)
	}
	client, err := newCLIHTTPClient(10*time.Second, caPath, insecure, configPath)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	check := "✓"
	if !ui.Caps.Unicode {
		check = "OK"
	}

	if logoutAll {
		entries := store.List()
		for _, entry := range entries {
			entryClient := client
			if strings.TrimSpace(caPath) == "" && !insecure && entry.CAPath != "" {
				if c, cErr := newCLIHTTPClient(10*time.Second, entry.CAPath, false, configPath); cErr == nil {
					entryClient = c
				}
			}
			bestEffortRemoteLogout(ctx, entryClient, entry)
		}
		removed := store.DeleteAll()
		if removed == 0 {
			if ui.Caps.IsTTY {
				fmt.Fprintf(ui.Out, "  %s\n", ui.Muted("No saved credentials found."))
			} else {
				fmt.Fprintln(ui.Out, "No saved credentials found.")
			}
			return nil
		}
		if err := store.Save(); err != nil {
			return fmt.Errorf("save credentials: %w", err)
		}
		if ui.Caps.IsTTY {
			fmt.Fprintf(ui.Out, "  %s Logged out from %s.\n", ui.Signal(check), ui.Bold(fmt.Sprintf("%d server(s)", removed)))
		} else {
			fmt.Fprintf(ui.Out, "Logged out from %d server(s).\n", removed)
		}
		return nil
	}

	targetURL, _ := resolveLocalServerURL(baseURL, configPath)
	normURL, err := cli.NormalizeServerURL(targetURL)
	if err != nil {
		return err
	}
	safeURL := termui.Sanitize(normURL)
	entry, ok := store.Get(normURL)
	if !ok {
		if ui.Caps.IsTTY {
			fmt.Fprintf(ui.Out, "  %s\n", ui.Muted(fmt.Sprintf("No saved credentials for %s.", safeURL)))
		} else {
			fmt.Fprintf(ui.Out, "No saved credentials for %s.\n", safeURL)
		}
		return nil
	}
	entryClient := client
	if strings.TrimSpace(caPath) == "" && !insecure && entry.CAPath != "" {
		if c, cErr := newCLIHTTPClient(10*time.Second, entry.CAPath, false, configPath); cErr == nil {
			entryClient = c
		}
	}
	bestEffortRemoteLogout(ctx, entryClient, entry)
	store.Delete(normURL)
	if err := store.Save(); err != nil {
		return fmt.Errorf("save credentials: %w", err)
	}
	if ui.Caps.IsTTY {
		fmt.Fprintf(ui.Out, "  %s Logged out from %s.\n", ui.Signal(check), ui.Bold(safeURL))
	} else {
		fmt.Fprintf(ui.Out, "Logged out from %s.\n", safeURL)
	}
	return nil
}

// isLoopbackServerURL returns true iff raw is an http(s) URL whose host is strictly
// loopback (127.0.0.1, localhost, or ::1).
func isLoopbackServerURL(raw string) bool {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return false
	}
	if !strings.EqualFold(u.Scheme, "http") && !strings.EqualFold(u.Scheme, "https") {
		return false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return false
	}
	if host == "localhost" {
		return true
	}
	addr, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	return addr.Unmap().IsLoopback()
}

// tryLocalDaemonCLISession requests a short-lived access token from the local daemon's
// 0600 loopback control socket (POST /cli-session) when serverURL targets the same local
// loopback host and listening port as the running daemon.
func tryLocalDaemonCLISession(ctx context.Context, serverURL, configPath string) (string, error) {
	if !isLoopbackServerURL(serverURL) {
		return "", errLocalAuthNotLoopback
	}
	targetPort, ok := extractEffectiveURLPort(serverURL)
	if !ok {
		return "", errLocalAuthPortMismatch
	}
	pidFile := resolvePIDFileForLocalAuth(configPath)
	st, err := readDaemonStateSecure(pidFile)
	if err != nil {
		return "", err
	}
	if st.PID <= 0 || !processAlive(st.PID) {
		return "", fmt.Errorf("local daemon pid %d is not running", st.PID)
	}
	daemonPort, ok := daemonStateListenPort(st)
	if !ok || daemonPort != targetPort {
		return "", errLocalAuthPortMismatch
	}

	ctrlHost, ctrlPort, err := net.SplitHostPort(strings.TrimSpace(st.ControlAddr))
	if err != nil {
		return "", fmt.Errorf("invalid control_addr %q: %w", st.ControlAddr, err)
	}
	ctrlIP, err := netip.ParseAddr(ctrlHost)
	if err != nil || !ctrlIP.Unmap().IsLoopback() {
		return "", fmt.Errorf("non-loopback control_addr %q", st.ControlAddr)
	}
	endpoint := fmt.Sprintf("http://%s/cli-session", net.JoinHostPort(ctrlIP.Unmap().String(), ctrlPort))

	if ctx == nil {
		ctx = context.Background()
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	client := &http.Client{
		Timeout:   2 * time.Second,
		Transport: &http.Transport{Proxy: nil},
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, endpoint, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set(controlTokenHeader, st.ControlToken)

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return "", err
	}

	switch resp.StatusCode {
	case http.StatusOK:
		var parsed cliLocalSessionResponse
		if err := json.Unmarshal(body, &parsed); err != nil {
			return "", fmt.Errorf("decode cli-session response: %w", err)
		}
		tok := strings.TrimSpace(parsed.AccessToken)
		if tok == "" {
			return "", errors.New("cli-session response missing access_token")
		}
		return tok, nil
	case http.StatusConflict:
		var apiErr cliLocalSessionError
		_ = json.Unmarshal(body, &apiErr)
		if apiErr.Code == "" || apiErr.Code == "setup_required" {
			return "", errLocalSetupRequired
		}
		return "", fmt.Errorf("local daemon cli-session conflict (%s): %s", apiErr.Code, apiErr.Error)
	case http.StatusForbidden:
		return "", errLocalAuthDisabled
	default:
		return "", fmt.Errorf("local daemon cli-session returned HTTP %d", resp.StatusCode)
	}
}

// resolveCLIToken resolves a bearer access token for CLI commands with the following precedence:
//  1. Explicit flagToken or GOSHARE_TOKEN env var
//  2. Explicit flagEmail + flagPassword (via POST /api/v1/auth/login)
//  3. Saved credentials in credentials.json for serverURL, transparently refreshing expired tokens
//     via POST /api/v1/auth/refresh (with refresh cookie) and persisting rotated tokens.
//  4. Zero-prompt local-owner session via the local daemon's 0600 loopback control server
//     (POST /cli-session) when serverURL targets the local daemon's loopback address & port.
func resolveCLIToken(client *http.Client, serverURL, flagToken, flagEmail, flagPassword string) (string, error) {
	access, _, err := resolveCLITokenPair(context.Background(), client, serverURL, flagToken, flagEmail, flagPassword)
	return access, err
}

func resolveCLITokenPair(ctx context.Context, client *http.Client, serverURL, flagToken, flagEmail, flagPassword string) (string, string, error) {
	return resolveCLITokenPairForConfig(ctx, client, serverURL, flagToken, flagEmail, flagPassword, "")
}

func resolveCLITokenPairForConfig(ctx context.Context, client *http.Client, serverURL, flagToken, flagEmail, flagPassword, configPath string) (string, string, error) {
	if tok := strings.TrimSpace(flagToken); tok != "" {
		return tok, "", nil
	}
	if tok := strings.TrimSpace(os.Getenv("GOSHARE_TOKEN")); tok != "" {
		return tok, "", nil
	}

	if strings.TrimSpace(flagEmail) != "" && flagPassword != "" {
		if client == nil {
			client = newLANHTTPClientForServer(20*time.Second, serverURL)
		}
		entry, err := performCLILogin(ctx, client, serverURL, strings.TrimSpace(flagEmail), flagPassword)
		if err != nil {
			return "", "", err
		}
		return entry.AccessToken, entry.RefreshToken, nil
	}

	store, err := cli.LoadStore()
	if err != nil {
		return "", "", fmt.Errorf("load saved credentials: %w", err)
	}
	entry, ok := store.Get(serverURL)
	if !ok {
		if localTok, localErr := tryLocalDaemonCLISession(ctx, serverURL, configPath); localErr == nil && localTok != "" {
			return localTok, "", nil
		} else if errors.Is(localErr, errLocalSetupRequired) {
			return "", "", errors.New("no account created yet — open Go-Share in your browser or run 'go-share setup' first")
		}
		if isLoopbackServerURL(serverURL) {
			return "", "", fmt.Errorf("authentication required for %s\nhint: run 'go-share login' (or start Go-Share with 'go-share start'), or provide --token (GOSHARE_TOKEN)", serverURL)
		}
		return "", "", fmt.Errorf("authentication required for %s\nhint: run 'go-share login --url %s', or provide --token (GOSHARE_TOKEN) or --email and --password", serverURL, serverURL)
	}

	now := time.Now().UTC()
	if entry.IsValid(now, cliTokenExpiryLeeway) {
		return entry.AccessToken, entry.RefreshToken, nil
	}

	if strings.TrimSpace(entry.RefreshToken) == "" {
		if localTok, localErr := tryLocalDaemonCLISession(ctx, serverURL, configPath); localErr == nil && localTok != "" {
			return localTok, "", nil
		} else if errors.Is(localErr, errLocalSetupRequired) {
			return "", "", errors.New("no account created yet — open Go-Share in your browser or run 'go-share setup' first")
		}
		return "", "", fmt.Errorf("saved session for %s has expired and has no refresh token\nhint: run `go-share login --url %s` to re-authenticate", entry.ServerURL, entry.ServerURL)
	}

	if client == nil {
		client = newLANHTTPClientForServer(20*time.Second, serverURL)
	}
	refreshed, err := performCLIRefresh(ctx, client, entry.ServerURL, entry.RefreshToken)
	if err != nil {
		if localTok, localErr := tryLocalDaemonCLISession(ctx, serverURL, configPath); localErr == nil && localTok != "" {
			return localTok, "", nil
		} else if errors.Is(localErr, errLocalSetupRequired) {
			return "", "", errors.New("no account created yet — open Go-Share in your browser or run 'go-share setup' first")
		}
		return "", "", fmt.Errorf("refresh saved session for %s: %w\nhint: run `go-share login --url %s` to re-authenticate", entry.ServerURL, err, entry.ServerURL)
	}

	entry.AccessToken = refreshed.AccessToken
	if refreshed.RefreshToken != "" {
		entry.RefreshToken = refreshed.RefreshToken
	}
	entry.ExpiresAt = refreshed.ExpiresAt

	if err := store.Set(entry); err != nil {
		return "", "", fmt.Errorf("update saved credentials: %w", err)
	}
	if err := store.Save(); err != nil {
		return "", "", fmt.Errorf("persist refreshed credentials: %w", err)
	}
	return entry.AccessToken, entry.RefreshToken, nil
}

func performCLILogin(ctx context.Context, client *http.Client, baseURL, email, password string) (cli.CredentialEntry, error) {
	normURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if n, err := cli.NormalizeServerURL(baseURL); err == nil {
		normURL = n
	}

	body, err := json.Marshal(service.LoginInput{
		Email:    strings.TrimSpace(email),
		Password: password,
	})
	if err != nil {
		return cli.CredentialEntry{}, err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, normURL+"/api/v1/auth/login", bytes.NewReader(body))
	if err != nil {
		return cli.CredentialEntry{}, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		var unknownAuth x509.UnknownAuthorityError
		if errors.As(err, &unknownAuth) {
			return cli.CredentialEntry{}, fmt.Errorf("login to %s: %w\nhint: trust the server Root CA with `go-share trust-ca` or pass --ca <path/to/ca.crt>", normURL, err)
		}
		return cli.CredentialEntry{}, fmt.Errorf("login to %s: %w", normURL, err)
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return cli.CredentialEntry{}, fmt.Errorf("read login response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		if resp.StatusCode == http.StatusUnauthorized {
			return cli.CredentialEntry{}, fmt.Errorf("login failed (HTTP %d): %s\nhint: verify your email and password, or check the target URL (%s)", resp.StatusCode, extractAPIErrorMessage(respBody), normURL)
		}
		return cli.CredentialEntry{}, fmt.Errorf("login failed (HTTP %d): %s", resp.StatusCode, extractAPIErrorMessage(respBody))
	}

	var parsed struct {
		User struct {
			Email string `json:"email"`
		} `json:"user"`
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			ExpiresIn    int64  `json:"expires_in"`
		} `json:"tokens"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return cli.CredentialEntry{}, fmt.Errorf("decode login response: %w", err)
	}

	accessTok := strings.TrimSpace(parsed.Tokens.AccessToken)
	if accessTok == "" {
		accessTok = strings.TrimSpace(parsed.AccessToken)
	}
	if accessTok == "" {
		return cli.CredentialEntry{}, errors.New("login response missing access_token")
	}

	refreshTok := extractRefreshTokenFromCookies(resp.Cookies())
	if refreshTok == "" {
		refreshTok = strings.TrimSpace(parsed.Tokens.RefreshToken)
	}
	if refreshTok == "" {
		refreshTok = strings.TrimSpace(parsed.RefreshToken)
	}

	expiresIn := parsed.Tokens.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = parsed.ExpiresIn
	}
	expiresAt := resolveTokenExpiry(accessTok, expiresIn, time.Now().UTC())

	resolvedEmail := strings.TrimSpace(parsed.User.Email)
	if resolvedEmail == "" {
		resolvedEmail = strings.TrimSpace(email)
	}

	return cli.CredentialEntry{
		ServerURL:    normURL,
		Email:        resolvedEmail,
		AccessToken:  accessTok,
		RefreshToken: refreshTok,
		ExpiresAt:    expiresAt,
	}, nil
}

func performCLIRefresh(ctx context.Context, client *http.Client, baseURL, refreshToken string) (cli.CredentialEntry, error) {
	normURL := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if n, err := cli.NormalizeServerURL(baseURL); err == nil {
		normURL = n
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, normURL+"/api/v1/auth/refresh", nil)
	if err != nil {
		return cli.CredentialEntry{}, err
	}
	attachRefreshCookies(req, refreshToken)

	resp, err := client.Do(req)
	if err != nil {
		return cli.CredentialEntry{}, err
	}
	defer resp.Body.Close()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, 256<<10))
	if err != nil {
		return cli.CredentialEntry{}, fmt.Errorf("read refresh response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return cli.CredentialEntry{}, fmt.Errorf("HTTP %d: %s", resp.StatusCode, extractAPIErrorMessage(respBody))
	}

	var parsed struct {
		Tokens struct {
			AccessToken  string `json:"access_token"`
			RefreshToken string `json:"refresh_token"`
			ExpiresIn    int64  `json:"expires_in"`
		} `json:"tokens"`
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
	}
	if err := json.Unmarshal(respBody, &parsed); err != nil {
		return cli.CredentialEntry{}, fmt.Errorf("decode refresh response: %w", err)
	}

	accessTok := strings.TrimSpace(parsed.Tokens.AccessToken)
	if accessTok == "" {
		accessTok = strings.TrimSpace(parsed.AccessToken)
	}
	if accessTok == "" {
		return cli.CredentialEntry{}, errors.New("refresh response missing access_token")
	}

	newRefresh := extractRefreshTokenFromCookies(resp.Cookies())
	if newRefresh == "" {
		newRefresh = strings.TrimSpace(parsed.Tokens.RefreshToken)
	}
	if newRefresh == "" {
		newRefresh = strings.TrimSpace(parsed.RefreshToken)
	}

	expiresIn := parsed.Tokens.ExpiresIn
	if expiresIn <= 0 {
		expiresIn = parsed.ExpiresIn
	}
	expiresAt := resolveTokenExpiry(accessTok, expiresIn, time.Now().UTC())

	return cli.CredentialEntry{
		ServerURL:    normURL,
		AccessToken:  accessTok,
		RefreshToken: newRefresh,
		ExpiresAt:    expiresAt,
	}, nil
}

func bestEffortRemoteLogout(ctx context.Context, client *http.Client, entry cli.CredentialEntry) {
	if client == nil || strings.TrimSpace(entry.ServerURL) == "" {
		return
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(entry.ServerURL, "/")+"/api/v1/auth/logout", nil)
	if err != nil {
		return
	}
	if tok := strings.TrimSpace(entry.AccessToken); tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	if rt := strings.TrimSpace(entry.RefreshToken); rt != "" {
		attachRefreshCookies(req, rt)
	}
	resp, err := client.Do(req)
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
}

// extractRefreshTokenFromCookies reassembles either chunked (`goshare_refresh.0`, `.1`, ...)
// or single (`goshare_refresh`) Set-Cookie refresh tokens, ignoring cleared/expired cookies.
func extractRefreshTokenFromCookies(cookies []*http.Cookie) string {
	chunks := make(map[int]string)
	var single string

	for _, c := range cookies {
		if c == nil || c.MaxAge < 0 {
			continue
		}
		if strings.HasPrefix(c.Name, cliRefreshCookieChunkPref) {
			idxStr := strings.TrimPrefix(c.Name, cliRefreshCookieChunkPref)
			idx, err := strconv.Atoi(idxStr)
			if err != nil || idx < 0 || idx >= cliRefreshCookieMaxChunks {
				continue
			}
			if c.Value == "" {
				delete(chunks, idx)
				continue
			}
			chunks[idx] = c.Value
			continue
		}
		if c.Name == cliRefreshCookieName {
			if c.Value != "" {
				single = c.Value
			}
		}
	}

	if first, ok := chunks[0]; ok && first != "" {
		var b strings.Builder
		b.WriteString(first)
		for i := 1; i < cliRefreshCookieMaxChunks; i++ {
			part, ok := chunks[i]
			if !ok || part == "" {
				break
			}
			b.WriteString(part)
		}
		if tok := strings.TrimSpace(b.String()); tok != "" {
			return tok
		}
	}
	return strings.TrimSpace(single)
}

// attachRefreshCookies encodes a refresh token into Cookie header(s) matching the server's
// single/chunked cookie format (`goshare_refresh` or `goshare_refresh.0..N`).
func attachRefreshCookies(req *http.Request, refreshToken string) {
	rt := strings.TrimSpace(refreshToken)
	if rt == "" || req == nil {
		return
	}
	if len(rt) <= cliRefreshCookieChunkSize {
		req.AddCookie(&http.Cookie{
			Name:  cliRefreshCookieName,
			Value: rt,
		})
		return
	}
	numChunks := 0
	for offset := 0; offset < len(rt) && numChunks < cliRefreshCookieMaxChunks; offset += cliRefreshCookieChunkSize {
		end := offset + cliRefreshCookieChunkSize
		if end > len(rt) {
			end = len(rt)
		}
		req.AddCookie(&http.Cookie{
			Name:  cliRefreshCookieChunkPref + strconv.Itoa(numChunks),
			Value: rt[offset:end],
		})
		numChunks++
	}
}

func resolveTokenExpiry(accessToken string, expiresIn int64, now time.Time) time.Time {
	if exp, ok := parseJWTExpiry(accessToken); ok {
		return exp
	}
	if expiresIn > 0 {
		return now.Add(time.Duration(expiresIn) * time.Second).UTC()
	}
	return time.Time{}
}

func parseJWTExpiry(token string) (time.Time, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) != 3 || parts[1] == "" {
		return time.Time{}, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return time.Time{}, false
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil || claims.Exp <= 0 {
		return time.Time{}, false
	}
	return time.Unix(claims.Exp, 0).UTC(), true
}

func extractAPIErrorMessage(body []byte) string {
	var apiErr struct {
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if err := json.Unmarshal(body, &apiErr); err == nil {
		if strings.TrimSpace(apiErr.Message) != "" {
			return strings.TrimSpace(apiErr.Message)
		}
		if strings.TrimSpace(apiErr.Error) != "" {
			return strings.TrimSpace(apiErr.Error)
		}
	}
	trimmed := strings.TrimSpace(string(body))
	if trimmed == "" {
		return "request failed"
	}
	return trimmed
}

// cliCheckRedirect enforces strict redirect hygiene on all CLI HTTP clients:
// blocks HTTPS->HTTP scheme downgrades and cross-origin redirects so Authorization
// headers, cookies, POST login bodies, and TLS pins cannot leak to another host.
func cliCheckRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("stopped after 10 redirects")
	}
	if len(via) == 0 {
		return nil
	}
	orig := via[0].URL
	if strings.EqualFold(orig.Scheme, "https") && !strings.EqualFold(req.URL.Scheme, "https") {
		return fmt.Errorf("refusing insecure redirect downgrade from https to %s", req.URL.Scheme)
	}
	if !strings.EqualFold(req.URL.Hostname(), orig.Hostname()) {
		return fmt.Errorf("refusing cross-host redirect from %q to %q", orig.Hostname(), req.URL.Hostname())
	}
	return nil
}

func newCLIHTTPClient(timeout time.Duration, caPath string, insecure bool, configPath string) (*http.Client, error) {
	tr := &http.Transport{
		Proxy: nil, // Direct LAN/loopback transport
	}
	switch {
	case insecure:
		tr.TLSClientConfig = &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, //nolint:gosec // explicit user --insecure opt-in
		}
	case strings.TrimSpace(caPath) != "":
		caPEM, err := os.ReadFile(strings.TrimSpace(caPath))
		if err != nil {
			return nil, fmt.Errorf("read CA certificate %s: %w", caPath, err)
		}
		pool, _ := x509.SystemCertPool()
		if pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("invalid CA certificate PEM in %s", caPath)
		}
		tr.TLSClientConfig = &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    pool,
		}
	default:
		if resolvedCfg := resolveExistingConfigPath(configPath); resolvedCfg != "" {
			if cfg, err := config.Load(resolvedCfg); err == nil && cfg.TLSCertsDir != "" {
				if caPEM, rErr := os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt")); rErr == nil && len(caPEM) > 0 {
					pool, _ := x509.SystemCertPool()
					if pool == nil {
						pool = x509.NewCertPool()
					}
					if pool.AppendCertsFromPEM(caPEM) {
						tr.TLSClientConfig = &tls.Config{
							MinVersion: tls.VersionTLS13,
							RootCAs:    pool,
						}
					}
				}
			}
		}
	}
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: cliCheckRedirect,
	}, nil
}
