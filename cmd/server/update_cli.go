package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go-share/internal/buildinfo"
	"go-share/internal/cli"
	"go-share/internal/mesh"
	"go-share/internal/termui"
	"go-share/internal/updater"
)

const (
	defaultUpdateRepo   = updater.DefaultRepo
	defaultGitHubAPIURL = updater.DefaultGitHubAPIURL
	maxUpdateBinarySize = updater.MaxUpdateArchiveSize
)

type githubRelease = updater.GitHubRelease
type githubAsset = updater.GitHubAsset

type updateOptions struct {
	repo            string
	apiBaseURL      string
	targetVersion   string
	verifyKeySource string
	checkOnly       bool
	force           bool
	verbose         bool
	restartDaemon   bool
	configPath      string
	goos            string
	goarch          string
	currentVersion  string
	exePath         string
	httpClient      *http.Client
	smokeTestFn     func(ctx context.Context, stagedPath string) error
}

func runUpdate(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		opts        updateOptions
		autoMode    string
		intervalDur time.Duration
		baseURL     string
		token       string
		email       string
		password    string
	)
	fs.StringVar(&opts.repo, "repo", defaultUpdateRepo, "GitHub repository (owner/repo)")
	fs.StringVar(&opts.targetVersion, "version", "", "Specific release tag to install (e.g. v0.4.1; defaults to latest)")
	fs.StringVar(&opts.verifyKeySource, "verify-key", os.Getenv("GOSHARE_UPDATE_PUBKEY"), "Path or HTTPS URL to ML-DSA-87 release public key to verify SHA384SUMS.manifest.json")
	fs.BoolVar(&opts.checkOnly, "check", false, "Check for updates without installing")
	fs.BoolVar(&opts.force, "force", false, "Install even if already running the target version")
	fs.BoolVar(&opts.verbose, "verbose", false, "Show technical signature and SHA-384 verification details")
	fs.BoolVar(&opts.restartDaemon, "restart", true, "Automatically restart running local daemon after binary update")
	fs.StringVar(&autoMode, "auto", "", "Configure automatic update mode: off, check, apply, or mesh")
	fs.DurationVar(&intervalDur, "interval", 0, "Configure automatic update check interval (e.g. 6h, min 15m)")
	fs.StringVar(&opts.configPath, "config", "", "Path to go-share.env configuration file")
	fs.StringVar(&baseURL, "url", "", "Local Go-Share server URL (used when applying --auto/--interval to a running server)")
	fs.StringVar(&token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token for live daemon config updates")
	fs.StringVar(&email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for live daemon config updates")
	fs.StringVar(&password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for live daemon config updates")
	if err := fs.Parse(args); err != nil {
		return err
	}

	autoExplicit := false
	intervalExplicit := false
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "auto":
			autoExplicit = true
		case "interval":
			intervalExplicit = true
		}
	})

	if autoExplicit || intervalExplicit {
		if err := applyCLIAutoUpdatePrefs(context.Background(), autoUpdatePrefsOptions{
			Mode:             autoMode,
			ModeSet:          autoExplicit,
			Interval:         intervalDur,
			IntervalSet:      intervalExplicit,
			ConfigPath:       opts.configPath,
			BaseURL:          baseURL,
			Token:            token,
			Email:            email,
			Password:         password,
		}, out); err != nil {
			return err
		}
		// If the user only configured --auto / --interval (without requesting check/install), exit cleanly.
		if !opts.checkOnly && strings.TrimSpace(opts.targetVersion) == "" && !opts.force {
			return nil
		}
	}

	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve current executable path: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exePath); err == nil {
		exePath = resolved
	}

	opts.apiBaseURL = defaultGitHubAPIURL
	opts.goos = runtime.GOOS
	opts.goarch = runtime.GOARCH
	opts.currentVersion = buildinfo.Version
	opts.exePath = exePath
	opts.httpClient = &http.Client{Timeout: 2 * time.Minute}

	return performSelfUpdate(context.Background(), opts, out)
}

type autoUpdatePrefsOptions struct {
	Mode        string
	ModeSet     bool
	Interval    time.Duration
	IntervalSet bool
	ConfigPath  string
	StateDir    string
	BaseURL     string
	Token       string
	Email       string
	Password    string
	HTTPClient  *http.Client
}

func applyCLIAutoUpdatePrefs(ctx context.Context, opts autoUpdatePrefsOptions, out io.Writer) error {
	var patch updater.ConfigUpdate
	if opts.ModeSet {
		m := strings.ToLower(strings.TrimSpace(opts.Mode))
		if !updater.IsValidMode(m) {
			return fmt.Errorf("invalid --auto mode %q (expected off, check, apply, or mesh)", opts.Mode)
		}
		patch.Mode = &m
	}
	if opts.IntervalSet {
		if opts.Interval < updater.MinCheckInterval {
			return fmt.Errorf("--interval %s is below minimum %s", opts.Interval, updater.MinCheckInterval)
		}
		sec := int(opts.Interval.Seconds())
		patch.IntervalSeconds = &sec
	}

	stateDir := strings.TrimSpace(opts.StateDir)
	if stateDir == "" {
		_, cfg, hasCfg, pidFile, _ := resolveDaemonPaths(opts.ConfigPath)
		if hasCfg && strings.TrimSpace(cfg.DBLocalDir) != "" {
			stateDir = cfg.DBLocalDir
		} else if pidFile != "" {
			stateDir = filepath.Dir(pidFile)
		} else {
			stateDir = filepath.Join(".", "data", "state")
		}
	}

	existing, err := updater.LoadPrefs(stateDir)
	if err != nil {
		return err
	}
	next := updater.Prefs{}
	if existing != nil {
		next = *existing
	}
	if patch.Mode != nil {
		next.Mode = *patch.Mode
	}
	if patch.IntervalSeconds != nil {
		next.IntervalSeconds = *patch.IntervalSeconds
	}
	next.UpdatedAt = time.Now().UTC()
	if err := updater.SavePrefs(stateDir, next); err != nil {
		return fmt.Errorf("save update preferences: %w", err)
	}

	// Best-effort live push to running local daemon if reachable and authenticated.
	liveUpdated := false
	targetURL := strings.TrimRight(strings.TrimSpace(opts.BaseURL), "/")
	if targetURL == "" {
		targetURL, _ = resolveLocalServerURL("", opts.ConfigPath)
	}
	if targetURL != "" {
		client := opts.HTTPClient
		if client == nil {
			client = newLANHTTPClientForServer(5*time.Second, targetURL)
		}
		tok := resolveOptionalCLIToken(ctx, client, targetURL, opts.Token, opts.Email, opts.Password)
		if tok != "" {
			var snap updater.StatusSnapshot
			if err := doMeshAdminJSON(ctx, client, http.MethodPatch, targetURL+"/api/v1/system/update/config", tok, patch, &snap); err == nil {
				liveUpdated = true
			}
		}
	}

	ui := termui.New(out)
	ui.Header("Auto-Update Preferences", "")
	fmt.Fprintln(out)
	modeVal := next.Mode
	if modeVal == "" {
		modeVal = updater.ModeOff
	}
	rows := []termui.KVRow{
		{Key: "Mode", Value: modeVal, Bold: true, Tone: termui.TokenSignal},
	}
	if next.IntervalSeconds > 0 {
		rows = append(rows, termui.KVRow{
			Key:   "Interval",
			Value: (time.Duration(next.IntervalSeconds) * time.Second).String(),
		})
	}
	rows = append(rows, termui.KVRow{
		Key:   "Saved",
		Value: filepath.Join(stateDir, updater.PrefsFileName),
		Tone:  termui.TokenZinc,
	})
	if liveUpdated {
		rows = append(rows, termui.KVRow{
			Key:   "Daemon",
			Value: "updated live",
			Tone:  termui.TokenSignal,
		})
	}
	ui.KV(rows)
	return nil
}

func resolveOptionalCLIToken(ctx context.Context, client *http.Client, baseURL, explicitToken, email, password string) string {
	if tok := strings.TrimSpace(explicitToken); tok != "" {
		return tok
	}
	if strings.TrimSpace(email) != "" && password != "" {
		if tok, err := resolveAuthToken(ctx, client, baseURL, meshCLIOptions{
			email:    email,
			password: password,
		}); err == nil && tok != "" {
			return tok
		}
	}
	store, err := cli.LoadStore()
	if err != nil {
		return ""
	}
	if entry, ok := store.Get(baseURL); ok && strings.TrimSpace(entry.AccessToken) != "" {
		return strings.TrimSpace(entry.AccessToken)
	}
	return ""
}

func performSelfUpdate(ctx context.Context, opts updateOptions, out io.Writer) error {
	if opts.httpClient == nil {
		opts.httpClient = &http.Client{Timeout: 2 * time.Minute}
	}
	if opts.apiBaseURL == "" {
		opts.apiBaseURL = defaultGitHubAPIURL
	}
	if opts.repo == "" {
		opts.repo = defaultUpdateRepo
	}
	if opts.goos == "" {
		opts.goos = runtime.GOOS
	}
	if opts.goarch == "" {
		opts.goarch = runtime.GOARCH
	}

	ui := termui.New(out)
	fetchSp := termui.NewSpinner(ui, "Checking latest release…")
	fetchSp.Start()
	rel, err := fetchGitHubRelease(ctx, opts.httpClient, opts.apiBaseURL, opts.repo, opts.targetVersion)
	fetchSp.Stop()
	if err != nil {
		return err
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return errors.New("release metadata missing tag_name")
	}

	cmp := compareSemver(opts.currentVersion, rel.TagName)
	ui.Header("Self-Update", opts.repo)
	fmt.Fprintln(out)

	if opts.checkOnly {
		if cmp >= 0 && !isDevVersion(opts.currentVersion) {
			ui.KV([]termui.KVRow{
				{Key: "Current", Value: opts.currentVersion},
				{Key: "Target", Value: rel.TagName, Bold: true},
				{Key: "Status", Value: "Up to date", Tone: termui.TokenSignal},
			})
		} else {
			ui.KV([]termui.KVRow{
				{Key: "Current", Value: opts.currentVersion},
				{Key: "Target", Value: rel.TagName, Bold: true},
				{Key: "Status", Value: fmt.Sprintf("Update available (%s -> %s)", opts.currentVersion, rel.TagName), Tone: termui.TokenSignal, Bold: true},
			})
			fmt.Fprintln(out)
			ui.Hint("run `go-share update` to download, verify, and install.")
		}
		return nil
	}

	if !opts.force && !isDevVersion(opts.currentVersion) && cmp >= 0 {
		ui.KV([]termui.KVRow{
			{Key: "Current", Value: opts.currentVersion},
			{Key: "Target", Value: rel.TagName, Bold: true},
			{Key: "Status", Value: "Already running the latest release (use --force to reinstall)", Tone: termui.TokenSignal},
		})
		return nil
	}

	if opts.force && !isDevVersion(opts.currentVersion) && cmp > 0 {
		ui.WarningBox("DOWNGRADE", fmt.Sprintf("Installing older release %s over current %s because --force was passed.", rel.TagName, opts.currentVersion))
		fmt.Fprintln(out)
	}

	ui.KV([]termui.KVRow{
		{Key: "Current", Value: opts.currentVersion},
		{Key: "Target", Value: rel.TagName, Bold: true},
		{Key: "Status", Value: fmt.Sprintf("Updating %s -> %s", opts.currentVersion, rel.TagName), Tone: termui.TokenZinc},
	})
	fmt.Fprintln(out)

	assetName := expectedReleaseAssetName(rel.TagName, opts.goos, opts.goarch)
	var (
		archiveAsset  *githubAsset
		sumsAsset     *githubAsset
		manifestAsset *githubAsset
	)
	for i := range rel.Assets {
		a := &rel.Assets[i]
		switch a.Name {
		case assetName:
			archiveAsset = a
		case "SHA384SUMS.txt":
			sumsAsset = a
		case "SHA384SUMS.manifest.json":
			manifestAsset = a
		}
	}
	if archiveAsset == nil {
		return fmt.Errorf("release %s does not contain asset %q for %s/%s", rel.TagName, assetName, opts.goos, opts.goarch)
	}
	if sumsAsset == nil {
		return fmt.Errorf("release %s is missing SHA384SUMS.txt; refusing unverified binary update", rel.TagName)
	}

	allowLoopback := !isDefaultGitHubAPIURL(opts.apiBaseURL)

	sumsSp := termui.NewSpinner(ui, "Checking release integrity…")
	sumsSp.Start()
	sumsBytes, err := downloadBytesPolicy(ctx, opts.httpClient, sumsAsset.BrowserDownloadURL, updater.MaxUpdateMetadataSize, allowLoopback)
	sumsSp.Stop()
	if err != nil {
		return fmt.Errorf("download SHA384SUMS.txt: %w", err)
	}

	verifyKeySrc := strings.TrimSpace(opts.verifyKeySource)
	if verifyKeySrc != "" {
		if manifestAsset == nil {
			return fmt.Errorf("release %s is missing SHA384SUMS.manifest.json required by --verify-key", rel.TagName)
		}
		if err := verifyReleaseSumsManifestPolicy(ctx, opts.httpClient, manifestAsset.BrowserDownloadURL, verifyKeySrc, sumsBytes, allowLoopback); err != nil {
			return err
		}
		fmt.Fprintf(out, "  %s ML-DSA-87 release manifest verified\n", ui.SignalBold("✓"))
	} else if manifestAsset != nil {
		if err := verifyReleaseSumsManifestDigestOnlyPolicy(ctx, opts.httpClient, manifestAsset.BrowserDownloadURL, sumsBytes, allowLoopback); err != nil {
			return err
		}
	}

	expectedHex, err := lookupChecksum(sumsBytes, assetName)
	if err != nil {
		return err
	}

	tmpArchive, err := os.CreateTemp("", "go-share-release-*")
	if err != nil {
		return err
	}
	tmpArchivePath := tmpArchive.Name()
	defer os.Remove(tmpArchivePath)

	gotHex, err := downloadToFileSHA384WithProgressPolicy(ctx, opts.httpClient, archiveAsset.BrowserDownloadURL, tmpArchive, maxUpdateBinarySize, archiveAsset.Size, ui, assetName, allowLoopback)
	_ = tmpArchive.Close()
	if err != nil {
		return fmt.Errorf("download %s: %w", assetName, err)
	}

	if subtle.ConstantTimeCompare([]byte(strings.ToLower(gotHex)), []byte(strings.ToLower(expectedHex))) != 1 {
		return fmt.Errorf("SHA-384 checksum mismatch for %s (expected=%s got=%s)", assetName, expectedHex, gotHex)
	}
	if opts.verbose {
		fmt.Fprintf(out, "  %s File integrity verified (SHA-384 %s)\n", ui.SignalBold("✓"), ui.Muted(gotHex[:24]+"…"))
	} else {
		fmt.Fprintf(out, "  %s File integrity verified\n", ui.SignalBold("✓"))
	}

	wantBinName := "go-share"
	if opts.goos == "windows" {
		wantBinName = "go-share.exe"
	}

	exeDir := filepath.Dir(opts.exePath)
	stagedFile, err := os.CreateTemp(exeDir, ".go-share-update-*")
	if err != nil {
		return fmt.Errorf("create staged binary in %s (check permissions): %w", exeDir, err)
	}
	stagedPath := stagedFile.Name()
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.Remove(stagedPath)
		}
	}()

	installSp := termui.NewSpinner(ui, fmt.Sprintf("Extracting and installing %s…", rel.TagName))
	installSp.Start()
	defer installSp.Stop()

	var extractErr error
	if strings.HasSuffix(assetName, ".zip") {
		extractErr = extractBinaryFromZip(tmpArchivePath, wantBinName, stagedFile)
	} else {
		extractErr = extractBinaryFromTarGz(tmpArchivePath, wantBinName, stagedFile)
	}
	syncErr := stagedFile.Sync()
	closeErr := stagedFile.Close()
	if extractErr != nil {
		return fmt.Errorf("extract %s from %s: %w", wantBinName, assetName, extractErr)
	}
	if syncErr != nil {
		return fmt.Errorf("sync staged binary: %w", syncErr)
	}
	if closeErr != nil {
		return closeErr
	}
	if opts.goos != "windows" {
		if err := os.Chmod(stagedPath, 0o755); err != nil {
			return fmt.Errorf("chmod staged binary: %w", err)
		}
	}

	smokeFn := opts.smokeTestFn
	if smokeFn == nil {
		smokeFn = updater.DefaultSmokeTest
	}
	smokeCtx, smokeCancel := context.WithTimeout(ctx, 10*time.Second)
	smokeErr := smokeFn(smokeCtx, stagedPath)
	smokeCancel()
	if smokeErr != nil {
		return fmt.Errorf("smoke test failed before replacing executable: %w", smokeErr)
	}

	if err := atomicReplaceExecutable(stagedPath, opts.exePath, opts.goos); err != nil {
		return err
	}
	cleanupStaged = false
	installSp.Stop()

	fmt.Fprintf(out, "  %s Updated %s to %s\n", ui.SignalBold("✓"), ui.Bold(termui.Sanitize(opts.exePath)), ui.SignalBold(termui.Sanitize(rel.TagName)))

	// If a local background daemon is running, restart it cleanly using the newly installed binary.
	cfgFile, _, _, pidFile, _ := resolveDaemonPaths(opts.configPath)
	if st, pErr := readDaemonState(pidFile); pErr == nil && isDaemonAlive(st) {
		if opts.restartDaemon {
			if rErr := restartDaemonWithNewBinary(opts.exePath, cfgFile, pidFile, st, out); rErr != nil {
				return fmt.Errorf("binary updated to %s, but daemon restart failed: %w", rel.TagName, rErr)
			}
		} else {
			ui.Hint("background server is still running the previous version — run `go-share restart` when ready.")
		}
	}

	return nil
}

func restartDaemonWithNewBinary(newExePath, cfgFile, pidFile string, prevState *daemonState, out io.Writer) error {
	if err := stopDaemonByPIDFile(pidFile, 15*time.Second, false, out); err != nil {
		return err
	}
	if cfgFile == "" && prevState != nil {
		cfgFile = prevState.ConfigPath
	}
	startArgs := []string{"start", "--no-qr", "--no-banner"}
	if strings.TrimSpace(cfgFile) != "" {
		startArgs = append(startArgs, "--config", cfgFile)
	}
	cmd := exec.Command(newExePath, startArgs...)
	cmd.Stdout = out
	cmd.Stderr = out
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("launch updated daemon (%s): %w", newExePath, err)
	}
	return nil
}

func verifyReleaseSumsManifest(ctx context.Context, client *http.Client, manifestURL, pubKeySource string, sumsBytes []byte) error {
	return verifyReleaseSumsManifestPolicy(ctx, client, manifestURL, pubKeySource, sumsBytes, true)
}

func verifyReleaseSumsManifestPolicy(ctx context.Context, client *http.Client, manifestURL, pubKeySource string, sumsBytes []byte, allowLoopback bool) error {
	raw, err := downloadBytesPolicy(ctx, client, manifestURL, updater.MaxUpdateMetadataSize, allowLoopback)
	if err != nil {
		return fmt.Errorf("download SHA384SUMS.manifest.json: %w", err)
	}
	if err := updater.VerifyReleaseSumsManifest(ctx, client, raw, pubKeySource, sumsBytes); err != nil {
		if !strings.Contains(err.Error(), "FAILED") && strings.Contains(err.Error(), "key id") {
			return fmt.Errorf("ML-DSA-87 release signature verification FAILED: %w", err)
		}
		return err
	}
	return nil
}

func verifyReleaseSumsManifestDigestOnly(ctx context.Context, client *http.Client, manifestURL string, sumsBytes []byte) error {
	return verifyReleaseSumsManifestDigestOnlyPolicy(ctx, client, manifestURL, sumsBytes, true)
}

func verifyReleaseSumsManifestDigestOnlyPolicy(ctx context.Context, client *http.Client, manifestURL string, sumsBytes []byte, allowLoopback bool) error {
	raw, err := downloadBytesPolicy(ctx, client, manifestURL, updater.MaxUpdateMetadataSize, allowLoopback)
	if err != nil {
		return fmt.Errorf("download SHA384SUMS.manifest.json: %w", err)
	}
	return updater.VerifyReleaseSumsManifestDigestOnly(raw, sumsBytes)
}

func expectedReleaseAssetName(tag, goos, goarch string) string {
	return updater.ExpectedReleaseAssetName(tag, goos, goarch)
}

func isDefaultGitHubAPIURL(raw string) bool {
	trimmed := strings.TrimRight(strings.TrimSpace(raw), "/")
	return trimmed == "" || strings.EqualFold(trimmed, defaultGitHubAPIURL)
}

func validateUpdateURL(rawURL string) error {
	return validateUpdateURLPolicy(rawURL, true)
}

func validateUpdateURLPolicy(rawURL string, allowLoopback bool) error {
	if !allowLoopback {
		return updater.ValidateUpdateURL(rawURL)
	}
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid updater URL %q", rawURL)
	}
	if parsed.User != nil {
		return fmt.Errorf("refusing updater URL with embedded credentials %q", rawURL)
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	isLoopback := host == "localhost"
	if !isLoopback {
		if addr, aErr := netip.ParseAddr(host); aErr == nil && addr.IsLoopback() {
			isLoopback = true
		}
	}
	if isLoopback && (parsed.Scheme == "http" || parsed.Scheme == "https") {
		return nil
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("refusing insecure non-HTTPS updater URL %q", rawURL)
	}
	return updater.ValidateUpdateURL(rawURL)
}

func secureUpdaterClient(base *http.Client) *http.Client {
	return secureUpdaterClientPolicy(base, true)
}

func secureUpdaterClientPolicy(base *http.Client, allowLoopback bool) *http.Client {
	if base == nil {
		base = &http.Client{Timeout: 2 * time.Minute}
	}
	cp := *base
	prevCheck := base.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := validateUpdateURLPolicy(req.URL.String(), allowLoopback); err != nil {
			return err
		}
		if prevCheck != nil {
			return prevCheck(req, via)
		}
		if len(via) >= 10 {
			return errors.New("stopped after 10 redirects")
		}
		return nil
	}
	return &cp
}

func fetchGitHubRelease(ctx context.Context, client *http.Client, apiBaseURL, repo, tag string) (*githubRelease, error) {
	if err := updater.ValidateRepo(repo); err != nil {
		return nil, err
	}
	cleanRepo := strings.TrimSpace(repo)
	base := strings.TrimRight(strings.TrimSpace(apiBaseURL), "/")
	if base == "" {
		base = defaultGitHubAPIURL
	}
	allowLoopback := !isDefaultGitHubAPIURL(base)

	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", base, cleanRepo)
	if strings.TrimSpace(tag) != "" {
		cleanTag, err := updater.NormalizeReleaseTag(tag)
		if err != nil {
			return nil, err
		}
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", base, cleanRepo, url.PathEscape(cleanTag))
	}
	if err := validateUpdateURLPolicy(endpoint, allowLoopback); err != nil {
		return nil, err
	}
	client = secureUpdaterClientPolicy(client, allowLoopback)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "go-share-updater/"+buildinfo.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query GitHub release %s: %w", endpoint, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("GitHub release query failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	const maxReleaseJSONBytes int64 = 2 << 20
	rawBody, err := io.ReadAll(io.LimitReader(resp.Body, maxReleaseJSONBytes+1))
	if err != nil {
		return nil, fmt.Errorf("read GitHub release JSON: %w", err)
	}
	if int64(len(rawBody)) > maxReleaseJSONBytes {
		return nil, fmt.Errorf("GitHub release JSON exceeds %d byte limit", maxReleaseJSONBytes)
	}
	var rel githubRelease
	if err := json.Unmarshal(rawBody, &rel); err != nil {
		return nil, fmt.Errorf("decode GitHub release JSON: %w", err)
	}
	return &rel, nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	return downloadBytesPolicy(ctx, client, rawURL, maxBytes, true)
}

func downloadBytesPolicy(ctx context.Context, client *http.Client, rawURL string, maxBytes int64, allowLoopback bool) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = updater.MaxUpdateMetadataSize
	}
	if err := validateUpdateURLPolicy(rawURL, allowLoopback); err != nil {
		return nil, err
	}
	client = secureUpdaterClientPolicy(client, allowLoopback)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "go-share-updater/"+buildinfo.Version)
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, rawURL)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("downloaded payload from %s exceeds %d byte limit", rawURL, maxBytes)
	}
	return data, nil
}

func downloadToFileSHA384(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes int64) (string, error) {
	return downloadToFileSHA384WithProgressPolicy(ctx, client, rawURL, dst, maxBytes, 0, nil, "", true)
}

func downloadToFileSHA384WithProgress(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes, expectedSize int64, ui *termui.Renderer, label string) (string, error) {
	return downloadToFileSHA384WithProgressPolicy(ctx, client, rawURL, dst, maxBytes, expectedSize, ui, label, true)
}

func downloadToFileSHA384WithProgressPolicy(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes, expectedSize int64, ui *termui.Renderer, label string, allowLoopback bool) (string, error) {
	if err := validateUpdateURLPolicy(rawURL, allowLoopback); err != nil {
		return "", err
	}
	client = secureUpdaterClientPolicy(client, allowLoopback)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "go-share-updater/"+buildinfo.Version)
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, rawURL)
	}

	totalSize := expectedSize
	if totalSize <= 0 && resp.ContentLength > 0 {
		totalSize = resp.ContentLength
	}
	var (
		pb   *termui.ProgressBar
		sp   *termui.Spinner
		body io.Reader = io.LimitReader(resp.Body, maxBytes+1)
	)
	if ui != nil && ui.Caps.IsTTY {
		if totalSize > 0 {
			pb = termui.NewProgressBar(ui, label, totalSize)
			body = termui.NewProgressReader(body, pb)
		} else {
			sp = termui.NewSpinner(ui, "Downloading "+label+"…")
			sp.Start()
		}
	}

	h384 := sha512.New384()
	n, err := io.Copy(io.MultiWriter(dst, h384), body)
	if err != nil {
		if pb != nil {
			pb.Abort()
		}
		if sp != nil {
			sp.Stop()
		}
		return "", err
	}
	if n > maxBytes {
		if pb != nil {
			pb.Abort()
		}
		if sp != nil {
			sp.Stop()
		}
		return "", fmt.Errorf("release archive exceeds %d MiB limit", maxBytes>>20)
	}

	if ui != nil {
		summary := fmt.Sprintf("  %s Downloaded %s %s", ui.SignalBold("✓"), ui.Bold(termui.Sanitize(label)), ui.Muted("("+termui.FormatBytes(n)+")"))
		if pb != nil {
			pb.Finish(summary)
		} else if sp != nil {
			sp.StopWithMessage(summary)
		} else if label != "" {
			fmt.Fprintf(ui.Out, "  Downloaded %s (%s)\n", termui.Sanitize(label), termui.FormatBytes(n))
		}
	}
	return hex.EncodeToString(h384.Sum(nil)), nil
}

func lookupChecksum(sumsBytes []byte, assetName string) (string, error) {
	return updater.LookupChecksum(sumsBytes, assetName)
}

func extractBinaryFromZip(zipPath, wantBase string, dst io.Writer) error {
	return updater.ExtractBinaryFromZip(zipPath, wantBase, dst)
}

func extractBinaryFromTarGz(tgzPath, wantBase string, dst io.Writer) error {
	return updater.ExtractBinaryFromTarGz(tgzPath, wantBase, dst)
}

func atomicReplaceExecutable(stagedPath, targetPath, goos string) error {
	_, err := updater.AtomicReplaceExecutable(stagedPath, targetPath, goos)
	return err
}

func isDevVersion(v string) bool {
	return updater.IsDevVersion(v)
}

func compareSemver(a, b string) int {
	return updater.CompareSemver(a, b)
}

// --- `go-share mesh update` ---

var (
	meshUpdatePollInterval      = 1 * time.Second
	meshUpdateReconnectDeadline = 40 * time.Second
)

func runMeshUpdate(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("mesh update", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		f             meshAdminFlags
		targetVersion string
		peerTargets   stringSliceFlag
		dryRun        bool
		force         bool
	)
	bindMeshAdminFlags(fs, &f)
	fs.StringVar(&targetVersion, "version", "", "Target release version (e.g. v0.4.1; defaults to latest stable release)")
	fs.Var(&peerTargets, "peer", "Limit peer updates to a specific paired node name or ID (repeatable or comma-separated)")
	fs.BoolVar(&dryRun, "dry-run", false, "Preview the rolling update plan without applying changes")
	fs.BoolVar(&force, "force", false, "Allow reinstalling the same version or downgrading")
	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()

	client, baseURL, token, err := resolveMeshAdminClient(ctx, f)
	if err != nil {
		return err
	}

	// Fetch current update status and paired peers for target resolution & dry-run / restart tracking.
	var initialSnap updater.StatusSnapshot
	if err := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/system/update", token, nil, &initialSnap); err != nil {
		return fmt.Errorf("fetch update status: %w", err)
	}

	var peersResp struct {
		Self  mesh.NodeInfo   `json:"self"`
		Peers []mesh.NodeInfo `json:"peers"`
	}
	if err := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/mesh/peers", token, nil, &peersResp); err != nil {
		return fmt.Errorf("fetch mesh peers: %w", err)
	}

	peerIDs, matchedPeers, err := resolveMeshUpdatePeerTargets(peerTargets, peersResp.Peers)
	if err != nil {
		return err
	}

	ui := termui.New(out)

	if dryRun {
		resolvedTarget := strings.TrimSpace(targetVersion)
		if resolvedTarget == "" {
			if initialSnap.LatestVersion == "" {
				var checked updater.StatusSnapshot
				if cErr := doMeshAdminJSON(ctx, client, http.MethodPost, baseURL+"/api/v1/system/update/check", token, nil, &checked); cErr == nil {
					initialSnap = checked
				}
			}
			resolvedTarget = initialSnap.LatestVersion
		}
		if resolvedTarget == "" {
			resolvedTarget = "latest"
		}

		planPeers := matchedPeers
		if len(peerTargets) == 0 {
			for _, p := range peersResp.Peers {
				if p.Paired {
					planPeers = append(planPeers, p)
				}
			}
		}

		if f.jsonOut {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(map[string]any{
				"dry_run":         true,
				"scope":           updater.ScopeMesh,
				"target_version":  resolvedTarget,
				"force":           force,
				"current_version": initialSnap.CurrentVersion,
				"peers":           planPeers,
				"self":            peersResp.Self,
			})
		}

		ui.Header("Mesh Update Plan (Dry Run)", fmt.Sprintf("Target %s", resolvedTarget))
		fmt.Fprintln(out)
		tableRows := make([][]termui.Cell, 0, len(planPeers)+1)
		step := 1
		for _, p := range planPeers {
			stateText := "planned (online)"
			stateTone := termui.TokenSignal
			if !p.Online {
				stateText = "offline (skipped)"
				stateTone = termui.TokenZinc
			}
			ver := p.Version
			if ver == "" {
				ver = "-"
			}
			tableRows = append(tableRows, []termui.Cell{
				{Text: fmt.Sprintf("%d", step), Tone: termui.TokenZinc},
				{Text: p.Name, Bold: true},
				{Text: fmt.Sprintf("%s/%s", p.OS, p.Arch), Tone: termui.TokenZinc},
				{Text: fmt.Sprintf("%s -> %s", ver, resolvedTarget)},
				{Text: stateText, Tone: stateTone},
			})
			step++
		}
		tableRows = append(tableRows, []termui.Cell{
			{Text: fmt.Sprintf("%d", step), Tone: termui.TokenZinc},
			{Text: peersResp.Self.Name + " (this device)", Bold: true},
			{Text: fmt.Sprintf("%s/%s", initialSnap.GOOS, initialSnap.GOARCH), Tone: termui.TokenZinc},
			{Text: fmt.Sprintf("%s -> %s", initialSnap.CurrentVersion, resolvedTarget)},
			{Text: "planned (last)", Tone: termui.TokenSignal},
		})
		ui.TableStyled([]string{"WAVE", "NODE", "PLATFORM", "VERSION", "ACTION"}, tableRows)
		fmt.Fprintln(out)
		ui.Hint("re-run without --dry-run to execute this rolling update.")
		return nil
	}

	sudo, err := confirmMeshAdminPasswordIO(ctx, client, baseURL, token, f.password, f.passwordStdin, os.Stdin, errOut)
	if err != nil {
		return err
	}

	rollReq := updater.RolloutRequest{
		Scope:         updater.ScopeMesh,
		TargetVersion: strings.TrimSpace(targetVersion),
		Force:         force,
		PeerIDs:       peerIDs,
	}
	var initialRollout updater.RolloutStatus
	if err := doMeshAdminSudoJSON(ctx, client, http.MethodPost, baseURL+"/api/v1/system/update/rollout", token, sudo, rollReq, &initialRollout); err != nil {
		return fmt.Errorf("start mesh rollout: %w", err)
	}

	if !f.jsonOut {
		sub := "Updating paired devices one by one, then this device last"
		ui.Header("Mesh Rolling Update", sub)
		fmt.Fprintln(out)
	}

	return watchMeshRollout(ctx, client, baseURL, token, initialSnap.CurrentVersion, initialRollout, f.jsonOut, ui, out)
}

func resolveMeshUpdatePeerTargets(rawTargets []string, peers []mesh.NodeInfo) ([]string, []mesh.NodeInfo, error) {
	if len(rawTargets) == 0 {
		return nil, nil, nil
	}
	tokens := make([]string, 0, len(rawTargets))
	for _, raw := range rawTargets {
		for _, part := range strings.Split(raw, ",") {
			if t := strings.TrimSpace(part); t != "" {
				tokens = append(tokens, t)
			}
		}
	}
	if len(tokens) == 0 {
		return nil, nil, nil
	}

	seen := make(map[string]struct{}, len(tokens))
	ids := make([]string, 0, len(tokens))
	matched := make([]mesh.NodeInfo, 0, len(tokens))
	for _, q := range tokens {
		ql := strings.ToLower(q)
		var found *mesh.NodeInfo
		for i := range peers {
			p := &peers[i]
			if !p.Paired {
				continue
			}
			if strings.EqualFold(p.NodeID, q) || strings.EqualFold(p.Name, q) || strings.HasPrefix(strings.ToLower(p.NodeID), ql) {
				found = p
				break
			}
		}
		if found == nil {
			var avail []string
			for _, p := range peers {
				if p.Paired {
					avail = append(avail, fmt.Sprintf("%s (%s)", p.Name, p.NodeID))
				}
			}
			if len(avail) == 0 {
				return nil, nil, fmt.Errorf("paired peer %q not found (no paired peers configured)", q)
			}
			return nil, nil, fmt.Errorf("paired peer %q not found (paired peers: %s)", q, strings.Join(avail, ", "))
		}
		if _, dup := seen[found.NodeID]; !dup {
			seen[found.NodeID] = struct{}{}
			ids = append(ids, found.NodeID)
			matched = append(matched, *found)
		}
	}
	return ids, matched, nil
}

func watchMeshRollout(
	ctx context.Context,
	client *http.Client,
	baseURL, token, initialVersion string,
	currentRollout updater.RolloutStatus,
	jsonOut bool,
	ui *termui.Renderer,
	out io.Writer,
) error {
	lastRendered := make(map[string]string)
	targetVersion := strings.TrimSpace(currentRollout.TargetVersion)
	sawDisconnect := false
	var disconnectSince time.Time

	emitChanges := func(r *updater.RolloutStatus) {
		if r == nil || jsonOut {
			return
		}
		if r.TargetVersion != "" {
			targetVersion = r.TargetVersion
		}
		for _, n := range r.Nodes {
			sig := n.State + "|" + n.Message
			if lastRendered[n.NodeID] == sig {
				continue
			}
			lastRendered[n.NodeID] = sig
			renderMeshUpdateNodeLine(ui, out, n)
		}
	}

	emitChanges(&currentRollout)

	pollInterval := meshUpdatePollInterval
	if pollInterval <= 0 {
		pollInterval = time.Second
	}
	reconnectBudget := meshUpdateReconnectDeadline
	if reconnectBudget <= 0 {
		reconnectBudget = 40 * time.Second
	}

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	for {
		var snap updater.StatusSnapshot
		err := doMeshAdminJSON(ctx, client, http.MethodGet, baseURL+"/api/v1/system/update", token, nil, &snap)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			// Coordinator may be restarting itself as the final step in the wave.
			if !sawDisconnect {
				sawDisconnect = true
				disconnectSince = time.Now()
				if !jsonOut {
					fmt.Fprintf(out, "  %s Coordinator restarting to finish update; waiting to reconnect…\n", ui.Muted("->"))
				}
			}
			if time.Since(disconnectSince) > reconnectBudget {
				return fmt.Errorf("lost connection to coordinator during update and it did not return within %s: %w", reconnectBudget, err)
			}
		} else {
			if snap.Rollout == nil {
				// A rollout was already initiated on the coordinator, so Rollout == nil means
				// the coordinator process restarted (either across a brief disconnect or between poll ticks).
				if targetVersion != "" {
					if updater.VersionsEqual(snap.CurrentVersion, targetVersion) {
						if jsonOut {
							enc := json.NewEncoder(out)
							enc.SetIndent("", "  ")
							return enc.Encode(snap)
						}
						fmt.Fprintf(out, "\n  %s Mesh rollout complete — coordinator restarted cleanly on %s\n",
							ui.SignalBold("✓"),
							ui.SignalBold(termui.Sanitize(snap.CurrentVersion)),
						)
						return nil
					}
					if jsonOut {
						enc := json.NewEncoder(out)
						enc.SetIndent("", "  ")
						_ = enc.Encode(snap)
					}
					return fmt.Errorf("coordinator restarted back on %s instead of target %s (automatic rollback likely occurred)", snap.CurrentVersion, targetVersion)
				}
				if initialVersion != "" && !updater.VersionsEqual(snap.CurrentVersion, initialVersion) {
					if jsonOut {
						enc := json.NewEncoder(out)
						enc.SetIndent("", "  ")
						return enc.Encode(snap)
					}
					fmt.Fprintf(out, "\n  %s Mesh rollout complete — coordinator restarted cleanly on %s\n",
						ui.SignalBold("✓"),
						ui.SignalBold(termui.Sanitize(snap.CurrentVersion)),
					)
					return nil
				}
				if jsonOut {
					enc := json.NewEncoder(out)
					enc.SetIndent("", "  ")
					_ = enc.Encode(snap)
				}
				return fmt.Errorf("coordinator restarted back on %s (automatic rollback likely occurred)", snap.CurrentVersion)
			}
			sawDisconnect = false

			if snap.Rollout != nil {
				currentRollout = *snap.Rollout
				emitChanges(snap.Rollout)
				switch snap.Rollout.State {
				case updater.RolloutStateCompleted:
					if jsonOut {
						enc := json.NewEncoder(out)
						enc.SetIndent("", "  ")
						return enc.Encode(snap.Rollout)
					}
					fmt.Fprintln(out)
					renderMeshRolloutSummaryTable(ui, snap.Rollout)
					fmt.Fprintf(out, "\n  %s Rolling update to %s completed.\n",
						ui.SignalBold("✓"),
						ui.SignalBold(termui.Sanitize(snap.Rollout.TargetVersion)),
					)
					return nil
				case updater.RolloutStateHalted, updater.RolloutStateFailed:
					if jsonOut {
						enc := json.NewEncoder(out)
						enc.SetIndent("", "  ")
						_ = enc.Encode(snap.Rollout)
					} else {
						fmt.Fprintln(out)
						renderMeshRolloutSummaryTable(ui, snap.Rollout)
						fmt.Fprintln(out)
						ui.WarningBox("ROLLOUT "+strings.ToUpper(snap.Rollout.State), snap.Rollout.Error)
					}
					if snap.Rollout.Error != "" {
						return fmt.Errorf("mesh update %s: %s", snap.Rollout.State, snap.Rollout.Error)
					}
					return fmt.Errorf("mesh update %s", snap.Rollout.State)
				}
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func renderMeshUpdateNodeLine(ui *termui.Renderer, out io.Writer, n updater.NodeRolloutStatus) {
	name := termui.Sanitize(n.Name)
	if name == "" {
		name = termui.Sanitize(n.NodeID)
	}
	if n.Self {
		name += " (self)"
	}
	stateBadge := formatNodeStateStyled(ui, n.State)
	msg := termui.Sanitize(n.Message)
	if msg != "" {
		fmt.Fprintf(out, "  %-24s  %-14s  %s\n", ui.Bold(name), stateBadge, ui.Muted(msg))
	} else {
		fmt.Fprintf(out, "  %-24s  %s\n", ui.Bold(name), stateBadge)
	}
}

func formatNodeStateStyled(ui *termui.Renderer, state string) string {
	switch state {
	case updater.NodeStateHealthy:
		return ui.SignalBold("healthy")
	case updater.NodeStateSkipped:
		return ui.Muted("skipped")
	case updater.NodeStateRolledBack:
		return ui.WarnBold("rolled back")
	case updater.NodeStateFailed:
		return ui.DangerBold("failed")
	case updater.NodeStatePending:
		return ui.Muted("pending")
	default:
		return ui.Bold(termui.Sanitize(state))
	}
}

func renderMeshRolloutSummaryTable(ui *termui.Renderer, r *updater.RolloutStatus) {
	if r == nil || len(r.Nodes) == 0 {
		return
	}
	rows := make([][]termui.Cell, 0, len(r.Nodes))
	for _, n := range r.Nodes {
		name := n.Name
		if n.Self {
			name += " (self)"
		}
		tone := termui.TokenDefault
		bold := false
		switch n.State {
		case updater.NodeStateHealthy:
			tone = termui.TokenSignal
			bold = true
		case updater.NodeStateRolledBack:
			tone = termui.TokenAmber
			bold = true
		case updater.NodeStateFailed:
			tone = termui.TokenRed
			bold = true
		case updater.NodeStateSkipped, updater.NodeStatePending:
			tone = termui.TokenZinc
		}
		ver := fmt.Sprintf("%s -> %s", n.FromVersion, n.TargetVersion)
		rows = append(rows, []termui.Cell{
			{Text: name, Bold: true},
			{Text: fmt.Sprintf("%s/%s", n.GOOS, n.GOARCH), Tone: termui.TokenZinc},
			{Text: ver},
			{Text: n.State, Tone: tone, Bold: bold},
			{Text: n.Message, Tone: termui.TokenZinc},
		})
	}
	ui.TableStyled([]string{"NODE", "PLATFORM", "VERSION", "STATE", "DETAIL"}, rows)
}

// Keep bytes import cleanly referenced.
var _ = bytes.NewReader
