package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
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
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"go-share/internal/buildinfo"
	"go-share/internal/crypto"
	"go-share/internal/termui"
)

const (
	defaultUpdateRepo   = "Sambit003/go-share"
	defaultGitHubAPIURL = "https://api.github.com"
	maxUpdateBinarySize = 256 << 20 // 256 MiB safety bound
)

type githubRelease struct {
	TagName string        `json:"tag_name"`
	HTMLURL string        `json:"html_url"`
	Assets  []githubAsset `json:"assets"`
}

type githubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type updateOptions struct {
	repo            string
	apiBaseURL      string
	targetVersion   string
	verifyKeySource string
	checkOnly       bool
	force           bool
	verbose         bool
	goos            string
	goarch          string
	currentVersion  string
	exePath         string
	httpClient      *http.Client
}

func runUpdate(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var opts updateOptions
	fs.StringVar(&opts.repo, "repo", defaultUpdateRepo, "GitHub repository (owner/repo)")
	fs.StringVar(&opts.targetVersion, "version", "", "Specific release tag to install (e.g. v0.3.0; defaults to latest)")
	fs.StringVar(&opts.verifyKeySource, "verify-key", os.Getenv("GOSHARE_UPDATE_PUBKEY"), "Path or HTTPS URL to ML-DSA-87 release public key to verify SHA384SUMS.manifest.json")
	fs.BoolVar(&opts.checkOnly, "check", false, "Check for updates without installing")
	fs.BoolVar(&opts.force, "force", false, "Install even if already running the target version")
	fs.BoolVar(&opts.verbose, "verbose", false, "Show technical signature and SHA-384 verification details")
	if err := fs.Parse(args); err != nil {
		return err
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

	sumsSp := termui.NewSpinner(ui, "Checking release integrity…")
	sumsSp.Start()
	sumsBytes, err := downloadBytes(ctx, opts.httpClient, sumsAsset.BrowserDownloadURL, 1<<20)
	sumsSp.Stop()
	if err != nil {
		return fmt.Errorf("download SHA384SUMS.txt: %w", err)
	}

	verifyKeySrc := strings.TrimSpace(opts.verifyKeySource)
	if verifyKeySrc != "" {
		if manifestAsset == nil {
			return fmt.Errorf("release %s is missing SHA384SUMS.manifest.json required by --verify-key", rel.TagName)
		}
		if err := verifyReleaseSumsManifest(ctx, opts.httpClient, manifestAsset.BrowserDownloadURL, verifyKeySrc, sumsBytes); err != nil {
			return err
		}
		fmt.Fprintf(out, "  %s ML-DSA-87 release manifest verified\n", ui.SignalBold("✓"))
	} else if manifestAsset != nil {
		// Validate manifest JSON structure & digest binding when present even without an explicit pinned key.
		if err := verifyReleaseSumsManifestDigestOnly(ctx, opts.httpClient, manifestAsset.BrowserDownloadURL, sumsBytes); err != nil {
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

	gotHex, err := downloadToFileSHA384WithProgress(ctx, opts.httpClient, archiveAsset.BrowserDownloadURL, tmpArchive, maxUpdateBinarySize, archiveAsset.Size, ui, assetName)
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

	if err := atomicReplaceExecutable(stagedPath, opts.exePath, opts.goos); err != nil {
		return err
	}
	cleanupStaged = false
	installSp.Stop()

	fmt.Fprintf(out, "  %s Updated %s to %s\n", ui.SignalBold("✓"), ui.Bold(termui.Sanitize(opts.exePath)), ui.SignalBold(termui.Sanitize(rel.TagName)))
	return nil
}

func verifyReleaseSumsManifest(ctx context.Context, client *http.Client, manifestURL, pubKeySource string, sumsBytes []byte) error {
	raw, err := downloadBytes(ctx, client, manifestURL, 1<<20)
	if err != nil {
		return fmt.Errorf("download SHA384SUMS.manifest.json: %w", err)
	}
	var manifest crypto.FileManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("parse SHA384SUMS.manifest.json: %w", err)
	}
	pubKeyBytes, err := loadPublicKeyBytes(pubKeySource, manifest.KeyID)
	if err != nil {
		return fmt.Errorf("load release verification key: %w", err)
	}
	if err := crypto.VerifyFileManifest(manifest, pubKeyBytes); err != nil {
		return fmt.Errorf("ML-DSA-87 release signature verification FAILED: %w", err)
	}
	return verifySumsMatchesManifest(manifest, sumsBytes)
}

func verifyReleaseSumsManifestDigestOnly(ctx context.Context, client *http.Client, manifestURL string, sumsBytes []byte) error {
	raw, err := downloadBytes(ctx, client, manifestURL, 1<<20)
	if err != nil {
		return fmt.Errorf("download SHA384SUMS.manifest.json: %w", err)
	}
	var manifest crypto.FileManifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("parse SHA384SUMS.manifest.json: %w", err)
	}
	return verifySumsMatchesManifest(manifest, sumsBytes)
}

func verifySumsMatchesManifest(manifest crypto.FileManifest, sumsBytes []byte) error {
	if int64(len(sumsBytes)) != manifest.Size {
		return fmt.Errorf("SHA384SUMS.txt size mismatch against manifest: got=%d manifest=%d", len(sumsBytes), manifest.Size)
	}
	s256 := sha256.Sum256(sumsBytes)
	s384 := sha512.Sum384(sumsBytes)
	got256 := hex.EncodeToString(s256[:])
	got384 := hex.EncodeToString(s384[:])
	if manifest.SHA256 != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(got256)), []byte(strings.ToLower(manifest.SHA256))) != 1 {
		return errors.New("SHA384SUMS.txt SHA-256 does not match signed release manifest")
	}
	if manifest.SHA384 != "" && subtle.ConstantTimeCompare([]byte(strings.ToLower(got384)), []byte(strings.ToLower(manifest.SHA384))) != 1 {
		return errors.New("SHA384SUMS.txt SHA-384 does not match signed release manifest")
	}
	return nil
}

func expectedReleaseAssetName(tag, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("go-share_%s_%s_%s%s", tag, goos, goarch, ext)
}

func validateUpdateURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid updater URL %q", rawURL)
	}
	if parsed.Scheme == "https" {
		return nil
	}
	if parsed.Scheme == "http" {
		host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
		if host == "localhost" {
			return nil
		}
		if addr, aErr := netip.ParseAddr(host); aErr == nil && addr.IsLoopback() {
			return nil
		}
	}
	return fmt.Errorf("refusing insecure non-HTTPS updater URL %q", rawURL)
}

func secureUpdaterClient(base *http.Client) *http.Client {
	cp := *base
	prevCheck := base.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := validateUpdateURL(req.URL.String()); err != nil {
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
	base := strings.TrimRight(apiBaseURL, "/")
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", base, repo)
	if strings.TrimSpace(tag) != "" {
		t := strings.TrimSpace(tag)
		if !strings.HasPrefix(t, "v") {
			t = "v" + t
		}
		endpoint = fmt.Sprintf("%s/repos/%s/releases/tags/%s", base, repo, t)
	}
	if err := validateUpdateURL(endpoint); err != nil {
		return nil, err
	}
	client = secureUpdaterClient(client)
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
	var rel githubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&rel); err != nil {
		return nil, fmt.Errorf("decode GitHub release JSON: %w", err)
	}
	return &rel, nil
}

func downloadBytes(ctx context.Context, client *http.Client, rawURL string, maxBytes int64) ([]byte, error) {
	if err := validateUpdateURL(rawURL); err != nil {
		return nil, err
	}
	client = secureUpdaterClient(client)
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
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes))
}

func downloadToFileSHA384(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes int64) (string, error) {
	return downloadToFileSHA384WithProgress(ctx, client, rawURL, dst, maxBytes, 0, nil, "")
}

func downloadToFileSHA384WithProgress(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes, expectedSize int64, ui *termui.Renderer, label string) (string, error) {
	if err := validateUpdateURL(rawURL); err != nil {
		return "", err
	}
	client = secureUpdaterClient(client)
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
	for _, line := range strings.Split(string(sumsBytes), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) < 2 {
			continue
		}
		digest := strings.ToLower(fields[0])
		name := strings.TrimPrefix(fields[1], "*")
		name = path.Base(strings.ReplaceAll(name, "\\", "/"))
		if name == assetName {
			if len(digest) != 96 {
				return "", fmt.Errorf("invalid SHA-384 digest length for %s", assetName)
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("no SHA-384 checksum entry found for %q in SHA384SUMS.txt", assetName)
}

func extractBinaryFromZip(zipPath, wantBase string, dst io.Writer) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return err
	}
	defer zr.Close()
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := path.Base(strings.ReplaceAll(f.Name, "\\", "/"))
		if !strings.EqualFold(base, wantBase) {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		n, copyErr := io.Copy(dst, io.LimitReader(rc, maxUpdateBinarySize+1))
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if n == 0 || n > maxUpdateBinarySize {
			return fmt.Errorf("invalid extracted binary size: %d", n)
		}
		return nil
	}
	return fmt.Errorf("binary %q not found in zip archive", wantBase)
}

func extractBinaryFromTarGz(tgzPath, wantBase string, dst io.Writer) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()
	gr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gr.Close()
	tr := tar.NewReader(gr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		base := path.Base(strings.ReplaceAll(hdr.Name, "\\", "/"))
		if base != wantBase {
			continue
		}
		n, copyErr := io.Copy(dst, io.LimitReader(tr, maxUpdateBinarySize+1))
		if copyErr != nil {
			return copyErr
		}
		if n == 0 || n > maxUpdateBinarySize {
			return fmt.Errorf("invalid extracted binary size: %d", n)
		}
		return nil
	}
	return fmt.Errorf("binary %q not found in tar.gz archive", wantBase)
}

func atomicReplaceExecutable(stagedPath, targetPath, goos string) error {
	if goos == "windows" {
		backupPath := targetPath + ".old"
		_ = os.Remove(backupPath)
		if _, err := os.Stat(targetPath); err == nil {
			if err := os.Rename(targetPath, backupPath); err != nil {
				return fmt.Errorf("move running executable aside: %w", err)
			}
		}
		if err := os.Rename(stagedPath, targetPath); err != nil {
			// Best-effort rollback
			_ = os.Rename(backupPath, targetPath)
			return fmt.Errorf("install updated executable: %w", err)
		}
		// Clean up old executable if not locked by the running process
		_ = os.Remove(backupPath)
		return nil
	}
	if err := os.Rename(stagedPath, targetPath); err != nil {
		return fmt.Errorf("replace executable %s: %w", targetPath, err)
	}
	return nil
}

func isDevVersion(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	return low == "" || low == "dev" || strings.HasPrefix(low, "dev-")
}

func compareSemver(a, b string) int {
	pa := parseSemverParts(a)
	pb := parseSemverParts(b)
	for i := 0; i < 3; i++ {
		if pa[i] < pb[i] {
			return -1
		}
		if pa[i] > pb[i] {
			return 1
		}
	}
	return 0
}

func parseSemverParts(v string) [3]int {
	var out [3]int
	s := strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(s, "-+"); idx >= 0 {
		s = s[:idx]
	}
	parts := strings.Split(s, ".")
	for i := 0; i < len(parts) && i < 3; i++ {
		n, _ := strconv.Atoi(parts[i])
		out[i] = n
	}
	return out
}

// bytesReader is a helper used in tests; keep bytes imported cleanly via check.
var _ = bytes.NewReader
