package updater

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/buildinfo"
)

var allowedGitHubHosts = map[string]struct{}{
	"api.github.com":                       {},
	"github.com":                           {},
	"objects.githubusercontent.com":        {},
	"release-assets.githubusercontent.com": {},
}

// CheckerOptions configures a GitHub Releases Checker.
type CheckerOptions struct {
	Repo          string
	APIBaseURL    string
	GitHubWebURL  string
	HTTPClient    *http.Client
	UserAgent     string
	AllowLoopback bool
}

// Checker queries GitHub Releases with ETag caching and strict HTTPS host allowlisting.
type Checker struct {
	repo          string
	apiBaseURL    string
	githubWebURL  string
	userAgent     string
	httpClient    *http.Client
	allowLoopback bool

	mu          sync.Mutex
	lastETag    string
	lastRelease *GitHubRelease
}

// NewChecker creates a validated release checker.
func NewChecker(opts CheckerOptions) (*Checker, error) {
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = DefaultRepo
	}
	if err := ValidateRepo(repo); err != nil {
		return nil, err
	}
	apiBase := strings.TrimRight(strings.TrimSpace(opts.APIBaseURL), "/")
	if apiBase == "" {
		apiBase = DefaultGitHubAPIURL
	}
	webBase := strings.TrimRight(strings.TrimSpace(opts.GitHubWebURL), "/")
	if webBase == "" {
		webBase = DefaultGitHubWebURL
	}
	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	ua := strings.TrimSpace(opts.UserAgent)
	if ua == "" {
		ua = "go-share-updater/" + buildinfo.Version
	}
	if err := validateUpdateURL(apiBase, opts.AllowLoopback); err != nil {
		return nil, fmt.Errorf("invalid API base URL: %w", err)
	}
	if err := validateUpdateURL(webBase, opts.AllowLoopback); err != nil {
		return nil, fmt.Errorf("invalid GitHub web URL: %w", err)
	}
	return &Checker{
		repo:          repo,
		apiBaseURL:    apiBase,
		githubWebURL:  webBase,
		userAgent:     ua,
		httpClient:    client,
		allowLoopback: opts.AllowLoopback,
	}, nil
}

// Repo returns the configured GitHub owner/repo slug.
func (c *Checker) Repo() string {
	return c.repo
}

// ValidateRepo validates a strict GitHub owner/repo identifier.
func ValidateRepo(raw string) error {
	s := strings.TrimSpace(raw)
	parts := strings.Split(s, "/")
	if len(parts) != 2 {
		return fmt.Errorf("%w: repository %q must be in owner/repo format", ErrInvalidConfig, raw)
	}
	for _, seg := range parts {
		if len(seg) == 0 || len(seg) > 100 || seg == "." || seg == ".." || strings.Contains(seg, "..") {
			return fmt.Errorf("%w: invalid repository segment in %q", ErrInvalidConfig, raw)
		}
		for i := 0; i < len(seg); i++ {
			ch := seg[i]
			isAlphaNum := (ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9')
			if i == 0 && !isAlphaNum {
				return fmt.Errorf("%w: invalid repository segment in %q", ErrInvalidConfig, raw)
			}
			if !isAlphaNum && ch != '-' && ch != '_' && ch != '.' {
				return fmt.Errorf("%w: invalid repository segment in %q", ErrInvalidConfig, raw)
			}
		}
	}
	return nil
}

// ValidateUpdateURL enforces strict HTTPS and the GitHub release host allowlist.
func ValidateUpdateURL(rawURL string) error {
	return validateUpdateURL(rawURL, false)
}

func validateUpdateURL(rawURL string, allowLoopback bool) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid updater URL %q", rawURL)
	}
	if parsed.User != nil {
		return fmt.Errorf("refusing updater URL with embedded credentials %q", rawURL)
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if host == "" {
		return fmt.Errorf("invalid updater URL host %q", rawURL)
	}
	if allowLoopback && isLoopbackHost(host) && (parsed.Scheme == "http" || parsed.Scheme == "https") {
		return nil
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS updater URL %q", rawURL)
	}
	if _, ok := allowedGitHubHosts[host]; !ok {
		return fmt.Errorf("refusing updater URL host %q outside GitHub allowlist", host)
	}
	return nil
}

func validateHTTPSOrLoopbackURL(rawURL string, allowLoopback bool) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || parsed.Host == "" {
		return fmt.Errorf("invalid URL %q", rawURL)
	}
	if parsed.User != nil {
		return fmt.Errorf("refusing URL with embedded credentials %q", rawURL)
	}
	host := strings.ToLower(strings.TrimSuffix(parsed.Hostname(), "."))
	if allowLoopback && isLoopbackHost(host) && (parsed.Scheme == "http" || parsed.Scheme == "https") {
		return nil
	}
	if parsed.Scheme != "https" {
		return fmt.Errorf("refusing non-HTTPS URL %q", rawURL)
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
		return true
	}
	return false
}

func secureUpdaterClient(base *http.Client, allowLoopback bool) *http.Client {
	if base == nil {
		base = &http.Client{Timeout: 2 * time.Minute}
	}
	cp := *base
	prevCheck := base.CheckRedirect
	cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
		if err := validateUpdateURL(req.URL.String(), allowLoopback); err != nil {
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

func cloneGitHubRelease(rel *GitHubRelease) *GitHubRelease {
	if rel == nil {
		return nil
	}
	cp := *rel
	if rel.Assets != nil {
		cp.Assets = make([]GitHubAsset, len(rel.Assets))
		copy(cp.Assets, rel.Assets)
	}
	return &cp
}

// CheckLatest fetches the latest stable GitHub release, honoring ETag / 304 Not Modified caching
// and rejecting draft or prerelease releases.
func (c *Checker) CheckLatest(ctx context.Context) (*GitHubRelease, bool, error) {
	endpoint := fmt.Sprintf("%s/repos/%s/releases/latest", c.apiBaseURL, c.repo)
	if err := validateUpdateURL(endpoint, c.allowLoopback); err != nil {
		return nil, false, err
	}

	c.mu.Lock()
	etag := c.lastETag
	cached := cloneGitHubRelease(c.lastRelease)
	c.mu.Unlock()

	client := secureUpdaterClient(c.httpClient, c.allowLoopback)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, false, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", c.userAgent)
	if etag != "" && cached != nil {
		req.Header.Set("If-None-Match", etag)
	}

	resp, err := client.Do(req)
	if err != nil {
		return nil, false, fmt.Errorf("query GitHub latest release: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotModified && cached != nil {
		return cached, true, nil
	}
	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, false, fmt.Errorf("GitHub release query failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}

	body, err := readBoundedBody(resp.Body, 2<<20)
	if err != nil {
		return nil, false, fmt.Errorf("read GitHub release JSON: %w", err)
	}
	var rel GitHubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, false, fmt.Errorf("decode GitHub release JSON: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, false, errors.New("release metadata missing tag_name")
	}
	if rel.Draft || rel.Prerelease || IsPrereleaseVersion(rel.TagName) {
		return nil, false, fmt.Errorf("%w: ignoring draft/prerelease tag %q", ErrNoStableRelease, rel.TagName)
	}

	newETag := strings.TrimSpace(resp.Header.Get("ETag"))
	c.mu.Lock()
	c.lastETag = newETag
	c.lastRelease = cloneGitHubRelease(&rel)
	c.mu.Unlock()

	return &rel, false, nil
}

// FetchRelease fetches either the latest stable release (when tag is empty) or a specific tag.
func (c *Checker) FetchRelease(ctx context.Context, tag string) (*GitHubRelease, error) {
	t := strings.TrimSpace(tag)
	if t == "" {
		rel, _, err := c.CheckLatest(ctx)
		return rel, err
	}
	cleanTag, err := normalizeReleaseTag(t)
	if err != nil {
		return nil, err
	}
	endpoint := fmt.Sprintf("%s/repos/%s/releases/tags/%s", c.apiBaseURL, c.repo, url.PathEscape(cleanTag))
	if err := validateUpdateURL(endpoint, c.allowLoopback); err != nil {
		return nil, err
	}

	client := secureUpdaterClient(c.httpClient, c.allowLoopback)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("query GitHub release %s: %w", cleanTag, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		return nil, fmt.Errorf("GitHub release query failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	body, err := readBoundedBody(resp.Body, 2<<20)
	if err != nil {
		return nil, fmt.Errorf("read GitHub release JSON: %w", err)
	}
	var rel GitHubRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("decode GitHub release JSON: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, errors.New("release metadata missing tag_name")
	}
	if rel.Draft {
		return nil, fmt.Errorf("%w: refusing draft release %q", ErrNoStableRelease, rel.TagName)
	}
	return &rel, nil
}

// FetchReleaseSumsDirect downloads SHA384SUMS.txt directly from GitHub's release download URL
// for independent peer-relayed cross-verification.
func (c *Checker) FetchReleaseSumsDirect(ctx context.Context, tag string) ([]byte, error) {
	cleanTag, err := normalizeReleaseTag(tag)
	if err != nil {
		return nil, err
	}
	rawURL := fmt.Sprintf("%s/%s/releases/download/%s/SHA384SUMS.txt", c.githubWebURL, c.repo, url.PathEscape(cleanTag))
	return c.DownloadBytes(ctx, rawURL, MaxUpdateMetadataSize)
}

// DownloadBytes downloads a bounded metadata payload (e.g. SHA384SUMS.txt or manifest) using strict host allowlisting.
func (c *Checker) DownloadBytes(ctx context.Context, rawURL string, maxBytes int64) ([]byte, error) {
	if maxBytes <= 0 {
		maxBytes = MaxUpdateMetadataSize
	}
	return downloadBytesInternal(ctx, c.httpClient, rawURL, maxBytes, c.userAgent, c.allowLoopback)
}

// DownloadToFileSHA384 streams a release archive to dst while computing its SHA-384 digest.
func (c *Checker) DownloadToFileSHA384(ctx context.Context, rawURL string, dst io.Writer, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		maxBytes = MaxUpdateArchiveSize
	}
	return downloadToFileSHA384Internal(ctx, c.httpClient, rawURL, dst, maxBytes, c.userAgent, c.allowLoopback)
}

// DownloadToFileSHA384 streams a release archive from an allowlisted HTTPS GitHub URL to dst
// while computing its lowercase hex SHA-384 digest and enforcing maxBytes.
func DownloadToFileSHA384(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes int64) (string, error) {
	if maxBytes <= 0 {
		maxBytes = MaxUpdateArchiveSize
	}
	return downloadToFileSHA384Internal(ctx, client, rawURL, dst, maxBytes, "go-share-updater/"+buildinfo.Version, false)
}

func downloadBytesInternal(ctx context.Context, client *http.Client, rawURL string, maxBytes int64, userAgent string, allowLoopback bool) ([]byte, error) {
	if err := validateUpdateURL(rawURL, allowLoopback); err != nil {
		return nil, err
	}
	c := secureUpdaterClient(client, allowLoopback)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, rawURL)
	}
	return readBoundedBody(resp.Body, maxBytes)
}

func downloadToFileSHA384Internal(ctx context.Context, client *http.Client, rawURL string, dst io.Writer, maxBytes int64, userAgent string, allowLoopback bool) (string, error) {
	if err := validateUpdateURL(rawURL, allowLoopback); err != nil {
		return "", err
	}
	c := secureUpdaterClient(client, allowLoopback)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return "", err
	}
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d downloading %s", resp.StatusCode, rawURL)
	}
	h384 := sha512.New384()
	n, err := io.Copy(io.MultiWriter(dst, h384), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", err
	}
	if n > maxBytes {
		return "", fmt.Errorf("release archive exceeds %d MiB limit", maxBytes>>20)
	}
	if n == 0 {
		return "", errors.New("downloaded release archive is empty")
	}
	return hex.EncodeToString(h384.Sum(nil)), nil
}

func readBoundedBody(r io.Reader, maxBytes int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, fmt.Errorf("response body exceeds %d byte limit", maxBytes)
	}
	return data, nil
}

// NormalizeReleaseTag validates and normalizes a GitHub release tag, rejecting path traversal,
// query/fragment characters, percent-encoding, and control characters, and adding a leading "v"
// to bare numeric SemVer strings.
func NormalizeReleaseTag(raw string) (string, error) {
	return normalizeReleaseTag(raw)
}

func normalizeReleaseTag(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" {
		return "", fmt.Errorf("%w: release tag must not be empty", ErrInvalidConfig)
	}
	if t == "." || strings.Contains(t, "..") || strings.ContainsAny(t, "/\\?#%") {
		return "", fmt.Errorf("%w: invalid release tag %q", ErrInvalidConfig, raw)
	}
	for i := 0; i < len(t); i++ {
		if t[i] <= 0x20 || t[i] == 0x7f {
			return "", fmt.Errorf("%w: invalid release tag %q", ErrInvalidConfig, raw)
		}
	}
	if strings.HasPrefix(t, "V") && len(t) > 1 && t[1] >= '0' && t[1] <= '9' {
		t = "v" + t[1:]
	} else if !strings.HasPrefix(t, "v") && len(t) > 0 && t[0] >= '0' && t[0] <= '9' {
		t = "v" + t
	}
	return t, nil
}

// ExpectedReleaseAssetName returns the canonical GitHub Release archive name for (tag, goos, goarch).
func ExpectedReleaseAssetName(tag, goos, goarch string) string {
	ext := ".tar.gz"
	if goos == "windows" {
		ext = ".zip"
	}
	return fmt.Sprintf("go-share_%s_%s_%s%s", tag, goos, goarch, ext)
}

// LookupChecksum locates the 96-char hex SHA-384 digest for assetName in SHA384SUMS.txt.
func LookupChecksum(sumsBytes []byte, assetName string) (string, error) {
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
			if _, err := hex.DecodeString(digest); err != nil {
				return "", fmt.Errorf("invalid SHA-384 hex digest for %s: %w", assetName, err)
			}
			return digest, nil
		}
	}
	return "", fmt.Errorf("no SHA-384 checksum entry found for %q in SHA384SUMS.txt", assetName)
}

// ExtractBinaryFromArchive extracts the go-share executable from a .zip or .tar.gz release archive.
func ExtractBinaryFromArchive(archivePath, assetName, goos string, dst io.Writer) error {
	wantBase := "go-share"
	if goos == "windows" {
		wantBase = "go-share.exe"
	}
	if strings.HasSuffix(strings.ToLower(assetName), ".zip") || strings.HasSuffix(strings.ToLower(archivePath), ".zip") {
		return ExtractBinaryFromZip(archivePath, wantBase, dst)
	}
	return ExtractBinaryFromTarGz(archivePath, wantBase, dst)
}

// ExtractBinaryFromZip extracts wantBase from zipPath into dst with MaxUpdateArchiveSize safety bounds.
func ExtractBinaryFromZip(zipPath, wantBase string, dst io.Writer) error {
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
		n, copyErr := io.Copy(dst, io.LimitReader(rc, MaxUpdateArchiveSize+1))
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if n == 0 || n > MaxUpdateArchiveSize {
			return fmt.Errorf("invalid extracted binary size: %d", n)
		}
		return nil
	}
	return fmt.Errorf("binary %q not found in zip archive", wantBase)
}

// ExtractBinaryFromTarGz extracts wantBase from tgzPath into dst with MaxUpdateArchiveSize safety bounds.
func ExtractBinaryFromTarGz(tgzPath, wantBase string, dst io.Writer) error {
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
		n, copyErr := io.Copy(dst, io.LimitReader(tr, MaxUpdateArchiveSize+1))
		if copyErr != nil {
			return copyErr
		}
		if n == 0 || n > MaxUpdateArchiveSize {
			return fmt.Errorf("invalid extracted binary size: %d", n)
		}
		return nil
	}
	return fmt.Errorf("binary %q not found in tar.gz archive", wantBase)
}

// IsDevVersion reports whether v represents a local/development build without a release tag.
func IsDevVersion(v string) bool {
	low := strings.ToLower(strings.TrimSpace(v))
	return low == "" || low == "dev" || strings.HasPrefix(low, "dev-") || strings.HasPrefix(low, "dev+")
}

// IsPrereleaseVersion reports whether v has a SemVer pre-release suffix (e.g. v0.4.0-rc.1).
func IsPrereleaseVersion(v string) bool {
	sv, ok := parseSemverStrict(v)
	return ok && len(sv.pre) > 0
}

// NormalizeVersion normalizes a version string for equality comparison (adding a leading "v" for numeric versions).
func NormalizeVersion(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, "V") {
		s = "v" + s[1:]
	}
	if !strings.HasPrefix(s, "v") && s[0] >= '0' && s[0] <= '9' {
		s = "v" + s
	}
	return s
}

// VersionsEqual reports whether two version strings represent the same release version.
func VersionsEqual(a, b string) bool {
	na, nb := NormalizeVersion(a), NormalizeVersion(b)
	if na == "" || nb == "" {
		return na == nb
	}
	if na == nb {
		return true
	}
	sa, oka := parseSemverStrict(na)
	sb, okb := parseSemverStrict(nb)
	if oka && okb {
		return compareParsedSemver(sa, sb) == 0
	}
	return false
}

type parsedSemver struct {
	core [3]int
	pre  []string
}

func parseSemverStrict(raw string) (parsedSemver, bool) {
	var out parsedSemver
	s := strings.TrimSpace(raw)
	if s == "" {
		return out, false
	}
	if strings.HasPrefix(s, "v") || strings.HasPrefix(s, "V") {
		s = s[1:]
	}
	// Strip build metadata (+...)
	if idx := strings.IndexByte(s, '+'); idx >= 0 {
		s = s[:idx]
	}
	var preStr string
	if idx := strings.IndexByte(s, '-'); idx >= 0 {
		preStr = s[idx+1:]
		s = s[:idx]
		if preStr == "" {
			return out, false
		}
	}
	parts := strings.Split(s, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return out, false
	}
	for i, p := range parts {
		if p == "" {
			return out, false
		}
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return out, false
		}
		out.core[i] = n
	}
	if preStr != "" {
		preParts := strings.Split(preStr, ".")
		for _, p := range preParts {
			if p == "" {
				return out, false
			}
		}
		out.pre = preParts
	}
	return out, true
}

// CompareSemver compares two SemVer 2.0 version strings, returning -1 if a < b, 0 if a == b, or +1 if a > b.
// Pre-release versions sort lower than the corresponding stable release (e.g. v0.4.0-rc.1 < v0.4.0).
func CompareSemver(a, b string) int {
	sa, oka := parseSemverStrict(a)
	sb, okb := parseSemverStrict(b)
	if !oka && !okb {
		return strings.Compare(strings.TrimSpace(a), strings.TrimSpace(b))
	}
	if !oka {
		return -1
	}
	if !okb {
		return 1
	}
	return compareParsedSemver(sa, sb)
}

func compareParsedSemver(a, b parsedSemver) int {
	for i := 0; i < 3; i++ {
		if a.core[i] < b.core[i] {
			return -1
		}
		if a.core[i] > b.core[i] {
			return 1
		}
	}
	// Release without pre-release has higher precedence than pre-release.
	if len(a.pre) == 0 && len(b.pre) == 0 {
		return 0
	}
	if len(a.pre) == 0 {
		return 1
	}
	if len(b.pre) == 0 {
		return -1
	}
	minLen := len(a.pre)
	if len(b.pre) < minLen {
		minLen = len(b.pre)
	}
	for i := 0; i < minLen; i++ {
		ai, bi := a.pre[i], b.pre[i]
		if ai == bi {
			continue
		}
		an, aIsNum := parseASCIIUint(ai)
		bn, bIsNum := parseASCIIUint(bi)
		switch {
		case aIsNum && bIsNum:
			if an < bn {
				return -1
			}
			return 1
		case aIsNum && !bIsNum:
			return -1 // numeric identifiers always have lower precedence than non-numeric
		case !aIsNum && bIsNum:
			return 1
		default:
			return strings.Compare(ai, bi)
		}
	}
	if len(a.pre) < len(b.pre) {
		return -1
	}
	if len(a.pre) > len(b.pre) {
		return 1
	}
	return 0
}

func parseASCIIUint(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}
