package main

import (
	"bufio"
	"context"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"go-share/internal/domain"
	"go-share/internal/termui"
)

const (
	syncStateFileName  = ".goshare-sync-state.json"
	syncIgnoreFileName = ".goshareignore"
)

type syncStateEntry struct {
	FileID  string `json:"file_id"`
	SHA384  string `json:"sha384"`
	Size    int64  `json:"size"`
	ModNano int64  `json:"mod_nano"`
}

type syncStateFile struct {
	Version int                       `json:"version"`
	Files   map[string]syncStateEntry `json:"files"`
}

type localFileEntry struct {
	RelPath  string
	FullPath string
	Size     int64
	ModNano  int64
	SHA384   string
}

type syncIgnoreMatcher struct {
	patterns []string
}

func loadSyncIgnore(dir string) *syncIgnoreMatcher {
	m := &syncIgnoreMatcher{
		patterns: []string{
			syncStateFileName,
			syncIgnoreFileName,
			".git/",
			".DS_Store",
			"Thumbs.db",
			"*.goshare-tmp",
		},
	}
	raw, err := os.ReadFile(filepath.Join(dir, syncIgnoreFileName))
	if err != nil {
		return m
	}
	for _, line := range strings.Split(string(raw), "\n") {
		p := strings.TrimSpace(line)
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		m.patterns = append(m.patterns, filepath.ToSlash(p))
	}
	return m
}

func (m *syncIgnoreMatcher) Match(relPosix string, isDir bool) bool {
	relPosix = strings.TrimPrefix(filepath.ToSlash(relPosix), "./")
	if relPosix == "" || relPosix == "." {
		return false
	}
	base := path.Base(relPosix)
	if base == syncStateFileName || strings.HasSuffix(base, ".goshare-tmp") {
		return true
	}
	parts := strings.Split(relPosix, "/")
	for _, pat := range m.patterns {
		dirOnly := strings.HasSuffix(pat, "/")
		cleanPat := strings.TrimSuffix(pat, "/")
		if cleanPat == "" {
			continue
		}
		if dirOnly {
			for i, seg := range parts {
				if i == len(parts)-1 && !isDir {
					continue
				}
				if ok, _ := path.Match(cleanPat, seg); ok {
					return true
				}
			}
			if isDir {
				if ok, _ := path.Match(cleanPat, relPosix); ok {
					return true
				}
			}
			continue
		}
		if strings.Contains(cleanPat, "/") {
			if ok, _ := path.Match(cleanPat, relPosix); ok {
				return true
			}
			continue
		}
		if ok, _ := path.Match(cleanPat, base); ok {
			return true
		}
	}
	return false
}

func loadSyncState(dir string) *syncStateFile {
	st := &syncStateFile{
		Version: 1,
		Files:   make(map[string]syncStateEntry),
	}
	raw, err := os.ReadFile(filepath.Join(dir, syncStateFileName))
	if err != nil {
		return st
	}
	var parsed syncStateFile
	if err := json.Unmarshal(raw, &parsed); err == nil && parsed.Files != nil {
		st.Files = parsed.Files
	}
	return st
}

func saveSyncState(dir string, st *syncStateFile) error {
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	target := filepath.Join(dir, syncStateFileName)
	tmpFile, err := os.CreateTemp(dir, ".goshare-sync-state-*.goshare-tmp")
	if err != nil {
		return err
	}
	tmp := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmp)
		}
	}()
	_ = tmpFile.Chmod(0o600)
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		return err
	}
	keepTmp = true
	return nil
}

func runSync(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("sync", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		opts       meshCLIOptions
		configPath string
		interval   time.Duration
		once       bool
	)
	fs.StringVar(&opts.target, "to", "", "Target Go-Share URL or mDNS node name (defaults to local node if omitted)")
	fs.StringVar(&configPath, "config", "", "Path to go-share.env configuration file")
	fs.BoolVar(&opts.broadcastAll, "all", false, "Broadcast newly uploaded files to all paired LAN nodes")
	fs.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN)")
	fs.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token is not set")
	fs.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login if --token is not set")
	fs.StringVar(&opts.folderPrefix, "folder", "", "Remote folder prefix (defaults to local directory basename)")
	fs.StringVar(&opts.encryptionMode, "encryption", "managed", "Encryption mode for uploads (managed or none)")
	fs.DurationVar(&opts.discoverTimeout, "discover-timeout", 2*time.Second, "mDNS browse timeout when --to is a node name")
	fs.Int64Var(&opts.chunkSize, "chunk-size", 256<<10, "Resumable upload chunk size in bytes")
	fs.DurationVar(&interval, "interval", 3*time.Second, "Periodic reconciliation interval")
	fs.BoolVar(&once, "once", false, "Run a single two-way sync pass and exit")

	if err := fs.Parse(reorderPositionalAfterFlags(args, fs)); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("usage: go-share sync <dir> [--to URL] [--folder PREFIX] [--interval 3s] [--all] [--once]")
	}

	dirPath := filepath.Clean(fs.Arg(0))
	if err := os.MkdirAll(dirPath, 0o755); err != nil {
		return fmt.Errorf("ensure sync directory %q: %w", dirPath, err)
	}
	if interval < 500*time.Millisecond {
		interval = 500 * time.Millisecond
	}

	remoteRoot := strings.TrimSpace(opts.folderPrefix)
	if remoteRoot == "" {
		remoteRoot = filepath.Base(dirPath)
	}
	sanitizedRoot, err := domain.SanitizeFolderPath(remoteRoot)
	if err != nil {
		return err
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var baseURL string
	if strings.TrimSpace(opts.target) == "" {
		baseURL, _ = resolveLocalServerURL("", configPath)
	} else {
		baseURL, err = resolveSendTarget(ctx, opts.target, opts.discoverTimeout)
		if err != nil {
			return err
		}
	}

	client := newUploadHTTPClient(5 * time.Minute)
	token, err := resolveAuthToken(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}

	var outMu sync.Mutex
	ui := termui.New(out)
	errUI := termui.New(errOut)
	var totalStats syncPassStats

	outMu.Lock()
	renderSyncHeader(ui, dirPath, baseURL, sanitizedRoot, interval, opts.broadcastAll)
	outMu.Unlock()

	st, err := runSyncPassWithUI(ctx, client, baseURL, token, dirPath, sanitizedRoot, opts, ui, &outMu)
	if err != nil {
		return err
	}
	totalStats.add(st)
	if once {
		return nil
	}

	triggerCh := make(chan struct{}, 1)
	sseClient := newLANHTTPClient(0)
	sseDone := make(chan struct{})
	go func() {
		defer close(sseDone)
		for {
			if ctx.Err() != nil {
				return
			}
			_ = listenFileEventsSSE(ctx, sseClient, baseURL, token, func() {
				select {
				case triggerCh <- struct{}{}:
				default:
				}
			})
			select {
			case <-ctx.Done():
				return
			case <-time.After(3 * time.Second):
			}
		}
	}()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	warnPass := func(err error) {
		outMu.Lock()
		if errUI.Caps.IsTTY {
			errUI.WarningBox("sync pass", err.Error())
		} else {
			fmt.Fprintf(errOut, "sync pass warning: %s\n", termui.Sanitize(err.Error()))
		}
		outMu.Unlock()
	}

	for {
		select {
		case <-ctx.Done():
			<-sseDone
			outMu.Lock()
			renderSyncStopSummary(ui, totalStats)
			outMu.Unlock()
			return nil
		case <-triggerCh:
			if st, err := runSyncPassWithUI(ctx, client, baseURL, token, dirPath, sanitizedRoot, opts, ui, &outMu); err != nil {
				warnPass(err)
			} else {
				totalStats.add(st)
			}
		case <-ticker.C:
			if st, err := runSyncPassWithUI(ctx, client, baseURL, token, dirPath, sanitizedRoot, opts, ui, &outMu); err != nil {
				warnPass(err)
			} else {
				totalStats.add(st)
			}
		}
	}
}

func renderSyncHeader(ui *termui.Renderer, dirPath, baseURL, sanitizedRoot string, interval time.Duration, broadcastAll bool) {
	if ui == nil {
		return
	}
	if ui.Caps.IsTTY {
		sub := "Two-way encrypted sync · Ctrl+C to stop"
		if !ui.Caps.Unicode {
			sub = "Two-way encrypted sync - Ctrl+C to stop"
		}
		ui.Header("Folder Sync", sub)
		rows := []termui.KVRow{
			{Key: "Directory", Value: dirPath, Bold: true},
			{Key: "Target", Value: baseURL},
			{Key: "Remote Root", Value: "/" + sanitizedRoot},
			{Key: "Interval", Value: termui.FormatDuration(interval)},
		}
		if broadcastAll {
			rows = append(rows, termui.KVRow{Key: "Broadcast", Value: "all paired nodes", Tone: termui.TokenSignal})
		}
		ui.KV(rows)
		fmt.Fprintln(ui.Out)
		return
	}
	fmt.Fprintf(ui.Out, "Two-way syncing %s <-> %s (folder=/%s, interval=%s)\n",
		termui.Sanitize(dirPath), termui.Sanitize(baseURL), termui.Sanitize(sanitizedRoot), interval)
}

func renderSyncStopSummary(ui *termui.Renderer, total syncPassStats) {
	if ui == nil {
		return
	}
	if ui.Caps.IsTTY {
		sep := " · "
		if !ui.Caps.Unicode {
			sep = " - "
		}
		summary := fmt.Sprintf("Two-way sync stopped%s%d uploaded%s%d downloaded%s%d conflicts%s%d removed",
			sep, total.Uploaded, sep, total.Downloaded, sep, total.Conflicts, sep, total.Removed)
		fmt.Fprintf(ui.Out, "\n  %s\n", ui.Muted(summary))
		return
	}
	fmt.Fprintf(ui.Out, "Two-way sync stopped (uploaded=%d downloaded=%d conflicts=%d removed=%d).\n",
		total.Uploaded, total.Downloaded, total.Conflicts, total.Removed)
}

type syncPassStats struct {
	Uploaded   int
	Downloaded int
	Conflicts  int
	Removed    int
}

func (s *syncPassStats) add(other syncPassStats) {
	s.Uploaded += other.Uploaded
	s.Downloaded += other.Downloaded
	s.Conflicts += other.Conflicts
	s.Removed += other.Removed
}

func runSyncPass(
	ctx context.Context,
	client *http.Client,
	baseURL, token, localDir, remoteRoot string,
	opts meshCLIOptions,
	out io.Writer,
	outMu *sync.Mutex,
) (syncPassStats, error) {
	return runSyncPassWithUI(ctx, client, baseURL, token, localDir, remoteRoot, opts, termui.New(out), outMu)
}

func runSyncPassWithUI(
	ctx context.Context,
	client *http.Client,
	baseURL, token, localDir, remoteRoot string,
	opts meshCLIOptions,
	ui *termui.Renderer,
	outMu *sync.Mutex,
) (syncPassStats, error) {
	if ui == nil {
		ui = termui.NewPlain(io.Discard)
	}
	var stats syncPassStats
	state := loadSyncState(localDir)
	ignore := loadSyncIgnore(localDir)

	localFiles, err := scanLocalSyncDir(localDir, ignore, state)
	if err != nil {
		return stats, err
	}
	remoteFiles, err := listRemoteSyncFiles(ctx, client, baseURL, token, remoteRoot)
	if err != nil {
		return stats, err
	}

	allPaths := make(map[string]struct{}, len(localFiles)+len(remoteFiles))
	for p := range localFiles {
		allPaths[p] = struct{}{}
	}
	for p := range remoteFiles {
		allPaths[p] = struct{}{}
	}
	sortedPaths := make([]string, 0, len(allPaths))
	for p := range allPaths {
		sortedPaths = append(sortedPaths, p)
	}
	sort.Strings(sortedPaths)

	logf := func(format string, a ...any) {
		if outMu != nil {
			outMu.Lock()
			defer outMu.Unlock()
		}
		fmt.Fprintf(ui.Out, format, a...)
	}

	upGlyph, downGlyph, delGlyph, sep := "↑", "↓", "×", " · "
	if !ui.Caps.Unicode {
		upGlyph, downGlyph, delGlyph, sep = "^", "v", "x", " - "
	}

	for _, rel := range sortedPaths {
		loc, hasLocal := localFiles[rel]
		rem, hasRemote := remoteFiles[rel]
		prev, hasState := state.Files[rel]
		safeRel := termui.Sanitize(rel)

		switch {
		case hasLocal && !hasRemote:
			if hasState && strings.EqualFold(loc.SHA384, prev.SHA384) {
				// Deleted remotely and untouched locally -> remove local copy
				if err := os.Remove(loc.FullPath); err == nil || errors.Is(err, os.ErrNotExist) {
					delete(state.Files, rel)
					stats.Removed++
					logf("  %s %s  %s\n", ui.Muted(delGlyph), ui.Muted(safeRel), ui.Muted("removed"+sep+"deleted remotely"))
				}
				continue
			}
			// New local file (or modified locally after remote delete) -> upload
			folder := joinRemoteFolder(remoteRoot, relDirPosix(rel))
			uploaded, err := uploadFileResumableWithResult(ctx, client, baseURL, token, loc.FullPath, folder, opts, io.Discard)
			if err != nil {
				return stats, fmt.Errorf("upload %s: %w", rel, err)
			}
			state.Files[rel] = syncStateEntry{
				FileID:  uploaded.ID,
				SHA384:  loc.SHA384,
				Size:    loc.Size,
				ModNano: loc.ModNano,
			}
			stats.Uploaded++
			logf("  %s %s  %s\n", ui.Signal(upGlyph), ui.Bold(safeRel), ui.Muted("uploaded"+sep+termui.FormatBytes(loc.Size)))

		case !hasLocal && hasRemote:
			if hasState && strings.EqualFold(rem.SHA384, prev.SHA384) {
				// Deleted locally and untouched remotely -> move remote to 7-day Trash
				if err := trashRemoteFile(ctx, client, baseURL, token, rem.ID); err != nil {
					return stats, fmt.Errorf("trash remote %s: %w", rel, err)
				}
				delete(state.Files, rel)
				stats.Removed++
				logf("  %s %s  %s\n", ui.Muted(delGlyph), ui.Muted(safeRel), ui.Muted("moved remote to Trash"+sep+"deleted locally"))
				continue
			}
			// New remote file (or updated remotely after local delete) -> download
			entry, err := downloadRemoteSyncFile(ctx, client, baseURL, token, localDir, rel, rem)
			if err != nil {
				return stats, fmt.Errorf("download %s: %w", rel, err)
			}
			state.Files[rel] = entry
			stats.Downloaded++
			logf("  %s %s  %s\n", ui.Signal(downGlyph), ui.Bold(safeRel), ui.Muted("downloaded"+sep+termui.FormatBytes(entry.Size)))

		case hasLocal && hasRemote:
			if rem.SHA384 != "" && strings.EqualFold(loc.SHA384, rem.SHA384) {
				state.Files[rel] = syncStateEntry{
					FileID:  rem.ID,
					SHA384:  loc.SHA384,
					Size:    loc.Size,
					ModNano: loc.ModNano,
				}
				continue
			}
			localChanged := !hasState || !strings.EqualFold(loc.SHA384, prev.SHA384)
			remoteChanged := !hasState || !strings.EqualFold(rem.SHA384, prev.SHA384)

			switch {
			case localChanged && !remoteChanged:
				folder := joinRemoteFolder(remoteRoot, relDirPosix(rel))
				uploaded, err := uploadFileResumableWithResult(ctx, client, baseURL, token, loc.FullPath, folder, opts, io.Discard)
				if err != nil {
					return stats, fmt.Errorf("upload updated %s: %w", rel, err)
				}
				state.Files[rel] = syncStateEntry{
					FileID:  uploaded.ID,
					SHA384:  loc.SHA384,
					Size:    loc.Size,
					ModNano: loc.ModNano,
				}
				stats.Uploaded++
				logf("  %s %s  %s\n", ui.Signal(upGlyph), ui.Bold(safeRel),
					ui.Muted(fmt.Sprintf("updated remote v%d%s%s", max(1, uploaded.Version), sep, termui.FormatBytes(loc.Size))))

			case !localChanged && remoteChanged:
				entry, err := downloadRemoteSyncFile(ctx, client, baseURL, token, localDir, rel, rem)
				if err != nil {
					return stats, fmt.Errorf("download updated %s: %w", rel, err)
				}
				state.Files[rel] = entry
				stats.Downloaded++
				logf("  %s %s  %s\n", ui.Signal(downGlyph), ui.Bold(safeRel), ui.Muted("updated local"+sep+termui.FormatBytes(entry.Size)))

			default:
				// Conflict: both sides modified independently -> preserve local edit as conflict copy, pull remote!
				conflictPath := buildConflictPath(loc.FullPath, time.Now().UTC())
				if err := os.Rename(loc.FullPath, conflictPath); err != nil {
					return stats, fmt.Errorf("preserve conflict copy for %s: %w", rel, err)
				}
				entry, err := downloadRemoteSyncFile(ctx, client, baseURL, token, localDir, rel, rem)
				if err != nil {
					return stats, fmt.Errorf("download remote after conflict for %s: %w", rel, err)
				}
				state.Files[rel] = entry
				stats.Conflicts++
				safeConflict := termui.Sanitize(filepath.Base(conflictPath))
				logf("  %s %s  %s\n",
					ui.WarnBold("!"),
					ui.Warn("Conflict on "+safeRel),
					ui.Muted("saved local copy as "+safeConflict+sep+"pulled remote"),
				)
			}
		}
	}

	// Prune stale state keys that exist on neither side
	for k := range state.Files {
		if _, ok := allPaths[k]; !ok {
			delete(state.Files, k)
		}
	}
	if err := saveSyncState(localDir, state); err != nil {
		return stats, fmt.Errorf("save sync state: %w", err)
	}
	return stats, nil
}

func scanLocalSyncDir(dir string, ignore *syncIgnoreMatcher, state *syncStateFile) (map[string]localFileEntry, error) {
	out := make(map[string]localFileEntry)
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if p == dir {
			return nil
		}
		relOS, err := filepath.Rel(dir, p)
		if err != nil {
			return err
		}
		rel := filepath.ToSlash(relOS)
		if ignore.Match(rel, d.IsDir()) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() || !d.Type().IsRegular() {
			return nil
		}
		fi, err := d.Info()
		if err != nil {
			return err
		}
		size := fi.Size()
		modNano := fi.ModTime().UnixNano()
		sha384Hex := ""
		if prev, ok := state.Files[rel]; ok && prev.Size == size && prev.ModNano == modNano && prev.SHA384 != "" {
			sha384Hex = prev.SHA384
		} else {
			h, err := hashFileSHA384(p)
			if err != nil {
				return err
			}
			sha384Hex = h
		}
		out[rel] = localFileEntry{
			RelPath:  rel,
			FullPath: p,
			Size:     size,
			ModNano:  modNano,
			SHA384:   sha384Hex,
		}
		return nil
	})
	return out, err
}

func listRemoteSyncFiles(ctx context.Context, client *http.Client, baseURL, token, remoteRoot string) (map[string]domain.File, error) {
	out := make(map[string]domain.File)
	offset := 0
	const pageSize = 200
	for {
		u := fmt.Sprintf("%s/api/v1/files?folder=%s&limit=%d&offset=%d",
			strings.TrimRight(baseURL, "/"),
			url.QueryEscape(remoteRoot),
			pageSize,
			offset,
		)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := client.Do(req)
		if err != nil {
			return nil, err
		}
		var page domain.Page[domain.File]
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&page)
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("list remote files failed (HTTP %d)", resp.StatusCode)
		}
		if decodeErr != nil {
			return nil, decodeErr
		}
		for _, f := range page.Items {
			rel := remoteRelPath(f.FolderPath, f.Name, remoteRoot)
			if rel == "" {
				continue
			}
			out[rel] = f
		}
		offset += len(page.Items)
		if len(page.Items) == 0 || offset >= page.Total {
			break
		}
	}
	return out, nil
}

func downloadRemoteSyncFile(ctx context.Context, client *http.Client, baseURL, token, localDir, rel string, f domain.File) (syncStateEntry, error) {
	fullPath, err := resolveSafeSyncPath(localDir, rel)
	if err != nil {
		return syncStateEntry{}, err
	}
	if err := os.MkdirAll(filepath.Dir(fullPath), 0o755); err != nil {
		return syncStateEntry{}, err
	}
	u := fmt.Sprintf("%s/api/v1/files/%s/download", strings.TrimRight(baseURL, "/"), url.PathEscape(f.ID))
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return syncStateEntry{}, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return syncStateEntry{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return syncStateEntry{}, fmt.Errorf("download %s failed (HTTP %d)", f.Name, resp.StatusCode)
	}

	tmpPath := fullPath + ".goshare-tmp"
	outFile, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o644)
	if err != nil {
		return syncStateEntry{}, err
	}
	h384 := sha512.New384()
	n, copyErr := io.Copy(io.MultiWriter(outFile, h384), resp.Body)
	closeErr := outFile.Close()
	if copyErr != nil || closeErr != nil {
		_ = os.Remove(tmpPath)
		if copyErr != nil {
			return syncStateEntry{}, copyErr
		}
		return syncStateEntry{}, closeErr
	}
	gotSHA384 := hex.EncodeToString(h384.Sum(nil))
	if f.SHA384 != "" && !strings.EqualFold(f.SHA384, gotSHA384) {
		_ = os.Remove(tmpPath)
		return syncStateEntry{}, fmt.Errorf("SHA-384 verification failed for %s", rel)
	}
	if err := os.Rename(tmpPath, fullPath); err != nil {
		_ = os.Remove(tmpPath)
		return syncStateEntry{}, err
	}
	fi, err := os.Stat(fullPath)
	if err != nil {
		return syncStateEntry{}, err
	}
	return syncStateEntry{
		FileID:  f.ID,
		SHA384:  gotSHA384,
		Size:    n,
		ModNano: fi.ModTime().UnixNano(),
	}, nil
}

func trashRemoteFile(ctx context.Context, client *http.Client, baseURL, token, fileID string) error {
	u := fmt.Sprintf("%s/api/v1/files/%s/trash", strings.TrimRight(baseURL, "/"), url.PathEscape(fileID))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("trash remote file failed (HTTP %d)", resp.StatusCode)
	}
	return nil
}

func listenFileEventsSSE(ctx context.Context, client *http.Client, baseURL, token string, onChange func()) error {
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
			if curEvent == "file.created" || curEvent == "file.updated" || curEvent == "file.deleted" {
				onChange()
			}
			curEvent = ""
		}
	}
	return scanner.Err()
}

// resolveSafeSyncPath verifies rel is a clean relative POSIX path inside localDir and that no
// existing path component inside localDir is a symbolic link (preventing remote path-traversal or symlink escapes).
func resolveSafeSyncPath(localDir, rel string) (string, error) {
	if rel == "" || strings.ContainsRune(rel, 0) || strings.ContainsAny(rel, `\:`) || strings.HasPrefix(rel, "/") {
		return "", fmt.Errorf("refusing unsafe remote sync path %q", rel)
	}
	segments := strings.Split(rel, "/")
	for _, seg := range segments {
		if seg == "" || seg == "." || seg == ".." || seg == syncStateFileName || strings.HasSuffix(seg, ".goshare-tmp") {
			return "", fmt.Errorf("refusing unsafe remote sync path %q", rel)
		}
	}
	absBase, err := filepath.Abs(localDir)
	if err != nil {
		return "", err
	}
	fullPath := filepath.Join(absBase, filepath.FromSlash(rel))
	relCheck, err := filepath.Rel(absBase, fullPath)
	if err != nil || relCheck == "." || strings.HasPrefix(relCheck, "..") || filepath.IsAbs(relCheck) {
		return "", fmt.Errorf("remote sync path %q escapes %s", rel, absBase)
	}
	cur := absBase
	for _, seg := range segments {
		cur = filepath.Join(cur, seg)
		fi, lErr := os.Lstat(cur)
		if lErr != nil {
			if errors.Is(lErr, os.ErrNotExist) {
				continue
			}
			return "", lErr
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return "", fmt.Errorf("refusing to write through symbolic link %s", cur)
		}
	}
	return fullPath, nil
}

func remoteRelPath(folderPath, fileName, remoteRoot string) string {
	name := strings.TrimSpace(fileName)
	if name == "" || name == "." || name == ".." || strings.ContainsAny(name, `/\:`) || strings.ContainsRune(name, 0) {
		return ""
	}
	fp := strings.Trim(strings.TrimSpace(folderPath), "/")
	root := strings.Trim(strings.TrimSpace(remoteRoot), "/")
	var sub string
	switch {
	case root == "":
		sub = fp
	case fp == root:
		sub = ""
	case strings.HasPrefix(fp, root+"/"):
		sub = strings.TrimPrefix(fp, root+"/")
	default:
		return ""
	}
	var rel string
	if sub == "" {
		rel = name
	} else {
		rel = sub + "/" + name
	}
	for _, seg := range strings.Split(rel, "/") {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `\:`) {
			return ""
		}
	}
	return rel
}

func relDirPosix(rel string) string {
	d := path.Dir(rel)
	if d == "." || d == "/" {
		return ""
	}
	return d
}

func hashFileSHA384(p string) (string, error) {
	f, err := os.Open(p)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha512.New384()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func buildConflictPath(fullPath string, now time.Time) string {
	ext := filepath.Ext(fullPath)
	stem := strings.TrimSuffix(fullPath, ext)
	return fmt.Sprintf("%s.conflict-%s%s", stem, now.Format("20060102-150405"), ext)
}
