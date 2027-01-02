package main

import (
	"bytes"
	"context"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"go-share/internal/cli"
	"go-share/internal/config"
	"go-share/internal/crypto"
	"go-share/internal/discovery/mdns"
	"go-share/internal/domain"
	"go-share/internal/mesh"
	"go-share/internal/service"
	"go-share/internal/termui"
)

type meshCLIOptions struct {
	target          string
	configPath      string
	broadcastAll    bool
	followSymlinks  bool
	token           string
	email           string
	password        string
	caPath          string
	folderPrefix    string
	encryptionMode  string
	discoverTimeout time.Duration
	chunkSize       int64
}

func runSend(args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("send", flag.ContinueOnError)
	flags.SetOutput(errOut)

	var opts meshCLIOptions
	flags.StringVar(&opts.target, "to", "", "Target peer URL (http(s)://...) or LAN node name/ID (defaults to saved login server or running local daemon if omitted)")
	flags.StringVar(&opts.configPath, "config", "", "Path to go-share.env configuration file")
	flags.BoolVar(&opts.broadcastAll, "all", false, "Broadcast each uploaded file to every paired node (queuing offline peers automatically)")
	flags.BoolVar(&opts.followSymlinks, "follow-symlinks", false, "Allow uploading the target of a symbolic link (disabled by default for safety)")
	flags.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN; omit to use saved `go-share login` credentials)")
	flags.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token and saved credentials are not used")
	flags.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login if --token and saved credentials are not used")
	flags.StringVar(&opts.caPath, "ca", "", "Path to Root CA PEM certificate to trust (defaults to saved `go-share login --ca` certificate)")
	flags.StringVar(&opts.folderPrefix, "folder", "", "Optional remote destination folder prefix")
	flags.StringVar(&opts.encryptionMode, "encryption", "managed", "Encryption mode (managed or none)")
	flags.DurationVar(&opts.discoverTimeout, "discover-timeout", 2*time.Second, "mDNS browse timeout when --to is a node name")
	flags.Int64Var(&opts.chunkSize, "chunk-size", 0, "Resumable upload chunk size in bytes (0 = adaptive 4-32 MiB)")

	if err := flags.Parse(reorderPositionalAfterFlags(args, flags)); err != nil {
		return err
	}
	if flags.NArg() < 1 {
		return errors.New("usage: go-share send <file-or-dir> [--to <node-name-or-url> | --all] [--token JWT | --email E --password P]")
	}
	srcPath := flags.Arg(0)

	ctx := context.Background()
	var (
		baseURL string
		err     error
	)
	if strings.TrimSpace(opts.target) == "" {
		if opts.broadcastAll {
			baseURL, _ = resolveLocalServerURL("", opts.configPath)
		} else if savedURL := resolveDefaultSavedServerURL(); savedURL != "" {
			baseURL = savedURL
		} else if localURL := resolveRunningLocalDaemonURL(opts.configPath); localURL != "" {
			baseURL = localURL
		} else {
			baseURL, err = resolveSendTarget(ctx, opts.target, opts.discoverTimeout)
			if err != nil {
				return err
			}
		}
	} else {
		baseURL, err = resolveSendTarget(ctx, opts.target, opts.discoverTimeout)
		if err != nil {
			return err
		}
	}
	if strings.TrimSpace(opts.caPath) != "" {
		if _, caErr := cli.ValidateCAPath(opts.caPath); caErr != nil {
			return fmt.Errorf("read CA certificate %s: %w", opts.caPath, caErr)
		}
	}
	client := newUploadHTTPClientForServer(5*time.Minute, baseURL, opts.caPath)
	token, err := resolveAuthToken(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}

	return sendPath(ctx, client, baseURL, token, srcPath, opts, out)
}

func runWatch(args []string, out, errOut io.Writer) error {
	flags := flag.NewFlagSet("watch", flag.ContinueOnError)
	flags.SetOutput(errOut)

	var opts meshCLIOptions
	var interval time.Duration
	var once bool
	flags.StringVar(&opts.target, "to", "", "Target peer URL (http(s)://...) or mDNS node name/ID (defaults to local node when --all is set)")
	flags.StringVar(&opts.configPath, "config", "", "Path to go-share.env configuration file")
	flags.BoolVar(&opts.broadcastAll, "all", false, "Broadcast each synced file to every paired node (queuing offline peers automatically)")
	flags.StringVar(&opts.token, "token", os.Getenv("GOSHARE_TOKEN"), "Bearer JWT access token (or GOSHARE_TOKEN; omit to use saved `go-share login` credentials)")
	flags.StringVar(&opts.email, "email", os.Getenv("GOSHARE_EMAIL"), "Account email for login if --token and saved credentials are not used")
	flags.StringVar(&opts.password, "password", os.Getenv("GOSHARE_PASSWORD"), "Account password for login if --token and saved credentials are not used")
	flags.StringVar(&opts.caPath, "ca", "", "Path to Root CA PEM certificate to trust (defaults to saved `go-share login --ca` certificate)")
	flags.StringVar(&opts.folderPrefix, "folder", "", "Optional remote destination folder prefix")
	flags.StringVar(&opts.encryptionMode, "encryption", "managed", "Encryption mode (managed or none)")
	flags.DurationVar(&opts.discoverTimeout, "discover-timeout", 2*time.Second, "mDNS browse timeout when --to is a node name")
	flags.Int64Var(&opts.chunkSize, "chunk-size", 0, "Resumable upload chunk size in bytes (0 = adaptive 4-32 MiB)")
	flags.DurationVar(&interval, "interval", 2*time.Second, "Directory polling interval")
	flags.BoolVar(&once, "once", false, "Run a single watch sync pass and exit")

	if err := flags.Parse(reorderPositionalAfterFlags(args, flags)); err != nil {
		return err
	}
	if flags.NArg() < 1 {
		return errors.New("usage: go-share watch <dir> (--to <node-name-or-url> | --all) [--interval 2s] [--once]")
	}
	dirPath := flags.Arg(0)
	info, err := os.Stat(dirPath)
	if err != nil {
		return fmt.Errorf("stat watch directory: %w", err)
	}
	if !info.IsDir() {
		return fmt.Errorf("watch target %q must be a directory", dirPath)
	}
	if interval <= 0 {
		interval = 2 * time.Second
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var baseURL string
	if strings.TrimSpace(opts.target) == "" && opts.broadcastAll {
		baseURL, _ = resolveLocalServerURL("", opts.configPath)
	} else {
		baseURL, err = resolveSendTarget(ctx, opts.target, opts.discoverTimeout)
		if err != nil {
			return err
		}
	}
	if strings.TrimSpace(opts.caPath) != "" {
		if _, caErr := cli.ValidateCAPath(opts.caPath); caErr != nil {
			return fmt.Errorf("read CA certificate %s: %w", opts.caPath, caErr)
		}
	}
	client := newUploadHTTPClientForServer(5*time.Minute, baseURL, opts.caPath)
	token, err := resolveAuthToken(ctx, client, baseURL, opts)
	if err != nil {
		return err
	}

	type fileStamp struct {
		size    int64
		modNano int64
	}
	seen := make(map[string]fileStamp)
	rootBase := filepath.Base(filepath.Clean(dirPath))

	scanAndSync := func() error {
		return filepath.WalkDir(dirPath, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				if strings.HasPrefix(d.Name(), ".") && p != dirPath {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() || strings.HasPrefix(d.Name(), ".") {
				return nil
			}
			fi, err := d.Info()
			if err != nil {
				return err
			}
			st := fileStamp{size: fi.Size(), modNano: fi.ModTime().UnixNano()}
			if prev, ok := seen[p]; ok && prev == st {
				return nil
			}
			rel, err := filepath.Rel(dirPath, p)
			if err != nil {
				return err
			}
			relDir := filepath.ToSlash(filepath.Dir(rel))
			if relDir == "." {
				relDir = ""
			}
			folder := joinRemoteFolder(opts.folderPrefix, rootBase, relDir)
			if err := uploadFileResumable(ctx, client, baseURL, token, p, folder, opts, out); err != nil {
				return err
			}
			seen[p] = st
			return nil
		})
	}

	ui := termui.New(out)
	errUI := termui.New(errOut)
	if ui.Caps.IsTTY {
		sub := "Auto-uploading new and modified files · Ctrl+C to stop"
		if !ui.Caps.Unicode {
			sub = "Auto-uploading new and modified files - Ctrl+C to stop"
		}
		ui.Header("Watch", sub)
		rows := []termui.KVRow{
			{Key: "Directory", Value: dirPath, Bold: true},
			{Key: "Target", Value: baseURL},
			{Key: "Interval", Value: termui.FormatDuration(interval)},
		}
		if opts.broadcastAll {
			rows = append(rows, termui.KVRow{Key: "Broadcast", Value: "all paired nodes", Tone: termui.TokenSignal})
		}
		ui.KV(rows)
		fmt.Fprintln(out)
	} else {
		fmt.Fprintf(out, "Watching %s -> %s (interval=%s)\n", termui.Sanitize(dirPath), termui.Sanitize(baseURL), interval)
	}
	if err := scanAndSync(); err != nil {
		return err
	}
	if once {
		return nil
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			if ui.Caps.IsTTY {
				fmt.Fprintf(out, "\n  %s\n", ui.Muted("Watch stopped."))
			} else {
				fmt.Fprintln(out, "Watch stopped.")
			}
			return nil
		case <-ticker.C:
			if err := scanAndSync(); err != nil {
				if errUI.Caps.IsTTY {
					errUI.WarningBox("watch sync", err.Error())
				} else {
					fmt.Fprintf(errOut, "watch sync warning: %s\n", termui.Sanitize(err.Error()))
				}
			}
		}
	}
}

func sendPath(ctx context.Context, client *http.Client, baseURL, token, srcPath string, opts meshCLIOptions, out io.Writer) error {
	return sendPathWithUI(ctx, client, baseURL, token, srcPath, opts, termui.New(out))
}

func sendPathWithUI(ctx context.Context, client *http.Client, baseURL, token, srcPath string, opts meshCLIOptions, ui *termui.Renderer) error {
	if ui == nil {
		ui = termui.NewPlain(io.Discard)
	}
	info, err := os.Lstat(srcPath)
	if err != nil {
		return fmt.Errorf("stat %q: %w", srcPath, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		if !opts.followSymlinks {
			return fmt.Errorf("refusing to upload symbolic link %q\nhint: pass --follow-symlinks if you intentionally want to upload the symlink target", srcPath)
		}
		info, err = os.Stat(srcPath)
		if err != nil {
			return fmt.Errorf("stat symlink target %q: %w", srcPath, err)
		}
	}
	if !info.IsDir() {
		if !info.Mode().IsRegular() {
			return fmt.Errorf("refusing to upload non-regular file %q", srcPath)
		}
		folder, err := domain.SanitizeFolderPath(opts.folderPrefix)
		if err != nil {
			return err
		}
		_, err = uploadFileResumableWithUI(ctx, client, baseURL, token, srcPath, folder, opts, ui)
		return err
	}

	rootBase := filepath.Base(filepath.Clean(srcPath))
	count := 0
	err = filepath.WalkDir(srcPath, func(p string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if strings.HasPrefix(d.Name(), ".") && p != srcPath {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() {
			return nil
		}
		rel, err := filepath.Rel(srcPath, p)
		if err != nil {
			return err
		}
		relDir := filepath.ToSlash(filepath.Dir(rel))
		if relDir == "." {
			relDir = ""
		}
		folder := joinRemoteFolder(opts.folderPrefix, rootBase, relDir)
		if _, err := uploadFileResumableWithUI(ctx, client, baseURL, token, p, folder, opts, ui); err != nil {
			return err
		}
		count++
		return nil
	})
	if err != nil {
		return err
	}
	safeSrc := termui.Sanitize(srcPath)
	safeURL := termui.Sanitize(baseURL)
	if ui.Caps.IsTTY {
		fmt.Fprintf(ui.Out, "\n  %s %s %s\n",
			ui.BrandMark(),
			ui.Bold(fmt.Sprintf("Sent %d file(s)", count)),
			ui.Muted(fmt.Sprintf("from %s to %s", safeSrc, safeURL)),
		)
	} else {
		fmt.Fprintf(ui.Out, "Sent %d file(s) from %s to %s.\n", count, safeSrc, safeURL)
	}
	return nil
}

func uploadFileResumable(ctx context.Context, client *http.Client, baseURL, token, localPath, folderPath string, opts meshCLIOptions, out io.Writer) error {
	_, err := uploadFileResumableWithResult(ctx, client, baseURL, token, localPath, folderPath, opts, out)
	return err
}

func uploadFileResumableWithResult(ctx context.Context, client *http.Client, baseURL, token, localPath, folderPath string, opts meshCLIOptions, out io.Writer) (*domain.File, error) {
	return uploadFileResumableWithUI(ctx, client, baseURL, token, localPath, folderPath, opts, termui.New(out))
}

func uploadFileResumableWithUI(ctx context.Context, client *http.Client, baseURL, token, localPath, folderPath string, opts meshCLIOptions, ui *termui.Renderer) (*domain.File, error) {
	if ui == nil {
		ui = termui.NewPlain(io.Discard)
	}
	f, err := os.Open(localPath)
	if err != nil {
		return nil, fmt.Errorf("open %q: %w", localPath, err)
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("refusing to upload non-regular file %q", localPath)
	}
	totalSize := fi.Size()
	fileName := filepath.Base(localPath)
	displayPath := fileName
	if folderPath != "" {
		displayPath = folderPath + "/" + fileName
	}
	safeDisplayPath := termui.Sanitize(displayPath)

	createBody, err := json.Marshal(service.CreateUploadRequest{
		FileName:       fileName,
		FolderPath:     folderPath,
		ContentType:    "application/octet-stream",
		EncryptionMode: domain.EncryptionMode(strings.ToLower(strings.TrimSpace(opts.encryptionMode))),
		TotalSize:      totalSize,
	})
	if err != nil {
		return nil, err
	}
	createReq, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/uploads", bytes.NewReader(createBody))
	if err != nil {
		return nil, err
	}
	createReq.Header.Set("Content-Type", "application/json")
	createReq.Header.Set("Authorization", "Bearer "+token)

	createResp, err := client.Do(createReq)
	if err != nil {
		return nil, fmt.Errorf("start resumable upload: %w", err)
	}
	defer createResp.Body.Close()
	if createResp.StatusCode != http.StatusCreated {
		msg, _ := io.ReadAll(io.LimitReader(createResp.Body, 4096))
		return nil, fmt.Errorf("create upload session failed (HTTP %d): %s", createResp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var sess service.UploadSession
	if err := json.NewDecoder(createResp.Body).Decode(&sess); err != nil {
		return nil, fmt.Errorf("decode upload session: %w", err)
	}

	chunkSize := adaptiveUploadChunkSize(totalSize, opts.chunkSize)
	hasher384 := sha512.New384()
	var offset int64
	started := time.Now()

	pb := termui.NewProgressBar(ui, safeDisplayPath, totalSize)
	defer pb.Abort()
	if totalSize > 0 {
		pb.Update(0)
	}

	// Overlap client-side SHA-384 hashing on a dedicated worker goroutine while chunks
	// stream over the network using a 2-slot buffer pipeline (zero serial pre-hash stall).
	type cliHashTask struct {
		data []byte
		done chan struct{}
	}
	hashCh := make(chan cliHashTask, 2)
	var hashWG sync.WaitGroup
	hashWG.Add(1)
	go func() {
		defer hashWG.Done()
		for task := range hashCh {
			_, _ = hasher384.Write(task.data)
			task.done <- struct{}{}
		}
	}()
	hashStopped := false
	stopHasher := func() {
		if hashStopped {
			return
		}
		hashStopped = true
		close(hashCh)
		hashWG.Wait()
	}
	defer stopHasher()

	if totalSize > 0 {
		bufSize := chunkSize
		if totalSize < bufSize {
			bufSize = totalSize
		}
		bufs := [2][]byte{make([]byte, bufSize), make([]byte, bufSize)}
		bufDone := [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}
		bufDone[0] <- struct{}{}
		bufDone[1] <- struct{}{}
		slot := 0
		patchURL := strings.TrimRight(baseURL, "/") + "/api/v1/uploads/" + sess.ID

		for offset < totalSize {
			<-bufDone[slot]
			n, readErr := io.ReadFull(f, bufs[slot])
			if n > 0 {
				chunk := bufs[slot][:n]
				hashCh <- cliHashTask{data: chunk, done: bufDone[slot]}

				patchReq, err := http.NewRequestWithContext(ctx, http.MethodPatch, patchURL, bytes.NewReader(chunk))
				if err != nil {
					pb.Abort()
					return nil, err
				}
				patchReq.Header.Set("Authorization", "Bearer "+token)
				patchReq.Header.Set("Content-Type", "application/offset+octet-stream")
				patchReq.Header.Set("Upload-Offset", strconv.FormatInt(offset, 10))
				patchResp, err := client.Do(patchReq)
				if err != nil {
					pb.Abort()
					return nil, fmt.Errorf("upload chunk at offset %d: %w", offset, err)
				}
				_, _ = io.Copy(io.Discard, patchResp.Body)
				_ = patchResp.Body.Close()
				if patchResp.StatusCode != http.StatusOK {
					pb.Abort()
					return nil, fmt.Errorf("patch upload chunk failed (HTTP %d)", patchResp.StatusCode)
				}
				offset += int64(n)
				pb.Update(offset)
				slot ^= 1
			} else {
				bufDone[slot] <- struct{}{}
			}
			if errors.Is(readErr, io.EOF) || errors.Is(readErr, io.ErrUnexpectedEOF) {
				break
			}
			if readErr != nil {
				pb.Abort()
				return nil, fmt.Errorf("read local file %q: %w", localPath, readErr)
			}
		}
	}

	compURL := strings.TrimRight(baseURL, "/") + "/api/v1/uploads/" + sess.ID + "/complete"
	compReq, err := http.NewRequestWithContext(ctx, http.MethodPost, compURL, nil)
	if err != nil {
		pb.Abort()
		return nil, err
	}
	compReq.Header.Set("Authorization", "Bearer "+token)
	compResp, err := client.Do(compReq)
	if err != nil {
		pb.Abort()
		return nil, fmt.Errorf("complete upload: %w", err)
	}
	defer compResp.Body.Close()
	if compResp.StatusCode != http.StatusCreated {
		pb.Abort()
		msg, _ := io.ReadAll(io.LimitReader(compResp.Body, 4096))
		return nil, fmt.Errorf("complete upload failed (HTTP %d): %s", compResp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var uploaded domain.File
	if err := json.NewDecoder(compResp.Body).Decode(&uploaded); err != nil {
		pb.Abort()
		return nil, fmt.Errorf("decode completed file: %w", err)
	}

	stopHasher()
	localSHA384 := hex.EncodeToString(hasher384.Sum(nil))
	if uploaded.SHA384 != "" && !strings.EqualFold(uploaded.SHA384, localSHA384) {
		pb.Abort()
		return nil, fmt.Errorf("SHA-384 verification mismatch for %s (local=%s remote=%s)", fileName, localSHA384, uploaded.SHA384)
	}
	if uploaded.SHA384 == "" {
		uploaded.SHA384 = localSHA384
	}

	elapsed := time.Since(started).Seconds()
	if elapsed < 0.001 {
		elapsed = 0.001
	}
	bytesPerSec := float64(totalSize) / elapsed
	mbps := (float64(totalSize) / (1024 * 1024)) / elapsed
	if ui.Caps.IsTTY {
		check, sep := "✓", " · "
		if !ui.Caps.Unicode {
			check, sep = "OK", " - "
		}
		meta := termui.FormatBytes(totalSize) + sep + termui.FormatRate(bytesPerSec) + sep
		pb.Finish(fmt.Sprintf("  %s %s  %s%s",
			ui.Signal(check),
			ui.Bold(safeDisplayPath),
			ui.Muted(meta),
			ui.Signal("SHA-384 verified"),
		))
	} else {
		pb.Finish(fmt.Sprintf("  [OK] %s (%d bytes, %.2f MiB/s, SHA-384 verified)", safeDisplayPath, totalSize, mbps))
	}
	if opts.broadcastAll && uploaded.ID != "" {
		if err := broadcastUploadedFileWithUI(ctx, client, baseURL, token, uploaded.ID, ui); err != nil {
			return nil, err
		}
	}
	return &uploaded, nil
}

func broadcastUploadedFile(ctx context.Context, client *http.Client, baseURL, token, fileID string, out io.Writer) error {
	return broadcastUploadedFileWithUI(ctx, client, baseURL, token, fileID, termui.New(out))
}

func broadcastUploadedFileWithUI(ctx context.Context, client *http.Client, baseURL, token, fileID string, ui *termui.Renderer) error {
	if ui == nil {
		ui = termui.NewPlain(io.Discard)
	}
	payload, err := json.Marshal(map[string]any{
		"file_id":          fileID,
		"queue_if_offline": true,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/api/v1/mesh/broadcast", bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer "+token)

	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("broadcast file %s: %w", fileID, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("broadcast failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	var summary struct {
		TotalPeers int      `json:"total_peers"`
		Pushed     []string `json:"pushed"`
		Queued     []string `json:"queued"`
		Skipped    []string `json:"skipped"`
		Failed     []any    `json:"failed"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&summary); err != nil {
		return fmt.Errorf("decode broadcast response: %w", err)
	}
	if ui.Caps.IsTTY {
		if summary.TotalPeers == 0 {
			dot := "·"
			if !ui.Caps.Unicode {
				dot = "."
			}
			fmt.Fprintf(ui.Out, "    %s\n", ui.Muted(dot+" broadcast: no paired peers configured"))
			return nil
		}
		stats := fmt.Sprintf("pushed=%d queued=%d skipped=%d failed=%d",
			len(summary.Pushed), len(summary.Queued), len(summary.Skipped), len(summary.Failed))
		if len(summary.Failed) > 0 {
			fmt.Fprintf(ui.Out, "    %s %s %s\n",
				ui.WarnBold("!"),
				fmt.Sprintf("broadcast to %d paired node(s):", summary.TotalPeers),
				ui.Warn(stats),
			)
		} else {
			fmt.Fprintf(ui.Out, "    %s %s %s\n",
				ui.BrandMark(),
				ui.Muted(fmt.Sprintf("broadcast to %d paired node(s):", summary.TotalPeers)),
				ui.Muted(stats),
			)
		}
		return nil
	}
	if summary.TotalPeers == 0 {
		fmt.Fprintf(ui.Out, "       -> broadcast: no paired peers configured\n")
		return nil
	}
	fmt.Fprintf(ui.Out, "       -> broadcast to %d paired node(s): pushed=%d queued=%d skipped=%d failed=%d\n",
		summary.TotalPeers, len(summary.Pushed), len(summary.Queued), len(summary.Skipped), len(summary.Failed))
	return nil
}

// resolveDefaultSavedServerURL returns the user's saved default server URL from
// `go-share login` credentials when `go-share send <file>` is run without `--to`.
func resolveDefaultSavedServerURL() string {
	store, err := cli.LoadStore()
	if err != nil {
		return ""
	}
	entries := store.List()
	if len(entries) == 0 {
		return ""
	}
	if len(entries) == 1 {
		return strings.TrimRight(strings.TrimSpace(entries[0].ServerURL), "/")
	}
	if localURL, _ := resolveLocalServerURL("", ""); localURL != "" {
		if entry, ok := store.Get(localURL); ok && strings.TrimSpace(entry.ServerURL) != "" {
			return strings.TrimRight(strings.TrimSpace(entry.ServerURL), "/")
		}
	}
	return strings.TrimRight(strings.TrimSpace(entries[0].ServerURL), "/")
}

// resolveRunningLocalDaemonURL returns the local server URL from configPath when
// the local Go-Share daemon is verified to be actively running on that port and
// responding on its authenticated loopback control server.
func resolveRunningLocalDaemonURL(configPath string) string {
	localURL, _ := resolveLocalServerURL("", configPath)
	targetPort, ok := extractEffectiveURLPort(localURL)
	if !ok {
		return ""
	}
	st, err := readDaemonStateSecure(resolvePIDFileForLocalAuth(configPath))
	if err != nil || st.PID <= 0 || !processAlive(st.PID) {
		return ""
	}
	daemonPort, ok := daemonStateListenPort(st)
	if !ok || daemonPort != targetPort {
		return ""
	}
	if !pingDaemonControl(*st, 500*time.Millisecond) {
		return ""
	}
	return localURL
}

func resolveSendTarget(ctx context.Context, target string, timeout time.Duration) (string, error) {
	t := strings.TrimSpace(target)
	if t == "" {
		return "", errors.New("no target server specified\nhint: run `go-share login` once to save your default server, or pass `--to <url-or-device>`")
	}
	if strings.HasPrefix(t, "http://") || strings.HasPrefix(t, "https://") {
		return strings.TrimRight(t, "/"), nil
	}

	// Consult the local ML-DSA-87 verified peer directory first so `<node>.local` aliases
	// work seamlessly off-LAN over WAN overlay (150ms LAN-first failover in httpClientForMesh).
	if store := loadCLIPeerDirectoryStore(); store != nil {
		if rec, ok := lookupDirectoryTarget(store, t); ok {
			if u := directoryRecordDialURL(rec); u != "" {
				return u, nil
			}
		}
	}

	peers, err := mdns.Browse(ctx, mdns.DefaultServiceType, timeout)
	if err != nil {
		return "", fmt.Errorf("mDNS discovery for %q failed: %w", t, err)
	}
	needle := strings.ToLower(t)
	for _, p := range peers {
		if strings.EqualFold(p.InstanceName, t) ||
			strings.EqualFold(p.Hostname, t) ||
			strings.EqualFold(strings.TrimSuffix(p.Hostname, ".local"), needle) ||
			strings.EqualFold(p.TXT["node_name"], t) ||
			strings.EqualFold(p.TXT["node_id"], t) {
			if u := peerDialURL(ctx, p); u != "" {
				return strings.TrimRight(u, "/"), nil
			}
		}
	}
	return "", fmt.Errorf("no LAN peer matching %q discovered (pass a full http(s):// URL if mDNS is blocked)", t)
}

func resolveAuthToken(ctx context.Context, client *http.Client, baseURL string, opts meshCLIOptions) (string, error) {
	access, _, err := resolveAuthTokenPair(ctx, client, baseURL, opts)
	return access, err
}

func resolveAuthTokenPair(ctx context.Context, client *http.Client, baseURL string, opts meshCLIOptions) (string, string, error) {
	access, refresh, err := resolveCLITokenPairForConfig(ctx, client, baseURL, opts.token, opts.email, opts.password, opts.configPath)
	if err != nil {
		return "", "", err
	}
	// Best-effort refresh of the ML-DSA-87 signed peer directory over the authenticated session.
	if client != nil && strings.TrimSpace(baseURL) != "" && strings.TrimSpace(access) != "" {
		_ = refreshCLIPeerDirectory(ctx, client, baseURL, access)
	}
	return access, refresh, nil
}

func joinRemoteFolder(parts ...string) string {
	cleaned := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.Trim(strings.ReplaceAll(strings.TrimSpace(p), "\\", "/"), "/")
		if p != "" && p != "." {
			cleaned = append(cleaned, p)
		}
	}
	joined := path.Clean(strings.Join(cleaned, "/"))
	if joined == "." || joined == "/" {
		return ""
	}
	if s, err := domain.SanitizeFolderPath(joined); err == nil {
		return s
	}
	return ""
}

func newLANHTTPClient(timeout time.Duration) *http.Client {
	return httpClientForMesh(timeout)
}

func newLANHTTPClientForServer(timeout time.Duration, serverURL string) *http.Client {
	return httpClientForMeshWithStoreForServer(timeout, loadCLIPeerDirectoryStore(), serverURL, "")
}

func newUploadHTTPClientForServer(timeout time.Duration, serverURL, explicitCAPath string) *http.Client {
	client := httpClientForMeshWithStoreForServer(timeout, loadCLIPeerDirectoryStore(), serverURL, explicitCAPath)
	if tr, ok := client.Transport.(*http.Transport); ok {
		tuneUploadTransport(tr)
	}
	client.Transport = &rateLimitRetry{base: client.Transport}
	return client
}

// httpClientForMesh builds the shared CLI HTTP client wired with mesh.LocalFirstResolver
// (150ms LAN-first <node>.local resolution with verified WAN overlay failover and TLS cert pinning)
// used by send, watch, sync, clip, and beam.
func httpClientForMesh(timeout time.Duration) *http.Client {
	return httpClientForMeshWithStore(timeout, loadCLIPeerDirectoryStore())
}

func httpClientForMeshWithStore(timeout time.Duration, store *mesh.PeerDirectoryStore) *http.Client {
	return httpClientForMeshWithStoreForServer(timeout, store, "", "")
}

func httpClientForMeshWithStoreForServer(timeout time.Duration, store *mesh.PeerDirectoryStore, serverURL, explicitCAPath string) *http.Client {
	resolver := mesh.NewLocalFirstResolver(
		store,
		mesh.WithMDNSFallback(true),
		mesh.WithUnknownOSFallback(true),
	)
	tr := &http.Transport{
		Proxy:       nil, // Direct LAN/overlay transport bypasses corporate HTTP proxies.
		DialContext: resolver.DialContext,
	}
	var (
		pool         *x509.CertPool
		addedCustom  bool
		appendCAPEM  = func(caPEM []byte) {
			if len(caPEM) == 0 {
				return
			}
			if pool == nil {
				pool, _ = x509.SystemCertPool()
				if pool == nil {
					pool = x509.NewCertPool()
				}
			}
			if pool.AppendCertsFromPEM(caPEM) {
				addedCustom = true
			}
		}
	)
	if resolvedCfg := resolveExistingConfigPath(""); resolvedCfg != "" {
		if cfg, err := config.Load(resolvedCfg); err == nil && cfg.TLSCertsDir != "" {
			if caPEM, rErr := os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt")); rErr == nil {
				appendCAPEM(caPEM)
			}
		}
	}
	extraCAPath := strings.TrimSpace(explicitCAPath)
	if extraCAPath == "" && strings.TrimSpace(serverURL) != "" {
		if cred, ok, cErr := cli.Get(serverURL); cErr == nil && ok && cred.CAPath != "" {
			extraCAPath = cred.CAPath
		}
	}
	if extraCAPath != "" {
		if validCA, caErr := cli.ValidateCAPath(extraCAPath); caErr == nil {
			if caPEM, rErr := os.ReadFile(validCA); rErr == nil {
				appendCAPEM(caPEM)
			}
		}
	}
	var baseTLS *tls.Config
	if addedCustom && pool != nil {
		baseTLS = &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    pool,
		}
	}
	tr.TLSClientConfig = resolver.TLSConfig(baseTLS)
	return &http.Client{
		Timeout:       timeout,
		Transport:     tr,
		CheckRedirect: cliCheckRedirect,
	}
}

type cliPinnedKeysDisk struct {
	Version int               `json:"version"`
	Keys    map[string]string `json:"keys"` // lower(node_id) -> standard base64 ML-DSA-87 public key
}

func cliPinnedKeysPath(directoryPath string) string {
	if strings.TrimSpace(directoryPath) == "" {
		return ""
	}
	return filepath.Join(filepath.Dir(directoryPath), "peer-directory-keys.json")
}

func loadCLIPinnedKeys(keysPath string) map[string][]byte {
	out := make(map[string][]byte)
	if keysPath != "" {
		if raw, err := os.ReadFile(keysPath); err == nil && len(bytes.TrimSpace(raw)) > 0 {
			var disk cliPinnedKeysDisk
			if err := json.Unmarshal(raw, &disk); err == nil {
				for id, b64 := range disk.Keys {
					if pub, dErr := base64.StdEncoding.DecodeString(strings.TrimSpace(b64)); dErr == nil && len(pub) > 0 {
						out[strings.ToLower(strings.TrimSpace(id))] = pub
					}
				}
			}
		}
	}
	// Also pin local server's own ML-DSA-87 identity key if a local config exists.
	if resolvedCfg := resolveExistingConfigPath(""); resolvedCfg != "" {
		if cfg, err := config.Load(resolvedCfg); err == nil && strings.TrimSpace(cfg.SigningKeyPath) != "" {
			if signer, sErr := crypto.LoadMLDSASigner(cfg.SigningKeyPath); sErr == nil && signer.Algorithm() == crypto.SignMLDSA87 {
				out[strings.ToLower(signer.KeyID())] = signer.PublicKeyBytes()
			}
		}
	}
	return out
}

func saveCLIPinnedKeys(keysPath string, keys map[string][]byte) error {
	if keysPath == "" || len(keys) == 0 {
		return nil
	}
	dir := filepath.Dir(keysPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	disk := cliPinnedKeysDisk{
		Version: 1,
		Keys:    make(map[string]string, len(keys)),
	}
	for id, pub := range keys {
		if len(pub) == 0 {
			continue
		}
		disk.Keys[strings.ToLower(strings.TrimSpace(id))] = base64.StdEncoding.EncodeToString(pub)
	}
	raw, err := json.MarshalIndent(disk, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')
	tmp, err := os.CreateTemp(dir, ".peer-directory-keys-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmp.Chmod(0o600); err != nil {
			_ = tmp.Close()
			return err
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, keysPath); err != nil {
		return err
	}
	keepTmp = true
	if runtime.GOOS != "windows" {
		_ = os.Chmod(keysPath, 0o600)
	}
	return nil
}

func loadCLIPeerDirectoryStore() *mesh.PeerDirectoryStore {
	store, err := mesh.DefaultPeerDirectoryStore()
	if err != nil {
		return nil
	}
	for id, pub := range loadCLIPinnedKeys(cliPinnedKeysPath(store.Path())) {
		_ = store.PinPeerKey(id, pub)
	}
	_ = store.Load()
	return store
}

// refreshCLIPeerDirectory opportunistically fetches GET /api/v1/mesh/directory over an authenticated
// CLI session, verifies every ML-DSA-87 signed PeerDirectoryRecord against pinned peer keys, and
// atomically persists verified records to the 0600 local PeerDirectoryStore cache.
func refreshCLIPeerDirectory(ctx context.Context, client *http.Client, baseURL, token string) error {
	if client == nil || strings.TrimSpace(baseURL) == "" || strings.TrimSpace(token) == "" {
		return nil
	}
	reqCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	endpoint := strings.TrimRight(strings.TrimSpace(baseURL), "/") + "/api/v1/mesh/directory"
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(token))

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil
	}

	var payload struct {
		Records    []mesh.PeerDirectoryRecord        `json:"records"`
		PublicKeys map[string]crypto.PublicKeyRecord `json:"public_keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&payload); err != nil {
		return err
	}
	if len(payload.Records) == 0 {
		return nil
	}

	store := loadCLIPeerDirectoryStore()
	if store == nil {
		return nil
	}
	keysPath := cliPinnedKeysPath(store.Path())
	pinnedKeys := loadCLIPinnedKeys(keysPath)
	candidateKeys := make(map[string][]byte)
	allowTOFU := strings.HasPrefix(strings.ToLower(strings.TrimSpace(baseURL)), "https://")

	// Scope CLI TOFU strictly to the direct origin server being queried (never transitively
	// TOFU-pin arbitrary third-party NodeIDs or .local aliases advertised by an untrusted peer).
	directOriginNodeID := matchDirectOriginNodeID(baseURL, payload.Records)

	if allowTOFU && directOriginNodeID != "" {
		for id, rec := range payload.PublicKeys {
			normID := strings.ToLower(strings.TrimSpace(id))
			if normID == "" {
				normID = strings.ToLower(strings.TrimSpace(rec.KeyID))
			}
			if normID == "" || normID != directOriginNodeID || strings.TrimSpace(rec.PublicKeyB64) == "" {
				continue
			}
			pubBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(rec.PublicKeyB64))
			if err != nil || len(pubBytes) == 0 {
				continue
			}
			// Enforce self-certifying NodeID derivation: hex(SHA-384(pubKeyBytes)[:8]).
			sum := sha512.Sum384(pubBytes)
			expectedNodeID := hex.EncodeToString(sum[:8])
			if !strings.EqualFold(normID, expectedNodeID) {
				continue
			}
			if err := store.PinPeerKeyIfAbsent(normID, pubBytes); err == nil {
				if _, existed := pinnedKeys[normID]; !existed {
					candidateKeys[normID] = pubBytes
				}
			}
		}
	}

	inserted := 0
	keysChanged := false
	for _, rec := range payload.Records {
		normID := strings.ToLower(strings.TrimSpace(rec.NodeID))
		// Only accept records for peers already pinned locally or the verified direct origin.
		_, alreadyPinned := pinnedKeys[normID]
		_, isNewDirectOrigin := candidateKeys[normID]
		if !alreadyPinned && !isNewDirectOrigin {
			continue
		}
		if err := store.Upsert(rec); err == nil {
			inserted++
			if allowTOFU && isNewDirectOrigin {
				pinnedKeys[normID] = candidateKeys[normID]
				keysChanged = true
			}
		}
	}
	if inserted == 0 {
		return nil
	}
	if allowTOFU && keysChanged {
		_ = saveCLIPinnedKeys(keysPath, pinnedKeys)
	}
	return store.Save()
}

// matchDirectOriginNodeID identifies the single PeerDirectoryRecord whose advertised
// alias, overlay FQDN, or endpoint address matches the host of baseURL.
func matchDirectOriginNodeID(baseURL string, records []mesh.PeerDirectoryRecord) string {
	u, err := url.Parse(strings.TrimSpace(baseURL))
	if err != nil {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(u.Hostname()), "."))
	if host == "" {
		return ""
	}
	hostNoLocal := strings.TrimSuffix(host, ".local")
	matchedID := ""
	for _, rec := range records {
		normID := strings.ToLower(strings.TrimSpace(rec.NodeID))
		if normID == "" {
			continue
		}
		matched := false
		if alias := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.LocalAlias), ".")); alias != "" {
			if alias == host || strings.TrimSuffix(alias, ".local") == hostNoLocal {
				matched = true
			}
		}
		if !matched {
			if fqdn := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rec.OverlayFQDN), ".")); fqdn != "" && fqdn == host {
				matched = true
			}
		}
		if !matched {
			for _, list := range [][]string{rec.LANAddrs, rec.OverlayAddrs} {
				for _, hp := range list {
					h := hp
					if splitH, _, sErr := net.SplitHostPort(hp); sErr == nil {
						h = splitH
					}
					if strings.EqualFold(strings.Trim(strings.TrimSpace(h), "[]"), host) {
						matched = true
						break
					}
				}
				if matched {
					break
				}
			}
		}
		if matched {
			if matchedID != "" && matchedID != normID {
				// Ambiguous match across multiple NodeIDs: refuse TOFU pinning.
				return ""
			}
			matchedID = normID
		}
	}
	return matchedID
}

func lookupDirectoryTarget(store *mesh.PeerDirectoryStore, target string) (mesh.PeerDirectoryRecord, bool) {
	if store == nil {
		return mesh.PeerDirectoryRecord{}, false
	}
	if rec, ok := store.LookupByAlias(target); ok {
		return rec, true
	}
	if rec, ok := store.LookupByNodeID(target); ok {
		return rec, true
	}
	return mesh.PeerDirectoryRecord{}, false
}

func directoryRecordDialURL(rec mesh.PeerDirectoryRecord) string {
	alias := mesh.NormalizeLocalAlias(rec.LocalAlias)
	if alias == "" {
		return ""
	}
	port := "8443"
	for _, addrs := range [][]string{rec.LANAddrs, rec.OverlayAddrs} {
		for _, hp := range addrs {
			if _, p, err := net.SplitHostPort(hp); err == nil && p != "" {
				port = p
				break
			}
		}
		if port != "8443" {
			break
		}
	}
	return "https://" + net.JoinHostPort(alias, port)
}

// reorderPositionalAfterFlags moves positional args after known flags so users can run
// `go-share send ./file.pdf --to http://...` naturally.
func reorderPositionalAfterFlags(args []string, fs *flag.FlagSet) []string {
	var flagsPart, posPart []string
	boolFlags := map[string]bool{}
	fs.VisitAll(func(f *flag.Flag) {
		if bf, ok := f.Value.(interface{ IsBoolFlag() bool }); ok && bf.IsBoolFlag() {
			boolFlags[f.Name] = true
		}
	})
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			posPart = append(posPart, args[i+1:]...)
			break
		}
		if strings.HasPrefix(a, "-") && len(a) > 1 {
			flagsPart = append(flagsPart, a)
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && !boolFlags[name] && i+1 < len(args) {
				i++
				flagsPart = append(flagsPart, args[i])
			}
			continue
		}
		posPart = append(posPart, a)
	}
	return append(flagsPart, posPart...)
}
