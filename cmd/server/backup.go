package main

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go-share/internal/buildinfo"
	"go-share/internal/config"
	"go-share/internal/repository/localdb"
	"go-share/internal/termui"
)

const (
	defaultMaxRestoreExtractBytes int64 = 64 << 30 // 64 GiB cumulative decompression cap
	maxRestoreArchiveEntries            = 100_000
)

type backupEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	SHA256 string `json:"sha256"`
}

type backupManifest struct {
	FormatVersion int           `json:"format_version"`
	AppVersion    string        `json:"app_version"`
	CreatedAt     string        `json:"created_at"`
	IncludeBlobs  bool          `json:"include_blobs"`
	Files         []backupEntry `json:"files"`
}

func runBackup(args []string, out, errOut io.Writer) error {
	fsFlags := flag.NewFlagSet("backup", flag.ContinueOnError)
	fsFlags.SetOutput(errOut)

	var (
		outputPath   string
		configPath   string
		dataDir      string
		includeBlobs bool
		verbose      bool
	)
	defaultOut := fmt.Sprintf("go-share-backup-%s.tar.gz", time.Now().UTC().Format("2006-01-02"))
	fsFlags.StringVar(&outputPath, "output", defaultOut, "Output .tar.gz archive path")
	fsFlags.StringVar(&configPath, "config", "", "Path to go-share configuration file")
	fsFlags.StringVar(&dataDir, "data-dir", "", "Override base data directory containing state, certs, and uploads")
	fsFlags.BoolVar(&includeBlobs, "include-blobs", true, "Include encrypted uploaded file blobs")
	fsFlags.BoolVar(&verbose, "verbose", false, "Show technical key and integrity details")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(outputPath) == "" {
		return errors.New("--output path must not be empty")
	}

	resolvedCfg := resolveExistingConfigPath(configPath)
	stateDir := "./data/state"
	certsDir := "./data/certs"
	uploadsDir := "./uploads"

	if dataDir != "" {
		stateDir = filepath.Join(dataDir, "state")
		certsDir = filepath.Join(dataDir, "certs")
		uploadsDir = filepath.Join(dataDir, "uploads")
	} else if resolvedCfg != "" {
		if cfg, err := config.Load(resolvedCfg); err == nil {
			stateDir = cfg.DBLocalDir
			certsDir = cfg.TLSCertsDir
			uploadsDir = cfg.StorageBasePath
		}
	}

	ui := termui.New(out)
	sp := termui.NewSpinner(ui, "Creating verified backup archive…")
	sp.Start()
	defer sp.Stop()

	// Compact localdb cleanly when the DB is offline so snapshot + WAL are minimal and consistent.
	if st, err := os.Stat(stateDir); err == nil && st.IsDir() {
		sp.Update("Compacting local database…")
		if ldb, openErr := localdb.Open(context.Background(), localdb.Options{Dir: stateDir, SyncMode: "full"}); openErr == nil {
			_ = ldb.Compact(context.Background())
			_ = ldb.Close()
		}
	}
	sp.Update("Archiving state, certs, and blobs…")

	if err := os.MkdirAll(filepath.Dir(outputPath), 0o750); err != nil && filepath.Dir(outputPath) != "." {
		return fmt.Errorf("create output directory: %w", err)
	}
	f, err := os.CreateTemp(filepath.Dir(outputPath), ".go-share-backup-*.tmp")
	if err != nil {
		return fmt.Errorf("create backup archive: %w", err)
	}
	tmpOut := f.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpOut)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := f.Chmod(0o600); err != nil {
			return fmt.Errorf("chmod backup archive: %w", err)
		}
	}

	gz := gzip.NewWriter(f)
	tw := tar.NewWriter(gz)

	manifest := backupManifest{
		FormatVersion: 1,
		AppVersion:    buildinfo.Version,
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		IncludeBlobs:  includeBlobs,
	}

	addFile := func(srcPath, archivePath string, mode int64) error {
		src, err := os.Open(srcPath)
		if err != nil {
			return err
		}
		defer src.Close()
		info, err := src.Stat()
		if err != nil {
			return err
		}
		if mode == 0 {
			mode = int64(info.Mode().Perm())
			if mode == 0 {
				mode = 0o640
			}
		}
		hdr := &tar.Header{
			Name:    archivePath,
			Mode:    mode,
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		}
		if err := tw.WriteHeader(hdr); err != nil {
			return err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(tw, h), src)
		if err != nil {
			return err
		}
		manifest.Files = append(manifest.Files, backupEntry{
			Path:   archivePath,
			Size:   n,
			SHA256: hex.EncodeToString(h.Sum(nil)),
		})
		return nil
	}

	addDir := func(rootDir, archivePrefix string, skipNames map[string]bool) error {
		st, err := os.Stat(rootDir)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if !st.IsDir() {
			return nil
		}
		return filepath.WalkDir(rootDir, func(p string, d fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if p == rootDir {
				return nil
			}
			if skipNames[d.Name()] {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() || d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(rootDir, p)
			if err != nil {
				return err
			}
			arcPath := path.Join(archivePrefix, filepath.ToSlash(rel))
			return addFile(p, arcPath, 0)
		})
	}

	if resolvedCfg != "" {
		if _, err := os.Stat(resolvedCfg); err == nil {
			if err := addFile(resolvedCfg, "config/go-share.env", 0o600); err != nil {
				return fmt.Errorf("archive config: %w", err)
			}
		}
	}
	if err := addDir(stateDir, "state", map[string]bool{"LOCK": true, "state.lock": true}); err != nil {
		return fmt.Errorf("archive state: %w", err)
	}
	if err := addDir(certsDir, "certs", nil); err != nil {
		return fmt.Errorf("archive certs: %w", err)
	}
	if includeBlobs {
		if err := addDir(uploadsDir, "uploads", map[string]bool{".staging": true}); err != nil {
			return fmt.Errorf("archive uploads: %w", err)
		}
	}

	manBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	manBytes = append(manBytes, '\n')
	if err := tw.WriteHeader(&tar.Header{
		Name:    "MANIFEST.json",
		Mode:    0o644,
		Size:    int64(len(manBytes)),
		ModTime: time.Now().UTC(),
	}); err != nil {
		return err
	}
	if _, err := tw.Write(manBytes); err != nil {
		return err
	}

	sp.Update("Finalizing backup archive…")
	if err := tw.Close(); err != nil {
		return fmt.Errorf("finalize tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("finalize gzip: %w", err)
	}
	if err := f.Sync(); err != nil {
		return fmt.Errorf("sync backup archive: %w", err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("close backup archive: %w", err)
	}
	_ = os.Remove(outputPath)
	if err := os.Rename(tmpOut, outputPath); err != nil {
		return fmt.Errorf("commit backup archive: %w", err)
	}
	cleanup = false
	sp.Stop()

	var archiveSize int64
	if st, err := os.Stat(outputPath); err == nil {
		archiveSize = st.Size()
	}
	blobsStatus := "excluded"
	if includeBlobs {
		blobsStatus = "included"
	}

	ui.Header("Backup Complete", "")
	fmt.Fprintf(out, "  %s Backup created: %s\n\n", ui.SignalBold("✓"), ui.Bold(termui.Sanitize(outputPath)))
	rows := []termui.KVRow{
		{Key: "Archive", Value: outputPath},
		{Key: "Size", Value: fmt.Sprintf("%s (%d bytes)", termui.FormatBytes(archiveSize), archiveSize)},
		{Key: "Files", Value: fmt.Sprintf("%d file(s)", len(manifest.Files))},
		{Key: "Blobs", Value: blobsStatus, Tone: termui.TokenZinc},
	}
	ui.KV(rows)
	fmt.Fprintln(out)
	if verbose {
		ui.WarningBox("SECURITY NOTE", "This archive contains configuration secrets (STORAGE_MASTER_KEY) and private signing/CA keys. Store it securely.")
	} else {
		ui.WarningBox("SECURITY NOTE", "This backup contains your private encryption and security keys. Store it in a safe place.")
	}
	return nil
}

func runRestore(args []string, out, errOut io.Writer) error {
	fsFlags := flag.NewFlagSet("restore", flag.ContinueOnError)
	fsFlags.SetOutput(errOut)

	var (
		inputPath       string
		targetDir       string
		force           bool
		verbose         bool
		maxExtractBytes int64
	)
	fsFlags.StringVar(&inputPath, "input", "", "Path to backup .tar.gz archive")
	fsFlags.StringVar(&targetDir, "target-dir", "./restored-go-share", "Destination directory for restored files")
	fsFlags.BoolVar(&force, "force", false, "Overwrite existing files in target directory")
	fsFlags.BoolVar(&verbose, "verbose", false, "Show technical integrity hash details")
	fsFlags.Int64Var(&maxExtractBytes, "max-extract-bytes", defaultMaxRestoreExtractBytes, "Maximum total decompressed bytes allowed during restore")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(inputPath) == "" || strings.TrimSpace(targetDir) == "" {
		return errors.New("usage: go-share restore --input ARCHIVE.tar.gz --target-dir PATH [--force]")
	}
	if maxExtractBytes <= 0 {
		maxExtractBytes = defaultMaxRestoreExtractBytes
	}

	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return fmt.Errorf("resolve target directory: %w", err)
	}
	if st, lErr := os.Lstat(absTarget); lErr == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to restore into symlink target directory: %s", absTarget)
		}
		if !st.IsDir() {
			return fmt.Errorf("restore target is not a directory: %s", absTarget)
		}
	} else if !errors.Is(lErr, os.ErrNotExist) {
		return fmt.Errorf("inspect target directory: %w", lErr)
	}
	if err := os.MkdirAll(filepath.Dir(absTarget), 0o750); err != nil {
		return fmt.Errorf("create target parent directory: %w", err)
	}

	ui := termui.New(out)
	sp := termui.NewSpinner(ui, "Extracting and verifying backup archive…")
	sp.Start()
	defer sp.Stop()

	f, err := os.Open(inputPath)
	if err != nil {
		return fmt.Errorf("open backup archive: %w", err)
	}
	defer f.Close()
	var archiveSize int64
	if st, statErr := f.Stat(); statErr == nil {
		archiveSize = st.Size()
	}

	// Stage extraction into a private sibling directory so corrupted, tampered, or
	// oversized archives NEVER overwrite live files in absTarget before full verification.
	stageDir, err := os.MkdirTemp(filepath.Dir(absTarget), ".restore-staging-*")
	if err != nil {
		return fmt.Errorf("create restore staging directory: %w", err)
	}
	defer os.RemoveAll(stageDir)
	if runtime.GOOS != "windows" {
		_ = os.Chmod(stageDir, 0o700)
	}

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("decompress backup archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	extractedHashes := make(map[string]backupEntry)
	extractedOrder := make([]string, 0, 64)
	var (
		manifest   *backupManifest
		totalBytes int64
		entryCount int
	)

	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar entry: %w", err)
		}

		// Reject symlinks, hardlinks, device nodes, and path traversal attempts.
		if hdr.Typeflag != tar.TypeReg {
			if hdr.Typeflag == tar.TypeDir {
				continue
			}
			return fmt.Errorf("refusing unsafe archive entry type %q for %q", hdr.Typeflag, hdr.Name)
		}
		entryCount++
		if entryCount > maxRestoreArchiveEntries {
			return fmt.Errorf("backup archive exceeds maximum entry count (%d)", maxRestoreArchiveEntries)
		}

		cleanArc := path.Clean("/" + hdr.Name)
		relArc := strings.TrimPrefix(cleanArc, "/")
		if relArc == "" || strings.HasPrefix(relArc, "..") || strings.Contains(hdr.Name, `\`) || strings.HasPrefix(hdr.Name, "/") {
			return fmt.Errorf("refusing unsafe archive path %q", hdr.Name)
		}

		if relArc == "MANIFEST.json" {
			if manifest != nil {
				return errors.New("backup archive contains duplicate MANIFEST.json")
			}
			raw, err := io.ReadAll(io.LimitReader(tr, 10<<20+1))
			if err != nil {
				return fmt.Errorf("read MANIFEST.json: %w", err)
			}
			if int64(len(raw)) > 10<<20 {
				return errors.New("MANIFEST.json exceeds 10 MiB size limit")
			}
			var m backupManifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return fmt.Errorf("parse MANIFEST.json: %w", err)
			}
			manifest = &m
			continue
		}

		if _, dup := extractedHashes[relArc]; dup {
			return fmt.Errorf("backup archive contains duplicate entry %q", relArc)
		}

		stagePath := filepath.Join(stageDir, filepath.FromSlash(relArc))
		relCheck, err := filepath.Rel(stageDir, stagePath)
		if err != nil || strings.HasPrefix(relCheck, "..") {
			return fmt.Errorf("archive path escapes staging directory: %q", hdr.Name)
		}
		if err := os.MkdirAll(filepath.Dir(stagePath), 0o700); err != nil {
			return fmt.Errorf("create staging directory for %s: %w", relArc, err)
		}

		perm := os.FileMode(0o640)
		if strings.HasPrefix(relArc, "config/") || strings.HasPrefix(relArc, "certs/") {
			perm = 0o600
		}
		outF, err := os.OpenFile(stagePath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, perm)
		if err != nil {
			return fmt.Errorf("create staged %s: %w", relArc, err)
		}

		remaining := maxExtractBytes - totalBytes
		if remaining < 0 {
			_ = outF.Close()
			return fmt.Errorf("backup archive exceeds maximum decompressed size (%d bytes)", maxExtractBytes)
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(outF, h), io.LimitReader(tr, remaining+1))
		closeErr := outF.Close()
		if copyErr != nil {
			return fmt.Errorf("extract %s: %w", relArc, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s: %w", relArc, closeErr)
		}
		if n > remaining {
			return fmt.Errorf("backup archive exceeds maximum decompressed size (%d bytes)", maxExtractBytes)
		}
		totalBytes += n
		extractedHashes[relArc] = backupEntry{
			Path:   relArc,
			Size:   n,
			SHA256: hex.EncodeToString(h.Sum(nil)),
		}
		extractedOrder = append(extractedOrder, relArc)
	}

	sp.Update("Verifying backup integrity…")
	if manifest == nil {
		return errors.New("backup archive is missing MANIFEST.json integrity manifest")
	}
	manifestSet := make(map[string]struct{}, len(manifest.Files))
	for _, want := range manifest.Files {
		if _, dup := manifestSet[want.Path]; dup {
			return fmt.Errorf("integrity check failed: duplicate manifest entry %q", want.Path)
		}
		manifestSet[want.Path] = struct{}{}
		got, ok := extractedHashes[want.Path]
		if !ok {
			return fmt.Errorf("integrity check failed: missing file %q from archive", want.Path)
		}
		if got.Size != want.Size || !strings.EqualFold(got.SHA256, want.SHA256) {
			return fmt.Errorf("integrity check failed for %q: sha256 mismatch", want.Path)
		}
	}
	if len(extractedHashes) != len(manifestSet) {
		for p := range extractedHashes {
			if _, ok := manifestSet[p]; !ok {
				return fmt.Errorf("integrity check failed: unexpected unmanifested file %q in archive", p)
			}
		}
		return errors.New("integrity check failed: archive file count does not match MANIFEST.json")
	}

	// Pre-flight destination validation BEFORE moving any files into absTarget:
	// use os.Lstat on every intermediate directory and leaf so dangling symlinks
	// or symlinked subdirectories are rejected even without --force.
	if err := os.MkdirAll(absTarget, 0o750); err != nil {
		return fmt.Errorf("create target directory: %w", err)
	}
	for _, relArc := range extractedOrder {
		if err := validateRestoreDestPath(absTarget, relArc, force); err != nil {
			return err
		}
	}

	// Commit verified staged files into absTarget.
	for _, relArc := range extractedOrder {
		stagePath := filepath.Join(stageDir, filepath.FromSlash(relArc))
		dstPath := filepath.Join(absTarget, filepath.FromSlash(relArc))
		if err := os.MkdirAll(filepath.Dir(dstPath), 0o750); err != nil {
			return fmt.Errorf("create directory for %s: %w", relArc, err)
		}
		if force {
			_ = os.Remove(dstPath)
		}
		if err := os.Rename(stagePath, dstPath); err != nil {
			return fmt.Errorf("commit restored %s: %w", relArc, err)
		}
	}
	sp.Stop()

	ui.Header("Restore Complete", "")
	fmt.Fprintf(out, "  %s Restored %s verified file(s) to %s\n\n",
		ui.SignalBold("✓"),
		ui.Bold(fmt.Sprintf("%d", len(manifest.Files))),
		ui.Bold(termui.Sanitize(absTarget)),
	)
	integritySummary := fmt.Sprintf("%d file(s) verified", len(manifest.Files))
	if verbose {
		integritySummary = fmt.Sprintf("%d file(s) verified (SHA-256)", len(manifest.Files))
	}
	ui.KV([]termui.KVRow{
		{Key: "Target", Value: absTarget},
		{Key: "Archive", Value: fmt.Sprintf("%s (%s)", inputPath, termui.FormatBytes(archiveSize)), Tone: termui.TokenZinc},
		{Key: "Integrity", Value: integritySummary, Tone: termui.TokenSignal},
		{Key: "Created", Value: manifest.CreatedAt, Tone: termui.TokenZinc},
		{Key: "App Version", Value: manifest.AppVersion, Tone: termui.TokenZinc},
	})
	return nil
}

// validateRestoreDestPath checks every path component under absTarget using os.Lstat
// so neither symlinked parent directories nor dangling leaf symlinks can be traversed
// or overwritten during restore.
func validateRestoreDestPath(absTarget, relArc string, force bool) error {
	dstPath := filepath.Join(absTarget, filepath.FromSlash(relArc))
	relCheck, err := filepath.Rel(absTarget, dstPath)
	if err != nil || strings.HasPrefix(relCheck, "..") {
		return fmt.Errorf("archive path escapes target directory: %q", relArc)
	}

	parts := strings.Split(relArc, "/")
	cur := absTarget
	for i, part := range parts {
		cur = filepath.Join(cur, part)
		isLeaf := i == len(parts)-1
		st, err := os.Lstat(cur)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				// Remaining deeper components don't exist yet; safe.
				return nil
			}
			return fmt.Errorf("inspect destination %s: %w", cur, err)
		}
		if st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("refusing to restore through symbolic link %s", cur)
		}
		if isLeaf {
			if st.IsDir() {
				return fmt.Errorf("destination path is an existing directory: %s", cur)
			}
			if !force {
				return fmt.Errorf("destination file already exists: %s (pass --force to overwrite)", cur)
			}
		} else if !st.IsDir() {
			return fmt.Errorf("destination parent is not a directory: %s", cur)
		}
	}
	return nil
}
