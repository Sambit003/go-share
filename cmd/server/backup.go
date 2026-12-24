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
	"strings"
	"time"

	"go-share/internal/buildinfo"
	"go-share/internal/config"
	"go-share/internal/repository/localdb"
	"go-share/internal/termui"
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
	)
	defaultOut := fmt.Sprintf("go-share-backup-%s.tar.gz", time.Now().UTC().Format("2006-01-02"))
	fsFlags.StringVar(&outputPath, "output", defaultOut, "Output .tar.gz archive path")
	fsFlags.StringVar(&configPath, "config", "", "Path to go-share configuration file")
	fsFlags.StringVar(&dataDir, "data-dir", "", "Override base data directory containing state, certs, and uploads")
	fsFlags.BoolVar(&includeBlobs, "include-blobs", true, "Include encrypted uploaded file blobs")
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
	tmpOut := outputPath + ".tmp"
	f, err := os.OpenFile(tmpOut, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("create backup archive: %w", err)
	}
	cleanup := true
	defer func() {
		if cleanup {
			_ = f.Close()
			_ = os.Remove(tmpOut)
		}
	}()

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
	ui.WarningBox("SECURITY NOTE", "This archive contains configuration secrets (STORAGE_MASTER_KEY) and private signing/CA keys. Store it securely.")
	return nil
}

func runRestore(args []string, out, errOut io.Writer) error {
	fsFlags := flag.NewFlagSet("restore", flag.ContinueOnError)
	fsFlags.SetOutput(errOut)

	var (
		inputPath string
		targetDir string
		force     bool
	)
	fsFlags.StringVar(&inputPath, "input", "", "Path to backup .tar.gz archive")
	fsFlags.StringVar(&targetDir, "target-dir", "./restored-go-share", "Destination directory for restored files")
	fsFlags.BoolVar(&force, "force", false, "Overwrite existing files in target directory")
	if err := fsFlags.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(inputPath) == "" || strings.TrimSpace(targetDir) == "" {
		return errors.New("usage: go-share restore --input ARCHIVE.tar.gz --target-dir PATH [--force]")
	}

	absTarget, err := filepath.Abs(targetDir)
	if err != nil {
		return fmt.Errorf("resolve target directory: %w", err)
	}
	if err := os.MkdirAll(absTarget, 0o750); err != nil {
		return fmt.Errorf("create target directory: %w", err)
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

	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("decompress backup archive: %w", err)
	}
	defer gz.Close()

	tr := tar.NewReader(gz)
	extractedHashes := make(map[string]backupEntry)
	var manifest *backupManifest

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
		cleanArc := path.Clean("/" + hdr.Name)
		relArc := strings.TrimPrefix(cleanArc, "/")
		if relArc == "" || strings.HasPrefix(relArc, "..") || strings.Contains(hdr.Name, `\`) || strings.HasPrefix(hdr.Name, "/") {
			return fmt.Errorf("refusing unsafe archive path %q", hdr.Name)
		}

		if relArc == "MANIFEST.json" {
			raw, err := io.ReadAll(io.LimitReader(tr, 10<<20))
			if err != nil {
				return fmt.Errorf("read MANIFEST.json: %w", err)
			}
			var m backupManifest
			if err := json.Unmarshal(raw, &m); err != nil {
				return fmt.Errorf("parse MANIFEST.json: %w", err)
			}
			manifest = &m
			continue
		}

		dstPath := filepath.Join(absTarget, filepath.FromSlash(relArc))
		relCheck, err := filepath.Rel(absTarget, dstPath)
		if err != nil || strings.HasPrefix(relCheck, "..") {
			return fmt.Errorf("archive path escapes target directory: %q", hdr.Name)
		}
		if !force {
			if _, statErr := os.Stat(dstPath); statErr == nil {
				return fmt.Errorf("destination file already exists: %s (pass --force to overwrite)", dstPath)
			}
		}

		if err := os.MkdirAll(filepath.Dir(dstPath), 0o750); err != nil {
			return fmt.Errorf("create directory for %s: %w", relArc, err)
		}

		perm := os.FileMode(0o640)
		if strings.HasPrefix(relArc, "config/") || strings.HasPrefix(relArc, "certs/") {
			perm = 0o600
		}
		outF, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, perm)
		if err != nil {
			return fmt.Errorf("create %s: %w", dstPath, err)
		}
		h := sha256.New()
		n, copyErr := io.Copy(io.MultiWriter(outF, h), tr)
		closeErr := outF.Close()
		if copyErr != nil {
			return fmt.Errorf("extract %s: %w", relArc, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("close %s: %w", relArc, closeErr)
		}
		extractedHashes[relArc] = backupEntry{
			Path:   relArc,
			Size:   n,
			SHA256: hex.EncodeToString(h.Sum(nil)),
		}
	}

	sp.Update("Verifying SHA-256 integrity manifest…")
	if manifest == nil {
		return errors.New("backup archive is missing MANIFEST.json integrity manifest")
	}
	for _, want := range manifest.Files {
		got, ok := extractedHashes[want.Path]
		if !ok {
			return fmt.Errorf("integrity check failed: missing file %q from archive", want.Path)
		}
		if got.Size != want.Size || !strings.EqualFold(got.SHA256, want.SHA256) {
			return fmt.Errorf("integrity check failed for %q: sha256 mismatch", want.Path)
		}
	}
	sp.Stop()

	ui.Header("Restore Complete", "")
	fmt.Fprintf(out, "  %s Restored %s verified file(s) to %s\n\n",
		ui.SignalBold("✓"),
		ui.Bold(fmt.Sprintf("%d", len(manifest.Files))),
		ui.Bold(termui.Sanitize(absTarget)),
	)
	ui.KV([]termui.KVRow{
		{Key: "Target", Value: absTarget},
		{Key: "Archive", Value: fmt.Sprintf("%s (%s)", inputPath, termui.FormatBytes(archiveSize)), Tone: termui.TokenZinc},
		{Key: "Integrity", Value: fmt.Sprintf("%d file(s) SHA-256 verified", len(manifest.Files)), Tone: termui.TokenSignal},
		{Key: "Created", Value: manifest.CreatedAt, Tone: termui.TokenZinc},
		{Key: "App Version", Value: manifest.AppVersion, Tone: termui.TokenZinc},
	})
	return nil
}
