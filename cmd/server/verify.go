package main

import (
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/crypto"
	"go-share/internal/termui"
)

func runVerify(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		filePath     string
		manifestPath string
		pubKeySource string
	)
	fs.StringVar(&filePath, "file", "", "Path to local file to verify")
	fs.StringVar(&manifestPath, "manifest", "", "Path to signed JSON file manifest")
	fs.StringVar(&pubKeySource, "pubkey", "", "Path to public key / pqc-keys.json file, or http(s) URL to /.well-known/pqc-keys.json")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Allow positional shorthand: go-share verify <file> <manifest> [--pubkey ...]
	pos := fs.Args()
	if filePath == "" && len(pos) >= 1 {
		filePath = pos[0]
	}
	if manifestPath == "" && len(pos) >= 2 {
		manifestPath = pos[1]
	}
	if strings.TrimSpace(filePath) == "" || strings.TrimSpace(manifestPath) == "" || strings.TrimSpace(pubKeySource) == "" {
		return errors.New("usage: go-share verify --file PATH --manifest PATH --pubkey PATH_OR_URL")
	}

	manifestRaw, err := os.ReadFile(manifestPath)
	if err != nil {
		return fmt.Errorf("read manifest: %w", err)
	}
	var manifest crypto.FileManifest
	if err := json.Unmarshal(manifestRaw, &manifest); err != nil {
		return fmt.Errorf("parse manifest JSON: %w", err)
	}

	pubKeyBytes, err := loadPublicKeyBytes(pubKeySource, manifest.KeyID)
	if err != nil {
		return fmt.Errorf("load public key: %w", err)
	}

	// 1. Verify FIPS 204 ML-DSA signature over canonical manifest payload
	if err := crypto.VerifyFileManifest(manifest, pubKeyBytes); err != nil {
		return fmt.Errorf("manifest signature verification FAILED: %w", err)
	}

	// 2. Stream local file and verify byte size + SHA-256 + SHA-384 digests
	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	h256 := sha256.New()
	h384 := sha512.New384()
	n, err := io.Copy(io.MultiWriter(h256, h384), f)
	if err != nil {
		return fmt.Errorf("hash file: %w", err)
	}
	gotSHA256 := hex.EncodeToString(h256.Sum(nil))
	gotSHA384 := hex.EncodeToString(h384.Sum(nil))

	if n != manifest.Size {
		return fmt.Errorf("file size mismatch: local=%d manifest=%d", n, manifest.Size)
	}
	if manifest.SHA256 != "" && !strings.EqualFold(gotSHA256, manifest.SHA256) {
		return fmt.Errorf("SHA-256 mismatch: local=%s manifest=%s", gotSHA256, manifest.SHA256)
	}
	if manifest.SHA384 != "" && !strings.EqualFold(gotSHA384, manifest.SHA384) {
		return fmt.Errorf("SHA-384 mismatch: local=%s manifest=%s", gotSHA384, manifest.SHA384)
	}

	ui := termui.New(out)
	ui.Header("File Verification", "")
	fmt.Fprintf(out, "  %s\n\n", ui.BadgeSignal("VERIFIED OK"))
	ui.KV([]termui.KVRow{
		{Key: "File", Value: fmt.Sprintf("%s (%s · %d bytes)", manifest.Name, termui.FormatBytes(n), n), Bold: true},
		{Key: "Algorithm", Value: fmt.Sprintf("%s (kid=%s)", manifest.Algorithm, manifest.KeyID)},
		{Key: "SHA-384", Value: gotSHA384},
		{Key: "SHA-256", Value: gotSHA256, Tone: termui.TokenZinc},
		{Key: "Signed At", Value: manifest.SignedAt, Tone: termui.TokenZinc},
	})
	return nil
}

func runSignFile(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("sign-file", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		filePath string
		keyPath  string
		outPath  string
	)
	fs.StringVar(&filePath, "file", "", "Path to local file to sign (e.g. SHA384SUMS.txt)")
	fs.StringVar(&keyPath, "key", "./data/certs/signing-mldsa87.key", "Path to ML-DSA-87 signing key (created if missing)")
	fs.StringVar(&outPath, "out", "", "Output manifest path (default: stdout)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(filePath) == "" {
		return errors.New("usage: go-share sign-file --file PATH [--key PATH] [--out PATH]")
	}

	signer, err := crypto.LoadOrCreateMLDSASigner(keyPath, crypto.SignMLDSA87)
	if err != nil {
		return fmt.Errorf("load signing key: %w", err)
	}

	f, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("open file: %w", err)
	}
	defer f.Close()

	h256 := sha256.New()
	h384 := sha512.New384()
	n, err := io.Copy(io.MultiWriter(h256, h384), f)
	if err != nil {
		return fmt.Errorf("hash file: %w", err)
	}

	manifest := crypto.FileManifest{
		Version:        1,
		Name:           filepath.Base(filePath),
		Size:           n,
		SHA256:         hex.EncodeToString(h256.Sum(nil)),
		SHA384:         hex.EncodeToString(h384.Sum(nil)),
		EncryptionMode: "none",
		SignedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if err := crypto.SignFileManifest(signer, &manifest); err != nil {
		return err
	}
	encoded, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	encoded = append(encoded, '\n')

	if outPath != "" {
		if err := os.WriteFile(outPath, encoded, 0o644); err != nil {
			return fmt.Errorf("write manifest: %w", err)
		}
		ui := termui.New(out)
		ui.Header("File Signed", "")
		fmt.Fprintf(out, "  %s Signed %s %s %s\n\n",
			ui.SignalBold("✓"),
			ui.Bold(termui.Sanitize(filePath)),
			ui.Muted("->"),
			ui.Bold(termui.Sanitize(outPath)),
		)
		ui.KV([]termui.KVRow{
			{Key: "Size", Value: fmt.Sprintf("%s (%d bytes)", termui.FormatBytes(n), n)},
			{Key: "Algorithm", Value: fmt.Sprintf("%s (kid=%s)", manifest.Algorithm, manifest.KeyID)},
			{Key: "SHA-384", Value: manifest.SHA384, Tone: termui.TokenZinc},
		})
		return nil
	}
	_, err = out.Write(encoded)
	return err
}

func runAuditVerify(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("audit-verify", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		logPath      string
		pubKeySource string
	)
	fs.StringVar(&logPath, "log", "", "Path to JSONL audit log file (e.g. ./data/audit/audit.jsonl)")
	fs.StringVar(&pubKeySource, "pubkey", "", "Path to public key / pqc-keys.json file, or http(s) URL to /.well-known/pqc-keys.json")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if strings.TrimSpace(logPath) == "" || strings.TrimSpace(pubKeySource) == "" {
		return errors.New("usage: go-share audit-verify --log PATH --pubkey PATH_OR_URL")
	}

	report, err := audit.VerifyFile(logPath, func(keyID string) ([]byte, error) {
		return loadPublicKeyBytes(pubKeySource, keyID)
	})
	if err != nil {
		return fmt.Errorf("audit log verification FAILED: %w", err)
	}
	ui := termui.New(out)
	ui.Header("Audit Log Verification", "")
	fmt.Fprintf(out, "  %s\n\n", ui.BadgeSignal("AUDIT LOG VERIFIED OK"))
	fmt.Fprintf(out, "  %s   %s %s\n",
		ui.Muted("Entries:"),
		ui.Bold(fmt.Sprintf("%d", report.VerifiedCount)),
		ui.Muted(fmt.Sprintf("(seq %d..%d)", report.FirstSeq, report.LastSeq)),
	)
	fmt.Fprintf(out, "  %s %s %s\n",
		ui.Muted("Algorithm:"),
		termui.Sanitize(report.Algorithm),
		ui.Muted(fmt.Sprintf("(kid=%s)", termui.Sanitize(report.KeyID))),
	)
	fmt.Fprintf(out, "  %s %s\n",
		ui.Muted("Head Hash:"),
		termui.Sanitize(report.HeadHashSHA384),
	)
	return nil
}

func loadPublicKeyBytes(source, wantedKeyID string) ([]byte, error) {
	var raw []byte
	var err error
	if strings.HasPrefix(source, "http://") || strings.HasPrefix(source, "https://") {
		client := &http.Client{Timeout: 10 * time.Second}
		resp, err := client.Get(source)
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", source, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch %s returned HTTP %d", source, resp.StatusCode)
		}
		raw, err = io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		if err != nil {
			return nil, err
		}
	} else {
		raw, err = os.ReadFile(source)
		if err != nil {
			return nil, err
		}
	}

	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
		// Try key set: {"keys": [...]}
		var keySet struct {
			Keys []crypto.PublicKeyRecord `json:"keys"`
		}
		if err := json.Unmarshal([]byte(trimmed), &keySet); err == nil && len(keySet.Keys) > 0 {
			for _, k := range keySet.Keys {
				if wantedKeyID == "" || k.KeyID == wantedKeyID {
					return decodeFlexibleBase64(k.PublicKeyB64)
				}
			}
			return nil, fmt.Errorf("key id %q not found in key set", wantedKeyID)
		}
		// Try single PublicKeyRecord JSON object
		var single crypto.PublicKeyRecord
		if err := json.Unmarshal([]byte(trimmed), &single); err == nil && single.PublicKeyB64 != "" {
			return decodeFlexibleBase64(single.PublicKeyB64)
		}
		return nil, errors.New("unrecognized public key JSON format")
	}

	// Try base64 text, else fall back to raw binary key bytes
	if decoded, err := decodeFlexibleBase64(trimmed); err == nil && len(decoded) > 0 {
		return decoded, nil
	}
	return raw, nil
}

func decodeFlexibleBase64(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding,
		base64.RawStdEncoding,
		base64.URLEncoding,
		base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil {
			return b, nil
		}
	}
	return nil, errors.New("invalid base64 public key encoding")
}
