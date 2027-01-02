package updater

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"strings"
	"time"

	"go-share/internal/crypto"
)

// CheckVersionTransition enforces the anti-downgrade guard unless force is explicitly set.
func CheckVersionTransition(currentVersion, targetVersion string, force bool) error {
	target := strings.TrimSpace(targetVersion)
	if target == "" {
		return errors.New("target version is required")
	}
	if force || IsDevVersion(currentVersion) {
		return nil
	}
	cmp := CompareSemver(target, currentVersion)
	if cmp < 0 {
		return fmt.Errorf("%w: target %s is older than current %s", ErrDowngradeNotAllowed, target, currentVersion)
	}
	if cmp == 0 {
		return fmt.Errorf("%w: %s", ErrAlreadyUpToDate, currentVersion)
	}
	return nil
}

// VerifyArchiveChecksum compares actualSHA384 in constant time against assetName's entry in sumsBytes.
func VerifyArchiveChecksum(actualSHA384 string, sumsBytes []byte, assetName string) error {
	expectedHex, err := LookupChecksum(sumsBytes, assetName)
	if err != nil {
		return err
	}
	got := strings.ToLower(strings.TrimSpace(actualSHA384))
	if len(got) != 96 {
		return fmt.Errorf("invalid computed SHA-384 digest length for %s", assetName)
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(strings.ToLower(expectedHex))) != 1 {
		return fmt.Errorf("SHA-384 checksum mismatch for %s (expected=%s got=%s)", assetName, expectedHex, got)
	}
	return nil
}

// VerifyReleaseSumsManifest verifies an ML-DSA-87 signed SHA384SUMS.manifest.json
// against sumsBytes using pubKeySource (file path, HTTPS URL, or raw/base64/JSON public key).
func VerifyReleaseSumsManifest(ctx context.Context, client *http.Client, manifestBytes []byte, pubKeySource string, sumsBytes []byte) error {
	return verifyReleaseSumsManifestInternal(ctx, client, manifestBytes, pubKeySource, sumsBytes, false)
}

func verifyReleaseSumsManifestInternal(ctx context.Context, client *http.Client, manifestBytes []byte, pubKeySource string, sumsBytes []byte, allowLoopback bool) error {
	if len(manifestBytes) == 0 {
		return errors.New("SHA384SUMS.manifest.json is empty")
	}
	if len(manifestBytes) > MaxUpdateMetadataSize {
		return fmt.Errorf("SHA384SUMS.manifest.json exceeds %d byte cap", MaxUpdateMetadataSize)
	}
	var manifest crypto.FileManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return fmt.Errorf("parse SHA384SUMS.manifest.json: %w", err)
	}
	pubKeyBytes, err := loadPublicKeyBytesInternal(ctx, client, pubKeySource, manifest.KeyID, allowLoopback)
	if err != nil {
		return fmt.Errorf("load release verification key: %w", err)
	}
	if err := crypto.VerifyFileManifest(manifest, pubKeyBytes); err != nil {
		return fmt.Errorf("ML-DSA-87 release signature verification FAILED: %w", err)
	}
	return verifySumsMatchesManifest(manifest, sumsBytes)
}

// VerifyReleaseSumsManifestDigestOnly validates SHA384SUMS.manifest.json structure and
// constant-time digest binding against sumsBytes without requiring a pinned public key.
func VerifyReleaseSumsManifestDigestOnly(manifestBytes []byte, sumsBytes []byte) error {
	if len(manifestBytes) == 0 {
		return errors.New("SHA384SUMS.manifest.json is empty")
	}
	if len(manifestBytes) > MaxUpdateMetadataSize {
		return fmt.Errorf("SHA384SUMS.manifest.json exceeds %d byte cap", MaxUpdateMetadataSize)
	}
	var manifest crypto.FileManifest
	if err := json.Unmarshal(manifestBytes, &manifest); err != nil {
		return fmt.Errorf("parse SHA384SUMS.manifest.json: %w", err)
	}
	return verifySumsMatchesManifest(manifest, sumsBytes)
}

func verifySumsMatchesManifest(manifest crypto.FileManifest, sumsBytes []byte) error {
	if len(sumsBytes) == 0 {
		return errors.New("SHA384SUMS.txt is empty")
	}
	if int64(len(sumsBytes)) != manifest.Size {
		return fmt.Errorf("SHA384SUMS.txt size mismatch against manifest: got=%d manifest=%d", len(sumsBytes), manifest.Size)
	}
	if strings.TrimSpace(manifest.SHA384) == "" && strings.TrimSpace(manifest.SHA256) == "" {
		return errors.New("release manifest contains no digest bindings")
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

// LoadPublicKeyBytes loads raw ML-DSA-87 public key bytes from an HTTPS URL, a local file path,
// or an inline raw/base64/JSON public key string.
func LoadPublicKeyBytes(ctx context.Context, client *http.Client, source, wantedKeyID string) ([]byte, error) {
	return loadPublicKeyBytesInternal(ctx, client, source, wantedKeyID, false)
}

func loadPublicKeyBytesInternal(ctx context.Context, client *http.Client, source, wantedKeyID string, allowLoopback bool) ([]byte, error) {
	src := strings.TrimSpace(source)
	if src == "" {
		return nil, errors.New("public key source is empty")
	}

	var raw []byte
	switch {
	case strings.HasPrefix(src, "https://") || strings.HasPrefix(src, "http://"):
		if err := validateHTTPSOrLoopbackURL(src, allowLoopback); err != nil {
			return nil, err
		}
		c := client
		if c == nil {
			c = &http.Client{Timeout: 15 * time.Second}
		}
		cp := *c
		cp.CheckRedirect = func(req *http.Request, via []*http.Request) error {
			if err := validateHTTPSOrLoopbackURL(req.URL.String(), allowLoopback); err != nil {
				return err
			}
			if len(via) >= 5 {
				return errors.New("too many redirects fetching verification key")
			}
			return nil
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, src, nil)
		if err != nil {
			return nil, err
		}
		resp, err := cp.Do(req)
		if err != nil {
			return nil, fmt.Errorf("fetch %s: %w", src, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("fetch %s returned HTTP %d", src, resp.StatusCode)
		}
		var readErr error
		raw, readErr = readBoundedBody(resp.Body, MaxUpdateMetadataSize)
		if readErr != nil {
			return nil, readErr
		}
	case strings.HasPrefix(src, "{"):
		// Inline JSON PublicKeyRecord or key set.
		raw = []byte(src)
	default:
		// Check if source is a local file path; if not, treat as inline raw/base64 public key.
		if fi, statErr := os.Stat(src); statErr == nil && !fi.IsDir() {
			data, err := readRegularBoundedFile(src, MaxUpdateMetadataSize)
			if err != nil {
				return nil, err
			}
			raw = data
		} else {
			// If it looks like a filesystem path (contains path separators) and failed to stat, return the OS error.
			if strings.ContainsAny(src, "/\\") && !looksLikeBase64(src) {
				return nil, statErr
			}
			raw = []byte(src)
		}
	}

	return parsePublicKeyPayload(raw, wantedKeyID)
}

func looksLikeBase64(s string) bool {
	if len(s) < 64 {
		return false
	}
	_, err := decodeFlexibleBase64(s)
	return err == nil
}

func parsePublicKeyPayload(raw []byte, wantedKeyID string) ([]byte, error) {
	trimmed := strings.TrimSpace(string(raw))
	if strings.HasPrefix(trimmed, "{") {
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
		var single crypto.PublicKeyRecord
		if err := json.Unmarshal([]byte(trimmed), &single); err == nil && single.PublicKeyB64 != "" {
			if wantedKeyID != "" && single.KeyID != "" && single.KeyID != wantedKeyID {
				return nil, fmt.Errorf("key id %q does not match pinned key %q", wantedKeyID, single.KeyID)
			}
			return decodeFlexibleBase64(single.PublicKeyB64)
		}
		return nil, errors.New("unrecognized public key JSON format")
	}

	if decoded, err := decodeFlexibleBase64(trimmed); err == nil && len(decoded) > 0 {
		return decoded, nil
	}
	if len(raw) == 0 {
		return nil, errors.New("empty public key")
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

// DefaultSmokeTest executes the staged binary with the "version" subcommand under a 5s timeout
// and verifies it exits 0 with non-empty output before touching the live executable.
func DefaultSmokeTest(ctx context.Context, stagedPath string) error {
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, DefaultSmokeTestTimeout)
		defer cancel()
	}

	cmd := exec.CommandContext(ctx, stagedPath, "version")
	cmd.Env = minimalSmokeTestEnv()

	var out limitedBuffer
	out.max = 64 << 10
	cmd.Stdout = &out
	cmd.Stderr = &out

	if err := cmd.Run(); err != nil {
		snippet := strings.TrimSpace(out.String())
		if snippet != "" {
			return fmt.Errorf("staged binary smoke test failed: %w (output: %s)", err, snippet)
		}
		return fmt.Errorf("staged binary smoke test failed: %w", err)
	}
	if strings.TrimSpace(out.String()) == "" {
		return errors.New("staged binary smoke test failed: empty version output")
	}
	return nil
}

func minimalSmokeTestEnv() []string {
	var env []string
	for _, key := range []string{"PATH", "SYSTEMROOT", "WINDIR"} {
		if v := os.Getenv(key); v != "" {
			env = append(env, key+"="+v)
		}
	}
	return env
}

type limitedBuffer struct {
	buf bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	origLen := len(p)
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			p = p[:rem]
		}
		_, _ = l.buf.Write(p)
	}
	return origLen, nil
}

func (l *limitedBuffer) String() string {
	return l.buf.String()
}

func hashAndCopyToTempFile(r io.Reader, dir, pattern string, maxBytes int64) (string, string, int64, error) {
	if r == nil {
		return "", "", 0, errors.New("archive reader is required")
	}
	if maxBytes <= 0 {
		maxBytes = MaxUpdateArchiveSize
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return "", "", 0, err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h384 := sha512.New384()
	n, err := io.Copy(io.MultiWriter(tmp, h384), io.LimitReader(r, maxBytes+1))
	closeErr := tmp.Close()
	if err != nil {
		return "", "", 0, err
	}
	if closeErr != nil {
		return "", "", 0, closeErr
	}
	if n == 0 {
		return "", "", 0, errors.New("relayed archive is empty")
	}
	if n > maxBytes {
		return "", "", 0, fmt.Errorf("relayed archive exceeds %d MiB limit", maxBytes>>20)
	}
	cleanup = false
	return tmpPath, hex.EncodeToString(h384.Sum(nil)), n, nil
}
