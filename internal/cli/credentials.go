package cli

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

const (
	// EnvCredentialsFile overrides the default credentials.json location.
	EnvCredentialsFile = "GOSHARE_CREDENTIALS_FILE"

	credentialsStoreVersion = 1
)

// CredentialEntry stores a persisted CLI authentication session for one Go-Share server.
type CredentialEntry struct {
	ServerURL    string    `json:"server_url"`
	Email        string    `json:"email"`
	AccessToken  string    `json:"access_token"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
	CAPath       string    `json:"ca_path,omitempty"`
}

// ValidateCAPath resolves raw to a clean absolute path and verifies it points to an
// existing regular file. Empty input returns "", nil.
func ValidateCAPath(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	abs, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("resolve CA path %q: %w", raw, err)
	}
	clean := filepath.Clean(abs)
	info, err := os.Stat(clean)
	if err != nil {
		return "", fmt.Errorf("stat CA path %q: %w", clean, err)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("CA path %q must be a regular file", clean)
	}
	return clean, nil
}

// IsValid reports whether the entry carries a non-empty access token that has not expired
// within the requested leeway window.
func (e CredentialEntry) IsValid(now time.Time, leeway time.Duration) bool {
	if strings.TrimSpace(e.AccessToken) == "" {
		return false
	}
	if e.ExpiresAt.IsZero() {
		return true
	}
	return now.Add(leeway).Before(e.ExpiresAt)
}

// CredentialStore persists per-server CLI credentials keyed by normalized base URL.
type CredentialStore struct {
	path    string
	Version int                        `json:"version"`
	Servers map[string]CredentialEntry `json:"servers"`
}

// CredentialsPath resolves the path to credentials.json, honoring GOSHARE_CREDENTIALS_FILE first
// and otherwise placing it in <os.UserConfigDir()>/go-share/credentials.json.
func CredentialsPath() (string, error) {
	if override := strings.TrimSpace(os.Getenv(EnvCredentialsFile)); override != "" {
		return filepath.Clean(override), nil
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("resolve user config dir: %w", err)
	}
	return filepath.Join(cfgDir, "go-share", "credentials.json"), nil
}

// NormalizeServerURL canonicalizes a server base URL for credential map keying:
// lowercase scheme and host, strip default ports (:80 for http, :443 for https),
// strip trailing slashes, and drop query/fragment components.
func NormalizeServerURL(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("server URL is required")
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("parse server URL %q: %w", raw, err)
	}
	scheme := strings.ToLower(strings.TrimSpace(u.Scheme))
	if scheme != "http" && scheme != "https" {
		return "", fmt.Errorf("server URL %q must use http:// or https://", raw)
	}
	host := strings.ToLower(strings.TrimSpace(u.Hostname()))
	if host == "" {
		return "", fmt.Errorf("server URL %q is missing a host", raw)
	}
	port := strings.TrimSpace(u.Port())
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}

	var hostPort string
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		hostPort = "[" + host + "]"
	} else {
		hostPort = host
	}

	cleanPath := strings.TrimRight(u.Path, "/")
	return scheme + "://" + hostPort + cleanPath, nil
}

// LoadStore loads the default CLI credential store (creating an empty in-memory store if the file
// does not yet exist).
func LoadStore() (*CredentialStore, error) {
	p, err := CredentialsPath()
	if err != nil {
		return nil, err
	}
	return LoadStoreFrom(p)
}

// LoadStoreFrom loads a credential store from an explicit file path.
func LoadStoreFrom(path string) (*CredentialStore, error) {
	cleanPath := filepath.Clean(strings.TrimSpace(path))
	if cleanPath == "" || cleanPath == "." {
		return nil, errors.New("credentials path is required")
	}
	store := &CredentialStore{
		path:    cleanPath,
		Version: credentialsStoreVersion,
		Servers: make(map[string]CredentialEntry),
	}

	data, err := os.ReadFile(cleanPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return store, nil
		}
		return nil, fmt.Errorf("read credentials file %s: %w", cleanPath, err)
	}
	if len(strings.TrimSpace(string(data))) == 0 {
		return store, nil
	}

	var disk struct {
		Version int                        `json:"version"`
		Servers map[string]CredentialEntry `json:"servers"`
	}
	if err := json.Unmarshal(data, &disk); err != nil {
		return nil, fmt.Errorf("parse credentials file %s: %w", cleanPath, err)
	}
	if disk.Version > 0 {
		store.Version = disk.Version
	}
	for k, entry := range disk.Servers {
		key := k
		if norm, err := NormalizeServerURL(k); err == nil {
			key = norm
		} else if norm, err := NormalizeServerURL(entry.ServerURL); err == nil {
			key = norm
		}
		if entry.ServerURL == "" {
			entry.ServerURL = key
		} else if norm, err := NormalizeServerURL(entry.ServerURL); err == nil {
			entry.ServerURL = norm
		}
		if strings.TrimSpace(entry.CAPath) != "" {
			if validCA, caErr := ValidateCAPath(entry.CAPath); caErr == nil {
				entry.CAPath = validCA
			} else {
				entry.CAPath = ""
			}
		} else {
			entry.CAPath = ""
		}
		store.Servers[key] = entry
	}
	return store, nil
}

// Path returns the filesystem path backing this credential store.
func (s *CredentialStore) Path() string {
	if s == nil {
		return ""
	}
	return s.path
}

// Get retrieves the saved credential entry for serverURL (normalized before lookup).
func (s *CredentialStore) Get(serverURL string) (CredentialEntry, bool) {
	if s == nil || len(s.Servers) == 0 {
		return CredentialEntry{}, false
	}
	norm, err := NormalizeServerURL(serverURL)
	if err != nil {
		entry, ok := s.Servers[strings.TrimSpace(serverURL)]
		return entry, ok
	}
	entry, ok := s.Servers[norm]
	return entry, ok
}

// Set validates and normalizes entry.ServerURL and stores the entry in memory.
// Call Save() to flush changes atomically to disk.
func (s *CredentialStore) Set(entry CredentialEntry) error {
	if s == nil {
		return errors.New("credential store is nil")
	}
	norm, err := NormalizeServerURL(entry.ServerURL)
	if err != nil {
		return err
	}
	if s.Servers == nil {
		s.Servers = make(map[string]CredentialEntry)
	}
	entry.ServerURL = norm
	entry.Email = strings.TrimSpace(entry.Email)
	entry.AccessToken = strings.TrimSpace(entry.AccessToken)
	entry.RefreshToken = strings.TrimSpace(entry.RefreshToken)
	if strings.TrimSpace(entry.CAPath) != "" {
		validCA, caErr := ValidateCAPath(entry.CAPath)
		if caErr != nil {
			return caErr
		}
		entry.CAPath = validCA
	} else {
		entry.CAPath = ""
	}
	if !entry.ExpiresAt.IsZero() {
		entry.ExpiresAt = entry.ExpiresAt.UTC()
	}
	s.Servers[norm] = entry
	return nil
}

// Delete removes the entry for serverURL from memory. Returns true if an entry was removed.
// Call Save() to flush changes atomically to disk.
func (s *CredentialStore) Delete(serverURL string) bool {
	if s == nil || len(s.Servers) == 0 {
		return false
	}
	key := strings.TrimSpace(serverURL)
	if norm, err := NormalizeServerURL(serverURL); err == nil {
		key = norm
	}
	if _, ok := s.Servers[key]; !ok {
		return false
	}
	delete(s.Servers, key)
	return true
}

// DeleteAll clears all saved server entries in memory and returns the number removed.
func (s *CredentialStore) DeleteAll() int {
	if s == nil {
		return 0
	}
	n := len(s.Servers)
	s.Servers = make(map[string]CredentialEntry)
	return n
}

// List returns all saved credential entries sorted by ServerURL.
func (s *CredentialStore) List() []CredentialEntry {
	if s == nil || len(s.Servers) == 0 {
		return nil
	}
	keys := make([]string, 0, len(s.Servers))
	for k := range s.Servers {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([]CredentialEntry, 0, len(keys))
	for _, k := range keys {
		out = append(out, s.Servers[k])
	}
	return out
}

// Save atomically writes the credential store to disk with 0700 parent directory (for go-share dir)
// and strict 0600 file permissions.
func (s *CredentialStore) Save() error {
	if s == nil || s.path == "" {
		return errors.New("credential store has no backing path")
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create credentials directory %s: %w", dir, err)
	}
	if runtime.GOOS != "windows" && filepath.Base(dir) == "go-share" && filepath.Clean(dir) != filepath.Clean(os.TempDir()) {
		_ = os.Chmod(dir, 0o700)
	}

	if s.Version <= 0 {
		s.Version = credentialsStoreVersion
	}
	if s.Servers == nil {
		s.Servers = make(map[string]CredentialEntry)
	}

	raw, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode credentials: %w", err)
	}
	raw = append(raw, '\n')

	tmp, err := os.CreateTemp(dir, ".credentials-*.tmp")
	if err != nil {
		return fmt.Errorf("create temporary credentials file: %w", err)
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
			return fmt.Errorf("chmod temporary credentials file: %w", err)
		}
	}
	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temporary credentials file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temporary credentials file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temporary credentials file: %w", err)
	}

	if err := os.Rename(tmpName, s.path); err != nil {
		return fmt.Errorf("replace credentials file %s: %w", s.path, err)
	}
	keepTmp = true

	if runtime.GOOS != "windows" {
		if err := os.Chmod(s.path, 0o600); err != nil {
			return fmt.Errorf("chmod credentials file %s: %w", s.path, err)
		}
	}
	return nil
}

// Get is a convenience helper that loads the default store and returns the entry for serverURL.
func Get(serverURL string) (CredentialEntry, bool, error) {
	store, err := LoadStore()
	if err != nil {
		return CredentialEntry{}, false, err
	}
	entry, ok := store.Get(serverURL)
	return entry, ok, nil
}

// Set is a convenience helper that loads the default store, updates entry, and saves atomically.
func Set(entry CredentialEntry) error {
	store, err := LoadStore()
	if err != nil {
		return err
	}
	if err := store.Set(entry); err != nil {
		return err
	}
	return store.Save()
}

// Delete is a convenience helper that loads the default store, deletes serverURL, and saves if changed.
func Delete(serverURL string) (bool, error) {
	store, err := LoadStore()
	if err != nil {
		return false, err
	}
	if !store.Delete(serverURL) {
		return false, nil
	}
	if err := store.Save(); err != nil {
		return false, err
	}
	return true, nil
}

// DeleteAll clears all entries in the default credential store and saves.
func DeleteAll() (int, error) {
	store, err := LoadStore()
	if err != nil {
		return 0, err
	}
	n := store.DeleteAll()
	if err := store.Save(); err != nil {
		return 0, err
	}
	return n, nil
}
