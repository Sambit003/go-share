package storage

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"go-share/internal/domain"
)

// S3Config configures the pure-Go S3-compatible storage backend (AWS S3, MinIO, R2, etc.).
type S3Config struct {
	Endpoint     string
	Region       string
	Bucket       string
	AccessKey    string
	SecretKey    string
	UsePathStyle bool
	HTTPClient   *http.Client
}

// S3Storage implements Backend over HTTP using AWS Signature Version 4.
type S3Storage struct {
	cfg    S3Config
	base   *url.URL
	client *http.Client
	now    func() time.Time
}

// NewS3Storage validates S3Config and constructs an S3Storage backend.
func NewS3Storage(cfg S3Config) (*S3Storage, error) {
	if cfg.Endpoint == "" || cfg.Bucket == "" || cfg.AccessKey == "" || cfg.SecretKey == "" {
		return nil, errors.New("s3 endpoint, bucket, access key, and secret key are required")
	}
	if cfg.Region == "" {
		cfg.Region = "us-east-1"
	}
	parsed, err := url.Parse(strings.TrimRight(cfg.Endpoint, "/"))
	if err != nil || parsed.Scheme == "" || parsed.Host == "" {
		return nil, fmt.Errorf("invalid s3 endpoint %q", cfg.Endpoint)
	}
	client := cfg.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	return &S3Storage{
		cfg:    cfg,
		base:   parsed,
		client: client,
		now:    time.Now,
	}, nil
}

// Put spools the stream to a temporary file to calculate exact Content-Length and SHA-256
// payload hash without buffering large files in memory, then executes a SigV4-signed PUT.
func (s *S3Storage) Put(ctx context.Context, key string, r io.Reader) (int64, error) {
	tmp, err := os.CreateTemp("", "goshare-s3-*.tmp")
	if err != nil {
		return 0, fmt.Errorf("s3 spool temp file: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() {
		_ = tmp.Close()
		_ = os.Remove(tmpPath)
	}()

	hasher := sha256.New()
	written, err := copyWithContext(ctx, io.MultiWriter(tmp, hasher), r)
	if err != nil {
		return written, fmt.Errorf("s3 spool read: %w", err)
	}
	if _, err := tmp.Seek(0, io.SeekStart); err != nil {
		return written, fmt.Errorf("s3 spool seek: %w", err)
	}
	payloadHash := hex.EncodeToString(hasher.Sum(nil))

	reqURL, host, canonicalURI := s.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, reqURL, tmp)
	if err != nil {
		return written, err
	}
	req.Host = host
	req.ContentLength = written
	req.Header.Set("Content-Type", "application/octet-stream")

	s.signRequest(req, host, canonicalURI, "", payloadHash)

	resp, err := s.client.Do(req)
	if err != nil {
		return written, fmt.Errorf("s3 put request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return written, fmt.Errorf("s3 put failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return written, nil
}

// Get streams an object from S3.
func (s *S3Storage) Get(ctx context.Context, key string) (io.ReadCloser, error) {
	reqURL, host, canonicalURI := s.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, err
	}
	req.Host = host
	s.signRequest(req, host, canonicalURI, "", emptySHA256)

	resp, err := s.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("s3 get request: %w", err)
	}
	if resp.StatusCode == http.StatusNotFound {
		_ = resp.Body.Close()
		return nil, domain.ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		return nil, fmt.Errorf("s3 get failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return resp.Body, nil
}

// Delete removes an object from S3.
func (s *S3Storage) Delete(ctx context.Context, key string) error {
	reqURL, host, canonicalURI := s.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, reqURL, nil)
	if err != nil {
		return err
	}
	req.Host = host
	s.signRequest(req, host, canonicalURI, "", emptySHA256)

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 delete request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return fmt.Errorf("s3 delete failed (%d): %s", resp.StatusCode, strings.TrimSpace(string(body)))
}

// Stat issues a HEAD request for object metadata.
func (s *S3Storage) Stat(ctx context.Context, key string) (ObjectInfo, error) {
	reqURL, host, canonicalURI := s.objectURL(key)
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, reqURL, nil)
	if err != nil {
		return ObjectInfo{}, err
	}
	req.Host = host
	s.signRequest(req, host, canonicalURI, "", emptySHA256)

	resp, err := s.client.Do(req)
	if err != nil {
		return ObjectInfo{}, fmt.Errorf("s3 head request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return ObjectInfo{}, domain.ErrNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return ObjectInfo{}, fmt.Errorf("s3 head failed (%d)", resp.StatusCode)
	}
	size, _ := strconv.ParseInt(resp.Header.Get("Content-Length"), 10, 64)
	lastMod, _ := http.ParseTime(resp.Header.Get("Last-Modified"))
	return ObjectInfo{
		Key:          key,
		Size:         size,
		LastModified: lastMod.UTC(),
	}, nil
}

// Ping checks bucket reachability via HEAD /{bucket}.
func (s *S3Storage) Ping(ctx context.Context) error {
	reqURL, host, canonicalURI := s.bucketURL()
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, reqURL, nil)
	if err != nil {
		return err
	}
	req.Host = host
	s.signRequest(req, host, canonicalURI, "", emptySHA256)

	resp, err := s.client.Do(req)
	if err != nil {
		return fmt.Errorf("s3 ping: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return nil
	}
	return fmt.Errorf("s3 bucket check failed with status %d", resp.StatusCode)
}

const emptySHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

func (s *S3Storage) bucketURL() (fullURL, host, canonicalURI string) {
	if s.cfg.UsePathStyle {
		host = s.base.Host
		canonicalURI = "/" + awsURIEncode(s.cfg.Bucket, false)
		return s.base.Scheme + "://" + host + canonicalURI, host, canonicalURI
	}
	host = s.cfg.Bucket + "." + s.base.Host
	canonicalURI = "/"
	return s.base.Scheme + "://" + host + canonicalURI, host, canonicalURI
}

func (s *S3Storage) objectURL(key string) (fullURL, host, canonicalURI string) {
	cleanKey := strings.TrimLeft(key, "/")
	encodedKey := awsURIEncode(cleanKey, true)
	if s.cfg.UsePathStyle {
		host = s.base.Host
		canonicalURI = "/" + awsURIEncode(s.cfg.Bucket, false) + "/" + encodedKey
		return s.base.Scheme + "://" + host + canonicalURI, host, canonicalURI
	}
	host = s.cfg.Bucket + "." + s.base.Host
	canonicalURI = "/" + encodedKey
	return s.base.Scheme + "://" + host + canonicalURI, host, canonicalURI
}

func (s *S3Storage) signRequest(req *http.Request, host, canonicalURI, canonicalQuery, payloadHash string) {
	now := s.now().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")

	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", payloadHash)

	headersToSign := map[string]string{
		"host":                 strings.ToLower(host),
		"x-amz-content-sha256": payloadHash,
		"x-amz-date":           amzDate,
	}
	keys := make([]string, 0, len(headersToSign))
	for k := range headersToSign {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	var canonicalHeaders strings.Builder
	for _, k := range keys {
		canonicalHeaders.WriteString(k)
		canonicalHeaders.WriteByte(':')
		canonicalHeaders.WriteString(strings.TrimSpace(headersToSign[k]))
		canonicalHeaders.WriteByte('\n')
	}
	signedHeaders := strings.Join(keys, ";")

	canonicalRequest := strings.Join([]string{
		req.Method,
		canonicalURI,
		canonicalQuery,
		canonicalHeaders.String(),
		signedHeaders,
		payloadHash,
	}, "\n")

	crHash := sha256.Sum256([]byte(canonicalRequest))
	credentialScope := fmt.Sprintf("%s/%s/s3/aws4_request", dateStamp, s.cfg.Region)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		credentialScope,
		hex.EncodeToString(crHash[:]),
	}, "\n")

	kDate := hmacSHA256([]byte("AWS4"+s.cfg.SecretKey), dateStamp)
	kRegion := hmacSHA256(kDate, s.cfg.Region)
	kService := hmacSHA256(kRegion, "s3")
	kSigning := hmacSHA256(kService, "aws4_request")
	signature := hex.EncodeToString(hmacSHA256(kSigning, stringToSign))

	authHeader := fmt.Sprintf(
		"AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s",
		s.cfg.AccessKey, credentialScope, signedHeaders, signature,
	)
	req.Header.Set("Authorization", authHeader)
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func awsURIEncode(s string, keepSlash bool) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		c := s[i]
		isUnreserved := (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~'
		if isUnreserved || (keepSlash && c == '/') {
			b.WriteByte(c)
		} else {
			fmt.Fprintf(&b, "%%%02X", c)
		}
	}
	return b.String()
}
