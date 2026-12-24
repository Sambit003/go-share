package localsend

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"go-share/internal/domain"
)

// SendFile streams a single file to a discovered pure-LAN LocalSend v2.x peer over HTTPS
// using prepare-upload -> upload. The peer's leaf TLS certificate SHA-256 fingerprint is
// strictly required and verified (safe pinning).
func SendFile(ctx context.Context, peer DiscoveredPeer, fileMeta FileMetadata, reader io.Reader, pin string) error {
	self := Announcement{
		Alias:       "Go-Share",
		Version:     ProtocolVersion,
		DeviceModel: DefaultDeviceModel,
		DeviceType:  DefaultDeviceType,
		Port:        DefaultPort,
		Protocol:    "https",
		Download:    false,
	}
	return SendFileWithInfo(ctx, self, peer, fileMeta, reader, pin)
}

// SendFileWithInfo streams a single file to a discovered pure-LAN LocalSend v2.x peer
// advertising selfInfo as the sender metadata.
func SendFileWithInfo(ctx context.Context, selfInfo Announcement, peer DiscoveredPeer, fileMeta FileMetadata, reader io.Reader, pin string) error {
	if reader == nil {
		return errors.New("file content reader is required")
	}

	// Strict pure-LAN enforcement: never dial CGNAT or public IPs via LocalSend client.
	peerAddr, ok := parseDirectPeerAddr(peer.IP)
	if !ok || !IsPureLANAddr(peerAddr) {
		return ErrNonLANPeer
	}
	if peer.Port <= 0 || peer.Port > 65535 {
		return fmt.Errorf("invalid LocalSend peer port %d", peer.Port)
	}

	proto := strings.ToLower(strings.TrimSpace(peer.Protocol))
	if proto == "" {
		proto = "https"
	}
	if proto != "https" {
		return fmt.Errorf("unsupported LocalSend peer protocol %q (only https is permitted)", peer.Protocol)
	}

	expectedFP := NormalizeFingerprint(peer.Fingerprint)
	if !isValidSHA256Hex(expectedFP) {
		return fmt.Errorf("%w: peer fingerprint must be a valid 64-char SHA-256 hex digest", ErrFingerprintMismatch)
	}

	cleanName := SanitizeFileName(fileMeta.FileName)
	if cleanName == "" {
		return errors.New("valid filename is required")
	}
	fileID := strings.TrimSpace(fileMeta.ID)
	if fileID == "" {
		var err error
		fileID, err = domain.NewUUID()
		if err != nil {
			return err
		}
	}
	fileType := strings.TrimSpace(fileMeta.FileType)
	if fileType == "" {
		fileType = "application/octet-stream"
	}
	fileMeta.ID = fileID
	fileMeta.FileName = cleanName
	fileMeta.FileType = fileType

	baseURL := fmt.Sprintf("https://%s", net.JoinHostPort(peerAddr.String(), fmt.Sprintf("%d", peer.Port)))
	client := newPeerHTTPClient(proto, expectedFP)
	defer client.CloseIdleConnections()

	// Step 1: POST /api/localsend/v2/prepare-upload
	prepareURL := baseURL + "/api/localsend/v2/prepare-upload"
	if trimmedPIN := strings.TrimSpace(pin); trimmedPIN != "" {
		prepareURL += "?pin=" + url.QueryEscape(trimmedPIN)
	}
	prepPayload := PrepareUploadRequest{
		Info: selfInfo,
		Files: map[string]FileMetadata{
			fileID: fileMeta,
		},
	}
	prepBytes, err := json.Marshal(prepPayload)
	if err != nil {
		return fmt.Errorf("marshal prepare-upload: %w", err)
	}

	prepReq, err := http.NewRequestWithContext(ctx, http.MethodPost, prepareURL, bytes.NewReader(prepBytes))
	if err != nil {
		return err
	}
	prepReq.Header.Set("Content-Type", "application/json")

	prepResp, err := client.Do(prepReq)
	if err != nil {
		return fmt.Errorf("localsend prepare-upload request: %w", err)
	}
	prepBody, _ := io.ReadAll(io.LimitReader(prepResp.Body, 64<<10))
	_ = prepResp.Body.Close()

	switch prepResp.StatusCode {
	case http.StatusOK:
		// proceed to upload
	case http.StatusNoContent:
		// LocalSend v2.1: 204 indicates finished with no upload required.
		return nil
	case http.StatusUnauthorized:
		return ErrPINRequired
	case http.StatusForbidden:
		return ErrPeerDeclined
	default:
		return fmt.Errorf("localsend prepare-upload returned HTTP %d: %s", prepResp.StatusCode, strings.TrimSpace(string(prepBody)))
	}

	var prepared PrepareUploadResponse
	if err := json.Unmarshal(prepBody, &prepared); err != nil {
		return fmt.Errorf("decode prepare-upload response: %w", err)
	}
	if strings.TrimSpace(prepared.SessionID) == "" {
		return errors.New("localsend peer returned empty sessionId")
	}
	uploadToken, ok := prepared.Files[fileID]
	if !ok || strings.TrimSpace(uploadToken) == "" {
		return errors.New("localsend peer did not issue an upload token for the requested file")
	}

	// Step 2: POST /api/localsend/v2/upload?sessionId=...&fileId=...&token=...
	uploadQuery := url.Values{}
	uploadQuery.Set("sessionId", prepared.SessionID)
	uploadQuery.Set("fileId", fileID)
	uploadQuery.Set("token", uploadToken)
	uploadURL := baseURL + "/api/localsend/v2/upload?" + uploadQuery.Encode()

	uploadReq, err := http.NewRequestWithContext(ctx, http.MethodPost, uploadURL, reader)
	if err != nil {
		return err
	}
	uploadReq.Header.Set("Content-Type", "application/octet-stream")
	if fileMeta.Size >= 0 {
		uploadReq.ContentLength = fileMeta.Size
	}

	uploadResp, err := client.Do(uploadReq)
	if err != nil {
		return fmt.Errorf("localsend upload request: %w", err)
	}
	uploadBody, _ := io.ReadAll(io.LimitReader(uploadResp.Body, 16<<10))
	_ = uploadResp.Body.Close()

	switch uploadResp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return ErrPINRequired
	case http.StatusForbidden:
		return ErrPeerDeclined
	default:
		return fmt.Errorf("localsend upload returned HTTP %d: %s", uploadResp.StatusCode, strings.TrimSpace(string(uploadBody)))
	}
}

func newPeerHTTPClient(protocol, expectedFingerprint string) *http.Client {
	expectedNorm := NormalizeFingerprint(expectedFingerprint)
	tr := &http.Transport{
		Proxy: nil, // Never route pure-LAN LocalSend requests through an external HTTP proxy.
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 65 * time.Second, // Accommodates 60s peer approval prompt on prepare-upload.
		ExpectContinueTimeout: 1 * time.Second,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			// LocalSend peers use self-signed certificates verified strictly by SHA-256 fingerprint pinning below.
			InsecureSkipVerify: true, //nolint:gosec
			VerifyPeerCertificate: func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("localsend peer presented no TLS certificate")
				}
				if !isValidSHA256Hex(expectedNorm) {
					return fmt.Errorf("%w: invalid or missing expected TLS certificate fingerprint", ErrFingerprintMismatch)
				}
				sum := sha256.Sum256(rawCerts[0])
				got := hex.EncodeToString(sum[:])
				if !constantTimeSecretEqual(got, expectedNorm) {
					return fmt.Errorf("%w: expected %s, got %s", ErrFingerprintMismatch, expectedNorm, got)
				}
				return nil
			},
		},
	}
	return &http.Client{
		Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			// Refuse redirects to prevent SSRF away from the verified LAN peer.
			return http.ErrUseLastResponse
		},
	}
}
