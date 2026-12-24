package tlsutil

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"strings"
)

// TrustPageCSP is the strict Content-Security-Policy applied to /trust onboarding HTML.
const TrustPageCSP = "default-src 'none'; style-src 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'"

// RenderTrustOnboardingHTML renders the mobile-friendly Root CA onboarding page served
// on both plain-HTTP (:8080/trust) and HTTPS (:8443/trust) listeners.
func RenderTrustOnboardingHTML(nodeName, httpsURL string, info *CertInfo) string {
	cleanName := strings.TrimSpace(nodeName)
	if cleanName == "" {
		cleanName = "Go-Share"
	}
	if strings.TrimSpace(httpsURL) == "" {
		httpsURL = "/"
	}

	sha256FP := "auto-managed"
	shortFP := ""
	sha384FP := ""
	if info != nil {
		if info.CAFingerprintSHA256 != "" {
			sha256FP = info.CAFingerprintSHA256
			shortFP = FormatShortFingerprint(info.CAFingerprintSHA256)
		}
		sha384FP = info.CAFingerprintSHA384
	}
	escName := html.EscapeString(cleanName)
	escHTTPS := html.EscapeString(httpsURL)
	escSHA256 := html.EscapeString(sha256FP)
	escShortFP := html.EscapeString(shortFP)
	escSHA384 := html.EscapeString(sha384FP)

	var verifyRow string
	if escShortFP != "" {
		verifyRow = fmt.Sprintf(`<div class="row"><span>Verify (OS)</span><code><strong>%s</strong></code></div>`, escShortFP)
	}
	var sha384Row string
	if escSHA384 != "" {
		sha384Row = fmt.Sprintf(`<div class="row"><span>CA SHA-384</span><code>%s…%s</code></div>`, escSHA384[:min(16, len(escSHA384))], escSHA384[max(0, len(escSHA384)-12):])
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<title>Trust %s — Go-Share HTTPS</title>
<style>
  :root{color-scheme:light dark;--bg:#fcfcfc;--fg:#09090b;--card:#fff;--muted:#71717a;--bd:#e4e4e7;--btn-bg:#09090b;--btn-fg:#fafafa;--soft:#f4f4f5}
  @media(prefers-color-scheme:dark){:root{--bg:#09090b;--fg:#fafafa;--card:#101012;--muted:#a1a1aa;--bd:#27272a;--btn-bg:#fafafa;--btn-fg:#09090b;--soft:#18181b}}
  *{box-sizing:border-box}
  body{margin:0;min-height:100svh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:14px/1.55 system-ui,-apple-system,sans-serif;padding:24px}
  .wrap{width:100%%;max-width:460px}
  .brand{display:flex;align-items:center;gap:10px;font-weight:600;font-size:15px;margin-bottom:20px;letter-spacing:-.02em}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:14px;padding:24px}
  h1{margin:0 0 6px;font-size:20px;letter-spacing:-.03em}
  p{margin:0 0 16px;color:var(--muted);font-size:13px}
  .btn{display:flex;align-items:center;justify-content:center;width:100%%;padding:11px 16px;border-radius:8px;text-decoration:none;font-weight:500;font-size:14px;margin-bottom:10px;text-align:center}
  .primary{background:var(--btn-bg);color:var(--btn-fg)}
  .secondary{background:var(--soft);color:var(--fg);border:1px solid var(--bd)}
  .outline{border:1px solid var(--bd);color:var(--fg);background:transparent}
  .meta{border-top:1px solid var(--bd);border-bottom:1px solid var(--bd);margin:18px 0;padding:10px 0;font-size:12px}
  .row{display:flex;justify-content:space-between;gap:12px;padding:4px 0}
  .row span{color:var(--muted);flex-shrink:0}
  code{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11px;word-break:break-all}
  ol{margin:12px 0 0;padding-left:18px;color:var(--muted);font-size:12px}
  li{margin:7px 0}
  strong{color:var(--fg)}
</style>
</head>
<body>
<div class="wrap">
  <div class="brand">
    <svg width="24" height="24" viewBox="0 0 32 32" fill="none"><rect width="32" height="32" rx="8" fill="currentColor"/><path d="M11.5 11.5H20.5V20.5" stroke="var(--bg)" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M20.5 11.5L11.5 20.5" stroke="var(--bg)" stroke-width="2.5" stroke-linecap="round"/><circle cx="11.5" cy="20.5" r="2" fill="var(--bg)"/></svg>
    <span>Go-Share</span>
  </div>
  <div class="card">
    <h1>Trust %s on HTTPS</h1>
    <p>Install this node's local Root CA once for padlock-trusted Hybrid Post-Quantum TLS 1.3 (and camera QR / clipboard APIs on mobile).</p>
    <a class="btn primary" href="/ca.crt">1a. Download Root CA — Android / Desktop (.crt)</a>
    <a class="btn secondary" href="/ca.mobileconfig">1b. Install Profile — iPhone / iPad (.mobileconfig)</a>
    <a class="btn outline" href="%s">2. Open HTTPS Portal &rarr;</a>
    <div class="meta">
      %s
      <div class="row"><span>CA SHA-256</span><code>%s</code></div>
      %s
    </div>
    <ol>
      <li><strong>Verify on shared Wi-Fi:</strong> Match the <em>Verify (OS)</em> prefix &amp; suffix above against the <strong>OS-computed SHA-256</strong> shown in iOS Settings &rarr; Profile &rarr; More Details or Android's cert prompt (and against <code>go-share qr</code> on your trusted computer).</li>
      <li><strong>iPhone / iPad (Safari):</strong> Tap <em>Install Profile (.mobileconfig)</em> &rarr; Allow &rarr; Settings &rarr; Profile Downloaded &rarr; Install &rarr; General &rarr; About &rarr; Certificate Trust Settings &rarr; enable full trust.</li>
      <li><strong>Android:</strong> Tap <em>Download Root CA (.crt)</em> &rarr; Settings &rarr; Security &rarr; Encryption &amp; credentials &rarr; Install a certificate &rarr; CA certificate.</li>
      <li><strong>Windows / Linux / macOS:</strong> Run <code>go-share trust-ca</code> in a terminal.</li>
    </ol>
  </div>
</div>
</body>
</html>`, escName, escName, escHTTPS, verifyRow, escSHA256, sha384Row)
}

// BuildMobileConfig wraps a PEM-encoded local Root CA into a signed-safe Apple Configuration
// Profile (.mobileconfig) for frictionless iOS/iPadOS/macOS trust installation.
func BuildMobileConfig(nodeName string, caCertPEM []byte, info *CertInfo) ([]byte, error) {
	if len(caCertPEM) == 0 {
		return nil, errors.New("CA certificate PEM is empty")
	}
	block, _ := pem.Decode(caCertPEM)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("invalid CA certificate PEM block")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse CA certificate: %w", err)
	}
	if !IsSelfSignedCA(cert) {
		return nil, errors.New("certificate must be a self-signed Root CA certificate")
	}

	cleanName := strings.TrimSpace(nodeName)
	if cleanName == "" {
		cleanName = "Go-Share"
	}

	sum := sha256.Sum256(cert.Raw)
	fpHex := hex.EncodeToString(sum[:])
	profileUUID := deterministicUUID(fpHex, "profile")
	certUUID := deterministicUUID(fpHex, "root-ca")

	derB64 := wrapBase64(base64.StdEncoding.EncodeToString(cert.Raw), 64)

	escName, err := xmlEscapeString(cleanName)
	if err != nil {
		return nil, err
	}
	escShortFP := fpHex[:16]

	xmlDoc := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>go-share-ca.cer</string>
      <key>PayloadContent</key>
      <data>
%s
      </data>
      <key>PayloadDescription</key>
      <string>Local Hybrid PQC TLS Root CA for %s (SHA-256: %s...)</string>
      <key>PayloadDisplayName</key>
      <string>Go-Share Root CA (%s)</string>
      <key>PayloadIdentifier</key>
      <string>local.goshare.ca.%s.cert</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>%s</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the local Go-Share LAN Root CA for %s so HTTPS works without browser warnings.</string>
  <key>PayloadDisplayName</key>
  <string>Go-Share LAN HTTPS (%s)</string>
  <key>PayloadIdentifier</key>
  <string>local.goshare.ca.%s</string>
  <key>PayloadOrganization</key>
  <string>Go-Share Local LAN</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>%s</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
`, derB64, escName, escShortFP, escName, escShortFP, certUUID, escName, escName, escShortFP, profileUUID)

	return []byte(xmlDoc), nil
}

// WriteTrustOnboardingResponse writes the /trust onboarding HTML with strict security headers.
func WriteTrustOnboardingResponse(w http.ResponseWriter, nodeName, httpsURL string, info *CertInfo) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", TrustPageCSP)
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, RenderTrustOnboardingHTML(nodeName, httpsURL, info))
}

// WriteCACertResponse serves the PEM Root CA certificate download with safe headers.
func WriteCACertResponse(w http.ResponseWriter, caCertPEM []byte) {
	if len(caCertPEM) == 0 {
		http.Error(w, "Local Root CA is only available in TLS_MODE=auto", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-x509-ca-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="go-share-ca.crt"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(caCertPEM)
}

// WriteCADERResponse serves the DER-encoded Root CA certificate download for Android/Windows onboarding.
func WriteCADERResponse(w http.ResponseWriter, caCertPEM []byte) {
	if len(caCertPEM) == 0 {
		http.Error(w, "Local Root CA is only available in TLS_MODE=auto", http.StatusNotFound)
		return
	}
	block, _ := pem.Decode(caCertPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Bytes) == 0 {
		http.Error(w, "Local Root CA certificate is invalid", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/pkix-cert")
	w.Header().Set("Content-Disposition", `attachment; filename="go-share-ca.cer"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(block.Bytes)
}

// WriteMobileConfigResponse serves the iOS/iPadOS .mobileconfig profile for the Root CA.
func WriteMobileConfigResponse(w http.ResponseWriter, nodeName string, caCertPEM []byte, info *CertInfo) {
	payload, err := BuildMobileConfig(nodeName, caCertPEM, info)
	if err != nil {
		http.Error(w, "Local Root CA profile is only available in TLS_MODE=auto", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/x-apple-aspen-config")
	w.Header().Set("Content-Disposition", `attachment; filename="go-share-ca.mobileconfig"`)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func xmlEscapeString(s string) (string, error) {
	var buf bytes.Buffer
	if err := xml.EscapeText(&buf, []byte(s)); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func deterministicUUID(seed, purpose string) string {
	sum := sha256.Sum256([]byte(seed + ":" + purpose))
	// Format as RFC 4122 v5-like uppercase UUID for Apple plist compatibility.
	sum[6] = (sum[6] & 0x0f) | 0x50
	sum[8] = (sum[8] & 0x3f) | 0x80
	return strings.ToUpper(fmt.Sprintf("%x-%x-%x-%x-%x",
		sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16]))
}

func wrapBase64(b64 string, lineLen int) string {
	var sb strings.Builder
	for i := 0; i < len(b64); i += lineLen {
		end := i + lineLen
		if end > len(b64) {
			end = len(b64)
		}
		if i > 0 {
			sb.WriteByte('\n')
		}
		sb.WriteString("        ")
		sb.WriteString(b64[i:end])
	}
	return sb.String()
}
