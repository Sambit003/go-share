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
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"go-share/internal/qr"
)

// TrustPlatform identifies the client OS/browser detected from the HTTP User-Agent header
// for tailoring the /trust CA onboarding page.
type TrustPlatform string

const (
	PlatformIOSSafari    TrustPlatform = "ios-safari"
	PlatformIOSNonSafari TrustPlatform = "ios-non-safari"
	PlatformAndroid      TrustPlatform = "android"
	PlatformMacOS        TrustPlatform = "macos"
	PlatformWindows      TrustPlatform = "windows"
	PlatformLinux        TrustPlatform = "linux"
	PlatformDesktop      TrustPlatform = "desktop"
)

// TrustOnboardingOptions configures the redesigned OS/browser-aware /trust onboarding page.
type TrustOnboardingOptions struct {
	// NodeName is the human-readable display name of this Go-Share node.
	NodeName string

	// HTTPSURL is the target HTTPS portal base URL (e.g. "https://192.168.1.50:8443/" or "/").
	HTTPSURL string

	// MDNSURL is an optional advertised mDNS HTTPS origin (e.g. "https://goshare-studio.local:8443").
	// Strictly validated to https://<safe-hostname>.local(:<port>)?; invalid or non-.local values are ignored.
	MDNSURL string

	// TrustURL is an optional plain-HTTP /trust URL encoded as a scannable QR SVG on desktop cards.
	// When empty and HTTPSURL starts with https://, the desktop QR falls back to HTTPSURL.
	TrustURL string

	// QuickDropURL is an optional Quick Drop URL (e.g. "/quick?s=..." or "http://192.168.1.50:8080/quick")
	// rendered as a subtle escape hatch when --quick mode is enabled.
	QuickDropURL string

	// UserAgent is the client User-Agent string (populated automatically from r.UserAgent()
	// by WriteTrustOnboardingResponseWithOptions).
	UserAgent string

	// Next controls post-verification redirect behavior:
	//   - "mobile_login": redirects to "<origin>/?mobile_login=1<window.location.hash>"
	//   - "portal" (or ""): redirects to "<origin>/<window.location.hash>"
	//   - "/safe/relative/path": redirects to "<origin>/safe/relative/path<window.location.hash>"
	Next string

	// CertInfo provides Root CA SHA-256 / SHA-384 fingerprints for out-of-band verification.
	CertInfo *CertInfo
}

// trustOnboardingScript is a strictly static inline script (reading all dynamic values from
// HTML data-* attributes) so its SHA-256 hash in TrustPageCSP is exact and deterministic with
// zero risk of JavaScript injection.
const trustOnboardingScript = `(function(){
var app=document.getElementById("trust-app");
if(!app){return;}
var httpsUrl=app.getAttribute("data-https-url")||"/";
var rawMdns=app.getAttribute("data-mdns-url")||"";
var nextMode=app.getAttribute("data-next")||"";
if(!nextMode&&window.location&&window.location.search){
  try{nextMode=new URLSearchParams(window.location.search).get("next")||"";}catch(_e){}
}
var activeTab=app.getAttribute("data-active-tab")||"macos";
var tabs=app.querySelectorAll("[data-tab]");
var panels=app.querySelectorAll("[data-panel]");
var iosOnly=app.querySelectorAll("[data-ios-only]");
var verifyNum=document.getElementById("verify-step-num");
function verifyStepFor(id){
  if(id==="ios"){return 4;}
  if(id==="android"){return 3;}
  return 2;
}
function setTab(id){
  activeTab=id;
  for(var i=0;i<tabs.length;i++){
    var on=tabs[i].getAttribute("data-tab")===id;
    tabs[i].classList.toggle("active",on);
    tabs[i].setAttribute("aria-selected",on?"true":"false");
  }
  for(var j=0;j<panels.length;j++){
    var show=panels[j].getAttribute("data-panel")===id;
    if(show){panels[j].removeAttribute("hidden");}else{panels[j].setAttribute("hidden","");}
  }
  for(var k=0;k<iosOnly.length;k++){
    if(id==="ios"){iosOnly[k].removeAttribute("hidden");}else{iosOnly[k].setAttribute("hidden","");}
  }
  if(verifyNum){verifyNum.textContent=String(verifyStepFor(id));}
}
for(var t=0;t<tabs.length;t++){
  (function(btn){
    btn.addEventListener("click",function(){setTab(btn.getAttribute("data-tab"));});
  })(tabs[t]);
}
function copyText(text,btn,okLabel){
  var orig=btn.textContent;
  function done(){
    btn.textContent=okLabel;
    setTimeout(function(){btn.textContent=orig;},2200);
  }
  if(navigator.clipboard&&navigator.clipboard.writeText){
    navigator.clipboard.writeText(text).then(done,function(){fallbackCopy(text,done);});
  }else{
    fallbackCopy(text,done);
  }
}
function fallbackCopy(text,cb){
  var ta=document.createElement("textarea");
  ta.value=text;
  ta.setAttribute("readonly","");
  ta.style.position="fixed";
  ta.style.opacity="0";
  document.body.appendChild(ta);
  ta.select();
  try{document.execCommand("copy");cb();}catch(_e){}
  document.body.removeChild(ta);
}
var copyUrlBtns=app.querySelectorAll("[data-copy-current-url]");
for(var u=0;u<copyUrlBtns.length;u++){
  (function(btn){
    btn.addEventListener("click",function(){copyText(window.location.href,btn,"\u2713 Copied \u2014 paste in Safari");});
  })(copyUrlBtns[u]);
}
var copyCmdBtns=app.querySelectorAll("[data-copy-text]");
for(var c=0;c<copyCmdBtns.length;c++){
  (function(btn){
    btn.addEventListener("click",function(){copyText(btn.getAttribute("data-copy-text")||"",btn,"\u2713 Copied");});
  })(copyCmdBtns[c]);
}
var mdnsRe=/^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*\.local(?::[0-9]{1,5})?$/i;
var mdnsOrigin=mdnsRe.test(rawMdns)?rawMdns.replace(/\/+$/,""):"";
function httpsOrigin(){
  if(!httpsUrl||httpsUrl==="/"){return "";}
  return httpsUrl.replace(/\/+$/,"");
}
function safeNextPath(raw){
  if(!raw||raw==="portal"){return "/";}
  if(raw==="mobile_login"){return "/?mobile_login=1";}
  if(raw.charAt(0)==="/"&&raw.charAt(1)!=="/"&&raw.charAt(1)!=="\\"&&raw.indexOf("\\")===-1&&raw.indexOf("#")===-1&&!/[\r\n\t\x00-\x1f]/.test(raw)){
    return raw;
  }
  return "/";
}
function safeHash(){
  var h=(window.location&&window.location.hash)||"";
  return h.charAt(0)==="#"?h:"";
}
function destFor(origin){
  return (origin||"")+safeNextPath(nextMode)+safeHash();
}
function probeOrigin(origin,timeoutMs){
  var target=(origin||"")+"/api/v1/health";
  var sameOrigin=!origin||(window.location&&window.location.origin===origin);
  var opts=sameOrigin?{cache:"no-store"}:{mode:"no-cors",cache:"no-store"};
  var ctrl=typeof AbortController==="function"?new AbortController():null;
  var timer=null;
  if(ctrl){
    opts.signal=ctrl.signal;
    timer=setTimeout(function(){try{ctrl.abort();}catch(_e){}},timeoutMs);
  }
  return fetch(target,opts).then(function(resp){
    if(timer){clearTimeout(timer);}
    if(sameOrigin&&!resp.ok){throw new Error("http_"+resp.status);}
    return origin;
  },function(err){
    if(timer){clearTimeout(timer);}
    throw err;
  });
}
var ipOrigin=httpsOrigin();
var hasMdns=Boolean(mdnsOrigin&&mdnsOrigin!==ipOrigin);
var directLink=document.getElementById("open-direct-link");
if(directLink){
  directLink.setAttribute("href",destFor(ipOrigin));
  if(hasMdns){
    directLink.addEventListener("click",function(ev){
      ev.preventDefault();
      probeOrigin(mdnsOrigin,700).then(function(){
        window.location.assign(destFor(mdnsOrigin));
      },function(){
        window.location.assign(destFor(ipOrigin));
      });
    });
  }
}
var verifyBtn=document.getElementById("verify-btn");
var statusEl=document.getElementById("probe-status");
var probing=false;
function setStatus(kind,msg){
  if(!statusEl){return;}
  statusEl.className="probe-status "+kind;
  statusEl.textContent=msg;
}
function failHint(){
  if(activeTab==="ios"){
    return "Not trusted yet \u2014 on iOS, check Settings \u2192 General \u2192 About \u2192 Certificate Trust Settings (Step 3) and enable Full Trust.";
  }
  if(activeTab==="android"){
    return "Not trusted yet \u2014 search Android Settings for \u2018CA certificate\u2019 and install go-share-ca.cer (Step 2), then tap Verify again.";
  }
  return "Not trusted yet \u2014 run go-share trust-ca in your terminal (restart your browser if needed), then tap Verify again.";
}
function onTrusted(origin,manual){
  setStatus("ok","\u2713 Trusted! Opening Go-Share\u2026");
  var dest=destFor(origin);
  setTimeout(function(){window.location.assign(dest);},manual?420:240);
}
function runProbe(manual){
  if(probing){return;}
  probing=true;
  if(manual){
    if(verifyBtn){verifyBtn.disabled=true;}
    setStatus("pending","Checking HTTPS trust\u2026");
  }
  var p=hasMdns
    ? probeOrigin(mdnsOrigin,700).catch(function(){return probeOrigin(ipOrigin,700);})
    : probeOrigin(ipOrigin,700);
  p.then(function(winner){
    onTrusted(winner,manual);
  }).catch(function(){
    probing=false;
    if(verifyBtn){verifyBtn.disabled=false;}
    if(manual){setStatus("err",failHint());}
  });
}
if(verifyBtn){
  verifyBtn.addEventListener("click",function(){runProbe(true);});
}
if(httpsUrl.indexOf("https://")===0||nextMode!==""){
  runProbe(false);
  document.addEventListener("visibilitychange",function(){
    if(document.visibilityState==="visible"){runProbe(false);}
  });
}
})();`

// TrustProbeScriptSHA256 returns the CSP source hash ("sha256-<base64>") of the inline
// verification & OS-switcher script embedded in the /trust onboarding page.
func TrustProbeScriptSHA256() string {
	sum := sha256.Sum256([]byte(trustOnboardingScript))
	return "sha256-" + base64.StdEncoding.EncodeToString(sum[:])
}

// BuildTrustPageCSP builds the strict Content-Security-Policy applied to /trust onboarding HTML.
// It pins the exact SHA-256 hash of the inline verification probe script (no 'unsafe-inline'
// for scripts) and restricts connect-src strictly to 'self' plus the validated httpsOrigin
// and mdnsOrigin (never wildcards or arbitrary hosts).
func BuildTrustPageCSP(httpsURL, mdnsURL string) string {
	connectSrc := []string{"'self'"}
	seen := map[string]struct{}{"'self'": {}}
	addOrigin := func(origin string) {
		if origin == "" {
			return
		}
		if _, dup := seen[origin]; dup {
			return
		}
		seen[origin] = struct{}{}
		connectSrc = append(connectSrc, origin)
	}
	addOrigin(extractHTTPSOrigin(httpsURL))
	addOrigin(SanitizeMDNSURL(mdnsURL))
	return fmt.Sprintf(
		"default-src 'none'; script-src '%s'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src %s; frame-ancestors 'none'",
		TrustProbeScriptSHA256(),
		strings.Join(connectSrc, " "),
	)
}

// TrustPageCSP is the baseline strict Content-Security-Policy applied to same-origin /trust
// onboarding HTML when no cross-origin HTTPS or mDNS probe targets are configured.
var TrustPageCSP = BuildTrustPageCSP("", "")

// DetectTrustPlatform classifies a client User-Agent into iOS Safari, iOS non-Safari
// (Chrome/Firefox/Edge/in-app WebView), Android, macOS, Windows, Linux, or generic Desktop.
func DetectTrustPlatform(userAgent string) TrustPlatform {
	ua := strings.ToLower(strings.TrimSpace(userAgent))
	if ua == "" {
		return PlatformDesktop
	}

	isIOS := strings.Contains(ua, "iphone") ||
		strings.Contains(ua, "ipad") ||
		strings.Contains(ua, "ipod") ||
		(strings.Contains(ua, "macintosh") && strings.Contains(ua, "mobile/"))
	if isIOS {
		nonSafariTokens := []string{
			"crios", "fxios", "edgios", "opios", "duckduckgo", "brave",
			"gsa/", "fban", "fbav", "instagram", "line/", "micromessenger",
			"whatsapp", "snapchat", "tiktok", "twitter", "linkedinapp",
		}
		for _, tok := range nonSafariTokens {
			if strings.Contains(ua, tok) {
				return PlatformIOSNonSafari
			}
		}
		if !strings.Contains(ua, "safari/") || !strings.Contains(ua, "version/") {
			return PlatformIOSNonSafari
		}
		return PlatformIOSSafari
	}

	if strings.Contains(ua, "android") {
		return PlatformAndroid
	}
	if strings.Contains(ua, "macintosh") || strings.Contains(ua, "mac os x") {
		return PlatformMacOS
	}
	if strings.Contains(ua, "windows") {
		return PlatformWindows
	}
	if strings.Contains(ua, "linux") || strings.Contains(ua, "x11") || strings.Contains(ua, "cros") {
		return PlatformLinux
	}
	return PlatformDesktop
}

func platformTabID(p TrustPlatform) string {
	switch p {
	case PlatformIOSSafari, PlatformIOSNonSafari:
		return "ios"
	case PlatformAndroid:
		return "android"
	case PlatformWindows:
		return "windows"
	case PlatformLinux:
		return "linux"
	case PlatformMacOS, PlatformDesktop:
		return "macos"
	default:
		return "macos"
	}
}

func verifyStepForTab(tab string) int {
	switch tab {
	case "ios":
		return 4
	case "android":
		return 3
	default:
		return 2
	}
}

func sanitizeSafeLinkURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return ""
	}
	if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
		return trimmed
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	if (scheme == "http" || scheme == "https") && u.Host != "" {
		return u.String()
	}
	return ""
}

func isSafeDNSLabel(label string) bool {
	if len(label) == 0 || len(label) > 63 {
		return false
	}
	for i := 0; i < len(label); i++ {
		c := label[i]
		isAlphaNum := (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
		if !isAlphaNum && c != '-' {
			return false
		}
		if (i == 0 || i == len(label)-1) && !isAlphaNum {
			return false
		}
	}
	return true
}

func isValidDNSName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if !isSafeDNSLabel(label) {
			return false
		}
	}
	return true
}

func parseValidPort(portStr string) (string, bool) {
	if portStr == "" {
		return "", true
	}
	p, err := strconv.Atoi(portStr)
	if err != nil || p < 1 || p > 65535 || strconv.Itoa(p) != portStr {
		return "", false
	}
	return portStr, true
}

// SanitizeMDNSURL strictly validates raw as an HTTPS mDNS origin ("https://<safe-hostname>.local(:port)?").
// It rejects non-HTTPS schemes, non-.local hosts, userinfo, paths, queries, fragments, wildcards,
// and malformed hostnames or ports to prevent open redirects and CSP injection.
func SanitizeMDNSURL(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.ContainsAny(trimmed, " \t\r\n;'\",*\\") {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return ""
	}
	if u.Path != "" && u.Path != "/" {
		return ""
	}
	host := strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
	if !strings.HasSuffix(host, ".local") || len(host) <= len(".local") {
		return ""
	}
	if !isValidDNSName(host) {
		return ""
	}
	port, ok := parseValidPort(u.Port())
	if !ok {
		return ""
	}
	if port != "" && port != "443" {
		return "https://" + net.JoinHostPort(host, port)
	}
	return "https://" + host
}

func extractHTTPSOrigin(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || strings.HasPrefix(trimmed, "/") || strings.ContainsAny(trimmed, " \t\r\n;'\",*\\") {
		return ""
	}
	u, err := url.Parse(trimmed)
	if err != nil || !strings.EqualFold(u.Scheme, "https") || u.User != nil || u.Host == "" {
		return ""
	}
	host := u.Hostname()
	if host == "" {
		return ""
	}
	port, ok := parseValidPort(u.Port())
	if !ok {
		return ""
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if addr.Zone() != "" {
			return ""
		}
		canonIP := addr.String()
		if port != "" && port != "443" {
			return "https://" + net.JoinHostPort(canonIP, port)
		}
		if addr.Is6() {
			return "https://[" + canonIP + "]"
		}
		return "https://" + canonIP
	}
	lowerHost := strings.ToLower(strings.TrimSuffix(host, "."))
	if !isValidDNSName(lowerHost) {
		return ""
	}
	if port != "" && port != "443" {
		return "https://" + net.JoinHostPort(lowerHost, port)
	}
	return "https://" + lowerHost
}

func sanitizeNextParam(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" || len(trimmed) > 2048 {
		return ""
	}
	switch strings.ToLower(trimmed) {
	case "mobile_login":
		return "mobile_login"
	case "portal":
		return "portal"
	}
	if !strings.HasPrefix(trimmed, "/") || strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/\\") {
		return ""
	}
	if strings.ContainsAny(trimmed, "\\#\r\n\t") {
		return ""
	}
	for i := 0; i < len(trimmed); i++ {
		if trimmed[i] < 0x20 || trimmed[i] == 0x7f {
			return ""
		}
	}
	u, err := url.Parse(trimmed)
	if err != nil || u.Scheme != "" || u.Host != "" || u.Opaque != "" || u.Fragment != "" {
		return ""
	}
	return trimmed
}

func renderDesktopQRBlock(trustURL, httpsURL string) string {
	target := sanitizeSafeLinkURL(trustURL)
	if target == "" {
		cand := sanitizeSafeLinkURL(httpsURL)
		if strings.HasPrefix(cand, "http://") || strings.HasPrefix(cand, "https://") {
			target = cand
		}
	}
	if target == "" {
		return ""
	}
	mat, err := qr.Encode(target, qr.Medium)
	if err != nil {
		return ""
	}
	svg := mat.RenderSVG(4, 2)
	return fmt.Sprintf(`<div class="qr-box">
      <div class="qr-svg">%s</div>
      <div class="qr-meta">
        <strong>Setting up a phone?</strong>
        <span>Scan this QR code with your iPhone or Android camera to open this page on mobile.</span>
        <code>%s</code>
      </div>
    </div>`, svg, html.EscapeString(target))
}

// RenderTrustOnboardingHTML renders the mobile-friendly Root CA onboarding page served
// on both plain-HTTP (:8080/trust) and HTTPS (:8443/trust) listeners.
func RenderTrustOnboardingHTML(nodeName, httpsURL string, info *CertInfo) string {
	return RenderTrustOnboardingHTMLWithOptions(TrustOnboardingOptions{
		NodeName: nodeName,
		HTTPSURL: httpsURL,
		CertInfo: info,
	})
}

// RenderTrustOnboardingHTMLWithOptions renders the OS/browser-aware Root CA onboarding page
// with tailored instructions, manual OS switcher pills, Step 4 live HTTPS verification probe,
// desktop QR SVG, and optional Quick Drop escape hatch.
func RenderTrustOnboardingHTMLWithOptions(opts TrustOnboardingOptions) string {
	cleanName := strings.TrimSpace(opts.NodeName)
	if cleanName == "" {
		cleanName = "Go-Share"
	}
	httpsURL := sanitizeSafeLinkURL(opts.HTTPSURL)
	if httpsURL == "" {
		httpsURL = "/"
	}
	mdnsURL := SanitizeMDNSURL(opts.MDNSURL)
	nextMode := sanitizeNextParam(opts.Next)
	platform := DetectTrustPlatform(opts.UserAgent)
	activeTab := platformTabID(platform)

	sha256FP := "auto-managed"
	shortFP := ""
	sha384FP := ""
	if opts.CertInfo != nil {
		if opts.CertInfo.CAFingerprintSHA256 != "" {
			sha256FP = opts.CertInfo.CAFingerprintSHA256
			shortFP = FormatShortFingerprint(opts.CertInfo.CAFingerprintSHA256)
		}
		sha384FP = opts.CertInfo.CAFingerprintSHA384
	}

	escName := html.EscapeString(cleanName)
	escHTTPS := html.EscapeString(httpsURL)
	escMDNS := html.EscapeString(mdnsURL)
	escNext := html.EscapeString(nextMode)
	escPlatform := html.EscapeString(string(platform))
	escActiveTab := html.EscapeString(activeTab)
	escSHA256 := html.EscapeString(sha256FP)
	escShortFP := html.EscapeString(shortFP)
	escSHA384 := html.EscapeString(sha384FP)

	mdnsNote := ""
	if mdnsURL != "" {
		if parsedMDNS, err := url.Parse(mdnsURL); err == nil && parsedMDNS.Hostname() != "" {
			mdnsNote = fmt.Sprintf(`<p class="mdns-note">Permanent address: <code>%s</code> &middot; auto-used when supported by your phone</p>`, html.EscapeString(parsedMDNS.Hostname()))
		}
	}

	directHref := httpsURL
	switch {
	case nextMode == "mobile_login":
		directHref = strings.TrimRight(httpsURL, "/") + "/?mobile_login=1"
	case strings.HasPrefix(nextMode, "/"):
		directHref = strings.TrimRight(httpsURL, "/") + nextMode
	}
	escDirectHref := html.EscapeString(directHref)

	verifyBanner := ""
	if escShortFP != "" {
		verifyBanner = fmt.Sprintf(`<div class="fp-box">
      <div class="fp-head"><span>Safety code</span><span class="fp-tag">Match on computer</span></div>
      <code class="fp-short">%s</code>
    </div>`, escShortFP)
	}

	var sha384Row string
	if escSHA384 != "" {
		sha384Row = fmt.Sprintf(`<div class="row"><span>CA SHA-384</span><code>%s…%s</code></div>`, escSHA384[:min(16, len(escSHA384))], escSHA384[max(0, len(escSHA384)-12):])
	}

	iosNonSafariBanner := ""
	iosStepsClass := "steps"
	iosDimHint := ""
	if platform == PlatformIOSNonSafari {
		iosNonSafariBanner = `<div class="safari-banner" role="alert" data-ios-only="1">
        <div class="safari-title">Open this link in Safari</div>
        <p>Only Apple Safari on iPhone or iPad can install this One-Time Safe Connection Profile. Copy this link and paste it into the Safari compass app.</p>
        <div class="tap-path" aria-label="Safari steps">
          <span class="tap-chip">Copy URL</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
          <span class="tap-chip">Open Safari</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
          <span class="tap-chip">Paste &amp; Go</span>
        </div>
        <button type="button" class="btn safari-btn" data-copy-current-url="1">Copy URL for Safari</button>
      </div>`
		iosStepsClass = "steps steps-dimmed"
		iosDimHint = `<p class="dim-hint">Steps 1–3 below unlock once opened in Safari:</p>`
	}

	qrBlock := renderDesktopQRBlock(opts.TrustURL, httpsURL)

	quickHatch := `<div class="quick-hatch">Just sending a file quickly without installing anything? Ask the host for a 6-digit Instant Drop code.</div>`
	if quickURL := sanitizeSafeLinkURL(opts.QuickDropURL); quickURL != "" {
		quickHatch = fmt.Sprintf(`<div class="quick-hatch">Just sending one file? <a href="%s">Skip CA install and use Quick&nbsp;Drop&nbsp;&rarr;</a></div>`, html.EscapeString(quickURL))
	}

	verifyStep := verifyStepForTab(activeTab)

	tabAttr := func(id string) string {
		if id == activeTab {
			return `class="pill active" aria-selected="true"`
		}
		return `class="pill" aria-selected="false"`
	}
	panelAttr := func(id string) string {
		if id == activeTab {
			return ""
		}
		return " hidden"
	}

	return fmt.Sprintf(`<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta name="color-scheme" content="dark light">
<meta name="theme-color" media="(prefers-color-scheme: light)" content="#f3f1ec">
<meta name="theme-color" media="(prefers-color-scheme: dark)" content="#09090b">
<link rel="icon" href="data:,">
<title>Set up private connection to %s — Go-Share</title>
<style>
  :root{color-scheme:dark light;--bg:#f3f1ec;--fg:#09090b;--card:#f8f7f3;--muted:#60646c;--bd:#d8d4ca;--btn-bg:#09090b;--btn-fg:#fafafa;--soft:#edeae2;--amber-bg:#fffbeb;--amber-bd:#d97706;--amber-fg:#92400e;--ok-bg:#ecfdf5;--ok-bd:#059669;--ok-fg:#047857;--err-bg:#fef2f2;--err-bd:#dc2626;--err-fg:#991b1b}
  @media(prefers-color-scheme:dark){:root,html,body{color-scheme:dark;background:#09090b;color:#fafafa;--bg:#09090b;--fg:#fafafa;--card:#0e0f12;--muted:#8a8f98;--bd:#27272a;--btn-bg:#fafafa;--btn-fg:#09090b;--soft:#14171c;--amber-bg:#2a1d05;--amber-bd:#d97706;--amber-fg:#fde68a;--ok-bg:#0a1f18;--ok-bd:#10b981;--ok-fg:#10b981;--err-bg:#2c0b0e;--err-bd:#f87171;--err-fg:#fecaca}}
  *{box-sizing:border-box}
  html{background:var(--bg);color:var(--fg);-webkit-tap-highlight-color:transparent;-webkit-text-size-adjust:100%%;overscroll-behavior:none}
  body{margin:0;min-height:100svh;display:flex;align-items:center;justify-content:center;background:var(--bg);color:var(--fg);font:14px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;overscroll-behavior:none;padding:calc(20px + env(safe-area-inset-top,0px)) max(16px,env(safe-area-inset-right,0px)) calc(20px + env(safe-area-inset-bottom,0px)) max(16px,env(safe-area-inset-left,0px))}
  .wrap{width:100%%;max-width:500px}
  .brand{display:flex;align-items:center;justify-content:space-between;gap:10px;font-weight:600;font-size:15px;margin-bottom:16px;letter-spacing:-.035em}
  .brand-left{display:flex;align-items:center;gap:10px}
  .badge{font-size:11px;font-weight:600;padding:3px 8px;border-radius:6px;background:var(--soft);border:1px solid var(--bd);color:var(--muted)}
  .card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:22px}
  @media(max-width:440px){.card{padding:18px}}
  h1{margin:0 0 6px;font-size:20px;line-height:1.25;letter-spacing:-.035em}
  .sub{margin:0 0 16px;color:var(--muted);font-size:13px}
  .pills{display:flex;flex-wrap:wrap;gap:6px;margin:0 0 16px;overflow-x:auto;-webkit-overflow-scrolling:touch;scrollbar-width:none}
  .pills::-webkit-scrollbar{display:none}
  .pill{appearance:none;border:1px solid var(--bd);background:var(--soft);color:var(--muted);min-height:44px;padding:8px 12px;border-radius:8px;font:600 12px/1 system-ui,-apple-system,sans-serif;cursor:pointer;white-space:nowrap;flex-shrink:0}
  @media(hover:hover) and (pointer:fine){.pill{min-height:36px}}
  .pill.active{background:var(--btn-bg);color:var(--btn-fg);border-color:var(--btn-bg)}
  .why-box{border:1px solid var(--bd);background:var(--soft);border-radius:10px;margin:0 0 16px;padding:0 12px}
  .why-box summary{cursor:pointer;list-style:none;min-height:44px;display:flex;align-items:center;justify-content:space-between;gap:8px;font-size:12.5px;font-weight:600;color:var(--fg)}
  .why-box summary::-webkit-details-marker{display:none}
  .why-box summary::after{content:"+";font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:14px;color:var(--muted);flex-shrink:0}
  .why-box[open] summary::after{content:"\2212"}
  .why-body{border-top:1px solid var(--bd);padding:10px 0 12px;font-size:12px;line-height:1.55;color:var(--muted)}
  .why-body p{margin:0 0 8px}
  .why-body p:last-child{margin-bottom:0}
  .why-body ul{margin:6px 0 0;padding-left:18px;display:flex;flex-direction:column;gap:4px}
  .fp-box{background:var(--soft);border:1px solid var(--bd);border-radius:10px;padding:10px 12px;margin:0 0 16px}
  .fp-head{display:flex;align-items:center;justify-content:space-between;font-size:11px;color:var(--muted);margin-bottom:4px}
  .fp-tag{font-weight:600;text-transform:uppercase;letter-spacing:.04em}
  .fp-short{display:block;font-size:15px;font-weight:700;letter-spacing:.04em;color:var(--fg)}
  .safari-banner{background:var(--amber-bg);border:1.5px solid var(--amber-bd);color:var(--amber-fg);border-radius:10px;padding:14px;margin:0 0 16px}
  .safari-title{font-weight:700;font-size:15px;margin-bottom:4px}
  .safari-banner p{margin:0 0 8px;font-size:13px;color:inherit}
  .safari-btn{background:var(--amber-bd);color:#09090b;border:none;font-weight:700;margin-top:10px}
  .safari-banner .tap-chip{border-color:rgba(217,119,6,.45);background:transparent;color:inherit}
  .safari-banner .tap-arrow{color:inherit;opacity:.7}
  .dim-hint{margin:0 0 10px;font-size:12px;color:var(--muted)}
  .steps{display:flex;flex-direction:column;gap:0;margin:0 0 16px}
  .steps-dimmed{opacity:.55}
  .step{border:none;border-top:1px solid var(--bd);border-radius:0;padding:14px 0;background:transparent}
  .step:first-child{border-top:none;padding-top:4px}
  .step-head{display:flex;align-items:center;gap:8px;font-weight:600;font-size:13px;margin-bottom:6px}
  .num{width:20px;height:20px;border-radius:6px;background:var(--btn-bg);color:var(--btn-fg);display:inline-flex;align-items:center;justify-content:center;font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11px;font-weight:700;flex-shrink:0}
  .step p{margin:0 0 8px;color:var(--muted);font-size:12.5px}
  .step p:last-child{margin-bottom:0}
  .tap-path{display:flex;flex-wrap:wrap;align-items:center;gap:5px;margin:8px 0 4px}
  .tap-chip{display:inline-flex;align-items:center;gap:4px;padding:4px 8px;border-radius:6px;border:1px solid var(--bd);background:var(--soft);color:var(--fg);font-size:11.5px;font-weight:600;line-height:1.25}
  .tap-chip-on{border-color:var(--ok-bd);background:var(--ok-bg);color:var(--ok-fg)}
  .tap-arrow{color:var(--muted);font-size:11px}
  .search-mock{display:flex;align-items:center;gap:8px;padding:8px 10px;border-radius:8px;border:1px solid var(--bd);background:var(--soft);color:var(--muted);font-size:12px;margin:6px 0 8px}
  .search-mock strong{color:var(--fg)}
  .search-mock-icon{font-size:14px;line-height:1;opacity:.8}
  .callout-amber{margin-top:8px;padding:12px 14px;border:1.5px solid var(--amber-bd);border-radius:10px;background:var(--amber-bg);color:var(--amber-fg)}
  .callout-amber p{color:inherit}
  .callout-amber .num{background:var(--amber-bd);color:#09090b}
  .callout-amber .tap-chip{border-color:rgba(217,119,6,.45);background:transparent;color:inherit}
  .callout-amber .tap-chip-on{border-color:var(--ok-bd);background:var(--ok-bg);color:var(--ok-fg)}
  .callout-amber .tap-arrow{color:inherit;opacity:.7}
  .note{font-size:12px;color:var(--muted);margin-top:8px}
  .inline-tech{margin-top:8px;font-size:12px;color:var(--muted)}
  .inline-tech summary{cursor:pointer;font-weight:500;padding:4px 0;min-height:36px;display:inline-flex;align-items:center}
  .inline-tech p{margin:4px 0 0;font-size:12px}
  .btn{display:flex;align-items:center;justify-content:center;width:100%%;min-height:44px;padding:12px 16px;border-radius:9px;text-decoration:none;font-weight:600;font-size:14px;cursor:pointer;border:1px solid transparent;text-align:center}
  .primary{background:var(--btn-bg);color:var(--btn-fg)}
  .secondary{background:var(--soft);color:var(--fg);border-color:var(--bd);margin-top:8px;font-size:13px}
  .verify-box{border-top:1px solid var(--bd);padding-top:16px;margin-top:16px}
  .verify-btn{background:var(--btn-bg);color:var(--btn-fg);border:1px solid transparent;font-weight:600}
  .verify-btn:disabled{opacity:.65;cursor:wait}
  .verify-hint{margin:8px 0 0;text-align:center;font-size:11.5px;color:var(--muted)}
  .mdns-note{margin:6px 0 0;text-align:center;font-size:11.5px;color:var(--muted);line-height:1.45}
  .mdns-note code{color:var(--fg);font-size:11px}
  .probe-status{margin-top:10px;font-size:12.5px;border-radius:9px;padding:0;transition:opacity 150ms cubic-bezier(0.23,1,0.32,1),background-color 150ms ease,border-color 150ms ease}
  .probe-status.pending{padding:9px 12px;background:var(--soft);border:1px solid var(--bd);color:var(--muted)}
  .probe-status.ok{padding:10px 12px;background:var(--ok-bg);border:1px solid var(--ok-bd);color:var(--ok-fg);font-weight:600}
  .probe-status.err{padding:10px 12px;background:var(--err-bg);border:1px solid var(--err-bd);color:var(--err-fg)}
  .direct-link{display:flex;align-items:center;justify-content:center;min-height:44px;padding:10px 0;margin-top:4px;font-size:12.5px;color:var(--muted);text-decoration:underline}
  .cmd-row{display:flex;align-items:center;justify-content:space-between;gap:8px;background:var(--soft);border:1px solid var(--bd);border-radius:8px;padding:8px 10px;margin:6px 0}
  .cmd-row code{font-size:12.5px;color:var(--fg);overflow-x:auto}
  .copy-mini{appearance:none;border:1px solid var(--bd);background:var(--card);color:var(--fg);border-radius:6px;min-height:36px;padding:6px 12px;font-size:11.5px;font-weight:600;cursor:pointer;flex-shrink:0}
  @media(pointer:coarse){.copy-mini{min-height:44px}.verify-btn,.btn{min-height:46px}}
  .btn,.pill,.copy-mini,.direct-link,details.meta summary,details.why-box summary,details.inline-tech summary{touch-action:manipulation;user-select:none;-webkit-user-select:none;-webkit-touch-callout:none}
  .btn,.pill,.copy-mini{transition:transform 140ms cubic-bezier(0.23,1,0.32,1),opacity 140ms ease,background-color 140ms ease,border-color 140ms ease}
  .btn:active,.pill:active,.copy-mini:active{transform:scale(0.97)}
  @media(hover:hover) and (pointer:fine){.btn:hover{opacity:.92}.pill:not(.active):hover{color:var(--fg);border-color:var(--muted)}.copy-mini:hover{background:var(--soft)}.direct-link:hover{color:var(--fg)}}
  @media(prefers-reduced-motion:reduce){.btn:active,.pill:active,.copy-mini:active{transform:none}}
  .qr-box{display:flex;align-items:center;gap:14px;background:var(--soft);border:1px solid var(--bd);border-radius:10px;padding:12px;margin-top:12px}
  .qr-svg{background:#fff;padding:6px;border-radius:8px;line-height:0;flex-shrink:0}
  .qr-svg svg{width:96px;height:96px;display:block}
  .qr-meta{font-size:12px;color:var(--muted);min-width:0}
  .qr-meta strong{display:block;color:var(--fg);margin-bottom:3px;font-size:12.5px}
  .qr-meta code{display:block;margin-top:5px;font-size:11px}
  details.meta{border-top:1px solid var(--bd);margin-top:14px;padding-top:6px;font-size:12px}
  details.meta summary{cursor:pointer;color:var(--muted);font-weight:500;padding:10px 0;min-height:44px;display:flex;align-items:center;justify-content:space-between;list-style:none}
  details.meta summary::-webkit-details-marker{display:none}
  details.meta summary::after{content:"+";font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:14px;color:var(--muted)}
  details.meta[open] summary::after{content:"\2212"}
  .row{display:flex;justify-content:space-between;gap:12px;padding:4px 0}
  .row span{color:var(--muted);flex-shrink:0}
  code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:11.5px;word-break:normal;white-space:nowrap}
  .row code,.qr-meta code{white-space:normal;overflow-wrap:anywhere;word-break:normal}
  .quick-hatch{text-align:center;margin-top:14px;padding:0 8px;font-size:12.5px;line-height:1.5;color:var(--muted)}
  .quick-hatch a{color:var(--fg);font-weight:600}
  [hidden]{display:none !important}
</style>
</head>
<body>
<main id="trust-app" class="wrap" data-https-url="%s" data-mdns-url="%s" data-next="%s" data-platform="%s" data-active-tab="%s">
  <div class="brand">
    <div class="brand-left">
      <svg width="24" height="24" viewBox="0 0 32 32" fill="none" aria-label="Go-Share"><rect width="32" height="32" rx="8" fill="#09090b"/><rect x="0.75" y="0.75" width="30.5" height="30.5" rx="7.25" stroke="#27272a" stroke-width="1.2"/><path d="M11.5 11.5H20.5V20.5" stroke="#fafafa" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"/><path d="M20.5 11.5L11.5 20.5" stroke="#fafafa" stroke-width="2.5" stroke-linecap="round"/><circle cx="11.5" cy="20.5" r="2.2" fill="#10b981"/></svg>
      <span>Go-Share</span>
    </div>
    <span class="badge">Private HTTPS</span>
  </div>
  <div class="card">
    <h1>Set up a private connection to %s</h1>
    <p class="sub">Install this One-Time Safe Connection Profile so your browser shows a padlock &mdash; and unlocks camera QR scanning and 1-tap clipboard paste.</p>

    <div class="pills" role="tablist" aria-label="Choose your operating system">
      <button type="button" role="tab" data-tab="ios" %s>iOS / iPadOS</button>
      <button type="button" role="tab" data-tab="android" %s>Android</button>
      <button type="button" role="tab" data-tab="macos" %s>macOS</button>
      <button type="button" role="tab" data-tab="windows" %s>Windows</button>
      <button type="button" role="tab" data-tab="linux" %s>Linux</button>
    </div>

    <details class="why-box">
      <summary>Why does my browser show a security warning?</summary>
      <div class="why-body">
        <p><strong>Nothing is unsafe.</strong> Go-Share runs privately on your home Wi-Fi with no cloud server, so your phone needs to approve your computer once instead of checking with a public website company.</p>
        <p>This One-Time Safe Connection Profile only trusts your own computer on your Wi-Fi &mdash; never external websites &mdash; and you can remove it anytime in Settings.</p>
      </div>
    </details>

    %s
    %s

    <section data-panel="ios"%s>
      %s
      <div class="%s">
        <div class="step">
          <div class="step-head"><span class="num">1</span>Download the One-Time Safe Connection Profile</div>
          <a class="btn primary" href="/ca.mobileconfig">Download Security Profile (.mobileconfig)</a>
          <div class="tap-path" aria-label="Download steps">
            <span class="tap-chip">Tap Download</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Tap Allow</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Tap Close</span>
          </div>
          <p class="note"><strong>About "Unsigned Profile":</strong> That&rsquo;s completely normal &mdash; Apple shows "Unsigned" because this profile was created privately on your own computer instead of a cloud company. Check that the safety code above matches your computer screen.</p>
        </div>
        <div class="step">
          <div class="step-head"><span class="num">2</span>Install the Downloaded Profile</div>
          <p>Open <strong>Settings &rarr; Profile Downloaded</strong> (or <em>General &rarr; VPN &amp; Device Management</em>) and finish installing.</p>
          <div class="tap-path" aria-label="Settings path">
            <span class="tap-chip">Settings</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Profile Downloaded</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Install</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Enter Passcode</span>
          </div>
        </div>
        <div class="step callout-amber">
          <div class="step-head"><span class="num">3</span>Turn On Full Trust (Final iPhone Step)</div>
          <p>Open <strong>Settings &rarr; General &rarr; About &rarr; Certificate Trust Settings</strong> and turn ON full trust for Go-Share.</p>
          <div class="tap-path" aria-label="Trust settings path">
            <span class="tap-chip">Settings</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">General</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">About</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Certificate Trust Settings</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip tap-chip-on">Toggle ON</span>
          </div>
        </div>
      </div>
    </section>

    <section data-panel="android"%s>
      <div class="steps">
        <div class="step">
          <div class="step-head"><span class="num">1</span>Download the One-Time Safe Connection Profile</div>
          <a class="btn primary" href="/ca.der">Download Certificate (.cer)</a>
          <a class="btn secondary" href="/ca.crt">Alternative download (.crt)</a>
          <p class="note">Most Android phones (Pixel, Samsung, OnePlus) use the first button.</p>
        </div>
        <div class="step">
          <div class="step-head"><span class="num">2</span>Install in Android Settings</div>
          <div class="search-mock" aria-hidden="true">
            <span class="search-mock-icon">&#x2315;</span>
            <span>Search Settings: <strong>CA certificate</strong></span>
          </div>
          <p>Open <strong>Settings</strong>, search for <strong>"CA certificate"</strong>, and pick <code>go-share-ca.cer</code> from your Downloads folder.</p>
          <div class="tap-path" aria-label="Android install steps">
            <span class="tap-chip">Install anyway</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Downloads</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">go-share-ca.cer</span>
          </div>
          <p class="note">If Chrome still shows a warning afterward, close this tab completely and reopen the link.</p>
        </div>
      </div>
    </section>

    <section data-panel="macos"%s>
      <div class="steps">
        <div class="step">
          <div class="step-head"><span class="num">1</span>Set Up Automatically (Recommended)</div>
          <p>Open Terminal, paste this line, and confirm with Touch ID or your login password (no admin needed).</p>
          <div class="cmd-row"><code>go-share trust-ca</code><button type="button" class="copy-mini" data-copy-text="go-share trust-ca">Copy</button></div>
          <div class="tap-path" aria-label="macOS steps">
            <span class="tap-chip">Copy command</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Open Terminal</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Paste &amp; Enter</span>
          </div>
          <a class="btn secondary" href="/ca.crt">Manual Download (.crt)</a>
          <details class="inline-tech">
            <summary>Advanced options</summary>
            <p>Use <code>go-share trust-ca --system</code> for machine-wide trust. Firefox users: enable <code>security.enterprise_roots.enabled</code> in <code>about:config</code>.</p>
          </details>
        </div>
      </div>
      %s
    </section>

    <section data-panel="windows"%s>
      <div class="steps">
        <div class="step">
          <div class="step-head"><span class="num">1</span>Set Up Automatically (Recommended)</div>
          <p>Open PowerShell or Command Prompt and paste this line &mdash; no Administrator prompt needed.</p>
          <div class="cmd-row"><code>go-share trust-ca</code><button type="button" class="copy-mini" data-copy-text="go-share trust-ca">Copy</button></div>
          <div class="tap-path" aria-label="Windows steps">
            <span class="tap-chip">Copy command</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Open Terminal</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Paste &amp; Enter</span>
          </div>
          <a class="btn secondary" href="/ca.der">Manual Download (.cer)</a>
        </div>
      </div>
      %s
    </section>

    <section data-panel="linux"%s>
      <div class="steps">
        <div class="step">
          <div class="step-head"><span class="num">1</span>Set Up Automatically (Recommended)</div>
          <p>Run this once in your terminal to add Go-Share to your computer&rsquo;s safe list.</p>
          <div class="cmd-row"><code>go-share trust-ca</code><button type="button" class="copy-mini" data-copy-text="go-share trust-ca">Copy</button></div>
          <div class="tap-path" aria-label="Linux steps">
            <span class="tap-chip">Copy command</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Open Terminal</span><span class="tap-arrow" aria-hidden="true">&rarr;</span>
            <span class="tap-chip">Paste &amp; Enter</span>
          </div>
          <a class="btn secondary" href="/ca.crt">Manual Download (.crt)</a>
          <details class="inline-tech">
            <summary>Advanced options</summary>
            <p>Updates the system trust store (<code>update-ca-certificates</code> / <code>update-ca-trust</code>) and NSS databases where present.</p>
          </details>
        </div>
      </div>
      %s
    </section>

    <div class="verify-box">
      <div class="step-head"><span id="verify-step-num" class="num">%d</span>Verify Trust &amp; Open Go-Share</div>
      <button id="verify-btn" type="button" class="btn verify-btn">Verify Padlock &amp; Open Go-Share &rarr;</button>
      <p class="verify-hint">Checks your connection privately on your Wi-Fi &mdash; nothing leaves your room.</p>
      %s
      <div id="probe-status" class="probe-status" role="status" aria-live="polite"></div>
      <a id="open-direct-link" class="direct-link" href="%s">Open Go-Share directly &rarr;</a>
    </div>

    <details class="meta">
      <summary>Technical details</summary>
      <div class="row"><span>Protocol</span><code>Hybrid PQC TLS 1.3</code></div>
      <div class="row"><span>Certificate type</span><code>Dual-CA · Local Root CA</code></div>
      <div class="row"><span>CA SHA-256</span><code>%s</code></div>
      %s
    </details>
  </div>
  %s
</main>
<script>%s</script>
</body>
</html>`,
		escName,
		escHTTPS, escMDNS, escNext, escPlatform, escActiveTab,
		escName,
		tabAttr("ios"), tabAttr("android"), tabAttr("macos"), tabAttr("windows"), tabAttr("linux"),
		iosNonSafariBanner,
		verifyBanner,
		panelAttr("ios"), iosDimHint, iosStepsClass,
		panelAttr("android"),
		panelAttr("macos"), qrBlock,
		panelAttr("windows"), qrBlock,
		panelAttr("linux"), qrBlock,
		verifyStep,
		mdnsNote,
		escDirectHref,
		escSHA256, sha384Row,
		quickHatch,
		trustOnboardingScript,
	)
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
      <string>Private connection profile for %s on local Wi-Fi (SHA-256: %s...)</string>
      <key>PayloadDisplayName</key>
      <string>Go-Share Safe Connection (%s)</string>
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
  <string>Lets this device connect privately to %s over your local Wi-Fi without browser warnings.</string>
  <key>PayloadDisplayName</key>
  <string>Go-Share Private HTTPS (%s)</string>
  <key>PayloadIdentifier</key>
  <string>local.goshare.ca.%s</string>
  <key>PayloadOrganization</key>
  <string>Go-Share Local Wi-Fi</string>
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
// Preserved for backward compatibility with callers that do not pass *http.Request or options;
// request-aware handlers should call WriteTrustOnboardingResponseWithOptions.
func WriteTrustOnboardingResponse(w http.ResponseWriter, nodeName, httpsURL string, info *CertInfo) {
	WriteTrustOnboardingResponseWithOptions(w, nil, TrustOnboardingOptions{
		NodeName: nodeName,
		HTTPSURL: httpsURL,
		CertInfo: info,
	})
}

// WriteTrustOnboardingResponseWithOptions writes the OS/browser-aware /trust onboarding HTML
// with strict security headers, parsing r.UserAgent() and ?next= when r is non-nil.
func WriteTrustOnboardingResponseWithOptions(w http.ResponseWriter, r *http.Request, opts TrustOnboardingOptions) {
	if r != nil {
		if strings.TrimSpace(opts.UserAgent) == "" {
			opts.UserAgent = r.UserAgent()
		}
		if strings.TrimSpace(opts.Next) == "" && r.URL != nil {
			opts.Next = r.URL.Query().Get("next")
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", BuildTrustPageCSP(opts.HTTPSURL, opts.MDNSURL))
	w.WriteHeader(http.StatusOK)
	_, _ = io.WriteString(w, RenderTrustOnboardingHTMLWithOptions(opts))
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
