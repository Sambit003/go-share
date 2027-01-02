package webdav

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/auth"
	"go-share/internal/domain"
	"go-share/internal/lan"
	"go-share/internal/service"
)

const (
	// Prefix is the URL mount prefix for the built-in authenticated WebDAV server.
	Prefix = "/dav"

	basicCacheTTL         = 2 * time.Minute
	basicCacheMaxEntries  = 128
	lockTTL               = 10 * time.Minute
	maxActiveLocks        = 512
	maxPropfindBodyBytes  = 64 << 10
	maxAuthFailuresPerIP  = 8
	authFailureWindow     = time.Minute
	maxFailIPEntries      = 2048
	maxBasicPasswordBytes = 1024
)

// Options configures the built-in pure-stdlib WebDAV handler.
type Options struct {
	AuthService    *service.AuthService
	FileService    *service.FileService
	Tokens         *auth.TokenManager
	MaxUploadBytes int64
	RequireTLS     bool           // when true, Basic Auth is refused over non-TLS connections
	TrustedProxies []netip.Prefix // validated reverse-proxy CIDRs for client IP extraction
	Logger         *slog.Logger
}

type cachedBasicAuth struct {
	userID    string
	email     string
	expiresAt time.Time
}

type lockEntry struct {
	token     string
	ownerID   string
	path      string
	expiresAt time.Time
}

type failureBucket struct {
	count   int
	resetAt time.Time
}

// Handler serves an RFC 4918 WebDAV interface over a user's encrypted Go-Share vault
// so Windows Explorer, macOS Finder, Linux Files, and iOS Files can mount it natively.
type Handler struct {
	authSvc        *service.AuthService
	fileSvc        *service.FileService
	tokens         *auth.TokenManager
	maxUploadBytes int64
	requireTLS     bool
	trustedProxies []netip.Prefix
	logger         *slog.Logger

	cacheSalt [32]byte
	mu        sync.Mutex
	authCache map[string]cachedBasicAuth
	failIPs   map[string]failureBucket
	folders   map[string]map[string]time.Time // ownerID -> clean folderPath -> createdAt
	locks     map[string]lockEntry            // token -> lockEntry
}

// NewHandler creates a hardened WebDAV handler backed by AuthService and FileService.
func NewHandler(opts Options) *Handler {
	logger := opts.Logger
	if logger == nil {
		logger = slog.Default()
	}
	h := &Handler{
		authSvc:        opts.AuthService,
		fileSvc:        opts.FileService,
		tokens:         opts.Tokens,
		maxUploadBytes: opts.MaxUploadBytes,
		requireTLS:     opts.RequireTLS,
		trustedProxies: append([]netip.Prefix(nil), opts.TrustedProxies...),
		logger:         logger,
		authCache:      make(map[string]cachedBasicAuth),
		failIPs:        make(map[string]failureBucket),
		folders:        make(map[string]map[string]time.Time),
		locks:          make(map[string]lockEntry),
	}
	_, _ = rand.Read(h.cacheSalt[:])
	return h
}

// ServeHTTP dispatches authenticated RFC 4918 WebDAV methods under /dav/.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h.fileSvc == nil || h.authSvc == nil {
		http.Error(w, "WebDAV service unavailable", http.StatusNotImplemented)
		return
	}

	// Advertise WebDAV Class 1 & 2 capabilities cleanly on every response.
	w.Header().Set("DAV", "1, 2")
	w.Header().Set("MS-Author-Via", "DAV")
	w.Header().Set("X-Content-Type-Options", "nosniff")

	userID, authErrStatus, authErrMsg := h.authenticate(r)
	if userID == "" {
		if authErrStatus == http.StatusUnauthorized {
			w.Header().Set("WWW-Authenticate", `Basic realm="Go-Share Vault", charset="UTF-8"`)
		}
		http.Error(w, authErrMsg, authErrStatus)
		return
	}

	relPath, ok := sanitizeDAVPath(r.URL.Path)
	if !ok {
		http.Error(w, "invalid WebDAV path", http.StatusBadRequest)
		return
	}

	switch r.Method {
	case http.MethodOptions:
		w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL, MOVE, COPY, LOCK, UNLOCK")
		w.WriteHeader(http.StatusOK)
	case "PROPFIND":
		h.handlePropfind(w, r, userID, relPath)
	case http.MethodGet, http.MethodHead:
		h.handleGetOrHead(w, r, userID, relPath)
	case http.MethodPut:
		h.handlePut(w, r, userID, relPath)
	case http.MethodDelete:
		h.handleDelete(w, r, userID, relPath)
	case "MKCOL":
		h.handleMkcol(w, r, userID, relPath)
	case "MOVE":
		h.handleMoveOrCopy(w, r, userID, relPath, true)
	case "COPY":
		h.handleMoveOrCopy(w, r, userID, relPath, false)
	case "LOCK":
		h.handleLock(w, r, userID, relPath)
	case "UNLOCK":
		h.handleUnlock(w, r, userID)
	case "PROPPATCH":
		// macOS Finder occasionally issues PROPPATCH to set FinderInfo; return 207 no-op cleanly.
		w.Header().Set("Content-Type", "application/xml; charset=utf-8")
		w.WriteHeader(http.StatusMultiStatus)
		_, _ = io.WriteString(w, `<?xml version="1.0" encoding="utf-8"?><D:multistatus xmlns:D="DAV:"></D:multistatus>`)
	default:
		w.Header().Set("Allow", "OPTIONS, GET, HEAD, PUT, DELETE, PROPFIND, MKCOL, MOVE, COPY, LOCK, UNLOCK")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (h *Handler) authenticate(r *http.Request) (userID string, status int, msg string) {
	// 1. Bearer JWT support for CLI/programmatic WebDAV clients.
	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(authHdr), "bearer ") && h.tokens != nil {
		tok := strings.TrimSpace(authHdr[7:])
		if claims, err := h.tokens.Verify(tok, auth.TokenTypeAccess); err == nil && claims != nil && claims.Subject != "" {
			return claims.Subject, http.StatusOK, ""
		}
		return "", http.StatusUnauthorized, "invalid bearer token"
	}

	// 2. HTTP Basic Auth (required by Windows Explorer, macOS Finder, Linux Files, iOS Files).
	email, password, hasBasic := r.BasicAuth()
	if !hasBasic {
		return "", http.StatusUnauthorized, "authentication required"
	}
	if h.requireTLS && r.TLS == nil {
		return "", http.StatusForbidden, "HTTPS is required for WebDAV Basic authentication"
	}

	ipKey := lan.ClientIPString(r, h.trustedProxies)
	if ipKey == "" {
		ipKey = r.RemoteAddr
		if idx := strings.LastIndex(ipKey, ":"); idx > 0 {
			ipKey = ipKey[:idx]
		}
	}
	now := time.Now().UTC()

	h.mu.Lock()
	if b, ok := h.failIPs[ipKey]; ok {
		if !now.Before(b.resetAt) {
			delete(h.failIPs, ipKey)
		} else if b.count >= maxAuthFailuresPerIP {
			h.mu.Unlock()
			return "", http.StatusTooManyRequests, "too many failed WebDAV login attempts"
		}
	}
	if len(password) > maxBasicPasswordBytes {
		h.mu.Unlock()
		h.recordAuthFailure(ipKey, now)
		return "", http.StatusUnauthorized, "invalid credentials"
	}
	cacheKey := h.basicCacheKey(email, password)
	if cached, ok := h.authCache[cacheKey]; ok && now.Before(cached.expiresAt) {
		h.mu.Unlock()
		return cached.userID, http.StatusOK, ""
	}
	h.mu.Unlock()

	res, err := h.authSvc.Login(r.Context(), service.LoginInput{
		Email:    email,
		Password: password,
	})
	if err != nil {
		h.recordAuthFailure(ipKey, now)
		return "", http.StatusUnauthorized, "invalid credentials"
	}

	h.mu.Lock()
	if len(h.authCache) >= basicCacheMaxEntries {
		for k, v := range h.authCache {
			if now.After(v.expiresAt) {
				delete(h.authCache, k)
			}
		}
		if len(h.authCache) >= basicCacheMaxEntries {
			h.authCache = make(map[string]cachedBasicAuth)
		}
	}
	h.authCache[cacheKey] = cachedBasicAuth{
		userID:    res.User.ID,
		email:     res.User.Email,
		expiresAt: now.Add(basicCacheTTL),
	}
	h.mu.Unlock()
	return res.User.ID, http.StatusOK, ""
}

func (h *Handler) recordAuthFailure(ipKey string, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	b, exists := h.failIPs[ipKey]
	if !exists || !now.Before(b.resetAt) {
		if !exists && len(h.failIPs) >= maxFailIPEntries {
			var earliestKey string
			var earliestReset time.Time
			for k, v := range h.failIPs {
				if !now.Before(v.resetAt) {
					delete(h.failIPs, k)
					continue
				}
				if earliestKey == "" || v.resetAt.Before(earliestReset) {
					earliestKey = k
					earliestReset = v.resetAt
				}
			}
			if len(h.failIPs) >= maxFailIPEntries && earliestKey != "" {
				delete(h.failIPs, earliestKey)
			}
		}
		b = failureBucket{count: 0, resetAt: now.Add(authFailureWindow)}
	}
	b.count++
	h.failIPs[ipKey] = b
}

func (h *Handler) basicCacheKey(email, password string) string {
	sum := sha256.New()
	sum.Write(h.cacheSalt[:])
	sum.Write([]byte(strings.ToLower(strings.TrimSpace(email))))
	sum.Write([]byte{0})
	sum.Write([]byte(password))
	return hex.EncodeToString(sum.Sum(nil))
}

func (h *Handler) handlePropfind(w http.ResponseWriter, r *http.Request, userID, relPath string) {
	depth := strings.ToLower(strings.TrimSpace(r.Header.Get("Depth")))
	if depth == "" {
		depth = "1"
	}
	if depth != "0" && depth != "1" {
		// Reject Depth: infinity per RFC 4918 §9.1 to prevent recursive amplification DoS.
		http.Error(w, "Depth: infinity is not permitted", http.StatusForbidden)
		return
	}

	// Drain bounded PROPFIND XML body without expanding DTDs/entities (XXE-safe).
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxPropfindBodyBytes))
	}

	files, err := h.listUserFiles(r.Context(), userID)
	if err != nil {
		http.Error(w, "failed to list vault files", http.StatusInternalServerError)
		return
	}
	dirs := h.collectFolders(userID, files)

	var responses []davResponse
	if relPath == "" {
		responses = append(responses, makeDirResponse("", time.Now().UTC()))
		if depth == "1" {
			responses = append(responses, h.buildDirChildren("", files, dirs)...)
		}
	} else if f := findFileAtPath(files, relPath); f != nil {
		responses = append(responses, makeFileResponse(relPath, *f))
	} else if createdAt, isDir := dirs[relPath]; isDir {
		responses = append(responses, makeDirResponse(relPath, createdAt))
		if depth == "1" {
			responses = append(responses, h.buildDirChildren(relPath, files, dirs)...)
		}
	} else {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	doc := davMultistatus{
		XMLNS:     "DAV:",
		Responses: responses,
	}
	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	if err := xml.NewEncoder(&buf).Encode(doc); err != nil {
		http.Error(w, "encode WebDAV XML", http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.WriteHeader(http.StatusMultiStatus)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) handleGetOrHead(w http.ResponseWriter, r *http.Request, userID, relPath string) {
	if relPath == "" {
		http.Error(w, "cannot GET a WebDAV collection", http.StatusMethodNotAllowed)
		return
	}
	files, err := h.listUserFiles(r.Context(), userID)
	if err != nil {
		http.Error(w, "failed to list files", http.StatusInternalServerError)
		return
	}
	f := findFileAtPath(files, relPath)
	if f == nil {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}

	res, err := h.fileSvc.Download(r.Context(), userID, f.ID, "")
	if err != nil {
		if errors.Is(err, domain.ErrPassphraseRequired) {
			http.Error(w, "client-encrypted file requires decryption in the Go-Share web portal", http.StatusLocked)
			return
		}
		http.Error(w, "download failed", http.StatusInternalServerError)
		return
	}
	defer res.Reader.Close()

	ct := res.File.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	safeName := domain.SanitizeFilename(res.File.Name)
	if safeName == "" {
		safeName = "download.bin"
	}
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": safeName})
	if disposition == "" {
		disposition = "attachment"
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("Cache-Control", "private, no-store")
	if res.File.SHA256 != "" {
		w.Header().Set("ETag", `"`+res.File.SHA256+`"`)
	}
	w.Header().Set("Last-Modified", res.File.UpdatedAt.UTC().Format(http.TimeFormat))

	if rs, ok := res.Reader.(io.ReadSeeker); ok && res.AllowRange {
		http.ServeContent(w, r, res.File.Name, res.File.UpdatedAt.UTC(), rs)
		return
	}
	w.Header().Set("Content-Length", strconv.FormatInt(res.File.Size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodGet {
		_, _ = io.Copy(w, res.Reader)
	}
}

func (h *Handler) handlePut(w http.ResponseWriter, r *http.Request, userID, relPath string) {
	if relPath == "" {
		http.Error(w, "cannot PUT to collection root", http.StatusMethodNotAllowed)
		return
	}
	folder, name := splitDAVFolderAndName(relPath)
	if name == "" {
		http.Error(w, "invalid filename", http.StatusBadRequest)
		return
	}

	// Check if overwriting an existing file (for accurate 201 Created vs 204 No Content).
	existed := false
	if existing, err := h.listUserFiles(r.Context(), userID); err == nil {
		if findFileAtPath(existing, relPath) != nil {
			existed = true
		}
	}

	var body io.Reader = r.Body
	if h.maxUploadBytes > 0 {
		body = http.MaxBytesReader(w, r.Body, h.maxUploadBytes)
	}

	encMode := domain.EncryptionNone
	if h.fileSvc.Envelope() != nil && h.fileSvc.Envelope().HasMasterKey() {
		encMode = domain.EncryptionManaged
	}
	ct := strings.TrimSpace(r.Header.Get("Content-Type"))
	if ct == "" {
		if ext := path.Ext(name); ext != "" {
			ct = mime.TypeByExtension(ext)
		}
	}
	if ct == "" {
		ct = "application/octet-stream"
	}

	uploaded, err := h.fileSvc.Upload(r.Context(), service.UploadInput{
		OwnerID:        userID,
		FileName:       name,
		FolderPath:     folder,
		ContentType:    ct,
		EncryptionMode: encMode,
		SyncPolicy:     domain.SyncPolicyLocal,
		ExpectedSize:   r.ContentLength,
		Content:        body,
	})
	if err != nil {
		var maxErr *http.MaxBytesError
		if errors.As(err, &maxErr) {
			http.Error(w, "file exceeds MAX_UPLOAD_BYTES", http.StatusRequestEntityTooLarge)
			return
		}
		if errors.Is(err, domain.ErrQuotaExceeded) {
			http.Error(w, "storage quota exceeded", http.StatusInsufficientStorage)
			return
		}
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if folder != "" {
		h.ensureVirtualFolder(userID, folder)
	}
	if uploaded.SHA256 != "" {
		w.Header().Set("ETag", `"`+uploaded.SHA256+`"`)
	}
	if existed {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) handleDelete(w http.ResponseWriter, r *http.Request, userID, relPath string) {
	if relPath == "" {
		http.Error(w, "cannot DELETE vault root", http.StatusForbidden)
		return
	}
	files, err := h.listUserFiles(r.Context(), userID)
	if err != nil {
		http.Error(w, "failed to list files", http.StatusInternalServerError)
		return
	}

	// Case 1: Deleting a single file -> move to 7-day Trash cleanly!
	if f := findFileAtPath(files, relPath); f != nil {
		if _, err := h.fileSvc.MoveToTrash(r.Context(), userID, f.ID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}

	// Case 2: Deleting a folder -> move all files under prefix to Trash + remove virtual folder.
	dirs := h.collectFolders(userID, files)
	if _, isDir := dirs[relPath]; !isDir {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	for _, f := range files {
		if domain.MatchesFolderPrefix(f.FolderPath, relPath) {
			_, _ = h.fileSvc.MoveToTrash(r.Context(), userID, f.ID)
		}
	}
	h.removeVirtualFolderPrefix(userID, relPath)
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) handleMkcol(w http.ResponseWriter, r *http.Request, userID, relPath string) {
	if relPath == "" {
		http.Error(w, "root collection already exists", http.StatusMethodNotAllowed)
		return
	}
	clean, err := domain.SanitizeFolderPath(relPath)
	if err != nil || clean == "" {
		http.Error(w, "invalid collection path", http.StatusBadRequest)
		return
	}
	files, err := h.listUserFiles(r.Context(), userID)
	if err != nil {
		http.Error(w, "failed to list files", http.StatusInternalServerError)
		return
	}
	if findFileAtPath(files, clean) != nil {
		http.Error(w, "a file already exists at that path", http.StatusMethodNotAllowed)
		return
	}
	dirs := h.collectFolders(userID, files)
	if _, exists := dirs[clean]; exists {
		http.Error(w, "collection already exists", http.StatusMethodNotAllowed)
		return
	}
	h.ensureVirtualFolder(userID, clean)
	w.WriteHeader(http.StatusCreated)
}

func (h *Handler) handleMoveOrCopy(w http.ResponseWriter, r *http.Request, userID, srcPath string, isMove bool) {
	if srcPath == "" {
		http.Error(w, "cannot move or copy vault root", http.StatusForbidden)
		return
	}
	dstPath, ok := parseSafeDestination(r, r.Header.Get("Destination"))
	if !ok || dstPath == "" {
		http.Error(w, "invalid or cross-origin Destination header", http.StatusBadRequest)
		return
	}
	if dstPath == srcPath {
		http.Error(w, "source and destination are identical", http.StatusForbidden)
		return
	}

	files, err := h.listUserFiles(r.Context(), userID)
	if err != nil {
		http.Error(w, "failed to list files", http.StatusInternalServerError)
		return
	}

	overwrite := !strings.EqualFold(strings.TrimSpace(r.Header.Get("Overwrite")), "F")
	dstFile := findFileAtPath(files, dstPath)
	if dstFile != nil && !overwrite {
		http.Error(w, "destination exists and Overwrite=F", http.StatusPreconditionFailed)
		return
	}

	srcFile := findFileAtPath(files, srcPath)
	if srcFile == nil {
		// Handle empty virtual folder rename on MOVE.
		dirs := h.collectFolders(userID, files)
		if _, isDir := dirs[srcPath]; isDir && isMove {
			h.ensureVirtualFolder(userID, dstPath)
			for _, f := range files {
				if domain.MatchesFolderPrefix(f.FolderPath, srcPath) {
					suffix := strings.TrimPrefix(f.FolderPath, srcPath)
					newFolder := strings.Trim(dstPath+suffix, "/")
					if err := h.copyFileToFolder(r.Context(), userID, f, newFolder, f.Name); err == nil {
						_, _ = h.fileSvc.MoveToTrash(r.Context(), userID, f.ID)
					}
				}
			}
			h.removeVirtualFolderPrefix(userID, srcPath)
			w.WriteHeader(http.StatusCreated)
			return
		}
		http.Error(w, "source not found", http.StatusNotFound)
		return
	}

	srcFolder, _ := splitDAVFolderAndName(srcPath)
	dstFolder, dstName := splitDAVFolderAndName(dstPath)
	if dstName == "" {
		http.Error(w, "invalid destination filename", http.StatusBadRequest)
		return
	}

	// Fast path: in-place rename inside the exact same folder via UpdateMetadata!
	if isMove && srcFolder == dstFolder {
		if dstFile != nil {
			_, _ = h.fileSvc.MoveToTrash(r.Context(), userID, dstFile.ID)
		}
		if _, err := h.fileSvc.UpdateMetadata(r.Context(), userID, srcFile.ID, service.UpdateFileInput{Name: &dstName}); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if dstFile != nil {
			w.WriteHeader(http.StatusNoContent)
		} else {
			w.WriteHeader(http.StatusCreated)
		}
		return
	}

	// Cross-folder MOVE or COPY: stream plaintext via Download -> Upload.
	if err := h.copyFileToFolder(r.Context(), userID, *srcFile, dstFolder, dstName); err != nil {
		if errors.Is(err, domain.ErrPassphraseRequired) {
			http.Error(w, "client-encrypted files cannot be copied across folders via WebDAV", http.StatusLocked)
			return
		}
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	if isMove {
		_, _ = h.fileSvc.MoveToTrash(r.Context(), userID, srcFile.ID)
	}
	if dstFile != nil {
		w.WriteHeader(http.StatusNoContent)
	} else {
		w.WriteHeader(http.StatusCreated)
	}
}

func (h *Handler) copyFileToFolder(ctx context.Context, userID string, src domain.File, dstFolder, dstName string) error {
	dl, err := h.fileSvc.Download(ctx, userID, src.ID, "")
	if err != nil {
		return err
	}
	defer dl.Reader.Close()

	encMode := domain.EncryptionNone
	if h.fileSvc.Envelope() != nil && h.fileSvc.Envelope().HasMasterKey() {
		encMode = domain.EncryptionManaged
	}
	_, err = h.fileSvc.Upload(ctx, service.UploadInput{
		OwnerID:        userID,
		FileName:       dstName,
		FolderPath:     dstFolder,
		ContentType:    src.ContentType,
		Description:    src.Description,
		EncryptionMode: encMode,
		SyncPolicy:     src.SyncPolicy,
		ExpectedSize:   src.Size,
		Content:        dl.Reader,
	})
	if err == nil && dstFolder != "" {
		h.ensureVirtualFolder(userID, dstFolder)
	}
	return err
}

func (h *Handler) handleLock(w http.ResponseWriter, r *http.Request, userID, relPath string) {
	if r.Body != nil {
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, maxPropfindBodyBytes))
	}
	token, err := newLockToken()
	if err != nil {
		http.Error(w, "generate lock token", http.StatusInternalServerError)
		return
	}
	now := time.Now().UTC()
	h.mu.Lock()
	for k, v := range h.locks {
		if now.After(v.expiresAt) {
			delete(h.locks, k)
		}
	}
	if len(h.locks) < maxActiveLocks {
		h.locks[token] = lockEntry{
			token:     token,
			ownerID:   userID,
			path:      relPath,
			expiresAt: now.Add(lockTTL),
		}
	}
	h.mu.Unlock()

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	_ = xml.NewEncoder(&buf).Encode(davLockProp{
		XMLNS: "DAV:",
		LockDiscovery: davLockDiscovery{
			ActiveLock: davActiveLock{
				LockType:  davLockType{Write: &struct{}{}},
				LockScope: davLockScope{Exclusive: &struct{}{}},
				Depth:     "0",
				Timeout:   fmt.Sprintf("Second-%d", int(lockTTL.Seconds())),
				LockToken: davLockToken{Href: token},
			},
		},
	})
	w.Header().Set("Content-Type", "application/xml; charset=utf-8")
	w.Header().Set("Lock-Token", "<"+token+">")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(buf.Bytes())
}

func (h *Handler) handleUnlock(w http.ResponseWriter, r *http.Request, userID string) {
	rawTok := strings.TrimSpace(r.Header.Get("Lock-Token"))
	rawTok = strings.Trim(rawTok, "<>")
	if rawTok != "" {
		h.mu.Lock()
		if entry, ok := h.locks[rawTok]; ok && entry.ownerID == userID {
			delete(h.locks, rawTok)
		}
		h.mu.Unlock()
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) listUserFiles(ctx context.Context, userID string) ([]domain.File, error) {
	return h.fileSvc.ListFolderFiles(ctx, userID, "")
}

func (h *Handler) ensureVirtualFolder(ownerID, folder string) {
	clean, err := domain.SanitizeFolderPath(folder)
	if err != nil || clean == "" {
		return
	}
	now := time.Now().UTC()
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.folders[ownerID]
	if m == nil {
		m = make(map[string]time.Time)
		h.folders[ownerID] = m
	}
	parts := strings.Split(clean, "/")
	for i := 1; i <= len(parts); i++ {
		sub := strings.Join(parts[:i], "/")
		if _, ok := m[sub]; !ok {
			m[sub] = now
		}
	}
}

func (h *Handler) removeVirtualFolderPrefix(ownerID, prefix string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.folders[ownerID]
	for k := range m {
		if k == prefix || strings.HasPrefix(k, prefix+"/") {
			delete(m, k)
		}
	}
}

func (h *Handler) collectFolders(ownerID string, files []domain.File) map[string]time.Time {
	dirs := make(map[string]time.Time)
	h.mu.Lock()
	for k, ts := range h.folders[ownerID] {
		dirs[k] = ts
	}
	h.mu.Unlock()

	for _, f := range files {
		if f.FolderPath == "" {
			continue
		}
		parts := strings.Split(f.FolderPath, "/")
		for i := 1; i <= len(parts); i++ {
			sub := strings.Join(parts[:i], "/")
			if prev, ok := dirs[sub]; !ok || f.UpdatedAt.After(prev) {
				dirs[sub] = f.UpdatedAt.UTC()
			}
		}
	}
	return dirs
}

func (h *Handler) buildDirChildren(parent string, files []domain.File, dirs map[string]time.Time) []davResponse {
	var subDirNames []string
	for d := range dirs {
		if parentOf(d) == parent {
			subDirNames = append(subDirNames, d)
		}
	}
	sort.Strings(subDirNames)

	out := make([]davResponse, 0, len(subDirNames)+8)
	for _, d := range subDirNames {
		out = append(out, makeDirResponse(d, dirs[d]))
	}

	var childFiles []domain.File
	for _, f := range files {
		if f.FolderPath == parent {
			childFiles = append(childFiles, f)
		}
	}
	sort.Slice(childFiles, func(i, j int) bool { return childFiles[i].Name < childFiles[j].Name })
	for _, f := range childFiles {
		rel := f.Name
		if parent != "" {
			rel = parent + "/" + f.Name
		}
		out = append(out, makeFileResponse(rel, f))
	}
	return out
}

func findFileAtPath(files []domain.File, relPath string) *domain.File {
	folder, name := splitDAVFolderAndName(relPath)
	for i := range files {
		if files[i].FolderPath == folder && files[i].Name == name {
			return &files[i]
		}
	}
	return nil
}

// sanitizeDAVPath strips /dav prefix and validates strictly against path traversal ("..", null bytes, backslashes).
func sanitizeDAVPath(rawURLPath string) (string, bool) {
	if rawURLPath != Prefix && !strings.HasPrefix(rawURLPath, Prefix+"/") {
		return "", false
	}
	rel := strings.TrimPrefix(rawURLPath, Prefix)
	rel = strings.TrimPrefix(rel, "/")
	rel = strings.TrimSuffix(rel, "/")
	if rel == "" {
		return "", true
	}
	if strings.ContainsAny(rel, "\\\x00\r\n") {
		return "", false
	}
	parts := strings.Split(rel, "/")
	cleaned := make([]string, 0, len(parts))
	for _, seg := range parts {
		if seg == "" || seg == "." || seg == ".." {
			return "", false
		}
		if strings.Contains(seg, ":") {
			return "", false
		}
		cleaned = append(cleaned, seg)
	}
	return strings.Join(cleaned, "/"), true
}

func parseSafeDestination(r *http.Request, rawDest string) (string, bool) {
	rawDest = strings.TrimSpace(rawDest)
	if rawDest == "" {
		return "", false
	}
	if strings.HasPrefix(rawDest, "/") {
		unescaped, err := url.PathUnescape(rawDest)
		if err != nil {
			return "", false
		}
		return sanitizeDAVPath(unescaped)
	}
	u, err := url.Parse(rawDest)
	if err != nil || u.Host == "" {
		return "", false
	}
	if !strings.EqualFold(u.Host, r.Host) {
		return "", false
	}
	return sanitizeDAVPath(u.Path)
}

func splitDAVFolderAndName(relPath string) (folder, name string) {
	idx := strings.LastIndex(relPath, "/")
	if idx < 0 {
		return "", relPath
	}
	return relPath[:idx], relPath[idx+1:]
}

func parentOf(p string) string {
	idx := strings.LastIndex(p, "/")
	if idx < 0 {
		return ""
	}
	return p[:idx]
}

func encodeDAVHref(relPath string, isDir bool) string {
	if relPath == "" {
		return Prefix + "/"
	}
	parts := strings.Split(relPath, "/")
	for i, seg := range parts {
		parts[i] = url.PathEscape(seg)
	}
	href := Prefix + "/" + strings.Join(parts, "/")
	if isDir {
		href += "/"
	}
	return href
}

func makeDirResponse(relPath string, modTime time.Time) davResponse {
	display := "Go-Share"
	if relPath != "" {
		_, display = splitDAVFolderAndName(relPath)
	}
	return davResponse{
		Href: encodeDAVHref(relPath, true),
		PropStat: davPropStat{
			Prop: davProp{
				DisplayName:  display,
				ResourceType: davResourceType{Collection: &struct{}{}},
				LastModified: modTime.UTC().Format(http.TimeFormat),
			},
			Status: "HTTP/1.1 200 OK",
		},
	}
}

func makeFileResponse(relPath string, f domain.File) davResponse {
	ct := f.ContentType
	if ct == "" {
		ct = "application/octet-stream"
	}
	etag := ""
	if f.SHA256 != "" {
		etag = `"` + f.SHA256 + `"`
	}
	sizeStr := strconv.FormatInt(f.Size, 10)
	return davResponse{
		Href: encodeDAVHref(relPath, false),
		PropStat: davPropStat{
			Prop: davProp{
				DisplayName:   f.Name,
				ContentLength: sizeStr,
				ContentType:   ct,
				ETag:          etag,
				LastModified:  f.UpdatedAt.UTC().Format(http.TimeFormat),
			},
			Status: "HTTP/1.1 200 OK",
		},
	}
}

func newLockToken() (string, error) {
	id, err := domain.NewUUID()
	if err != nil {
		return "", err
	}
	return "opaquelocktoken:" + id, nil
}

// RFC 4918 XML serialization structs (safe encoding/xml — zero string interpolation / XML injection).
type davMultistatus struct {
	XMLName   xml.Name      `xml:"D:multistatus"`
	XMLNS     string        `xml:"xmlns:D,attr"`
	Responses []davResponse `xml:"D:response"`
}

type davResponse struct {
	Href     string      `xml:"D:href"`
	PropStat davPropStat `xml:"D:propstat"`
}

type davPropStat struct {
	Prop   davProp `xml:"D:prop"`
	Status string  `xml:"D:status"`
}

type davProp struct {
	DisplayName   string          `xml:"D:displayname,omitempty"`
	ResourceType  davResourceType `xml:"D:resourcetype"`
	ContentLength string          `xml:"D:getcontentlength,omitempty"`
	ContentType   string          `xml:"D:getcontenttype,omitempty"`
	ETag          string          `xml:"D:getetag,omitempty"`
	LastModified  string          `xml:"D:getlastmodified,omitempty"`
}

type davResourceType struct {
	Collection *struct{} `xml:"D:collection,omitempty"`
}

type davLockProp struct {
	XMLName       xml.Name         `xml:"D:prop"`
	XMLNS         string           `xml:"xmlns:D,attr"`
	LockDiscovery davLockDiscovery `xml:"D:lockdiscovery"`
}

type davLockDiscovery struct {
	ActiveLock davActiveLock `xml:"D:activelock"`
}

type davActiveLock struct {
	LockType  davLockType  `xml:"D:locktype"`
	LockScope davLockScope `xml:"D:lockscope"`
	Depth     string       `xml:"D:depth"`
	Timeout   string       `xml:"D:timeout"`
	LockToken davLockToken `xml:"D:locktoken"`
}

type davLockType struct {
	Write *struct{} `xml:"D:write,omitempty"`
}

type davLockScope struct {
	Exclusive *struct{} `xml:"D:exclusive,omitempty"`
}

type davLockToken struct {
	Href string `xml:"D:href"`
}
