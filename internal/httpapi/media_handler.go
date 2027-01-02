package httpapi

import (
	"bytes"
	"container/list"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"image"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"path"
	"strconv"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
	"go-share/internal/mesh"
	"go-share/internal/service"
)

const (
	defaultStreamTTL       = 4 * time.Hour
	maxStreamTTL           = 24 * time.Hour
	maxStreamGrants        = 1024
	maxStreamGrantsPerUser = 64
	maxThumbSourceBytes    = 32 << 20   // 32 MiB cap for compressed image input
	maxThumbDimension      = 8192       // Max single image dimension (8192 px)
	maxThumbPixels         = 25_000_000 // 25 MP decompression-bomb pixel ceiling
	maxDirectWebPBytes     = 2 << 20    // 2 MiB cap for passthrough WebP thumbnails
	maxCachedThumbEntries  = 128
)

type streamGrant struct {
	userID    string
	fileID    string
	expiresAt time.Time
	oneTime   bool
}

type thumbCacheEntry struct {
	key         string
	contentType string
	data        []byte
}

type mediaHandler struct {
	svc            *service.FileService
	meshCatalog    *mesh.CatalogService
	publicBaseURL  string
	trustedProxies []netip.Prefix
	reachableURLs  func() []string
	logger         *slog.Logger

	grantMu sync.Mutex
	grants  map[string]streamGrant

	thumbMu    sync.Mutex
	thumbLRU   *list.List
	thumbIndex map[string]*list.Element
}

func newMediaHandler(svc *service.FileService, meshCatalog *mesh.CatalogService, reachableURLs func() []string, publicBaseURL string, trustedProxies []netip.Prefix, logger *slog.Logger) *mediaHandler {
	return &mediaHandler{
		svc:            svc,
		meshCatalog:    meshCatalog,
		publicBaseURL:  publicBaseURL,
		trustedProxies: trustedProxies,
		reachableURLs:  reachableURLs,
		logger:         logger,
		grants:         make(map[string]streamGrant),
		thumbLRU:       list.New(),
		thumbIndex:     make(map[string]*list.Element),
	}
}

// issueStreamToken serves POST /api/v1/files/{id}/stream-token (Bearer), creating a compact
// 256-bit single-file URL token suitable for <video>/<audio>, VLC, MPV, and AirPlay seeking.
func (h *mediaHandler) issueStreamToken(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	userID := UserIDFromContext(r.Context())
	file, err := h.svc.GetMetadata(r.Context(), userID, fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !file.IsActive() {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}
	if file.EncryptionMode != domain.EncryptionManaged && file.EncryptionMode != domain.EncryptionNone {
		writeError(w, r, http.StatusBadRequest, "stream_requires_passphrase", "direct stream URLs are only available for managed or unencrypted files", "")
		return
	}

	var in struct {
		TTLSeconds int64 `json:"ttl_seconds,omitempty"`
	}
	if r.ContentLength != 0 {
		if err := decodeJSON(r, &in, 8<<10); err != nil {
			writeDomainError(w, r, h.logger, err)
			return
		}
	}
	ttl := defaultStreamTTL
	if in.TTLSeconds > 0 {
		ttl = time.Duration(in.TTLSeconds) * time.Second
		if ttl > maxStreamTTL {
			ttl = maxStreamTTL
		}
	}

	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	exp := time.Now().UTC().Add(ttl)

	h.grantMu.Lock()
	h.pruneGrantsLocked(time.Now().UTC())
	h.enforceGrantLimitsLocked(userID)
	h.grants[tok] = streamGrant{userID: userID, fileID: fileID, expiresAt: exp}
	h.grantMu.Unlock()

	streamPath := "/api/v1/stream/" + tok
	streamURL := preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies) + streamPath
	w.Header().Set("Cache-Control", "no-store")
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":       tok,
		"stream_path": streamPath,
		"stream_url":  streamURL,
		"expires_at":  exp,
	})
}

func (h *mediaHandler) issueOneTimeGrant(r *http.Request, userID, fileID string, ttl time.Duration) (downloadURL string, expiresAt time.Time, err error) {
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	var raw [32]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", time.Time{}, err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw[:])
	exp := time.Now().UTC().Add(ttl)

	h.grantMu.Lock()
	h.pruneGrantsLocked(time.Now().UTC())
	h.enforceGrantLimitsLocked(userID)
	h.grants[tok] = streamGrant{userID: userID, fileID: fileID, expiresAt: exp, oneTime: true}
	h.grantMu.Unlock()

	streamPath := "/api/v1/stream/" + tok + "?download=1"
	downloadURL = preferredShareBaseURL(r, currentURLs(h.reachableURLs), h.publicBaseURL, h.trustedProxies) + streamPath
	return downloadURL, exp, nil
}

func (h *mediaHandler) lookupGrant(tok string, consume bool) (streamGrant, bool) {
	now := time.Now().UTC()
	h.grantMu.Lock()
	defer h.grantMu.Unlock()
	g, ok := h.grants[tok]
	if !ok {
		return streamGrant{}, false
	}
	if now.After(g.expiresAt) {
		delete(h.grants, tok)
		return streamGrant{}, false
	}
	if g.oneTime && consume {
		delete(h.grants, tok)
	}
	return g, true
}

func (h *mediaHandler) pruneGrantsLocked(now time.Time) {
	for k, g := range h.grants {
		if now.After(g.expiresAt) {
			delete(h.grants, k)
		}
	}
}

func (h *mediaHandler) enforceGrantLimitsLocked(userID string) {
	for {
		userCount := 0
		var oldestUserKey string
		var oldestUserExp time.Time
		for k, g := range h.grants {
			if g.userID == userID {
				userCount++
				if oldestUserKey == "" || g.expiresAt.Before(oldestUserExp) {
					oldestUserKey = k
					oldestUserExp = g.expiresAt
				}
			}
		}
		if userCount < maxStreamGrantsPerUser || oldestUserKey == "" {
			break
		}
		delete(h.grants, oldestUserKey)
	}
	for len(h.grants) >= maxStreamGrants {
		var oldestKey string
		var oldestExp time.Time
		for k, g := range h.grants {
			if oldestKey == "" || g.expiresAt.Before(oldestExp) {
				oldestKey = k
				oldestExp = g.expiresAt
			}
		}
		if oldestKey == "" {
			break
		}
		delete(h.grants, oldestKey)
	}
}

// streamByToken serves GET/HEAD /api/v1/stream/{token} with inline Content-Disposition and full
// O(1) HTTP Range (206 Partial Content) seeking across both local and mesh-proxied replicas.
func (h *mediaHandler) streamByToken(w http.ResponseWriter, r *http.Request) {
	tok := strings.TrimSpace(PathParam(r, "token"))
	if tok == "" {
		writeError(w, r, http.StatusUnauthorized, "invalid_stream_token", "invalid or expired stream token", "")
		return
	}
	grant, ok := h.lookupGrant(tok, r.Method == http.MethodGet)
	if !ok {
		writeError(w, r, http.StatusUnauthorized, "invalid_stream_token", "invalid or expired stream token", "")
		return
	}

	file, err := h.svc.GetMetadata(r.Context(), grant.userID, grant.fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !file.IsActive() {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}
	isDownload := r.URL.Query().Get("download") == "1"
	if file.StorageKey == "" {
		if h.meshCatalog == nil {
			writeDomainError(w, r, h.logger, domain.ErrNotFound)
			return
		}
		_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
		safeW := newSafeProxyResponseWriter(w, file.Name, !isDownload)
		if err := h.meshCatalog.ProxyDownload(r.Context(), safeW, r, grant.userID, file); err != nil {
			writeDomainError(w, r, h.logger, err)
		}
		return
	}
	res, err := h.svc.Download(r.Context(), grant.userID, grant.fileID, "")
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if isDownload {
		streamDownload(w, r, h.logger, res)
		return
	}
	streamMediaInline(w, r, h.logger, res)
}

// thumbnail serves GET /api/v1/files/{id}/thumbnail?w=360 (Bearer), returning a fast downscaled
// JPEG preview for PNG/JPEG/GIF images (cached in memory), or 204 No Content for non-image files.
func (h *mediaHandler) thumbnail(w http.ResponseWriter, r *http.Request) {
	fileID := PathParam(r, "id")
	if !domain.IsValidUUID(fileID) {
		writeError(w, r, http.StatusBadRequest, "validation_error", "invalid file id", "id")
		return
	}
	userID := UserIDFromContext(r.Context())
	file, err := h.svc.GetMetadata(r.Context(), userID, fileID)
	if err != nil {
		writeDomainError(w, r, h.logger, err)
		return
	}
	if !file.IsActive() {
		writeDomainError(w, r, h.logger, domain.ErrNotFound)
		return
	}
	if file.StorageKey == "" || (file.EncryptionMode != domain.EncryptionManaged && file.EncryptionMode != domain.EncryptionNone) {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	width := 360
	if rawW := strings.TrimSpace(r.URL.Query().Get("w")); rawW != "" {
		if parsed, err := strconv.Atoi(rawW); err == nil {
			if parsed < 64 {
				parsed = 64
			} else if parsed > 640 {
				parsed = 640
			}
			width = parsed
		}
	}

	ct := strings.ToLower(strings.TrimSpace(file.ContentType))
	ext := strings.ToLower(path.Ext(file.Name))
	isWebP := ct == "image/webp" || ext == ".webp"
	isDecodable := ct == "image/jpeg" || ct == "image/png" || ct == "image/gif" ||
		ext == ".jpg" || ext == ".jpeg" || ext == ".png" || ext == ".gif"

	if !isDecodable && !isWebP {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if file.Size > maxThumbSourceBytes {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	cacheKey := file.ID + ":" + file.SHA256 + ":" + strconv.Itoa(width)
	if entry, ok := h.getThumbCache(cacheKey); ok {
		writeThumbResponse(w, entry.contentType, entry.data)
		return
	}

	res, err := h.svc.Download(r.Context(), userID, fileID, "")
	if err != nil {
		if errors.Is(err, domain.ErrNotFound) {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		writeDomainError(w, r, h.logger, err)
		return
	}
	defer res.Reader.Close()

	if isWebP {
		if file.Size > maxDirectWebPBytes {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		raw, err := io.ReadAll(io.LimitReader(res.Reader, maxDirectWebPBytes+1))
		if err != nil || int64(len(raw)) > maxDirectWebPBytes {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		h.putThumbCache(thumbCacheEntry{key: cacheKey, contentType: "image/webp", data: raw})
		writeThumbResponse(w, "image/webp", raw)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(res.Reader, maxThumbSourceBytes+1))
	if err != nil || int64(len(raw)) > maxThumbSourceBytes {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	cfg, _, err := image.DecodeConfig(bytes.NewReader(raw))
	if err != nil || cfg.Width <= 0 || cfg.Height <= 0 ||
		cfg.Width > maxThumbDimension || cfg.Height > maxThumbDimension ||
		int64(cfg.Width)*int64(cfg.Height) > maxThumbPixels {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	img, _, err := image.Decode(bytes.NewReader(raw))
	if err != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	resized := resizeImageAspect(img, width)
	var out bytes.Buffer
	if err := jpeg.Encode(&out, resized, &jpeg.Options{Quality: 80}); err != nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	data := out.Bytes()
	h.putThumbCache(thumbCacheEntry{key: cacheKey, contentType: "image/jpeg", data: data})
	writeThumbResponse(w, "image/jpeg", data)
}

func writeThumbResponse(w http.ResponseWriter, contentType string, data []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.Header().Set("Cache-Control", "private, max-age=3600")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (h *mediaHandler) getThumbCache(key string) (thumbCacheEntry, bool) {
	h.thumbMu.Lock()
	defer h.thumbMu.Unlock()
	if el, ok := h.thumbIndex[key]; ok {
		h.thumbLRU.MoveToFront(el)
		return el.Value.(thumbCacheEntry), true
	}
	return thumbCacheEntry{}, false
}

func (h *mediaHandler) putThumbCache(entry thumbCacheEntry) {
	h.thumbMu.Lock()
	defer h.thumbMu.Unlock()
	if el, ok := h.thumbIndex[entry.key]; ok {
		el.Value = entry
		h.thumbLRU.MoveToFront(el)
		return
	}
	el := h.thumbLRU.PushFront(entry)
	h.thumbIndex[entry.key] = el
	for h.thumbLRU.Len() > maxCachedThumbEntries {
		back := h.thumbLRU.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(thumbCacheEntry)
		delete(h.thumbIndex, evicted.key)
		h.thumbLRU.Remove(back)
	}
}

// resizeImageAspect downscales src so its longest side fits within maxDim using fast bilinear sampling.
func resizeImageAspect(src image.Image, maxDim int) image.Image {
	b := src.Bounds()
	srcW, srcH := b.Dx(), b.Dy()
	if srcW <= 0 || srcH <= 0 || (srcW <= maxDim && srcH <= maxDim) {
		return src
	}
	var dstW, dstH int
	if srcW >= srcH {
		dstW = maxDim
		dstH = max(1, (srcH*maxDim)/srcW)
	} else {
		dstH = maxDim
		dstW = max(1, (srcW*maxDim)/srcH)
	}

	dst := image.NewRGBA(image.Rect(0, 0, dstW, dstH))
	xRatio := float64(srcW) / float64(dstW)
	yRatio := float64(srcH) / float64(dstH)

	for y := 0; y < dstH; y++ {
		sy := float64(y)*yRatio + float64(b.Min.Y)
		y0 := int(sy)
		y1 := min(y0+1, b.Max.Y-1)
		fy := sy - float64(y0)
		for x := 0; x < dstW; x++ {
			sx := float64(x)*xRatio + float64(b.Min.X)
			x0 := int(sx)
			x1 := min(x0+1, b.Max.X-1)
			fx := sx - float64(x0)

			r00, g00, b00, _ := src.At(x0, y0).RGBA()
			r10, g10, b10, _ := src.At(x1, y0).RGBA()
			r01, g01, b01, _ := src.At(x0, y1).RGBA()
			r11, g11, b11, _ := src.At(x1, y1).RGBA()

			w00 := (1 - fx) * (1 - fy)
			w10 := fx * (1 - fy)
			w01 := (1 - fx) * fy
			w11 := fx * fy

			r := uint8((w00*float64(r00) + w10*float64(r10) + w01*float64(r01) + w11*float64(r11)) / 257.0)
			g := uint8((w00*float64(g00) + w10*float64(g10) + w01*float64(g01) + w11*float64(g11)) / 257.0)
			bl := uint8((w00*float64(b00) + w10*float64(b10) + w01*float64(b01) + w11*float64(b11)) / 257.0)

			off := dst.PixOffset(x, y)
			dst.Pix[off+0] = r
			dst.Pix[off+1] = g
			dst.Pix[off+2] = bl
			dst.Pix[off+3] = 255
		}
	}
	return dst
}
