package localsend

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"time"

	"go-share/internal/audit"
	"go-share/internal/domain"
	"go-share/internal/events"
	"go-share/internal/service"
)

type sessionState int

const (
	sessionPending sessionState = iota
	sessionAccepted
	sessionDeclined
	sessionCancelled
	sessionCompleted
)

type sessionFile struct {
	id            string
	sanitizedName string
	declaredSize  int64
	fileType      string
	token         string
	consumed      bool
	uploaded      bool
}

type uploadSession struct {
	id            string
	ownerID       string
	senderAlias   string
	senderModel   string
	senderIP      string
	targetFolder  string
	state         sessionState
	files         map[string]*sessionFile
	uploadedCount int
	createdAt     time.Time
	expiresAt     time.Time
	decisionCh    chan bool
	ctx           context.Context
	cancel        context.CancelFunc
}

func (b *Bridge) pureLANMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Strictly inspect direct socket RemoteAddr — never trust X-Forwarded-For,
		// and always enforce pure-LAN DefaultPrivateCIDRs() even if --wan=overlay is active.
		addr, ok := parseDirectPeerAddr(r.RemoteAddr)
		if !ok || !IsPureLANAddr(addr) {
			if b.deps.Logger != nil {
				b.deps.Logger.Warn("blocked non-LAN request on LocalSend listener",
					"remote_addr", r.RemoteAddr,
					"method", r.Method,
					"path", r.URL.Path,
				)
			}
			writeLocalSendJSON(w, http.StatusForbidden, map[string]string{
				"message": "LocalSend bridge is restricted to pure-LAN addresses",
			})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (b *Bridge) handleInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeLocalSendJSON(w, http.StatusMethodNotAllowed, map[string]string{"message": "method not allowed"})
		return
	}
	writeLocalSendJSON(w, http.StatusOK, b.selfAnnouncement(false))
}

func (b *Bridge) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalSendJSON(w, http.StatusMethodNotAllowed, map[string]string{"message": "method not allowed"})
		return
	}
	var peerAnn Announcement
	if err := decodeLocalSendJSON(r, &peerAnn, 32<<10); err != nil {
		writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "invalid registration payload"})
		return
	}
	if peerAddr, ok := parseDirectPeerAddr(r.RemoteAddr); ok {
		b.RecordPeer(peerAddr.String(), peerAnn)
	}
	writeLocalSendJSON(w, http.StatusOK, b.selfAnnouncement(false))
}

func (b *Bridge) handlePrepareUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalSendJSON(w, http.StatusMethodNotAllowed, map[string]string{"message": "method not allowed"})
		return
	}
	if b.deps.FileService == nil || b.deps.UserRepo == nil {
		writeLocalSendJSON(w, http.StatusServiceUnavailable, map[string]string{"message": "vault service unavailable"})
		return
	}

	peerAddr, _ := parseDirectPeerAddr(r.RemoteAddr)
	remoteIP := peerAddr.String()

	b.mu.RLock()
	configuredPIN := b.pin
	autoAccept := b.autoAccept
	targetFolder := b.targetFolder
	maxUploadBytes := b.maxUploadBytes
	approvalTimeout := b.approvalTimeout
	runCtx := b.runCtx
	b.mu.RUnlock()

	if runCtx == nil {
		writeLocalSendJSON(w, http.StatusServiceUnavailable, map[string]string{"message": "LocalSend bridge is stopping"})
		return
	}

	// Enforce 10/min/IP rate limit on PIN failures & validate optional PIN in constant time.
	if configuredPIN != "" {
		if b.isPINRateLimited(remoteIP) {
			w.Header().Set("Retry-After", "60")
			writeLocalSendJSON(w, http.StatusTooManyRequests, map[string]string{"message": "too many invalid PIN attempts"})
			return
		}
		gotPIN := strings.TrimSpace(r.URL.Query().Get("pin"))
		if !constantTimeSecretEqual(gotPIN, configuredPIN) {
			b.recordPINFailure(remoteIP)
			writeLocalSendJSON(w, http.StatusUnauthorized, map[string]string{"message": "invalid PIN"})
			return
		}
	}

	// Per-IP prepare-upload creation rate limit (20/min/IP), evaluated after PIN validation
	// so invalid PINs continue to enforce the 10-attempt 401 -> 11th 429 contract.
	if !b.allowPrepareUpload(remoteIP) {
		w.Header().Set("Retry-After", "60")
		writeLocalSendJSON(w, http.StatusTooManyRequests, map[string]string{"message": "too many transfer requests"})
		return
	}

	// Fast-path session cap check before decoding payload or generating upload tokens.
	if b.isAtSessionCapacity(remoteIP, autoAccept) {
		w.Header().Set("Retry-After", "60")
		writeLocalSendJSON(w, http.StatusTooManyRequests, map[string]string{"message": "too many concurrent transfer sessions"})
		return
	}

	var req PrepareUploadRequest
	if err := decodeLocalSendJSON(r, &req, 1<<20); err != nil {
		writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "invalid prepare-upload payload"})
		return
	}
	if len(req.Files) == 0 {
		writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "at least one file is required"})
		return
	}
	if len(req.Files) > MaxFilesPerSession {
		writeLocalSendJSON(w, http.StatusRequestEntityTooLarge, map[string]string{
			"message": fmt.Sprintf("too many files in session (max %d)", MaxFilesPerSession),
		})
		return
	}

	ownerID, adminIDs, err := b.resolveVaultAdmins(r.Context())
	if err != nil {
		writeLocalSendJSON(w, http.StatusServiceUnavailable, map[string]string{"message": err.Error()})
		return
	}

	// Opportunistically track sender if it advertised a valid LocalSend listener port.
	if req.Info.Alias != "" && req.Info.Port > 0 && req.Info.Port <= 65535 {
		b.RecordPeer(remoteIP, req.Info)
	}

	// Validate & sanitize every offered file and accumulate total size.
	files := make(map[string]*sessionFile, len(req.Files))
	tokens := make(map[string]string, len(req.Files))
	fileSummaries := make([]map[string]any, 0, len(req.Files))
	var totalBytes int64

	// Deterministic iteration order for summaries.
	keys := make([]string, 0, len(req.Files))
	for k := range req.Files {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	for _, fileKey := range keys {
		meta := req.Files[fileKey]
		fileID := strings.TrimSpace(fileKey)
		if fileID == "" {
			fileID = strings.TrimSpace(meta.ID)
		}
		if fileID == "" || len(fileID) > 128 {
			writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "invalid file id"})
			return
		}
		cleanName := SanitizeFileName(meta.FileName)
		if cleanName == "" {
			writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "invalid filename"})
			return
		}
		if meta.Size < 0 {
			writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "invalid negative file size"})
			return
		}
		if maxUploadBytes > 0 && meta.Size > maxUploadBytes {
			writeLocalSendJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"message": "file exceeds MAX_UPLOAD_BYTES"})
			return
		}
		if meta.Size > (1<<62)-totalBytes {
			writeLocalSendJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"message": "total upload size overflow"})
			return
		}
		totalBytes += meta.Size

		tok, err := generateRandomHex(32)
		if err != nil {
			writeLocalSendJSON(w, http.StatusInternalServerError, map[string]string{"message": "failed to generate upload token"})
			return
		}
		fileType := strings.TrimSpace(meta.FileType)
		if fileType == "" {
			fileType = "application/octet-stream"
		}
		files[fileID] = &sessionFile{
			id:            fileID,
			sanitizedName: cleanName,
			declaredSize:  meta.Size,
			fileType:      fileType,
			token:         tok,
		}
		tokens[fileID] = tok
		fileSummaries = append(fileSummaries, map[string]any{
			"name":       cleanName,
			"size_bytes": meta.Size,
		})
	}

	if err := b.deps.FileService.CheckQuota(r.Context(), ownerID, totalBytes); err != nil {
		if errors.Is(err, domain.ErrQuotaExceeded) {
			writeLocalSendJSON(w, http.StatusInsufficientStorage, map[string]string{"message": "storage quota exceeded"})
			return
		}
		writeLocalSendJSON(w, http.StatusInternalServerError, map[string]string{"message": "failed to verify storage quota"})
		return
	}

	sessionID, err := domain.NewUUID()
	if err != nil {
		writeLocalSendJSON(w, http.StatusInternalServerError, map[string]string{"message": "failed to allocate session"})
		return
	}

	senderAlias := strings.TrimSpace(req.Info.Alias)
	if senderAlias == "" {
		senderAlias = remoteIP
	}
	now := b.now().UTC()

	// Enforce explicit global and per-IP session caps atomically under b.sessionsMu
	// before allocating session state or publishing localsend.incoming SSE events.
	b.sessionsMu.Lock()
	b.sweepExpiredSessionsLocked(now)
	if b.exceedsSessionCapsLocked(remoteIP, autoAccept) {
		b.sessionsMu.Unlock()
		w.Header().Set("Retry-After", "60")
		writeLocalSendJSON(w, http.StatusTooManyRequests, map[string]string{"message": "too many concurrent transfer sessions"})
		return
	}

	sessCtx, sessCancel := context.WithCancel(runCtx)

	initialState := sessionPending
	expiresAt := now.Add(approvalTimeout)
	if autoAccept {
		initialState = sessionAccepted
		expiresAt = now.Add(SessionTTL)
	}

	sess := &uploadSession{
		id:           sessionID,
		ownerID:      ownerID,
		senderAlias:  senderAlias,
		senderModel:  strings.TrimSpace(req.Info.DeviceModel),
		senderIP:     remoteIP,
		targetFolder: targetFolder,
		state:        initialState,
		files:        files,
		createdAt:    now,
		expiresAt:    expiresAt,
		decisionCh:   make(chan bool, 1),
		ctx:          sessCtx,
		cancel:       sessCancel,
	}

	b.sessions[sessionID] = sess
	b.sessionsMu.Unlock()

	// Publish SSE localsend.incoming strictly to vault admin user(s).
	if b.deps.EventBroker != nil {
		payload := map[string]any{
			"session_id":        sessionID,
			"sender_alias":      senderAlias,
			"sender_model":      sess.senderModel,
			"sender_ip":         remoteIP,
			"file_count":        len(files),
			"total_bytes":       totalBytes,
			"files":             fileSummaries,
			"requires_approval": !autoAccept,
			"expires_at":        expiresAt,
		}
		for _, adminID := range adminIDs {
			b.deps.EventBroker.Publish(events.Event{
				Type:   events.TypeLocalSendIncoming,
				UserID: adminID,
				Data:   payload,
			})
		}
	}

	if !autoAccept {
		timer := time.NewTimer(approvalTimeout)
		defer timer.Stop()

		select {
		case accepted := <-sess.decisionCh:
			if !accepted {
				b.finalizeSession(sessionID, sessionDeclined)
				writeLocalSendJSON(w, http.StatusForbidden, map[string]string{"message": "transfer declined by host"})
				return
			}
			// Extend TTL now that admin accepted the session.
			b.sessionsMu.Lock()
			if s, ok := b.sessions[sessionID]; ok && s.state == sessionAccepted {
				s.expiresAt = b.now().UTC().Add(SessionTTL)
			}
			b.sessionsMu.Unlock()
		case <-timer.C:
			// Check atomically whether an admin already accepted right at the timeout boundary.
			b.sessionsMu.Lock()
			if s, ok := b.sessions[sessionID]; ok && s.state == sessionAccepted {
				s.expiresAt = b.now().UTC().Add(SessionTTL)
				b.sessionsMu.Unlock()
			} else {
				b.sessionsMu.Unlock()
				b.finalizeSession(sessionID, sessionDeclined)
				writeLocalSendJSON(w, http.StatusForbidden, map[string]string{"message": "transfer approval timed out"})
				return
			}
		case <-r.Context().Done():
			b.finalizeSession(sessionID, sessionCancelled)
			return
		case <-runCtx.Done():
			b.finalizeSession(sessionID, sessionCancelled)
			writeLocalSendJSON(w, http.StatusServiceUnavailable, map[string]string{"message": "LocalSend bridge stopped"})
			return
		}
	}

	writeLocalSendJSON(w, http.StatusOK, PrepareUploadResponse{
		SessionID: sessionID,
		Files:     tokens,
	})
}

// DecideSession resolves a pending ask-first LocalSend session from the admin UI.
// Returns "accepted" or "declined", ErrSessionAlreadyResolved (409) if already resolved,
// or ErrSessionNotFound (404) if unknown.
func (b *Bridge) DecideSession(sessionID string, accept bool) (string, error) {
	id := strings.TrimSpace(sessionID)
	if id == "" {
		return "", ErrSessionNotFound
	}

	b.sessionsMu.Lock()
	sess, ok := b.sessions[id]
	if !ok {
		if _, wasResolved := b.resolved[id]; wasResolved {
			b.sessionsMu.Unlock()
			return "", ErrSessionAlreadyResolved
		}
		b.sessionsMu.Unlock()
		return "", ErrSessionNotFound
	}
	if sess.state != sessionPending {
		b.sessionsMu.Unlock()
		return "", ErrSessionAlreadyResolved
	}

	status := "declined"
	if accept {
		sess.state = sessionAccepted
		status = "accepted"
	} else {
		sess.state = sessionDeclined
	}
	ch := sess.decisionCh
	b.sessionsMu.Unlock()

	select {
	case ch <- accept:
	default:
	}
	return status, nil
}

func (b *Bridge) handleUpload(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalSendJSON(w, http.StatusMethodNotAllowed, map[string]string{"message": "method not allowed"})
		return
	}
	if b.deps.FileService == nil {
		writeLocalSendJSON(w, http.StatusServiceUnavailable, map[string]string{"message": "vault service unavailable"})
		return
	}

	q := r.URL.Query()
	sessionID := strings.TrimSpace(q.Get("sessionId"))
	fileID := strings.TrimSpace(q.Get("fileId"))
	token := strings.TrimSpace(q.Get("token"))
	if sessionID == "" || fileID == "" || token == "" {
		writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "sessionId, fileId, and token are required"})
		return
	}

	// Atomically verify session, file, constant-time token, and single-use consumption.
	var (
		ownerID      string
		targetFolder string
		senderAlias  string
		fileName     string
		fileType     string
		declaredSize int64
		sessCtx      context.Context
	)
	b.sessionsMu.Lock()
	sess, ok := b.sessions[sessionID]
	if !ok || sess.state != sessionAccepted || b.now().UTC().After(sess.expiresAt) {
		b.sessionsMu.Unlock()
		writeLocalSendJSON(w, http.StatusForbidden, map[string]string{"message": "invalid or inactive upload session"})
		return
	}
	sf, ok := sess.files[fileID]
	if !ok || !constantTimeSecretEqual(token, sf.token) || sf.consumed {
		b.sessionsMu.Unlock()
		writeLocalSendJSON(w, http.StatusForbidden, map[string]string{"message": "invalid or already used upload token"})
		return
	}
	// Mark single-use token consumed immediately before streaming to prevent concurrent replay.
	sf.consumed = true
	ownerID = sess.ownerID
	targetFolder = sess.targetFolder
	senderAlias = sess.senderAlias
	fileName = sf.sanitizedName
	fileType = sf.fileType
	declaredSize = sf.declaredSize
	sessCtx = sess.ctx
	b.sessionsMu.Unlock()

	b.mu.RLock()
	maxUploadBytes := b.maxUploadBytes
	idleTimeout := b.idleReadTimeout
	b.mu.RUnlock()

	// Clear write timeout and apply rolling 2-minute idle read deadline + declared-size MaxBytesReader (+ 4 KiB).
	_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
	maxAllowed := declaredSize + UploadSizeOverheadBytes
	if maxUploadBytes > 0 && maxAllowed > maxUploadBytes {
		maxAllowed = maxUploadBytes
	}
	idleBody := wrapIdleReadDeadline(w, r.Body, idleTimeout)
	limitedBody := http.MaxBytesReader(w, idleBody, maxAllowed)

	// Tie upload cancellation to both client request context and session/bridge cancellation.
	uploadCtx, cancelUpload := context.WithCancel(r.Context())
	defer cancelUpload()
	stopWatch := context.AfterFunc(sessCtx, cancelUpload)
	defer stopWatch()

	uploaded, err := b.deps.FileService.Upload(uploadCtx, service.UploadInput{
		OwnerID:        ownerID,
		FileName:       fileName,
		FolderPath:     targetFolder,
		ContentType:    fileType,
		Description:    fmt.Sprintf("Received via LocalSend from %s", senderAlias),
		EncryptionMode: domain.EncryptionManaged,
		ExpectedSize:   declaredSize,
		Content:        limitedBody,
	})
	if err != nil {
		var maxErr *http.MaxBytesError
		switch {
		case errors.As(err, &maxErr), errors.Is(err, domain.ErrTooLarge):
			writeLocalSendJSON(w, http.StatusRequestEntityTooLarge, map[string]string{"message": "upload exceeds declared size limit"})
		case errors.Is(err, domain.ErrQuotaExceeded):
			writeLocalSendJSON(w, http.StatusInsufficientStorage, map[string]string{"message": "storage quota exceeded"})
		case errors.Is(err, context.Canceled):
			writeLocalSendJSON(w, http.StatusForbidden, map[string]string{"message": "upload session cancelled"})
		default:
			if b.deps.Logger != nil {
				b.deps.Logger.Error("LocalSend encrypted ingest failed",
					"session_id", sessionID,
					"file_id", fileID,
					"error", err,
				)
			}
			writeLocalSendJSON(w, http.StatusInternalServerError, map[string]string{"message": "failed to store uploaded file"})
		}
		return
	}

	peerAddr, _ := parseDirectPeerAddr(r.RemoteAddr)
	if b.deps.AuditLog != nil {
		_, _ = b.deps.AuditLog.Record(audit.RecordInput{
			ActorID:  ownerID,
			Action:   "localsend_receive",
			TargetID: uploaded.ID,
			RemoteIP: peerAddr.String(),
			Detail:   fmt.Sprintf("sender=%s file=%s size=%d folder=%s", senderAlias, uploaded.Name, uploaded.Size, uploaded.FolderPath),
		})
	}

	var (
		sessionDone  bool
		totalFiles   int
		doneFolder   string
		doneSender   string
		doneOwnerID  string
	)
	b.sessionsMu.Lock()
	if s, exists := b.sessions[sessionID]; exists {
		if f, ok := s.files[fileID]; ok && !f.uploaded {
			f.uploaded = true
			s.uploadedCount++
		}
		if s.uploadedCount >= len(s.files) {
			sessionDone = true
			totalFiles = s.uploadedCount
			doneFolder = s.targetFolder
			doneSender = s.senderAlias
			doneOwnerID = s.ownerID
			s.state = sessionCompleted
			s.cancel()
			delete(b.sessions, sessionID)
			b.recordResolvedLocked(sessionID)
		}
	}
	b.sessionsMu.Unlock()

	if sessionDone && b.deps.EventBroker != nil {
		b.deps.EventBroker.Publish(events.Event{
			Type:   events.TypeLocalSendCompleted,
			UserID: doneOwnerID,
			Data: map[string]any{
				"session_id":   sessionID,
				"sender_alias": doneSender,
				"file_count":   totalFiles,
				"folder_path":  doneFolder,
			},
		})
	}

	writeLocalSendJSON(w, http.StatusOK, map[string]any{"status": "ok"})
}

func (b *Bridge) handleCancel(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeLocalSendJSON(w, http.StatusMethodNotAllowed, map[string]string{"message": "method not allowed"})
		return
	}
	sessionID := strings.TrimSpace(r.URL.Query().Get("sessionId"))
	if sessionID == "" {
		writeLocalSendJSON(w, http.StatusBadRequest, map[string]string{"message": "sessionId is required"})
		return
	}
	peerAddr, ok := parseDirectPeerAddr(r.RemoteAddr)
	if !ok {
		writeLocalSendJSON(w, http.StatusForbidden, map[string]string{"message": "invalid peer address"})
		return
	}
	if !b.cancelSessionForIP(sessionID, peerAddr.String()) {
		writeLocalSendJSON(w, http.StatusForbidden, map[string]string{"message": "cannot cancel transfer session owned by another peer"})
		return
	}
	writeLocalSendJSON(w, http.StatusOK, map[string]any{"status": "cancelled"})
}

func (b *Bridge) cancelSessionForIP(sessionID, callerIP string) bool {
	b.sessionsMu.Lock()
	sess, ok := b.sessions[sessionID]
	if !ok {
		b.sessionsMu.Unlock()
		return true
	}
	if sess.senderIP != callerIP {
		b.sessionsMu.Unlock()
		return false
	}
	wasPending := sess.state == sessionPending
	sess.state = sessionCancelled
	sess.cancel()
	delete(b.sessions, sessionID)
	b.recordResolvedLocked(sessionID)
	ch := sess.decisionCh
	b.sessionsMu.Unlock()
	if wasPending {
		select {
		case ch <- false:
		default:
		}
	}
	return true
}

func (b *Bridge) isAtSessionCapacity(remoteIP string, autoAccept bool) bool {
	now := b.now().UTC()
	b.sessionsMu.Lock()
	defer b.sessionsMu.Unlock()
	b.sweepExpiredSessionsLocked(now)
	return b.exceedsSessionCapsLocked(remoteIP, autoAccept)
}

func (b *Bridge) exceedsSessionCapsLocked(remoteIP string, autoAccept bool) bool {
	if len(b.sessions) >= MaxActiveSessions {
		return true
	}
	var ipActive, ipPending int
	for _, existing := range b.sessions {
		if existing.senderIP == remoteIP {
			ipActive++
			if existing.state == sessionPending {
				ipPending++
			}
		}
	}
	if !autoAccept && ipPending >= MaxPendingSessionsPerIP {
		return true
	}
	return ipActive >= MaxActiveSessionsPerIP
}

func (b *Bridge) sweepExpiredSessionsLocked(now time.Time) {
	for id, s := range b.sessions {
		if now.After(s.expiresAt) {
			wasPending := s.state == sessionPending
			s.state = sessionCancelled
			s.cancel()
			delete(b.sessions, id)
			b.recordResolvedLocked(id)
			if wasPending {
				select {
				case s.decisionCh <- false:
				default:
				}
			}
		}
	}
}

func (b *Bridge) finalizeSession(sessionID string, finalState sessionState) {
	b.sessionsMu.Lock()
	sess, ok := b.sessions[sessionID]
	if ok {
		wasPending := sess.state == sessionPending
		sess.state = finalState
		sess.cancel()
		delete(b.sessions, sessionID)
		b.recordResolvedLocked(sessionID)
		ch := sess.decisionCh
		b.sessionsMu.Unlock()
		if wasPending {
			select {
			case ch <- false:
			default:
			}
		}
		return
	}
	b.sessionsMu.Unlock()
}

func (b *Bridge) cancelAllSessions() {
	b.sessionsMu.Lock()
	sessions := make([]*uploadSession, 0, len(b.sessions))
	for id, s := range b.sessions {
		s.state = sessionCancelled
		s.cancel()
		sessions = append(sessions, s)
		delete(b.sessions, id)
		b.recordResolvedLocked(id)
	}
	b.sessionsMu.Unlock()
	for _, s := range sessions {
		select {
		case s.decisionCh <- false:
		default:
		}
	}
}

func (b *Bridge) recordResolvedLocked(sessionID string) {
	now := b.now().UTC()
	b.resolved[sessionID] = now
	if len(b.resolved) > 2048 {
		cutoff := now.Add(-15 * time.Minute)
		for k, ts := range b.resolved {
			if ts.Before(cutoff) {
				delete(b.resolved, k)
			}
		}
	}
}

func (b *Bridge) sessionSweepLoop(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			now := b.now().UTC()
			b.sessionsMu.Lock()
			b.sweepExpiredSessionsLocked(now)
			cutoff := now.Add(-15 * time.Minute)
			for id, ts := range b.resolved {
				if ts.Before(cutoff) {
					delete(b.resolved, id)
				}
			}
			b.sessionsMu.Unlock()
		}
	}
}

func (b *Bridge) resolveVaultAdmins(ctx context.Context) (primaryOwnerID string, adminIDs []string, err error) {
	users, err := b.deps.UserRepo.ListAll(ctx)
	if err != nil {
		return "", nil, fmt.Errorf("lookup vault users: %w", err)
	}
	admins := make([]domain.User, 0, 2)
	for _, u := range users {
		if u.IsAdmin() {
			admins = append(admins, u)
		}
	}
	if len(admins) == 0 {
		return "", nil, errors.New("no vault administrator account configured yet")
	}
	sort.Slice(admins, func(i, j int) bool {
		if !admins[i].CreatedAt.Equal(admins[j].CreatedAt) {
			return admins[i].CreatedAt.Before(admins[j].CreatedAt)
		}
		return admins[i].ID < admins[j].ID
	})
	adminIDs = make([]string, 0, len(admins))
	for _, a := range admins {
		adminIDs = append(adminIDs, a.ID)
	}
	return admins[0].ID, adminIDs, nil
}

func (b *Bridge) isPINRateLimited(ip string) bool {
	now := b.now()
	cutoff := now.Add(-pinFailureWindow)

	b.pinLimitMu.Lock()
	defer b.pinLimitMu.Unlock()

	attempts := pruneTimestamps(b.pinFailures[ip], cutoff)
	if len(attempts) == 0 {
		delete(b.pinFailures, ip)
		return false
	}
	b.pinFailures[ip] = attempts
	return len(attempts) >= pinFailureLimitPerMin
}

func (b *Bridge) recordPINFailure(ip string) {
	now := b.now()
	cutoff := now.Add(-pinFailureWindow)

	b.pinLimitMu.Lock()
	defer b.pinLimitMu.Unlock()

	if len(b.pinFailures) > 1024 {
		for k, v := range b.pinFailures {
			pruned := pruneTimestamps(v, cutoff)
			if len(pruned) == 0 {
				delete(b.pinFailures, k)
			} else {
				b.pinFailures[k] = pruned
			}
		}
	}
	attempts := pruneTimestamps(b.pinFailures[ip], cutoff)
	b.pinFailures[ip] = append(attempts, now)
}

func (b *Bridge) allowPrepareUpload(ip string) bool {
	now := b.now()
	cutoff := now.Add(-prepareUploadRateWindow)

	b.prepareLimitMu.Lock()
	defer b.prepareLimitMu.Unlock()

	if len(b.prepareTimes) > 1024 {
		for k, v := range b.prepareTimes {
			pruned := pruneTimestamps(v, cutoff)
			if len(pruned) == 0 {
				delete(b.prepareTimes, k)
			} else {
				b.prepareTimes[k] = pruned
			}
		}
	}
	attempts := pruneTimestamps(b.prepareTimes[ip], cutoff)
	if len(attempts) >= prepareUploadRateLimitPerMin {
		b.prepareTimes[ip] = attempts
		return false
	}
	b.prepareTimes[ip] = append(attempts, now)
	return true
}

func pruneTimestamps(in []time.Time, cutoff time.Time) []time.Time {
	if len(in) == 0 {
		return nil
	}
	out := in[:0]
	for _, ts := range in {
		if ts.After(cutoff) {
			out = append(out, ts)
		}
	}
	return out
}

func generateRandomHex(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return hex.EncodeToString(buf), nil
}

func decodeLocalSendJSON(r *http.Request, dst any, maxBytes int64) error {
	if maxBytes <= 0 {
		maxBytes = 1 << 20
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBytes+1))
	if err := dec.Decode(dst); err != nil {
		return err
	}
	return nil
}

func writeLocalSendJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if payload != nil {
		_ = json.NewEncoder(w).Encode(payload)
	}
}

type idleDeadlineReadCloser struct {
	io.ReadCloser
	rc      *http.ResponseController
	timeout time.Duration
}

func wrapIdleReadDeadline(w http.ResponseWriter, body io.ReadCloser, timeout time.Duration) io.ReadCloser {
	if body == nil {
		return nil
	}
	if timeout <= 0 {
		timeout = UploadIdleReadTimeout
	}
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Now().Add(timeout))
	return &idleDeadlineReadCloser{
		ReadCloser: body,
		rc:         rc,
		timeout:    timeout,
	}
}

func (r *idleDeadlineReadCloser) Read(p []byte) (int, error) {
	_ = r.rc.SetReadDeadline(time.Now().Add(r.timeout))
	n, err := r.ReadCloser.Read(p)
	if n > 0 {
		_ = r.rc.SetReadDeadline(time.Now().Add(r.timeout))
	}
	return n, err
}
