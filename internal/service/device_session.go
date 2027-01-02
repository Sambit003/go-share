package service

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	DefaultMobileQRTTL             = 90 * time.Second
	DefaultLocalClaimTTL           = 30 * time.Second
	TrustOnboardingMobileQRTTL     = 3 * time.Minute
	MaxMobileQRTTL                 = 5 * time.Minute
	MobileQRMaxClaimAttemptsPerMin = 5
	MaxMobileQRHandoffsPerUser     = 20
	maxRateLimitIPEntries          = 4096
	rateLimitWindow                = 1 * time.Minute
)

// ErrRateLimited indicates a client IP exceeded its per-minute attempt cap.
var ErrRateLimited = errors.New("too many attempts; please try again shortly")

// MobileQRHandoff is returned once on Create / CreateLocalClaim; Token is never persisted in plaintext.
type MobileQRHandoff struct {
	HandoffID    string    `json:"handoff_id"`
	Token        string    `json:"-"`
	ExpiresAt    time.Time `json:"expires_at"`
	LoopbackOnly bool      `json:"loopback_only,omitempty"`
}

type storedMobileQRHandoff struct {
	handoffID    string
	userID       string
	tokenHash    [32]byte
	createdAt    time.Time
	expiresAt    time.Time
	loopbackOnly bool
}

// MobileQRService manages single-use, short-lived, RAM-only QR mobile sign-in handoffs.
type MobileQRService struct {
	mu          sync.Mutex
	handoffs    map[string]*storedMobileQRHandoff // keyed by handoffID
	ipFailTimes map[string][]time.Time            // per-IP sliding 1m window of failed claims
	now         func() time.Time
}

// NewMobileQRService constructs an empty in-memory MobileQRService.
func NewMobileQRService() *MobileQRService {
	return &MobileQRService{
		handoffs:    make(map[string]*storedMobileQRHandoff),
		ipFailTimes: make(map[string][]time.Time),
		now:         time.Now,
	}
}

// SetClock overrides the time source (intended for deterministic tests).
func (s *MobileQRService) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.now = fn
		s.mu.Unlock()
	}
}

// Create mints a 256-bit cryptographically random URL-safe claim token, storing only
// its SHA-256 hash in RAM bound to userID. ttl defaults to 90s and is capped at 5m.
func (s *MobileQRService) Create(userID string, ttl time.Duration) (*MobileQRHandoff, error) {
	return s.create(userID, ttl, DefaultMobileQRTTL, false)
}

// CreateLocalClaim mints a single-use, strictly loopback-only 256-bit claim token for
// `go-share open` CLI -> Web browser sign-in. ttl defaults to 30s and is capped at 5m.
func (s *MobileQRService) CreateLocalClaim(userID string, ttl time.Duration) (*MobileQRHandoff, error) {
	return s.create(userID, ttl, DefaultLocalClaimTTL, true)
}

func (s *MobileQRService) create(userID string, ttl, defaultTTL time.Duration, loopbackOnly bool) (*MobileQRHandoff, error) {
	userID = strings.TrimSpace(userID)
	if userID == "" {
		return nil, domain.NewValidationError("user_id", "user_id is required")
	}
	if ttl <= 0 {
		ttl = defaultTTL
	}
	if ttl > MaxMobileQRTTL {
		ttl = MaxMobileQRTTL
	}

	handoffID, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	var raw [32]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return nil, fmt.Errorf("generate mobile QR token: %w", err)
	}
	token := base64.RawURLEncoding.EncodeToString(raw[:])
	tokenHash := sha256.Sum256([]byte(token))

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.pruneExpiredLocked(now)

	// Bound active handoffs per user by evicting the oldest if over cap.
	var userHandoffs []*storedMobileQRHandoff
	for _, h := range s.handoffs {
		if h.userID == userID {
			userHandoffs = append(userHandoffs, h)
		}
	}
	if len(userHandoffs) >= MaxMobileQRHandoffsPerUser {
		oldest := userHandoffs[0]
		for _, h := range userHandoffs[1:] {
			if h.createdAt.Before(oldest.createdAt) {
				oldest = h
			}
		}
		delete(s.handoffs, oldest.handoffID)
	}

	exp := now.Add(ttl)
	s.handoffs[handoffID] = &storedMobileQRHandoff{
		handoffID:    handoffID,
		userID:       userID,
		tokenHash:    tokenHash,
		createdAt:    now,
		expiresAt:    exp,
		loopbackOnly: loopbackOnly,
	}

	return &MobileQRHandoff{
		HandoffID:    handoffID,
		Token:        token,
		ExpiresAt:    exp,
		LoopbackOnly: loopbackOnly,
	}, nil
}

// Claim verifies rawToken in constant time against stored SHA-256 hashes, enforces
// per-IP rate limiting (5 failed attempts/min/IP), and atomically burns the handoff
// on first successful claim so replays always fail. LoopbackOnly handoffs fail closed
// here; callers with a verified direct loopback peer must call ClaimFromPeer.
func (s *MobileQRService) Claim(clientIP, rawToken string) (userID string, handoffID string, err error) {
	uid, hid, _, err := s.ClaimFromPeer(clientIP, rawToken, false)
	return uid, hid, err
}

// ClaimFromPeer verifies rawToken in constant time, enforces LoopbackOnly when directLoopback
// is false (rejecting with domain.ErrInvalidToken without minting tokens), enforces per-IP
// rate limiting (5 failed attempts/min/IP), and atomically burns the handoff on valid claim.
func (s *MobileQRService) ClaimFromPeer(clientIP, rawToken string, directLoopback bool) (userID string, handoffID string, loopbackOnly bool, err error) {
	ipKey := strings.TrimSpace(clientIP)
	rawToken = strings.TrimSpace(rawToken)

	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now().UTC()
	s.pruneExpiredLocked(now)

	if isRateLimitedLocked(s.ipFailTimes, ipKey, now, MobileQRMaxClaimAttemptsPerMin) {
		return "", "", false, ErrRateLimited
	}

	var matched *storedMobileQRHandoff
	if rawToken != "" {
		candHash := sha256.Sum256([]byte(rawToken))
		for _, h := range s.handoffs {
			if subtle.ConstantTimeCompare(h.tokenHash[:], candHash[:]) == 1 {
				matched = h
			}
		}
	}

	if matched == nil || (matched.loopbackOnly && !directLoopback) {
		recordRateLimitHitLocked(s.ipFailTimes, ipKey, now)
		return "", "", false, domain.ErrInvalidToken
	}

	// Atomically burn the single-use handoff token before returning.
	delete(s.handoffs, matched.handoffID)
	return matched.userID, matched.handoffID, matched.loopbackOnly, nil
}

// Cancel immediately revokes an unused QR handoff owned by userID.
func (s *MobileQRService) Cancel(userID, handoffID string) bool {
	userID = strings.TrimSpace(userID)
	handoffID = strings.TrimSpace(handoffID)
	if userID == "" || handoffID == "" {
		return false
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneExpiredLocked(s.now().UTC())
	h, ok := s.handoffs[handoffID]
	if !ok || h.userID != userID {
		return false
	}
	delete(s.handoffs, handoffID)
	return true
}

// ActiveCount returns the number of unexpired, unclaimed handoffs for userID.
func (s *MobileQRService) ActiveCount(userID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pruneExpiredLocked(s.now().UTC())
	n := 0
	for _, h := range s.handoffs {
		if h.userID == userID {
			n++
		}
	}
	return n
}

func (s *MobileQRService) pruneExpiredLocked(now time.Time) {
	for id, h := range s.handoffs {
		if !now.Before(h.expiresAt) {
			delete(s.handoffs, id)
		}
	}
	pruneRateLimitMapLocked(s.ipFailTimes, now)
}

func isRateLimitedLocked(m map[string][]time.Time, ip string, now time.Time, maxPerMin int) bool {
	if ip == "" {
		ip = "unknown"
	}
	cutoff := now.Add(-rateLimitWindow)
	hits := m[ip]
	if len(hits) == 0 {
		return false
	}
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	if len(kept) == 0 {
		delete(m, ip)
		return false
	}
	m[ip] = kept
	return len(kept) >= maxPerMin
}

func recordRateLimitHitLocked(m map[string][]time.Time, ip string, now time.Time) {
	if ip == "" {
		ip = "unknown"
	}
	cutoff := now.Add(-rateLimitWindow)
	hits := m[ip]
	kept := hits[:0]
	for _, ts := range hits {
		if ts.After(cutoff) {
			kept = append(kept, ts)
		}
	}
	kept = append(kept, now)
	m[ip] = kept
	if len(m) > maxRateLimitIPEntries {
		pruneRateLimitMapLocked(m, now)
	}
}

func pruneRateLimitMapLocked(m map[string][]time.Time, now time.Time) {
	cutoff := now.Add(-rateLimitWindow)
	for ip, hits := range m {
		kept := hits[:0]
		for _, ts := range hits {
			if ts.After(cutoff) {
				kept = append(kept, ts)
			}
		}
		if len(kept) == 0 {
			delete(m, ip)
		} else {
			m[ip] = kept
		}
	}
	if len(m) > maxRateLimitIPEntries {
		for ip := range m {
			delete(m, ip)
			if len(m) <= maxRateLimitIPEntries {
				break
			}
		}
	}
}
