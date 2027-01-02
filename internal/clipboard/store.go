package clipboard

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
)

const (
	KindText  = "text"
	KindImage = "image"

	CategoryText   = "text"
	CategoryLink   = "link"
	CategoryCode   = "code"
	CategoryColor  = "color"
	CategorySecret = "secret"
	CategoryImage  = "image"

	MaxSnippetBytes   = 128 << 10  // 128 KiB text
	MaxImageBytes     = 8 << 20    // 8 MiB PNG/JPEG/WebP screenshot in RAM
	MaxImageDimension = 8192       // Max raster width or height per side
	MaxImagePixels    = 33_554_432 // Max raster pixel count (8192 * 4096, ~33.5 MP)
	MaxHistoryItems   = 20         // Per-user RAM ring buffer size
	MaxUserRAMBytes   = 16 << 20   // 16 MiB total encrypted RAM budget per user
	DefaultTTL        = 5 * time.Minute
	SecretDefaultTTL  = 60 * time.Second
	MaxTTL            = 1 * time.Hour
)

// Snippet represents a decrypted ephemeral LAN clipboard entry returned to the owner.
type Snippet struct {
	ID           string    `json:"id"`
	Kind         string    `json:"kind"`
	MimeType     string    `json:"mime_type"`
	Category     string    `json:"category"`
	Sensitive    bool      `json:"sensitive"`
	Pinned       bool      `json:"pinned"`
	Text         string    `json:"text,omitempty"`
	Data         []byte    `json:"-"`
	Size         int       `json:"size"`
	SHA256           string    `json:"sha256"`
	OriginNodeID     string    `json:"origin_node_id,omitempty"`
	OriginDeviceName string    `json:"origin_device_name,omitempty"`
	Seq              uint64    `json:"seq"`
	UpdatedAtMs  int64     `json:"updated_at_ms"`
	CreatedAt    time.Time `json:"created_at"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// SetInput configures creating or syncing a text or image clipboard entry.
type SetInput struct {
	ID             string
	Kind           string
	MimeType       string
	Text           string
	Data           []byte
	TTL              time.Duration
	OriginNodeID     string
	OriginDeviceName string
	UpdatedAtMs      int64
	Seq            uint64
	ForceSensitive bool
}

type encryptedEntry struct {
	id           string
	kind         string
	mimeType     string
	category     string
	sensitive    bool
	pinned           bool
	originNodeID     string
	originDeviceName string
	sha256           string
	size         int
	seq          uint64
	updatedAtMs  int64
	nonce        []byte
	ciphertext   []byte
	createdAt    time.Time
	expiresAt    time.Time
}

func (e *encryptedEntry) zero() {
	for i := range e.nonce {
		e.nonce[i] = 0
	}
	for i := range e.ciphertext {
		e.ciphertext[i] = 0
	}
}

type userBucket struct {
	items      []*encryptedEntry // newest first
	totalBytes int
	seq        uint64
	wipedAtMs  int64
}

// Store holds per-user clipboard history rings exclusively in RAM encrypted with an ephemeral
// per-boot AES-256-GCM key. Nothing is ever persisted to disk or WAL.
type Store struct {
	mu      sync.RWMutex
	aead    cipher.AEAD
	buckets map[string]*userBucket // ownerID -> ring buffer
	now     func() time.Time
}

// NewStore creates a RAM-only encrypted clipboard Store with a fresh random 256-bit key.
func NewStore() (*Store, error) {
	key := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return nil, fmt.Errorf("generate ephemeral clipboard key: %w", err)
	}
	block, err := aes.NewCipher(key)
	for i := range key {
		key[i] = 0
	}
	if err != nil {
		return nil, fmt.Errorf("init clipboard cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init clipboard gcm: %w", err)
	}
	return &Store{
		aead:    aead,
		buckets: make(map[string]*userBucket),
		now:     time.Now,
	}, nil
}

// SetClock overrides the time source for deterministic expiry tests.
func (s *Store) SetClock(fn func() time.Time) {
	if fn != nil {
		s.mu.Lock()
		s.now = fn
		s.mu.Unlock()
	}
}

// DetectImageMIME sniffs magic bytes for safe raster image formats (PNG, JPEG, WebP).
// Explicitly rejects SVG, HTML, and unknown payloads.
func DetectImageMIME(data []byte) (string, bool) {
	if len(data) >= 8 && bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) {
		return "image/png", true
	}
	if len(data) >= 3 && data[0] == 0xff && data[1] == 0xd8 && data[2] == 0xff {
		return "image/jpeg", true
	}
	if len(data) >= 12 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		return "image/webp", true
	}
	return "", false
}

// ValidateImageDimensions inspects raster image headers without decoding pixel buffers and
// rejects decompression bombs exceeding MaxImageDimension (8192) per side or MaxImagePixels (33,554,432).
func ValidateImageDimensions(data []byte) error {
	checkBounds := func(w, h uint64) error {
		if w == 0 || h == 0 || w > MaxImageDimension || h > MaxImageDimension || w*h > MaxImagePixels {
			return domain.NewValidationError(
				"image",
				fmt.Sprintf("clipboard image dimensions %dx%d exceed safe decode limit (%dx%d, %d pixels)", w, h, MaxImageDimension, MaxImageDimension, MaxImagePixels),
			)
		}
		return nil
	}

	if cfg, _, cfgErr := image.DecodeConfig(bytes.NewReader(data)); cfgErr == nil {
		if cfg.Width <= 0 || cfg.Height <= 0 {
			return domain.NewValidationError("image", fmt.Sprintf("clipboard image dimensions %dx%d are invalid", cfg.Width, cfg.Height))
		}
		if err := checkBounds(uint64(cfg.Width), uint64(cfg.Height)); err != nil {
			return err
		}
	}

	// Raw PNG IHDR check catches 0x0, >=2^31, paletted headers lacking PLTE, or bad-CRC PNG bombs.
	if len(data) >= 24 &&
		bytes.Equal(data[:8], []byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}) &&
		bytes.Equal(data[12:16], []byte("IHDR")) {
		w := uint64(binary.BigEndian.Uint32(data[16:20]))
		h := uint64(binary.BigEndian.Uint32(data[20:24]))
		if err := checkBounds(w, h); err != nil {
			return err
		}
	}

	// Raw JPEG SOFn marker scan catches lossless/arithmetic SOF3..SOF15 headers unsupported by stdlib image/jpeg.
	if len(data) >= 11 && data[0] == 0xff && data[1] == 0xd8 {
		pos := 2
		for pos+4 <= len(data) {
			if data[pos] != 0xff {
				break
			}
			for pos < len(data) && data[pos] == 0xff {
				pos++
			}
			if pos >= len(data) {
				break
			}
			marker := data[pos]
			pos++
			if marker == 0xd9 || marker == 0xda { // EOI or SOS
				break
			}
			if marker == 0x01 || (marker >= 0xd0 && marker <= 0xd8) {
				continue
			}
			if pos+2 > len(data) {
				break
			}
			segLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
			if segLen < 2 || pos+segLen > len(data) {
				break
			}
			if marker >= 0xc0 && marker <= 0xcf && marker != 0xc4 && marker != 0xc8 && marker != 0xcc {
				if segLen >= 7 {
					h := uint64(binary.BigEndian.Uint16(data[pos+3 : pos+5]))
					w := uint64(binary.BigEndian.Uint16(data[pos+5 : pos+7]))
					if err := checkBounds(w, h); err != nil {
						return err
					}
				}
				break
			}
			pos += segLen
		}
	}

	// WebP RIFF header check covers VP8X, VP8L, and keyframe VP8 chunks (stdlib image has no WebP decoder).
	if len(data) >= 25 && bytes.Equal(data[0:4], []byte("RIFF")) && bytes.Equal(data[8:12], []byte("WEBP")) {
		switch string(data[12:16]) {
		case "VP8X":
			if len(data) >= 30 {
				w := (uint64(data[24]) | uint64(data[25])<<8 | uint64(data[26])<<16) + 1
				h := (uint64(data[27]) | uint64(data[28])<<8 | uint64(data[29])<<16) + 1
				if err := checkBounds(w, h); err != nil {
					return err
				}
			}
		case "VP8L":
			if data[20] == 0x2f {
				bits := binary.LittleEndian.Uint32(data[21:25])
				w := uint64(bits&0x3fff) + 1
				h := uint64((bits>>14)&0x3fff) + 1
				if err := checkBounds(w, h); err != nil {
					return err
				}
			}
		case "VP8 ":
			if len(data) >= 30 && data[20]&1 == 0 && data[23] == 0x9d && data[24] == 0x01 && data[25] == 0x2a {
				w := uint64(binary.LittleEndian.Uint16(data[26:28]) & 0x3fff)
				h := uint64(binary.LittleEndian.Uint16(data[28:30]) & 0x3fff)
				if err := checkBounds(w, h); err != nil {
					return err
				}
			}
		}
	}

	return nil
}

var (
	reAWSKey      = regexp.MustCompile(`\b(?:AKIA|ASIA)[0-9A-Z]{16}\b`)
	reGitHubToken = regexp.MustCompile(`\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|github_pat_[A-Za-z0-9_]{20,}`)
	reAPIKey      = regexp.MustCompile(`\b(?:sk-[A-Za-z0-9_-]{20,}|sk_(?:live|test)_[A-Za-z0-9]{16,}|xox[baprs]-[A-Za-z0-9-]{16,})\b`)
	reJWT         = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)
	reHexColor    = regexp.MustCompile(`^#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{4}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$`)
	reRGBColor    = regexp.MustCompile(`^(?:rgba?|hsla?)\([^)]{3,48}\)$`)
	reSecretKV    = regexp.MustCompile(`(?im)^\s*(?:export\s+)?[A-Z0-9_]*(?:SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_TOKEN|PRIVATE_KEY)[A-Z0-9_]*\s*[:=]\s*\S{6,}`)
)

// ClassifyText categorizes clipboard text and flags likely secrets/tokens for shorter TTL and masking.
func ClassifyText(text string) (category string, sensitive bool) {
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return CategoryText, false
	}
	// Secret heuristics first
	if strings.Contains(trimmed, "PRIVATE KEY-----") ||
		reAWSKey.MatchString(trimmed) ||
		reGitHubToken.MatchString(trimmed) ||
		reAPIKey.MatchString(trimmed) ||
		reJWT.MatchString(trimmed) ||
		reSecretKV.MatchString(trimmed) {
		return CategorySecret, true
	}
	// Single-line URL
	if !strings.ContainsAny(trimmed, "\r\n \t") &&
		(strings.HasPrefix(trimmed, "https://") || strings.HasPrefix(trimmed, "http://")) {
		return CategoryLink, false
	}
	// Color swatch
	if reHexColor.MatchString(trimmed) || reRGBColor.MatchString(trimmed) {
		return CategoryColor, false
	}
	// Code heuristic
	if strings.Contains(trimmed, "\n") {
		codeHints := []string{"func ", "import ", "const ", "let ", "class ", "def ", "return ", "=>", "SELECT ", "package ", "#!/", "{\n"}
		for _, hint := range codeHints {
			if strings.Contains(trimmed, hint) {
				return CategoryCode, false
			}
		}
	}
	return CategoryText, false
}

// Set encrypts and stores a text snippet in RAM for ownerID (backwards-compatible wrapper).
func (s *Store) Set(ownerID, text string, ttl time.Duration, originNodeID string) (*Snippet, error) {
	snip, _, err := s.SetItem(ownerID, SetInput{
		Kind:         KindText,
		Text:         text,
		TTL:          ttl,
		OriginNodeID: originNodeID,
	})
	return snip, err
}

// SetWithOrigin encrypts and stores a text snippet in RAM tagged with both origin node ID and device name.
func (s *Store) SetWithOrigin(ownerID, text string, ttl time.Duration, originNodeID, originDeviceName string) (*Snippet, error) {
	snip, _, err := s.SetItem(ownerID, SetInput{
		Kind:             KindText,
		Text:             text,
		TTL:              ttl,
		OriginNodeID:     originNodeID,
		OriginDeviceName: originDeviceName,
	})
	return snip, err
}

// SetItem encrypts and inserts a text or image item into the user's RAM history ring.
// Returns (snippet, ignoredOrDeduped, err).
func (s *Store) SetItem(ownerID string, in SetInput) (*Snippet, bool, error) {
	if ownerID == "" {
		return nil, false, domain.NewValidationError("owner_id", "owner_id is required")
	}

	kind := strings.ToLower(strings.TrimSpace(in.Kind))
	if kind == "" {
		kind = KindText
	}

	var (
		plain     []byte
		mimeType  string
		category  string
		sensitive bool
	)

	switch kind {
	case KindText:
		if len(in.Text) == 0 {
			return nil, false, domain.NewValidationError("text", "clipboard text must not be empty")
		}
		if len(in.Text) > MaxSnippetBytes {
			return nil, false, domain.NewValidationError("text", fmt.Sprintf("clipboard text exceeds maximum size of %d bytes", MaxSnippetBytes))
		}
		plain = []byte(in.Text)
		mimeType = "text/plain; charset=utf-8"
		category, sensitive = ClassifyText(in.Text)
	case KindImage:
		if len(in.Data) == 0 {
			return nil, false, domain.NewValidationError("image", "clipboard image must not be empty")
		}
		if len(in.Data) > MaxImageBytes {
			return nil, false, domain.NewValidationError("image", fmt.Sprintf("clipboard image exceeds maximum size of %d bytes", MaxImageBytes))
		}
		detected, ok := DetectImageMIME(in.Data)
		if !ok {
			return nil, false, domain.NewValidationError("image", "only PNG, JPEG, and WebP images are allowed")
		}
		if err := ValidateImageDimensions(in.Data); err != nil {
			return nil, false, err
		}
		plain = in.Data
		mimeType = detected
		category = CategoryImage
		sensitive = false
	default:
		return nil, false, domain.NewValidationError("kind", "kind must be text or image")
	}
	if in.ForceSensitive {
		sensitive = true
		if kind == KindText {
			category = CategorySecret
		}
	}

	ttl := in.TTL
	if ttl <= 0 {
		if sensitive {
			ttl = SecretDefaultTTL
		} else {
			ttl = DefaultTTL
		}
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}

	var hashBytes []byte
	if kind == KindText {
		canonical := in.Text
		if strings.ContainsRune(canonical, '\r') {
			canonical = strings.ReplaceAll(strings.ReplaceAll(canonical, "\r\n", "\n"), "\r", "\n")
		}
		hashBytes = []byte(canonical)
	} else {
		hashBytes = plain
	}
	sum := sha256.Sum256(hashBytes)
	hashHex := hex.EncodeToString(sum[:])

	id := strings.TrimSpace(in.ID)
	if id == "" {
		var err error
		id, err = domain.NewUUID()
		if err != nil {
			return nil, false, err
		}
	}

	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, false, fmt.Errorf("generate clipboard nonce: %w", err)
	}
	aad := []byte("go-share-clipboard-v2|" + ownerID + "|" + id + "|" + kind)
	ct := s.aead.Seal(nil, nonce, plain, aad)

	s.mu.Lock()
	now := s.now().UTC()
	nowMs := now.UnixMilli()
	updatedMs := in.UpdatedAtMs
	if updatedMs <= 0 {
		updatedMs = nowMs
	}

	bucket := s.buckets[ownerID]
	if bucket == nil {
		bucket = &userBucket{}
		s.buckets[ownerID] = bucket
	}
	s.pruneBucketLocked(bucket, now)

	// Reject stale in-flight peer gossip older than a mesh-wide wipe tombstone.
	if in.UpdatedAtMs > 0 && bucket.wipedAtMs > 0 && in.UpdatedAtMs <= bucket.wipedAtMs {
		for i := range nonce {
			nonce[i] = 0
		}
		for i := range ct {
			ct[i] = 0
		}
		s.mu.Unlock()
		return nil, true, nil
	}

	// Dedup by content SHA-256: promote existing entry to front instead of duplicating.
	for idx, existing := range bucket.items {
		if existing.sha256 == hashHex && existing.kind == kind {
			for i := range nonce {
				nonce[i] = 0
			}
			for i := range ct {
				ct[i] = 0
			}
			if updatedMs > existing.updatedAtMs {
				existing.updatedAtMs = updatedMs
				if in.OriginNodeID != "" {
					existing.originNodeID = in.OriginNodeID
				}
				if dn := strings.TrimSpace(in.OriginDeviceName); dn != "" {
					existing.originDeviceName = dn
				}
			} else if existing.originDeviceName == "" {
				if dn := strings.TrimSpace(in.OriginDeviceName); dn != "" {
					existing.originDeviceName = dn
				}
			}
			if in.Seq > bucket.seq {
				bucket.seq = in.Seq + 1
			} else {
				bucket.seq++
			}
			existing.seq = bucket.seq
			newExp := now.Add(ttl)
			if newExp.After(existing.expiresAt) {
				existing.expiresAt = newExp
			}
			if idx > 0 {
				copy(bucket.items[1:idx+1], bucket.items[0:idx])
				bucket.items[0] = existing
			}
			snip := s.entryToSnippet(existing, in.Text, nil)
			s.mu.Unlock()
			return snip, true, nil
		}
	}

	// Advance Lamport sequence clock.
	if in.Seq > bucket.seq {
		bucket.seq = in.Seq + 1
	} else {
		bucket.seq++
	}
	seq := bucket.seq
	exp := now.Add(ttl)

	entry := &encryptedEntry{
		id:           id,
		kind:         kind,
		mimeType:     mimeType,
		category:     category,
		sensitive:    sensitive,
		pinned:           false,
		originNodeID:     in.OriginNodeID,
		originDeviceName: strings.TrimSpace(in.OriginDeviceName),
		sha256:           hashHex,
		size:         len(plain),
		seq:          seq,
		updatedAtMs:  updatedMs,
		nonce:        nonce,
		ciphertext:   ct,
		createdAt:    now,
		expiresAt:    exp,
	}

	bucket.items = append([]*encryptedEntry{entry}, bucket.items...)
	bucket.totalBytes += len(ct)
	s.enforceBudgetLocked(bucket)

	snip := s.entryToSnippet(entry, in.Text, nil)
	s.mu.Unlock()
	return snip, false, nil
}

func (s *Store) entryToSnippet(e *encryptedEntry, text string, data []byte) *Snippet {
	return &Snippet{
		ID:           e.id,
		Kind:         e.kind,
		MimeType:     e.mimeType,
		Category:     e.category,
		Sensitive:    e.sensitive,
		Pinned:       e.pinned,
		Text:         text,
		Data:         data,
		Size:         e.size,
		SHA256:           e.sha256,
		OriginNodeID:     e.originNodeID,
		OriginDeviceName: e.originDeviceName,
		Seq:              e.seq,
		UpdatedAtMs:  e.updatedAtMs,
		CreatedAt:    e.createdAt,
		ExpiresAt:    e.expiresAt,
	}
}

func (s *Store) pruneBucketLocked(b *userBucket, now time.Time) int {
	if b == nil || len(b.items) == 0 {
		return 0
	}
	kept := b.items[:0]
	swept := 0
	total := 0
	for _, e := range b.items {
		if !e.pinned && !now.Before(e.expiresAt) {
			e.zero()
			swept++
			continue
		}
		kept = append(kept, e)
		total += len(e.ciphertext)
	}
	for i := len(kept); i < len(b.items); i++ {
		b.items[i] = nil
	}
	b.items = kept
	b.totalBytes = total
	return swept
}

func (s *Store) enforceBudgetLocked(b *userBucket) {
	evictOne := func() bool {
		// Prefer evicting oldest unpinned item first (skipping index 0, the newly inserted item).
		for i := len(b.items) - 1; i >= 1; i-- {
			if !b.items[i].pinned {
				b.totalBytes -= len(b.items[i].ciphertext)
				b.items[i].zero()
				b.items = append(b.items[:i], b.items[i+1:]...)
				return true
			}
		}
		// All older entries are pinned; evict oldest entry to guarantee RAM cap.
		if len(b.items) > 1 {
			last := len(b.items) - 1
			b.totalBytes -= len(b.items[last].ciphertext)
			b.items[last].zero()
			b.items = b.items[:last]
			return true
		}
		return false
	}

	for len(b.items) > MaxHistoryItems || (b.totalBytes > MaxUserRAMBytes && len(b.items) > 1) {
		if !evictOne() {
			break
		}
	}
}

func (s *Store) decryptEntry(ownerID string, e *encryptedEntry) ([]byte, error) {
	aad := []byte("go-share-clipboard-v2|" + ownerID + "|" + e.id + "|" + e.kind)
	plain, err := s.aead.Open(nil, e.nonce, e.ciphertext, aad)
	if err != nil {
		return nil, errors.New("clipboard decryption authentication failed")
	}
	return plain, nil
}

// Get decrypts and returns the newest active clipboard snippet for ownerID, or domain.ErrNotFound.
func (s *Store) Get(ownerID string) (*Snippet, error) {
	s.mu.Lock()
	bucket := s.buckets[ownerID]
	if bucket == nil {
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	s.pruneBucketLocked(bucket, s.now().UTC())
	if len(bucket.items) == 0 {
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	cp := *bucket.items[0]
	cp.nonce = append([]byte(nil), bucket.items[0].nonce...)
	cp.ciphertext = append([]byte(nil), bucket.items[0].ciphertext...)
	s.mu.Unlock()

	plain, err := s.decryptEntry(ownerID, &cp)
	if err != nil {
		return nil, err
	}
	if cp.kind == KindText {
		text := string(plain)
		for i := range plain {
			plain[i] = 0
		}
		return s.entryToSnippet(&cp, text, nil), nil
	}
	return s.entryToSnippet(&cp, "", plain), nil
}

// List returns the user's non-expired clipboard history ring (newest first).
// Text entries include decrypted text; image entries omit binary bytes (fetched via GetItemContent).
func (s *Store) List(ownerID string) ([]*Snippet, error) {
	s.mu.Lock()
	bucket := s.buckets[ownerID]
	if bucket == nil {
		s.mu.Unlock()
		return []*Snippet{}, nil
	}
	s.pruneBucketLocked(bucket, s.now().UTC())
	snapshots := make([]encryptedEntry, len(bucket.items))
	for i, e := range bucket.items {
		cp := *e
		if e.kind == KindText {
			cp.nonce = append([]byte(nil), e.nonce...)
			cp.ciphertext = append([]byte(nil), e.ciphertext...)
		} else {
			cp.nonce = nil
			cp.ciphertext = nil
		}
		snapshots[i] = cp
	}
	s.mu.Unlock()

	out := make([]*Snippet, 0, len(snapshots))
	for i := range snapshots {
		cp := &snapshots[i]
		if cp.kind == KindText {
			plain, err := s.decryptEntry(ownerID, cp)
			if err != nil {
				continue
			}
			text := string(plain)
			for j := range plain {
				plain[j] = 0
			}
			out = append(out, s.entryToSnippet(cp, text, nil))
		} else {
			out = append(out, s.entryToSnippet(cp, "", nil))
		}
	}
	return out, nil
}

// GetItemContent decrypts and returns a specific item (including raw image bytes for image items).
func (s *Store) GetItemContent(ownerID, itemID string) (*Snippet, error) {
	s.mu.Lock()
	bucket := s.buckets[ownerID]
	if bucket == nil {
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	s.pruneBucketLocked(bucket, s.now().UTC())
	var match *encryptedEntry
	for _, e := range bucket.items {
		if e.id == itemID {
			match = e
			break
		}
	}
	if match == nil {
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	cp := *match
	cp.nonce = append([]byte(nil), match.nonce...)
	cp.ciphertext = append([]byte(nil), match.ciphertext...)
	s.mu.Unlock()

	plain, err := s.decryptEntry(ownerID, &cp)
	if err != nil {
		return nil, err
	}
	if cp.kind == KindText {
		text := string(plain)
		for i := range plain {
			plain[i] = 0
		}
		return s.entryToSnippet(&cp, text, nil), nil
	}
	return s.entryToSnippet(&cp, "", plain), nil
}

// SetPinned toggles whether an item stays pinned in RAM across TTL expiry (still wiped on server stop or Wipe All).
func (s *Store) SetPinned(ownerID, itemID string, pinned bool) (*Snippet, error) {
	s.mu.Lock()
	bucket := s.buckets[ownerID]
	if bucket == nil {
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	s.pruneBucketLocked(bucket, s.now().UTC())
	var match *encryptedEntry
	for _, e := range bucket.items {
		if e.id == itemID {
			match = e
			break
		}
	}
	if match == nil {
		s.mu.Unlock()
		return nil, domain.ErrNotFound
	}
	match.pinned = pinned
	if !pinned && !s.now().UTC().Before(match.expiresAt) {
		match.expiresAt = s.now().UTC().Add(DefaultTTL)
	}
	cp := *match
	if match.kind == KindText {
		cp.nonce = append([]byte(nil), match.nonce...)
		cp.ciphertext = append([]byte(nil), match.ciphertext...)
	}
	s.mu.Unlock()

	text := ""
	if cp.kind == KindText {
		if plain, err := s.decryptEntry(ownerID, &cp); err == nil {
			text = string(plain)
			for i := range plain {
				plain[i] = 0
			}
		}
	}
	return s.entryToSnippet(&cp, text, nil), nil
}

// DeleteItem removes a single item by ID or content SHA-256 and returns its SHA-256 (empty if not found).
func (s *Store) DeleteItem(ownerID, itemIDOrHash string) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	bucket := s.buckets[ownerID]
	if bucket == nil {
		return ""
	}
	for i, e := range bucket.items {
		if e.id == itemIDOrHash || (itemIDOrHash != "" && e.sha256 == itemIDOrHash) {
			hash := e.sha256
			bucket.totalBytes -= len(e.ciphertext)
			e.zero()
			bucket.items = append(bucket.items[:i], bucket.items[i+1:]...)
			return hash
		}
	}
	return ""
}

// Delete immediately wipes and removes ALL clipboard items for ownerID from RAM, recording a wipe tombstone.
func (s *Store) Delete(ownerID string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	nowMs := s.now().UTC().UnixMilli()
	bucket := s.buckets[ownerID]
	if bucket == nil {
		s.buckets[ownerID] = &userBucket{wipedAtMs: nowMs}
		return nowMs
	}
	for _, e := range bucket.items {
		e.zero()
	}
	bucket.items = nil
	bucket.totalBytes = 0
	if nowMs > bucket.wipedAtMs {
		bucket.wipedAtMs = nowMs
	}
	return bucket.wipedAtMs
}

// ApplyMeshWipe applies a remote peer's mesh-wide wipe tombstone, zeroing all items older than or equal to wipedAtMs.
func (s *Store) ApplyMeshWipe(ownerID string, wipedAtMs int64) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if wipedAtMs <= 0 {
		wipedAtMs = s.now().UTC().UnixMilli()
	}
	bucket := s.buckets[ownerID]
	if bucket == nil {
		s.buckets[ownerID] = &userBucket{wipedAtMs: wipedAtMs}
		return 0
	}
	if wipedAtMs > bucket.wipedAtMs {
		bucket.wipedAtMs = wipedAtMs
	}
	kept := bucket.items[:0]
	removed := 0
	total := 0
	for _, e := range bucket.items {
		if e.updatedAtMs <= wipedAtMs {
			e.zero()
			removed++
			continue
		}
		kept = append(kept, e)
		total += len(e.ciphertext)
	}
	for i := len(kept); i < len(bucket.items); i++ {
		bucket.items[i] = nil
	}
	bucket.items = kept
	bucket.totalBytes = total
	return removed
}

// SweepExpired wipes and removes all expired unpinned entries from RAM across all users.
func (s *Store) SweepExpired() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now().UTC()
	swept := 0
	for k, b := range s.buckets {
		swept += s.pruneBucketLocked(b, now)
		if len(b.items) == 0 && b.wipedAtMs > 0 && now.UnixMilli()-b.wipedAtMs > int64((2*time.Hour)/time.Millisecond) {
			delete(s.buckets, k)
		}
	}
	return swept
}
