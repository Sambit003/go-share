package audit

import (
	"bufio"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"go-share/internal/crypto"
)

// ContextAuditLog is the FIPS 204 domain-separation context string for ML-DSA-87 audit signatures.
const ContextAuditLog = "go-share-audit-v1"

// GenesisHashSHA384 is the prev_hash_sha384 value of sequence 1 in a fresh audit log.
var GenesisHashSHA384 = strings.Repeat("0", 96)

const defaultRecentRingCap = 1000

// RecordInput contains the event fields passed to Logger.Record.
type RecordInput struct {
	ActorID  string
	NodeID   string
	Action   string
	TargetID string
	RemoteIP string
	Detail   string
}

type canonicalEntryBody struct {
	Seq            uint64 `json:"seq"`
	Timestamp      string `json:"timestamp"`
	ActorID        string `json:"actor_id,omitempty"`
	NodeID         string `json:"node_id,omitempty"`
	Action         string `json:"action"`
	TargetID       string `json:"target_id,omitempty"`
	RemoteIP       string `json:"remote_ip,omitempty"`
	Detail         string `json:"detail,omitempty"`
	PrevHashSHA384 string `json:"prev_hash_sha384"`
}

// Entry is a single tamper-evident, hash-chained, ML-DSA-87 signed audit log record.
type Entry struct {
	Seq             uint64 `json:"seq"`
	Timestamp       string `json:"timestamp"`
	ActorID         string `json:"actor_id,omitempty"`
	NodeID          string `json:"node_id,omitempty"`
	Action          string `json:"action"`
	TargetID        string `json:"target_id,omitempty"`
	RemoteIP        string `json:"remote_ip,omitempty"`
	Detail          string `json:"detail,omitempty"`
	PrevHashSHA384  string `json:"prev_hash_sha384"`
	EntryHashSHA384 string `json:"entry_hash_sha384"`
	Algorithm       string `json:"algorithm"`
	KeyID           string `json:"key_id"`
	Signature       string `json:"signature"`
}

func (e Entry) computeEntryHash() (string, []byte, error) {
	body := canonicalEntryBody{
		Seq:            e.Seq,
		Timestamp:      e.Timestamp,
		ActorID:        e.ActorID,
		NodeID:         e.NodeID,
		Action:         e.Action,
		TargetID:       e.TargetID,
		RemoteIP:       e.RemoteIP,
		Detail:         e.Detail,
		PrevHashSHA384: e.PrevHashSHA384,
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return "", nil, err
	}
	sum := sha512.Sum384(raw)
	return hex.EncodeToString(sum[:]), sum[:], nil
}

// Logger writes append-only, hash-chained, ML-DSA-87 signed JSONL audit entries.
type Logger struct {
	mu        sync.Mutex
	file      *os.File
	path      string
	signer    crypto.Signer
	nodeID    string
	seq       uint64
	prevHash  string
	recent    []Entry
	recentCap int
	now       func() time.Time
}

// Open creates or opens an append-only JSONL audit log at path, resuming its sequence and
// hash chain from any existing entries.
func Open(path string, signer crypto.Signer, nodeID string) (*Logger, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("audit log path must not be empty")
	}
	if signer == nil {
		return nil, errors.New("ML-DSA signer is required for audit log")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve audit log path: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(absPath), 0o700); err != nil {
		return nil, fmt.Errorf("create audit log directory: %w", err)
	}

	f, err := os.OpenFile(absPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}

	l := &Logger{
		file:      f,
		path:      absPath,
		signer:    signer,
		nodeID:    strings.TrimSpace(nodeID),
		prevHash:  GenesisHashSHA384,
		recentCap: defaultRecentRingCap,
		now:       time.Now,
	}

	// Resume chain head and recent buffer from existing lines.
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			_ = f.Close()
			return nil, fmt.Errorf("corrupt existing audit log entry at seq %d: %w", l.seq+1, err)
		}
		l.seq = e.Seq
		l.prevHash = e.EntryHashSHA384
		l.pushRecentLocked(e)
	}
	if err := sc.Err(); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("scan existing audit log: %w", err)
	}
	if _, err := f.Seek(0, io.SeekEnd); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("seek audit log end: %w", err)
	}
	return l, nil
}

// SetClock overrides the timestamp generator for deterministic tests.
func (l *Logger) SetClock(fn func() time.Time) {
	if fn != nil {
		l.mu.Lock()
		l.now = fn
		l.mu.Unlock()
	}
}

// Path returns the filesystem path of the JSONL audit log.
func (l *Logger) Path() string {
	return l.path
}

// Record hashes, ML-DSA-87 signs, and fsync-appends an audit event to the JSONL chain.
func (l *Logger) Record(in RecordInput) (*Entry, error) {
	if l == nil {
		return nil, nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.file == nil {
		return nil, errors.New("audit logger is closed")
	}

	nodeID := strings.TrimSpace(in.NodeID)
	if nodeID == "" {
		nodeID = l.nodeID
	}
	entry := Entry{
		Seq:            l.seq + 1,
		Timestamp:      l.now().UTC().Format(time.RFC3339Nano),
		ActorID:        strings.TrimSpace(in.ActorID),
		NodeID:         nodeID,
		Action:         strings.TrimSpace(in.Action),
		TargetID:       strings.TrimSpace(in.TargetID),
		RemoteIP:       strings.TrimSpace(in.RemoteIP),
		Detail:         strings.TrimSpace(in.Detail),
		PrevHashSHA384: l.prevHash,
		Algorithm:      string(l.signer.Algorithm()),
		KeyID:          l.signer.KeyID(),
	}

	hashHex, hashBytes, err := entry.computeEntryHash()
	if err != nil {
		return nil, fmt.Errorf("hash audit entry: %w", err)
	}
	entry.EntryHashSHA384 = hashHex

	sig, err := l.signer.Sign(ContextAuditLog, hashBytes)
	if err != nil {
		return nil, fmt.Errorf("sign audit entry: %w", err)
	}
	entry.Signature = base64.StdEncoding.EncodeToString(sig)

	line, err := json.Marshal(entry)
	if err != nil {
		return nil, fmt.Errorf("marshal audit entry: %w", err)
	}
	line = append(line, '\n')
	if _, err := l.file.Write(line); err != nil {
		return nil, fmt.Errorf("write audit entry: %w", err)
	}
	if err := l.file.Sync(); err != nil {
		return nil, fmt.Errorf("sync audit log: %w", err)
	}

	l.seq = entry.Seq
	l.prevHash = entry.EntryHashSHA384
	l.pushRecentLocked(entry)

	cp := entry
	return &cp, nil
}

// ListRecent returns recent audit entries in reverse-chronological order (newest first).
func (l *Logger) ListRecent(limit, offset int) ([]Entry, int) {
	if l == nil {
		return []Entry{}, 0
	}
	if limit <= 0 {
		limit = 50
	}
	if limit > 200 {
		limit = 200
	}
	if offset < 0 {
		offset = 0
	}

	l.mu.Lock()
	total := len(l.recent)
	snapshot := make([]Entry, total)
	for i := 0; i < total; i++ {
		snapshot[i] = l.recent[total-1-i]
	}
	l.mu.Unlock()

	if offset >= total {
		return []Entry{}, total
	}
	end := offset + limit
	if end > total {
		end = total
	}
	return snapshot[offset:end], total
}

// Close flushes and closes the underlying audit log file.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file == nil {
		return nil
	}
	err := l.file.Close()
	l.file = nil
	return err
}

func (l *Logger) pushRecentLocked(e Entry) {
	l.recent = append(l.recent, e)
	if len(l.recent) > l.recentCap {
		copy(l.recent, l.recent[len(l.recent)-l.recentCap:])
		l.recent = l.recent[:l.recentCap]
	}
}

// VerifyReport summarizes a successful offline verification of a signed audit log chain.
type VerifyReport struct {
	VerifiedCount  int    `json:"verified_count"`
	FirstSeq       uint64 `json:"first_seq"`
	LastSeq        uint64 `json:"last_seq"`
	HeadHashSHA384 string `json:"head_hash_sha384"`
	Algorithm      string `json:"algorithm"`
	KeyID          string `json:"key_id"`
}

// VerifyFile verifies every line, sequence link, SHA-384 hash chain pointer, and FIPS 204
// ML-DSA-87 signature in a JSONL audit log file.
func VerifyFile(logPath string, resolvePubKey func(keyID string) ([]byte, error)) (VerifyReport, error) {
	f, err := os.Open(logPath)
	if err != nil {
		return VerifyReport{}, fmt.Errorf("open audit log: %w", err)
	}
	defer f.Close()
	return VerifyReader(f, resolvePubKey)
}

// VerifyReader validates an audit JSONL stream for sequence continuity, hash-chain integrity,
// and ML-DSA-87 signature authenticity under ContextAuditLog.
func VerifyReader(r io.Reader, resolvePubKey func(keyID string) ([]byte, error)) (VerifyReport, error) {
	if resolvePubKey == nil {
		return VerifyReport{}, errors.New("public key resolver is required")
	}
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64<<10), 2<<20)

	var (
		expectedSeq  uint64 = 1
		expectedPrev        = GenesisHashSHA384
		lineNo              = 0
		report       VerifyReport
		keyCache     = make(map[string][]byte)
	)

	for sc.Scan() {
		lineNo++
		raw := strings.TrimSpace(sc.Text())
		if raw == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(raw), &e); err != nil {
			return VerifyReport{}, fmt.Errorf("line %d: malformed JSON: %w", lineNo, err)
		}
		if e.Seq != expectedSeq {
			return VerifyReport{}, fmt.Errorf("line %d: sequence break (expected seq %d, got %d — possible deleted or reordered entry)", lineNo, expectedSeq, e.Seq)
		}
		if !strings.EqualFold(e.PrevHashSHA384, expectedPrev) {
			return VerifyReport{}, fmt.Errorf("line %d (seq %d): prev_hash_sha384 chain mismatch", lineNo, e.Seq)
		}
		computedHex, computedBytes, err := e.computeEntryHash()
		if err != nil {
			return VerifyReport{}, fmt.Errorf("line %d (seq %d): recompute hash: %w", lineNo, e.Seq, err)
		}
		if !strings.EqualFold(computedHex, e.EntryHashSHA384) {
			return VerifyReport{}, fmt.Errorf("line %d (seq %d): entry_hash_sha384 tampered (content modified)", lineNo, e.Seq)
		}

		alg, err := crypto.ParseSignAlgorithm(e.Algorithm)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("line %d (seq %d): unsupported algorithm %q", lineNo, e.Seq, e.Algorithm)
		}
		pubKey, ok := keyCache[e.KeyID]
		if !ok {
			pubKey, err = resolvePubKey(e.KeyID)
			if err != nil {
				return VerifyReport{}, fmt.Errorf("line %d (seq %d): resolve public key %q: %w", lineNo, e.Seq, e.KeyID, err)
			}
			keyCache[e.KeyID] = pubKey
		}
		sigBytes, err := base64.StdEncoding.DecodeString(e.Signature)
		if err != nil {
			return VerifyReport{}, fmt.Errorf("line %d (seq %d): invalid base64 signature: %w", lineNo, e.Seq, err)
		}
		if err := crypto.VerifyMLDSA(alg, pubKey, ContextAuditLog, computedBytes, sigBytes); err != nil {
			return VerifyReport{}, fmt.Errorf("line %d (seq %d): ML-DSA signature verification FAILED: %w", lineNo, e.Seq, err)
		}

		if report.VerifiedCount == 0 {
			report.FirstSeq = e.Seq
		}
		report.VerifiedCount++
		report.LastSeq = e.Seq
		report.HeadHashSHA384 = e.EntryHashSHA384
		report.Algorithm = e.Algorithm
		report.KeyID = e.KeyID

		expectedSeq++
		expectedPrev = e.EntryHashSHA384
	}
	if err := sc.Err(); err != nil {
		return VerifyReport{}, fmt.Errorf("read audit log: %w", err)
	}
	if report.VerifiedCount == 0 {
		return VerifyReport{}, errors.New("audit log contains no entries")
	}
	return report, nil
}
