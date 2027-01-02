package mesh

import (
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
	"go-share/internal/repository"
)

const (
	defaultQueuePollInterval = 2 * time.Second
	defaultQueueBaseBackoff  = 5 * time.Second
	defaultQueueMaxBackoff   = 5 * time.Minute
	defaultQueueMaxAttempts  = 12
)

// TransferQueue persists outbound encrypted peer file transfers and executes them
// resiliently across offline windows, restarts, and mDNS wake-on-reconnect events.
type TransferQueue struct {
	mu          sync.Mutex
	repo        repository.MeshTransferRepository
	catalog     *CatalogService
	pairing     *PairingService
	registry    *PeerRegistry
	files       repository.FileRepository
	logger      *slog.Logger
	now         func() time.Time
	baseBackoff time.Duration
	maxBackoff  time.Duration
	maxAttempts int
	wakeCh      chan struct{}
}

// NewTransferQueue constructs a TransferQueue and wires automatic pairing and wake-on-mDNS hooks.
func NewTransferQueue(
	repo repository.MeshTransferRepository,
	catalog *CatalogService,
	pairing *PairingService,
	registry *PeerRegistry,
	files repository.FileRepository,
	logger *slog.Logger,
) *TransferQueue {
	q := &TransferQueue{
		repo:        repo,
		catalog:     catalog,
		pairing:     pairing,
		registry:    registry,
		files:       files,
		logger:      logger,
		now:         time.Now,
		baseBackoff: defaultQueueBaseBackoff,
		maxBackoff:  defaultQueueMaxBackoff,
		maxAttempts: defaultQueueMaxAttempts,
		wakeCh:      make(chan struct{}, 1),
	}

	if registry != nil {
		registry.SetOnPeerOnline(func(info NodeInfo) {
			if info.NodeID == "" {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			q.WakeForPeer(ctx, info.NodeID)
		})
		registry.SetOnPeerCandidateURLs(func(nodeID string, urls []string) {
			if nodeID == "" || len(urls) == 0 {
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			q.WakeForPeer(ctx, nodeID, urls...)
		})
	}
	if pairing != nil {
		pairing.SetHooks(
			func(peer domain.TrustedPeer) {
				ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				q.enqueueReplicatedFilesForPeer(ctx, peer.NodeID)
				q.WakeForPeer(ctx, peer.NodeID, peer.BaseURLs...)
			},
			func(nodeID string) {
				ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				q.cancelPendingForPeer(ctx, nodeID)
			},
		)
	}
	return q
}

// SetClock overrides the queue's clock for deterministic tests.
func (q *TransferQueue) SetClock(fn func() time.Time) {
	if fn != nil {
		q.mu.Lock()
		q.now = fn
		q.mu.Unlock()
	}
}

// SetBackoff configures the initial and maximum exponential retry backoff durations.
func (q *TransferQueue) SetBackoff(base, max time.Duration) {
	q.mu.Lock()
	if base > 0 {
		q.baseBackoff = base
	}
	if max > 0 {
		q.maxBackoff = max
	}
	q.mu.Unlock()
}

func (q *TransferQueue) currentTime() time.Time {
	q.mu.Lock()
	fn := q.now
	q.mu.Unlock()
	return fn().UTC()
}

// Start runs the background transfer worker loop until ctx is cancelled.
// On startup, any stale in_progress jobs from a prior crash are reset to pending.
func (q *TransferQueue) Start(ctx context.Context) {
	if q.repo == nil {
		return
	}
	q.recoverInterruptedJobs(ctx)

	go func() {
		ticker := time.NewTicker(defaultQueuePollInterval)
		defer ticker.Stop()

		for {
			q.ProcessDue(ctx)
			select {
			case <-ctx.Done():
				return
			case <-q.wakeCh:
			case <-ticker.C:
			}
		}
	}()
}

// Enqueue creates (or deduplicates) a durable transfer job pushing fileID to targetNodeID.
func (q *TransferQueue) Enqueue(ctx context.Context, ownerID, fileID, targetNodeID string) (*domain.MeshTransferJob, error) {
	if q.repo == nil || q.files == nil || q.pairing == nil || q.pairing.Peers() == nil {
		return nil, errors.New("mesh transfer queue is not configured")
	}
	file, err := q.files.GetByID(ctx, fileID)
	if err != nil {
		return nil, err
	}
	if file.OwnerID != ownerID {
		return nil, domain.ErrForbidden
	}
	if file.StorageKey == "" {
		return nil, domain.NewValidationError("file_id", "file blob is not stored locally on this node")
	}
	if _, err := q.pairing.Peers().GetByNodeID(ctx, targetNodeID); err != nil {
		return nil, err
	}

	now := q.currentTime()

	// Short-circuit if target peer already holds a replica of this file.
	if slices.Contains(file.Replicas, targetNodeID) {
		id, err := domain.NewUUID()
		if err != nil {
			return nil, err
		}
		done := &domain.MeshTransferJob{
			ID:           id,
			OwnerID:      ownerID,
			FileID:       file.ID,
			FileName:     file.Name,
			FileSHA384:   file.SHA384,
			TargetNodeID: targetNodeID,
			Status:       domain.TransferStatusCompleted,
			NextRetryAt:  now,
			CreatedAt:    now,
			UpdatedAt:    now,
		}
		return done, nil
	}

	// Deduplicate against existing pending/in_progress jobs for the same target peer & file (or identical SHA-384).
	existing, err := q.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	for _, j := range existing {
		if j.OwnerID != ownerID || j.TargetNodeID != targetNodeID {
			continue
		}
		if j.Status != domain.TransferStatusPending && j.Status != domain.TransferStatusInProgress {
			continue
		}
		if j.FileID == file.ID || (file.SHA384 != "" && j.FileSHA384 == file.SHA384) {
			cp := j
			return &cp, nil
		}
	}

	id, err := domain.NewUUID()
	if err != nil {
		return nil, err
	}
	job := &domain.MeshTransferJob{
		ID:           id,
		OwnerID:      ownerID,
		FileID:       file.ID,
		FileName:     file.Name,
		FileSHA384:   file.SHA384,
		TargetNodeID: targetNodeID,
		Status:       domain.TransferStatusPending,
		Attempts:     0,
		NextRetryAt:  now,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	if err := q.repo.Upsert(ctx, job); err != nil {
		return nil, err
	}
	q.signalWake()
	return job, nil
}

// EnqueueForReplicatePolicy enqueues outbound replication jobs to all paired peers
// whenever a locally stored file has SyncPolicyReplicate enabled.
func (q *TransferQueue) EnqueueForReplicatePolicy(ctx context.Context, file domain.File) {
	if q.repo == nil || q.pairing == nil || q.pairing.Peers() == nil {
		return
	}
	if file.SyncPolicy != domain.SyncPolicyReplicate || file.StorageKey == "" {
		return
	}
	peers, err := q.pairing.Peers().List(ctx)
	if err != nil {
		return
	}
	for _, peer := range peers {
		if slices.Contains(file.Replicas, peer.NodeID) {
			continue
		}
		if _, err := q.Enqueue(ctx, file.OwnerID, file.ID, peer.NodeID); err != nil && q.logger != nil {
			q.logger.Warn("auto-replicate enqueue failed", "file_id", file.ID, "peer_id", peer.NodeID, "error", err)
		}
	}
}

// WakeForPeer resets retry backoff for pending transfers targeting nodeID and wakes the worker.
// Candidate newURLs (e.g. from an mDNS DHCP reconnect announcement) are NEVER persisted or prepended
// to TrustedPeer.BaseURLs unless they disallow TLS downgrade AND pass a signed ML-DSA-87 VerifyPeerEndpoint check.
func (q *TransferQueue) WakeForPeer(ctx context.Context, nodeID string, newURLs ...string) {
	if q.repo == nil || strings.TrimSpace(nodeID) == "" {
		return
	}
	if q.pairing != nil && q.pairing.Peers() != nil && len(newURLs) > 0 {
		if peer, err := q.pairing.Peers().GetByNodeID(ctx, nodeID); err == nil {
			allowLoop := q.pairing.allowLoopback()
			reqHTTPS := peerRequiresHTTPS(*peer)
			changed := false
			for _, raw := range newURLs {
				u := strings.TrimRight(strings.TrimSpace(raw), "/")
				if u == "" || containsURLFold(peer.BaseURLs, u) {
					continue
				}
				if !isSafePeerBaseURLWithLoopback(u, allowLoop) {
					continue
				}
				if reqHTTPS && !strings.HasPrefix(strings.ToLower(u), "https://") {
					continue
				}
				if err := q.pairing.VerifyPeerEndpoint(ctx, *peer, u); err != nil {
					if q.logger != nil {
						q.logger.Warn("rejected unverified candidate peer URL", "node_id", nodeID, "url", u, "error", err)
					}
					continue
				}
				peer.BaseURLs = prependUniqueURL(u, peer.BaseURLs)
				changed = true
			}
			if changed {
				_ = q.pairing.Peers().Upsert(ctx, peer)
				if q.registry != nil {
					q.registry.MarkTrustedPeer(*peer)
				}
			}
		}
	}

	jobs, err := q.repo.List(ctx)
	if err != nil {
		return
	}
	now := q.currentTime()
	wokeAny := false
	for _, j := range jobs {
		if j.TargetNodeID != nodeID || j.Status != domain.TransferStatusPending {
			continue
		}
		j.NextRetryAt = now
		j.UpdatedAt = now
		if err := q.repo.Upsert(ctx, &j); err == nil {
			wokeAny = true
		}
	}
	if wokeAny {
		q.signalWake()
	}
	if q.catalog != nil && q.pairing != nil && q.pairing.Peers() != nil {
		if peer, err := q.pairing.Peers().GetByNodeID(ctx, nodeID); err == nil {
			go func(p domain.TrustedPeer) {
				syncCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
				defer cancel()
				_ = q.catalog.SyncCatalogWithPeer(syncCtx, p)
			}(*peer)
		}
	}
}

// ProcessDue executes all pending transfer jobs whose NextRetryAt <= now.
// Returns the number of jobs attempted in this pass.
func (q *TransferQueue) ProcessDue(ctx context.Context) int {
	if q.repo == nil || q.catalog == nil {
		return 0
	}
	jobs, err := q.repo.List(ctx)
	if err != nil {
		return 0
	}
	now := q.currentTime()
	processed := 0
	for _, job := range jobs {
		if ctx.Err() != nil {
			break
		}
		if job.Status != domain.TransferStatusPending || job.NextRetryAt.After(now) {
			continue
		}
		q.executeJob(ctx, job)
		processed++
	}
	return processed
}

func (q *TransferQueue) executeJob(ctx context.Context, job domain.MeshTransferJob) {
	now := q.currentTime()
	job.Status = domain.TransferStatusInProgress
	job.Attempts++
	job.UpdatedAt = now
	if err := q.repo.Upsert(ctx, &job); err != nil {
		return
	}

	_, err := q.catalog.PushFileToPeer(ctx, job.OwnerID, job.FileID, job.TargetNodeID)
	doneAt := q.currentTime()
	job.UpdatedAt = doneAt
	if err == nil {
		job.Status = domain.TransferStatusCompleted
		job.LastError = ""
		_ = q.repo.Upsert(ctx, &job)
		return
	}

	job.LastError = err.Error()
	if !IsTransientTransferError(err) || job.Attempts >= q.maxAttempts {
		job.Status = domain.TransferStatusFailed
		_ = q.repo.Upsert(ctx, &job)
		return
	}

	// Exponential backoff: base * 3^(attempts-1), capped at maxBackoff.
	backoff := q.computeBackoff(job.Attempts)
	job.Status = domain.TransferStatusPending
	job.NextRetryAt = doneAt.Add(backoff)
	_ = q.repo.Upsert(ctx, &job)
}

func (q *TransferQueue) computeBackoff(attempts int) time.Duration {
	q.mu.Lock()
	base := q.baseBackoff
	maxB := q.maxBackoff
	q.mu.Unlock()

	d := base
	for i := 1; i < attempts; i++ {
		d *= 3
		if d >= maxB {
			return maxB
		}
	}
	if d > maxB {
		return maxB
	}
	return d
}

// ListByOwner returns all transfer jobs owned by ownerID (newest first).
func (q *TransferQueue) ListByOwner(ctx context.Context, ownerID string) ([]domain.MeshTransferJob, error) {
	if q.repo == nil {
		return []domain.MeshTransferJob{}, nil
	}
	all, err := q.repo.List(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]domain.MeshTransferJob, 0)
	for _, j := range all {
		if j.OwnerID == ownerID {
			out = append(out, j)
		}
	}
	return out, nil
}

// Cancel cancels a pending or failed transfer job owned by ownerID.
func (q *TransferQueue) Cancel(ctx context.Context, ownerID, jobID string) error {
	if q.repo == nil {
		return domain.ErrNotFound
	}
	job, err := q.repo.GetByID(ctx, jobID)
	if err != nil {
		return err
	}
	if job.OwnerID != ownerID {
		return domain.ErrForbidden
	}
	if job.Status == domain.TransferStatusCompleted {
		return domain.NewValidationError("status", "completed transfer job cannot be cancelled")
	}
	job.Status = domain.TransferStatusCancelled
	job.UpdatedAt = q.currentTime()
	return q.repo.Upsert(ctx, job)
}

// IsTransientTransferError reports whether a peer transfer failure is likely caused by
// an offline peer or transient network issue (eligible for durable queueing & retry).
func IsTransientTransferError(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, domain.ErrNotFound) ||
		errors.Is(err, domain.ErrForbidden) ||
		errors.Is(err, domain.ErrUnauthorized) ||
		errors.Is(err, domain.ErrEncryptionDisabled) {
		return false
	}
	var ve *domain.ValidationError
	if errors.As(err, &ve) {
		return false
	}
	return true
}

func (q *TransferQueue) recoverInterruptedJobs(ctx context.Context) {
	jobs, err := q.repo.List(ctx)
	if err != nil {
		return
	}
	now := q.currentTime()
	for _, j := range jobs {
		if j.Status == domain.TransferStatusInProgress {
			j.Status = domain.TransferStatusPending
			j.NextRetryAt = now
			j.UpdatedAt = now
			_ = q.repo.Upsert(ctx, &j)
		}
	}
}

func (q *TransferQueue) enqueueReplicatedFilesForPeer(ctx context.Context, targetNodeID string) {
	if q.files == nil {
		return
	}
	allFiles, err := q.files.ListAll(ctx)
	if err != nil {
		return
	}
	for _, f := range allFiles {
		if f.SyncPolicy == domain.SyncPolicyReplicate && f.StorageKey != "" && !slices.Contains(f.Replicas, targetNodeID) {
			_, _ = q.Enqueue(ctx, f.OwnerID, f.ID, targetNodeID)
		}
	}
}

func (q *TransferQueue) cancelPendingForPeer(ctx context.Context, targetNodeID string) {
	jobs, err := q.repo.List(ctx)
	if err != nil {
		return
	}
	now := q.currentTime()
	for _, j := range jobs {
		if j.TargetNodeID == targetNodeID && (j.Status == domain.TransferStatusPending || j.Status == domain.TransferStatusInProgress) {
			j.Status = domain.TransferStatusCancelled
			j.LastError = "peer unpaired"
			j.UpdatedAt = now
			_ = q.repo.Upsert(ctx, &j)
		}
	}
}

func (q *TransferQueue) signalWake() {
	select {
	case q.wakeCh <- struct{}{}:
	default:
	}
}
