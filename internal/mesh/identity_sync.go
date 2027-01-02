package mesh

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"go-share/internal/auth"
	"go-share/internal/crypto"
	"go-share/internal/domain"
	"go-share/internal/repository"
)

// UserSyncRecord carries a user's credentials and optional public PQC key across paired LAN peers.
type UserSyncRecord struct {
	ID           string             `json:"id"`
	Email        string             `json:"email"`
	Name         string             `json:"name"`
	Role         string             `json:"role,omitempty"`
	PasswordHash string             `json:"password_hash"`
	CreatedAt    time.Time          `json:"created_at"`
	UpdatedAt    time.Time          `json:"updated_at"`
	PQCKey       *domain.UserPQCKey `json:"pqc_key,omitempty"`
}

// UserSyncPayload is exchanged bidirectionally on POST /api/v1/mesh/sync/users.
type UserSyncPayload struct {
	Users []UserSyncRecord `json:"users"`
}

// IdentitySyncService coordinates cross-node ML-DSA-87 JWT trust and user identity gossip.
type IdentitySyncService struct {
	pairing *PairingService
	users   repository.UserRepository
	pqcKeys repository.PQCKeyRepository
	tokens  *auth.TokenManager
	logger  *slog.Logger
}

// NewIdentitySyncService wires dynamic peer ML-DSA-87 JWT verification and user identity sync
// into PairingService hooks and hydrates existing trusted peers on startup.
func NewIdentitySyncService(
	ctx context.Context,
	pairing *PairingService,
	users repository.UserRepository,
	pqcKeys repository.PQCKeyRepository,
	tokens *auth.TokenManager,
	logger *slog.Logger,
) *IdentitySyncService {
	svc := &IdentitySyncService{
		pairing: pairing,
		users:   users,
		pqcKeys: pqcKeys,
		tokens:  tokens,
		logger:  logger,
	}

	// Hydrate TokenManager with all already-paired peers' ML-DSA-87 public keys.
	if pairing != nil && pairing.Peers() != nil && tokens != nil {
		if existing, err := pairing.Peers().List(ctx); err == nil {
			for _, peer := range existing {
				svc.registerPeerJWTKey(peer)
			}
		}
	}

	if pairing != nil {
		pairing.SetHooks(
			func(peer domain.TrustedPeer) {
				svc.registerPeerJWTKey(peer)
				// Bootstrap bidirectional user identity sync immediately on pairing!
				syncCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				if err := svc.SyncUsersWithPeer(syncCtx, peer); err != nil && svc.logger != nil {
					svc.logger.Warn("initial mesh user sync after pairing failed", "peer_id", peer.NodeID, "error", err)
				}
			},
			func(nodeID string) {
				if svc.tokens != nil {
					svc.tokens.RemoveVerifyKey(nodeID)
				}
			},
		)
	}

	return svc
}

func (s *IdentitySyncService) registerPeerJWTKey(peer domain.TrustedPeer) {
	if s.tokens == nil {
		return
	}
	alg, err := crypto.ParseSignAlgorithm(peer.SigningAlgorithm)
	if err != nil || alg != crypto.SignMLDSA87 {
		return
	}
	_ = s.tokens.AddMLDSAPublicKey(peer.NodeID, alg, peer.SigningPublicKey)
}

// HandleSyncUsers merges incoming federated user records and returns this node's full user catalog
// for single-round-trip bidirectional reconciliation.
func (s *IdentitySyncService) HandleSyncUsers(ctx context.Context, incoming []UserSyncRecord) ([]UserSyncRecord, error) {
	if err := s.applyRecords(ctx, incoming); err != nil {
		return nil, err
	}
	return s.exportLocalRecords(ctx)
}

// SyncUsersWithPeer performs a signed ML-DSA-87 bidirectional user sync with a single paired peer.
// Strictly refuses cleartext HTTP whenever the peer has a pinned CA or TLS endpoint.
func (s *IdentitySyncService) SyncUsersWithPeer(ctx context.Context, peer domain.TrustedPeer) error {
	if s.pairing == nil || s.pairing.Signer() == nil {
		return nil
	}
	allowLoop := s.pairing.allowLoopback()
	if peerRequiresHTTPS(peer) && len(orderedDialURLsForPeer(peer, allowLoop)) == 0 {
		return fmt.Errorf("refusing user identity sync with TLS-paired peer %s without valid https:// URLs", peer.NodeID)
	}
	localRecs, err := s.exportLocalRecords(ctx)
	if err != nil {
		return err
	}
	body, err := json.Marshal(UserSyncPayload{Users: localRecs})
	if err != nil {
		return err
	}
	resp, err := DoSignedPeerJSON(ctx, s.pairing.Signer(), peer, http.MethodPost, "/api/v1/mesh/sync/users", body, s.pairing.Now())
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("peer user sync returned HTTP %d", resp.StatusCode)
	}
	var peerPayload UserSyncPayload
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&peerPayload); err != nil {
		return fmt.Errorf("decode peer user sync response: %w", err)
	}
	return s.applyRecords(ctx, peerPayload.Users)
}

// BroadcastUser pushes a newly registered or updated user record to all currently paired peers.
// Strictly skips any TLS-paired peer whose BaseURLs lack a valid https:// endpoint.
func (s *IdentitySyncService) BroadcastUser(ctx context.Context, user domain.User) {
	if s.pairing == nil || s.pairing.Peers() == nil {
		return
	}
	peers, err := s.pairing.Peers().List(ctx)
	if err != nil || len(peers) == 0 {
		return
	}
	allowLoop := s.pairing.allowLoopback()
	rec := s.buildRecord(ctx, user)
	body, err := json.Marshal(UserSyncPayload{Users: []UserSyncRecord{rec}})
	if err != nil {
		return
	}
	for _, peer := range peers {
		if peerRequiresHTTPS(peer) && len(orderedDialURLsForPeer(peer, allowLoop)) == 0 {
			if s.logger != nil {
				s.logger.Warn("refusing user identity gossip to TLS-paired peer without valid https:// URLs", "peer_id", peer.NodeID)
			}
			continue
		}
		resp, err := DoSignedPeerJSON(ctx, s.pairing.Signer(), peer, http.MethodPost, "/api/v1/mesh/sync/users", body, s.pairing.Now())
		if err != nil {
			if s.logger != nil {
				s.logger.Debug("mesh user gossip skipped unreachable peer", "peer_id", peer.NodeID, "error", err)
			}
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
}

// BroadcastPQCKey propagates a user's rotated public PQC recipient key to all paired peers.
func (s *IdentitySyncService) BroadcastPQCKey(ctx context.Context, key domain.UserPQCKey) {
	if s.users == nil {
		return
	}
	user, err := s.users.GetByID(ctx, key.UserID)
	if err != nil {
		return
	}
	s.BroadcastUser(ctx, *user)
}

func (s *IdentitySyncService) exportLocalRecords(ctx context.Context) ([]UserSyncRecord, error) {
	if s.users == nil {
		return nil, nil
	}
	allUsers, err := s.users.ListAll(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]UserSyncRecord, 0, len(allUsers))
	for _, u := range allUsers {
		out = append(out, s.buildRecord(ctx, u))
	}
	return out, nil
}

func (s *IdentitySyncService) buildRecord(ctx context.Context, u domain.User) UserSyncRecord {
	rec := UserSyncRecord{
		ID:           u.ID,
		Email:        u.Email,
		Name:         u.Name,
		PasswordHash: u.PasswordHash,
		CreatedAt:    u.CreatedAt,
		UpdatedAt:    u.UpdatedAt,
	}
	if s.pqcKeys != nil {
		if k, err := s.pqcKeys.GetActiveUserKey(ctx, u.ID); err == nil {
			pub := k.PublicView()
			rec.PQCKey = &pub
		}
	}
	return rec
}

func isValidPHCPBKDF2Hash(h string) bool {
	if len(h) > 256 || strings.Count(h, "$") != 4 {
		return false
	}
	return strings.HasPrefix(h, "$pbkdf2-sha512$i=") || strings.HasPrefix(h, "$pbkdf2-sha256$i=")
}

func (s *IdentitySyncService) applyRecords(ctx context.Context, records []UserSyncRecord) error {
	if s.users == nil {
		return nil
	}
	now := time.Now().UTC()
	if s.pairing != nil {
		now = s.pairing.Now()
	}
	for _, rec := range records {
		if !domain.IsValidUUID(rec.ID) || domain.ValidateEmail(rec.Email) != nil {
			continue
		}
		name := strings.TrimSpace(rec.Name)
		if len(name) > 100 {
			continue
		}
		if !isValidPHCPBKDF2Hash(rec.PasswordHash) {
			continue
		}
		updatedAt := rec.UpdatedAt
		if updatedAt.After(now.Add(5 * time.Minute)) {
			updatedAt = now
		}
		email := domain.NormalizeEmail(rec.Email)
		passwordHash := rec.PasswordHash
		// Never allow remote synced records to escalate an existing or newly synced local user to admin.
		role := domain.RoleMember
		if existing, err := s.users.GetByEmail(ctx, email); err == nil && existing != nil {
			if existing.PasswordHash != "" {
				passwordHash = existing.PasswordHash
			}
			role = domain.NormalizeRole(existing.Role)
		}
		u := &domain.User{
			ID:           rec.ID,
			Email:        email,
			Name:         name,
			Role:         role,
			PasswordHash: passwordHash,
			CreatedAt:    rec.CreatedAt,
			UpdatedAt:    updatedAt,
		}
		if err := s.users.UpsertSynced(ctx, u); err != nil {
			return err
		}
		if rec.PQCKey != nil && s.pqcKeys != nil {
			if alg, err := crypto.ParseKEMAlgorithm(rec.PQCKey.Algorithm); err == nil {
				if err := crypto.ValidateRecipientPublicKey(alg, rec.PQCKey.PublicKey); err == nil {
					pub := rec.PQCKey.PublicView()
					// Ensure key references the canonical local user ID for this email.
					if canonical, err := s.users.GetByEmail(ctx, u.Email); err == nil {
						pub.UserID = canonical.ID
					}
					_ = s.pqcKeys.UpsertUserKey(ctx, &pub)
				}
			}
		}
	}
	return nil
}
