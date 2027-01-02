package updater

import (
	"context"
	"errors"
	"io"
	"time"
)

// Auto-update scheduler modes.
const (
	ModeOff   = "off"
	ModeCheck = "check"
	ModeApply = "apply"
	ModeMesh  = "mesh"
)

// Rollout scopes.
const (
	ScopeSelf = "self"
	ScopeMesh = "mesh"
)

// Rollout lifecycle states.
const (
	RolloutStateIdle      = "idle"
	RolloutStateRunning   = "running"
	RolloutStateCompleted = "completed"
	RolloutStateFailed    = "failed"
	RolloutStateHalted    = "halted"
)

// Per-node rollout lifecycle states.
const (
	NodeStatePending     = "pending"
	NodeStateDownloading = "downloading"
	NodeStateRelaying    = "relaying"
	NodeStateDraining    = "draining"
	NodeStateVerifying   = "verifying"
	NodeStateRestarting  = "restarting"
	NodeStateHealthy     = "healthy"
	NodeStateSkipped     = "skipped"
	NodeStateRolledBack  = "rolled_back"
	NodeStateFailed      = "failed"
)

// Updater defaults and safety bounds.
const (
	DefaultRepo               = "Sambit003/go-share"
	DefaultGitHubAPIURL       = "https://api.github.com"
	DefaultGitHubWebURL       = "https://github.com"
	DefaultCheckInterval      = 6 * time.Hour
	MinCheckInterval          = 15 * time.Minute
	MaxUpdateArchiveSize      = 256 << 20 // 256 MiB
	MaxUpdateMetadataSize     = 1 << 20   // 1 MiB
	DefaultDrainTimeout       = 60 * time.Second
	DefaultPeerHealthyTimeout = 45 * time.Second
	DefaultPeerPollInterval   = 1 * time.Second
	DefaultSmokeTestTimeout   = 5 * time.Second
)

// Sentinel errors returned by the updater engine.
var (
	ErrRolloutInProgress     = errors.New("an update rollout is already in progress")
	ErrDowngradeNotAllowed   = errors.New("downgrade is not allowed without explicit force")
	ErrAlreadyUpToDate       = errors.New("already running target version")
	ErrMeshUpdateDisabled    = errors.New("mesh-orchestrated updates are disabled on this node")
	ErrSelfUpdateUnsupported = errors.New("self-update is not supported on this node")
	ErrNoStableRelease       = errors.New("no stable release available")
	ErrInvalidConfig         = errors.New("invalid updater configuration")
)

// StatusSnapshot is the JSON contract returned by GET /api/v1/system/update
// and PATCH /api/v1/system/update/config.
type StatusSnapshot struct {
	CurrentVersion  string         `json:"current_version"`
	GOOS            string         `json:"goos"`
	GOARCH          string         `json:"goarch"`
	Mode            string         `json:"mode"`
	IntervalSeconds int            `json:"interval_seconds"`
	Repo            string         `json:"repo"`
	AllowMesh       bool           `json:"allow_mesh"`
	HasPinnedKey    bool           `json:"has_pinned_key"`
	CanSelfUpdate   bool           `json:"can_self_update"`
	LastCheckedAt   *time.Time     `json:"last_checked_at,omitempty"`
	LatestVersion   string         `json:"latest_version,omitempty"`
	ReleaseURL      string         `json:"release_url,omitempty"`
	UpdateAvailable bool           `json:"update_available"`
	CheckError      string         `json:"check_error,omitempty"`
	Rollout         *RolloutStatus `json:"rollout"`
}

// RolloutStatus tracks an active or most-recent self or mesh rolling update.
type RolloutStatus struct {
	ID            string              `json:"id"`
	State         string              `json:"state"`
	TargetVersion string              `json:"target_version,omitempty"`
	Scope         string              `json:"scope,omitempty"`
	StartedAt     *time.Time          `json:"started_at,omitempty"`
	FinishedAt    *time.Time          `json:"finished_at,omitempty"`
	Error         string              `json:"error,omitempty"`
	Nodes         []NodeRolloutStatus `json:"nodes"`
}

// NodeRolloutStatus tracks a single node's stage in a rolling update.
type NodeRolloutStatus struct {
	NodeID        string     `json:"node_id"`
	Name          string     `json:"name"`
	Self          bool       `json:"self"`
	GOOS          string     `json:"goos"`
	GOARCH        string     `json:"goarch"`
	FromVersion   string     `json:"from_version"`
	TargetVersion string     `json:"target_version"`
	State         string     `json:"state"`
	Message       string     `json:"message,omitempty"`
	UpdatedAt     *time.Time `json:"updated_at,omitempty"`
}

// PeerUpdateStatus is returned by GET /api/v1/mesh/update/status on paired peers.
type PeerUpdateStatus struct {
	NodeID          string `json:"node_id"`
	Name            string `json:"name"`
	Version         string `json:"version"`
	GOOS            string `json:"goos"`
	GOARCH          string `json:"goarch"`
	CanSelfUpdate   bool   `json:"can_self_update"`
	AllowMesh       bool   `json:"allow_mesh"`
	HasPinnedKey    bool   `json:"has_pinned_key"`
	ActiveTransfers int    `json:"active_transfers"`
	State           string `json:"state,omitempty"`
}

// ConfigUpdate is the JSON request body for PATCH /api/v1/system/update/config.
type ConfigUpdate struct {
	Mode            *string `json:"mode,omitempty"`
	IntervalSeconds *int    `json:"interval_seconds,omitempty"`
	AllowMesh       *bool   `json:"allow_mesh,omitempty"`
}

// RolloutRequest is the JSON request body for POST /api/v1/system/update/rollout.
type RolloutRequest struct {
	Scope         string   `json:"scope"`
	TargetVersion string   `json:"target_version,omitempty"`
	Force         bool     `json:"force,omitempty"`
	PeerIDs       []string `json:"peer_ids,omitempty"`
}

// GitHubRelease models the subset of GitHub Releases API JSON used by the updater.
type GitHubRelease struct {
	TagName    string        `json:"tag_name"`
	Name       string        `json:"name,omitempty"`
	HTMLURL    string        `json:"html_url"`
	Draft      bool          `json:"draft"`
	Prerelease bool          `json:"prerelease"`
	Assets     []GitHubAsset `json:"assets"`
}

// GitHubAsset models a downloadable release artifact on GitHub Releases.
type GitHubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

// PeerDescriptor identifies a reachable paired peer discovered by the mesh layer.
type PeerDescriptor struct {
	NodeID string
	Name   string
}

// RelayPayload contains a coordinator-verified release archive and checksums/manifest
// relayed to a paired peer over the LAN mesh.
type RelayPayload struct {
	TargetVersion string
	AssetName     string
	ArchivePath   string
	ArchiveSHA384 string
	SumsBytes     []byte
	ManifestBytes []byte
	Force         bool
}

// RelayedArchiveRequest is passed to Orchestrator.ApplyRelayedArchive on a peer
// receiving a relayed update from a paired mesh coordinator.
type RelayedArchiveRequest struct {
	TargetVersion string
	AssetName     string
	ArchiveReader io.Reader
	SumsBytes     []byte
	ManifestBytes []byte
	Force         bool
}

// PeerClient abstracts paired mesh peer discovery and peer-to-peer update RPCs.
type PeerClient interface {
	ListOnlinePeers(ctx context.Context) ([]PeerDescriptor, error)
	GetPeerUpdateStatus(ctx context.Context, nodeID string) (*PeerUpdateStatus, error)
	RelayApply(ctx context.Context, nodeID string, payload RelayPayload) error
}

// IsValidMode reports whether mode is one of off, check, apply, or mesh.
func IsValidMode(mode string) bool {
	switch mode {
	case ModeOff, ModeCheck, ModeApply, ModeMesh:
		return true
	default:
		return false
	}
}

func cloneRolloutStatus(src *RolloutStatus) *RolloutStatus {
	if src == nil {
		return nil
	}
	cp := *src
	if src.StartedAt != nil {
		t := *src.StartedAt
		cp.StartedAt = &t
	}
	if src.FinishedAt != nil {
		t := *src.FinishedAt
		cp.FinishedAt = &t
	}
	cp.Nodes = make([]NodeRolloutStatus, len(src.Nodes))
	for i, n := range src.Nodes {
		if n.UpdatedAt != nil {
			t := *n.UpdatedAt
			n.UpdatedAt = &t
		}
		cp.Nodes[i] = n
	}
	return &cp
}
