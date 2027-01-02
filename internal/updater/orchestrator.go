package updater

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"go-share/internal/domain"
	"go-share/internal/events"
)

// Options configures an Orchestrator instance.
type Options struct {
	CurrentVersion     string
	GOOS               string
	GOARCH             string
	NodeID             string
	NodeName           string
	ExePath            string
	StateDir           string
	Repo               string
	Mode               string
	Interval           time.Duration
	VerifyKeySource    string
	AllowMesh          bool
	AllowUnpinnedRelay bool

	Broker            *events.Broker
	PeerClient        PeerClient
	HTTPClient        *http.Client
	DrainFn           func(ctx context.Context) error
	RestartFn         func(ctx context.Context, targetVersion, backupPath string) error
	RestartAsync      bool
	SmokeTestFn       func(ctx context.Context, stagedPath string) error
	ActiveTransfersFn func() int

	APIBaseURL          string
	GitHubWebURL        string
	AllowLoopback       bool
	DrainTimeout        time.Duration
	PeerHealthyTimeout  time.Duration
	PeerPollInterval    time.Duration
	SmokeTestTimeout    time.Duration
	MinIntervalOverride time.Duration
	DisableJitter       bool
	CanSelfUpdate       *bool
	NowFn               func() time.Time
}

// Orchestrator coordinates release checks, persisted update preferences,
// self-updates with rollback, peer-relayed updates, and rolling mesh waves.
type Orchestrator struct {
	currentVersion     string
	goos               string
	goarch             string
	nodeID             string
	nodeName           string
	exePath            string
	stateDir           string
	verifyKeySource    string
	allowUnpinnedRelay bool
	canSelfUpdate      bool

	checker           *Checker
	broker            *events.Broker
	peerClient        PeerClient
	httpClient        *http.Client
	drainFn           func(ctx context.Context) error
	restartFn         func(ctx context.Context, targetVersion, backupPath string) error
	restartAsync      bool
	smokeTestFn       func(ctx context.Context, stagedPath string) error
	activeTransfersFn func() int

	allowLoopback      bool
	drainTimeout       time.Duration
	peerHealthyTimeout time.Duration
	peerPollInterval   time.Duration
	smokeTestTimeout   time.Duration
	minInterval        time.Duration
	disableJitter      bool
	nowFn              func() time.Time

	mu                  sync.RWMutex
	mode                string
	interval            time.Duration
	allowMesh           bool
	lastCheckedAt       *time.Time
	latestVersion       string
	releaseURL          string
	updateAvailable     bool
	checkError          string
	lastNotifiedVersion string
	rollout             *RolloutStatus
	rolloutInFlight     bool
	rolloutDoneCh       chan struct{}

	lifecycleMu sync.Mutex
	baseCtx     context.Context
	baseCancel  context.CancelFunc
	started     bool
	wakeCh      chan struct{}
	wg          sync.WaitGroup
}

// New constructs a validated Orchestrator, loading any persisted update-prefs.json from StateDir.
func New(opts Options) (*Orchestrator, error) {
	goos := strings.TrimSpace(opts.GOOS)
	if goos == "" {
		goos = runtime.GOOS
	}
	goarch := strings.TrimSpace(opts.GOARCH)
	if goarch == "" {
		goarch = runtime.GOARCH
	}
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	if mode == "" {
		mode = ModeOff
	}
	if !IsValidMode(mode) {
		return nil, fmt.Errorf("%w: unsupported mode %q", ErrInvalidConfig, opts.Mode)
	}
	minInterval := MinCheckInterval
	if opts.MinIntervalOverride > 0 {
		minInterval = opts.MinIntervalOverride
	}
	interval := opts.Interval
	if interval == 0 {
		interval = DefaultCheckInterval
	}
	if interval < minInterval {
		return nil, fmt.Errorf("%w: interval %s is below minimum %s", ErrInvalidConfig, interval, minInterval)
	}
	repo := strings.TrimSpace(opts.Repo)
	if repo == "" {
		repo = DefaultRepo
	}
	httpClient := opts.HTTPClient
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 2 * time.Minute}
	}
	checker, err := NewChecker(CheckerOptions{
		Repo:          repo,
		APIBaseURL:    opts.APIBaseURL,
		GitHubWebURL:  opts.GitHubWebURL,
		HTTPClient:    httpClient,
		AllowLoopback: opts.AllowLoopback,
	})
	if err != nil {
		return nil, err
	}

	allowMesh := opts.AllowMesh

	// Apply persisted user preferences on top of startup defaults so UI/CLI toggles survive restarts.
	if strings.TrimSpace(opts.StateDir) != "" {
		prefs, err := LoadPrefs(opts.StateDir)
		if err != nil {
			return nil, err
		}
		if prefs != nil {
			if prefs.Mode != "" {
				mode = prefs.Mode
			}
			if prefs.IntervalSeconds > 0 {
				d := time.Duration(prefs.IntervalSeconds) * time.Second
				if d >= minInterval {
					interval = d
				}
			}
			if prefs.AllowMesh != nil {
				allowMesh = *prefs.AllowMesh
			}
		}
	}

	canSelf := ProbeCanSelfUpdate(opts.ExePath)
	if opts.CanSelfUpdate != nil {
		canSelf = *opts.CanSelfUpdate
	}

	drainTimeout := opts.DrainTimeout
	if drainTimeout <= 0 {
		drainTimeout = DefaultDrainTimeout
	}
	peerHealthyTimeout := opts.PeerHealthyTimeout
	if peerHealthyTimeout <= 0 {
		peerHealthyTimeout = DefaultPeerHealthyTimeout
	}
	peerPollInterval := opts.PeerPollInterval
	if peerPollInterval <= 0 {
		peerPollInterval = DefaultPeerPollInterval
	}
	smokeTimeout := opts.SmokeTestTimeout
	if smokeTimeout <= 0 {
		smokeTimeout = DefaultSmokeTestTimeout
	}
	smokeFn := opts.SmokeTestFn
	if smokeFn == nil {
		smokeFn = DefaultSmokeTest
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}

	nodeName := strings.TrimSpace(opts.NodeName)
	if nodeName == "" {
		nodeName = "This device"
	}
	nodeID := strings.TrimSpace(opts.NodeID)
	if nodeID == "" {
		nodeID = "self"
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())

	return &Orchestrator{
		currentVersion:     strings.TrimSpace(opts.CurrentVersion),
		goos:               goos,
		goarch:             goarch,
		nodeID:             nodeID,
		nodeName:           nodeName,
		exePath:            strings.TrimSpace(opts.ExePath),
		stateDir:           strings.TrimSpace(opts.StateDir),
		verifyKeySource:    strings.TrimSpace(opts.VerifyKeySource),
		allowUnpinnedRelay: opts.AllowUnpinnedRelay,
		canSelfUpdate:      canSelf,
		checker:            checker,
		broker:             opts.Broker,
		peerClient:         opts.PeerClient,
		httpClient:         httpClient,
		drainFn:            opts.DrainFn,
		restartFn:          opts.RestartFn,
		restartAsync:       opts.RestartAsync,
		smokeTestFn:        smokeFn,
		activeTransfersFn:  opts.ActiveTransfersFn,
		allowLoopback:      opts.AllowLoopback,
		drainTimeout:       drainTimeout,
		peerHealthyTimeout: peerHealthyTimeout,
		peerPollInterval:   peerPollInterval,
		smokeTestTimeout:   smokeTimeout,
		minInterval:        minInterval,
		disableJitter:      opts.DisableJitter,
		nowFn:              nowFn,
		mode:               mode,
		interval:           interval,
		allowMesh:          allowMesh,
		baseCtx:            baseCtx,
		baseCancel:         baseCancel,
		wakeCh:             make(chan struct{}, 1),
	}, nil
}

// Start launches the background update scheduler. When mode == "off", the scheduler parks
// silently and makes zero outbound network requests.
func (o *Orchestrator) Start(ctx context.Context) {
	o.lifecycleMu.Lock()
	if o.started {
		o.lifecycleMu.Unlock()
		return
	}
	o.started = true
	if ctx == nil {
		ctx = context.Background()
	}
	schedCtx, cancel := context.WithCancel(ctx)
	prevCancel := o.baseCancel
	o.baseCtx = schedCtx
	o.baseCancel = func() {
		cancel()
		prevCancel()
	}
	o.wg.Add(1)
	o.lifecycleMu.Unlock()

	go func() {
		defer o.wg.Done()
		o.schedulerLoop(schedCtx)
	}()
}

// Stop cancels the scheduler and any in-flight rollout, waiting for background goroutines to exit.
func (o *Orchestrator) Stop() {
	o.lifecycleMu.Lock()
	cancel := o.baseCancel
	o.lifecycleMu.Unlock()
	if cancel != nil {
		cancel()
	}
	o.wg.Wait()
}

func (o *Orchestrator) schedulerLoop(ctx context.Context) {
	for {
		o.mu.RLock()
		mode := o.mode
		interval := o.interval
		o.mu.RUnlock()

		// Pure-LAN invariant: mode == "off" MUST NEVER touch the network or arm timers.
		if mode == ModeOff {
			select {
			case <-ctx.Done():
				return
			case <-o.wakeCh:
				continue
			}
		}

		waitDur := o.jitterDuration(interval)
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-o.wakeCh:
			timer.Stop()
			continue
		case <-timer.C:
		}

		// Re-check mode right before making any network call.
		o.mu.RLock()
		mode = o.mode
		o.mu.RUnlock()
		if mode == ModeOff {
			continue
		}

		snap, err := o.CheckNow(ctx)
		if err != nil || !snap.UpdateAvailable || snap.LatestVersion == "" {
			continue
		}

		// Re-read mode in case user switched to "off" during check.
		o.mu.RLock()
		mode = o.mode
		o.mu.RUnlock()
		switch mode {
		case ModeApply:
			// Unattended scheduler NEVER sets Force=true.
			_, _ = o.StartRollout(ctx, RolloutRequest{
				Scope:         ScopeSelf,
				TargetVersion: snap.LatestVersion,
				Force:         false,
			})
		case ModeMesh:
			// Unattended scheduler NEVER sets Force=true.
			_, _ = o.StartRollout(ctx, RolloutRequest{
				Scope:         ScopeMesh,
				TargetVersion: snap.LatestVersion,
				Force:         false,
			})
		}
	}
}

func (o *Orchestrator) jitterDuration(d time.Duration) time.Duration {
	if o.disableJitter || d <= 0 {
		return d
	}
	// Add 0..10% cryptographic jitter so mesh nodes do not stampede GitHub simultaneously.
	maxJitter := d / 10
	if maxJitter <= 0 {
		return d
	}
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return d
	}
	jitter := time.Duration(binary.LittleEndian.Uint64(b[:]) % uint64(maxJitter))
	return d + jitter
}

func (o *Orchestrator) signalScheduler() {
	select {
	case o.wakeCh <- struct{}{}:
	default:
	}
}

// Status returns a concurrency-safe snapshot of the updater's current state.
func (o *Orchestrator) Status() StatusSnapshot {
	o.mu.RLock()
	defer o.mu.RUnlock()
	return o.statusLocked()
}

func (o *Orchestrator) statusLocked() StatusSnapshot {
	var lastChecked *time.Time
	if o.lastCheckedAt != nil {
		t := *o.lastCheckedAt
		lastChecked = &t
	}
	return StatusSnapshot{
		CurrentVersion:  o.currentVersion,
		GOOS:            o.goos,
		GOARCH:          o.goarch,
		Mode:            o.mode,
		IntervalSeconds: int(o.interval.Seconds()),
		Repo:            o.checker.Repo(),
		AllowMesh:       o.allowMesh,
		HasPinnedKey:    o.verifyKeySource != "",
		CanSelfUpdate:   o.canSelfUpdate,
		LastCheckedAt:   lastChecked,
		LatestVersion:   o.latestVersion,
		ReleaseURL:      o.releaseURL,
		UpdateAvailable: o.updateAvailable,
		CheckError:      o.checkError,
		Rollout:         cloneRolloutStatus(o.rollout),
	}
}

func (o *Orchestrator) isRolloutActiveLocked() bool {
	return o.rolloutInFlight || (o.rollout != nil && o.rollout.State == RolloutStateRunning)
}

// PeerStatus returns this node's update capabilities for GET /api/v1/mesh/update/status.
func (o *Orchestrator) PeerStatus() PeerUpdateStatus {
	o.mu.RLock()
	allowMesh := o.allowMesh
	state := RolloutStateIdle
	if o.isRolloutActiveLocked() {
		state = RolloutStateRunning
	} else if o.rollout != nil && o.rollout.State != "" {
		state = o.rollout.State
	}
	o.mu.RUnlock()

	active := 0
	if o.activeTransfersFn != nil {
		active = o.activeTransfersFn()
	}
	return PeerUpdateStatus{
		NodeID:          o.nodeID,
		Name:            o.nodeName,
		Version:         o.currentVersion,
		GOOS:            o.goos,
		GOARCH:          o.goarch,
		CanSelfUpdate:   o.canSelfUpdate,
		AllowMesh:       allowMesh,
		HasPinnedKey:    o.verifyKeySource != "",
		ActiveTransfers: active,
		State:           state,
	}
}

// UpdateConfig validates, applies, and persists runtime updater preferences.
func (o *Orchestrator) UpdateConfig(upd ConfigUpdate) (StatusSnapshot, error) {
	o.mu.Lock()
	nextMode := o.mode
	nextInterval := o.interval
	nextAllowMesh := o.allowMesh

	if upd.Mode != nil {
		m := strings.ToLower(strings.TrimSpace(*upd.Mode))
		if !IsValidMode(m) {
			o.mu.Unlock()
			return StatusSnapshot{}, fmt.Errorf("%w: unsupported mode %q", ErrInvalidConfig, *upd.Mode)
		}
		nextMode = m
	}
	if upd.IntervalSeconds != nil {
		d := time.Duration(*upd.IntervalSeconds) * time.Second
		if d < o.minInterval {
			o.mu.Unlock()
			return StatusSnapshot{}, fmt.Errorf("%w: interval_seconds must be at least %d", ErrInvalidConfig, int(o.minInterval.Seconds()))
		}
		nextInterval = d
	}
	if upd.AllowMesh != nil {
		nextAllowMesh = *upd.AllowMesh
	}

	if o.stateDir != "" {
		am := nextAllowMesh
		err := SavePrefs(o.stateDir, Prefs{
			Mode:            nextMode,
			IntervalSeconds: int(nextInterval.Seconds()),
			AllowMesh:       &am,
			UpdatedAt:       o.nowFn().UTC(),
		})
		if err != nil {
			o.mu.Unlock()
			return StatusSnapshot{}, err
		}
	}

	o.mode = nextMode
	o.interval = nextInterval
	o.allowMesh = nextAllowMesh
	snap := o.statusLocked()
	o.mu.Unlock()

	o.signalScheduler()
	return snap, nil
}

// CheckNow immediately queries GitHub Releases (with ETag caching) and publishes
// update.available when a newer stable release is found.
func (o *Orchestrator) CheckNow(ctx context.Context) (StatusSnapshot, error) {
	rel, _, err := o.checker.CheckLatest(ctx)
	now := o.nowFn().UTC()

	o.mu.Lock()
	o.lastCheckedAt = &now
	if err != nil {
		if errors.Is(err, ErrNoStableRelease) {
			o.latestVersion = ""
			o.releaseURL = ""
			o.updateAvailable = false
			o.checkError = ""
			snap := o.statusLocked()
			o.mu.Unlock()
			return snap, nil
		}
		o.checkError = err.Error()
		snap := o.statusLocked()
		o.mu.Unlock()
		return snap, err
	}

	o.checkError = ""
	o.latestVersion = rel.TagName
	o.releaseURL = rel.HTMLURL
	avail := rel.TagName != "" && (IsDevVersion(o.currentVersion) || CompareSemver(rel.TagName, o.currentVersion) > 0)
	o.updateAvailable = avail
	shouldNotify := avail && rel.TagName != o.lastNotifiedVersion
	if shouldNotify {
		o.lastNotifiedVersion = rel.TagName
	}
	snap := o.statusLocked()
	o.mu.Unlock()

	if shouldNotify {
		o.publishEvent(events.TypeUpdateAvailable, snap)
	}
	return snap, nil
}

// StartRollout starts an asynchronous self or rolling mesh update, enforcing single-flight.
func (o *Orchestrator) StartRollout(_ context.Context, req RolloutRequest) (RolloutStatus, error) {
	scope := strings.ToLower(strings.TrimSpace(req.Scope))
	if scope == "" {
		scope = ScopeSelf
	}
	if scope != ScopeSelf && scope != ScopeMesh {
		return RolloutStatus{}, fmt.Errorf("%w: unsupported rollout scope %q (expected self or mesh)", ErrInvalidConfig, req.Scope)
	}
	req.Scope = scope

	id, err := domain.NewUUID()
	if err != nil {
		id = fmt.Sprintf("rollout-%d", o.nowFn().UTC().UnixNano())
	}
	now := o.nowFn().UTC()

	o.mu.Lock()
	if o.isRolloutActiveLocked() {
		o.mu.Unlock()
		return RolloutStatus{}, ErrRolloutInProgress
	}
	o.rolloutInFlight = true
	doneCh := make(chan struct{})
	o.rolloutDoneCh = doneCh
	o.rollout = &RolloutStatus{
		ID:            id,
		State:         RolloutStateRunning,
		TargetVersion: strings.TrimSpace(req.TargetVersion),
		Scope:         scope,
		StartedAt:     &now,
		Nodes:         []NodeRolloutStatus{},
	}
	initial := cloneRolloutStatus(o.rollout)
	o.mu.Unlock()

	o.publishEvent(events.TypeUpdateProgress, initial)

	o.lifecycleMu.Lock()
	runCtx := o.baseCtx
	o.wg.Add(1)
	o.lifecycleMu.Unlock()

	go func() {
		defer o.wg.Done()
		defer func() {
			o.mu.Lock()
			o.rolloutInFlight = false
			close(doneCh)
			o.mu.Unlock()
		}()
		o.runRollout(runCtx, req)
	}()

	return *initial, nil
}

// WaitRollout blocks until the active rollout finishes (or returns immediately if idle).
func (o *Orchestrator) WaitRollout(ctx context.Context) (*RolloutStatus, error) {
	o.mu.RLock()
	inFlight := o.rolloutInFlight
	doneCh := o.rolloutDoneCh
	current := cloneRolloutStatus(o.rollout)
	o.mu.RUnlock()

	if !inFlight || doneCh == nil {
		return current, nil
	}
	select {
	case <-doneCh:
		o.mu.RLock()
		res := cloneRolloutStatus(o.rollout)
		o.mu.RUnlock()
		return res, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

type platformKey struct {
	goos   string
	goarch string
}

type cachedArchive struct {
	assetName string
	path      string
	sha384    string
}

func (o *Orchestrator) runRollout(ctx context.Context, req RolloutRequest) {
	// 1. Resolve target release once on coordinator.
	rel, err := o.checker.FetchRelease(ctx, req.TargetVersion)
	if err != nil {
		o.finishRollout(RolloutStateFailed, fmt.Sprintf("resolve target release: %v", err))
		return
	}
	targetVersion := rel.TagName

	var (
		sumsAsset     *GitHubAsset
		manifestAsset *GitHubAsset
	)
	for i := range rel.Assets {
		a := &rel.Assets[i]
		switch a.Name {
		case "SHA384SUMS.txt":
			sumsAsset = a
		case "SHA384SUMS.manifest.json":
			manifestAsset = a
		}
	}
	if sumsAsset == nil {
		o.finishRollout(RolloutStateFailed, fmt.Sprintf("release %s is missing SHA384SUMS.txt", targetVersion))
		return
	}

	sumsBytes, err := o.checker.DownloadBytes(ctx, sumsAsset.BrowserDownloadURL, MaxUpdateMetadataSize)
	if err != nil {
		o.finishRollout(RolloutStateFailed, fmt.Sprintf("download SHA384SUMS.txt: %v", err))
		return
	}

	var manifestBytes []byte
	if o.verifyKeySource != "" {
		if manifestAsset == nil {
			o.finishRollout(RolloutStateFailed, fmt.Sprintf("release %s is missing SHA384SUMS.manifest.json required by pinned verification key", targetVersion))
			return
		}
		manifestBytes, err = o.checker.DownloadBytes(ctx, manifestAsset.BrowserDownloadURL, MaxUpdateMetadataSize)
		if err != nil {
			o.finishRollout(RolloutStateFailed, fmt.Sprintf("download SHA384SUMS.manifest.json: %v", err))
			return
		}
		if err := verifyReleaseSumsManifestInternal(ctx, o.httpClient, manifestBytes, o.verifyKeySource, sumsBytes, o.allowLoopback); err != nil {
			o.finishRollout(RolloutStateFailed, err.Error())
			return
		}
	} else if manifestAsset != nil {
		manifestBytes, err = o.checker.DownloadBytes(ctx, manifestAsset.BrowserDownloadURL, MaxUpdateMetadataSize)
		if err != nil {
			o.finishRollout(RolloutStateFailed, fmt.Sprintf("download SHA384SUMS.manifest.json: %v", err))
			return
		}
		if err := VerifyReleaseSumsManifestDigestOnly(manifestBytes, sumsBytes); err != nil {
			o.finishRollout(RolloutStateFailed, err.Error())
			return
		}
	}

	// 2. Discover eligible online paired peers (when scope == "mesh") and build ordered wave plan (peers first, self last).
	var peerFilter map[string]struct{}
	if len(req.PeerIDs) > 0 {
		peerFilter = make(map[string]struct{}, len(req.PeerIDs))
		for _, id := range req.PeerIDs {
			if trimmed := strings.TrimSpace(id); trimmed != "" {
				peerFilter[trimmed] = struct{}{}
			}
		}
	}

	now := o.nowFn().UTC()
	nodes := make([]NodeRolloutStatus, 0, 4)

	if req.Scope == ScopeMesh && o.peerClient != nil {
		peers, err := o.peerClient.ListOnlinePeers(ctx)
		if err != nil {
			o.finishRollout(RolloutStateFailed, fmt.Sprintf("discover online mesh peers: %v", err))
			return
		}
		for _, p := range peers {
			if p.NodeID == "" || p.NodeID == o.nodeID {
				continue
			}
			if peerFilter != nil {
				if _, ok := peerFilter[p.NodeID]; !ok {
					continue
				}
			}
			st, err := o.peerClient.GetPeerUpdateStatus(ctx, p.NodeID)
			if err != nil {
				t := o.nowFn().UTC()
				nodes = append(nodes, NodeRolloutStatus{
					NodeID:        p.NodeID,
					Name:          p.Name,
					Self:          false,
					TargetVersion: targetVersion,
					State:         NodeStateFailed,
					Message:       fmt.Sprintf("query peer update status: %v", err),
					UpdatedAt:     &t,
				})
				o.setRolloutPlan(targetVersion, nodes)
				o.finishRollout(RolloutStateHalted, fmt.Sprintf("halted: failed to query peer %s (%s): %v", p.Name, p.NodeID, err))
				return
			}
			peerName := strings.TrimSpace(st.Name)
			if peerName == "" {
				peerName = p.Name
			}
			node := NodeRolloutStatus{
				NodeID:        p.NodeID,
				Name:          peerName,
				Self:          false,
				GOOS:          st.GOOS,
				GOARCH:        st.GOARCH,
				FromVersion:   st.Version,
				TargetVersion: targetVersion,
				State:         NodeStatePending,
				UpdatedAt:     &now,
			}
			switch {
			case !st.AllowMesh:
				node.State = NodeStateSkipped
				node.Message = "mesh updates disabled on peer"
			case !st.CanSelfUpdate:
				node.State = NodeStateSkipped
				node.Message = "self-update unsupported on peer"
			case !req.Force && !IsDevVersion(st.Version) && CompareSemver(targetVersion, st.Version) == 0:
				node.State = NodeStateSkipped
				node.Message = "already running target version"
			case !IsDevVersion(st.Version) && CompareSemver(targetVersion, st.Version) < 0:
				node.State = NodeStateSkipped
				node.Message = fmt.Sprintf("skipped downgrade (%s -> %s not permitted over mesh)", st.Version, targetVersion)
			}
			nodes = append(nodes, node)
		}
	}

	// Append self last.
	selfNode := NodeRolloutStatus{
		NodeID:        o.nodeID,
		Name:          o.nodeName,
		Self:          true,
		GOOS:          o.goos,
		GOARCH:        o.goarch,
		FromVersion:   o.currentVersion,
		TargetVersion: targetVersion,
		State:         NodeStatePending,
		UpdatedAt:     &now,
	}
	if !o.canSelfUpdate {
		if req.Scope == ScopeSelf {
			selfNode.State = NodeStateFailed
			selfNode.Message = ErrSelfUpdateUnsupported.Error()
			nodes = append(nodes, selfNode)
			o.setRolloutPlan(targetVersion, nodes)
			o.finishRollout(RolloutStateFailed, ErrSelfUpdateUnsupported.Error())
			return
		}
		selfNode.State = NodeStateSkipped
		selfNode.Message = "self-update unsupported on this device"
	} else if err := CheckVersionTransition(o.currentVersion, targetVersion, req.Force); err != nil {
		if errors.Is(err, ErrDowngradeNotAllowed) {
			selfNode.State = NodeStateFailed
			selfNode.Message = err.Error()
			nodes = append(nodes, selfNode)
			o.setRolloutPlan(targetVersion, nodes)
			o.finishRollout(RolloutStateFailed, err.Error())
			return
		}
		if errors.Is(err, ErrAlreadyUpToDate) {
			selfNode.State = NodeStateSkipped
			selfNode.Message = "already running target version"
		}
	}
	nodes = append(nodes, selfNode)
	o.setRolloutPlan(targetVersion, nodes)

	// 3. Download each distinct needed (goos, goarch) archive ONCE into a bounded temp cache dir.
	neededPlatforms := make([]platformKey, 0, len(nodes))
	seenPlatform := make(map[platformKey]struct{})
	for _, n := range nodes {
		if n.State != NodeStatePending {
			continue
		}
		pk := platformKey{goos: n.GOOS, goarch: n.GOARCH}
		if _, ok := seenPlatform[pk]; !ok {
			seenPlatform[pk] = struct{}{}
			neededPlatforms = append(neededPlatforms, pk)
		}
	}

	cacheDir, err := os.MkdirTemp("", "go-share-rollout-*")
	if err != nil {
		o.finishRollout(RolloutStateFailed, fmt.Sprintf("create rollout cache dir: %v", err))
		return
	}
	defer os.RemoveAll(cacheDir)

	cache := make(map[platformKey]cachedArchive, len(neededPlatforms))
	for _, pk := range neededPlatforms {
		assetName := ExpectedReleaseAssetName(targetVersion, pk.goos, pk.goarch)
		var archiveAsset *GitHubAsset
		for i := range rel.Assets {
			if rel.Assets[i].Name == assetName {
				archiveAsset = &rel.Assets[i]
				break
			}
		}
		if archiveAsset == nil {
			msg := fmt.Sprintf("release %s missing asset %s for %s/%s", targetVersion, assetName, pk.goos, pk.goarch)
			o.markPlatformFailed(pk, msg)
			o.finishRollout(RolloutStateFailed, msg)
			return
		}

		o.markPlatformState(pk, NodeStateDownloading, fmt.Sprintf("downloading %s", assetName))

		dstPath := filepath.Join(cacheDir, assetName)
		f, err := os.OpenFile(dstPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
		if err != nil {
			msg := fmt.Sprintf("create cached archive %s: %v", assetName, err)
			o.markPlatformFailed(pk, msg)
			o.finishRollout(RolloutStateFailed, msg)
			return
		}
		gotHex, dlErr := o.checker.DownloadToFileSHA384(ctx, archiveAsset.BrowserDownloadURL, f, MaxUpdateArchiveSize)
		closeErr := f.Close()
		if dlErr != nil {
			msg := fmt.Sprintf("download %s: %v", assetName, dlErr)
			o.markPlatformFailed(pk, msg)
			o.finishRollout(RolloutStateFailed, msg)
			return
		}
		if closeErr != nil {
			msg := fmt.Sprintf("close %s: %v", assetName, closeErr)
			o.markPlatformFailed(pk, msg)
			o.finishRollout(RolloutStateFailed, msg)
			return
		}
		if err := VerifyArchiveChecksum(gotHex, sumsBytes, assetName); err != nil {
			o.markPlatformFailed(pk, err.Error())
			o.finishRollout(RolloutStateFailed, err.Error())
			return
		}
		cache[pk] = cachedArchive{
			assetName: assetName,
			path:      dstPath,
			sha384:    gotHex,
		}
		o.markPlatformState(pk, NodeStatePending, "verified archive cached")
	}

	// 4. Sequential rolling wave across paired peers (one by one) with circuit breaker.
	for i := range nodes {
		if nodes[i].Self {
			continue
		}
		if nodes[i].State != NodeStatePending {
			continue
		}
		node := nodes[i]
		cached := cache[platformKey{goos: node.GOOS, goarch: node.GOARCH}]

		o.updateNodeState(i, NodeStateRelaying, fmt.Sprintf("relaying %s over LAN", cached.assetName))
		relayErr := o.peerClient.RelayApply(ctx, node.NodeID, RelayPayload{
			TargetVersion: targetVersion,
			AssetName:     cached.assetName,
			ArchivePath:   cached.path,
			ArchiveSHA384: cached.sha384,
			SumsBytes:     sumsBytes,
			ManifestBytes: manifestBytes,
			Force:         req.Force,
		})
		if relayErr != nil {
			msg := fmt.Sprintf("relay failed: %v", relayErr)
			o.updateNodeState(i, NodeStateFailed, msg)
			o.finishRollout(RolloutStateHalted, fmt.Sprintf("halted after peer %s failed: %v", node.Name, relayErr))
			return
		}

		o.updateNodeState(i, NodeStateRestarting, fmt.Sprintf("waiting for %s to restart on %s", node.Name, targetVersion))
		if err := o.waitPeerHealthy(ctx, node.NodeID, targetVersion); err != nil {
			msg := fmt.Sprintf("health check failed: %v", err)
			o.updateNodeState(i, NodeStateFailed, msg)
			o.finishRollout(RolloutStateHalted, fmt.Sprintf("halted: peer %s did not return healthy on %s: %v", node.Name, targetVersion, err))
			return
		}

		o.updateNodeState(i, NodeStateHealthy, fmt.Sprintf("updated to %s", targetVersion))
	}

	// 5. Update self LAST.
	selfIdx := len(nodes) - 1
	if selfIdx < 0 || !nodes[selfIdx].Self || nodes[selfIdx].State != NodeStatePending {
		o.finishRollout(RolloutStateCompleted, "")
		return
	}

	cached := cache[platformKey{goos: o.goos, goarch: o.goarch}]
	rolledBack, err := o.applyVerifiedArchiveToSelf(ctx, targetVersion, cached.assetName, cached.path, func(state, msg string) {
		o.updateNodeState(selfIdx, state, msg)
	})
	if err != nil {
		if rolledBack {
			o.updateNodeState(selfIdx, NodeStateRolledBack, fmt.Sprintf("rolled back after restart failure: %v", err))
		} else {
			o.updateNodeState(selfIdx, NodeStateFailed, err.Error())
		}
		o.finishRollout(RolloutStateFailed, err.Error())
		return
	}

	if o.restartFn != nil && o.restartAsync {
		// Outgoing process handed off restart + /healthz verification to the detached
		// restart helper. Leave self in NodeStateRestarting and rollout in RolloutStateRunning
		// so WebUI and CLI continue polling across process replacement instead of seeing a
		// premature completed state from the outgoing binary.
		return
	}

	o.updateNodeState(selfIdx, NodeStateHealthy, fmt.Sprintf("updated to %s", targetVersion))
	o.finishRollout(RolloutStateCompleted, "")
}

func (o *Orchestrator) waitPeerHealthy(ctx context.Context, nodeID, targetVersion string) error {
	deadline := o.nowFn().Add(o.peerHealthyTimeout)
	pollCtx, cancel := context.WithTimeout(ctx, o.peerHealthyTimeout)
	defer cancel()

	var lastErr error
	for {
		st, err := o.peerClient.GetPeerUpdateStatus(pollCtx, nodeID)
		if err == nil && st != nil {
			if VersionsEqual(st.Version, targetVersion) {
				return nil
			}
			lastErr = fmt.Errorf("peer still reporting version %q (want %q)", st.Version, targetVersion)
		} else if err != nil {
			lastErr = err
		}

		if o.nowFn().After(deadline) {
			if lastErr != nil {
				return fmt.Errorf("timed out after %s: %w", o.peerHealthyTimeout, lastErr)
			}
			return fmt.Errorf("timed out after %s waiting for version %s", o.peerHealthyTimeout, targetVersion)
		}

		timer := time.NewTimer(o.peerPollInterval)
		select {
		case <-pollCtx.Done():
			timer.Stop()
			if lastErr != nil {
				return fmt.Errorf("timed out waiting for peer health: %w", lastErr)
			}
			return pollCtx.Err()
		case <-timer.C:
		}
	}
}

// ApplyRelayedArchive verifies and applies an update archive relayed by a paired mesh coordinator.
// Security model:
//  1. Rejects immediately if allowMesh == false or canSelfUpdate == false.
//  2. Normalizes/validates target SemVer tag and unconditionally rejects peer-relayed downgrades
//     on non-dev nodes (req.Force is permitted strictly for same-version reinstalls).
//  3. Verifies archive integrity via:
//     - pinned ML-DSA-87 key (VerifyKeySource) when configured, OR
//     - direct HTTPS fetch of SHA384SUMS.txt from GitHub when !allowUnpinnedRelay (default fail-closed), OR
//     - relayed SHA384SUMS.txt (+ optional manifest digest binding) ONLY when allowUnpinnedRelay == true.
//  4. Drains active transfers, smoke-tests the staged binary, atomically swaps with <exe>.prev backup,
//     writes update-rollback.json, and triggers RestartFn with automatic rollback on restart failure.
func (o *Orchestrator) ApplyRelayedArchive(ctx context.Context, req RelayedArchiveRequest) error {
	o.mu.Lock()
	if !o.allowMesh {
		o.mu.Unlock()
		return ErrMeshUpdateDisabled
	}
	if !o.canSelfUpdate {
		o.mu.Unlock()
		return ErrSelfUpdateUnsupported
	}
	if o.isRolloutActiveLocked() {
		o.mu.Unlock()
		return ErrRolloutInProgress
	}
	o.rolloutInFlight = true
	doneCh := make(chan struct{})
	o.rolloutDoneCh = doneCh
	o.mu.Unlock()

	defer func() {
		o.mu.Lock()
		o.rolloutInFlight = false
		close(doneCh)
		o.mu.Unlock()
	}()

	targetVersion, err := normalizeReleaseTag(req.TargetVersion)
	if err != nil {
		return err
	}
	if _, ok := parseSemverStrict(targetVersion); !ok {
		return fmt.Errorf("%w: invalid target semantic version %q", ErrInvalidConfig, req.TargetVersion)
	}
	if !IsDevVersion(o.currentVersion) && CompareSemver(targetVersion, o.currentVersion) < 0 {
		return fmt.Errorf("%w: peer-relayed downgrade from %s to %s is not permitted", ErrDowngradeNotAllowed, o.currentVersion, targetVersion)
	}
	if err := CheckVersionTransition(o.currentVersion, targetVersion, req.Force); err != nil {
		return err
	}

	expectedAsset := ExpectedReleaseAssetName(targetVersion, o.goos, o.goarch)
	assetName := strings.TrimSpace(req.AssetName)
	if assetName == "" {
		assetName = expectedAsset
	} else if assetName != expectedAsset {
		return fmt.Errorf("unexpected relayed asset %q for %s/%s (expected %q)", assetName, o.goos, o.goarch, expectedAsset)
	}

	tmpArchivePath, gotHex, _, err := hashAndCopyToTempFile(req.ArchiveReader, "", "go-share-relayed-*", MaxUpdateArchiveSize)
	if err != nil {
		return fmt.Errorf("receive relayed archive: %w", err)
	}
	defer os.Remove(tmpArchivePath)

	// 3-tier verification policy.
	switch {
	case o.verifyKeySource != "":
		if len(req.SumsBytes) == 0 {
			return errors.New("relayed update missing SHA384SUMS.txt")
		}
		if len(req.ManifestBytes) == 0 {
			return errors.New("relayed update missing SHA384SUMS.manifest.json required by pinned verification key")
		}
		if err := verifyReleaseSumsManifestInternal(ctx, o.httpClient, req.ManifestBytes, o.verifyKeySource, req.SumsBytes, o.allowLoopback); err != nil {
			return err
		}
		if err := VerifyArchiveChecksum(gotHex, req.SumsBytes, assetName); err != nil {
			return err
		}

	case !o.allowUnpinnedRelay:
		// Zero trust in relaying peer's checksums: independently fetch SHA384SUMS.txt directly from GitHub.
		directSums, err := o.checker.FetchReleaseSumsDirect(ctx, targetVersion)
		if err != nil {
			return fmt.Errorf("direct GitHub checksum verification failed (set AUTO_UPDATE_PUBKEY or AUTO_UPDATE_ALLOW_UNPINNED_RELAY for air-gapped relay): %w", err)
		}
		if err := VerifyArchiveChecksum(gotHex, directSums, assetName); err != nil {
			return err
		}

	default:
		// Explicit air-gapped opt-in (AUTO_UPDATE_ALLOW_UNPINNED_RELAY=true).
		if len(req.SumsBytes) == 0 {
			return errors.New("relayed update missing SHA384SUMS.txt")
		}
		if len(req.ManifestBytes) > 0 {
			if err := VerifyReleaseSumsManifestDigestOnly(req.ManifestBytes, req.SumsBytes); err != nil {
				return err
			}
		}
		if err := VerifyArchiveChecksum(gotHex, req.SumsBytes, assetName); err != nil {
			return err
		}
	}

	_, err = o.applyVerifiedArchiveToSelf(ctx, targetVersion, assetName, tmpArchivePath, nil)
	return err
}

func (o *Orchestrator) applyVerifiedArchiveToSelf(
	ctx context.Context,
	targetVersion, assetName, archivePath string,
	onStage func(state, message string),
) (rolledBack bool, err error) {
	if o.exePath == "" {
		return false, ErrSelfUpdateUnsupported
	}
	report := func(state, msg string) {
		if onStage != nil {
			onStage(state, msg)
		}
	}

	// 1. Drain active transfers up to DrainTimeout.
	if o.drainFn != nil {
		report(NodeStateDraining, "waiting for active transfers to finish")
		drainCtx, cancel := context.WithTimeout(ctx, o.drainTimeout)
		drainErr := o.drainFn(drainCtx)
		cancel()
		if drainErr != nil {
			return false, fmt.Errorf("drain active transfers: %w", drainErr)
		}
	}

	// 2. Extract staged binary into executable directory.
	report(NodeStateVerifying, "extracting and verifying binary")
	exeDir := filepath.Dir(o.exePath)
	stagedFile, err := os.CreateTemp(exeDir, ".go-share-staged-*")
	if err != nil {
		return false, fmt.Errorf("create staged binary in %s: %w", exeDir, err)
	}
	stagedPath := stagedFile.Name()
	cleanupStaged := true
	defer func() {
		if cleanupStaged {
			_ = os.Remove(stagedPath)
		}
	}()

	extractErr := ExtractBinaryFromArchive(archivePath, assetName, o.goos, stagedFile)
	syncErr := stagedFile.Sync()
	closeErr := stagedFile.Close()
	if extractErr != nil {
		return false, fmt.Errorf("extract binary from %s: %w", assetName, extractErr)
	}
	if syncErr != nil {
		return false, fmt.Errorf("sync staged binary: %w", syncErr)
	}
	if closeErr != nil {
		return false, closeErr
	}
	if o.goos != "windows" {
		if err := os.Chmod(stagedPath, 0o755); err != nil {
			return false, fmt.Errorf("chmod staged binary: %w", err)
		}
	}

	// 3. Smoke test staged binary BEFORE touching the live executable.
	if o.smokeTestFn != nil {
		smokeCtx, cancel := context.WithTimeout(ctx, o.smokeTestTimeout)
		smokeErr := o.smokeTestFn(smokeCtx, stagedPath)
		cancel()
		if smokeErr != nil {
			return false, fmt.Errorf("staged binary smoke test failed: %w", smokeErr)
		}
	}

	// 4. Atomic swap creating <exe>.prev backup.
	backupPath, err := AtomicReplaceExecutable(stagedPath, o.exePath, o.goos)
	if err != nil {
		return false, err
	}
	cleanupStaged = false

	// 5. Persist update-rollback.json (0600).
	if o.stateDir != "" {
		if err := WriteRollbackRecord(o.stateDir, RollbackRecord{
			ExePath:         o.exePath,
			PreviousPath:    backupPath,
			PreviousVersion: o.currentVersion,
			TargetVersion:   targetVersion,
			SwappedAt:       o.nowFn().UTC(),
		}); err != nil {
			_ = RollbackExecutableForOS(o.exePath, o.goos)
			return true, fmt.Errorf("write rollback record (restored previous binary): %w", err)
		}
	}

	// 6. Trigger restart hook; roll back automatically if restart fails.
	report(NodeStateRestarting, fmt.Sprintf("restarting with %s", targetVersion))
	if o.restartFn != nil {
		if err := o.restartFn(ctx, targetVersion, backupPath); err != nil {
			rbErr := RollbackExecutableForOS(o.exePath, o.goos)
			if rbErr != nil {
				return false, fmt.Errorf("restart failed (%w) and rollback also failed: %v", err, rbErr)
			}
			return true, fmt.Errorf("restart failed (rolled back to %s): %w", o.currentVersion, err)
		}
	}

	return false, nil
}

func (o *Orchestrator) setRolloutPlan(targetVersion string, nodes []NodeRolloutStatus) {
	o.mu.Lock()
	if o.rollout != nil {
		o.rollout.TargetVersion = targetVersion
		o.rollout.Nodes = make([]NodeRolloutStatus, len(nodes))
		copy(o.rollout.Nodes, nodes)
	}
	snap := cloneRolloutStatus(o.rollout)
	o.mu.Unlock()
	o.publishEvent(events.TypeUpdateProgress, snap)
}

func (o *Orchestrator) updateNodeState(idx int, state, message string) {
	now := o.nowFn().UTC()
	o.mu.Lock()
	if o.rollout != nil && idx >= 0 && idx < len(o.rollout.Nodes) {
		o.rollout.Nodes[idx].State = state
		o.rollout.Nodes[idx].Message = message
		o.rollout.Nodes[idx].UpdatedAt = &now
	}
	snap := cloneRolloutStatus(o.rollout)
	o.mu.Unlock()
	o.publishEvent(events.TypeUpdateProgress, snap)
}

func (o *Orchestrator) markPlatformState(pk platformKey, state, message string) {
	now := o.nowFn().UTC()
	o.mu.Lock()
	if o.rollout != nil {
		for i := range o.rollout.Nodes {
			n := &o.rollout.Nodes[i]
			if n.GOOS == pk.goos && n.GOARCH == pk.goarch && (n.State == NodeStatePending || n.State == NodeStateDownloading) {
				n.State = state
				n.Message = message
				n.UpdatedAt = &now
			}
		}
	}
	snap := cloneRolloutStatus(o.rollout)
	o.mu.Unlock()
	o.publishEvent(events.TypeUpdateProgress, snap)
}

func (o *Orchestrator) markPlatformFailed(pk platformKey, message string) {
	o.markPlatformState(pk, NodeStateFailed, message)
}

func (o *Orchestrator) finishRollout(state, errMsg string) {
	now := o.nowFn().UTC()
	o.mu.Lock()
	if o.rollout != nil {
		o.rollout.State = state
		o.rollout.Error = errMsg
		o.rollout.FinishedAt = &now
	}
	snap := cloneRolloutStatus(o.rollout)
	o.mu.Unlock()

	evType := events.TypeUpdateCompleted
	if state == RolloutStateFailed || state == RolloutStateHalted {
		evType = events.TypeUpdateFailed
	}
	o.publishEvent(evType, snap)
}

func (o *Orchestrator) publishEvent(evType string, data any) {
	if o.broker == nil {
		return
	}
	o.broker.Publish(events.Event{
		Type: evType,
		Data: data,
	})
}
