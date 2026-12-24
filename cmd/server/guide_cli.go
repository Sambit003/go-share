package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"go-share/internal/bootstrap"
	"go-share/internal/config"
	"go-share/internal/lan"
	"go-share/internal/qr"
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
)

const onboardingStateFileName = "onboarding-state.json"

// onboardingState persists strictly non-sensitive setup progress markers in
// <dataDir>/onboarding-state.json so `go-share setup` / `go-share guide` can
// stop at any step and resume automatically where the user left off.
type onboardingState struct {
	Version        int       `json:"version"`
	UpdatedAt      time.Time `json:"updated_at"`
	LastStep       int       `json:"last_step"`
	TrustCASkipped bool      `json:"trust_ca_skipped,omitempty"`
	TrustCADone    bool      `json:"trust_ca_done,omitempty"`
	PhoneConnected bool      `json:"phone_connected,omitempty"`
	PhoneSkipped   bool      `json:"phone_skipped,omitempty"`
	Completed      bool      `json:"completed,omitempty"`
}

type setupStepStatus string

const (
	stepPending setupStepStatus = "pending"
	stepCurrent setupStepStatus = "current"
	stepDone    setupStepStatus = "done"
	stepSkipped setupStepStatus = "skipped"
)

type setupStep struct {
	Number  int
	Title   string
	Status  setupStepStatus
	Detail  string
	NextCmd string
}

type onboardingSnapshot struct {
	ConfigPath       string
	ConfigReady      bool
	DataDir          string
	StateFile        string
	TLSMode          string
	CertsDir         string
	TargetURL        string
	PortalURL        string
	ServerRunning    bool
	SetupStatusKnown bool
	NeedsSetup       bool
	AdminCreated     bool
	CATrusted        bool
	CANotNeeded      bool
	Details          nodeRuntimeDetails
}

type guideDeps struct {
	isInteractive    func(in io.Reader, out io.Writer) bool
	isLocalCATrusted func(certsDir string) bool
	initConfig       func(configPath, dataDir string) (bootstrap.Result, error)
	startServer      func(configPath, dataDir string, out, errOut io.Writer) error
	openBrowser      func(targetURL string) error
	trustCA          func(configPath string, out, errOut io.Writer) error
}

func defaultGuideDeps() guideDeps {
	return guideDeps{
		isInteractive: func(in io.Reader, out io.Writer) bool {
			return isInteractiveTTY(out) && isInteractiveReader(in)
		},
		isLocalCATrusted: bootstrap.IsLocalCATrusted,
		initConfig: func(configPath, dataDir string) (bootstrap.Result, error) {
			return bootstrap.EnsureConfig(bootstrap.InitOptions{
				ConfigPath:     strings.TrimSpace(configPath),
				DataDir:        strings.TrimSpace(dataDir),
				HTTPAddr:       strings.TrimSpace(os.Getenv("HTTP_ADDR")),
				NonInteractive: true,
			})
		},
		startServer: func(configPath, dataDir string, out, errOut io.Writer) error {
			args := []string{"--no-qr", "--no-banner"}
			if strings.TrimSpace(configPath) != "" {
				args = append(args, "--config", strings.TrimSpace(configPath))
			}
			if strings.TrimSpace(dataDir) != "" {
				args = append(args, "--data-dir", strings.TrimSpace(dataDir))
			}
			return runStart(args, out, errOut)
		},
		openBrowser: openBrowser,
		trustCA: func(configPath string, out, errOut io.Writer) error {
			var args []string
			if strings.TrimSpace(configPath) != "" {
				args = append(args, "--config", strings.TrimSpace(configPath))
			}
			return runTrustCA(args, out, errOut)
		},
	}
}

func isInteractiveReader(r io.Reader) bool {
	f, ok := r.(*os.File)
	if !ok || f == nil {
		return false
	}
	fi, err := f.Stat()
	if err != nil {
		return false
	}
	return fi.Mode()&os.ModeCharDevice != 0
}

func runGuide(args []string, out, errOut io.Writer) error {
	return runGuideIO(args, os.Stdin, out, errOut)
}

func runGuideIO(args []string, in io.Reader, out, errOut io.Writer) error {
	return runGuideWithDeps(args, in, out, errOut, defaultGuideDeps())
}

func runGuideWithDeps(args []string, in io.Reader, out, errOut io.Writer, deps guideDeps) error {
	fs := flag.NewFlagSet("setup", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
		dataDir    string
		statusOnly bool
		resetState bool
		noColor    bool
		timeout    time.Duration
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected if running)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.StringVar(&dataDir, "data-dir", "", "Path to data directory for onboarding progress state")
	fs.BoolVar(&statusOnly, "status", false, "Print current setup progress summary without interactive prompts")
	fs.BoolVar(&resetState, "reset", false, "Clear saved setup progress markers and start fresh")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	fs.DurationVar(&timeout, "timeout", 1500*time.Millisecond, "HTTP probe timeout")
	if err := fs.Parse(args); err != nil {
		return err
	}

	if deps.isInteractive == nil {
		deps.isInteractive = defaultGuideDeps().isInteractive
	}
	if deps.isLocalCATrusted == nil {
		deps.isLocalCATrusted = bootstrap.IsLocalCATrusted
	}
	if deps.initConfig == nil {
		deps.initConfig = defaultGuideDeps().initConfig
	}
	if deps.startServer == nil {
		deps.startServer = defaultGuideDeps().startServer
	}
	if deps.openBrowser == nil {
		deps.openBrowser = openBrowser
	}
	if deps.trustCA == nil {
		deps.trustCA = defaultGuideDeps().trustCA
	}

	ui := termui.NewWithOptions(out, noColor)
	snap := probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)

	if resetState {
		if snap.StateFile != "" {
			if err := os.Remove(snap.StateFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("reset onboarding state: %w", err)
			}
		}
		fmt.Fprintf(out, "\n  %s Saved setup progress cleared.\n", ui.Signal(checkGlyph(ui)))
		snap = probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
	}

	state, _ := loadOnboardingState(snap.StateFile)
	interactive := !statusOnly && deps.isInteractive(in, out)

	if !interactive {
		steps, currentIdx := evaluateOnboardingSteps(snap, state)
		renderOnboardingChecklist(out, ui, steps, currentIdx)
		if currentIdx < 0 {
			fmt.Fprintf(out, "\n  %s %s\n", ui.Signal(checkGlyph(ui)), ui.Bold("All 5 setup steps are complete!"))
			if snap.PortalURL != "" {
				fmt.Fprintf(out, "  %s %s\n", ui.Muted("Portal:"), ui.Bold(termui.Sanitize(snap.PortalURL)))
			}
			ui.Hint("run `go-share open` to launch the app, `go-share qr` to connect another phone, or `go-share setup --reset` to re-run.")
			return nil
		}

		cur := steps[currentIdx]
		fmt.Fprintf(out, "\n  %s %s\n",
			ui.SignalBold(arrowGlyph(ui)),
			ui.Bold(fmt.Sprintf("Next (Step %d/5): %s", cur.Number, cur.Title)),
		)
		if cur.Detail != "" {
			fmt.Fprintf(out, "    %s\n", ui.Muted(termui.Sanitize(cur.Detail)))
		}
		if cur.NextCmd != "" {
			fmt.Fprintf(out, "    %s %s\n", ui.Muted("Run:"), ui.Bold(cur.NextCmd))
		}
		if cur.Number == 5 && snap.ServerRunning {
			if title, qrURL, pErr := pickQRTargetURLWithOptions(snap.Details, false, false, false); pErr == nil {
				style, _ := resolveQRStyle("", noColor, out)
				useColor := !noColor && shouldUseColor(out) && style != qr.TerminalASCII
				_ = renderConnectionCard(out, title, qrURL, snap.Details, style, useColor)
			}
		}
		if statusOnly {
			ui.Hint("run `go-share setup` to continue from Step " + fmt.Sprintf("%d", cur.Number) + ".")
		} else {
			ui.Hint("run `go-share setup` in an interactive terminal to resume automatically at Step " + fmt.Sprintf("%d", cur.Number) + ".")
		}
		return nil
	}

	dash := "—"
	sep := "  ·  "
	if !ui.Caps.Unicode {
		dash = "-"
		sep = "  |  "
	}

	reader := bufio.NewReader(in)
	firstLoop := true
	for {
		snap = probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
		steps, currentIdx := evaluateOnboardingSteps(snap, state)
		renderOnboardingChecklist(out, ui, steps, currentIdx)

		if currentIdx < 0 {
			state.LastStep = 5
			state.Completed = true
			if snap.StateFile != "" {
				_ = saveOnboardingState(snap.StateFile, state)
			}
			fmt.Fprintf(out, "\n  %s %s\n", ui.Signal(checkGlyph(ui)), ui.Bold("Go-Share first-time setup is complete!"))
			if snap.PortalURL != "" {
				fmt.Fprintf(out, "  %s %s\n", ui.Muted("Portal:"), ui.Bold(termui.Sanitize(snap.PortalURL)))
			}
			ui.Hint("run `go-share open`, `go-share qr`, `go-share --quick`, or `go-share setup --reset` anytime.")
			return nil
		}

		cur := steps[currentIdx]
		if firstLoop && cur.Number > 1 {
			fmt.Fprintf(out, "\n  %s %s\n",
				ui.Signal(arrowGlyph(ui)),
				ui.Muted(fmt.Sprintf("Resuming at Step %d of 5 (earlier steps already complete).", cur.Number)),
			)
		}
		firstLoop = false

		state.LastStep = cur.Number
		state.Completed = false

		switch cur.Number {
		case 1:
			fmt.Fprintf(out, "\n  %s\n", ui.Bold("Step 1/5 "+dash+" Initialize private config & keys"))
			fmt.Fprintf(out, "  %s\n", ui.Muted("Creates your local go-share.env with unique encryption keys (0600 permissions)."))
			fmt.Fprintf(out, "  %s ", ui.Muted("[Enter] Initialize now"+sep+"[q] Save & resume later:"))
			choice, eof := readWizardChoice(reader)
			if eof || choice == "q" || choice == "quit" {
				return pauseOnboarding(out, ui, snap.StateFile, state, 1)
			}
			res, err := deps.initConfig(configPath, dataDir)
			if err != nil {
				fmt.Fprintf(out, "  %s Could not initialize config: %s\n", ui.Danger("!"), termui.Sanitize(err.Error()))
				return pauseOnboarding(out, ui, snap.StateFile, state, 1)
			}
			if configPath == "" && res.ConfigPath != "" {
				configPath = res.ConfigPath
			}
			if dataDir == "" && res.Paths.DataDir != "" {
				dataDir = res.Paths.DataDir
			}
			fmt.Fprintf(out, "  %s Created %s\n", ui.Signal(checkGlyph(ui)), ui.Bold(termui.Sanitize(res.ConfigPath)))
			// Update state file location once config & dataDir are initialized.
			snap = probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
			state.LastStep = 2
			if snap.StateFile != "" {
				_ = saveOnboardingState(snap.StateFile, state)
			}

		case 2:
			fmt.Fprintf(out, "\n  %s\n", ui.Bold("Step 2/5 "+dash+" Start Go-Share server"))
			fmt.Fprintf(out, "  %s\n", ui.Muted("Runs Go-Share privately on your local Wi-Fi in the background."))
			fmt.Fprintf(out, "  %s ", ui.Muted("[Enter] Start now"+sep+"[r] Re-check"+sep+"[q] Save & resume later:"))
			choice, eof := readWizardChoice(reader)
			if eof || choice == "q" || choice == "quit" {
				return pauseOnboarding(out, ui, snap.StateFile, state, 2)
			}
			if choice == "r" || choice == "recheck" {
				continue
			}
			if err := deps.startServer(snap.ConfigPath, dataDir, out, errOut); err != nil {
				fmt.Fprintf(out, "  %s Could not start server: %s\n", ui.Danger("!"), termui.Sanitize(err.Error()))
				fmt.Fprintf(out, "  %s\n", ui.Muted("Tip: run `go-share start` manually, then re-run `go-share setup` to resume here."))
				return pauseOnboarding(out, ui, snap.StateFile, state, 2)
			}
			state.LastStep = 3
			if snap.StateFile != "" {
				_ = saveOnboardingState(snap.StateFile, state)
			}

		case 3:
			portal := snap.PortalURL
			if portal == "" {
				portal = snap.TargetURL
			}
			fmt.Fprintf(out, "\n  %s\n", ui.Bold("Step 3/5 "+dash+" Create your admin account"))
			fmt.Fprintf(out, "  %s %s\n", ui.Muted("Open:"), ui.Bold(termui.Sanitize(portal)))
			fmt.Fprintf(out, "  %s\n", ui.Muted("Create your private account in the browser, then press Enter to continue."))
			for {
				fmt.Fprintf(out, "  %s ", ui.Muted("[o] Open browser"+sep+"[Enter] Re-check"+sep+"[q] Save & resume later:"))
				choice, eof := readWizardChoice(reader)
				if eof || choice == "q" || choice == "quit" {
					return pauseOnboarding(out, ui, snap.StateFile, state, 3)
				}
				if choice == "o" || choice == "open" {
					if err := deps.openBrowser(portal); err != nil {
						fmt.Fprintf(out, "  %s Could not open browser automatically: %s\n", ui.Warn("!"), termui.Sanitize(err.Error()))
						fmt.Fprintf(out, "  %s %s\n", ui.Muted("Open manually:"), ui.Bold(termui.Sanitize(portal)))
					} else {
						fmt.Fprintf(out, "  %s Opened %s\n", ui.Signal(checkGlyph(ui)), ui.Bold(termui.Sanitize(portal)))
					}
					continue
				}
				recheck := probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
				if recheck.AdminCreated {
					fmt.Fprintf(out, "  %s Admin account detected!\n", ui.Signal(checkGlyph(ui)))
					state.LastStep = 4
					if recheck.StateFile != "" {
						_ = saveOnboardingState(recheck.StateFile, state)
					}
					break
				}
				fmt.Fprintf(out, "  %s Admin account not created yet %s finish signup in the browser, then press Enter (or 'q' to save & resume later).\n", ui.Warn("!"), dash)
			}

		case 4:
			fmt.Fprintf(out, "\n  %s\n", ui.Bold("Step 4/5 "+dash+" Trust this computer (optional one-time HTTPS)"))
			fmt.Fprintf(out, "  %s\n", ui.Muted("Installs Go-Share's local Root CA once so browsers show a green padlock with no warnings."))
			fmt.Fprintf(out, "  %s ", ui.Muted("[Enter] Trust CA now"+sep+"[s] Skip"+sep+"[r] Re-check"+sep+"[q] Save & resume later:"))
			choice, eof := readWizardChoice(reader)
			if eof || choice == "q" || choice == "quit" {
				return pauseOnboarding(out, ui, snap.StateFile, state, 4)
			}
			if choice == "r" || choice == "recheck" {
				continue
			}
			if choice == "s" || choice == "skip" {
				state.TrustCASkipped = true
				state.LastStep = 5
				if snap.StateFile != "" {
					if err := saveOnboardingState(snap.StateFile, state); err != nil {
						return err
					}
				}
				fmt.Fprintf(out, "  %s Skipped CA trust (run `go-share trust-ca` anytime).\n", ui.Muted(dash))
				continue
			}
			if err := deps.trustCA(snap.ConfigPath, out, errOut); err != nil {
				fmt.Fprintf(out, "  %s CA trust did not complete: %s\n", ui.Warn("!"), termui.Sanitize(err.Error()))
				fmt.Fprintf(out, "  %s\n", ui.Muted("You can retry, press [s] to skip, or [q] to resume later."))
				continue
			}
			state.TrustCADone = true
			state.TrustCASkipped = false
			state.LastStep = 5
			if snap.StateFile != "" {
				if err := saveOnboardingState(snap.StateFile, state); err != nil {
					return err
				}
			}
			fmt.Fprintf(out, "  %s Local Root CA trusted!\n", ui.Signal(checkGlyph(ui)))

		case 5:
			fmt.Fprintf(out, "\n  %s\n", ui.Bold("Step 5/5 "+dash+" Connect your phone (1 camera scan)"))
			fmt.Fprintf(out, "  %s\n", ui.Muted("Point your phone camera at this QR code to open Smart Connect."))
			if title, qrURL, pErr := pickQRTargetURLWithOptions(snap.Details, false, false, false); pErr == nil {
				style, _ := resolveQRStyle("", noColor, out)
				useColor := !noColor && shouldUseColor(out) && style != qr.TerminalASCII
				_ = renderConnectionCard(out, title, qrURL, snap.Details, style, useColor)
			} else if snap.PortalURL != "" {
				fmt.Fprintf(out, "  %s %s\n", ui.Muted("Phone URL:"), ui.Bold(termui.Sanitize(snap.PortalURL)))
			}
			fmt.Fprintf(out, "  %s ", ui.Muted("[Enter] Done "+dash+" phone connected"+sep+"[s] Skip"+sep+"[q] Save & resume later:"))
			choice, eof := readWizardChoice(reader)
			if eof || choice == "q" || choice == "quit" {
				return pauseOnboarding(out, ui, snap.StateFile, state, 5)
			}
			if choice == "s" || choice == "skip" {
				state.PhoneSkipped = true
				state.PhoneConnected = false
			} else {
				state.PhoneConnected = true
				state.PhoneSkipped = false
			}
			state.LastStep = 5
			state.Completed = true
			if snap.StateFile != "" {
				if err := saveOnboardingState(snap.StateFile, state); err != nil {
					return err
				}
			}
		}
	}
}

func pauseOnboarding(out io.Writer, ui *termui.Renderer, stateFile string, state onboardingState, stepNum int) error {
	state.LastStep = stepNum
	state.Completed = false
	if stateFile != "" {
		if err := saveOnboardingState(stateFile, state); err != nil {
			return fmt.Errorf("save onboarding progress: %w", err)
		}
	}
	fmt.Fprintf(out, "\n  %s Progress saved at Step %d/5.\n", ui.Signal(checkGlyph(ui)), stepNum)
	ui.Hint("run `go-share setup` anytime to resume right at Step " + fmt.Sprintf("%d", stepNum) + ".")
	return nil
}

func readWizardChoice(r *bufio.Reader) (string, bool) {
	line, err := r.ReadString('\n')
	trimmed := strings.ToLower(strings.TrimSpace(line))
	if err != nil && trimmed == "" {
		return "", true
	}
	return trimmed, false
}

func probeOnboardingSnapshot(baseURL, configPath, dataDir string, timeout time.Duration, deps guideDeps) onboardingSnapshot {
	if timeout <= 0 {
		timeout = 1500 * time.Millisecond
	}
	snap := onboardingSnapshot{}

	resolvedCfg := ""
	if strings.TrimSpace(configPath) != "" {
		if _, err := os.Stat(strings.TrimSpace(configPath)); err == nil {
			resolvedCfg = strings.TrimSpace(configPath)
		}
	} else {
		resolvedCfg = resolveExistingConfigPath("")
	}

	var loadedCfg *config.Config
	var caPEM []byte
	if resolvedCfg != "" {
		if cfg, err := loadConfigIsolatedForSetup(resolvedCfg); err == nil {
			loadedCfg = &cfg
			snap.ConfigPath = resolvedCfg
			snap.ConfigReady = true
			snap.TLSMode = string(cfg.TLSMode)
			snap.CertsDir = cfg.TLSCertsDir
			if cfg.TLSCertsDir != "" {
				caPEM, _ = os.ReadFile(filepath.Join(cfg.TLSCertsDir, "ca.crt"))
			}
		}
	}

	resolvedDataDir, err := resolveOnboardingDataDir(configPath, dataDir, loadedCfg)
	if err == nil && resolvedDataDir != "" {
		snap.DataDir = resolvedDataDir
		snap.StateFile = filepath.Join(resolvedDataDir, onboardingStateFileName)
	}

	// Resolve target server URL from explicit --url or loaded isolated config.
	if u := strings.TrimRight(strings.TrimSpace(baseURL), "/"); u != "" {
		snap.TargetURL = u
	} else if loadedCfg != nil {
		snap.TargetURL = localURLFromConfig(*loadedCfg)
	} else {
		snap.TargetURL, _ = resolveLocalServerURL("", "")
	}

	details := nodeRuntimeDetails{
		TargetURL:  snap.TargetURL,
		ConfigPath: snap.ConfigPath,
	}
	if loadedCfg != nil {
		details.PublicBaseURL = strings.TrimRight(strings.TrimSpace(loadedCfg.PublicBaseURL), "/")
		details.TLSMode = string(loadedCfg.TLSMode)
		details.PQCProfile = string(loadedCfg.PQCProfile)
		details.RedirectAddr = loadedCfg.HTTPRedirectAddr
		details.WANMode = loadedCfg.EffectiveWANMode()
		details.CompatLocalSend = loadedCfg.CompatLocalSend
		details.CASHA256 = loadCAFingerprintSHA256(caPEM)
	}

	// Step 2 live probe: /healthz (or /api/v1/health) + /api/v1/mesh/self metadata.
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	healthOK := probeLocalServerHealth(ctx, snap.TargetURL, caPEM, timeout)
	info, selfErr := fetchNodeSelf(ctx, snap.TargetURL, caPEM, timeout)
	if healthOK || selfErr == nil {
		snap.ServerRunning = true
	}
	if selfErr == nil && info != nil {
		details.Info = info
		populateDerivedURLs(&details, info.URLs)
	} else {
		details.PortalURL = snap.TargetURL
		if strings.HasPrefix(strings.ToLower(details.PortalURL), "https://") {
			details.TrustURL = deriveTrustURL(details.PortalURL, details.RedirectAddr)
		}
	}

	// Step 3 live probe: /api/v1/auth/setup-status (needs_setup == false).
	if snap.ServerRunning {
		st, stErr := fetchSetupStatus(ctx, snap.TargetURL, caPEM, timeout)
		if stErr == nil && st != nil {
			snap.SetupStatusKnown = true
			snap.NeedsSetup = st.NeedsSetup
			snap.AdminCreated = !st.NeedsSetup
			if details.TLSMode == "" && st.TLSMode != "" {
				details.TLSMode = st.TLSMode
				snap.TLSMode = st.TLSMode
			}
			if details.TrustURL == "" && strings.HasPrefix(strings.ToLower(strings.TrimSpace(st.TrustURL)), "http") {
				details.TrustURL = strings.TrimSpace(st.TrustURL)
			}
		}
	}

	// Step 4 live probe: OS CA trust.
	tlsModeLower := strings.ToLower(strings.TrimSpace(snap.TLSMode))
	switch tlsModeLower {
	case string(tlsutil.ModeOff):
		snap.CATrusted = true
		snap.CANotNeeded = true
	case string(tlsutil.ModeCustom):
		snap.CATrusted = true
		snap.CANotNeeded = true
	default:
		if snap.CertsDir != "" && deps.isLocalCATrusted != nil {
			snap.CATrusted = deps.isLocalCATrusted(snap.CertsDir)
		}
	}
	details.CATrusted = snap.CATrusted

	snap.Details = details
	snap.PortalURL = details.PortalURL
	if snap.PortalURL == "" {
		snap.PortalURL = snap.TargetURL
	}
	return snap
}

func evaluateOnboardingSteps(snap onboardingSnapshot, state onboardingState) ([]setupStep, int) {
	portal := snap.PortalURL
	if portal == "" {
		portal = snap.TargetURL
	}

	steps := []setupStep{
		{
			Number:  1,
			Title:   "Initialize private config & keys",
			Status:  stepPending,
			Detail:  "Generates local go-share.env with unique 0600 keys",
			NextCmd: "go-share init",
		},
		{
			Number:  2,
			Title:   "Start Go-Share server",
			Status:  stepPending,
			Detail:  "Launches Go-Share on your local Wi-Fi",
			NextCmd: "go-share start",
		},
		{
			Number:  3,
			Title:   "Create your admin account",
			Status:  stepPending,
			Detail:  "Open your portal URL to create the first admin account",
			NextCmd: "go-share open",
		},
		{
			Number:  4,
			Title:   "Trust this computer (optional HTTPS)",
			Status:  stepPending,
			Detail:  "Removes local HTTPS browser warnings on this computer",
			NextCmd: "go-share trust-ca",
		},
		{
			Number:  5,
			Title:   "Connect your phone (1 camera scan)",
			Status:  stepPending,
			Detail:  "Scan Smart Connect QR with your phone camera",
			NextCmd: "go-share qr",
		},
	}

	if snap.ConfigReady {
		steps[0].Status = stepDone
		steps[0].Detail = termui.Sanitize(snap.ConfigPath)
	}
	if snap.ServerRunning {
		steps[1].Status = stepDone
		steps[1].Detail = "Running at " + termui.Sanitize(portal)
	}
	if snap.ServerRunning && snap.AdminCreated {
		steps[2].Status = stepDone
		steps[2].Detail = "Admin account configured"
	} else if snap.ServerRunning && portal != "" {
		steps[2].Detail = "Open " + termui.Sanitize(portal) + " to create your account"
	}

	if snap.CATrusted {
		steps[3].Status = stepDone
		if snap.CANotNeeded {
			if strings.EqualFold(snap.TLSMode, string(tlsutil.ModeOff)) {
				steps[3].Detail = "Not needed (plain HTTP mode)"
			} else {
				steps[3].Detail = "Custom TLS certificate configured"
			}
		} else {
			steps[3].Detail = "Local Root CA trusted by OS"
		}
	} else if state.TrustCADone {
		steps[3].Status = stepDone
		steps[3].Detail = "Completed"
	} else if state.TrustCASkipped {
		steps[3].Status = stepSkipped
		steps[3].Detail = "Skipped (run `go-share trust-ca` anytime)"
	}

	if state.PhoneConnected {
		steps[4].Status = stepDone
		steps[4].Detail = "Phone connected"
	} else if state.PhoneSkipped {
		steps[4].Status = stepSkipped
		steps[4].Detail = "Skipped (run `go-share qr` anytime)"
	}

	currentIdx := -1
	for i := range steps {
		if steps[i].Status == stepPending {
			steps[i].Status = stepCurrent
			currentIdx = i
			break
		}
	}
	return steps, currentIdx
}

func renderOnboardingChecklist(out io.Writer, ui *termui.Renderer, steps []setupStep, currentIdx int) {
	dash := "—"
	if !ui.Caps.Unicode {
		dash = "-"
	}
	completed := 0
	for _, s := range steps {
		if s.Status == stepDone || s.Status == stepSkipped {
			completed++
		}
	}
	subtitle := fmt.Sprintf("Resumable first-time setup (%d/%d complete) %s private Wi-Fi only", completed, len(steps), dash)
	fmt.Fprintln(out)
	ui.Header("First-Time Setup", subtitle)

	for _, s := range steps {
		cleanDetail := termui.Sanitize(s.Detail)
		switch s.Status {
		case stepDone:
			fmt.Fprintf(out, "  %s %s  %s\n",
				ui.Signal(checkGlyph(ui)),
				fmt.Sprintf("Step %d: %s", s.Number, s.Title),
				ui.Muted("("+cleanDetail+")"),
			)
		case stepSkipped:
			fmt.Fprintf(out, "  %s %s  %s\n",
				ui.Muted(checkGlyph(ui)),
				ui.Muted(fmt.Sprintf("Step %d: %s", s.Number, s.Title)),
				ui.Muted("("+cleanDetail+")"),
			)
		case stepCurrent:
			fmt.Fprintf(out, "  %s %s\n",
				ui.SignalBold(arrowGlyph(ui)),
				ui.Bold(fmt.Sprintf("Step %d: %s", s.Number, s.Title)),
			)
		default:
			fmt.Fprintf(out, "  %s %s\n",
				ui.Muted(pendingGlyph(ui)),
				ui.Muted(fmt.Sprintf("Step %d: %s", s.Number, s.Title)),
			)
		}
	}
	_ = currentIdx
}

func checkGlyph(ui *termui.Renderer) string {
	if ui.Caps.Unicode {
		return "✓"
	}
	return "[x]"
}

func arrowGlyph(ui *termui.Renderer) string {
	if ui.Caps.Unicode {
		return "→"
	}
	return "->"
}

func pendingGlyph(ui *termui.Renderer) string {
	if ui.Caps.Unicode {
		return "○"
	}
	return "[ ]"
}

func resolveOnboardingDataDir(configPath, dataDirOverride string, cfg *config.Config) (string, error) {
	if strings.TrimSpace(dataDirOverride) != "" {
		return filepath.Abs(strings.TrimSpace(dataDirOverride))
	}
	if cfg != nil {
		if d := strings.TrimSpace(cfg.DBLocalDir); d != "" && strings.EqualFold(cfg.DBDriver, "local") {
			return filepath.Abs(filepath.Dir(filepath.Clean(d)))
		}
		if d := strings.TrimSpace(cfg.TLSCertsDir); d != "" {
			return filepath.Abs(filepath.Dir(filepath.Clean(d)))
		}
	}
	paths, err := bootstrap.ResolvePaths(configPath, dataDirOverride)
	if err != nil {
		return "", err
	}
	return paths.DataDir, nil
}

func loadOnboardingState(path string) (onboardingState, error) {
	st := onboardingState{Version: 1}
	if strings.TrimSpace(path) == "" {
		return st, nil
	}
	fi, err := os.Lstat(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return st, nil
		}
		return st, err
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.Mode().IsRegular() {
		return st, fmt.Errorf("refusing to read non-regular onboarding state file %s", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return st, err
	}
	defer f.Close()
	if err := json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&st); err != nil {
		return onboardingState{Version: 1}, err
	}
	if st.Version == 0 {
		st.Version = 1
	}
	return st, nil
}

func saveOnboardingState(path string, st onboardingState) error {
	if strings.TrimSpace(path) == "" {
		return nil
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("create onboarding state directory: %w", err)
	}
	if fi, err := os.Lstat(path); err == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("refusing to overwrite symbolic link %s", path)
	}

	st.Version = 1
	st.UpdatedAt = time.Now().UTC()
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	raw = append(raw, '\n')

	tmpFile, err := os.CreateTemp(dir, ".onboarding-state-*.tmp")
	if err != nil {
		return fmt.Errorf("create onboarding state temp file: %w", err)
	}
	tmpName := tmpFile.Name()
	keepTmp := false
	defer func() {
		if !keepTmp {
			_ = os.Remove(tmpName)
		}
	}()
	if runtime.GOOS != "windows" {
		if err := tmpFile.Chmod(0o600); err != nil {
			_ = tmpFile.Close()
			return err
		}
	}
	if _, err := tmpFile.Write(raw); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return err
	}
	if err := tmpFile.Close(); err != nil {
		return err
	}
	if runtime.GOOS == "windows" {
		_ = os.Remove(path)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	keepTmp = true
	return nil
}

// loadConfigIsolatedForSetup loads cfgPath without leaking its keys into the
// calling process's environment (so repeated setup probes and multi-scenario
// tests never contaminate each other).
func loadConfigIsolatedForSetup(cfgPath string) (config.Config, error) {
	orig := make(map[string]string)
	for _, entry := range os.Environ() {
		if k, v, ok := strings.Cut(entry, "="); ok {
			orig[k] = v
		}
	}
	defer func() {
		for _, entry := range os.Environ() {
			if k, _, ok := strings.Cut(entry, "="); ok {
				if _, existed := orig[k]; !existed {
					_ = os.Unsetenv(k)
				}
			}
		}
		for k, v := range orig {
			_ = os.Setenv(k, v)
		}
	}()
	return config.Load(cfgPath)
}

func localURLFromConfig(cfg config.Config) string {
	scheme := "http"
	if cfg.TLSMode == tlsutil.ModeAuto || cfg.TLSMode == tlsutil.ModeCustom {
		scheme = "https"
	}
	host := "127.0.0.1"
	port := "8080"
	if scheme == "https" {
		port = "8443"
	}
	if p, ok := parsePortUint16(cfg.HTTPAddr); ok {
		port = fmt.Sprintf("%d", p)
	}
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(cfg.BindMode)), "interface:") {
		if eps, err := lan.DiscoverEndpoints(); err == nil {
			if bound, err := lan.ResolveBindAddr(cfg.HTTPAddr, cfg.BindMode, eps); err == nil {
				if h, p, err := net.SplitHostPort(bound); err == nil && h != "" {
					host = h
					if p != "" {
						port = p
					}
				}
			}
		}
	}
	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(host, port))
}
