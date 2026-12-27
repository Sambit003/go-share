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
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"go-share/internal/bootstrap"
	"go-share/internal/config"
	"go-share/internal/lan"
	"go-share/internal/qr"
	"go-share/internal/termui"
	"go-share/internal/tlsutil"
)

const onboardingStateFileName = "onboarding-state.json"

const (
	ansiAltScreenEnter = "\x1b[?1049h"
	ansiAltScreenLeave = "\x1b[?1049l"
	ansiClearHome      = "\x1b[2J\x1b[H"
)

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
	PreferIPQR     bool      `json:"prefer_ip_qr,omitempty"`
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
	Number     int
	ShortLabel string
	Title      string
	Status     setupStepStatus
	Detail     string
	NextCmd    string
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
	useAltScreen     func(out io.Writer) bool
	exitOnSignal     func(code int)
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
		useAltScreen:     isInteractiveTTY,
		exitOnSignal:     os.Exit,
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

// syncWriter serializes writes so the SIGINT/SIGTERM alt-screen cleanup handler
// can never race with main-goroutine rendering.
type syncWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (sw *syncWriter) Write(p []byte) (int, error) {
	sw.mu.Lock()
	defer sw.mu.Unlock()
	return sw.w.Write(p)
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

	def := defaultGuideDeps()
	if deps.isInteractive == nil {
		deps.isInteractive = def.isInteractive
	}
	if deps.useAltScreen == nil {
		deps.useAltScreen = def.useAltScreen
	}
	if deps.exitOnSignal == nil {
		deps.exitOnSignal = def.exitOnSignal
	}
	if deps.isLocalCATrusted == nil {
		deps.isLocalCATrusted = def.isLocalCATrusted
	}
	if deps.initConfig == nil {
		deps.initConfig = def.initConfig
	}
	if deps.startServer == nil {
		deps.startServer = def.startServer
	}
	if deps.openBrowser == nil {
		deps.openBrowser = def.openBrowser
	}
	if deps.trustCA == nil {
		deps.trustCA = def.trustCA
	}

	origOut := out
	origCaps := termui.Detect(origOut)
	if noColor {
		origCaps.Profile = termui.ProfileNone
	}
	ui := termui.NewWithCaps(origOut, origCaps)
	snap := probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)

	if resetState {
		if snap.StateFile != "" {
			if err := os.Remove(snap.StateFile); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("reset onboarding state: %w", err)
			}
		}
		fmt.Fprintf(origOut, "\n  %s Saved setup progress cleared.\n", ui.Signal(checkGlyph(ui)))
		snap = probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
	}

	state, _ := loadOnboardingState(snap.StateFile)
	interactive := !statusOnly && deps.isInteractive(in, origOut)

	// Non-interactive / --status / piped output: emit ZERO alternate-screen or
	// clear-screen escapes and never block on stdin.
	if !interactive {
		steps, currentIdx := evaluateOnboardingSteps(snap, state)
		renderOnboardingChecklist(origOut, ui, steps, currentIdx)
		if currentIdx < 0 {
			fmt.Fprintf(origOut, "\n  %s %s\n", ui.Signal(checkGlyph(ui)), ui.Bold("All 5 setup steps are complete!"))
			if snap.Details.MDNSURL != "" {
				fmt.Fprintf(origOut, "  %s %s\n", ui.Muted("mDNS:  "), ui.Bold(termui.Sanitize(snap.Details.MDNSURL)))
			}
			if snap.PortalURL != "" {
				fmt.Fprintf(origOut, "  %s %s\n", ui.Muted("Portal:"), ui.Bold(termui.Sanitize(snap.PortalURL)))
			}
			ui.Hint("run `go-share open` to launch the app, `go-share qr` to connect another phone, or `go-share setup --reset` to re-run.")
			return nil
		}

		cur := steps[currentIdx]
		fmt.Fprintf(origOut, "\n  %s %s\n",
			ui.SignalBold(arrowGlyph(ui)),
			ui.Bold(fmt.Sprintf("Next (Step %d/5): %s", cur.Number, cur.Title)),
		)
		if cur.Detail != "" {
			fmt.Fprintf(origOut, "    %s\n", ui.Muted(termui.Sanitize(cur.Detail)))
		}
		if cur.NextCmd != "" {
			fmt.Fprintf(origOut, "    %s %s\n", ui.Muted("Run:"), ui.Bold(cur.NextCmd))
		}
		if cur.Number == 5 && snap.ServerRunning {
			if title, qrURL, pErr := pickQRTargetURLWithMode(snap.Details, false, false, false, state.PreferIPQR); pErr == nil {
				style, _ := resolveQRStyle("", noColor, origOut)
				useColor := !noColor && shouldUseColor(origOut) && style != qr.TerminalASCII
				_ = renderConnectionCard(origOut, title, qrURL, snap.Details, style, useColor)
			}
		}
		if statusOnly {
			ui.Hint("run `go-share setup` to continue from Step " + fmt.Sprintf("%d", cur.Number) + ".")
		} else {
			ui.Hint("run `go-share setup` in an interactive terminal to resume automatically at Step " + fmt.Sprintf("%d", cur.Number) + ".")
		}
		return nil
	}

	// Interactive full-screen TUI lifecycle.
	altScreen := deps.useAltScreen(origOut)
	screenOut := origOut
	var postExitNotice string
	if altScreen {
		sw := &syncWriter{w: origOut}
		screenOut = sw
		ui = termui.NewWithCaps(screenOut, origCaps)

		var leaveOnce sync.Once
		leaveAltScreen := func() {
			leaveOnce.Do(func() {
				_, _ = io.WriteString(sw, ansiAltScreenLeave)
			})
		}

		_, _ = io.WriteString(sw, ansiAltScreenEnter)

		sigCh := make(chan os.Signal, 1)
		sigDone := make(chan struct{})
		sigExited := make(chan struct{})
		signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
		go func() {
			defer close(sigExited)
			select {
			case <-sigCh:
				leaveAltScreen()
				if deps.exitOnSignal != nil {
					deps.exitOnSignal(130)
				}
			case <-sigDone:
			}
		}()

		// Registered before leaveAltScreen defer (LIFO): prints concise takeaway
		// onto the restored main terminal after leaving the alternate screen.
		defer func() {
			if postExitNotice != "" {
				fmt.Fprint(origOut, postExitNotice)
			}
		}()
		defer func() {
			signal.Stop(sigCh)
			close(sigDone)
			<-sigExited
			leaveAltScreen()
		}()
	}

	dash := "—"
	if !ui.Caps.Unicode {
		dash = "-"
	}

	reader := bufio.NewReader(in)
	firstLoop := true

	for {
		snap = probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
		steps, currentIdx := evaluateOnboardingSteps(snap, state)

		if currentIdx < 0 {
			state.LastStep = 5
			state.Completed = true
			if snap.StateFile != "" {
				_ = saveOnboardingState(snap.StateFile, state)
			}
			renderWizardScreen(screenOut, ui, altScreen, steps, 0)
			fmt.Fprintf(screenOut, "\n  %s %s\n", ui.Signal(checkGlyph(ui)), ui.Bold("All Set! Go-Share first-time setup is complete!"))
			fmt.Fprintf(screenOut, "  %s\n\n", ui.Muted("Your devices can now share files privately over local Wi-Fi."))
			var summaryRows []termui.KVRow
			if snap.Details.MDNSURL != "" {
				summaryRows = append(summaryRows, termui.KVRow{Key: "mDNS", Value: snap.Details.MDNSURL, Bold: true})
			}
			if snap.PortalURL != "" {
				summaryRows = append(summaryRows, termui.KVRow{Key: "Portal", Value: snap.PortalURL})
			}
			if state.PreferIPQR {
				summaryRows = append(summaryRows, termui.KVRow{Key: "Phone QR", Value: "IP fallback (`go-share qr --ip`)"})
			} else if snap.Details.MDNSURL != "" {
				summaryRows = append(summaryRows, termui.KVRow{Key: "Phone QR", Value: ".local mDNS (`go-share qr`)"})
			}
			ui.KV(summaryRows)
			ui.Hint("run `go-share open`, `go-share qr`, `go-share --quick`, or `go-share setup --reset` anytime.")
			if altScreen {
				fmt.Fprintf(screenOut, "\n  %s ", ui.Muted("[Enter] Exit to terminal:"))
				_, _ = readWizardChoice(reader)
				portal := snap.Details.MDNSURL
				if portal == "" {
					portal = snap.PortalURL
				}
				if portal != "" {
					postExitNotice = fmt.Sprintf("  %s Go-Share setup complete %s %s\n", ui.Signal(checkGlyph(ui)), dash, termui.Sanitize(portal))
				} else {
					postExitNotice = fmt.Sprintf("  %s Go-Share setup complete.\n", ui.Signal(checkGlyph(ui)))
				}
			}
			return nil
		}

		cur := steps[currentIdx]
		resumeBanner := firstLoop && cur.Number > 1
		firstLoop = false

		state.LastStep = cur.Number
		state.Completed = false

		switch cur.Number {
		case 1:
			renderWizardScreen(screenOut, ui, altScreen, steps, 1)
			fmt.Fprintf(screenOut, "\n  %s\n", ui.Bold("Step 1 of 5 "+dash+" Initialize Private Config & Keys"))
			fmt.Fprintf(screenOut, "  %s\n\n", ui.Muted("Creates your local go-share.env with unique encryption keys (0600 permissions)."))
			fmt.Fprintf(screenOut, "  %s  %s\n\n", ui.Muted("Status"), ui.Warn("Not initialized yet"))
			fmt.Fprintf(screenOut, "  %s ", ui.Bold("Initialize private config and keys now? [Y/n]:"))
			choice, eof := readWizardChoice(reader)
			if eof || isNo(choice) || isQuit(choice) {
				postExitNotice = formatPausedNotice(ui, 1)
				return pauseOnboarding(screenOut, ui, snap.StateFile, state, 1)
			}
			res, err := deps.initConfig(configPath, dataDir)
			if err != nil {
				fmt.Fprintf(screenOut, "\n  %s Could not initialize config: %s\n", ui.Danger("!"), termui.Sanitize(err.Error()))
				fmt.Fprintf(screenOut, "  %s ", ui.Bold("Retry initializing config? [y] Yes  [n] No, save & resume later:"))
				retryChoice, retryEOF := readWizardChoice(reader)
				if retryEOF || !isYes(retryChoice, false) {
					postExitNotice = formatPausedNotice(ui, 1)
					return pauseOnboarding(screenOut, ui, snap.StateFile, state, 1)
				}
				continue
			}
			if configPath == "" && res.ConfigPath != "" {
				configPath = res.ConfigPath
			}
			if dataDir == "" && res.Paths.DataDir != "" {
				dataDir = res.Paths.DataDir
			}
			snap = probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
			state.LastStep = 2
			if snap.StateFile != "" {
				_ = saveOnboardingState(snap.StateFile, state)
			}
			fmt.Fprintf(screenOut, "\n  %s Config ready (%s)\n\n", ui.Signal(checkGlyph(ui)), ui.Bold(termui.Sanitize(res.ConfigPath)))
			fmt.Fprintf(screenOut, "  %s ", ui.Bold("Continue to Step 2? [Y/n]:"))
			contChoice, contEOF := readWizardChoice(reader)
			if contEOF || isNo(contChoice) || isQuit(contChoice) {
				postExitNotice = formatPausedNotice(ui, 2)
				return pauseOnboarding(screenOut, ui, snap.StateFile, state, 2)
			}

		case 2:
			renderWizardScreen(screenOut, ui, altScreen, steps, 2)
			if resumeBanner {
				fmt.Fprintf(screenOut, "\n  %s %s\n", ui.Signal(arrowGlyph(ui)), ui.Muted("Resuming at Step 2 of 5 (earlier steps already complete)."))
			}
			fmt.Fprintf(screenOut, "\n  %s\n", ui.Bold("Step 2 of 5 "+dash+" Start Go-Share Server"))
			fmt.Fprintf(screenOut, "  %s\n\n", ui.Muted("Runs Go-Share privately on your local Wi-Fi in the background."))
			fmt.Fprintf(screenOut, "  %s  %s\n\n", ui.Muted("Status"), ui.Warn("Offline"))
			fmt.Fprintf(screenOut, "  %s ", ui.Bold("Start Go-Share in the background now? [Y/n]:"))
			choice, eof := readWizardChoice(reader)
			if eof || isNo(choice) || isQuit(choice) {
				postExitNotice = formatPausedNotice(ui, 2)
				return pauseOnboarding(screenOut, ui, snap.StateFile, state, 2)
			}
			fmt.Fprintln(screenOut)
			if err := deps.startServer(snap.ConfigPath, dataDir, screenOut, errOut); err != nil {
				fmt.Fprintf(screenOut, "\n  %s Could not start server: %s\n", ui.Danger("!"), termui.Sanitize(err.Error()))
				fmt.Fprintf(screenOut, "  %s\n", ui.Muted("Tip: run `go-share start` manually, then re-run `go-share setup` to resume here."))
				fmt.Fprintf(screenOut, "  %s ", ui.Bold("Retry starting server? [y] Yes  [n] No, save & resume later:"))
				retryChoice, retryEOF := readWizardChoice(reader)
				if retryEOF || !isYes(retryChoice, false) {
					postExitNotice = formatPausedNotice(ui, 2)
					return pauseOnboarding(screenOut, ui, snap.StateFile, state, 2)
				}
				continue
			}
			recheck := probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
			if !recheck.ServerRunning {
				fmt.Fprintf(screenOut, "\n  %s Server did not respond to health check yet.\n", ui.Warn("!"))
				fmt.Fprintf(screenOut, "  %s ", ui.Bold("Re-check server health now? [y] Yes  [n] No, save & resume later:"))
				reChoice, reEOF := readWizardChoice(reader)
				if reEOF || !isYes(reChoice, false) {
					postExitNotice = formatPausedNotice(ui, 2)
					return pauseOnboarding(screenOut, ui, snap.StateFile, state, 2)
				}
				continue
			}
			state.LastStep = 3
			if recheck.StateFile != "" {
				_ = saveOnboardingState(recheck.StateFile, state)
			}
			fmt.Fprintf(screenOut, "\n  %s Server running at %s\n\n", ui.Signal(checkGlyph(ui)), ui.Bold(termui.Sanitize(recheck.PortalURL)))
			fmt.Fprintf(screenOut, "  %s ", ui.Bold("Continue to Step 3? [Y/n]:"))
			contChoice, contEOF := readWizardChoice(reader)
			if contEOF || isNo(contChoice) || isQuit(contChoice) {
				postExitNotice = formatPausedNotice(ui, 3)
				return pauseOnboarding(screenOut, ui, recheck.StateFile, state, 3)
			}

		case 3:
			portal := snap.PortalURL
			if portal == "" {
				portal = snap.TargetURL
			}
			renderWizardScreen(screenOut, ui, altScreen, steps, 3)
			if resumeBanner {
				fmt.Fprintf(screenOut, "\n  %s %s\n", ui.Signal(arrowGlyph(ui)), ui.Muted("Resuming at Step 3 of 5 (earlier steps already complete)."))
			}
			fmt.Fprintf(screenOut, "\n  %s\n", ui.Bold("Step 3 of 5 "+dash+" Create Your Admin Account"))
			fmt.Fprintf(screenOut, "  %s\n\n", ui.Muted("Create your private admin account in the browser so only you control this node."))
			var links []termui.KVRow
			if snap.Details.MDNSURL != "" {
				links = append(links, termui.KVRow{Key: "mDNS", Value: snap.Details.MDNSURL, Bold: true})
			}
			if portal != "" {
				links = append(links, termui.KVRow{Key: "Portal", Value: portal, Bold: snap.Details.MDNSURL == ""})
			}
			links = append(links, termui.KVRow{Key: "Status", Value: "Waiting for admin account creation", Tone: termui.TokenAmber})
			ui.KV(links)

			fmt.Fprintf(screenOut, "\n  %s ", ui.Bold("Open Go-Share in your browser now? [Y/n]:"))
			openChoice, openEOF := readWizardChoice(reader)
			if openEOF || isQuit(openChoice) {
				postExitNotice = formatPausedNotice(ui, 3)
				return pauseOnboarding(screenOut, ui, snap.StateFile, state, 3)
			}
			if openChoice == "o" || openChoice == "open" || isYes(openChoice, true) {
				if err := deps.openBrowser(portal); err != nil {
					fmt.Fprintf(screenOut, "  %s Could not open browser automatically: %s\n", ui.Warn("!"), termui.Sanitize(err.Error()))
					fmt.Fprintf(screenOut, "  %s %s\n", ui.Muted("Open manually:"), ui.Bold(termui.Sanitize(portal)))
				} else {
					fmt.Fprintf(screenOut, "  %s Opened %s\n", ui.Signal(checkGlyph(ui)), ui.Bold(termui.Sanitize(portal)))
				}
			}

			for {
				fmt.Fprintf(screenOut, "\n  %s ", ui.Bold("Did you finish creating your account?  [y] Yes, verify now  [o] Open browser  [n] No, save & resume later:"))
				choice, eof := readWizardChoice(reader)
				if eof || isNo(choice) || isQuit(choice) {
					postExitNotice = formatPausedNotice(ui, 3)
					return pauseOnboarding(screenOut, ui, snap.StateFile, state, 3)
				}
				if choice == "o" || choice == "open" {
					if err := deps.openBrowser(portal); err != nil {
						fmt.Fprintf(screenOut, "  %s Could not open browser automatically: %s\n", ui.Warn("!"), termui.Sanitize(err.Error()))
					} else {
						fmt.Fprintf(screenOut, "  %s Opened %s\n", ui.Signal(checkGlyph(ui)), ui.Bold(termui.Sanitize(portal)))
					}
					continue
				}
				recheck := probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
				if recheck.AdminCreated {
					fmt.Fprintf(screenOut, "  %s Admin account detected!\n", ui.Signal(checkGlyph(ui)))
					state.LastStep = 4
					if recheck.StateFile != "" {
						_ = saveOnboardingState(recheck.StateFile, state)
					}
					break
				}
				fmt.Fprintf(screenOut, "  %s Admin account not created yet %s finish signup in the browser, then choose [y] to verify (or [n] to save & resume later).\n", ui.Warn("!"), dash)
			}

		case 4:
			renderWizardScreen(screenOut, ui, altScreen, steps, 4)
			if resumeBanner {
				fmt.Fprintf(screenOut, "\n  %s %s\n", ui.Signal(arrowGlyph(ui)), ui.Muted("Resuming at Step 4 of 5 (earlier steps already complete)."))
			}
			fmt.Fprintf(screenOut, "\n  %s\n", ui.Bold("Step 4 of 5 "+dash+" Trust This Computer (Optional One-Time HTTPS)"))
			fmt.Fprintf(screenOut, "  %s\n\n", ui.Muted("Installs Go-Share's local Root CA once so browsers show a padlock with no warnings."))
			fmt.Fprintf(screenOut, "  %s  %s\n\n", ui.Muted("Status"), ui.Warn("Local Root CA not trusted yet"))
			fmt.Fprintf(screenOut, "  %s ", ui.Bold("Install Go-Share's local HTTPS certificate on this computer? [Y/n/s(kip)]:"))
			choice, eof := readWizardChoice(reader)
			if eof || isNo(choice) || isQuit(choice) {
				postExitNotice = formatPausedNotice(ui, 4)
				return pauseOnboarding(screenOut, ui, snap.StateFile, state, 4)
			}
			if isSkip(choice) {
				state.TrustCASkipped = true
				state.LastStep = 5
				if snap.StateFile != "" {
					if err := saveOnboardingState(snap.StateFile, state); err != nil {
						return err
					}
				}
				continue
			}
			fmt.Fprintln(screenOut)
			if err := deps.trustCA(snap.ConfigPath, screenOut, errOut); err != nil {
				fmt.Fprintf(screenOut, "\n  %s CA trust did not complete: %s\n", ui.Warn("!"), termui.Sanitize(err.Error()))
				fmt.Fprintf(screenOut, "  %s ", ui.Bold("What next?  [y] Retry  [s] Skip  [n] Save & resume later:"))
				retryChoice, retryEOF := readWizardChoice(reader)
				if retryEOF || isNo(retryChoice) || isQuit(retryChoice) {
					postExitNotice = formatPausedNotice(ui, 4)
					return pauseOnboarding(screenOut, ui, snap.StateFile, state, 4)
				}
				if isSkip(retryChoice) {
					state.TrustCASkipped = true
					state.LastStep = 5
					if snap.StateFile != "" {
						if err := saveOnboardingState(snap.StateFile, state); err != nil {
							return err
						}
					}
				}
				continue
			}

			recheck := probeOnboardingSnapshot(baseURL, configPath, dataDir, timeout, deps)
			if recheck.CATrusted {
				fmt.Fprintf(screenOut, "\n  %s Local Root CA verified in OS trust store!\n\n", ui.Signal(checkGlyph(ui)))
			} else {
				fmt.Fprintf(screenOut, "\n  %s Local Root CA install command finished.\n\n", ui.Signal(checkGlyph(ui)))
			}
			state.TrustCADone = true
			state.TrustCASkipped = false
			state.LastStep = 5
			if snap.StateFile != "" {
				if err := saveOnboardingState(snap.StateFile, state); err != nil {
					return err
				}
			}
			fmt.Fprintf(screenOut, "  %s ", ui.Bold("Did that succeed? Continue to Step 5? [Y/n]:"))
			contChoice, contEOF := readWizardChoice(reader)
			if contEOF || isNo(contChoice) || isQuit(contChoice) {
				postExitNotice = formatPausedNotice(ui, 5)
				return pauseOnboarding(screenOut, ui, snap.StateFile, state, 5)
			}

		case 5:
			hasMDNS := hasMDNSQRTarget(snap.Details)
			useIP := state.PreferIPQR || !hasMDNS
			showWifiHelp := false
			step5ResumeBanner := resumeBanner

			for {
				renderWizardScreen(screenOut, ui, altScreen, steps, 5)
				if step5ResumeBanner {
					fmt.Fprintf(screenOut, "\n  %s %s\n", ui.Signal(arrowGlyph(ui)), ui.Muted("Resuming at Step 5 of 5 (earlier steps already complete)."))
					step5ResumeBanner = false
				}
				fmt.Fprintf(screenOut, "\n  %s\n", ui.Bold("Step 5 of 5 "+dash+" Connect Your Phone (1 Camera Scan)"))
				fmt.Fprintf(screenOut, "  %s\n", ui.Muted("Point your phone camera at the QR code below to open Smart Connect."))
				if !useIP {
					fmt.Fprintf(screenOut, "  %s  %s\n", ui.Muted("Address"), ui.SignalBold(".local (recommended)"))
				} else {
					fmt.Fprintf(screenOut, "  %s  %s\n", ui.Muted("Address"), ui.WarnBold("IP fallback"))
				}

				if title, qrURL, pErr := pickQRTargetURLWithMode(snap.Details, false, false, false, useIP); pErr == nil {
					style, _ := resolveQRStyle("", noColor, origOut)
					useColor := !noColor && shouldUseColor(origOut) && style != qr.TerminalASCII
					_ = renderConnectionCard(screenOut, title, qrURL, snap.Details, style, useColor)
				} else if snap.PortalURL != "" {
					fmt.Fprintf(screenOut, "\n  %s %s\n", ui.Muted("Phone URL:"), ui.Bold(termui.Sanitize(snap.PortalURL)))
				}

				if showWifiHelp {
					renderWifiTroubleshootingBox(screenOut, ui, snap.Details)
				}

				if !useIP {
					fmt.Fprintf(screenOut, "\n  %s ", ui.Bold("Did the page open on your phone?  [y] Yes, finish setup  [n] No, switch QR to IP address  [q] Save & resume later:"))
					choice, eof := readWizardChoice(reader)
					if eof || isQuit(choice) {
						postExitNotice = formatPausedNotice(ui, 5)
						return pauseOnboarding(screenOut, ui, snap.StateFile, state, 5)
					}
					if isNo(choice) {
						useIP = true
						showWifiHelp = false
						state.PreferIPQR = true
						state.LastStep = 5
						if snap.StateFile != "" {
							if err := saveOnboardingState(snap.StateFile, state); err != nil {
								return err
							}
						}
						continue
					}
					if isSkip(choice) {
						state.PhoneSkipped = true
						state.PhoneConnected = false
					} else if isYes(choice, true) {
						state.PhoneConnected = true
						state.PhoneSkipped = false
					} else {
						continue
					}
				} else {
					if hasMDNS {
						fmt.Fprintf(screenOut, "\n  %s ", ui.Bold("Try scanning the IP QR code above. Did it open on your phone?  [y] Yes, finish setup  [m] Switch back to .local  [n] Still not opening (show Wi-Fi help)  [q] Save & resume later:"))
					} else {
						fmt.Fprintf(screenOut, "\n  %s ", ui.Bold("Try scanning the IP QR code above. Did it open on your phone?  [y] Yes, finish setup  [n] Still not opening (show Wi-Fi help)  [q] Save & resume later:"))
					}
					choice, eof := readWizardChoice(reader)
					if eof || isQuit(choice) {
						postExitNotice = formatPausedNotice(ui, 5)
						return pauseOnboarding(screenOut, ui, snap.StateFile, state, 5)
					}
					if hasMDNS && (choice == "m" || choice == "mdns" || choice == "local") {
						useIP = false
						showWifiHelp = false
						state.PreferIPQR = false
						state.LastStep = 5
						if snap.StateFile != "" {
							if err := saveOnboardingState(snap.StateFile, state); err != nil {
								return err
							}
						}
						continue
					}
					if isNo(choice) {
						showWifiHelp = true
						continue
					}
					if isSkip(choice) {
						state.PhoneSkipped = true
						state.PhoneConnected = false
					} else if isYes(choice, true) {
						state.PhoneConnected = true
						state.PhoneSkipped = false
					} else {
						continue
					}
				}

				state.LastStep = 5
				state.Completed = true
				if snap.StateFile != "" {
					if err := saveOnboardingState(snap.StateFile, state); err != nil {
						return err
					}
				}
				break
			}
		}
	}
}

func hasMDNSQRTarget(d nodeRuntimeDetails) bool {
	if strings.EqualFold(strings.TrimSpace(d.TLSMode), string(tlsutil.ModeAuto)) && d.TrustURL != "" {
		return deriveMDNSTrustURL(d.MDNSURL, d.TrustURL) != ""
	}
	return isMDNSURL(d.MDNSURL)
}

func renderWizardScreen(out io.Writer, ui *termui.Renderer, altScreen bool, steps []setupStep, currentStepNum int) {
	if altScreen {
		_, _ = io.WriteString(out, ansiClearHome)
	} else {
		fmt.Fprintln(out)
	}

	sep := " · "
	if !ui.Caps.Unicode {
		sep = " - "
	}

	stepTag := "All Set"
	if currentStepNum >= 1 && currentStepNum <= len(steps) {
		stepTag = fmt.Sprintf("Step %d of %d", currentStepNum, len(steps))
	}

	ruleW := ui.Caps.Width - 4
	if ruleW > 76 {
		ruleW = 76
	}
	if ruleW < 40 {
		ruleW = 40
	}

	leftPlain := "↗ Go-Share" + sep + "First-Time Setup"
	if !ui.Caps.Unicode {
		leftPlain = "-> Go-Share" + sep + "First-Time Setup"
	}
	pad := ruleW - termui.VisibleWidth(leftPlain) - termui.VisibleWidth(stepTag)
	if pad < 2 {
		pad = 2
	}
	styledTag := ui.Muted(stepTag)
	if currentStepNum == 0 {
		styledTag = ui.SignalBold(stepTag)
	}
	fmt.Fprintf(out, "  %s %s%s%s%s%s\n",
		ui.BrandMark(),
		ui.Bold("Go-Share"),
		ui.Muted(sep),
		ui.Bold("First-Time Setup"),
		strings.Repeat(" ", pad),
		styledTag,
	)

	renderStepProgressStrip(out, ui, steps)
	fmt.Fprintf(out, "  %s\n", ui.Rule(ruleW))
}

func renderStepProgressStrip(out io.Writer, ui *termui.Renderer, steps []setupStep) {
	doneMark := "[✓]"
	curMark := "[→]"
	pendMark := "[ ]"
	skipMark := "[-]"
	if !ui.Caps.Unicode {
		doneMark = "[x]"
		curMark = "[>]"
		pendMark = "[ ]"
		skipMark = "[-]"
	}

	parts := make([]string, 0, len(steps))
	plainLen := 2
	for i, s := range steps {
		short := s.ShortLabel
		if short == "" {
			short = s.Title
		}
		itemText := fmt.Sprintf("%d. %s", s.Number, short)
		var styled string
		switch s.Status {
		case stepDone:
			styled = ui.Signal(doneMark) + " " + itemText
		case stepSkipped:
			styled = ui.Muted(skipMark + " " + itemText)
		case stepCurrent:
			styled = ui.SignalBold(curMark) + " " + ui.Bold(itemText)
		default:
			styled = ui.Muted(pendMark + " " + itemText)
		}
		parts = append(parts, styled)
		plainLen += termui.VisibleWidth(doneMark) + 1 + termui.VisibleWidth(itemText)
		if i > 0 {
			plainLen += 2
		}
	}

	if ui.Caps.Width > 0 && plainLen > ui.Caps.Width && len(parts) > 3 {
		fmt.Fprintf(out, "  %s\n  %s\n", strings.Join(parts[:3], "  "), strings.Join(parts[3:], "  "))
		return
	}
	fmt.Fprintf(out, "  %s\n", strings.Join(parts, "  "))
}

func renderWifiTroubleshootingBox(out io.Writer, ui *termui.Renderer, d nodeRuntimeDetails) {
	httpPort, httpsPort := extractTroubleshootingPorts(d)
	bullet := "•"
	if !ui.Caps.Unicode {
		bullet = "-"
	}
	lines := []string{
		ui.WarnBold("Wi-Fi Connection Checklist"),
		fmt.Sprintf("%s Confirm phone and computer are on the same Wi-Fi (not Guest Wi-Fi).", bullet),
		fmt.Sprintf("%s Temporarily disable mobile data or any VPN on your phone.", bullet),
		fmt.Sprintf("%s Allow local firewall ports %s and %s (check with `go-share doctor`).", bullet, httpPort, httpsPort),
	}
	fmt.Fprintln(out)
	for _, line := range ui.Box(lines) {
		fmt.Fprintf(out, "  %s\n", line)
	}
}

func extractTroubleshootingPorts(d nodeRuntimeDetails) (httpPort, httpsPort string) {
	httpPort = "8080"
	httpsPort = "8443"
	if d.TrustURL != "" {
		if u, err := url.Parse(d.TrustURL); err == nil {
			if p := u.Port(); p != "" {
				httpPort = p
			} else if strings.EqualFold(u.Scheme, "http") {
				httpPort = "80"
			}
		}
	} else if d.RedirectAddr != "" {
		if p, ok := parsePortUint16(d.RedirectAddr); ok && p > 0 {
			httpPort = fmt.Sprintf("%d", p)
		}
	}
	if d.PortalURL != "" {
		if u, err := url.Parse(d.PortalURL); err == nil {
			if p := u.Port(); p != "" {
				httpsPort = p
			} else if strings.EqualFold(u.Scheme, "https") {
				httpsPort = "443"
			} else if strings.EqualFold(u.Scheme, "http") {
				httpsPort = "80"
			}
		}
	}
	return httpPort, httpsPort
}

func formatPausedNotice(ui *termui.Renderer, stepNum int) string {
	return fmt.Sprintf("  %s Progress saved at Step %d/5. Run `go-share setup` anytime to resume.\n", ui.Signal(checkGlyph(ui)), stepNum)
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

func isYes(choice string, defaultYes bool) bool {
	if choice == "" {
		return defaultYes
	}
	return choice == "y" || choice == "yes"
}

func isNo(choice string) bool {
	return choice == "n" || choice == "no"
}

func isQuit(choice string) bool {
	return choice == "q" || choice == "quit"
}

func isSkip(choice string) bool {
	return choice == "s" || choice == "skip"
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
			Number:     1,
			ShortLabel: "Config",
			Title:      "Initialize private config & keys",
			Status:     stepPending,
			Detail:     "Generates local go-share.env with unique 0600 keys",
			NextCmd:    "go-share init",
		},
		{
			Number:     2,
			ShortLabel: "Server",
			Title:      "Start Go-Share server",
			Status:     stepPending,
			Detail:     "Launches Go-Share on your local Wi-Fi",
			NextCmd:    "go-share start",
		},
		{
			Number:     3,
			ShortLabel: "Account",
			Title:      "Create your admin account",
			Status:     stepPending,
			Detail:     "Open your portal URL to create the first admin account",
			NextCmd:    "go-share open",
		},
		{
			Number:     4,
			ShortLabel: "Trust PC",
			Title:      "Trust this computer (optional HTTPS)",
			Status:     stepPending,
			Detail:     "Removes local HTTPS browser warnings on this computer",
			NextCmd:    "go-share trust-ca",
		},
		{
			Number:     5,
			ShortLabel: "Phone",
			Title:      "Connect your phone (1 camera scan)",
			Status:     stepPending,
			Detail:     "Scan Smart Connect QR with your phone camera",
			NextCmd:    "go-share qr",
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
