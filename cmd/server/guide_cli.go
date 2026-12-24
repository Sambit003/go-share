package main

import (
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"go-share/internal/termui"
)

func runGuide(args []string, out, errOut io.Writer) error {
	fs := flag.NewFlagSet("guide", flag.ContinueOnError)
	fs.SetOutput(errOut)

	var (
		baseURL    string
		configPath string
		noColor    bool
	)
	fs.StringVar(&baseURL, "url", "", "Target server base URL (auto-detected if running)")
	fs.StringVar(&configPath, "config", "", "Path to configuration file")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors")
	if err := fs.Parse(args); err != nil {
		return err
	}

	// Best-effort quick probe (250ms) to inject the live portal URL when Go-Share is already running.
	livePortal := ""
	if details, err := inspectRunningNode(baseURL, configPath, 250*time.Millisecond); err == nil {
		if u := strings.TrimSpace(details.PortalURL); u != "" {
			livePortal = termui.Sanitize(u)
		}
	}

	ui := termui.NewWithOptions(out, noColor)
	dash := "—"
	if !ui.Caps.Unicode {
		dash = "-"
	}

	fmt.Fprintln(out)
	ui.Header("Quick Guide", "Everything stays on your Wi-Fi "+dash+" no cloud, no tracking.")
	fmt.Fprintf(out, "  %s %s\n", ui.SignalBold("1."), ui.Bold("Open on this computer"))
	if livePortal != "" {
		fmt.Fprintf(out, "     Open: %s  %s\n", ui.Bold(livePortal), ui.Muted("(or run `go-share open`)"))
	} else {
		fmt.Fprintf(out, "     Run %s to start, then %s to launch the app.\n", ui.Bold("go-share"), ui.Bold("go-share open"))
	}
	fmt.Fprintf(out, "     %s\n\n", ui.Muted("(Create your private account the first time the page opens.)"))

	fmt.Fprintf(out, "  %s %s\n", ui.SignalBold("2."), ui.Bold("Connect your phone"))
	fmt.Fprintf(out, "     Scan the QR code in your terminal with your phone's camera.\n")
	fmt.Fprintf(out, "     %s\n\n", ui.Muted("Follow the 1-tap trust prompt once so browser warnings go away."))

	fmt.Fprintf(out, "  %s %s\n", ui.SignalBold("3."), ui.Bold("Share with friends (no account needed)"))
	fmt.Fprintf(out, "     Run %s for a temporary link and 6-digit PIN,\n", ui.Bold("go-share --quick"))
	fmt.Fprintf(out, "     %s\n\n", ui.Muted("or click Drop in the app to send and receive instantly."))

	fmt.Fprintf(out, "  %s %s\n", ui.SignalBold("4."), ui.Bold("Sync your clipboard"))
	fmt.Fprintf(out, "     Open Clipboard in the app, or run %s to\n", ui.Bold("go-share clip sync"))
	fmt.Fprintf(out, "     %s\n\n", ui.Muted("copy on your laptop and paste on your phone."))

	ui.Hint("run `go-share doctor` anytime if something feels stuck.")
	return nil
}
