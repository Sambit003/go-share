package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go-share/internal/termui"
)

type contextMenuOptions struct {
	ExePath string
	Target  string // empty => --all
}

func runContextMenu(args []string, out, errOut io.Writer) error {
	if len(args) == 0 {
		printContextMenuUsage(errOut)
		return errors.New("expected subcommand: install, uninstall, or status")
	}
	sub := args[0]
	fs := flag.NewFlagSet("context-menu "+sub, flag.ContinueOnError)
	fs.SetOutput(errOut)

	var opts contextMenuOptions
	fs.StringVar(&opts.ExePath, "exe", "", "Path to go-share executable (defaults to current binary)")
	fs.StringVar(&opts.Target, "to", "", "Optional target node name/URL (defaults to --all paired nodes)")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}

	switch sub {
	case "install":
		exe, err := resolveSafeContextMenuExe(opts.ExePath)
		if err != nil {
			return err
		}
		if err := validateContextMenuTarget(opts.Target); err != nil {
			return err
		}
		opts.ExePath = exe
		return installOSContextMenu(opts, out)
	case "uninstall":
		return uninstallOSContextMenu(out)
	case "status":
		return statusOSContextMenu(out)
	case "help", "-h", "--help":
		printContextMenuUsage(out)
		return nil
	default:
		printContextMenuUsage(errOut)
		return fmt.Errorf("unknown context-menu subcommand %q (expected install, uninstall, or status)", sub)
	}
}

func printContextMenuUsage(w io.Writer) {
	ui := termui.New(w)
	ui.Header("Context Menu", "Manage OS right-click 'Send with Go-Share' integration")
	fmt.Fprintln(w)
	ui.KV([]termui.KVRow{
		{Key: "go-share context-menu install", Value: "Register right-click 'Send with Go-Share' [--to NODE_OR_URL] [--exe PATH]"},
		{Key: "go-share context-menu uninstall", Value: "Remove OS right-click integration"},
		{Key: "go-share context-menu status", Value: "Check whether context menu integration is installed"},
	})
}

func resolveSafeContextMenuExe(override string) (string, error) {
	p := strings.TrimSpace(override)
	if p == "" {
		exe, err := os.Executable()
		if err != nil {
			return "", fmt.Errorf("resolve current go-share executable: %w", err)
		}
		p = exe
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("resolve absolute executable path: %w", err)
	}
	if err := validateSafeShellArg(abs, "executable path"); err != nil {
		return "", err
	}
	return abs, nil
}

func validateContextMenuTarget(target string) error {
	t := strings.TrimSpace(target)
	if t == "" {
		return nil
	}
	return validateSafeShellArg(t, "--to target")
}

// validateSafeShellArg blocks quotes, control chars, and shell metacharacters so OS context menu
// command templates (Windows Registry, Linux .desktop Exec=, macOS scripts) cannot be injected.
func validateSafeShellArg(val, label string) error {
	if len(val) > 512 {
		return fmt.Errorf("%s is too long", label)
	}
	for i := 0; i < len(val); i++ {
		c := val[i]
		if c < 0x20 || c == 0x7f {
			return fmt.Errorf("%s contains control characters", label)
		}
		switch c {
		case '"', '\'', '`', '$', ';', '|', '&', '<', '>', '\n', '\r':
			return fmt.Errorf("%s contains unsafe shell character %q", label, c)
		}
	}
	return nil
}

func buildWindowsContextMenuCommand(exePath, target string) string {
	if strings.TrimSpace(target) != "" {
		return fmt.Sprintf(`"%s" send --to "%s" "%%1"`, exePath, strings.TrimSpace(target))
	}
	return fmt.Sprintf(`"%s" send --all "%%1"`, exePath)
}

func buildLinuxDesktopEntry(exePath, target string) string {
	execLine := fmt.Sprintf(`"%s" send --all %%F`, exePath)
	if strings.TrimSpace(target) != "" {
		execLine = fmt.Sprintf(`"%s" send --to "%s" %%F`, exePath, strings.TrimSpace(target))
	}
	return fmt.Sprintf(`[Desktop Entry]
Type=Application
Name=Send with Go-Share
Comment=Send selected file or folder over encrypted LAN mesh
Exec=%s
Icon=go-share
Terminal=true
NoDisplay=false
MimeType=application/octet-stream;inode/directory;
Categories=Network;FileTransfer;
`, execLine)
}

func buildDolphinServiceMenu(exePath, target string) string {
	execLine := fmt.Sprintf(`"%s" send --all %%F`, exePath)
	if strings.TrimSpace(target) != "" {
		execLine = fmt.Sprintf(`"%s" send --to "%s" %%F`, exePath, strings.TrimSpace(target))
	}
	return fmt.Sprintf(`[Desktop Entry]
Type=Service
MimeType=all/all;inode/directory;
Actions=GoShareSend;
X-KDE-Priority=TopLevel

[Desktop Action GoShareSend]
Name=Send with Go-Share
Icon=go-share
Exec=%s
`, execLine)
}
