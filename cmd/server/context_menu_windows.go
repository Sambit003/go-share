//go:build windows

package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"go-share/internal/termui"
)

var windowsContextMenuKeys = []string{
	`HKCU\Software\Classes\*\shell\GoShareSend`,
	`HKCU\Software\Classes\Directory\shell\GoShareSend`,
}

func resolveWindowsIconPath(exePath string) (string, error) {
	if base := strings.TrimSpace(os.Getenv("LOCALAPPDATA")); base != "" {
		p := filepath.Join(base, "go-share", "go-share.ico")
		if err := validateSafeShellArg(p, "icon path"); err == nil {
			return p, nil
		}
	}
	p := filepath.Join(filepath.Dir(exePath), "go-share.ico")
	if err := validateSafeShellArg(p, "icon path"); err != nil {
		return "", err
	}
	return p, nil
}

func installOSContextMenu(opts contextMenuOptions, out io.Writer) error {
	cmdStr := buildWindowsContextMenuCommand(opts.ExePath, opts.Target)

	iconPath, err := resolveWindowsIconPath(opts.ExePath)
	if err != nil {
		return err
	}
	icoBytes, err := buildAppIconICO()
	if err != nil {
		return fmt.Errorf("generate Go-Share application icon: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(iconPath), 0o700); err != nil {
		return fmt.Errorf("create icon directory: %w", err)
	}
	if err := os.WriteFile(iconPath, icoBytes, 0o644); err != nil {
		return fmt.Errorf("write Go-Share icon %s: %w", iconPath, err)
	}

	for _, key := range windowsContextMenuKeys {
		if err := runRegCommand("add", key, "/ve", "/t", "REG_SZ", "/d", "Send with Go-Share", "/f"); err != nil {
			return fmt.Errorf("register Windows Explorer menu key %s: %w", key, err)
		}
		if err := runRegCommand("add", key, "/v", "Icon", "/t", "REG_SZ", "/d", iconPath, "/f"); err != nil {
			return fmt.Errorf("set Explorer menu icon on %s: %w", key, err)
		}
		cmdKey := key + `\command`
		if err := runRegCommand("add", cmdKey, "/ve", "/t", "REG_SZ", "/d", cmdStr, "/f"); err != nil {
			return fmt.Errorf("register Explorer command on %s: %w", cmdKey, err)
		}
	}

	ui := termui.New(out)
	ui.Header("Context Menu", "Windows Explorer (HKCU · no admin required)")
	fmt.Fprintf(out, "  %s Installed Windows Explorer right-click context menu\n\n", ui.SignalBold("✓"))
	ui.KV([]termui.KVRow{
		{Key: "Label", Value: "Send with Go-Share (Files & Folders)", Bold: true},
		{Key: "Icon", Value: iconPath, Tone: termui.TokenZinc},
		{Key: "Command", Value: cmdStr},
	})
	fmt.Fprintln(out)
	ui.Hint("On Windows 11, click 'Show more options' (Shift+Right-Click) to see classic Explorer verbs.")
	return nil
}

func uninstallOSContextMenu(out io.Writer) error {
	removed := 0
	for _, key := range windowsContextMenuKeys {
		if err := runRegCommand("delete", key, "/f"); err == nil {
			removed++
		}
	}
	if exe, err := os.Executable(); err == nil {
		if iconPath, err := resolveWindowsIconPath(exe); err == nil {
			_ = os.Remove(iconPath)
		}
	}
	ui := termui.New(out)
	if removed == 0 {
		fmt.Fprintf(out, "  %s Go-Share Explorer context menu was not installed.\n", ui.BadgeMuted("NOT INSTALLED"))
		return nil
	}
	fmt.Fprintf(out, "  %s Removed Go-Share right-click context menu (%d registry key(s) deleted).\n", ui.SignalBold("✓"), removed)
	return nil
}

func statusOSContextMenu(out io.Writer) error {
	ui := termui.New(out)
	ui.Header("Context Menu", "Windows Explorer (HKCU)")
	fmt.Fprintln(out)

	cmdKey := windowsContextMenuKeys[0] + `\command`
	raw, err := exec.Command("reg.exe", "query", cmdKey, "/ve").CombinedOutput()
	if err != nil {
		ui.KV([]termui.KVRow{
			{Key: "Status", Value: ui.BadgeMuted("NOT INSTALLED"), TrustedStyled: true},
		})
		fmt.Fprintln(out)
		ui.Hint("run `go-share context-menu install` to add 'Send with Go-Share' to Explorer.")
		return nil
	}
	rows := []termui.KVRow{
		{Key: "Status", Value: ui.BadgeSignal("INSTALLED"), TrustedStyled: true},
		{Key: "Scope", Value: "HKCU Windows Explorer", Tone: termui.TokenZinc},
	}
	if iconRaw, iErr := exec.Command("reg.exe", "query", windowsContextMenuKeys[0], "/v", "Icon").CombinedOutput(); iErr == nil {
		for _, line := range strings.Split(string(iconRaw), "\n") {
			trimmed := strings.TrimSpace(line)
			if strings.Contains(trimmed, "REG_SZ") {
				rows = append(rows, termui.KVRow{Key: "Icon", Value: trimmed, Tone: termui.TokenZinc})
			}
		}
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "REG_SZ") {
			rows = append(rows, termui.KVRow{Key: "Command", Value: trimmed})
		}
	}
	ui.KV(rows)
	return nil
}

func runRegCommand(args ...string) error {
	cmd := exec.Command("reg.exe", args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
