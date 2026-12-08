//go:build windows

package main

import (
	"fmt"
	"io"
	"os/exec"
	"strings"
)

var windowsContextMenuKeys = []string{
	`HKCU\Software\Classes\*\shell\GoShareSend`,
	`HKCU\Software\Classes\Directory\shell\GoShareSend`,
}

func installOSContextMenu(opts contextMenuOptions, out io.Writer) error {
	cmdStr := buildWindowsContextMenuCommand(opts.ExePath, opts.Target)
	iconVal := fmt.Sprintf(`"%s",0`, opts.ExePath)

	for _, key := range windowsContextMenuKeys {
		if err := runRegCommand("add", key, "/ve", "/t", "REG_SZ", "/d", "Send with Go-Share", "/f"); err != nil {
			return fmt.Errorf("register Windows Explorer menu key %s: %w", key, err)
		}
		if err := runRegCommand("add", key, "/v", "Icon", "/t", "REG_SZ", "/d", iconVal, "/f"); err != nil {
			return fmt.Errorf("set Explorer menu icon on %s: %w", key, err)
		}
		cmdKey := key + `\command`
		if err := runRegCommand("add", cmdKey, "/ve", "/t", "REG_SZ", "/d", cmdStr, "/f"); err != nil {
			return fmt.Errorf("register Explorer command on %s: %w", cmdKey, err)
		}
	}

	fmt.Fprintln(out, "Installed Windows Explorer right-click context menu (HKCU — no admin required):")
	fmt.Fprintln(out, "  Label:   Send with Go-Share (Files & Folders)")
	fmt.Fprintf(out, "  Command: %s\n", cmdStr)
	fmt.Fprintln(out, "\nTip: On Windows 11, click 'Show more options' (Shift+Right-Click) to see classic Explorer verbs.")
	return nil
}

func uninstallOSContextMenu(out io.Writer) error {
	removed := 0
	for _, key := range windowsContextMenuKeys {
		if err := runRegCommand("delete", key, "/f"); err == nil {
			removed++
		}
	}
	if removed == 0 {
		fmt.Fprintln(out, "Go-Share Explorer context menu was not installed.")
		return nil
	}
	fmt.Fprintf(out, "Removed Go-Share right-click context menu (%d registry key(s) deleted).\n", removed)
	return nil
}

func statusOSContextMenu(out io.Writer) error {
	cmdKey := windowsContextMenuKeys[0] + `\command`
	raw, err := exec.Command("reg.exe", "query", cmdKey, "/ve").CombinedOutput()
	if err != nil {
		fmt.Fprintln(out, "Go-Share context menu: NOT INSTALLED")
		return nil
	}
	fmt.Fprintln(out, "Go-Share context menu: INSTALLED (HKCU Windows Explorer)")
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.Contains(trimmed, "REG_SZ") {
			fmt.Fprintf(out, "  %s\n", trimmed)
		}
	}
	return nil
}

func runRegCommand(args ...string) error {
	cmd := exec.Command("reg.exe", args...)
	if output, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(string(output)))
	}
	return nil
}
