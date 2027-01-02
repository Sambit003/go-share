//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"go-share/internal/termui"
)

func unixContextMenuPaths() (appDesktop, dolphinMenu, linuxIconSVG, linuxIconPNG, macScript, macIconPNG string, err error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", "", "", "", "", "", fmt.Errorf("resolve home directory: %w", err)
	}
	appDesktop = filepath.Join(home, ".local", "share", "applications", "go-share-send.desktop")
	dolphinMenu = filepath.Join(home, ".local", "share", "kio", "servicemenus", "go-share-send.desktop")
	linuxIconSVG = filepath.Join(home, ".local", "share", "icons", "hicolor", "scalable", "apps", "go-share.svg")
	linuxIconPNG = filepath.Join(home, ".local", "share", "icons", "hicolor", "256x256", "apps", "go-share.png")
	macScript = filepath.Join(home, ".config", "go-share", "send-context.sh")
	macIconPNG = filepath.Join(home, ".config", "go-share", "go-share.png")
	return appDesktop, dolphinMenu, linuxIconSVG, linuxIconPNG, macScript, macIconPNG, nil
}

func installOSContextMenu(opts contextMenuOptions, out io.Writer) error {
	appDesktop, dolphinMenu, linuxIconSVG, linuxIconPNG, macScript, macIconPNG, err := unixContextMenuPaths()
	if err != nil {
		return err
	}

	if runtime.GOOS == "darwin" {
		if err := os.MkdirAll(filepath.Dir(macScript), 0o700); err != nil {
			return err
		}
		flagPart := "--all"
		if strings.TrimSpace(opts.Target) != "" {
			flagPart = fmt.Sprintf(`--to "%s"`, strings.TrimSpace(opts.Target))
		}
		script := fmt.Sprintf("#!/bin/sh\nset -eu\nfor f in \"$@\"; do\n  [ -L \"$f\" ] && continue\n  [ -f \"$f\" ] || [ -d \"$f\" ] || continue\n  \"%s\" send %s -- \"$f\"\ndone\n", opts.ExePath, flagPart)
		if err := os.WriteFile(macScript, []byte(script), 0o700); err != nil {
			return fmt.Errorf("write macOS Quick Action helper script: %w", err)
		}
		if pngBytes, err := buildAppIconPNG(256); err == nil {
			_ = os.WriteFile(macIconPNG, pngBytes, 0o644)
		}
		ui := termui.New(out)
		ui.Header("Context Menu", "macOS Finder Quick Action")
		fmt.Fprintf(out, "  %s Installed macOS Go-Share Finder helper script\n\n", ui.SignalBold("✓"))
		ui.KV([]termui.KVRow{
			{Key: "Script", Value: macScript},
			{Key: "Icon", Value: macIconPNG, Tone: termui.TokenZinc},
		})
		fmt.Fprintln(out)
		ui.Hint("Open Automator -> Quick Action -> Workflow receives 'files or folders' in 'Finder' -> set Image to the PNG above -> Run Shell Script (Pass input: as arguments) -> invoke the script above.")
		return nil
	}

	// Install scalable SVG and 256x256 PNG hicolor app icons so GNOME/KDE/XFCE render the Go-Share brand mark.
	if err := os.MkdirAll(filepath.Dir(linuxIconSVG), 0o755); err == nil {
		_ = os.WriteFile(linuxIconSVG, []byte(appIconSVG), 0o644)
	}
	if pngBytes, err := buildAppIconPNG(256); err == nil {
		if err := os.MkdirAll(filepath.Dir(linuxIconPNG), 0o755); err == nil {
			_ = os.WriteFile(linuxIconPNG, pngBytes, 0o644)
		}
	}

	if err := os.MkdirAll(filepath.Dir(appDesktop), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(appDesktop, []byte(buildLinuxDesktopEntry(opts.ExePath, opts.Target)), 0o644); err != nil {
		return fmt.Errorf("write desktop entry %s: %w", appDesktop, err)
	}
	if err := os.MkdirAll(filepath.Dir(dolphinMenu), 0o755); err == nil {
		_ = os.WriteFile(dolphinMenu, []byte(buildDolphinServiceMenu(opts.ExePath, opts.Target)), 0o644)
	}

	ui := termui.New(out)
	ui.Header("Context Menu", "Linux File Manager Actions")
	fmt.Fprintf(out, "  %s Installed Linux right-click file manager actions\n\n", ui.SignalBold("✓"))
	ui.KV([]termui.KVRow{
		{Key: "Desktop Entry", Value: appDesktop},
		{Key: "KDE Dolphin", Value: dolphinMenu},
		{Key: "App Icon", Value: linuxIconSVG, Tone: termui.TokenZinc},
	})
	return nil
}

func uninstallOSContextMenu(out io.Writer) error {
	appDesktop, dolphinMenu, linuxIconSVG, linuxIconPNG, macScript, macIconPNG, err := unixContextMenuPaths()
	if err != nil {
		return err
	}
	removed := 0
	for _, p := range []string{appDesktop, dolphinMenu, linuxIconSVG, linuxIconPNG, macScript, macIconPNG} {
		if err := os.Remove(p); err == nil {
			removed++
		}
	}
	ui := termui.New(out)
	if removed == 0 {
		fmt.Fprintf(out, "  %s Go-Share context menu integration was not installed.\n", ui.BadgeMuted("NOT INSTALLED"))
		return nil
	}
	fmt.Fprintf(out, "  %s Removed Go-Share context menu integration (%d file(s) deleted).\n", ui.SignalBold("✓"), removed)
	return nil
}

func statusOSContextMenu(out io.Writer) error {
	appDesktop, dolphinMenu, linuxIconSVG, _, macScript, _, err := unixContextMenuPaths()
	if err != nil {
		return err
	}
	ui := termui.New(out)
	ui.Header("Context Menu", "")
	fmt.Fprintln(out)

	checkPath := appDesktop
	if runtime.GOOS == "darwin" {
		checkPath = macScript
	}
	if _, err := os.Stat(checkPath); err != nil {
		ui.KV([]termui.KVRow{
			{Key: "Status", Value: ui.BadgeMuted("NOT INSTALLED"), TrustedStyled: true},
		})
		fmt.Fprintln(out)
		ui.Hint("run `go-share context-menu install` to add 'Send with Go-Share' to your file manager.")
		return nil
	}
	rows := []termui.KVRow{
		{Key: "Status", Value: ui.BadgeSignal("INSTALLED"), TrustedStyled: true},
	}
	if runtime.GOOS == "darwin" {
		rows = append(rows, termui.KVRow{Key: "Script", Value: checkPath})
	} else {
		rows = append(rows, termui.KVRow{Key: "Desktop Entry", Value: checkPath})
		if _, err := os.Stat(dolphinMenu); err == nil {
			rows = append(rows, termui.KVRow{Key: "KDE Dolphin", Value: dolphinMenu})
		}
		if _, err := os.Stat(linuxIconSVG); err == nil {
			rows = append(rows, termui.KVRow{Key: "App Icon", Value: linuxIconSVG, Tone: termui.TokenZinc})
		}
	}
	ui.KV(rows)
	return nil
}
