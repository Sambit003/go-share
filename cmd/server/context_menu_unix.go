//go:build !windows

package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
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
		script := fmt.Sprintf("#!/bin/sh\nset -eu\nfor f in \"$@\"; do\n  \"%s\" send %s \"$f\"\ndone\n", opts.ExePath, flagPart)
		if err := os.WriteFile(macScript, []byte(script), 0o700); err != nil {
			return fmt.Errorf("write macOS Quick Action helper script: %w", err)
		}
		if pngBytes, err := buildAppIconPNG(256); err == nil {
			_ = os.WriteFile(macIconPNG, pngBytes, 0o644)
		}
		fmt.Fprintln(out, "Installed macOS Go-Share Finder helper script:")
		fmt.Fprintf(out, "  Script: %s\n", macScript)
		fmt.Fprintf(out, "  Icon:   %s\n", macIconPNG)
		fmt.Fprintln(out, "  Quick Action setup: Open Automator -> Quick Action -> Workflow receives 'files or folders' in 'Finder' -> set Image to the PNG above -> Run Shell Script (Pass input: as arguments) -> invoke the script above.")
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

	fmt.Fprintln(out, "Installed Linux right-click file manager actions:")
	fmt.Fprintf(out, "  Desktop Entry: %s\n", appDesktop)
	fmt.Fprintf(out, "  KDE Dolphin:   %s\n", dolphinMenu)
	fmt.Fprintf(out, "  App Icon:      %s\n", linuxIconSVG)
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
	if removed == 0 {
		fmt.Fprintln(out, "Go-Share context menu integration was not installed.")
		return nil
	}
	fmt.Fprintf(out, "Removed Go-Share context menu integration (%d file(s) deleted).\n", removed)
	return nil
}

func statusOSContextMenu(out io.Writer) error {
	appDesktop, dolphinMenu, linuxIconSVG, _, macScript, _, err := unixContextMenuPaths()
	if err != nil {
		return err
	}
	checkPath := appDesktop
	if runtime.GOOS == "darwin" {
		checkPath = macScript
	}
	if _, err := os.Stat(checkPath); err != nil {
		fmt.Fprintln(out, "Go-Share context menu: NOT INSTALLED")
		return nil
	}
	fmt.Fprintf(out, "Go-Share context menu: INSTALLED (%s)\n", checkPath)
	if runtime.GOOS != "darwin" {
		if _, err := os.Stat(dolphinMenu); err == nil {
			fmt.Fprintf(out, "  KDE Dolphin: %s\n", dolphinMenu)
		}
		if _, err := os.Stat(linuxIconSVG); err == nil {
			fmt.Fprintf(out, "  App Icon:    %s\n", linuxIconSVG)
		}
	}
	return nil
}
