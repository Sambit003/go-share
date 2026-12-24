package main

import (
	"bytes"
	"encoding/binary"
	"image/png"
	"runtime"
	"strings"
	"testing"
)

func TestContextMenuValidationAndTemplates(t *testing.T) {
	// Rejects shell/command injection characters
	badInputs := []string{
		`C:\bin\go-share.exe" && calc.exe`,
		`/usr/bin/go-share; rm -rf /`,
		`node|whoami`,
		"node\nExec=evil",
		`$(evil)`,
		"`evil`",
	}
	for _, bad := range badInputs {
		if err := validateSafeShellArg(bad, "test"); err == nil {
			t.Fatalf("SECURITY FAILURE: unsafe argument %q was not rejected", bad)
		}
	}

	// Valid paths & URLs pass cleanly
	for _, ok := range []string{
		`C:\Users\alice\AppData\Local\go-share\bin\go-share.exe`,
		`/usr/local/bin/go-share`,
		`https://192.168.0.129:8443`,
		`laptop-office`,
	} {
		if err := validateSafeShellArg(ok, "test"); err != nil {
			t.Fatalf("expected valid argument %q to pass, got %v", ok, err)
		}
	}

	winCmd := buildWindowsContextMenuCommand(`C:\bin\go-share.exe`, "")
	if winCmd != `"C:\bin\go-share.exe" send --all "%1"` {
		t.Fatalf("unexpected Windows command: %q", winCmd)
	}
	winTargetCmd := buildWindowsContextMenuCommand(`C:\bin\go-share.exe`, "macbook")
	if winTargetCmd != `"C:\bin\go-share.exe" send --to "macbook" "%1"` {
		t.Fatalf("unexpected targeted Windows command: %q", winTargetCmd)
	}

	desktop := buildLinuxDesktopEntry("/usr/local/bin/go-share", "")
	if !strings.Contains(desktop, `Exec="/usr/local/bin/go-share" send --all %F`) ||
		!strings.Contains(desktop, "Send with Go-Share") ||
		!strings.Contains(desktop, "Icon=go-share") {
		t.Fatalf("unexpected Linux .desktop entry:\n%s", desktop)
	}

	dolphin := buildDolphinServiceMenu("/usr/local/bin/go-share", "office-pc")
	if !strings.Contains(dolphin, `Exec="/usr/local/bin/go-share" send --to "office-pc" %F`) ||
		!strings.Contains(dolphin, "Icon=go-share") {
		t.Fatalf("unexpected Dolphin service menu:\n%s", dolphin)
	}
}

func TestAppIconPNGAndMultiSizeICO(t *testing.T) {
	pngData, err := buildAppIconPNG(64)
	if err != nil {
		t.Fatalf("buildAppIconPNG: %v", err)
	}
	img, err := png.Decode(bytes.NewReader(pngData))
	if err != nil {
		t.Fatalf("png.Decode: %v", err)
	}
	if img.Bounds().Dx() != 64 || img.Bounds().Dy() != 64 {
		t.Fatalf("unexpected PNG dimensions: %v", img.Bounds())
	}

	icoData, err := buildAppIconICO()
	if err != nil {
		t.Fatalf("buildAppIconICO: %v", err)
	}
	if len(icoData) < 6+16*5 {
		t.Fatalf("ICO unexpectedly short: %d bytes", len(icoData))
	}
	reserved := binary.LittleEndian.Uint16(icoData[0:2])
	icoType := binary.LittleEndian.Uint16(icoData[2:4])
	count := binary.LittleEndian.Uint16(icoData[4:6])
	if reserved != 0 || icoType != 1 || count != 5 {
		t.Fatalf("invalid ICO header: reserved=%d type=%d count=%d", reserved, icoType, count)
	}
	// Verify every embedded frame is a valid PNG
	for i := 0; i < int(count); i++ {
		entry := icoData[6+i*16 : 6+(i+1)*16]
		size := binary.LittleEndian.Uint32(entry[8:12])
		offset := binary.LittleEndian.Uint32(entry[12:16])
		if int(offset+size) > len(icoData) {
			t.Fatalf("ICO frame %d out of bounds", i)
		}
		if _, err := png.Decode(bytes.NewReader(icoData[offset : offset+size])); err != nil {
			t.Fatalf("ICO frame %d is not valid PNG: %v", i, err)
		}
	}
}

func TestUnixContextMenuInstallStatusUninstallOutput(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("unix context-menu filesystem test")
	}
	t.Setenv("HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")

	var out, errOut bytes.Buffer
	if err := runContextMenu([]string{"status"}, &out, &errOut); err != nil {
		t.Fatalf("status before install: %v", err)
	}
	if !strings.Contains(out.String(), "NOT INSTALLED") || strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("unexpected pre-install status output:\n%q", out.String())
	}

	out.Reset()
	if err := runContextMenu([]string{"install", "--exe", "/usr/local/bin/go-share"}, &out, &errOut); err != nil {
		t.Fatalf("install: %v", err)
	}
	if strings.Contains(out.String(), "\x1b[") {
		t.Fatalf("non-TTY install emitted ANSI:\n%q", out.String())
	}

	out.Reset()
	if err := runContextMenu([]string{"status"}, &out, &errOut); err != nil {
		t.Fatalf("status after install: %v", err)
	}
	if !strings.Contains(out.String(), "INSTALLED") || strings.Contains(out.String(), "NOT INSTALLED") {
		t.Fatalf("unexpected post-install status output:\n%s", out.String())
	}

	out.Reset()
	if err := runContextMenu([]string{"uninstall"}, &out, &errOut); err != nil {
		t.Fatalf("uninstall: %v", err)
	}
	if !strings.Contains(out.String(), "Removed Go-Share context menu integration") {
		t.Fatalf("unexpected uninstall output:\n%s", out.String())
	}
}
