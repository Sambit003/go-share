package main

import (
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
	if !strings.Contains(desktop, `Exec="/usr/local/bin/go-share" send --all %F`) || !strings.Contains(desktop, "Send with Go-Share") {
		t.Fatalf("unexpected Linux .desktop entry:\n%s", desktop)
	}

	dolphin := buildDolphinServiceMenu("/usr/local/bin/go-share", "office-pc")
	if !strings.Contains(dolphin, `Exec="/usr/local/bin/go-share" send --to "office-pc" %F`) {
		t.Fatalf("unexpected Dolphin service menu:\n%s", dolphin)
	}
}
