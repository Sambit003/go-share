//go:build darwin

package bootstrap

import (
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
)

const macOSSocketFilterFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func isLocalCATrustedByOS(_ *x509.Certificate, fp256 string) (bool, string) {
	out, err := exec.Command("security", "find-certificate", "-a", "-Z").CombinedOutput()
	if err != nil {
		return false, "keychain query failed"
	}
	if parseMacOSSecurityHashes(string(out), fp256) {
		return true, "macOS Keychain"
	}
	return false, "not found in macOS Keychain"
}

func checkPlatformFirewall(add func(name string, status DoctorStatus, msg string)) {
	exePath, err := os.Executable()
	if err != nil {
		add("macos_firewall", StatusWarn, "could not resolve go-share executable path for firewall check")
		return
	}
	if resolved, rErr := filepath.EvalSymlinks(exePath); rErr == nil {
		exePath = resolved
	}
	globalOut, globalErr := exec.Command(macOSSocketFilterFW, "--getglobalstate").CombinedOutput()
	if globalErr != nil {
		status, msg := evaluateSocketFilterFW(exePath, string(globalOut), "", globalErr, nil)
		add("macos_firewall", status, msg)
		return
	}
	appOut, appErr := exec.Command(macOSSocketFilterFW, "--getappblocked", exePath).CombinedOutput()
	status, msg := evaluateSocketFilterFW(exePath, string(globalOut), string(appOut), nil, appErr)
	add("macos_firewall", status, msg)
}
