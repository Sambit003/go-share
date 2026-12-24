//go:build darwin

package bootstrap

import (
	"crypto/x509"
	"os"
	"os/exec"
	"path/filepath"
)

const macOSSocketFilterFW = "/usr/libexec/ApplicationFirewall/socketfilterfw"

func isLocalCATrustedByOS(caPath string, _ *x509.Certificate, _ string) (bool, string, string) {
	trusted, detail := verifyMacOSCATrust(caPath, func(args ...string) ([]byte, error) {
		return exec.Command("security", args...).CombinedOutput()
	})
	return trusted, detail, ""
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
