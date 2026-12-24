//go:build windows

package termui

import (
	"os"
	"syscall"
	"unsafe"
)

const (
	isWindowsPlatform               = true
	enableVirtualTerminalProcessing = 0x0004
)

var (
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32DLL.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32DLL.NewProc("SetConsoleMode")
)

// enableWindowsVT enables ANSI/VT100 escape sequence processing on a Windows console handle.
// Returns true if VT processing is already enabled or was successfully enabled.
func enableWindowsVT(f *os.File) bool {
	if f == nil {
		return false
	}
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return false
	}
	if mode&enableVirtualTerminalProcessing != 0 {
		return true
	}
	r2, _, _ := procSetConsoleMode.Call(f.Fd(), uintptr(mode|enableVirtualTerminalProcessing))
	return r2 != 0
}
