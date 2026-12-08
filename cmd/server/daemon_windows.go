//go:build windows

package main

import (
	"errors"
	"syscall"
	"unsafe"
)

const (
	winDetachedProcess   = 0x00000008
	winCreateNoWindow    = 0x08000000
	winProcessQueryLimit = 0x1000
	winStillActive       = 259
)

var (
	kernel32DLL        = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess    = kernel32DLL.NewProc("OpenProcess")
	procGetExitCode    = kernel32DLL.NewProc("GetExitCodeProcess")
	procCloseHandleWin = kernel32DLL.NewProc("CloseHandle")
)

func detachSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{
		CreationFlags: syscall.CREATE_NEW_PROCESS_GROUP | winDetachedProcess | winCreateNoWindow,
		HideWindow:    true,
	}
}

func processAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	h, _, _ := procOpenProcess.Call(uintptr(winProcessQueryLimit), 0, uintptr(pid))
	if h == 0 {
		return false
	}
	defer procCloseHandleWin.Call(h)

	var exitCode uint32
	r1, _, _ := procGetExitCode.Call(h, uintptr(unsafe.Pointer(&exitCode)))
	return r1 != 0 && exitCode == winStillActive
}

func signalGracefulOS(pid int) error {
	return errors.New("cross-process SIGTERM is unsupported on Windows; use loopback control shutdown or --force")
}
