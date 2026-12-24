//go:build !windows

package termui

import "os"

const isWindowsPlatform = false

func enableWindowsVT(_ *os.File) bool {
	return false
}
