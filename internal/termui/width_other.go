//go:build !unix && !windows

package termui

import "io"

func queryTerminalWidth(_ io.Writer) (int, bool) {
	return 0, false
}
