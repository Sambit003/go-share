//go:build !unix && !windows

package cli

import "io"

// IsTerminal reports false on platforms without terminal echo control support.
func IsTerminal(io.Reader) bool {
	return false
}

func readPasswordPlatform(r io.Reader, _ io.Writer) (string, error) {
	return readLineRaw(r)
}
