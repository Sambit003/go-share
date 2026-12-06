package buildinfo

import (
	"fmt"
	"runtime"
)

// Build metadata injected at link time via -ldflags.
var (
	Version = "dev"
	Commit  = "none"
	Date    = "unknown"
)

// String returns a formatted human-readable version banner.
func String() string {
	return fmt.Sprintf("go-share %s (commit=%s, built=%s, %s %s/%s)",
		Version, Commit, Date, runtime.Version(), runtime.GOOS, runtime.GOARCH)
}
