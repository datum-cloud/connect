//go:build darwin

package daemonservice

import (
	"context"
	"io"
)

// The Go helper's macOS setup, a launchd daemon per user, is not written
// yet. These three are where it goes.

func goHelperPlatform() error { return errGoHelperUnsupported("macOS") }

func installGoHelper(context.Context, io.Writer, goHelperRequest) error {
	return errGoHelperUnsupported("macOS")
}

func installedGoHelper(uint32) string { return "" }
