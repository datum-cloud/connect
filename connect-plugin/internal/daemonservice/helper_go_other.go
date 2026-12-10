//go:build !linux && !darwin

package daemonservice

import (
	"context"
	"io"
	"runtime"
)

func goHelperPlatform() error { return errGoHelperUnsupported(runtime.GOOS) }

func installGoHelper(context.Context, io.Writer, goHelperRequest) error {
	return errGoHelperUnsupported(runtime.GOOS)
}

func installedGoHelper(uint32) string { return "" }

func uninstallGoHelper(context.Context, io.Writer, uint32, bool) (bool, string, error) {
	return false, "", nil
}
