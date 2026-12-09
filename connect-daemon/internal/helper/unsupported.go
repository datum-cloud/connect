package helper

import (
	"errors"
	"fmt"
	"runtime"
)

// unsupportedOS is the error for a call this platform has no code for.
func unsupportedOS(what string) error {
	return fmt.Errorf("helper: %s on %s: %w", what, runtime.GOOS, errors.ErrUnsupported)
}
