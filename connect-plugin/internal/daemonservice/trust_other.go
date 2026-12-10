//go:build !darwin && !linux

package daemonservice

import "fmt"

// validatePrivilegedExecutable refuses every path: root-owned paths are
// checked on macOS and Linux only, where the daemon runs.
func validatePrivilegedExecutable(path string) error {
	return fmt.Errorf("refuse %s: privileged paths can be checked on macOS and Linux only", path)
}
