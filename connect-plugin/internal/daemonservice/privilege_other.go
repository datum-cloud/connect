//go:build !darwin && !linux

package daemonservice

import "errors"

// requireSystemPrivileges refuses: administrator commands run on macOS and
// Linux only, where the daemon runs.
func requireSystemPrivileges() error {
	return errors.New("administrator commands are supported on macOS and Linux only")
}
