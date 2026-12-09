//go:build !unix

package daemon

import (
	"fmt"
	"os"
)

// lockFile creates the lock file. This platform has no advisory lock here,
// so two daemons are kept apart only by the API port.
func lockFile(path string) (*os.File, error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("daemon: open the state lock: %w", err)
	}
	return f, nil
}
