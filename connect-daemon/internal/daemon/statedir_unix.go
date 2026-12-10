//go:build unix

package daemon

import (
	"fmt"
	"os"
	"syscall"
)

// stateUID is the user the daemon runs as. Tests replace it to see a
// directory of this user as another user's, which they cannot make
// without root.
var stateUID = os.Geteuid

// checkStateDir refuses a state directory the daemon's user does not own,
// or that group or others may write: someone else could then replace the
// state file, the Connector key or a rotated token in it.
func checkStateDir(dir string) error {
	info, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("daemon: inspect %s: %w", dir, err)
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case !ok || !info.IsDir():
		return fmt.Errorf("daemon: %s is not a directory", dir)
	case int(st.Uid) != stateUID():
		return fmt.Errorf("daemon: %s is owned by uid %d, not by the user the daemon runs as (uid %d); the daemon keeps its state only in a directory of its own user", dir, st.Uid, stateUID())
	case info.Mode().Perm()&0o022 != 0:
		return fmt.Errorf("daemon: group or others may write %s (mode %04o); the daemon refuses it. Check nothing in it was changed, then run chmod 700 on it", dir, info.Mode().Perm())
	}
	return nil
}
