//go:build unix

package binding

import (
	"errors"
	"os"
	"syscall"
)

// helperMaxSize bounds the helper executable.
const helperMaxSize = 256 << 20

// validateHelper checks that the helper is safe for this user to run: a
// regular executable, not a symlink, owned by this user or root, that group
// and others cannot write. It refuses to run as root.
func validateHelper(path string) error {
	uid := os.Geteuid()
	if uid == 0 {
		return errors.New("binding: a daemon running as root cannot use a user's datumctl login session")
	}
	info, err := os.Lstat(path)
	if err != nil {
		return errors.New("binding: the datumctl helper executable is unavailable")
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	mode := info.Mode()
	if !ok || !mode.IsRegular() || mode.Perm()&0o111 == 0 || mode.Perm()&0o022 != 0 ||
		(int(stat.Uid) != uid && stat.Uid != 0) {
		return errors.New("binding: the datumctl helper must be a regular executable owned by this user or root, without group or other write access")
	}
	if info.Size() > helperMaxSize {
		return errors.New("binding: the datumctl helper exceeds the 256 MiB executable limit")
	}
	return nil
}
