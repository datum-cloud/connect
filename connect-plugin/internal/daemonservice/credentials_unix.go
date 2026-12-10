//go:build darwin || linux

package daemonservice

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// goCredentialsFile checks a credentials file for the Go daemon's service
// and returns the path the service definition carries. The daemon reads
// the file itself, as the user the service runs as, and applies the same
// rules on every read: an absolute path to a regular file, not a symbolic
// link, owned by that user, with no permission for group or others. The
// plugin checks them first so the install fails now rather than at the
// daemon's first up. It reads nothing from the file.
func goCredentialsFile(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("--credentials-file must be an absolute path so the service can find it")
	}
	path = filepath.Clean(path)
	info, err := os.Lstat(path)
	if err != nil {
		return "", fmt.Errorf("credentials file: %w", err)
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case info.Mode()&os.ModeSymlink != 0:
		return "", fmt.Errorf("credentials file %s is a symbolic link; name the file itself", path)
	case !ok || !info.Mode().IsRegular():
		return "", fmt.Errorf("credentials file %s must be a regular file", path)
	case int(stat.Uid) != os.Geteuid():
		return "", fmt.Errorf("credentials file %s must be owned by you, the user the daemon runs as", path)
	case info.Mode().Perm()&0o077 != 0:
		return "", fmt.Errorf("credentials file %s must be readable by you alone; run chmod 600 %s", path, path)
	}
	return path, nil
}
