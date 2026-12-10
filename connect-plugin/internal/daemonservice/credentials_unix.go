//go:build darwin || linux

package daemonservice

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"unicode"
	"unicode/utf8"
)

// goCredentialsFile checks a credentials file for the Go daemon's service
// and returns the path the service definition carries. The daemon reads
// the file itself, as the user the service runs as, and applies the same
// rules on every read: an absolute path to a regular file, not a symbolic
// link, owned by that user, with no permission for group or others. The
// plugin checks them first so the install fails now rather than at the
// daemon's first up. It reads nothing from the file.
//
// The path is also refused when the service definition would not carry it
// as it is: systemd expands % specifiers and $ variables and reads
// backslash escapes and quotes inside a quoted ExecStart argument, and a
// control character such as a newline would end the line and start a new
// directive. launchd is held to the same rule, so a path works on both.
func goCredentialsFile(path string) (string, error) {
	if !filepath.IsAbs(path) {
		return "", fmt.Errorf("--credentials-file must be an absolute path so the service can find it")
	}
	path = filepath.Clean(path)
	if err := servicePathCharacters(path); err != nil {
		return "", err
	}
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

// servicePathCharacters refuses a path the service definition would change:
// one with %, $, a backslash, a double quote, a control character, or that
// is not UTF-8. The error names the character.
func servicePathCharacters(path string) error {
	if !utf8.ValidString(path) {
		return fmt.Errorf("the credentials file path %q is not valid UTF-8; move the file to a path the service definition can carry", path)
	}
	for _, r := range path {
		switch {
		case r == '%' || r == '$' || r == '\\' || r == '"':
			return fmt.Errorf("the credentials file path %q contains %q, which systemd would interpret in the service definition; move or rename the file", path, r)
		case unicode.IsControl(r):
			return fmt.Errorf("the credentials file path %q contains the control character %q, which the service definition cannot carry; move or rename the file", path, r)
		}
	}
	return nil
}
