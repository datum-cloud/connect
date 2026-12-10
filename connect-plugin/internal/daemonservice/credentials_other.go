//go:build !darwin && !linux

package daemonservice

import "errors"

// goCredentialsFile refuses: the Connect daemon's service runs on macOS
// and Linux only.
func goCredentialsFile(string) (string, error) {
	return "", errors.New("the Connect daemon's service runs on macOS and Linux only")
}
