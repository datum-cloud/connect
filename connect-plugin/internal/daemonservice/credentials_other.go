//go:build !darwin && !linux

package daemonservice

import "errors"

// goCredentialsFile refuses: the Go daemon's service runs on macOS and
// Linux only.
func goCredentialsFile(string) (string, error) {
	return "", errors.New("the Go Connect daemon's service runs on macOS and Linux only")
}
