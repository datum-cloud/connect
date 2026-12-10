//go:build !linux && !darwin

package helper

import "net"

// Listen is not implemented on this platform.
func Listen(path string, uid uint32) (net.Listener, error) {
	return nil, unsupportedOS("serving the helper socket")
}
