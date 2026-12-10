//go:build !linux && !darwin

package helper

import "net"

// peerUID is not implemented on this platform, so the helper and its client
// refuse every connection there.
func peerUID(conn *net.UnixConn) (uint32, error) {
	return 0, unsupportedOS("peer credentials")
}
