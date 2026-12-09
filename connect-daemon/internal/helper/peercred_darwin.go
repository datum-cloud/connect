package helper

import (
	"fmt"
	"net"

	"golang.org/x/sys/unix"
)

// peerUID returns the user on the other end of a unix socket, as the kernel
// recorded it when the connection was made. The peer cannot forge it.
func peerUID(conn *net.UnixConn) (uint32, error) {
	raw, err := conn.SyscallConn()
	if err != nil {
		return 0, fmt.Errorf("helper: peer credentials: %w", err)
	}
	var cred *unix.Xucred
	var credErr error
	if err := raw.Control(func(fd uintptr) {
		cred, credErr = unix.GetsockoptXucred(int(fd), unix.SOL_LOCAL, unix.LOCAL_PEERCRED)
	}); err != nil {
		return 0, fmt.Errorf("helper: peer credentials: %w", err)
	}
	if credErr != nil {
		return 0, fmt.Errorf("helper: peer credentials: %w", credErr)
	}
	return cred.Uid, nil
}
