//go:build linux || darwin

package helper

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/unix"
)

// Listen binds the helper's socket and gives it to the approved user alone:
// mode 0600, owned by uid. The socket's directory must pass the same checks
// as the approval file's, so nobody but root can swap the socket.
//
// A lock file next to the socket is held for the listener's life. It lets a
// restarted helper tell its own stale socket from one a running helper
// serves, and remove only the first.
func Listen(path string, uid uint32) (net.Listener, error) { return listen(path, uid, trustedPath) }

func listen(path string, uid uint32, trust func(path string, directory bool) error) (net.Listener, error) {
	if err := trust(filepath.Dir(path), true); err != nil {
		return nil, err
	}
	lock, err := os.OpenFile(path+".lock", os.O_RDWR|os.O_CREATE|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("helper: open lock file: %w", err)
	}
	fail := func(err error) (net.Listener, error) {
		lock.Close()
		return nil, err
	}
	if info, err := lock.Stat(); err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 {
		return fail(fmt.Errorf("helper: lock file %s.lock must be a private regular file", path))
	}
	raw, err := lock.SyscallConn()
	if err != nil {
		return fail(fmt.Errorf("helper: lock: %w", err))
	}
	var lockErr error
	if err := raw.Control(func(fd uintptr) { lockErr = unix.Flock(int(fd), unix.LOCK_EX|unix.LOCK_NB) }); err != nil {
		return fail(fmt.Errorf("helper: lock: %w", err))
	}
	if lockErr != nil {
		return fail(fmt.Errorf("helper: another helper holds %s.lock: %w", path, lockErr))
	}

	switch info, err := os.Lstat(path); {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return fail(fmt.Errorf("helper: %w", err))
	case info.Mode()&os.ModeSocket == 0:
		return fail(fmt.Errorf("helper: %s exists and is not a socket; refusing to replace it", path))
	default:
		// The lock is ours, so no helper serves this socket unless it was
		// started without the lock. Dial to be sure before removing it.
		if conn, err := net.DialTimeout("unix", path, time.Second); err == nil {
			conn.Close()
			return fail(fmt.Errorf("helper: socket %s is already served", path))
		}
		if err := os.Remove(path); err != nil {
			return fail(fmt.Errorf("helper: remove stale socket: %w", err))
		}
	}

	l, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return fail(fmt.Errorf("helper: listen: %w", err))
	}
	// Until the chown, the socket is root's and only root can connect.
	err = os.Chmod(path, 0o600)
	if err == nil {
		err = os.Chown(path, int(uid), -1)
	}
	if err != nil {
		l.Close()
		return fail(fmt.Errorf("helper: give socket to user %d: %w", uid, err))
	}
	return &lockedListener{UnixListener: l, lock: lock}, nil
}

// lockedListener releases the lock file when the listener closes. Closing
// the listener also removes the socket.
type lockedListener struct {
	*net.UnixListener
	lock *os.File
}

func (l *lockedListener) Close() error {
	err := l.UnixListener.Close()
	l.lock.Close()
	return err
}
