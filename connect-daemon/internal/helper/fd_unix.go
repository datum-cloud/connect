//go:build linux || darwin

package helper

import (
	"errors"
	"fmt"
	"io"
	"net"
	"os"

	"golang.org/x/sys/unix"
)

// writeFrameFD writes v as one frame and passes f's descriptor with it as
// SCM_RIGHTS ancillary data. The receiver gets its own descriptor for the
// same open file; f stays open here.
func writeFrameFD(conn *net.UnixConn, v any, f *os.File) error {
	frame, err := encodeFrame(v)
	if err != nil {
		return err
	}
	raw, err := f.SyscallConn()
	if err != nil {
		return fmt.Errorf("helper: pass descriptor: %w", err)
	}
	var n int
	var werr error
	if err := raw.Control(func(fd uintptr) {
		n, _, werr = conn.WriteMsgUnix(frame, unix.UnixRights(int(fd)), nil)
	}); err != nil {
		return fmt.Errorf("helper: pass descriptor: %w", err)
	}
	if werr != nil {
		return fmt.Errorf("helper: pass descriptor: %w", werr)
	}
	if n < len(frame) {
		if _, err := conn.Write(frame[n:]); err != nil {
			return fmt.Errorf("helper: write message: %w", err)
		}
	}
	return nil
}

// fdReader reads a unix socket and collects the descriptors that arrive
// with the data. One goroutine uses it at a time.
type fdReader struct {
	conn *net.UnixConn
	fds  []int
	err  error
}

func newFDReader(conn *net.UnixConn) *fdReader { return &fdReader{conn: conn} }

func (r *fdReader) Read(p []byte) (int, error) {
	if r.err != nil {
		return 0, r.err
	}
	oob := make([]byte, unix.CmsgSpace(4*4))
	n, oobn, flags, _, err := r.conn.ReadMsgUnix(p, oob)
	if oobn > 0 {
		if msgs, perr := unix.ParseSocketControlMessage(oob[:oobn]); perr == nil {
			for i := range msgs {
				if fds, ferr := unix.ParseUnixRights(&msgs[i]); ferr == nil {
					for _, fd := range fds {
						unix.CloseOnExec(fd)
					}
					r.fds = append(r.fds, fds...)
				}
			}
		}
	}
	if flags&unix.MSG_CTRUNC != 0 {
		r.err = errors.New("helper: more descriptors arrived than expected")
		return 0, r.err
	}
	if err == nil && n == 0 && len(p) > 0 {
		return 0, io.EOF
	}
	return n, err
}

// take returns the descriptors collected so far. The caller owns them.
func (r *fdReader) take() []int {
	fds := r.fds
	r.fds = nil
	return fds
}

func closeFDs(fds []int) {
	for _, fd := range fds {
		unix.Close(fd)
	}
}
