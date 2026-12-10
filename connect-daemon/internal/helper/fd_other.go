//go:build !linux && !darwin

package helper

import (
	"net"
	"os"
)

func writeFrameFD(conn *net.UnixConn, v any, f *os.File) error {
	return unsupportedOS("passing a descriptor")
}

type fdReader struct{ conn *net.UnixConn }

func newFDReader(conn *net.UnixConn) *fdReader { return &fdReader{conn: conn} }

func (r *fdReader) Read(p []byte) (int, error) { return r.conn.Read(p) }

func (r *fdReader) take() []int { return nil }

func closeFDs(fds []int) {}
