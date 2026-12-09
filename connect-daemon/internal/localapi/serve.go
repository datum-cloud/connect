package localapi

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strconv"
	"time"
)

// Listen binds the API's loopback port. Like the Rust daemon it binds
// 127.0.0.1 only, never a wildcard or IPv6 address.
func Listen(port uint16) (net.Listener, error) {
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(int(port))))
	if err != nil {
		return nil, fmt.Errorf("localapi: binding loopback API: %w", err)
	}
	return listener, nil
}

// Serve serves handler on listener until ctx ends, then stops accepting,
// gives requests in flight five seconds to finish and returns nil. It always
// closes listener.
//
// It refuses a listener that is not bound to a loopback TCP address: the
// bearer token is the API's only authentication and must not cross the
// network.
func Serve(ctx context.Context, listener net.Listener, handler http.Handler) error {
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok || !address.IP.IsLoopback() {
		listener.Close()
		return fmt.Errorf("localapi: refusing to serve on %s: the API listens on loopback TCP only", listener.Addr())
	}
	server := &http.Server{
		Handler: handler,
		// A join can take minutes, so responses have no deadline. Requests
		// are small and read quickly.
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		IdleTimeout:       time.Minute,
		MaxHeaderBytes:    16 << 10,
		// A request ends with the daemon: a join in progress is cancelled.
		BaseContext: func(net.Listener) context.Context { return ctx },
	}
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)
		<-ctx.Done()
		grace, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		defer cancel()
		if server.Shutdown(grace) != nil {
			server.Close()
		}
	}()
	err := server.Serve(listener)
	if errors.Is(err, http.ErrServerClosed) {
		<-stopped
		return nil
	}
	return fmt.Errorf("localapi: serving the API: %w", err)
}
