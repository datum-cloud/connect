package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"time"

	"go.datum.net/connect-go"
)

// requestTimeout bounds one request and its reply.
const requestTimeout = 30 * time.Second

// Client is the daemon's side of the helper. The zero value with Socket set
// is ready to use.
type Client struct {
	// Socket is the helper's unix socket; see SocketPath.
	Socket string

	// helperUID is the user the helper must run as. Zero is root, the only
	// value outside tests: a socket served by anyone else is not the
	// helper.
	helperUID uint32
	// device wraps the passed descriptor. Nil means wrapDevice; tests
	// replace it. It owns the descriptor whether or not it fails.
	device func(fd, mtu int) (connect.Device, error)
	// anyOS lets OpenSite run off Linux, for tests with a fake device.
	anyOS bool
}

// ErrUnreachable is what a request returns when nothing serves the
// helper's socket: the helper is not installed or not running.
var ErrUnreachable = errors.New("helper: cannot reach the network helper")

// dial connects to the helper and checks who serves the socket.
func (c *Client) dial(ctx context.Context) (*net.UnixConn, error) {
	if c.Socket == "" {
		return nil, errors.New("helper: no socket path")
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", c.Socket)
	if err != nil {
		return nil, fmt.Errorf("%w at %s: %w", ErrUnreachable, c.Socket, err)
	}
	uc := conn.(*net.UnixConn)
	uid, err := peerUID(uc)
	if err != nil {
		uc.Close()
		return nil, err
	}
	if uid != c.helperUID {
		uc.Close()
		return nil, fmt.Errorf("helper: the socket at %s is served by user %d, not the network helper", c.Socket, uid)
	}
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(requestTimeout)
	}
	uc.SetDeadline(deadline)
	return uc, nil
}

// exchange sends one request and reads its reply, with any descriptors that
// came with it.
func exchange(conn *net.UnixConn, req Request) (Response, []int, error) {
	req.Version = Version
	if err := writeFrame(conn, req); err != nil {
		return Response{}, nil, err
	}
	r := newFDReader(conn)
	var resp Response
	err := readFrame(r, &resp)
	fds := r.take()
	if err == nil {
		err = resp.err()
	}
	if err != nil {
		closeFDs(fds)
		return Response{}, nil, err
	}
	return resp, fds, nil
}

// err is the failure a response reports, if any.
func (r Response) err() error {
	if r.Error != nil {
		return r.Error
	}
	if r.Version != Version {
		return fmt.Errorf("helper: the network helper speaks protocol version %d, not %d: %w", r.Version, Version, ErrVersion)
	}
	return nil
}

// Inspect returns the approvals the helper holds and its open sessions. It
// changes nothing.
func (c *Client) Inspect(ctx context.Context) (Status, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return Status{}, err
	}
	defer conn.Close()
	resp, fds, err := exchange(conn, Request{Op: OpInspect})
	if err != nil {
		return Status{}, err
	}
	closeFDs(fds)
	if resp.Status == nil {
		return Status{}, errors.New("helper: the network helper sent no status")
	}
	return *resp.Status, nil
}

// Open starts a session for an approved network, named by its interface.
// The helper creates the TUN interface and passes its descriptor back. The
// error wraps ErrNotApproved when no approval names the interface and
// ErrBusy when another session holds it.
//
// The session lasts until Close. If this process dies first, the helper
// sees the connection end and removes the interface all the same.
func (c *Client) Open(ctx context.Context, network string) (*Session, error) {
	return c.OpenNetwork(ctx, network, nil)
}

// OpenNetwork is Open with the network the daemon means to attach: its
// narrowest approval, which the administrator's policy may grant when no
// exact approval covers it. The policy never grants site routing, and
// grants private DNS only for the domains it lists; Warning after Apply
// says when DNS was left out. want must name the interface network, or be
// nil, which is Open.
func (c *Client) OpenNetwork(ctx context.Context, network string, want *Approval) (*Session, error) {
	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}
	req := Request{Op: OpOpen, Interface: network}
	if want != nil {
		w := *want
		req.Approval = &w
	}
	resp, fds, err := exchange(conn, req)
	if err != nil {
		conn.Close()
		return nil, err
	}
	if resp.Session == nil || resp.Session.Interface != network || len(fds) != 1 {
		closeFDs(fds)
		conn.Close()
		return nil, errors.New("helper: the network helper did not pass the interface it was asked for")
	}
	wrap := c.device
	if wrap == nil {
		wrap = wrapDevice
	}
	dev, err := wrap(fds[0], resp.Session.MTU)
	if err != nil {
		conn.Close()
		return nil, err
	}
	conn.SetDeadline(time.Time{})
	s := &Session{
		conn:    conn,
		dev:     dev,
		name:    resp.Session.Interface,
		mtu:     resp.Session.MTU,
		wrap:    wrap,
		anyOS:   c.anyOS,
		replies: make(chan reply),
		closing: make(chan struct{}),
		done:    make(chan struct{}),
	}
	go s.read()
	return s, nil
}

// Session is one open network: a TUN device in this process and the
// helper's hold on its interface. Its Apply and Clear make it the host the
// tunnel supervisor configures.
type Session struct {
	conn  *net.UnixConn
	dev   connect.Device
	name  string
	mtu   int
	wrap  func(fd, mtu int) (connect.Device, error)
	anyOS bool

	// mu serializes requests, so each reply answers the request before it.
	// site is the site interface's device once OpenSite succeeds; mu guards
	// it.
	mu      sync.Mutex
	site    connect.Device
	replies chan reply
	closing chan struct{} // closed by hangUp
	done    chan struct{} // closed when read returns
	err     error         // why read stopped; set before done closes

	// warning is what the helper said beside the last successful Apply.
	warnMu  sync.Mutex
	warning string

	hangUpOnce sync.Once
	closeOnce  sync.Once
	closeErr   error
}

// Device is the TUN device to run the tunnel on. Close closes it.
func (s *Session) Device() connect.Device { return s.dev }

// Name is the interface's name.
func (s *Session) Name() string { return s.name }

// MTU is the largest MTU the approval allows the interface.
func (s *Session) MTU() int { return s.mtu }

// Done is closed when the helper's connection ends, whether through Close
// or because the helper stopped. After that the interface is gone or going,
// and the tunnel should stop.
func (s *Session) Done() <-chan struct{} { return s.done }

// Apply asks the helper to give the interface the network's address, routes
// and MTU, and to set up the private DNS the approval allows. The error
// wraps ErrRefused when the network is outside the approval. A network that
// is applied without its DNS is a success; Warning then says why.
func (s *Session) Apply(nw connect.Network) error {
	warning, err := s.request(Request{Op: OpApply, Network: wireNetwork(nw)})
	s.warnMu.Lock()
	s.warning = warning
	s.warnMu.Unlock()
	return err
}

// Warning is what the helper reported beside the last Apply that succeeded:
// why the approved private DNS is not set up, with what to configure by
// hand. It is empty when there was nothing to report, and after Clear.
func (s *Session) Warning() string {
	s.warnMu.Lock()
	defer s.warnMu.Unlock()
	return s.warning
}

// Clear asks the helper to remove the network last applied. The helper
// clears what it recorded and ignores the argument, which is there to fit
// the tunnel supervisor's host.
func (s *Session) Clear(connect.Network) error {
	_, err := s.request(Request{Op: OpClear})
	s.warnMu.Lock()
	s.warning = ""
	s.warnMu.Unlock()
	return err
}

// OpenSite asks the helper to open the session's site router interface,
// carrying the given networks of this site and of the other sites, which
// must lie inside the administrator's approval. The helper creates the IPv4
// TUN interface with its routes, forwarding settings and packet filter, and
// passes its descriptor back. The interface lasts as long as the session.
// The error wraps ErrNotApproved when the approval has no site routing and
// ErrRefused when it does not cover the networks. Site routing needs Linux;
// elsewhere the error wraps errors.ErrUnsupported.
func (s *Session) OpenSite(local, remote []netip.Prefix) (connect.Device, error) {
	if runtime.GOOS != "linux" && !s.anyOS {
		return nil, unsupportedOS("site routing")
	}
	resp, fds, err := s.exchange(Request{Op: OpOpenSite, Site: &SiteRequest{Local: slices.Clone(local), Remote: slices.Clone(remote)}})
	if err != nil {
		return nil, err
	}
	if resp.Site == nil || len(fds) != 1 {
		closeFDs(fds)
		return nil, errors.New("helper: the network helper did not pass the site interface")
	}
	dev, err := s.wrap(fds[0], resp.Site.MTU)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	s.site = dev
	s.mu.Unlock()
	return dev, nil
}

// Close ends the session. The helper clears the network and deletes the
// interface and any site interface, and the devices are closed.
func (s *Session) Close() error {
	s.closeOnce.Do(func() {
		s.hangUp()
		<-s.done
		s.closeErr = s.dev.Close()
		s.mu.Lock()
		site := s.site
		s.mu.Unlock()
		if site != nil {
			s.closeErr = errors.Join(s.closeErr, site.Close())
		}
	})
	return s.closeErr
}

// hangUp closes the connection, which is what tells the helper to remove
// the interface, and stops read.
func (s *Session) hangUp() {
	s.hangUpOnce.Do(func() {
		close(s.closing)
		s.conn.Close()
	})
}

// reply is one response with the descriptors that came with it.
type reply struct {
	resp Response
	fds  []int
}

// read delivers the helper's replies until the connection ends.
func (s *Session) read() {
	defer close(s.done)
	r := newFDReader(s.conn)
	for {
		var resp Response
		err := readFrame(r, &resp)
		fds := r.take()
		if err != nil {
			closeFDs(fds)
			s.err = err
			return
		}
		select {
		case s.replies <- reply{resp: resp, fds: fds}:
		case <-s.closing:
			closeFDs(fds)
			s.err = net.ErrClosed
			return
		}
	}
}

// request sends one request and returns the warning and the error of its
// reply. A descriptor that came with the reply is closed.
func (s *Session) request(req Request) (string, error) {
	resp, fds, err := s.exchange(req)
	closeFDs(fds)
	return resp.Warning, err
}

// exchange sends one request and returns its reply with the descriptors that
// came with it, which the caller must close. On an error there are none.
func (s *Session) exchange(req Request) (Response, []int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	req.Version = Version
	s.conn.SetWriteDeadline(time.Now().Add(requestTimeout))
	if err := writeFrame(s.conn, req); err != nil {
		s.hangUp()
		return Response{}, nil, err
	}
	timeout := time.NewTimer(requestTimeout)
	defer timeout.Stop()
	select {
	case r := <-s.replies:
		if err := r.resp.err(); err != nil {
			closeFDs(r.fds)
			return Response{}, nil, err
		}
		return r.resp, r.fds, nil
	case <-s.done:
		return Response{}, nil, fmt.Errorf("helper: the network helper closed the session: %w", s.err)
	case <-timeout.C:
		// The reply may still come, and would answer the wrong request.
		s.hangUp()
		return Response{}, nil, errors.New("helper: the network helper did not answer")
	}
}
