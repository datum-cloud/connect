package helper

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"

	"go.datum.net/connect-daemon/internal/hostdns"
)

// ErrInterfaceInUse is the error of a Backend that found the interface name
// held by something it did not create: another user's helper or another
// program.
var ErrInterfaceInUse = errors.New("the interface is in use")

// Backend is the kernel side of the helper: the calls that need root. The
// server decides what is allowed and the backend only carries it out, so a
// test can serve with a fake.
type Backend interface {
	// Create makes a new TUN interface with the given name and MTU. It
	// never adopts an interface that already exists.
	Create(name string, mtu int) (Interface, error)
	// Remove deletes a TUN interface an earlier process of this helper
	// left behind. It succeeds when there is none. It never deletes an
	// interface this helper did not create: for one of those its error
	// matches ErrInterfaceInUse.
	Remove(name string) error
	// Leftovers returns the attachment interfaces that a helper of this
	// state directory created and that still exist. It finds them by a
	// mark the backend puts on each interface it creates, never by name
	// alone, so it never returns another user's interface or another
	// program's. A backend that cleans up without names returns none.
	Leftovers() ([]string, error)
	// Apply configures the interface with a network inside policy.
	Apply(name string, nw connect.Network, policy netconfig.RoutePolicy) error
	// Clear removes what Apply installed for the network.
	Clear(name string, nw connect.Network) error
	// ApplyDNS sends the host's queries for the domains to the resolver
	// over the interface and leaves all other DNS alone. Its error matches
	// hostdns.ErrUnsupported when the host has no resolver it can
	// configure.
	ApplyDNS(ctx context.Context, name string, dns DNS) error
	// ClearDNS removes what ApplyDNS set on the interface. It succeeds when
	// there is nothing to remove.
	ClearDNS(ctx context.Context, name string) error
	// Nftables loads ruleset, nftables text the server generated, in one
	// transaction as nft -f does: all of it takes effect or none of it
	// does. Its error names what is missing when the host has no nft or
	// its kernel no nftables.
	Nftables(ruleset string) error
	// ConfigureSite assigns the addresses to the site interface name,
	// brings it up and installs the routes through it.
	ConfigureSite(name string, addresses, routes []netip.Prefix) error
	// RouteInterfaces returns the names of the interfaces the main routing
	// table routes the networks through.
	RouteInterfaces(networks []netip.Prefix) ([]string, error)
	// ReadSysctl returns a setting below /proc/sys/net, named by its path
	// there such as "ipv4/conf/eth0/forwarding", without the newline.
	ReadSysctl(path string) (string, error)
	// WriteSysctl sets a setting below /proc/sys/net.
	WriteSysctl(path, value string) error
	// SaveRecord keeps data under name in the helper's root-owned state
	// directory, replacing what was there, so that a helper started after a
	// crash can undo what the one before changed. LoadRecord returns it,
	// with an error matching fs.ErrNotExist when there is none, and
	// DeleteRecord removes it and succeeds when there is none.
	SaveRecord(name string, data []byte) error
	LoadRecord(name string) ([]byte, error)
	DeleteRecord(name string) error
}

// Interface is a TUN interface the helper created.
type Interface interface {
	// Name is the interface's name in the kernel.
	Name() string
	// File is the interface's open TUN descriptor, the one passed to the
	// daemon. The server does not close it.
	File() *os.File
	// Close deletes the interface, whoever else still holds a descriptor
	// for it.
	Close() error
}

const (
	// maxConnections bounds the connections served at once.
	maxConnections = 32
	// idleTimeout is how long a connection with no session may wait
	// between requests, and how long any reply may take to write.
	idleTimeout = 10 * time.Second
)

// Server is the root side of the helper.
type Server struct {
	// UID is the one local user the server answers. It must match the
	// approval file's allowed_uid.
	UID uint32
	// Approvals reads the approval file. The server calls it for every
	// request that depends on an approval, so a change an administrator
	// makes takes effect without a restart.
	Approvals func() (Config, error)
	// Backend carries out the changes.
	Backend Backend
	// Logger receives the server's logs. Nil means slog.Default.
	Logger *slog.Logger

	// peerUID identifies a connection's user. Nil means the kernel's peer
	// credentials; tests replace it.
	peerUID func(*net.UnixConn) (uint32, error)

	mu     sync.Mutex
	active map[string]*session
	conns  map[*net.UnixConn]struct{}

	// recordMu serializes writes of the policy interface record; see
	// policyRecordName. granted is the set the record holds, and mu guards
	// it.
	recordMu sync.Mutex
	granted  map[string]bool
}

// session is one open network. applied, dns, admitting and site are
// guarded by Server.mu.
type session struct {
	approval Approval
	// request is the network the daemon asked for at open, or nil, and
	// byPolicy is whether the administrator's policy granted the session
	// rather than an exact approval. withheld is why the policy left the
	// request's private DNS out, or empty.
	request  *Approval
	byPolicy bool
	withheld string
	iface    Interface
	applied  *connect.Network
	// dns is set while the host's resolver may hold settings for the
	// interface: from before ApplyDNS is called until ClearDNS succeeds.
	dns bool
	// dnsConfirmed is set only once the backend has applied per-link DNS
	// for the interface, and drops as soon as that DNS is being changed or
	// removed. A network may share the resolver only with sessions that
	// have it, which dns, set before the backend is asked, cannot tell.
	dnsConfirmed bool
	// resolverRoute is the resolver's host route the backend installed for
	// the session, or invalid. It is set from before the backend is asked
	// until the backend has removed it.
	resolverRoute netip.Prefix
	// admitting is set while the interface's filter admits a network's
	// packets rather than dropping everything.
	admitting bool
	// site is the session's site router interface, or nil.
	site *siteSession
}

// Serve answers connections on l until ctx ends, then closes every
// connection and waits for each session's network to be cleared and its
// interface deleted. It returns nil when ctx ended it.
func (s *Server) Serve(ctx context.Context, l net.Listener) error {
	if s.UID == 0 || s.UID == math.MaxUint32 {
		return errors.New("helper: the server needs a user other than root to serve")
	}
	if s.Approvals == nil || s.Backend == nil {
		return errors.New("helper: the server needs approvals and a backend")
	}
	cfg, err := s.approvals()
	if err != nil {
		return err
	}
	// An interface in an approved name with no session behind it is left
	// over from a helper that died. Its routes are still installed, and its
	// packet filter stays until the interface is gone.
	for _, a := range cfg.Networks {
		if a.Site != nil {
			s.removeLeftoverSite(a.Site.Interface)
		}
		s.removeLeftover(a.Interface)
	}
	// The interfaces a policy granted are named in a record rather than in
	// the approvals. Removing them all empties it.
	leftover, recorded, readable := s.loadPolicyRecord()
	for _, name := range leftover {
		s.removeLeftover(name)
	}
	// Then every interface the backend marked as this helper's: a record
	// that could not be read, or that an earlier build did not keep, names
	// nothing, and no session of this process is open yet. When the record
	// is unreadable this sweep is all there is, so the helper serves only
	// once it worked.
	if err := s.removeMarked(leftover); err != nil {
		if !readable {
			return fmt.Errorf("helper: the policy interface record cannot be read and the interfaces it may name could not be removed; refusing to serve: %w", err)
		}
		s.log().Warn("remove leftover interfaces", "err", err)
	}

	s.mu.Lock()
	s.active = make(map[string]*session)
	s.conns = make(map[*net.UnixConn]struct{})
	s.granted = make(map[string]bool)
	s.mu.Unlock()
	// An unreadable record is kept for the administrator to look at; the
	// next policy session replaces it.
	if recorded && readable {
		if err := s.Backend.DeleteRecord(policyRecordName); err != nil {
			s.log().Warn("delete policy interface record", "err", err)
		}
	}

	var wg sync.WaitGroup
	stopped := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
		case <-stopped:
		}
		l.Close()
		s.mu.Lock()
		for conn := range s.conns {
			conn.Close()
		}
		s.mu.Unlock()
	}()
	defer func() {
		close(stopped)
		wg.Wait()
	}()

	s.log().Info("helper ready", "uid", s.UID, "networks", len(cfg.Networks))
	for {
		c, err := l.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("helper: accept: %w", err)
		}
		conn, ok := c.(*net.UnixConn)
		if !ok {
			c.Close()
			return errors.New("helper: the listener must be a unix socket")
		}
		s.mu.Lock()
		full := len(s.conns) >= maxConnections || ctx.Err() != nil
		if !full {
			s.conns[conn] = struct{}{}
		}
		s.mu.Unlock()
		if full {
			s.log().Warn("connection refused: too many connections")
			conn.Close()
			continue
		}
		wg.Go(func() {
			s.handle(conn)
			s.mu.Lock()
			delete(s.conns, conn)
			s.mu.Unlock()
		})
	}
}

// removeLeftover deletes an interface a helper that died left behind, then
// its packet filter.
//
// An interface of that name that this helper did not create is another
// user's and stays. The filter removed then is still this helper's own: the
// backend keeps each helper's filters apart.
func (s *Server) removeLeftover(name string) error {
	if err := s.Backend.Remove(name); errors.Is(err, ErrInterfaceInUse) {
		s.log().Info("an interface of this name is in use by another user; leaving it", "interface", name)
	} else if err != nil {
		s.log().Warn("remove leftover interface", "interface", name, "err", err)
		return err
	}
	if err := s.Backend.Nftables(attachmentRemoval(name)); err != nil {
		s.log().Warn("remove leftover packet filter", "interface", name, "err", err)
		return err
	}
	return nil
}

// removeMarked removes every interface the backend marked as this
// helper's, apart from those in done, which are removed already.
func (s *Server) removeMarked(done []string) error {
	marked, err := s.Backend.Leftovers()
	if err != nil {
		return err
	}
	var errs []error
	for _, name := range marked {
		if slices.Contains(done, name) || !policyInterface.MatchString(name) {
			continue
		}
		s.log().Info("removing a leftover interface", "interface", name)
		errs = append(errs, s.removeLeftover(name))
	}
	return errors.Join(errs...)
}

func (s *Server) log() *slog.Logger {
	if s.Logger != nil {
		return s.Logger
	}
	return slog.Default()
}

// approvals reads the approval file and refuses one written for another
// user.
func (s *Server) approvals() (Config, error) {
	cfg, err := s.Approvals()
	if err != nil {
		return Config{}, err
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	if cfg.AllowedUID != s.UID {
		return Config{}, fmt.Errorf("helper: the approvals are for user %d, not user %d", cfg.AllowedUID, s.UID)
	}
	return cfg, nil
}

// handle serves one connection. Whatever the connection's session created
// is removed when handle returns, however the connection ended.
func (s *Server) handle(conn *net.UnixConn) {
	defer conn.Close()
	peer := s.peerUID
	if peer == nil {
		peer = peerUID
	}
	uid, err := peer(conn)
	if err != nil || uid != s.UID {
		// Say nothing to a user the helper does not serve.
		s.log().Warn("connection refused: not the approved user", "uid", uid, "err", err)
		return
	}

	var sess *session
	defer func() {
		if sess != nil {
			s.end(sess)
		}
	}()
	for {
		deadline := time.Time{}
		if sess == nil {
			deadline = time.Now().Add(idleTimeout)
		}
		conn.SetReadDeadline(deadline)
		var req Request
		if err := readFrame(conn, &req); err != nil {
			var malformed *malformedError
			if errors.As(err, &malformed) {
				s.reply(conn, Response{Error: errorf(CodeInvalid, "malformed request")})
			}
			return
		}
		if rerr := req.check(); rerr != nil {
			// The two sides disagree about the protocol. Nothing later on
			// this connection can be trusted to mean what it says.
			s.reply(conn, Response{Error: rerr})
			return
		}

		var resp Response
		switch req.Op {
		case OpInspect:
			resp = s.inspect()
		case OpOpen:
			if sess != nil {
				resp.Error = errorf(CodeInvalid, "this connection already has a session")
				break
			}
			var rerr *Error
			if sess, rerr = s.open(req.Interface, req.Approval); rerr != nil {
				resp.Error = rerr
				break
			}
			resp.Session = &SessionInfo{Interface: sess.iface.Name(), MTU: sess.approval.MTU}
			resp.Version = Version
			conn.SetWriteDeadline(time.Now().Add(idleTimeout))
			if err := writeFrameFD(conn, resp, sess.iface.File()); err != nil {
				s.log().Warn("pass interface", "interface", sess.iface.Name(), "err", err)
				return
			}
			s.log().Info("session opened", "interface", sess.iface.Name())
			continue
		case OpApply:
			if sess == nil {
				resp.Error = errorf(CodeInvalid, "open a network before applying one")
				break
			}
			resp.Warning, resp.Error = s.apply(sess, req.Network.network())
		case OpClear:
			if sess == nil {
				resp.Error = errorf(CodeInvalid, "open a network before clearing one")
				break
			}
			resp.Error = s.clear(sess)
		case OpOpenSite:
			if sess == nil {
				resp.Error = errorf(CodeInvalid, "open a network before its site interface")
				break
			}
			site, rerr := s.openSite(sess, *req.Site)
			if rerr != nil {
				resp.Error = rerr
				break
			}
			resp.Site = &SessionInfo{Interface: site.setup.Link.Name, MTU: site.setup.Link.MTU}
			resp.Version = Version
			conn.SetWriteDeadline(time.Now().Add(idleTimeout))
			if err := writeFrameFD(conn, resp, site.iface.File()); err != nil {
				s.log().Warn("pass site interface", "interface", site.setup.Link.Name, "err", err)
				return
			}
			s.log().Info("site interface opened", "interface", site.setup.Link.Name,
				"local", site.setup.Filter.Local, "remote", site.setup.Filter.Routes)
			continue
		}
		if err := s.reply(conn, resp); err != nil {
			return
		}
	}
}

func (s *Server) reply(conn *net.UnixConn, resp Response) error {
	resp.Version = Version
	conn.SetWriteDeadline(time.Now().Add(idleTimeout))
	return writeFrame(conn, resp)
}

func (s *Server) inspect() Response {
	cfg, err := s.approvals()
	if err != nil {
		s.log().Error("read approvals", "err", err)
		return Response{Error: errorf(CodeFailed, "the approvals cannot be read; an administrator must repair them")}
	}
	status := &Status{AllowedUID: cfg.AllowedUID, Networks: cfg.Networks, Policy: cfg.Policy, Active: []ActiveSession{}}
	if status.Networks == nil {
		status.Networks = []Approval{}
	}
	s.mu.Lock()
	for name, sess := range s.active {
		a := ActiveSession{Interface: name}
		if sess != nil {
			a.Policy = sess.byPolicy
		}
		if sess != nil && sess.applied != nil {
			a.Network = wireNetwork(*sess.applied)
		}
		if sess != nil && sess.site != nil {
			a.Site = sess.site.setup.Link.Name
		}
		status.Active = append(status.Active, a)
	}
	s.mu.Unlock()
	return Response{Status: status}
}

// open creates the interface of a network an exact approval or the
// administrator's policy grants; see Config.Grant. want is the network the
// daemon asked for, or nil. The name is reserved before the interface
// exists, so two connections cannot race for it.
func (s *Server) open(name string, want *Approval) (*session, *Error) {
	cfg, err := s.approvals()
	if err != nil {
		s.log().Error("read approvals", "err", err)
		return nil, errorf(CodeNotApproved, "the approvals cannot be read; an administrator must repair them")
	}
	approval, byPolicy, withheld, err := cfg.Grant(name, want)
	if err != nil {
		s.log().Warn("open refused", "interface", clip(name), "err", err)
		return nil, errorf(CodeNotApproved, "%v", err)
	}
	s.mu.Lock()
	if _, busy := s.active[name]; busy {
		s.mu.Unlock()
		return nil, errorf(CodeBusy, "interface %s already has a session", name)
	}
	if byPolicy {
		n := 0
		for _, other := range s.active {
			if other == nil || other.byPolicy {
				// A reservation still opening may be either; count it.
				n++
			}
		}
		if n >= cfg.Policy.MaxActive {
			s.mu.Unlock()
			return nil, errorf(CodeBusy, "the administrator's policy allows %d networks at once; leave another network first", cfg.Policy.MaxActive)
		}
	}
	s.active[name] = nil
	s.mu.Unlock()
	release := func() {
		s.mu.Lock()
		delete(s.active, name)
		s.mu.Unlock()
	}

	// An interface the policy grants is named nowhere in the approvals, so
	// it goes in a record before it exists, for a helper started after a
	// crash to remove it. Without the record there is no session.
	if byPolicy {
		if err := s.recordPolicyInterface(name, true); err != nil {
			s.mu.Lock()
			delete(s.granted, name)
			s.mu.Unlock()
			release()
			s.log().Error("record policy interface", "interface", name, "err", err)
			return nil, errorf(CodeFailed, "record interface %s: %v", name, err)
		}
		inner := release
		release = func() {
			if err := s.recordPolicyInterface(name, false); err != nil {
				s.log().Warn("update policy interface record", "interface", name, "err", err)
			}
			inner()
		}
	}

	// The name is this helper's to use only when no interface holds it, or
	// one this helper left behind, which goes now. Another user of the
	// machine can hold the same name for the same network, and nothing may
	// change for them: not their interface, and not a filter that matches
	// packets by its name.
	if err := s.Backend.Remove(name); err != nil {
		release()
		if errors.Is(err, ErrInterfaceInUse) {
			s.log().Warn("open refused: the interface is in use", "interface", name)
			return nil, errorf(CodeBusy, "interface %s is in use by another user of this machine", name)
		}
		s.log().Error("remove leftover interface", "interface", name, "err", err)
		return nil, errorf(CodeFailed, "remove leftover interface %s: %v", name, err)
	}

	// The filter goes in before the interface exists. It matches the
	// interface by name, so the first packet the daemon could write meets
	// a filter that drops it, and a descriptor is never handed out
	// unfiltered. Without the filter there is no session.
	if err := s.Backend.Nftables(attachmentRuleset(name, nil)); err != nil {
		release()
		s.log().Error("install packet filter", "interface", name, "err", err)
		return nil, errorf(CodeFailed, "install the packet filter for %s: %v", name, err)
	}

	// A new interface starts at the smallest MTU. Apply raises it, inside
	// the approval, once the gateway says what the path carries.
	iface, err := s.Backend.Create(name, MinMTU)
	if err == nil && iface.Name() != name {
		iface.Close()
		err = fmt.Errorf("the kernel named the interface %q", iface.Name())
	}
	if err != nil {
		if ferr := s.Backend.Nftables(attachmentRemoval(name)); ferr != nil {
			s.log().Warn("remove packet filter", "interface", name, "err", ferr)
		}
		release()
		s.log().Error("create interface", "interface", name, "err", err)
		return nil, errorf(CodeFailed, "create interface %s: %v", name, err)
	}
	sess := &session{approval: approval, iface: iface, byPolicy: byPolicy, withheld: withheld}
	if want != nil {
		w := *want
		sess.request = &w
	}
	s.mu.Lock()
	s.active[name] = sess
	s.mu.Unlock()
	if byPolicy {
		s.log().Info("network granted by the administrator's policy", "interface", name,
			"address", approval.AddressPrefixes, "routes", approval.Routes)
	}
	return sess, nil
}

// current reports whether what the session runs under still holds: the
// approvals on disk grant the same interface the same way. An administrator
// who changes or removes the approval or the policy ends what the session
// may do next.
func (s *Server) current(cfg Config, sess *session) bool {
	approval, byPolicy, _, err := cfg.Grant(sess.approval.Interface, sess.request)
	return err == nil && byPolicy == sess.byPolicy && approval.equal(sess.approval)
}

// apply checks a network against the approval, as it stands on disk now,
// and against every other session, then hands it to the backend. When the
// approval has DNS it then sets up host DNS, which never fails the apply:
// what went wrong comes back as the warning.
func (s *Server) apply(sess *session, nw connect.Network) (warning string, rerr *Error) {
	name := sess.approval.Interface
	cfg, err := s.approvals()
	if err != nil {
		s.log().Error("read approvals", "err", err)
		return "", errorf(CodeNotApproved, "the approvals cannot be read; an administrator must repair them")
	}
	if !s.current(cfg, sess) {
		return "", errorf(CodeNotApproved, "the approval for %s changed; open the network again", name)
	}
	if err := sess.approval.Check(nw); err != nil {
		s.log().Warn("network refused", "interface", name, "err", err)
		return "", errorf(CodeRefused, "%s: %v", name, err)
	}

	router, _ := s.Backend.(ResolverRouter)
	host, sharing := resolverHostRoute(sess.approval.DNS, nw)
	sharing = sharing && router != nil
	// shares is set when this network takes the resolver together with
	// another applied one. It holds on a re-apply too, so a session whose
	// per-link DNS fails later is refused, not left sharing without it.
	shares := false
	s.mu.Lock()
	for other, o := range s.active {
		if other == name || o == nil || o.applied == nil {
			continue
		}
		// The resolver's host route may be on two interfaces only when
		// both networks have it, for the same resolver, the backend
		// gives each its own, and each network's queries are bound to its
		// own interface by per-link DNS. Queries that are not bound take
		// the lowest metric, which is another network's resolver, so
		// without per-link DNS on both sides the networks stay exclusive.
		// Approval validation checks one approval at a time, so the
		// domains of two approvals are compared here.
		busy := overlaps(nw, *o.applied)
		if busy && sharing {
			if oHost, oSharing := resolverHostRoute(o.approval.DNS, *o.applied); oSharing && oHost == host {
				busy = overlapsSharingResolver(nw, *o.applied, host.Addr()) ||
					domainsOverlap(sess.approval.DNS.Domains, o.approval.DNS.Domains) ||
					!o.dnsConfirmed
				shares = !busy
			}
		}
		if busy {
			s.mu.Unlock()
			return "", errorf(CodeBusy, "%s: the network overlaps the one applied to %s; joining several networks at once on Linux needs systemd-resolved with distinct DNS domains", name, other)
		}
	}
	// Record the network before the attempt, so that the end of the
	// session clears whatever a failed attempt left behind.
	sess.applied = &nw
	if sharing {
		sess.resolverRoute = host
	}
	held := sess.resolverRoute
	s.mu.Unlock()

	// The backend's own route code refuses a destination another interface
	// already routes, so the shared route goes through ResolverRouter and
	// not through the network it applies.
	toApply := nw
	if sharing {
		toApply = withoutRoute(nw, host)
	}
	if !sharing && held.IsValid() {
		// The network no longer carries the route an earlier apply set.
		if err := s.clearResolverRoute(sess); err != nil {
			s.dropAll(sess)
			return "", errorf(CodeFailed, "apply network to %s: %v", name, err)
		}
	}
	err = s.Backend.Apply(name, toApply, sess.approval.Policy())
	if err == nil && sharing {
		if err = router.ApplyResolverRoute(name, nw.Address, host.Addr()); err != nil {
			// Leave nothing half applied: the network went in without the
			// route that makes it usable.
			if cerr := s.Backend.Clear(name, toApply); cerr != nil {
				s.log().Error("clear network after a failed resolver route", "interface", name, "err", cerr)
			}
		}
	}
	if err != nil {
		s.log().Error("apply network", "interface", name, "err", err)
		s.dropAll(sess)
		return "", errorf(CodeFailed, "apply network to %s: %v", name, err)
	}
	// The filter admits the new network in the same transaction that
	// removes the old one's rules. Until then the old network's, which the
	// approval also allows, stay in force.
	admit := admissionFor(nw)
	if err := s.Backend.Nftables(attachmentRuleset(name, &admit)); err != nil {
		s.log().Error("install packet filter", "interface", name, "err", err)
		s.dropAll(sess)
		return "", errorf(CodeFailed, "apply network to %s: install the packet filter: %v", name, err)
	}
	s.mu.Lock()
	sess.admitting = true
	s.mu.Unlock()
	s.log().Info("network applied", "interface", name, "address", nw.Address, "routes", nw.Routes, "mtu", nw.MTU)
	warning = s.applyDNS(sess, nw)
	if shares {
		s.mu.Lock()
		confirmed := sess.dnsConfirmed
		s.mu.Unlock()
		if !confirmed {
			// Without per-link DNS this network's names would resolve
			// through another network's resolver. Take the network out.
			s.log().Warn("network refused: per-link DNS is not confirmed, so the resolver cannot be shared", "interface", name, "warning", warning)
			if cerr := s.clear(sess); cerr != nil {
				s.log().Error("clear refused network", "interface", name, "err", cerr)
			}
			return "", errorf(CodeBusy, "%s: the network overlaps another applied network's resolver and per-link DNS could not be set (%s); joining several networks at once on Linux needs systemd-resolved", name, warning)
		}
	}
	if warning == "" {
		warning = sess.withheld
	}
	return warning, nil
}

// dropAll sets the session's filter back to dropping everything that
// arrives on its interface, when it admits anything now.
func (s *Server) dropAll(sess *session) error {
	s.mu.Lock()
	admitting := sess.admitting
	s.mu.Unlock()
	if !admitting {
		return nil
	}
	name := sess.approval.Interface
	if err := s.Backend.Nftables(attachmentRuleset(name, nil)); err != nil {
		s.log().Error("reset packet filter", "interface", name, "err", err)
		return err
	}
	s.mu.Lock()
	sess.admitting = false
	s.mu.Unlock()
	return nil
}

// dnsTimeout bounds the host DNS changes of one request.
const dnsTimeout = 20 * time.Second

// applyDNS sets up the approved private DNS for a network that was just
// applied, and returns a warning when it could not. DNS is applied only
// when the approval has it and the network routes the resolver; otherwise
// anything an earlier apply set is removed.
func (s *Server) applyDNS(sess *session, nw connect.Network) string {
	dns := sess.approval.DNS
	if dns == nil {
		return ""
	}
	name := sess.approval.Interface
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	if !dns.routedBy(nw.Routes) {
		s.clearDNS(ctx, sess)
		s.log().Warn("private DNS not applied: the resolver is not routed", "interface", name, "resolver", dns.Resolver)
		return fmt.Sprintf("private DNS is not set up: the gateway does not route the approved resolver %s", dns.Resolver)
	}
	s.mu.Lock()
	sess.dns = true
	sess.dnsConfirmed = false
	s.mu.Unlock()
	err := s.Backend.ApplyDNS(ctx, name, DNS{Resolver: dns.Resolver, Domains: slices.Clone(dns.Domains)})
	switch {
	case err == nil:
		s.mu.Lock()
		sess.dnsConfirmed = true
		s.mu.Unlock()
		s.log().Info("private DNS applied", "interface", name, "resolver", dns.Resolver, "domains", dns.Domains)
		return ""
	case errors.Is(err, hostdns.ErrUnsupported):
		// Nothing was changed, and the error says what to set up by hand.
		s.mu.Lock()
		sess.dns = false
		s.mu.Unlock()
		s.log().Warn("private DNS not applied", "interface", name, "err", err)
		return err.Error()
	}
	s.log().Error("apply private DNS", "interface", name, "err", err)
	s.clearDNS(ctx, sess)
	return fmt.Sprintf("private DNS is not set up: %v; to use it, configure the host's resolver by hand to send queries for %s to [%s]:53",
		err, strings.Join(dns.Domains, ", "), dns.Resolver)
}

// clearDNS removes the host DNS settings of the session's interface, if it
// may hold any.
func (s *Server) clearDNS(ctx context.Context, sess *session) {
	s.mu.Lock()
	held := sess.dns
	sess.dnsConfirmed = false
	s.mu.Unlock()
	if !held {
		return
	}
	name := sess.approval.Interface
	if err := s.Backend.ClearDNS(ctx, name); err != nil {
		// Deleting the interface drops its resolver settings as well, so
		// the end of the session still removes them.
		s.log().Error("clear private DNS", "interface", name, "err", err)
		return
	}
	s.mu.Lock()
	sess.dns = false
	s.mu.Unlock()
	s.log().Info("private DNS cleared", "interface", name)
}

// clear removes the network the session last applied. First the filter
// goes back to dropping everything, so nothing is admitted for an address
// on its way out, then the host DNS settings that point into the network
// go, then the network. The helper clears what it recorded, never what the
// daemon names.
func (s *Server) clear(sess *session) *Error {
	name := sess.approval.Interface
	filterErr := s.dropAll(sess)
	ctx, cancel := context.WithTimeout(context.Background(), dnsTimeout)
	defer cancel()
	s.clearDNS(ctx, sess)
	routeErr := s.clearResolverRoute(sess)
	s.mu.Lock()
	applied := sess.applied
	sess.applied = nil
	s.mu.Unlock()
	if applied != nil {
		if err := s.Backend.Clear(name, *applied); err != nil {
			s.log().Error("clear network", "interface", name, "err", err)
			return errorf(CodeFailed, "clear network on %s: %v", name, err)
		}
		s.log().Info("network cleared", "interface", name)
	}
	if filterErr != nil {
		return errorf(CodeFailed, "clear network on %s: reset the packet filter: %v", name, filterErr)
	}
	if routeErr != nil {
		return errorf(CodeFailed, "clear network on %s: %v", name, routeErr)
	}
	return nil
}

// clearResolverRoute removes the resolver route the session's interface
// holds, if it holds one. Another interface's route to the same address is
// not touched.
func (s *Server) clearResolverRoute(sess *session) error {
	s.mu.Lock()
	held := sess.resolverRoute
	s.mu.Unlock()
	router, _ := s.Backend.(ResolverRouter)
	if !held.IsValid() || router == nil {
		return nil
	}
	name := sess.approval.Interface
	if err := router.ClearResolverRoute(name, held.Addr()); err != nil {
		s.log().Error("clear resolver route", "interface", name, "err", err)
		return fmt.Errorf("remove the route to the resolver: %w", err)
	}
	s.mu.Lock()
	sess.resolverRoute = netip.Prefix{}
	s.mu.Unlock()
	return nil
}

// end clears the session's network and host DNS, removes its site
// interface and deletes its interface. The packet filter goes last, once
// the interface is gone, so there is no moment when the interface exists
// without it. When the interface cannot be deleted the filter stays.
func (s *Server) end(sess *session) {
	name := sess.approval.Interface
	s.clear(sess)
	s.mu.Lock()
	site := sess.site
	sess.site = nil
	s.mu.Unlock()
	if site != nil {
		s.closeSite(site)
	}
	deleted := false
	if err := sess.iface.Close(); err != nil {
		s.log().Error("delete interface; its packet filter stays", "interface", name, "err", err)
	} else if err := s.Backend.Nftables(attachmentRemoval(name)); err != nil {
		deleted = true
		s.log().Warn("remove packet filter", "interface", name, "err", err)
	} else {
		deleted = true
	}
	// An interface that could not be deleted stays in the record, for the
	// next start to try again.
	if sess.byPolicy && deleted {
		if err := s.recordPolicyInterface(name, false); err != nil {
			s.log().Warn("update policy interface record", "interface", name, "err", err)
		}
	}
	s.mu.Lock()
	delete(s.active, name)
	s.mu.Unlock()
	s.log().Info("session closed", "interface", name)
}
