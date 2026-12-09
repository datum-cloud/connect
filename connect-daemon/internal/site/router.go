package site

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"

	"go.datum.net/connect-go"
	wgtun "golang.zx2c4.com/wireguard/tun"
)

const (
	// deviceOffset is the room left before each packet handed to a device,
	// for TUN offload headers. It is the offset connect-go's driver uses.
	deviceOffset = 16
	// maxPacket is the largest packet a device read may return.
	maxPacket = 65535
	// outQueue is how many packets wait for the tunnel.
	outQueue = 256
)

// Config configures a Router. Host is required.
type Config struct {
	// Host is the attachment's kernel interface. Packets for the
	// Connector's own address go to it, and its packets go to the tunnel.
	Host connect.Device
	// Site is the IPv4 interface of the site router, as a Helper opened
	// it. Nil means the machine is no site router: nothing is forwarded
	// to hosts behind it, and its hosts reach no other site.
	Site connect.Device
	// Interface describes Site. Every packet crossing Site must pass its
	// Permits rule, and its Local networks are the hosts that may send to
	// other sites.
	Interface Interface
	// Remotes are the other sites. Nil means hosts of this site reach
	// none.
	Remotes *Remotes
	// Networks are the networks behind this Connector that the project
	// network may reach. Nil means nothing is forwarded to them. It needs
	// Site.
	Networks *Networks
	// Logger receives the router's warnings. Nil means slog.Default.
	Logger *slog.Logger
}

// Stats counts what a Router did with packets.
type Stats struct {
	// ToHost counts packets from the tunnel handed to the kernel
	// interface.
	ToHost uint64
	// ToLAN counts packets from the tunnel translated for a host behind
	// the Connector, and FromLAN the answers translated back.
	ToLAN, FromLAN uint64
	// ToSite counts answers from other sites rewritten for a host of this
	// site, and FromSite that host's packets rewritten for the tunnel.
	ToSite, FromSite uint64
	// Dropped counts packets from the tunnel that nothing claimed,
	// including every packet that arrives while no network is attached,
	// and packets for hosts behind the Connector that were refused.
	Dropped uint64
	// SiteDropped counts packets read from the site interface that were
	// not sent, and packets the Permits rule kept from it.
	SiteDropped uint64
}

// Router sits between a tunnel and the kernel. It is a connect.Device: pass
// it to the client's Run in place of the kernel interface.
//
// A packet from the tunnel for the Connector's own address goes to the Host
// device. A packet that answers a flow a host of this site opened is
// rewritten to IPv4 and goes to the Site device. A packet for any other
// address in the Connector's /96 is translated by a NAT and goes to the
// Site device too, from where the kernel forwards it to the LAN. Everything
// else is dropped and counted, so a packet for a mapped address never
// reaches the kernel interface as it is.
//
// A packet read from the Site device for the site peer address is an
// answer from a host behind the Connector, and the NAT translates it back.
// Any other is a host of this site sending to another site. Until Attach is called the router knows no
// addresses and drops every packet from the tunnel.
//
// The Host and Site devices belong to the caller. Losing the Site device
// ends site routing and nothing else.
type Router struct {
	cfg Config
	log *slog.Logger

	out     chan []byte
	failed  chan struct{} // closed once hostErr is set
	hostErr error
	closed  chan struct{}
	once    sync.Once

	state    atomic.Pointer[attachment]
	siteDown atomic.Bool
	siteMu   sync.Mutex
	siteErr  error

	toHost, toSite, toLAN, fromSite, fromLAN, dropped, siteDropped atomic.Uint64
}

// attachment is what a Router knows while a network is attached.
type attachment struct {
	plan       Plan
	translator *Translator // nil without the site interface
	nat        *NAT        // nil without networks to forward to
}

var _ connect.Device = (*Router)(nil)

var errRouterClosed = fmt.Errorf("site: router closed: %w", os.ErrClosed)

// NewRouter returns a Router. Call Run to start it.
func NewRouter(cfg Config) (*Router, error) {
	if cfg.Host == nil {
		return nil, errors.New("site: a router needs the attachment's device")
	}
	if cfg.Networks != nil && cfg.Site == nil {
		return nil, errors.New("site: forwarding to hosts behind the Connector needs the site device")
	}
	if cfg.Remotes == nil {
		cfg.Remotes = &Remotes{}
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Router{
		cfg:    cfg,
		log:    log,
		out:    make(chan []byte, outQueue),
		failed: make(chan struct{}),
		closed: make(chan struct{}),
	}, nil
}

// contextReader is a device whose read ends when a context does.
type contextReader interface {
	ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error)
}

// Run reads the Host and Site devices until ctx ends, the router is closed
// or the Host device fails, and returns the Host device's error or nil. It
// may be called once.
//
// A read of a device with a ReadContext method ends with ctx, and Run waits
// for it. A read of any other device ends only when the device is closed,
// so close the devices after Run returns.
func (r *Router) Run(ctx context.Context) error {
	ctx, cancel := context.WithCancel(ctx)
	var wg sync.WaitGroup
	defer func() {
		cancel()
		wg.Wait()
	}()
	start := func(dev connect.Device, handle func([]byte) error) <-chan error {
		done := make(chan error, 1)
		pump := func() { done <- r.pump(ctx, dev, handle) }
		if _, ok := dev.(contextReader); ok {
			wg.Go(pump)
		} else {
			go pump()
		}
		return done
	}
	host := start(r.cfg.Host, func(packet []byte) error {
		return r.queue(ctx, append([]byte(nil), packet...))
	})
	var site <-chan error
	if r.cfg.Site != nil {
		site = start(r.cfg.Site, func(packet []byte) error { return r.fromSiteDevice(ctx, packet) })
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-r.closed:
			return nil
		case err := <-site:
			site = nil
			if ctx.Err() == nil {
				r.failSite(fmt.Errorf("read from site interface: %w", err))
			}
		case err := <-host:
			if ctx.Err() != nil {
				return nil
			}
			r.hostErr = fmt.Errorf("site: read from attachment interface: %w", err)
			close(r.failed)
			return r.hostErr
		}
	}
}

// pump reads dev and hands each packet to handle until either fails.
func (r *Router) pump(ctx context.Context, dev connect.Device, handle func([]byte) error) error {
	batch := max(dev.BatchSize(), 1)
	bufs := make([][]byte, batch)
	for i := range bufs {
		bufs[i] = make([]byte, deviceOffset+maxPacket)
	}
	sizes := make([]int, batch)
	read := dev.Read
	if cr, ok := dev.(contextReader); ok {
		read = func(bufs [][]byte, sizes []int, offset int) (int, error) {
			return cr.ReadContext(ctx, bufs, sizes, offset)
		}
	}
	for {
		n, err := read(bufs, sizes, deviceOffset)
		for i := range n {
			if herr := handle(bufs[i][deviceOffset : deviceOffset+sizes[i]]); herr != nil {
				return herr
			}
		}
		if err != nil {
			// A segment too large to split is the packet's fault, not
			// the device's.
			if errors.Is(err, wgtun.ErrTooManySegments) {
				continue
			}
			return err
		}
	}
}

// queue hands a packet to the tunnel, waiting for room.
func (r *Router) queue(ctx context.Context, packet []byte) error {
	select {
	case r.out <- packet:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-r.closed:
		return errRouterClosed
	}
}

// fromSiteDevice takes an IPv4 packet the kernel sent into the site
// interface: an answer from a host behind the Connector, or a host of this
// site sending to another site.
func (r *Router) fromSiteDevice(ctx context.Context, packet []byte) error {
	state := r.state.Load()
	if state == nil || state.translator == nil || r.siteDown.Load() || !r.cfg.Interface.Permits(packet, true) {
		r.siteDropped.Add(1)
		return nil
	}
	var rewritten []byte
	var err error
	answer := len(packet) >= ipv4Header && netip.AddrFrom4([4]byte(packet[16:20])) == r.cfg.Interface.Peer.Addr()
	switch {
	case !answer:
		rewritten, err = state.translator.Outbound(packet)
	case state.nat != nil:
		rewritten, err = state.nat.FromLAN(packet)
	default:
		err = ReasonNoFlow
	}
	if err != nil {
		r.siteDropped.Add(1)
		return nil
	}
	if answer {
		r.fromLAN.Add(1)
	} else {
		r.fromSite.Add(1)
	}
	return r.queue(ctx, rewritten)
}

// failSite ends site routing and records why.
func (r *Router) failSite(err error) {
	if r.siteDown.Swap(true) {
		return
	}
	r.siteMu.Lock()
	r.siteErr = err
	r.siteMu.Unlock()
	r.log.Warn("site interface failed; site routing stopped", "err", err)
}

// SiteErr returns why nothing crosses the site interface, or nil. It is set when
// the Site device fails, and by Attach when the Interface does not fit the
// attached network.
func (r *Router) SiteErr() error {
	r.siteMu.Lock()
	defer r.siteMu.Unlock()
	return r.siteErr
}

// Attach tells the router the network the tunnel was assigned. Call it when
// the session comes up, before or after the kernel interface is configured.
// It replaces what an earlier Attach set, and with it every open flow.
//
// The site interface must fit the network's MTU. When it does not, packets
// for the Connector itself still pass, nothing crosses the site interface,
// and SiteErr says why.
func (r *Router) Attach(nw connect.Network) error {
	plan := Plan{Prefix: nw.Prefix, Host: nw.Address, Routes: slices.Clone(nw.Routes)}
	if err := plan.Validate(); err != nil {
		return err
	}
	next := &attachment{plan: plan}
	if r.cfg.Site != nil && !r.siteDown.Load() {
		var siteErr error
		if r.cfg.Interface.MTU != InterfaceMTU(nw.MTU) {
			siteErr = fmt.Errorf("site: interface MTU %d does not fit the network's MTU of %d", r.cfg.Interface.MTU, nw.MTU)
		} else {
			next.translator = NewTranslator(plan.Prefix, r.cfg.Interface.Local, r.cfg.Remotes, nw.MTU)
			if r.cfg.Networks != nil {
				nat, err := NewNAT(NATConfig{Plan: plan, Networks: r.cfg.Networks, MTU: nw.MTU})
				if err != nil {
					return err
				}
				next.nat = nat
			}
		}
		r.siteMu.Lock()
		r.siteErr = siteErr
		r.siteMu.Unlock()
	}
	r.state.Store(next)
	select {
	case <-r.closed:
		r.state.Store(nil)
		return errRouterClosed
	default:
		return nil
	}
}

// AttachHost attaches the Connector's own address alone, for a network
// Attach refused: packets for address pass between the tunnel and the
// kernel interface, nothing crosses the site interface, and SiteErr
// returns reason. It keeps a network the router cannot route for from
// losing its own connectivity.
func (r *Router) AttachHost(address netip.Addr, reason error) error {
	if reason == nil {
		reason = errors.New("site: the network cannot carry the site")
	}
	r.siteMu.Lock()
	r.siteErr = reason
	r.siteMu.Unlock()
	r.state.Store(&attachment{plan: Plan{Host: address}})
	select {
	case <-r.closed:
		r.state.Store(nil)
		return errRouterClosed
	default:
		return nil
	}
}

// Detach forgets the attached network. Call it when the session goes down.
// Until the next Attach every packet from the tunnel is dropped.
func (r *Router) Detach() { r.state.Store(nil) }

// Flows returns how many flows the NAT of the attached network holds: the
// connections the project network has open to hosts behind the
// Connector. It is zero while nothing is attached.
func (r *Router) Flows() int {
	state := r.state.Load()
	if state == nil || state.nat == nil {
		return 0
	}
	return state.nat.Flows()
}

// Stats returns the router's counters.
func (r *Router) Stats() Stats {
	return Stats{
		ToHost:      r.toHost.Load(),
		ToLAN:       r.toLAN.Load(),
		FromLAN:     r.fromLAN.Load(),
		ToSite:      r.toSite.Load(),
		FromSite:    r.fromSite.Load(),
		Dropped:     r.dropped.Load(),
		SiteDropped: r.siteDropped.Load(),
	}
}

// Read implements connect.Device: it returns packets for the tunnel.
func (r *Router) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	return r.ReadContext(context.Background(), bufs, sizes, offset)
}

// ReadContext is Read that returns ctx's error, without taking a packet,
// once ctx ends. The client's driver ends its reads through it.
func (r *Router) ReadContext(ctx context.Context, bufs [][]byte, sizes []int, offset int) (int, error) {
	if len(bufs) == 0 {
		return 0, nil
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	n := 0
	take := func(packet []byte) {
		// A packet that does not fit is discarded, as a device does.
		if len(packet) <= len(bufs[n])-offset {
			sizes[n] = copy(bufs[n][offset:], packet)
			n++
		}
	}
	for n == 0 {
		select {
		case packet := <-r.out:
			take(packet)
		case <-ctx.Done():
			return 0, ctx.Err()
		case <-r.failed:
			return 0, r.hostErr
		case <-r.closed:
			return 0, errRouterClosed
		}
	}
	for n < len(bufs) {
		select {
		case packet := <-r.out:
			take(packet)
		default:
			return n, nil
		}
	}
	return n, nil
}

// Write implements connect.Device: it takes packets from the tunnel. A
// packet nothing claims is dropped and still reported written. Only a
// failure of the Host device is an error.
func (r *Router) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-r.closed:
		return 0, errRouterClosed
	default:
	}
	state := r.state.Load()
	if state == nil {
		r.dropped.Add(uint64(len(bufs)))
		return len(bufs), nil
	}
	host := make([][]byte, 0, len(bufs))
	for _, buf := range bufs {
		packet := buf[offset:]
		switch {
		case state.plan.ForHost(packet):
			host = append(host, buf)
		case r.answerToSite(state, packet):
		case r.forwardToLAN(state, packet):
		default:
			r.dropped.Add(1)
		}
	}
	if len(host) > 0 {
		if _, err := r.cfg.Host.Write(host, offset); err != nil {
			return 0, fmt.Errorf("site: write to attachment interface: %w", err)
		}
		r.toHost.Add(uint64(len(host)))
	}
	return len(bufs), nil
}

// answerToSite writes packet to the Site device when it answers a flow a
// host of this site opened, and reports whether the packet was that.
func (r *Router) answerToSite(state *attachment, packet []byte) bool {
	if state.translator == nil || r.siteDown.Load() {
		return false
	}
	answer, ok := state.translator.inbound(packet, deviceOffset)
	if !ok {
		return false
	}
	if r.writeSite(answer) {
		r.toSite.Add(1)
	}
	return true
}

// forwardToLAN translates packet for a host behind the Connector and
// writes it to the Site device, and reports whether it did.
func (r *Router) forwardToLAN(state *attachment, packet []byte) bool {
	if state.nat == nil || r.siteDown.Load() {
		return false
	}
	translated, err := state.nat.toLAN(packet, deviceOffset)
	if err != nil {
		return false
	}
	if r.writeSite(translated) {
		r.toLAN.Add(1)
	}
	return true
}

// writeSite writes an IPv4 packet, which sits after deviceOffset bytes of
// room, to the Site device when the Permits rule lets it.
func (r *Router) writeSite(buffer []byte) bool {
	if !r.cfg.Interface.Permits(buffer[deviceOffset:], false) {
		r.siteDropped.Add(1)
		return false
	}
	if _, err := r.cfg.Site.Write([][]byte{buffer}, deviceOffset); err != nil {
		r.failSite(fmt.Errorf("write to site interface: %w", err))
		return false
	}
	return true
}

// BatchSize implements connect.Device.
func (r *Router) BatchSize() int { return max(r.cfg.Host.BatchSize(), 1) }

// MTU implements connect.Device with the Host device's MTU.
func (r *Router) MTU() (int, error) { return r.cfg.Host.MTU() }

// Name implements connect.Device with the Host device's name.
func (r *Router) Name() (string, error) { return r.cfg.Host.Name() }

// File implements connect.Device. A Router has no file of its own, and the
// client ends its reads through ReadContext.
func (r *Router) File() *os.File { return nil }

// Events implements connect.Device with the Host device's events.
func (r *Router) Events() <-chan wgtun.Event { return r.cfg.Host.Events() }

// Close stops the router. Blocked and later reads
// return an error wrapping os.ErrClosed. It does not close the Host and
// Site devices, which belong to the caller. Close is idempotent.
func (r *Router) Close() error {
	r.once.Do(func() {
		close(r.closed)
		r.state.Store(nil)
	})
	return nil
}
