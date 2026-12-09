package site

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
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
	// it. Nil means hosts of this site do not reach other sites.
	Site connect.Device
	// Interface describes Site. Its Local networks are the hosts that may
	// send, and every packet crossing Site must pass its Permits rule.
	Interface Interface
	// Remotes are the other sites. Required with Site.
	Remotes *Remotes
	// Networks are the networks behind this Connector that the project
	// network may reach. Nil means nothing is forwarded to them.
	Networks *Networks
	// TCP takes the TCP segments admitted for hosts behind the Connector.
	// Nil drops them.
	TCP SegmentHandler
	// Logger receives the router's warnings. Nil means slog.Default.
	Logger *slog.Logger
}

// Stats counts what a Router did with packets.
type Stats struct {
	// ToHost, ToSite and ToLAN count packets from the tunnel handed to the
	// kernel interface, rewritten for a host of this site, and offered to
	// the LAN forwarder.
	ToHost, ToSite, ToLAN uint64
	// FromSite counts packets from hosts of this site rewritten for the
	// tunnel.
	FromSite uint64
	// Dropped counts packets from the tunnel that nothing claimed,
	// including every packet that arrives while no network is attached.
	Dropped uint64
	// SiteDropped counts packets from hosts of this site that were not
	// sent, and LANDropped packets the LAN forwarder refused.
	SiteDropped, LANDropped uint64
}

// Router sits between a tunnel and the kernel. It is a connect.Device: pass
// it to the client's Run in place of the kernel interface.
//
// A packet from the tunnel for the Connector's own address goes to the Host
// device. A packet that answers a flow a host of this site opened is
// rewritten to IPv4 and goes to the Site device. A packet for any other
// address in the Connector's /96 goes to the LAN forwarder. Everything else
// is dropped and counted, so a packet for a mapped address never reaches
// the kernel interface. Until Attach is called the router knows no
// addresses and drops every packet from the tunnel.
//
// The Host and Site devices belong to the caller. Losing the Site device
// ends site routing and nothing else.
type Router struct {
	cfg Config
	log *slog.Logger
	// startLAN is NewLAN, except in tests.
	startLAN func(context.Context, LANConfig) (*LAN, error)

	out     chan []byte
	failed  chan struct{} // closed once hostErr is set
	hostErr error
	closed  chan struct{}
	once    sync.Once

	state    atomic.Pointer[attachment]
	siteDown atomic.Bool
	siteMu   sync.Mutex
	siteErr  error

	toHost, toSite, toLAN, fromSite, dropped, siteDropped, lanDropped atomic.Uint64
}

// attachment is what a Router knows while a network is attached.
type attachment struct {
	plan       Plan
	translator *Translator // nil without site routing
	lan        *LAN        // nil without LAN forwarding
}

var _ connect.Device = (*Router)(nil)

var errRouterClosed = fmt.Errorf("site: router closed: %w", os.ErrClosed)

// NewRouter returns a Router. Call Run to start it.
func NewRouter(cfg Config) (*Router, error) {
	if cfg.Host == nil {
		return nil, errors.New("site: a router needs the attachment's device")
	}
	if cfg.Site != nil && cfg.Remotes == nil {
		return nil, errors.New("site: a site device needs the list of other sites")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &Router{
		cfg:      cfg,
		log:      log,
		startLAN: NewLAN,
		out:      make(chan []byte, outQueue),
		failed:   make(chan struct{}),
		closed:   make(chan struct{}),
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

// fromSiteDevice takes an IPv4 packet a host of this site sent.
func (r *Router) fromSiteDevice(ctx context.Context, packet []byte) error {
	state := r.state.Load()
	if state == nil || state.translator == nil || r.siteDown.Load() || !r.cfg.Interface.Permits(packet, true) {
		r.siteDropped.Add(1)
		return nil
	}
	rewritten, err := state.translator.Outbound(packet)
	if err != nil {
		r.siteDropped.Add(1)
		return nil
	}
	r.fromSite.Add(1)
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

// SiteErr returns why site routing is not working, or nil. It is set when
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
// Site routing needs the Interface to fit the network's MTU. When it does
// not, the rest of the router still works and SiteErr says why.
func (r *Router) Attach(nw connect.Network) error {
	plan := Plan{Prefix: nw.Prefix, Host: nw.Address, Routes: slices.Clone(nw.Routes)}
	if err := plan.Validate(); err != nil {
		return err
	}
	next := &attachment{plan: plan}
	if r.cfg.Site != nil && !r.siteDown.Load() {
		if r.cfg.Interface.MTU != InterfaceMTU(nw.MTU) {
			r.siteMu.Lock()
			r.siteErr = fmt.Errorf("site: interface MTU %d does not fit the network's MTU of %d", r.cfg.Interface.MTU, nw.MTU)
			r.siteMu.Unlock()
		} else {
			r.siteMu.Lock()
			r.siteErr = nil
			r.siteMu.Unlock()
			next.translator = NewTranslator(plan.Prefix, r.cfg.Interface.Local, r.cfg.Remotes, nw.MTU)
		}
	}
	if r.cfg.Networks != nil {
		lan, err := r.startLAN(context.Background(), r.lanConfig(plan, nw.MTU))
		if err != nil {
			return err
		}
		next.lan = lan
	}
	r.replace(next)
	select {
	case <-r.closed:
		r.replace(nil)
		return errRouterClosed
	default:
		return nil
	}
}

func (r *Router) lanConfig(plan Plan, mtu int) LANConfig {
	return LANConfig{
		Plan:     plan,
		Networks: r.cfg.Networks,
		MTU:      mtu,
		TCP:      r.cfg.TCP,
		Emit: func(packet []byte) bool {
			select {
			case r.out <- packet:
				return true
			default:
				return false
			}
		},
	}
}

// Detach forgets the attached network. Call it when the session goes down.
// Until the next Attach every packet from the tunnel is dropped.
func (r *Router) Detach() { r.replace(nil) }

func (r *Router) replace(next *attachment) {
	if old := r.state.Swap(next); old != nil && old.lan != nil {
		r.lanDropped.Add(old.lan.Dropped())
		old.lan.Close()
	}
}

// Stats returns the router's counters.
func (r *Router) Stats() Stats {
	s := Stats{
		ToHost:      r.toHost.Load(),
		ToSite:      r.toSite.Load(),
		ToLAN:       r.toLAN.Load(),
		FromSite:    r.fromSite.Load(),
		Dropped:     r.dropped.Load(),
		SiteDropped: r.siteDropped.Load(),
		LANDropped:  r.lanDropped.Load(),
	}
	if state := r.state.Load(); state != nil && state.lan != nil {
		s.LANDropped += state.lan.Dropped()
	}
	return s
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
		case r.toSiteDevice(state, packet):
		case state.lan != nil && state.lan.Wants(packet):
			// The forwarder keeps the packet, and the caller reuses buf.
			if state.lan.Offer(append([]byte(nil), packet...)) == nil {
				r.toLAN.Add(1)
			}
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

// toSiteDevice writes packet to the Site device when it answers a flow a
// host of this site opened, and reports whether the packet was that.
func (r *Router) toSiteDevice(state *attachment, packet []byte) bool {
	if state.translator == nil || r.siteDown.Load() {
		return false
	}
	answer, ok := state.translator.inbound(packet, deviceOffset)
	if !ok {
		return false
	}
	if !r.cfg.Interface.Permits(answer[deviceOffset:], false) {
		r.siteDropped.Add(1)
		return true
	}
	if _, err := r.cfg.Site.Write([][]byte{answer}, deviceOffset); err != nil {
		r.failSite(fmt.Errorf("write to site interface: %w", err))
		return true
	}
	r.toSite.Add(1)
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

// Close stops the router and its LAN forwarder. Blocked and later reads
// return an error wrapping os.ErrClosed. It does not close the Host and
// Site devices, which belong to the caller. Close is idempotent.
func (r *Router) Close() error {
	r.once.Do(func() {
		close(r.closed)
		r.replace(nil)
	})
	return nil
}
