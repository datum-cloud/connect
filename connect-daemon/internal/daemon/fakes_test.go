package daemon

import (
	"cmp"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"go.datum.net/connect-go"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-daemon/internal/binding"
	"go.datum.net/connect-daemon/internal/helper"
	"go.datum.net/connect-daemon/internal/localapi"
	"go.datum.net/connect-daemon/internal/tunnel"
)

const (
	testProject = "proj"
	testUID     = 1000
)

func prefixes(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(values))
	for _, v := range values {
		out = append(out, netip.MustParsePrefix(v))
	}
	return out
}

// testPlan is a plan for a network with its own gateway, VPC and addresses.
// n keeps two networks apart.
func testPlan(network string, n int) binding.Plan {
	return binding.Plan{
		Network:        network,
		Connector:      "laptop",
		Binding:        binding.Name(network, "laptop"),
		Gateway:        fmt.Sprintf("gw-%d", n),
		PolicyRevision: "1",
		Authority:      fmt.Sprintf("gw-%d.connect.example.com", n),
		VPC:            "ns/" + network,
		Transports:     []string{"h3", "h2"},
		AllowedAddress: netip.MustParsePrefix(fmt.Sprintf("fd20:db8:%x::6:0:0/96", n)),
		AllowedRoutes:  prefixes(fmt.Sprintf("fd20:db8:%x::/48", n)),
		MTU:            binding.MTU,
	}
}

// fakeResolver is a project's bindings held in memory.
type fakeResolver struct {
	mu        sync.Mutex
	plans     map[string]binding.Plan
	errs      map[string]error
	changed   chan struct{}
	refreshes int

	// site is what Site returns, siteErr its error, and siteReads counts
	// the calls.
	site      binding.Site
	siteErr   error
	siteReads int

	// later, when it holds a network's plan, is what Resolve answers for
	// that network from its second call on and becomes the plan the watch
	// reports: the control plane changed the binding after the join read
	// it and before the watch noticed.
	later    map[string]binding.Plan
	resolves map[string]int
	// deadlines keeps the deadline of each Resolve's context.
	deadlines []time.Time
	remaining []time.Duration
}

// setLater makes Resolve answer with plan after its first call.
func (r *fakeResolver) setLater(plan binding.Plan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.later[plan.Network] = plan
}

func (r *fakeResolver) resolveCount(network string) int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.resolves[network]
}

func (r *fakeResolver) Site(_ context.Context, vpc []netip.Prefix) (*binding.Site, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.siteReads++
	if r.siteErr != nil {
		return nil, r.siteErr
	}
	out := &binding.Site{Networks: slices.Clone(r.site.Networks)}
	for _, route := range r.site.Routes {
		if slices.ContainsFunc(vpc, func(p netip.Prefix) bool { return p.Bits() <= route.Prefix.Bits() && p.Contains(route.Prefix.Addr()) }) {
			out.Routes = append(out.Routes, route)
		}
	}
	return out, nil
}

func (r *fakeResolver) setSite(site binding.Site, err error) {
	r.mu.Lock()
	r.site, r.siteErr = site, err
	r.mu.Unlock()
}

func (r *fakeResolver) siteReadCount() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.siteReads
}

func newFakeResolver() *fakeResolver {
	return &fakeResolver{plans: map[string]binding.Plan{}, errs: map[string]error{}, changed: make(chan struct{}), later: map[string]binding.Plan{}, resolves: map[string]int{}}
}

// set publishes a plan for its network.
func (r *fakeResolver) set(plan binding.Plan) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.plans[plan.Network] = plan
	delete(r.errs, plan.Network)
	close(r.changed)
	r.changed = make(chan struct{})
}

// withdraw makes the network's binding answer with err.
func (r *fakeResolver) withdraw(network string, err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errs[network] = err
	close(r.changed)
	r.changed = make(chan struct{})
}

func (r *fakeResolver) read(network string) (binding.Plan, error, <-chan struct{}) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if err := r.errs[network]; err != nil {
		return binding.Plan{}, err, r.changed
	}
	plan, ok := r.plans[network]
	if !ok {
		return binding.Plan{}, fmt.Errorf("%w: %s", binding.ErrBindingNotFound, binding.Name(network, "laptop")), r.changed
	}
	return plan, nil, r.changed
}

func (r *fakeResolver) Resolve(ctx context.Context, network string) (binding.Plan, error) {
	plan, err, _ := r.read(network)
	r.mu.Lock()
	deadline, ok := ctx.Deadline()
	if !ok {
		deadline = time.Now().Add(24 * time.Hour)
	}
	r.deadlines = append(r.deadlines, deadline)
	r.remaining = append(r.remaining, time.Until(deadline))
	r.resolves[network]++
	later, swap := r.later[network]
	swap = swap && r.resolves[network] > 1 && err == nil
	r.mu.Unlock()
	if swap {
		// The watch notices the revised binding too, as a real one does
		// at its next read.
		r.set(later)
		return later, nil
	}
	return plan, err
}

// Watch reports the first state and then each change, as binding's does.
func (r *fakeResolver) Watch(ctx context.Context, network string, handle func(binding.Event)) error {
	last, reported := "", false
	for {
		plan, err, changed := r.read(network)
		state := plan.Fingerprint()
		if err != nil {
			state = "withdrawn: " + err.Error()
		}
		if !reported || state != last {
			reported, last = true, state
			handle(binding.Event{Plan: plan, Err: err})
		}
		select {
		case <-ctx.Done():
			return nil
		case <-changed:
		}
	}
}

func (r *fakeResolver) Refresh() {
	r.mu.Lock()
	r.refreshes++
	r.mu.Unlock()
}

func (r *fakeResolver) refreshed() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.refreshes
}

// fakeHelper is the root helper: approvals, and a session per open
// interface that enforces them the way the real helper does.
type fakeHelper struct {
	mu         sync.Mutex
	approvals  []helper.Approval
	policy     *helper.Policy
	inspectErr error
	// inspectHook, when set, runs first in Inspect and may block on ctx.
	inspectHook func(ctx context.Context) error
	// openErr, when set, is what Open answers.
	openErr  error
	warning  string
	log      []string
	sessions map[string]*fakeSession
	opens    map[string]int
}

func newFakeHelper() *fakeHelper {
	return &fakeHelper{sessions: map[string]*fakeSession{}, opens: map[string]int{}}
}

func (h *fakeHelper) record(format string, args ...any) {
	h.mu.Lock()
	h.log = append(h.log, fmt.Sprintf(format, args...))
	h.mu.Unlock()
}

func (h *fakeHelper) calls() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return slices.Clone(h.log)
}

func (h *fakeHelper) approve(approvals ...helper.Approval) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, a := range approvals {
		h.approvals = slices.DeleteFunc(h.approvals, func(old helper.Approval) bool { return old.Interface == a.Interface })
		h.approvals = append(h.approvals, a)
	}
}

func (h *fakeHelper) revoke(iface string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.approvals = slices.DeleteFunc(h.approvals, func(old helper.Approval) bool { return old.Interface == iface })
}

func (h *fakeHelper) opened(iface string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.opens[iface]
}

// session returns the open session of an interface, or nil.
func (h *fakeHelper) session(iface string) *fakeSession {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.sessions[iface]
}

func (h *fakeHelper) Inspect(ctx context.Context) (helper.Status, error) {
	if hook := h.inspectHook; hook != nil {
		if err := hook(ctx); err != nil {
			return helper.Status{}, err
		}
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.inspectErr != nil {
		return helper.Status{}, h.inspectErr
	}
	return helper.Status{AllowedUID: testUID, Networks: slices.Clone(h.approvals), Policy: h.policy}, nil
}

func (h *fakeHelper) Open(_ context.Context, iface string, want *helper.Approval) (Session, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.opens[iface]++
	if h.openErr != nil {
		return nil, h.openErr
	}
	// The helper's own decision between exact approvals and the policy.
	cfg := helper.Config{Version: helper.ConfigVersion, AllowedUID: testUID, Networks: h.approvals, Policy: h.policy}
	approval, byPolicy, _, err := cfg.Grant(iface, want)
	if err != nil {
		return nil, &helper.Error{Code: helper.CodeNotApproved, Message: err.Error()}
	}
	if h.sessions[iface] != nil {
		return nil, &helper.Error{Code: helper.CodeBusy, Message: "interface " + iface + " already has a session"}
	}
	s := &fakeSession{h: h, iface: iface, approval: approval, done: make(chan struct{}), dev: newFakeDevice(iface)}
	h.sessions[iface] = s
	if byPolicy {
		h.log = append(h.log, "open "+iface+" by policy")
	} else {
		h.log = append(h.log, "open "+iface)
	}
	return s, nil
}

type fakeSession struct {
	h        *fakeHelper
	iface    string
	approval helper.Approval
	done     chan struct{}
	once     sync.Once
	dev      *fakeDevice

	mu      sync.Mutex
	applied bool
	warning string
	site    *fakeDevice
}

func (s *fakeSession) Device() connect.Device { return s.dev }

// OpenSite enforces the approval's Site the way the helper does.
func (s *fakeSession) OpenSite(local, remote []netip.Prefix) (connect.Device, error) {
	approved := s.approval.Site
	if approved == nil {
		s.h.record("refuse site %s", s.iface)
		return nil, &helper.Error{Code: helper.CodeNotApproved, Message: "no administrator approved site routing for " + s.iface}
	}
	inside := func(outer []netip.Prefix, inner netip.Prefix) bool {
		return slices.ContainsFunc(outer, func(p netip.Prefix) bool { return p.Bits() <= inner.Bits() && p.Contains(inner.Addr()) })
	}
	for _, n := range local {
		if !inside(approved.LocalNetworks, n) {
			return nil, &helper.Error{Code: helper.CodeRefused, Message: "local network outside the approval"}
		}
	}
	for _, n := range remote {
		if !inside(approved.RemoteNetworks, n) {
			return nil, &helper.Error{Code: helper.CodeRefused, Message: "remote network outside the approval"}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.site != nil {
		return nil, &helper.Error{Code: helper.CodeBusy, Message: "already open"}
	}
	s.site = newFakeDevice(approved.Interface)
	s.h.record("site %s %v %v", approved.Interface, local, remote)
	return s.site, nil
}

func (s *fakeSession) siteDevice() *fakeDevice {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.site
}

func (s *fakeSession) Apply(nw connect.Network) error {
	if err := s.approval.Check(nw); err != nil {
		s.h.record("refuse %s", s.iface)
		return &helper.Error{Code: helper.CodeRefused, Message: s.iface + ": " + err.Error()}
	}
	s.h.mu.Lock()
	warning := s.h.warning
	s.h.mu.Unlock()
	s.mu.Lock()
	s.applied, s.warning = true, warning
	s.mu.Unlock()
	s.h.record("apply %s %s", s.iface, nw.Address)
	return nil
}

func (s *fakeSession) Clear(connect.Network) error {
	s.mu.Lock()
	s.applied, s.warning = false, ""
	s.mu.Unlock()
	s.h.record("clear %s", s.iface)
	return nil
}

func (s *fakeSession) Warning() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.warning
}

func (s *fakeSession) isApplied() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.applied
}

func (s *fakeSession) Done() <-chan struct{} { return s.done }

// end is the helper going away under the session.
func (s *fakeSession) end() { s.once.Do(func() { close(s.done) }) }

func (s *fakeSession) Close() error {
	s.end()
	s.dev.Close()
	if site := s.siteDevice(); site != nil {
		site.Close()
	}
	s.h.mu.Lock()
	if s.h.sessions[s.iface] == s {
		delete(s.h.sessions, s.iface)
	}
	s.h.log = append(s.h.log, "close "+s.iface)
	s.h.mu.Unlock()
	return nil
}

// fakeDevice is a TUN device whose reads block until it is closed and
// whose writes are kept.
type fakeDevice struct {
	name   string
	closed chan struct{}
	once   sync.Once

	mu      sync.Mutex
	written [][]byte
}

func newFakeDevice(name string) *fakeDevice {
	return &fakeDevice{name: name, closed: make(chan struct{})}
}

func (d *fakeDevice) Read([][]byte, []int, int) (int, error) {
	<-d.closed
	return 0, os.ErrClosed
}

func (d *fakeDevice) Write(bufs [][]byte, offset int) (int, error) {
	select {
	case <-d.closed:
		return 0, os.ErrClosed
	default:
	}
	d.mu.Lock()
	for _, b := range bufs {
		d.written = append(d.written, slices.Clone(b[offset:]))
	}
	d.mu.Unlock()
	return len(bufs), nil
}

func (d *fakeDevice) packets() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.written)
}

func (d *fakeDevice) isClosed() bool {
	select {
	case <-d.closed:
		return true
	default:
		return false
	}
}

func (d *fakeDevice) File() *os.File             { return nil }
func (d *fakeDevice) MTU() (int, error)          { return 1280, nil }
func (d *fakeDevice) Name() (string, error)      { return d.name, nil }
func (d *fakeDevice) Events() <-chan wgtun.Event { return nil }
func (d *fakeDevice) BatchSize() int             { return 1 }
func (d *fakeDevice) Close() error               { d.once.Do(func() { close(d.closed) }); return nil }

// fakeTunnels stands in for tunnel.Run. A tunnel comes up at once: it
// applies the network its plan describes through the host it was given,
// reports it, and holds it until its context ends or the test fails it.
type fakeTunnels struct {
	mu sync.Mutex
	// starts counts runs per interface, and configs keeps each one's.
	starts  map[string]int
	configs map[string]tunnel.Config
	fails   map[string]chan error
	// extraRoutes are routes the gateway advertises beyond the plan's.
	extraRoutes map[string][]netip.Prefix
	// hold keeps a tunnel from coming up until the channel is closed.
	hold map[string]chan struct{}
	// strict makes a tunnel refuse a network with a route outside its
	// configured routes with tunnel.ErrRouteNotAllowed, as the real
	// tunnel does before the host sees the network.
	strict bool
	// down makes an interface's tunnel report the session down with the
	// error, as one that cannot reach its gateway does, and keep trying.
	down map[string]error
	// onStart, when set, runs at the start of each run with the
	// interface and the number of runs so far.
	onStart func(iface string, starts int)
}

func newFakeTunnels() *fakeTunnels {
	return &fakeTunnels{
		starts: map[string]int{}, configs: map[string]tunnel.Config{}, fails: map[string]chan error{},
		extraRoutes: map[string][]netip.Prefix{}, hold: map[string]chan struct{}{},
	}
}

func (f *fakeTunnels) started(iface string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.starts[iface]
}

func (f *fakeTunnels) config(iface string) tunnel.Config {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.configs[iface]
}

// fail ends the interface's running tunnel with err.
func (f *fakeTunnels) fail(iface string, err error) {
	f.mu.Lock()
	ch := f.fails[iface]
	f.mu.Unlock()
	ch <- err
}

func (f *fakeTunnels) advertise(iface string, routes ...netip.Prefix) {
	f.mu.Lock()
	f.extraRoutes[iface] = routes
	f.mu.Unlock()
}

// setDown makes the interface's next tunnels report err and never attach;
// nil makes them attach again.
func (f *fakeTunnels) setDown(iface string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.down == nil {
		f.down = map[string]error{}
	}
	f.down[iface] = err
}

func (f *fakeTunnels) setHold(iface string, hold chan struct{}) {
	f.mu.Lock()
	f.hold[iface] = hold
	f.mu.Unlock()
}

func (f *fakeTunnels) run(ctx context.Context, cfg tunnel.Config) error {
	fail := make(chan error, 1)
	f.mu.Lock()
	f.starts[cfg.Interface]++
	f.configs[cfg.Interface] = cfg
	f.fails[cfg.Interface] = fail
	extra := f.extraRoutes[cfg.Interface]
	hold := f.hold[cfg.Interface]
	strict, onStart, starts := f.strict, f.onStart, f.starts[cfg.Interface]
	down := f.down[cfg.Interface]
	f.mu.Unlock()
	if onStart != nil {
		onStart(cfg.Interface, starts)
	}
	if down != nil {
		cfg.Notify(tunnel.Update{Err: down})
		<-ctx.Done()
		return nil
	}
	if hold != nil {
		select {
		case <-hold:
		case <-ctx.Done():
			return nil
		}
	}

	prefix := cfg.AllowedAddresses[0]
	nw := connect.Network{
		Prefix:  prefix,
		Address: prefix.Addr().Next(),
		Routes:  append(slices.Clone(cfg.AllowedRoutes), extra...),
		MTU:     1280,
	}
	if strict {
		for _, route := range nw.Routes {
			if !slices.ContainsFunc(cfg.AllowedRoutes, func(p netip.Prefix) bool { return p.Bits() <= route.Bits() && p.Contains(route.Addr()) }) {
				cfg.Host.Clear(nw)
				return fmt.Errorf("tunnel: apply network: %w: %s", tunnel.ErrRouteNotAllowed, route)
			}
		}
	}
	if err := cfg.Host.Apply(nw); err != nil {
		cfg.Host.Clear(nw)
		return fmt.Errorf("tunnel: apply network: %w", err)
	}
	cfg.Notify(tunnel.Update{Attached: true, Network: nw, Transport: "h3", Stats: func() connect.Stats {
		return connect.Stats{PacketsOut: 7, PacketsIn: 9}
	}})
	var err error
	select {
	case <-ctx.Done():
	case err = <-fail:
	}
	if cerr := cfg.Host.Clear(nw); err == nil && ctx.Err() == nil {
		err = cerr
	}
	return err
}

// fakeControl is a project's control plane as the writer sees it: it
// records what was asked and answers with the errors a test sets.
type fakeControl struct {
	mu        sync.Mutex
	connector string
	uid       string
	// ensureErr and refreshErr fail EnsureConnector and RefreshConnector.
	ensureErr, refreshErr error
	// onRefresh, when set, runs at the start of RefreshConnector.
	onRefresh func()
	// bindErrs fails EnsureBinding per network.
	bindErrs map[string]error
	// bindings are the networks with a binding. RemoveBinding deletes one.
	bindings map[string]bool
	gateways map[string]string // the gateway each binding names
	// source is the GatewaySource EnsureBinding answers.
	source binding.GatewaySource
	// preferred is the preferredLocation EnsureBinding reports per network.
	preferred map[string]string
	removeErr error
	log       []string

	// relocations are the answers Relocate gives, in order; the last one
	// repeats. relocated records each call's arguments.
	relocations []binding.Relocation
	relocated   []relocateCall
	relocateErr error
	recovered   []string
	// placements delivers placement events: WatchPlacements calls the
	// function it was given for each value received.
	placements chan struct{}
	watched    []string
}

// relocateCall is one call of Relocate.
type relocateCall struct {
	network, served string
	tunnelDown      bool
}

func newFakeControl() *fakeControl {
	return &fakeControl{uid: "uid-1", bindErrs: map[string]error{}, bindings: map[string]bool{}}
}

func (c *fakeControl) record(call string) {
	c.log = append(c.log, call)
}

func (c *fakeControl) calls() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.log)
}

func (c *fakeControl) EnsureConnector(context.Context) (binding.ConnectorIdentity, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record("ensure-connector " + c.connector)
	if c.ensureErr != nil {
		return binding.ConnectorIdentity{}, c.ensureErr
	}
	return binding.ConnectorIdentity{Name: c.connector, UID: c.uid}, nil
}

func (c *fakeControl) RefreshConnector(context.Context) (binding.ConnectorIdentity, error) {
	c.mu.Lock()
	hook := c.onRefresh
	c.mu.Unlock()
	if hook != nil {
		hook()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record("refresh-connector " + c.connector)
	if c.refreshErr != nil {
		return binding.ConnectorIdentity{}, c.refreshErr
	}
	return binding.ConnectorIdentity{Name: c.connector, UID: c.uid}, nil
}

// EnsureBinding records the call, with the gateway chosen as
// "ensure-binding NETWORK via GATEWAY" (and "!" when explicit), then
// " create" when the join consented to a new gateway. A new binding
// names the chosen gateway, or "gw"; an existing one keeps its own.
func (c *fakeControl) EnsureBinding(_ context.Context, network string, choice binding.GatewayChoice) (binding.Joined, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	call := "ensure-binding " + network
	if choice.Name != "" {
		call += " via " + choice.Name
		if choice.Explicit {
			call += "!"
		}
	}
	if choice.Create {
		call += " create"
	}
	if choice.NoMeasure {
		call += " nomeasure"
	}
	c.record(call)
	if err := c.bindErrs[network]; err != nil {
		return binding.Joined{}, err
	}
	if c.gateways == nil {
		c.gateways = map[string]string{}
	}
	created := !c.bindings[network]
	// The writer's rule: an existing binding keeps its gateway, and an
	// explicit other one is a conflict.
	if !created && choice.Explicit && choice.Name != c.gateways[network] {
		return binding.Joined{}, &binding.GatewayConflictError{Network: network, Binding: binding.Name(network, c.connector), Gateway: c.gateways[network], Chosen: choice.Name}
	}
	if created {
		c.gateways[network] = "gw"
		if choice.Name != "" {
			c.gateways[network] = choice.Name
		}
	}
	c.bindings[network] = true
	return binding.Joined{Binding: binding.Name(network, c.connector), Gateway: c.gateways[network], Created: created, PreferredLocation: c.preferred[network],
		GatewaySource: c.source}, nil
}

func (c *fakeControl) Relocate(_ context.Context, network, served string, tunnelDown bool) (binding.Relocation, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.relocated = append(c.relocated, relocateCall{network, served, tunnelDown})
	if c.relocateErr != nil {
		return binding.Relocation{}, c.relocateErr
	}
	if len(c.relocations) == 0 {
		return binding.Relocation{}, nil
	}
	i := min(len(c.relocated), len(c.relocations)) - 1
	return c.relocations[i], nil
}

func (c *fakeControl) Recovered(network string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.recovered = append(c.recovered, network)
}

func (c *fakeControl) relocateCalls() []relocateCall {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.relocated)
}

func (c *fakeControl) WatchPlacements(ctx context.Context, gateway string, changed func()) error {
	c.mu.Lock()
	c.watched = append(c.watched, gateway)
	events := c.placements
	c.mu.Unlock()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-events:
			changed()
		}
	}
}

func (c *fakeControl) RemoveBinding(_ context.Context, network string) (bool, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.record("remove-binding " + network)
	if c.removeErr != nil {
		return false, c.removeErr
	}
	had := c.bindings[network]
	delete(c.bindings, network)
	return had, nil
}

// env is a daemon over fakes.
type env struct {
	t        *testing.T
	dir      string
	resolver *fakeResolver
	control  *fakeControl
	helper   *fakeHelper
	tunnels  *fakeTunnels
	d        *Daemon
	// forward and sites are the daemon's ForwardNetworks and SiteNetworks,
	// and siteInterval its SiteInterval.
	forward, sites []netip.Prefix
	siteInterval   time.Duration
	// rustImportFailure is the daemon's RustImportFailure.
	rustImportFailure string
	// backoff, when set, replaces the short test backoff.
	backoff Backoff
	// defaultCredentials is the daemon's DefaultCredentialsFile, and log,
	// when set, its logger.
	defaultCredentials string
	log                *slog.Logger
	// configs are the ResolverConfigs the daemon built resolvers from.
	mu      sync.Mutex
	configs []ResolverConfig
	// onResolver, when set, runs each time the daemon builds a resolver.
	onResolver func()
	// attachments counts the attachments joins started. A join starts one
	// before it waits, so the count is exact when Join returns.
	attachments atomic.Int32
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: t.TempDir(), resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels()}
	e.start()
	return e
}

// newSiteEnv is newEnv for a site router that forwards to forward and lets
// those hosts reach sites.
func newSiteEnv(t *testing.T, forward, sites []netip.Prefix) *env {
	t.Helper()
	e := &env{
		t: t, dir: t.TempDir(), resolver: newFakeResolver(), control: newFakeControl(), helper: newFakeHelper(), tunnels: newFakeTunnels(),
		forward: forward, sites: sites, siteInterval: 5 * time.Millisecond,
	}
	e.start()
	return e
}

// start opens a daemon on the environment's state directory, as a process
// start does.
func (e *env) start() {
	e.t.Helper()
	d, err := New(Options{
		StateDir:     e.dir,
		HelperSocket: "/var/lib/datum-connect-network-1000/connectd.sock",
		Helper:       e.helper,
		NewResolver: func(cfg ResolverConfig) (Resolver, error) {
			e.mu.Lock()
			e.configs = append(e.configs, cfg)
			hook := e.onResolver
			e.mu.Unlock()
			if hook != nil {
				hook()
			}
			if cfg.HelperPath == "" && cfg.Tokens == nil {
				return nil, errors.New("binding: the datumctl helper must have an absolute path")
			}
			return e.resolver, nil
		},
		NewControlPlane: func(cfg ResolverConfig) (ControlPlane, error) {
			if len(cfg.PublicKey) != ed25519.PublicKeySize {
				return nil, errors.New("binding: the Connector public key must be an Ed25519 public key")
			}
			e.control.mu.Lock()
			e.control.connector = cfg.Connector
			e.control.mu.Unlock()
			return e.control, nil
		},
		RunTunnel: e.tunnels.run,
		UID:       testUID,
		Backoff:   cmp.Or(e.backoff, Backoff{Initial: 5 * time.Millisecond, Max: 20 * time.Millisecond}),
		JoinWait:  5 * time.Second,
		Logger:    cmp.Or(e.log, slog.New(slog.NewTextHandler(io.Discard, nil))),

		DefaultCredentialsFile: e.defaultCredentials,

		ForwardNetworks: e.forward,
		SiteNetworks:    e.sites,
		SiteInterval:    e.siteInterval,

		RustImportFailure: e.rustImportFailure,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	e.d = d
	d.attachmentStarted = func() { e.attachments.Add(1) }
	d.Start(context.Background())
	e.t.Cleanup(d.Close)
}

func (e *env) lastConfig() ResolverConfig {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.configs[len(e.configs)-1]
}

var testSession = &localapi.DatumctlSession{HelperPath: "/usr/bin/datumctl", Session: "me@example.com", APIEndpoint: "https://api.example.com"}

func (e *env) up() localapi.ProjectStatus {
	e.t.Helper()
	status, err := e.d.Up(context.Background(), localapi.UpRequest{Project: testProject, Name: "laptop", Auth: "auto", Session: testSession})
	if err != nil {
		e.t.Fatalf("Up: %v", err)
	}
	return status
}

// network publishes a plan, approves exactly what it needs and returns its
// interface.
func (e *env) network(plan binding.Plan) string {
	e.t.Helper()
	e.resolver.set(plan)
	iface := InterfaceName(testProject, plan.Network)
	approval, err := approvalFor(iface, plan, e.forward, e.sites)
	if err != nil {
		e.t.Fatal(err)
	}
	e.helper.approve(approval)
	return iface
}

func (e *env) join(network string) localapi.Network {
	e.t.Helper()
	joined, err := e.d.Join(context.Background(), testProject, network, localapi.JoinOptions{})
	if err != nil {
		e.t.Fatalf("Join(%s): %v", network, err)
	}
	return joined
}

// status returns one network's entry of the project status.
func (e *env) status(network string) localapi.Network {
	e.t.Helper()
	status, err := e.d.Status(context.Background(), testProject)
	if err != nil {
		e.t.Fatal(err)
	}
	for _, n := range status.Networks {
		if n.Network == network {
			return n
		}
	}
	return localapi.Network{}
}

// eventually waits for a condition the daemon reaches on its own.
func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

func (e *env) waitState(network, state string) localapi.Network {
	e.t.Helper()
	var got localapi.Network
	eventually(e.t, network+" to be "+state, func() bool {
		got = e.status(network)
		return got.State == state
	})
	return got
}

func apiCode(err error) string {
	var api *localapi.Error
	if errors.As(err, &api) {
		return api.Code
	}
	return ""
}
