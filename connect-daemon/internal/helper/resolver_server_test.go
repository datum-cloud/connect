//go:build linux || darwin

package helper

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"

	"go.datum.net/connect-daemon/internal/hostdns"
	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
)

// routingBackend is a fake backend that, like the Linux one, keeps the
// resolver's host route per interface.
type routingBackend struct {
	*fakeBackend
	// resolvers maps an interface to the resolver routes it holds, and applied
	// to the routes the last Apply gave it.
	resolvers map[string][]netip.Addr
	applied   map[string][]netip.Prefix
}

func newRoutingBackend() *routingBackend {
	return &routingBackend{fakeBackend: newFakeBackend(), resolvers: map[string][]netip.Addr{}, applied: map[string][]netip.Prefix{}}
}

func (b *routingBackend) Apply(name string, nw connect.Network, policy netconfig.RoutePolicy) error {
	b.mu.Lock()
	b.applied[name] = slices.Clone(nw.Routes)
	b.mu.Unlock()
	return b.fakeBackend.Apply(name, nw, policy)
}

func (b *routingBackend) ApplyResolverRoute(name string, src, resolver netip.Addr) error {
	b.mu.Lock()
	b.resolvers[name] = []netip.Addr{resolver}
	b.mu.Unlock()
	b.record("resolver-route %s %s %s", name, src, resolver)
	return nil
}

func (b *routingBackend) ClearResolverRoute(name string, resolver netip.Addr) error {
	b.mu.Lock()
	delete(b.resolvers, name)
	b.mu.Unlock()
	b.record("resolver-unroute %s %s", name, resolver)
	return nil
}

func (b *routingBackend) holds(name string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.resolvers[name]) > 0
}

// secondApproval is a network of another project: its own address space and
// routes, and the same resolver.
func secondApproval() Approval {
	return Approval{
		Interface:       "dcsecond",
		AddressPrefixes: prefixes("fd30:1::6:0:0/96"),
		Routes:          prefixes("fd30:1::/48", "fd53::53/128"),
		MTU:             1400,
		DNS:             &DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{"other.internal"}},
	}
}

func secondNetwork() connect.Network {
	return connect.Network{
		Prefix:  netip.MustParsePrefix("fd30:1::6:0:0/96"),
		Address: netip.MustParseAddr("fd30:1::6:0:1"),
		Routes:  prefixes("fd30:1::/48", "fd53::53/128"),
		MTU:     1280,
	}
}

func startRouting(t *testing.T, approvals ...Approval) (*harness, *routingBackend) {
	t.Helper()
	rb := newRoutingBackend()
	h := startHarnessWith(t, func(h *harness) {
		h.backend = rb.fakeBackend
		h.server.Backend = rb
	}, approvals...)
	return h, rb
}

func TestTwoNetworksShareTheResolver(t *testing.T) {
	first, second := dnsApproval(), secondApproval()
	h, rb := startRouting(t, first, second)
	sa, sb := h.open(first.Interface), h.open(second.Interface)

	if err := sa.Apply(testNetwork()); err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if err := sb.Apply(secondNetwork()); err != nil {
		t.Fatalf("second Apply with the same resolver and disjoint prefixes: %v", err)
	}

	// Each interface holds its own resolver route, and netconfig never sees
	// the shared route, which it would refuse on the second interface.
	for _, name := range []string{first.Interface, second.Interface} {
		if !rb.holds(name) {
			t.Errorf("%s holds no route to the resolver", name)
		}
		if slices.Contains(rb.applied[name], netip.MustParsePrefix("fd53::53/128")) {
			t.Errorf("%s: the resolver's host route went through Apply: %v", name, rb.applied[name])
		}
	}
	if len(rb.applied[first.Interface]) != 1 || len(rb.applied[second.Interface]) != 1 {
		t.Errorf("each interface should still apply its own prefix: %v", rb.applied)
	}

	// Each interface's DNS is its own domains, and its route is its own.
	calls := rb.calls()
	for _, want := range []string{
		"resolver-route " + first.Interface + " fd20:db8:4c::6:0:1 fd53::53",
		"dns " + first.Interface + " fd53::53 datum.internal",
		"resolver-route " + second.Interface + " fd30:1::6:0:1 fd53::53",
		"dns " + second.Interface + " fd53::53 other.internal",
	} {
		if !slices.Contains(calls, want) {
			t.Errorf("missing call %q in %q", want, calls)
		}
	}
	for _, call := range calls {
		if strings.HasPrefix(call, "dns "+first.Interface) && strings.Contains(call, "other.internal") ||
			strings.HasPrefix(call, "dns "+second.Interface) && strings.Contains(call, "datum.internal") {
			t.Errorf("DNS for one network went to the other's interface: %q", call)
		}
	}
	// The route goes in before the DNS that depends on it.
	if r, d := slices.Index(calls, "resolver-route "+second.Interface+" fd30:1::6:0:1 fd53::53"), slices.Index(calls, "dns "+second.Interface+" fd53::53 other.internal"); r > d {
		t.Errorf("DNS was set before the route to its resolver: %q", calls)
	}
}

func TestRealOverlapsStillRefusedWithSharedResolver(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Approval, *connect.Network)
	}{
		{"overlapping route", func(a *Approval, nw *connect.Network) {
			a.Routes = prefixes("fd20:db8:4c:1::/64", "fd53::53/128")
			nw.Routes = a.Routes
		}},
		{"address in the other's routes", func(a *Approval, nw *connect.Network) {
			a.AddressPrefixes = prefixes("fd20:db8:4c::7:0:0/96")
			nw.Prefix = netip.MustParsePrefix("fd20:db8:4c::7:0:0/96")
			nw.Address = netip.MustParseAddr("fd20:db8:4c::7:0:1")
		}},
		{"wider route over the resolver", func(a *Approval, nw *connect.Network) {
			a.Routes = prefixes("fd30:1::/48", "fd53::/32", "fd53::53/128")
			nw.Routes = a.Routes
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			second := secondApproval()
			nw := secondNetwork()
			tt.change(&second, &nw)
			h, rb := startRouting(t, dnsApproval(), second)
			sa, sb := h.open(dnsApproval().Interface), h.open(second.Interface)
			if err := sa.Apply(testNetwork()); err != nil {
				t.Fatal(err)
			}
			if err := sb.Apply(nw); !errors.Is(err, ErrBusy) {
				t.Fatalf("overlapping Apply = %v, want ErrBusy", err)
			}
			if rb.holds(second.Interface) {
				t.Error("a refused network got a resolver route")
			}
		})
	}
}

func TestSharedResolverNeedsDNSOnBothAndABackendThatCanRoute(t *testing.T) {
	t.Run("approval without DNS", func(t *testing.T) {
		second := secondApproval()
		second.DNS = nil
		h, _ := startRouting(t, dnsApproval(), second)
		sa, sb := h.open(dnsApproval().Interface), h.open(second.Interface)
		if err := sa.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		if err := sb.Apply(secondNetwork()); !errors.Is(err, ErrBusy) {
			t.Fatalf("Apply without per-link DNS = %v, want ErrBusy", err)
		}
	})
	t.Run("backend without resolver routes", func(t *testing.T) {
		h := startHarness(t, dnsApproval(), secondApproval())
		sa, sb := h.open(dnsApproval().Interface), h.open(secondApproval().Interface)
		if err := sa.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		if err := sb.Apply(secondNetwork()); !errors.Is(err, ErrBusy) {
			t.Fatalf("Apply on a backend that cannot route per interface = %v, want ErrBusy", err)
		}
	})
}

func TestLeavingOneNetworkKeepsTheOthersResolver(t *testing.T) {
	first, second := dnsApproval(), secondApproval()
	h, rb := startRouting(t, first, second)
	sa, sb := h.open(first.Interface), h.open(second.Interface)
	if err := sa.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	if err := sb.Apply(secondNetwork()); err != nil {
		t.Fatal(err)
	}
	before := len(rb.calls())

	if err := sa.Clear(testNetwork()); err != nil {
		t.Fatal(err)
	}
	if rb.holds(first.Interface) {
		t.Error("the cleared network kept its resolver route")
	}
	if !rb.holds(second.Interface) {
		t.Error("clearing one network removed the other's resolver route")
	}
	for _, call := range rb.calls()[before:] {
		if strings.Contains(call, second.Interface) {
			t.Errorf("clearing %s touched %s: %q", first.Interface, second.Interface, call)
		}
	}
	calls := rb.calls()
	if !slices.Contains(calls, "cleardns "+first.Interface) || slices.Contains(calls, "cleardns "+second.Interface) {
		t.Errorf("DNS clears = %q, want only %s", calls, first.Interface)
	}

	// The cleared network may come back while the other stays.
	if err := sa.Apply(testNetwork()); err != nil {
		t.Fatalf("Apply again after clearing: %v", err)
	}
	if !rb.holds(first.Interface) || !rb.holds(second.Interface) {
		t.Error("both interfaces should hold a resolver route again")
	}

	// Ending a session drops its route before its interface.
	sb.Close()
	rb.wait(t, fmt.Sprintf("resolver-unroute %s fd53::53", second.Interface))
	rb.wait(t, "delete "+second.Interface)
	if !rb.holds(first.Interface) {
		t.Error("ending one session removed the other's resolver route")
	}
}

func TestResolverRouteDroppedWhenNetworkStopsCarryingIt(t *testing.T) {
	h, rb := startRouting(t, dnsApproval())
	s := h.open(dnsApproval().Interface)
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	narrow := testNetwork()
	narrow.Routes = prefixes("fd20:db8:4c::/48")
	if err := s.Apply(narrow); err != nil {
		t.Fatal(err)
	}
	if rb.holds(dnsApproval().Interface) {
		t.Error("the resolver route stayed after the network stopped carrying it")
	}
}

// noResolvedBackend is a routing backend on a host without systemd-resolved:
// DNS for the named interfaces reports it is unsupported.
type noResolvedBackend struct {
	*routingBackend
	dmu         sync.Mutex
	unsupported map[string]bool
	// block, when set for an interface, holds its ApplyDNS: entered is
	// closed when the call starts and it returns once release is closed.
	block map[string]*dnsGate
	// routeErr fails ApplyResolverRoute for the interface.
	routeErr map[string]error
}

type dnsGate struct{ entered, release chan struct{} }

func (b *noResolvedBackend) setUnsupported(name string, v bool) {
	b.dmu.Lock()
	b.unsupported[name] = v
	b.dmu.Unlock()
}

func (b *noResolvedBackend) ApplyResolverRoute(name string, src, resolver netip.Addr) error {
	b.dmu.Lock()
	err := b.routeErr[name]
	b.dmu.Unlock()
	if err != nil {
		return err
	}
	return b.routingBackend.ApplyResolverRoute(name, src, resolver)
}

func (b *noResolvedBackend) ApplyDNS(ctx context.Context, name string, dns DNS) error {
	b.dmu.Lock()
	gate, unsupported := b.block[name], b.unsupported[name]
	b.dmu.Unlock()
	if gate != nil {
		close(gate.entered)
		<-gate.release
	}
	if unsupported {
		return &hostdns.UnsupportedError{Reason: "systemd-resolved is not running", Resolver: dns.Resolver, Domains: dns.Domains}
	}
	return b.routingBackend.ApplyDNS(ctx, name, dns)
}

func startNoResolved(t *testing.T, unsupported []string, approvals ...Approval) (*harness, *noResolvedBackend) {
	t.Helper()
	b := &noResolvedBackend{routingBackend: newRoutingBackend(), unsupported: map[string]bool{}, block: map[string]*dnsGate{}, routeErr: map[string]error{}}
	for _, n := range unsupported {
		b.unsupported[n] = true
	}
	h := startHarnessWith(t, func(h *harness) {
		h.backend = b.fakeBackend
		h.server.Backend = b
	}, approvals...)
	return h, b
}

func TestSharedResolverNeedsPerLinkDNSOnEverySession(t *testing.T) {
	first, second := dnsApproval(), secondApproval()
	t.Run("second cannot set DNS", func(t *testing.T) {
		h, b := startNoResolved(t, []string{second.Interface}, first, second)
		sa, sb := h.open(first.Interface), h.open(second.Interface)
		if err := sa.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		err := sb.Apply(secondNetwork())
		if !errors.Is(err, ErrBusy) {
			t.Fatalf("Apply = %v, want ErrBusy", err)
		}
		if !strings.Contains(err.Error(), "systemd-resolved") {
			t.Errorf("the error does not say what is needed: %v", err)
		}
		if b.holds(second.Interface) {
			t.Error("the refused network kept its resolver route")
		}
		if !b.holds(first.Interface) {
			t.Error("refusing the second network removed the first's resolver route")
		}
		if !slices.Contains(b.calls(), "clear "+second.Interface+" fd30:1::6:0:1") {
			t.Errorf("the refused network was not cleared: %q", b.calls())
		}
	})
	t.Run("first has no DNS", func(t *testing.T) {
		h, b := startNoResolved(t, []string{first.Interface}, first, second)
		sa, sb := h.open(first.Interface), h.open(second.Interface)
		if err := sa.Apply(testNetwork()); err != nil {
			t.Fatalf("a single network without systemd-resolved must still apply: %v", err)
		}
		if !b.holds(first.Interface) {
			t.Error("the single network has no resolver route")
		}
		err := sb.Apply(secondNetwork())
		if !errors.Is(err, ErrBusy) || !strings.Contains(err.Error(), "systemd-resolved") {
			t.Fatalf("Apply = %v, want ErrBusy naming systemd-resolved", err)
		}
		if b.holds(second.Interface) {
			t.Error("the refused network got a resolver route")
		}
	})
}

func TestSharedResolverRefusesOverlappingDomains(t *testing.T) {
	for _, domain := range []string{"datum.internal", "sub.datum.internal"} {
		t.Run(domain, func(t *testing.T) {
			second := secondApproval()
			second.DNS.Domains = []string{domain}
			h, rb := startRouting(t, dnsApproval(), second)
			sa, sb := h.open(dnsApproval().Interface), h.open(second.Interface)
			if err := sa.Apply(testNetwork()); err != nil {
				t.Fatal(err)
			}
			if err := sb.Apply(secondNetwork()); !errors.Is(err, ErrBusy) {
				t.Fatalf("Apply = %v, want ErrBusy", err)
			}
			if rb.holds(second.Interface) {
				t.Error("a refused network got a resolver route")
			}
		})
	}
}

func TestDomainsOverlap(t *testing.T) {
	tests := []struct {
		a, b []string
		want bool
	}{
		{[]string{"a.internal"}, []string{"b.internal"}, false},
		{[]string{"a.internal"}, []string{"a.internal"}, true},
		{[]string{"x.a.internal"}, []string{"a.internal"}, true},
		{[]string{"a.internal"}, []string{"x.a.internal."}, true},
		{[]string{"A.internal"}, []string{"a.INTERNAL"}, true},
		{[]string{"xa.internal"}, []string{"a.internal"}, false},
		{[]string{"a.internal", "b.internal"}, []string{"c.internal", "x.b.internal"}, true},
	}
	for _, tt := range tests {
		if got := domainsOverlap(tt.a, tt.b); got != tt.want {
			t.Errorf("domainsOverlap(%v, %v) = %v, want %v", tt.a, tt.b, got, tt.want)
		}
	}
}

// A second network that arrives while the first one's DNS is still being
// set is refused, and when that DNS then fails, only one route remains.
func TestSharedResolverRefusedWhileFirstDNSInFlight(t *testing.T) {
	first, second := dnsApproval(), secondApproval()
	h, b := startNoResolved(t, []string{first.Interface}, first, second)
	gate := &dnsGate{entered: make(chan struct{}), release: make(chan struct{})}
	b.block[first.Interface] = gate
	sa, sb := h.open(first.Interface), h.open(second.Interface)

	done := make(chan error, 1)
	go func() { done <- sa.Apply(testNetwork()) }()
	<-gate.entered
	err := sb.Apply(secondNetwork())
	close(gate.release)
	if !errors.Is(err, ErrBusy) {
		t.Fatalf("Apply while the first network's DNS is in flight = %v, want ErrBusy", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("first Apply: %v", err)
	}
	if !b.holds(first.Interface) || b.holds(second.Interface) {
		t.Errorf("resolver routes: first %v, second %v; want only the first", b.holds(first.Interface), b.holds(second.Interface))
	}
}

// When the first network's DNS fails on a later apply while another network
// shares the resolver, the apply is refused and the other keeps its route.
func TestSharedResolverRefusesReapplyWhenDNSFails(t *testing.T) {
	first, second := dnsApproval(), secondApproval()
	h, b := startNoResolved(t, nil, first, second)
	sa, sb := h.open(first.Interface), h.open(second.Interface)
	if err := sa.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	if err := sb.Apply(secondNetwork()); err != nil {
		t.Fatal(err)
	}
	b.setUnsupported(first.Interface, true)
	if err := sa.Apply(testNetwork()); !errors.Is(err, ErrBusy) {
		t.Fatalf("re-apply without DNS = %v, want ErrBusy", err)
	}
	if b.holds(first.Interface) || !b.holds(second.Interface) {
		t.Errorf("resolver routes: first %v, second %v; want only the second", b.holds(first.Interface), b.holds(second.Interface))
	}
}

// A network whose resolver route cannot be installed is cleared again, not
// left applied without the route.
func TestFailedResolverRouteClearsTheNetwork(t *testing.T) {
	first := dnsApproval()
	h, b := startNoResolved(t, nil, first)
	b.routeErr[first.Interface] = errors.New("netlink refused")
	s := h.open(first.Interface)
	if err := s.Apply(testNetwork()); err == nil {
		t.Fatal("Apply succeeded without its resolver route")
	}
	if want := "clear " + first.Interface + " " + testNetwork().Address.String(); !slices.Contains(b.calls(), want) {
		t.Errorf("missing %q in %q", want, b.calls())
	}
}
