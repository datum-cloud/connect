//go:build linux

package helper

import (
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// resolverRoutes returns the main-table routes to the resolver, by the name
// of the interface that carries them.
func resolverRoutes(t *testing.T, resolver netip.Addr) map[string]netlink.Route {
	t.Helper()
	routes, err := netlink.RouteListFiltered(netlink.FAMILY_V6,
		&netlink.Route{Table: unix.RT_TABLE_MAIN, Protocol: resolverRouteProtocol}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_PROTOCOL)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]netlink.Route{}
	for _, r := range routes {
		if r.Dst == nil || !r.Dst.IP.Equal(resolver.AsSlice()) {
			continue
		}
		link, err := netlink.LinkByIndex(r.LinkIndex)
		if err != nil {
			t.Fatal(err)
		}
		got[link.Attrs().Name] = r
	}
	return got
}

// TestKernelResolverRoutes applies the resolver route on two real
// interfaces, clears one, and checks the other keeps its route and metric.
// It needs root and /dev/net/tun and is skipped without them.
func TestKernelResolverRoutes(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("needs /dev/net/tun")
	}
	dir := t.TempDir()
	backend, err := NewKernelBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	router := backend.(ResolverRouter)
	resolver := netip.MustParseAddr("fd53::53")

	type nic struct {
		name string
		src  netip.Addr
	}
	nics := []nic{
		{"dcrrtest0", netip.MustParseAddr("fd7a:115c:a1e0::1")},
		{"dcrrtest1", netip.MustParseAddr("fd7a:115c:a1e2::1")},
	}
	for _, n := range nics {
		iface, err := backend.Create(n.name, MinMTU)
		if err != nil {
			t.Skipf("cannot create a TUN interface: %v", err)
		}
		defer iface.Close()
		link, err := netlink.LinkByName(n.name)
		if err != nil {
			t.Fatal(err)
		}
		if err := netlink.LinkSetUp(link); err != nil {
			t.Fatal(err)
		}
		addr, err := netlink.ParseAddr(n.src.String() + "/128")
		if err != nil {
			t.Fatal(err)
		}
		// A tentative address cannot be a route's source.
		addr.Flags = unix.IFA_F_NODAD
		if err := netlink.AddrAdd(link, addr); err != nil {
			t.Fatalf("address %s: %v", n.name, err)
		}
	}
	// A route this helper left behind must not outlive the test.
	defer func() {
		for _, n := range nics {
			router.ClearResolverRoute(n.name, resolver)
		}
	}()

	for _, n := range nics {
		if err := router.ApplyResolverRoute(n.name, n.src, resolver); err != nil {
			t.Fatalf("ApplyResolverRoute(%s): %v", n.name, err)
		}
	}
	// Applying the same route again is not an error.
	if err := router.ApplyResolverRoute(nics[0].name, nics[0].src, resolver); err != nil {
		t.Fatalf("ApplyResolverRoute again: %v", err)
	}
	got := resolverRoutes(t, resolver)
	for _, n := range nics {
		link, _ := netlink.LinkByName(n.name)
		r, ok := got[n.name]
		if !ok {
			t.Fatalf("%s has no route to the resolver; routes: %v", n.name, got)
		}
		if want := resolverMetric(link.Attrs().Index); r.Priority != want {
			t.Errorf("%s metric = %d, want %d", n.name, r.Priority, want)
		}
	}

	if err := router.ClearResolverRoute(nics[0].name, resolver); err != nil {
		t.Fatalf("ClearResolverRoute: %v", err)
	}
	got = resolverRoutes(t, resolver)
	if _, ok := got[nics[0].name]; ok {
		t.Errorf("%s kept its route after it was cleared", nics[0].name)
	}
	link1, _ := netlink.LinkByName(nics[1].name)
	r, ok := got[nics[1].name]
	if !ok {
		t.Fatalf("clearing %s removed the route of %s", nics[0].name, nics[1].name)
	}
	if want := resolverMetric(link1.Attrs().Index); r.Priority != want {
		t.Errorf("%s metric = %d after the other was cleared, want %d", nics[1].name, r.Priority, want)
	}
	// Clearing what is not there succeeds.
	if err := router.ClearResolverRoute(nics[0].name, resolver); err != nil {
		t.Errorf("ClearResolverRoute twice: %v", err)
	}

	// A route another party owns blocks the add.
	foreign := resolverRoute(link1.Attrs().Index, netip.Addr{}, resolver)
	if err := router.ClearResolverRoute(nics[1].name, resolver); err != nil {
		t.Fatal(err)
	}
	foreign.Src, foreign.Protocol, foreign.Priority = nil, unix.RTPROT_STATIC, 50
	if err := netlink.RouteAdd(&foreign); err != nil {
		t.Fatalf("add a foreign route: %v", err)
	}
	defer netlink.RouteDel(&foreign)
	if err := router.ApplyResolverRoute(nics[0].name, nics[0].src, resolver); err == nil || !strings.Contains(err.Error(), "refusing") {
		t.Errorf("ApplyResolverRoute over a foreign route = %v, want a refusal", err)
	}
}
