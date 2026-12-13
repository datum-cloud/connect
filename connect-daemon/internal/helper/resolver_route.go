package helper

import (
	"net/netip"
	"slices"

	"go.datum.net/connect-go"
)

// ResolverRouter is a Backend that can give every interface its own route
// to the private resolver, so networks that all use the same resolver
// address can be applied side by side. Every network routes that address,
// and a host holds one route to an address per metric, so the netconfig
// route the first network installs would refuse the second.
//
// A backend that implements it also sets host DNS per interface, so each
// network's queries for its own domains are bound to its own interface and
// find its own route. The server hands such a backend the network without
// the resolver's host route and asks for that route here. A backend that
// does not implement it keeps the old rule: networks that share the
// resolver address overlap, and one applies at a time.
type ResolverRouter interface {
	// ApplyResolverRoute routes the resolver's host address out of the
	// named interface, with a metric no other interface's route to it
	// shares, and with src as the source address. Applying it again
	// replaces the route.
	ApplyResolverRoute(name string, src, resolver netip.Addr) error
	// ClearResolverRoute removes the route ApplyResolverRoute installed on
	// the interface and leaves every other interface's route alone. It
	// succeeds when there is none.
	ClearResolverRoute(name string, resolver netip.Addr) error
}

// resolverHostRoute returns the resolver's host route when the approval has
// DNS and the network carries that exact route. A resolver reached only
// through a wider route is not a shared route: the wider one is the
// network's own.
func resolverHostRoute(dns *DNS, nw connect.Network) (netip.Prefix, bool) {
	if dns == nil {
		return netip.Prefix{}, false
	}
	p := netip.PrefixFrom(dns.Resolver, dns.Resolver.BitLen())
	return p, slices.Contains(nw.Routes, p)
}

// withoutRoute returns nw without the route p. It never changes nw.
func withoutRoute(nw connect.Network, p netip.Prefix) connect.Network {
	nw.Routes = slices.DeleteFunc(slices.Clone(nw.Routes), func(r netip.Prefix) bool { return r == p })
	return nw
}

// overlapsSharingResolver is overlaps for two networks that each carry the
// resolver's host route. That route alone may be on both. Everything else
// must still be disjoint: the rest of the routes, the addresses, and any
// wider route of one network that takes in the resolver the other one
// routes.
func overlapsSharingResolver(a, b connect.Network, resolver netip.Addr) bool {
	host := netip.PrefixFrom(resolver, resolver.BitLen())
	a, b = withoutRoute(a, host), withoutRoute(b, host)
	for _, nw := range []connect.Network{a, b} {
		if nw.Address == resolver || slices.ContainsFunc(nw.Routes, func(r netip.Prefix) bool { return r.Contains(resolver) }) {
			return true
		}
	}
	return overlaps(a, b)
}

// resolverMetricBase is the kernel's default IPv6 route metric. Adding the
// interface index gives each interface its own metric, so the routes to the
// resolver never collide, and the lowest index wins for traffic that is not
// bound to an interface.
const resolverMetricBase = 1024

func resolverMetric(ifindex int) int { return resolverMetricBase + ifindex }
