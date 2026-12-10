package site

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"sync"
)

// unrouted lists the IPv4 ranges a Connector never forwards to: its own
// loopback, link-local (which holds cloud metadata services), multicast and
// the reserved blocks. The controller refuses an advertisement that overlaps
// one. The daemon checks again because it must not depend on that.
var unrouted = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("127.0.0.0/8"),
	netip.MustParsePrefix("169.254.0.0/16"),
	netip.MustParsePrefix("224.0.0.0/4"),
	netip.MustParsePrefix("240.0.0.0/4"),
}

// Forwardable reports whether a Connector may forward to network: an IPv4
// prefix with no host bits set that is clear of every unrouted range.
// 0.0.0.0/0 overlaps them all, so it is never forwardable.
func Forwardable(network netip.Prefix) bool {
	if !network.IsValid() || !network.Addr().Is4() || network != network.Masked() {
		return false
	}
	for _, u := range unrouted {
		if u.Overlaps(network) {
			return false
		}
	}
	return true
}

// covers reports whether inner lies wholly inside outer. Both are masked.
func covers(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// ParsePermitted parses the operator's comma-separated list of networks this
// machine may forward to. Unlike an advertisement, a mistake here is an
// error. An empty list is valid and permits nothing.
func ParsePermitted(value string) ([]netip.Prefix, error) {
	var networks []netip.Prefix
	for item := range strings.SplitSeq(value, ",") {
		item = strings.TrimSpace(item)
		if item == "" {
			continue
		}
		network, err := netip.ParsePrefix(item)
		if err != nil || !Forwardable(network) {
			return nil, fmt.Errorf("site: %q is not a masked IPv4 network a Connector can forward to; loopback, link-local, multicast and reserved ranges are refused", item)
		}
		networks = append(networks, network)
	}
	return networks, nil
}

// SelectNetworks picks the networks among advertised that this machine
// forwards to: forwardable, and wholly inside a network the machine's
// operator permitted. kept is sorted and has no duplicates. refused holds
// every advertised value that was left out, sorted and without duplicates.
func SelectNetworks(advertised []string, permitted []netip.Prefix) (kept []netip.Prefix, refused []string) {
	for _, value := range advertised {
		network, err := netip.ParsePrefix(value)
		if err == nil && Forwardable(network) && slices.ContainsFunc(permitted, func(allowed netip.Prefix) bool {
			return covers(allowed, network)
		}) {
			kept = append(kept, network)
			continue
		}
		refused = append(refused, value)
	}
	slices.SortFunc(kept, comparePrefix)
	kept = slices.Compact(kept)
	slices.Sort(refused)
	refused = slices.Compact(refused)
	return kept, refused
}

// Networks is the list of IPv4 networks a forwarder may reach, shared between
// the forwarder and whatever keeps the list current. Its zero value is an
// empty list, and it is safe for concurrent use.
type Networks struct {
	mu   sync.RWMutex
	list []netip.Prefix
}

// Set replaces the list and reports whether it changed.
func (n *Networks) Set(networks []netip.Prefix) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	if slices.Equal(n.list, networks) {
		return false
	}
	n.list = slices.Clone(networks)
	return true
}

// Allows reports whether host is inside a listed network.
func (n *Networks) Allows(host netip.Addr) bool {
	n.mu.RLock()
	defer n.mu.RUnlock()
	for _, network := range n.list {
		if network.Contains(host) {
			return true
		}
	}
	return false
}

// List returns a copy of the list.
func (n *Networks) List() []netip.Prefix {
	n.mu.RLock()
	defer n.mu.RUnlock()
	return slices.Clone(n.list)
}

// Embedded returns the IPv4 host that address stands for inside the
// Connector's /96. It reports false when prefix is not a /96 or does not
// contain address.
func Embedded(prefix netip.Prefix, address netip.Addr) (netip.Addr, bool) {
	if prefix.Bits() != 96 || !prefix.Addr().Is6() || prefix.Addr().Is4In6() || !prefix.Contains(address) {
		return netip.Addr{}, false
	}
	b := address.As16()
	return netip.AddrFrom4([4]byte(b[12:])), true
}

// Mapped returns the address inside the Connector's /96 that stands for the
// IPv4 address host.
func Mapped(prefix netip.Prefix, host netip.Addr) netip.Addr {
	b := prefix.Masked().Addr().As16()
	h := host.As4()
	copy(b[12:], h[:])
	return netip.AddrFrom16(b)
}
