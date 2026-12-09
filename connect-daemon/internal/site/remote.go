package site

import (
	"net/netip"
	"slices"
	"sync"
)

// Remote is an IPv4 network behind another Connector, and that Connector's
// /96.
type Remote struct {
	Network netip.Prefix
	Prefix  netip.Prefix
}

// Advertised is one route another Connector's advertisement was given: the
// Connector, the IPv4 network, and the IPv6 range the network maps to.
type Advertised struct {
	Connector string
	Network   string
	Range     string
}

// SelectRemotes picks the routes among advertised that this machine sends
// to. A route is taken when the operator permitted its network, the network
// overlaps none of this site's own (local), the range is the network's
// mapping inside a /96, and the range lies in the attached VPC (vpc). A
// Connector with several bindings has a range in each, and the first is
// taken. A network that two Connectors claim is refused for both: which of
// them is the site is not for this machine to guess. It returns what was
// taken and the networks refused, in the order given.
func SelectRemotes(advertised []Advertised, permitted, local, vpc []netip.Prefix) (taken []Remote, refused []string) {
	type candidate struct {
		remote Remote
		ok     bool
	}
	candidates := make([]candidate, len(advertised))
	for i, a := range advertised {
		network, err := netip.ParsePrefix(a.Network)
		if err != nil || !Forwardable(network) {
			continue
		}
		mapped, err := netip.ParsePrefix(a.Range)
		if err != nil || !mapped.Addr().Is6() || mapped.Addr().Is4In6() || mapped.Bits() != 96+network.Bits() {
			continue
		}
		prefix := netip.PrefixFrom(mapped.Addr(), 96).Masked()
		if host, ok := Embedded(prefix, mapped.Masked().Addr()); !ok || host != network.Addr() {
			continue
		}
		if !slices.ContainsFunc(permitted, func(allowed netip.Prefix) bool { return covers(allowed, network) }) ||
			slices.ContainsFunc(local, network.Overlaps) ||
			!slices.ContainsFunc(vpc, func(route netip.Prefix) bool { return covers(route.Masked(), mapped.Masked()) }) {
			continue
		}
		candidates[i] = candidate{remote: Remote{Network: network, Prefix: prefix}, ok: true}
	}
	for i, c := range candidates {
		if !c.ok {
			refused = append(refused, advertised[i].Network)
			continue
		}
		contested := false
		for j, other := range candidates {
			if other.ok && advertised[j].Connector != advertised[i].Connector && other.remote.Network.Overlaps(c.remote.Network) {
				contested = true
				break
			}
		}
		switch {
		case contested:
			refused = append(refused, advertised[i].Network)
		case slices.ContainsFunc(taken, func(known Remote) bool { return known.Network == c.remote.Network }):
			// The same network again, through another binding.
		case slices.ContainsFunc(taken, func(known Remote) bool { return known.Network.Overlaps(c.remote.Network) }):
			refused = append(refused, advertised[i].Network)
		default:
			taken = append(taken, c.remote)
		}
	}
	return taken, refused
}

// Remotes is the list of other sites this Connector routes to. It follows
// the project's advertisements while an attachment is up. Its zero value is
// an empty list, and it is safe for concurrent use.
type Remotes struct {
	mu   sync.RWMutex
	list []Remote
}

// Set replaces the list and reports whether it changed.
func (r *Remotes) Set(remotes []Remote) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	changed := !slices.Equal(r.list, remotes)
	r.list = slices.Clone(remotes)
	return changed
}

// List returns a copy of the list.
func (r *Remotes) List() []Remote {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return slices.Clone(r.list)
}

// toward returns the site that holds the IPv4 address host.
func (r *Remotes) toward(host netip.Addr) (Remote, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, remote := range r.list {
		if remote.Network.Contains(host) {
			return remote, true
		}
	}
	return Remote{}, false
}

// from returns the IPv4 host of another site that address stands for.
func (r *Remotes) from(address netip.Addr) (netip.Addr, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, remote := range r.list {
		if host, ok := Embedded(remote.Prefix, address); ok && remote.Network.Contains(host) {
			return host, true
		}
	}
	return netip.Addr{}, false
}
