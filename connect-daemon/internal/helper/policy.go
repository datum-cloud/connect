package helper

import (
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"go.datum.net/connect-daemon/internal/hostdns"
)

// Policy is a standing approval an administrator gives once: the daemon may
// attach any network that fits it, with no approval of its own, until the
// administrator removes the policy. It is the Go helper's form of the Rust
// helper's managed_policy (connect-lib/ip-adapter/src/helper.rs,
// ManagedPolicy) and bounds the same things:
//
//   - the user: the policy sits in the approval file, so it serves only the
//     file's allowed_uid, and only root can write it
//   - the interface: "dc" and ten lowercase hex digits, the daemon's own
//     derivation, created fresh for the session and never adopted
//   - the assigned prefix: one, inside AddressRanges and no wider than
//     MinAddressBits
//   - each route: inside RouteRanges and no wider than MinRouteBits, at most
//     MaxRoutes of them
//   - the MTU: between MinMTU and MaxMTU
//   - how many networks it carries at once: MaxActive
//   - private DNS: only for domains that are DNSDomains or below them, and
//     only through a resolver the network's own routes carry
//
// A policy never grants site routing. A network with site routing, or with
// anything else the policy does not cover, still needs an exact approval of
// its own, or a policy widened by its ranges (WithNetwork). Every range is
// IPv6 unique local, so the policy can never route global addresses or a
// default route. Each attachment keeps the packet
// filter of an exact approval, and two attachments may not overlap.
type Policy struct {
	// AddressRanges are the ranges a network's assigned prefix may come
	// from.
	AddressRanges []netip.Prefix `json:"address_ranges"`
	// MinAddressBits is the shortest assigned prefix.
	MinAddressBits int `json:"minimum_address_prefix"`
	// RouteRanges are the ranges every route must lie inside.
	RouteRanges []netip.Prefix `json:"route_ranges"`
	// MinRouteBits is the shortest route prefix.
	MinRouteBits int `json:"minimum_route_prefix"`
	// MaxRoutes is the most routes one network may carry.
	MaxRoutes int `json:"maximum_routes_per_attachment"`
	// MinMTU and MaxMTU bound a network's MTU.
	MinMTU int `json:"minimum_mtu"`
	MaxMTU int `json:"maximum_mtu"`
	// MaxActive is the most networks open under the policy at once.
	MaxActive int `json:"maximum_active_attachments"`
	// DNSDomains are the DNS suffixes a network may send to its private
	// resolver. A domain the network asks for must be one of them or below
	// one. Empty grants no host DNS change.
	DNSDomains []string `json:"dns_domains,omitempty"`
}

// Limits on a policy.
const (
	// MaxPolicyRanges is the most ranges of each kind.
	MaxPolicyRanges = 8
	// MaxPolicyActive bounds MaxActive.
	MaxPolicyActive = 16
	// MinPolicyAddressBits bounds MinAddressBits: no assigned prefix wider
	// than a /64.
	MinPolicyAddressBits = 64
)

// policyInterface is the only interface name a policy grants: the daemon's
// "dc" and ten hex digits of a hash of the project and network.
var policyInterface = regexp.MustCompile(`^dc[0-9a-f]{10}$`)

// Bounds of a policy the daemon proposes that no network's ranges decide.
const (
	// proposedAddressBits is the shortest assigned prefix a proposed policy
	// allows: /96, the size the control plane assigns a Connector.
	proposedAddressBits = 96
	// proposedActive is how many networks a proposed policy holds at once.
	proposedActive = 8
)

// RustDefaultPolicy is the Rust helper's
// ManagedPolicy::managed_vpc_default in this helper's form: addresses and
// routes anywhere in fc00::/7, routes as wide as /16. Earlier builds of the
// Go daemon proposed it. The daemon no longer does, because it lets any
// process of the user route a /16 anywhere in the unique local range; it
// proposes NetworkPolicy instead. A helper that holds this policy keeps
// granting under it, and this function names that shape for tests and
// documentation.
func RustDefaultPolicy(dnsDomains []string) Policy {
	ula := []netip.Prefix{uniqueLocal}
	return Policy{
		AddressRanges:  ula,
		MinAddressBits: proposedAddressBits,
		RouteRanges:    ula,
		MinRouteBits:   MinRouteBits,
		MaxRoutes:      MaxRoutes,
		MinMTU:         MinMTU,
		MaxMTU:         MaxMTU,
		MaxActive:      proposedActive,
		DNSDomains:     slices.Clone(dnsDomains),
	}
}

// NetworkPolicy is the policy the daemon proposes when the helper holds
// none: the ranges the control plane assigned the one network want asks
// for, and nothing wider.
//
//   - address ranges: want's assigned prefixes
//   - route ranges: want's routes, merged so none lies inside another; a
//     network without routes gets its assigned prefixes
//   - shortest route: the shortest of those ranges, never wider than
//     MinRouteBits
//   - shortest assigned prefix: /96, or want's own when it is wider
//   - DNS domains: want's private DNS domains
//
// The result may fail Validate, for example for a network with more route
// ranges than MaxPolicyRanges; the daemon then proposes no policy.
func NetworkPolicy(want Approval) Policy {
	addresses := mergeRanges(nil, want.AddressPrefixes)
	routes := mergeRanges(nil, want.Routes)
	if len(routes) == 0 {
		routes = slices.Clone(addresses)
	}
	minAddress := proposedAddressBits
	for _, p := range addresses {
		minAddress = min(minAddress, p.Bits())
	}
	minRoute := 128
	for _, r := range routes {
		minRoute = min(minRoute, r.Bits())
	}
	var domains []string
	if want.DNS != nil {
		domains = slices.Clone(want.DNS.Domains)
	}
	return Policy{
		AddressRanges:  addresses,
		MinAddressBits: minAddress,
		RouteRanges:    routes,
		MinRouteBits:   max(minRoute, MinRouteBits),
		MaxRoutes:      MaxRoutes,
		MinMTU:         MinMTU,
		MaxMTU:         MaxMTU,
		MaxActive:      proposedActive,
		DNSDomains:     domains,
	}
}

// PolicyFullError is why a policy cannot be widened to cover another
// network: the union of their ranges is more than a policy may hold.
type PolicyFullError struct {
	// AddressRanges and RouteRanges are how many ranges the union holds.
	AddressRanges, RouteRanges int
}

func (e *PolicyFullError) Error() string {
	return fmt.Sprintf("helper: the policy widened by this network would hold %d address ranges and %d route ranges, more than the %d of each a policy may hold",
		e.AddressRanges, e.RouteRanges, MaxPolicyRanges)
}

// WithNetwork returns the policy widened by exactly the ranges
// NetworkPolicy(want) holds: their address and route ranges merged with
// p's, the shorter of the two shortest routes, and want's DNS domains
// added to p's. Every network p grants, the result grants too. Its other
// bounds are p's. The error is a *PolicyFullError when the union holds
// more than MaxPolicyRanges ranges of a kind.
func (p Policy) WithNetwork(want Approval) (Policy, error) {
	n := NetworkPolicy(want)
	w := p
	w.AddressRanges = mergeRanges(p.AddressRanges, n.AddressRanges)
	w.RouteRanges = mergeRanges(p.RouteRanges, n.RouteRanges)
	w.MinRouteBits = min(p.MinRouteBits, n.MinRouteBits)
	w.DNSDomains = slices.Clone(p.DNSDomains)
	for _, d := range n.DNSDomains {
		if !slices.Contains(w.DNSDomains, d) {
			w.DNSDomains = append(w.DNSDomains, d)
		}
	}
	if len(w.AddressRanges) > MaxPolicyRanges || len(w.RouteRanges) > MaxPolicyRanges {
		return Policy{}, &PolicyFullError{AddressRanges: len(w.AddressRanges), RouteRanges: len(w.RouteRanges)}
	}
	return w, nil
}

// mergeRanges returns ranges with each of added that none of them already
// covers, in order, dropping a range an added one covers. It never widens
// a range: what the result covers is exactly what the two lists cover.
func mergeRanges(ranges, added []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(ranges)+len(added))
	for _, r := range slices.Concat(ranges, added) {
		r = r.Masked()
		if inside(out, r) {
			continue
		}
		out = slices.DeleteFunc(out, func(o netip.Prefix) bool { return covers(r, o) })
		out = append(out, r)
	}
	return out
}

// Validate reports whether the policy is one an administrator may grant.
func (p Policy) Validate() error {
	if len(p.AddressRanges) == 0 || len(p.AddressRanges) > MaxPolicyRanges ||
		len(p.RouteRanges) == 0 || len(p.RouteRanges) > MaxPolicyRanges {
		return fmt.Errorf("helper: policy: give between 1 and %d address ranges and route ranges", MaxPolicyRanges)
	}
	for _, r := range p.AddressRanges {
		if err := approvablePrefix(r); err != nil {
			return fmt.Errorf("helper: policy: address range %s: %w", r, err)
		}
	}
	for _, r := range p.RouteRanges {
		if err := approvablePrefix(r); err != nil {
			return fmt.Errorf("helper: policy: route range %s: %w", r, err)
		}
	}
	switch {
	case p.MinAddressBits < MinPolicyAddressBits || p.MinAddressBits > 128:
		return fmt.Errorf("helper: policy: minimum_address_prefix %d is outside %d to 128", p.MinAddressBits, MinPolicyAddressBits)
	case p.MinRouteBits < MinRouteBits || p.MinRouteBits > 128:
		return fmt.Errorf("helper: policy: minimum_route_prefix %d is outside %d to 128", p.MinRouteBits, MinRouteBits)
	case p.MaxRoutes < 1 || p.MaxRoutes > MaxRoutes:
		return fmt.Errorf("helper: policy: maximum_routes_per_attachment %d is outside 1 to %d", p.MaxRoutes, MaxRoutes)
	case p.MinMTU < MinMTU || p.MaxMTU > MaxMTU || p.MinMTU > p.MaxMTU:
		return fmt.Errorf("helper: policy: MTU %d to %d is outside %d to %d", p.MinMTU, p.MaxMTU, MinMTU, MaxMTU)
	case p.MaxActive < 1 || p.MaxActive > MaxPolicyActive:
		return fmt.Errorf("helper: policy: maximum_active_attachments %d is outside 1 to %d", p.MaxActive, MaxPolicyActive)
	}
	if len(p.DNSDomains) > 0 {
		// hostdns's rules for a domain, checked with a placeholder interface
		// and resolver: the policy names no interface or resolver.
		cfg := hostdns.Config{Interface: "dc0", Resolver: netip.MustParseAddr("fd00::53"), Domains: p.DNSDomains}
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("helper: policy: dns_domains: %w", err)
		}
	}
	return nil
}

func (p *Policy) equal(o *Policy) bool {
	if p == nil || o == nil {
		return p == o
	}
	return slices.Equal(p.AddressRanges, o.AddressRanges) && p.MinAddressBits == o.MinAddressBits &&
		slices.Equal(p.RouteRanges, o.RouteRanges) && p.MinRouteBits == o.MinRouteBits &&
		p.MaxRoutes == o.MaxRoutes && p.MinMTU == o.MinMTU && p.MaxMTU == o.MaxMTU &&
		p.MaxActive == o.MaxActive && slices.Equal(p.DNSDomains, o.DNSDomains)
}

// keeps reports whether p grants every network o grants: each range of o
// lies inside one of p's, each DNS domain of o is one of p's or below one,
// and no bound of p is tighter than o's.
func (p Policy) keeps(o Policy) bool {
	for _, r := range o.AddressRanges {
		if !inside(p.AddressRanges, r) {
			return false
		}
	}
	for _, r := range o.RouteRanges {
		if !inside(p.RouteRanges, r) {
			return false
		}
	}
	for _, d := range o.DNSDomains {
		if !slices.ContainsFunc(p.DNSDomains, func(held string) bool {
			return d == held || strings.HasSuffix(d, "."+held)
		}) {
			return false
		}
	}
	return p.MinAddressBits <= o.MinAddressBits && p.MinRouteBits <= o.MinRouteBits &&
		p.MaxRoutes >= o.MaxRoutes && p.MinMTU <= o.MinMTU && p.MaxMTU >= o.MaxMTU &&
		p.MaxActive >= o.MaxActive
}

// Grant checks the network the daemon asks to attach against the policy
// and returns the approval its session runs under: the request itself,
// without site routing, which a policy never grants, and without private
// DNS when the policy does not cover it. withheld then says why DNS was left
// out. The error says what lies outside the policy.
//
// The request is the narrowest approval of the network, so the session can
// do no more than an exact approval of the same network would allow.
func (p Policy) Grant(want Approval) (granted Approval, withheld string, err error) {
	if err := p.Validate(); err != nil {
		return Approval{}, "", err
	}
	a := want
	a.Site = nil
	a.AddressPrefixes = slices.Clone(want.AddressPrefixes)
	a.Routes = slices.Clone(want.Routes)
	if err := a.Validate(); err != nil {
		return Approval{}, "", err
	}
	if !policyInterface.MatchString(a.Interface) {
		return Approval{}, "", fmt.Errorf("interface name %q is not one the daemon derives", clip(a.Interface))
	}
	if len(a.AddressPrefixes) != 1 {
		return Approval{}, "", errors.New("the policy grants one assigned prefix per network")
	}
	assigned := a.AddressPrefixes[0]
	if assigned.Bits() < p.MinAddressBits || !inside(p.AddressRanges, assigned) {
		return Approval{}, "", fmt.Errorf("assigned prefix %s is outside the policy's address ranges or wider than /%d", assigned, p.MinAddressBits)
	}
	if len(a.Routes) > p.MaxRoutes {
		return Approval{}, "", fmt.Errorf("%d routes exceed the policy's limit of %d", len(a.Routes), p.MaxRoutes)
	}
	for _, r := range a.Routes {
		if r.Bits() < p.MinRouteBits || !inside(p.RouteRanges, r) {
			return Approval{}, "", fmt.Errorf("route %s is outside the policy's route ranges or wider than /%d", r, p.MinRouteBits)
		}
	}
	if a.MTU < p.MinMTU || a.MTU > p.MaxMTU {
		return Approval{}, "", fmt.Errorf("MTU %d is outside the policy's %d to %d", a.MTU, p.MinMTU, p.MaxMTU)
	}
	if a.DNS != nil && !p.coversDNS(a.DNS) {
		withheld = fmt.Sprintf("private DNS for %s is outside the administrator's policy and is not set up; approve the network itself to use it",
			strings.Join(a.DNS.Domains, ", "))
		a.DNS = nil
	}
	if a.DNS != nil {
		a.DNS = &DNS{Resolver: a.DNS.Resolver, Domains: slices.Clone(a.DNS.Domains)}
	}
	return a, withheld, nil
}

// coversDNS reports whether each of the domains is one of the policy's or
// below one. The resolver is already inside the network's routes, which
// Approval.Validate checked.
func (p Policy) coversDNS(d *DNS) bool {
	for _, domain := range d.Domains {
		if !slices.ContainsFunc(p.DNSDomains, func(allowed string) bool {
			return domain == allowed || strings.HasSuffix(domain, "."+allowed)
		}) {
			return false
		}
	}
	return len(d.Domains) > 0
}

// covers reports whether the exact approval allows everything want asks of
// the kernel: its assigned prefixes, its routes and its MTU.
func (a Approval) covers(want Approval) bool {
	return a.Interface == want.Interface && a.MTU >= want.MTU &&
		!slices.ContainsFunc(want.AddressPrefixes, func(p netip.Prefix) bool { return !inside(a.AddressPrefixes, p) }) &&
		!slices.ContainsFunc(want.Routes, func(p netip.Prefix) bool { return !inside(a.Routes, p) })
}

// Grant returns the approval a session for interface name runs under, and
// whether the policy granted it rather than an exact approval. want is the
// network the daemon asks for, or nil when it names the interface alone.
//
// An exact approval that covers want wins, since it is the administrator's
// decision about this very network and may hold site routing. Otherwise the
// policy grants want if it can. Otherwise an exact approval, if there is
// one, still holds the session, and anything outside it is refused when
// applied, as before policies existed.
func (c Config) Grant(name string, want *Approval) (granted Approval, byPolicy bool, withheld string, err error) {
	exact, ok := c.Lookup(name)
	if want != nil && want.Interface != name {
		return Approval{}, false, "", fmt.Errorf("the network asked for names interface %q, not %q", clip(want.Interface), clip(name))
	}
	if ok && (want == nil || exact.covers(*want)) {
		return exact, false, "", nil
	}
	var policyErr error
	switch {
	case c.Policy == nil:
		policyErr = errors.New("there is no administrator policy")
	case want == nil:
		policyErr = errors.New("the daemon did not say which network to attach")
	default:
		granted, withheld, policyErr = c.Policy.Grant(*want)
		if policyErr == nil {
			return granted, true, withheld, nil
		}
	}
	if ok {
		return exact, false, "", nil
	}
	return Approval{}, false, "", fmt.Errorf("no administrator approval names interface %q, and %w", clip(name), policyErr)
}

// inside reports whether p lies wholly inside one of ranges.
func inside(ranges []netip.Prefix, p netip.Prefix) bool {
	return slices.ContainsFunc(ranges, func(r netip.Prefix) bool { return covers(r, p) })
}
