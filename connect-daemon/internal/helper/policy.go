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
// its own. Every range is IPv6 unique local, so the policy can never route
// global addresses or a default route. Each attachment keeps the packet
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

// DefaultPolicy is the policy the daemon proposes: the Rust helper's
// ManagedPolicy::managed_vpc_default, which the Rust plugin showed and
// approved, with an assigned prefix of /96, the size the control plane
// assigns, and the private DNS domains given.
func DefaultPolicy(dnsDomains []string) Policy {
	ula := []netip.Prefix{uniqueLocal}
	return Policy{
		AddressRanges:  ula,
		MinAddressBits: 96,
		RouteRanges:    ula,
		MinRouteBits:   MinRouteBits,
		MaxRoutes:      MaxRoutes,
		MinMTU:         MinMTU,
		MaxMTU:         MaxMTU,
		MaxActive:      8,
		DNSDomains:     slices.Clone(dnsDomains),
	}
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
