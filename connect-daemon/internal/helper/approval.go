package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"

	"go.datum.net/connect-daemon/internal/hostdns"
	"go.datum.net/connect-daemon/internal/site"
)

// ConfigVersion is the approval file's format version.
const ConfigVersion = 1

// Limits on an approval file and on a network applied under it.
const (
	// MaxNetworks is the most approvals one file holds.
	MaxNetworks = 16
	// MaxAddressPrefixes is the most address prefixes one approval holds.
	MaxAddressPrefixes = 8
	// MaxRoutes is the most route prefixes one approval holds, and the most
	// routes one applied network may carry.
	MaxRoutes = 32
	// MinRouteBits is the shortest route prefix. Nothing wider is approved
	// or installed, which rules out a default route twice over.
	MinRouteBits = 16
	// MinMTU and MaxMTU bound an interface's MTU. IPv6 needs 1280.
	MinMTU = 1280
	MaxMTU = 1500
	// MaxConfigSize is the largest approval file, in bytes.
	MaxConfigSize = 64 << 10
)

// Config is the approval file: the one local user the helper serves and the
// networks an administrator approved for that user. Root writes it and the
// daemon cannot.
//
// The file is decoded strictly, so a helper refuses a file with a field it
// does not know rather than ignore a setting. A later optional field is
// added as an omitted-when-empty member and needs a helper that knows it.
// Approval.DNS, Approval.Site and Policy were added that way, so the
// version is still 1: a file without them reads the same as before, and a
// helper built before them refuses a file that has one.
type Config struct {
	Version    int        `json:"version"`
	AllowedUID uint32     `json:"allowed_uid"`
	Networks   []Approval `json:"networks"`
	// Policy, when set, approves every network that fits it without an
	// approval of its own; see Policy. Nil approves no network beyond
	// Networks.
	Policy *Policy `json:"policy,omitempty"`
}

// Approval is one approved network. A session may only create the named
// interface, give it an address inside AddressPrefixes, and route prefixes
// that fall inside Routes.
type Approval struct {
	// Interface is the TUN interface's name and the approval's identity.
	// It starts with "dc", the namespace reserved for Connect interfaces.
	Interface string `json:"interface_name"`
	// AddressPrefixes must cover the whole assignment the gateway makes.
	AddressPrefixes []netip.Prefix `json:"address_prefixes"`
	// Routes must contain every route in full. An empty list approves no
	// routes.
	Routes []netip.Prefix `json:"routes"`
	// MTU is the largest MTU the interface may be given.
	MTU int `json:"mtu"`
	// DNS, when set, lets the helper point the host's resolver at the
	// network's private DNS for the listed domains. Nil approves no change
	// to host DNS.
	DNS *DNS `json:"dns,omitempty"`
	// Site, when set, lets a session of this network open a site router's
	// IPv4 interface beside the attachment's. Nil approves no site routing.
	Site *SiteApproval `json:"site,omitempty"`
}

// SiteApproval is the site routing an administrator approved for a
// network: the IPv4 interface that forwards between the project network and
// this machine's LAN, and between the LAN and the networks behind other
// Connectors. A session may ask for any part of it and nothing more.
//
// The helper derives every route, forwarding setting and nftables rule from
// it. Opening the interface changes host state outside it: it turns on
// IPv4 forwarding on each interface that routes one of LocalNetworks, and
// puts the old values back when the interface closes.
type SiteApproval struct {
	// Interface is the site interface's name: the attachment interface's
	// with "ds" in place of "dc".
	Interface string `json:"interface_name"`
	// LocalNetworks are this machine's IPv4 networks: the hosts the project
	// network may reach through this device, and the hosts that may send
	// to the other sites. At least one is needed.
	LocalNetworks []netip.Prefix `json:"local_networks"`
	// RemoteNetworks are the IPv4 networks behind other Connectors that
	// hosts in LocalNetworks may reach. Empty approves forwarding to the
	// local networks alone.
	RemoteNetworks []netip.Prefix `json:"remote_networks"`
	// MTU is the site interface's MTU, the attachment's less 20 bytes.
	MTU int `json:"mtu"`
}

func (s *SiteApproval) equal(other *SiteApproval) bool {
	if s == nil || other == nil {
		return s == other
	}
	return s.Interface == other.Interface && s.MTU == other.MTU &&
		slices.Equal(s.LocalNetworks, other.LocalNetworks) && slices.Equal(s.RemoteNetworks, other.RemoteNetworks)
}

// iface is the site interface the approval allows at its widest.
func (s *SiteApproval) iface() site.Interface {
	return site.Interface{
		Name:    s.Interface,
		Address: site.InterfaceAddress,
		Peer:    site.InterfacePeer,
		MTU:     s.MTU,
		Routes:  slices.Clone(s.RemoteNetworks),
		Local:   slices.Clone(s.LocalNetworks),
	}
}

// validate checks the site approval of the attachment interface named
// attachment, whose MTU may go up to mtu, by the rules of
// site.Interface.Validate: the interface's name and tunnel addresses, an MTU
// that fits, and IPv4 networks that are masked, unicast, forwardable, no
// wider than a /8, at most 32 together and apart from each other.
func (s *SiteApproval) validate(attachment string, mtu int) error {
	if len(s.LocalNetworks) == 0 {
		return errors.New("approve at least one local network")
	}
	// The site interface is 20 bytes narrower than the attachment it
	// carries IPv4 for, an IPv6 header being 20 bytes longer.
	widest := site.InterfaceMTU(mtu)
	if s.MTU < site.InterfaceMTU(MinMTU) || s.MTU > widest {
		return fmt.Errorf("MTU %d is outside %d to %d, the attachment's MTU less 20 bytes", s.MTU, site.InterfaceMTU(MinMTU), widest)
	}
	return s.iface().Validate(attachment, mtu-(widest-s.MTU))
}

// covers reports whether the approval allows the site interface iface,
// whose lists must each lie inside the approval's.
func (s *SiteApproval) covers(iface site.Interface) error {
	inside := func(approved []netip.Prefix, asked netip.Prefix) bool {
		return slices.ContainsFunc(approved, func(p netip.Prefix) bool { return covers(p, asked) })
	}
	for _, network := range iface.Local {
		if !inside(s.LocalNetworks, network) {
			return fmt.Errorf("local network %s is outside the approved local networks", network)
		}
	}
	for _, network := range iface.Routes {
		if !inside(s.RemoteNetworks, network) {
			return fmt.Errorf("remote network %s is outside the approved remote networks", network)
		}
	}
	return nil
}

// DNS is the split DNS an administrator approved for a network: queries for
// Domains, and no others, go to Resolver over the network's interface.
type DNS struct {
	// Resolver is the private resolver's address. It must lie inside one of
	// the approval's Routes, and DNS is applied only while an applied
	// network routes it.
	Resolver netip.Addr `json:"resolver"`
	// Domains are the DNS suffixes sent to Resolver, under the rules of
	// hostdns.Config.
	Domains []string `json:"domains"`
}

func (d *DNS) equal(other *DNS) bool {
	if d == nil || other == nil {
		return d == other
	}
	return d.Resolver == other.Resolver && slices.Equal(d.Domains, other.Domains)
}

// routedBy reports whether one of the routes carries the resolver.
func (d *DNS) routedBy(routes []netip.Prefix) bool {
	return slices.ContainsFunc(routes, func(r netip.Prefix) bool { return r.Contains(d.Resolver) })
}

var (
	interfaceName = regexp.MustCompile(`^dc[a-z0-9_-]{1,13}$`)
	uniqueLocal   = netip.MustParsePrefix("fc00::/7")
)

// Validate reports whether the file is one the helper will serve.
func (c Config) Validate() error {
	if c.Version != ConfigVersion {
		return fmt.Errorf("helper: approval file version %d is not supported; this helper reads version %d", c.Version, ConfigVersion)
	}
	if c.AllowedUID == 0 || c.AllowedUID == math.MaxUint32 {
		return errors.New("helper: allowed_uid must name a user other than root")
	}
	if len(c.Networks) > MaxNetworks {
		return fmt.Errorf("helper: at most %d networks may be approved", MaxNetworks)
	}
	if c.Policy != nil {
		if err := c.Policy.Validate(); err != nil {
			return err
		}
	}
	seen := make(map[string]bool, len(c.Networks))
	sites := 0
	for _, a := range c.Networks {
		if err := a.Validate(); err != nil {
			return err
		}
		if seen[a.Interface] {
			return fmt.Errorf("helper: interface %q is approved twice", a.Interface)
		}
		seen[a.Interface] = true
		if a.Site != nil {
			sites++
		}
	}
	// Every site interface holds 192.0.0.2 and routes 192.0.0.1, so a
	// machine has one at a time. A second approval could never be used.
	if sites > 1 {
		return errors.New("helper: site routing may be approved for one network only, because every site interface uses the same tunnel addresses")
	}
	return nil
}

// Lookup returns the approval for an interface name.
func (c Config) Lookup(name string) (Approval, bool) {
	for _, a := range c.Networks {
		if a.Interface == name {
			return a, true
		}
	}
	return Approval{}, false
}

// Validate reports whether the approval is one an administrator may grant:
// a Connect interface name, canonical IPv6 unique local prefixes, no route
// wider than MinRouteBits, an MTU IPv6 can use, when DNS is set, a
// resolver inside the approved routes and domains hostdns accepts, and when
// Site is set, a site interface site.Interface.Validate accepts.
func (a Approval) Validate() error {
	if !interfaceName.MatchString(a.Interface) {
		return fmt.Errorf("helper: interface name %q must be \"dc\" followed by 1 to 13 lowercase letters, digits, underscores or hyphens", clip(a.Interface))
	}
	if len(a.AddressPrefixes) == 0 || len(a.AddressPrefixes) > MaxAddressPrefixes {
		return fmt.Errorf("helper: %s: approve between 1 and %d address prefixes", a.Interface, MaxAddressPrefixes)
	}
	if len(a.Routes) > MaxRoutes {
		return fmt.Errorf("helper: %s: approve at most %d route prefixes", a.Interface, MaxRoutes)
	}
	for _, p := range a.AddressPrefixes {
		if err := approvablePrefix(p); err != nil {
			return fmt.Errorf("helper: %s: address prefix %s: %w", a.Interface, p, err)
		}
	}
	for _, p := range a.Routes {
		if err := approvablePrefix(p); err != nil {
			return fmt.Errorf("helper: %s: route %s: %w", a.Interface, p, err)
		}
		if p.Bits() < MinRouteBits {
			return fmt.Errorf("helper: %s: route %s is wider than /%d", a.Interface, p, MinRouteBits)
		}
	}
	if a.MTU < MinMTU || a.MTU > MaxMTU {
		return fmt.Errorf("helper: %s: MTU %d is outside %d to %d", a.Interface, a.MTU, MinMTU, MaxMTU)
	}
	if a.DNS != nil {
		cfg := hostdns.Config{Interface: a.Interface, Resolver: a.DNS.Resolver, Domains: a.DNS.Domains}
		if err := cfg.Validate(); err != nil {
			return fmt.Errorf("helper: %s: dns: %w", a.Interface, err)
		}
		if !a.DNS.routedBy(a.Routes) {
			return fmt.Errorf("helper: %s: dns: resolver %s is outside the approved routes", a.Interface, a.DNS.Resolver)
		}
	}
	if a.Site != nil {
		if err := a.Site.validate(a.Interface, a.MTU); err != nil {
			return fmt.Errorf("helper: %s: site: %w", a.Interface, err)
		}
	}
	return nil
}

// approvablePrefix accepts a canonical IPv6 prefix inside fc00::/7.
func approvablePrefix(p netip.Prefix) error {
	if !ipv6(p) {
		return errors.New("not an IPv6 prefix")
	}
	if p != p.Masked() {
		return errors.New("has host bits set")
	}
	if !covers(uniqueLocal, p) {
		return errors.New("is outside the unique local range fc00::/7")
	}
	return nil
}

// Check reports whether nw is inside the approval. It is the gate between a
// request from the daemon and the kernel: a network that fails it changes
// nothing on the host.
func (a Approval) Check(nw connect.Network) error {
	addr := nw.Address
	if !addr.IsValid() {
		return errors.New("the network has no address")
	}
	if !addr.Is6() || addr.Is4In6() || addr.Zone() != "" || !addr.IsGlobalUnicast() {
		return fmt.Errorf("address %s is not an unscoped IPv6 unicast address", addr)
	}
	assignment := nw.Prefix
	if assignment == (netip.Prefix{}) {
		assignment = netip.PrefixFrom(addr, 128)
	}
	if !ipv6(assignment) || assignment != assignment.Masked() {
		return errors.New("the assigned prefix is not a canonical IPv6 prefix")
	}
	if !assignment.Contains(addr) {
		return fmt.Errorf("address %s is outside its assigned prefix %s", addr, assignment)
	}
	if !slices.ContainsFunc(a.AddressPrefixes, func(p netip.Prefix) bool { return covers(p, assignment) }) {
		return fmt.Errorf("assigned prefix %s is outside the approved address prefixes", assignment)
	}
	if len(nw.Routes) > MaxRoutes {
		return fmt.Errorf("%d routes exceed the limit of %d", len(nw.Routes), MaxRoutes)
	}
	for _, r := range nw.Routes {
		if !ipv6(r) || r != r.Masked() {
			return errors.New("a route is not a canonical IPv6 prefix")
		}
		if r.Bits() == 0 {
			return errors.New("a default route is never installed")
		}
		if r.Bits() < MinRouteBits {
			return fmt.Errorf("route %s is wider than /%d", r, MinRouteBits)
		}
		if !slices.ContainsFunc(a.Routes, func(p netip.Prefix) bool { return covers(p, r) }) {
			return fmt.Errorf("route %s is outside the approved routes", r)
		}
	}
	// Zero leaves the interface at the MTU it was created with.
	if nw.MTU != 0 && (nw.MTU < MinMTU || nw.MTU > a.MTU) {
		return fmt.Errorf("MTU %d is outside %d to the approved %d", nw.MTU, MinMTU, a.MTU)
	}
	return nil
}

// Policy is the approval as the bounds netconfig enforces a second time. It
// never allows a default route.
func (a Approval) Policy() netconfig.RoutePolicy {
	return netconfig.RoutePolicy{
		AllowedAddressPrefixes: slices.Clone(a.AddressPrefixes),
		AllowedPrefixes:        slices.Clone(a.Routes),
	}
}

func (a Approval) equal(b Approval) bool {
	return a.Interface == b.Interface && a.MTU == b.MTU &&
		slices.Equal(a.AddressPrefixes, b.AddressPrefixes) && slices.Equal(a.Routes, b.Routes) &&
		a.DNS.equal(b.DNS) && a.Site.equal(b.Site)
}

// Merge adds the requested approvals and policy to the existing file and
// returns the result and whether it differs from existing. An existing file
// with no user is taken as absent. An approval or policy that differs from
// the existing one is an error unless replace is set, so an administrator
// never widens an approval without being told. A policy the existing one
// already covers changes nothing. A policy replaces an existing one only
// when it grants everything that one grants; narrowing a policy is done by
// removing it first. A request without a policy keeps
// the existing one.
func Merge(existing, requested Config, replace bool) (Config, bool, error) {
	if err := requested.Validate(); err != nil {
		return Config{}, false, err
	}
	if existing.AllowedUID != 0 {
		if err := existing.Validate(); err != nil {
			return Config{}, false, fmt.Errorf("existing approvals: %w", err)
		}
		if existing.AllowedUID != requested.AllowedUID {
			return Config{}, false, errors.New("helper: the existing approvals belong to another user")
		}
	}
	merged := Config{
		Version:    ConfigVersion,
		AllowedUID: requested.AllowedUID,
		Networks:   slices.Clone(existing.Networks),
		Policy:     existing.Policy,
	}
	changed := existing.AllowedUID == 0
	// A saved policy that grants everything the requested one grants stays
	// as it is: the request asks for nothing new, and a narrower request
	// never narrows a policy an administrator approved.
	covered := requested.Policy != nil && existing.Policy != nil && existing.Policy.keeps(*requested.Policy)
	if requested.Policy != nil && !covered && !requested.Policy.equal(existing.Policy) {
		if existing.Policy != nil && !replace {
			return Config{}, false, errors.New("helper: the existing policy differs; review it and approve again with -replace")
		}
		// A policy only ever replaces one it keeps whole. The daemon
		// writes the request, and it may be wrong, out of date or hostile:
		// a request built against an earlier policy would silently take
		// ranges away from networks already joined.
		if existing.Policy != nil && !requested.Policy.keeps(*existing.Policy) {
			return Config{}, false, errors.New("helper: the new policy does not keep everything the existing policy grants; " +
				"join again for a policy built from the existing one, or remove the existing policy first with revoke -policy")
		}
		merged.Policy = requested.Policy
		changed = true
	}
	for _, incoming := range requested.Networks {
		i := slices.IndexFunc(merged.Networks, func(a Approval) bool { return a.Interface == incoming.Interface })
		switch {
		case i < 0:
			merged.Networks = append(merged.Networks, incoming)
			changed = true
		case !merged.Networks[i].equal(incoming):
			if !replace {
				return Config{}, false, fmt.Errorf("helper: the existing approval for %s differs; review it and approve again with -replace", incoming.Interface)
			}
			merged.Networks[i] = incoming
			changed = true
		}
	}
	if err := merged.Validate(); err != nil {
		return Config{}, false, err
	}
	return merged, changed, nil
}

// Revoke removes the approval for an interface and reports whether there
// was one.
func (c Config) Revoke(name string) (Config, bool) {
	kept := slices.DeleteFunc(slices.Clone(c.Networks), func(a Approval) bool { return a.Interface == name })
	removed := len(kept) != len(c.Networks)
	c.Networks = kept
	return c, removed
}

// RevokePolicy removes the policy and reports whether there was one.
func (c Config) RevokePolicy() (Config, bool) {
	removed := c.Policy != nil
	c.Policy = nil
	return c, removed
}

// ParseConfig decodes and validates an approval file's contents. It refuses
// a field it does not know.
func ParseConfig(data []byte) (Config, error) {
	var cfg Config
	if err := decodeStrict(data, &cfg); err != nil {
		return Config{}, fmt.Errorf("helper: approvals: %w", err)
	}
	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}
	return cfg, nil
}

// marshalConfig renders the approval file.
func marshalConfig(cfg Config) ([]byte, error) {
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("helper: encode approvals: %w", err)
	}
	return append(data, '\n'), nil
}

// StateDir is the root-owned directory that holds one user's approval file
// and socket: /var/lib/datum-connect-network-UID, or on macOS
// /private/var/db/datum-connect-network-UID.
func StateDir(uid uint32) string {
	return stateDirPrefix + strconv.FormatUint(uint64(uid), 10)
}

// StateDirTemplate is StateDir with UID in place of the user ID, as help
// text shows it.
func StateDirTemplate() string { return stateDirPrefix + "UID" }

// ConfigPath is the approval file for a user.
func ConfigPath(uid uint32) string { return filepath.Join(StateDir(uid), "networks.json") }

// SocketPath is the socket the helper serves a user on.
func SocketPath(uid uint32) string { return filepath.Join(StateDir(uid), "connectd.sock") }

func ipv6(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is6() && !p.Addr().Is4In6() && p.Addr().Zone() == ""
}

// covers reports whether inner lies wholly inside outer.
func covers(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

// overlaps reports whether two networks claim any of the same destinations:
// a route of one that overlaps a route or the address of the other.
func overlaps(a, b connect.Network) bool {
	for _, r := range a.Routes {
		if r.Contains(b.Address) || slices.ContainsFunc(b.Routes, r.Overlaps) {
			return true
		}
	}
	return a.Address == b.Address ||
		slices.ContainsFunc(b.Routes, func(r netip.Prefix) bool { return r.Contains(a.Address) })
}

// clip bounds a hostile string before it reaches an error message.
func clip(s string) string {
	if len(s) > 32 {
		return s[:32] + "..."
	}
	return s
}
