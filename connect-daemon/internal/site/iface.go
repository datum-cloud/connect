package site

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"slices"
	"strings"

	"go.datum.net/connect-go"
)

// The tunnel endpoints of the IPv4 interface. RFC 7335 sets 192.0.0.0/29
// aside for the IPv4 ends of a tunnel that carries IPv4 over IPv6, so these
// collide with nothing on a LAN.
var (
	InterfaceAddress = netip.MustParsePrefix("192.0.0.2/32")
	InterfacePeer    = netip.MustParsePrefix("192.0.0.1/32")
)

// Limits on what an Interface may ask for. They are the root helper's.
const (
	// MaxInterfaceNetworks is how many networks the two lists of an
	// Interface may name together.
	MaxInterfaceNetworks = 32
	// minNetworkBits is the widest network an Interface may carry, a /8.
	minNetworkBits = 8
	// The attachment MTUs a site interface can sit beside.
	minAttachmentMTU = 1280
	maxAttachmentMTU = 1500
)

// managedInterface is the name of a managed attachment's interface: dc and
// ten hex digits.
var managedInterface = regexp.MustCompile(`^dc[0-9a-f]{10}$`)

// Interface is the IPv4 interface of a site router: what the daemon asks
// the root helper to open, and so what an administrator approves. Both
// features use it. Connections from the project network to hosts behind
// the Connector leave it from the peer address toward Local. Connections
// from hosts in Local to other sites enter it toward Routes.
type Interface struct {
	// Name is the attachment's interface name with ds in place of dc, so
	// the two are easy to pair.
	Name string
	// Address and Peer are the tunnel endpoints, always InterfaceAddress
	// and InterfacePeer. The kernel holds Address. The daemon sends from
	// Peer.
	Address netip.Prefix
	Peer    netip.Prefix
	// MTU is the attachment's MTU less 20 bytes.
	MTU int
	// Routes are the other sites' networks, which the interface carries.
	// They are every network the operator permits sending to. Packets go
	// only to those another Connector advertises. It is empty when the
	// machine only forwards to its own networks.
	Routes []netip.Prefix
	// Local are this site's networks: the hosts the project network may
	// reach, and the hosts that may send to other sites.
	Local []netip.Prefix
}

// NewInterface describes the site interface that belongs beside the
// attachment interface named attachment, whose MTU is mtu. local are this
// site's networks and permitted the other sites' networks the operator
// permits. Call Validate before using it.
func NewInterface(attachment string, mtu int, local, permitted []netip.Prefix) Interface {
	return Interface{
		Name:    "ds" + strings.TrimPrefix(attachment, "dc"),
		Address: InterfaceAddress,
		Peer:    InterfacePeer,
		MTU:     InterfaceMTU(mtu),
		Routes:  slices.Clone(permitted),
		Local:   slices.Clone(local),
	}
}

// unicastIPv4 is the helper's rule for an address a route may start or end
// on.
func unicastIPv4(address netip.Addr) bool {
	first := address.As4()[0]
	return first != 0 && first < 224 && !address.IsLoopback() && !address.IsLinkLocalUnicast()
}

// lastAddress returns the highest address of an IPv4 network.
func lastAddress(network netip.Prefix) netip.Addr {
	b := network.Masked().Addr().As4()
	for bit := network.Bits(); bit < 32; bit++ {
		b[bit/8] |= 1 << (7 - bit%8)
	}
	return netip.AddrFrom4(b)
}

// Validate accepts only the IPv4 interface of a site router that belongs to
// the attachment interface named attachment, whose MTU is mtu: its name, the
// tunnel addresses, an MTU that fits the attachment's, at least one network
// of this site, and IPv4 networks that are masked, unicast, forwardable, no
// wider than a /8, at most 32 together, and overlap neither each other nor
// the tunnel addresses. These are the Rust plugin's and helper's rules
// together, except that the other sites' list may be empty: forwarding to
// this site's own networks needs the interface too.
func (i Interface) Validate(attachment string, mtu int) error {
	if !managedInterface.MatchString(attachment) {
		return fmt.Errorf("site: attachment interface %q is not dc and ten hex digits", attachment)
	}
	if i.Name != "ds"+strings.TrimPrefix(attachment, "dc") {
		return fmt.Errorf("site: interface %q does not belong to attachment %q", i.Name, attachment)
	}
	if i.Address != InterfaceAddress || i.Peer != InterfacePeer {
		return fmt.Errorf("site: interface addresses %v and %v are not %v and %v", i.Address, i.Peer, InterfaceAddress, InterfacePeer)
	}
	if mtu < minAttachmentMTU || mtu > maxAttachmentMTU || i.MTU != InterfaceMTU(mtu) {
		return fmt.Errorf("site: interface MTU %d does not fit an attachment MTU of %d (1280 to 1500, less 20)", i.MTU, mtu)
	}
	if len(i.Local) == 0 {
		return errors.New("site: the interface needs a network of this site")
	}
	if len(i.Routes)+len(i.Local) > MaxInterfaceNetworks {
		return fmt.Errorf("site: the interface names more than %d networks", MaxInterfaceNetworks)
	}
	var seen []netip.Prefix
	for _, network := range slices.Concat(i.Routes, i.Local) {
		if !Forwardable(network) || network.Bits() < minNetworkBits ||
			!unicastIPv4(network.Addr()) || !unicastIPv4(lastAddress(network)) {
			return fmt.Errorf("site: %v is not a masked unicast IPv4 network of /8 or longer", network)
		}
		if network.Overlaps(InterfaceAddress) || network.Overlaps(InterfacePeer) {
			return fmt.Errorf("site: %v covers the interface's own addresses", network)
		}
		if slices.ContainsFunc(seen, network.Overlaps) {
			return fmt.Errorf("site: %v overlaps another network of the interface", network)
		}
		seen = append(seen, network)
	}
	return nil
}

// Permits reports whether an IPv4 packet may cross the interface: read from
// it (sending true) or written to it (sending false). It is the helper's
// anti-spoofing rule. The packet must be whole, without options or
// fragments, with time to live left. Exactly these shapes pass:
//
//   - Written: from Peer to a host in Local, as TCP, UDP, an ICMP echo
//     request, or an ICMP destination unreachable or time exceeded error.
//     These are the project network's connections to this site.
//   - Read: to Peer, as TCP, UDP or an ICMP echo reply from a host in
//     Local, or as one of those ICMP errors from any unicast address,
//     since a router on the way may report it. These are the answers.
//   - Read: from a host in Local to a host in Routes, as TCP, UDP or an
//     ICMP echo. Written: the reverse. These are this site's connections
//     to other sites.
func (i Interface) Permits(packet []byte, sending bool) bool {
	if len(packet) < ipv4Header || packet[0] != 0x45 ||
		int(word(packet[2:])) != len(packet) ||
		word(packet[6:])&0xbfff != 0 ||
		packet[8] == 0 {
		return false
	}
	echo, request, failure := false, false, false
	switch packet[9] {
	case protoTCP, protoUDP:
	case protoICMP:
		if len(packet) < ipv4Header+8 {
			return false
		}
		switch packet[ipv4Header] {
		case icmp4EchoRequest:
			echo, request = true, true
		case icmp4EchoReply:
			echo = true
		case icmp4Unreachable, icmp4TimeExceeded:
			failure = true
		default:
			return false
		}
	default:
		return false
	}
	source := netip.AddrFrom4([4]byte(packet[12:16]))
	destination := netip.AddrFrom4([4]byte(packet[16:20]))
	contains := func(networks []netip.Prefix, address netip.Addr) bool {
		return slices.ContainsFunc(networks, func(network netip.Prefix) bool { return network.Contains(address) })
	}
	peer := i.Peer.Addr()
	switch {
	case !sending && source == peer:
		return contains(i.Local, destination) && (!echo || request)
	case sending && destination == peer:
		if failure {
			return unicastIPv4(source) && source != peer
		}
		return contains(i.Local, source) && (!echo || !request)
	case source == peer || destination == peer || failure:
		return false
	}
	local, remote := source, destination
	if !sending {
		local, remote = destination, source
	}
	return contains(i.Local, local) && contains(i.Routes, remote) && remote != i.Address.Addr()
}

// Setup is the privileged kernel state a site router needs, as plain data.
// The root helper creates all of it together and removes all of it together.
// Nothing here is adopted from, or replaces, state that already exists.
type Setup struct {
	// Link is the TUN interface to create.
	Link Link
	// Addresses are assigned to the link.
	Addresses []netip.Prefix
	// Routes are installed in the main table through the link, with no
	// gateway. They are the other sites' networks and the peer address,
	// which the kernel must route back into the link once it has undone
	// its masquerade on an answer.
	Routes []netip.Prefix
	// Sysctls are set on the link the setup creates, after it exists.
	// They go away with the link, so there is nothing to restore.
	Sysctls []Sysctl
	// ForwardingFor are this site's networks. Every interface the main
	// table routes one of them through must have
	// net.ipv4.conf.<interface>.forwarding set to 1. The kernel decides
	// by the interface a packet arrives on, so the link's own setting in
	// Sysctls covers packets from the daemon toward the LAN, and these
	// cover packets from the LAN: answers on their way back to the link
	// after the masquerade is undone, and connections to other sites. A
	// helper that sets one must put the old value back when it removes
	// the setup. Setting net.ipv4.ip_forward to 1 instead covers every
	// interface, and is wider than needed.
	ForwardingFor []netip.Prefix
	// Table is the name of the nftables table, of family ip, that holds
	// every rule of the setup and nothing else.
	Table string
	// Ruleset is nftables text that creates Table. Load it in one
	// transaction, as nft -f does. It fails if the table exists.
	Ruleset string
	// RulesetRemoval is nftables text that removes Table and so every
	// rule of the setup at once.
	RulesetRemoval string
	// Filter is the Interface whose Permits rule every packet crossing the
	// link must pass. A helper that relays packets applies it in both
	// directions, and drops and counts a packet that fails rather than
	// ending the session.
	Filter Interface
}

// Link describes a TUN interface.
type Link struct {
	// Name is the interface name. Creation fails if it already exists.
	Name string
	// MTU is the interface MTU. The link is brought up with it.
	MTU int
}

// Sysctl is one kernel setting and the value it must have.
type Sysctl struct {
	Key   string
	Value string
}

// Setup returns the kernel state for the interface. Call Validate first:
// the names and networks go into the ruleset text as they are.
//
// The ruleset has three rules, and each matches only packets that arrived
// on the link:
//
//   - Masquerade what the daemon sends from the peer address to this
//     site's networks, so hosts answer the machine's own LAN address.
//   - Drop what arrived on the link for the machine itself. Without it the
//     project network could reach the machine's own services through its
//     LAN address, past a firewall that trusts the LAN.
//   - Drop what arrived on the link for anywhere but this site's networks,
//     so the peer address never leaves the machine unmasqueraded and the
//     link reaches nothing the administrator did not approve.
//
// It does not accept anything: a firewall that drops forwarded traffic
// still has to let these packets through, which stays with the
// administrator, as does routing the other sites' networks to this machine
// from the LAN.
func (i Interface) Setup() Setup {
	table := "datum_connect_" + i.Name
	local := make([]string, len(i.Local))
	for n, network := range i.Local {
		local[n] = network.String()
	}
	set := "{ " + strings.Join(local, ", ") + " }"
	peer := i.Peer.Addr().String()
	ruleset := fmt.Sprintf(`create table ip %[1]s
add chain ip %[1]s postrouting { type nat hook postrouting priority 100; policy accept; }
add rule ip %[1]s postrouting iifname "%[2]s" oifname != "%[2]s" ip saddr %[3]s ip daddr %[4]s masquerade
add chain ip %[1]s input { type filter hook input priority 0; policy accept; }
add rule ip %[1]s input iifname "%[2]s" drop
add chain ip %[1]s forward { type filter hook forward priority 0; policy accept; }
add rule ip %[1]s forward iifname "%[2]s" ip daddr != %[4]s drop
`, table, i.Name, peer, set)
	return Setup{
		Link:           Link{Name: i.Name, MTU: i.MTU},
		Addresses:      []netip.Prefix{i.Address},
		Routes:         append(slices.Clone(i.Routes), i.Peer),
		Sysctls:        []Sysctl{{Key: "net.ipv4.conf." + i.Name + ".forwarding", Value: "1"}},
		ForwardingFor:  slices.Clone(i.Local),
		Table:          table,
		Ruleset:        ruleset,
		RulesetRemoval: "delete table ip " + table + "\n",
		Filter:         i,
	}
}

// Helper performs the privileged part of site routing. The root helper
// implements it. This package only calls it.
type Helper interface {
	// OpenSite creates the link, addresses and routes of setup and returns
	// the link's packet device, which carries whole IPv4 packets. It must
	// refuse a setup an administrator has not approved. Closing the device
	// removes everything OpenSite created.
	OpenSite(ctx context.Context, setup Setup) (connect.Device, error)
}
