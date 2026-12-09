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
// the root helper to open, and so what an administrator approves.
type Interface struct {
	// Name is the attachment's interface name with ds in place of dc, so
	// the two are easy to pair.
	Name string
	// Address and Peer are the tunnel endpoints, always InterfaceAddress
	// and InterfacePeer.
	Address netip.Prefix
	Peer    netip.Prefix
	// MTU is the attachment's MTU less 20 bytes.
	MTU int
	// Routes are the other sites' networks, which the interface carries.
	// They are every network the operator permits sending to. Packets go
	// only to those another Connector advertises.
	Routes []netip.Prefix
	// Local are this site's networks, whose hosts send through it.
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
// tunnel addresses, an MTU that fits the attachment's, and IPv4 networks on
// both sides that are masked, unicast, forwardable, no wider than a /8, at
// most 32 together, and overlap neither each other nor the tunnel
// addresses. These are the plugin's and the helper's rules together, so an
// Interface that passes is one the helper opens.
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
	if len(i.Routes) == 0 || len(i.Local) == 0 {
		return errors.New("site: the interface needs a network on each side")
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
// fragments, with time to live left, and TCP, UDP or an ICMP echo. Its end
// on this site must be inside Local, and its other end inside Routes and not
// the interface's own address.
func (i Interface) Permits(packet []byte, sending bool) bool {
	if len(packet) < ipv4Header || packet[0] != 0x45 ||
		int(packet[2])<<8|int(packet[3]) != len(packet) ||
		(uint16(packet[6])<<8|uint16(packet[7]))&0xbfff != 0 ||
		packet[8] == 0 {
		return false
	}
	switch packet[9] {
	case protoTCP, protoUDP:
	case protoICMP:
		if len(packet) < 28 || (packet[20] != 0 && packet[20] != 8) {
			return false
		}
	default:
		return false
	}
	local := netip.AddrFrom4([4]byte(packet[12:16]))
	remote := netip.AddrFrom4([4]byte(packet[16:20]))
	if !sending {
		local, remote = remote, local
	}
	contains := func(networks []netip.Prefix, address netip.Addr) bool {
		return slices.ContainsFunc(networks, func(network netip.Prefix) bool { return network.Contains(address) })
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
	// gateway.
	Routes []netip.Prefix
	// Requires are kernel settings the site router depends on and Connect
	// never changes. The machine's administrator sets them. A helper may
	// read them to report what is missing.
	Requires []Sysctl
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

// Setup returns the kernel state for the interface. Call Validate first.
//
// The Rust helper installs no firewall or NAT rules and sets no sysctl, and
// neither does this description: letting forwarded traffic through the
// machine's firewall, turning on IPv4 forwarding, and routing the other
// sites' networks to this machine from the LAN stay with the administrator.
func (i Interface) Setup() Setup {
	return Setup{
		Link:      Link{Name: i.Name, MTU: i.MTU},
		Addresses: []netip.Prefix{i.Address},
		Routes:    slices.Clone(i.Routes),
		Requires:  []Sysctl{{Key: "net.ipv4.ip_forward", Value: "1"}},
		Filter:    i,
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
