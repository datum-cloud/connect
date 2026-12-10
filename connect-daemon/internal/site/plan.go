package site

import (
	"errors"
	"fmt"
	"net/netip"
)

// Plan is the addressing of one attachment: the Connector's /96, the one
// address in it that is the Connector itself, and the VPC routes its peers
// live in.
type Plan struct {
	// Prefix is the Connector's /96.
	Prefix netip.Prefix
	// Host is the Connector's own address. Packets for it belong to the
	// kernel interface.
	Host netip.Addr
	// Routes are the VPC routes. Only their addresses may send to hosts
	// behind the Connector, and only they are answered.
	Routes []netip.Prefix
}

// Validate checks that the plan can carry mapped IPv4 hosts: an IPv6 /96
// that contains the Connector's own address.
func (p Plan) Validate() error {
	if !p.Prefix.IsValid() || !p.Prefix.Addr().Is6() || p.Prefix.Addr().Is4In6() || p.Prefix.Bits() != 96 || p.Prefix != p.Prefix.Masked() {
		return fmt.Errorf("site: Connector prefix %v is not a masked IPv6 /96", p.Prefix)
	}
	if !p.Prefix.Contains(p.Host) {
		return fmt.Errorf("site: Connector address %v is outside its prefix %v", p.Host, p.Prefix)
	}
	if len(p.Routes) == 0 {
		return errors.New("site: the attachment has no VPC routes")
	}
	return nil
}

// addresses returns the source and destination of an IPv6 packet.
func addresses(packet []byte) (source, destination netip.Addr, ok bool) {
	if len(packet) < ipv6Header || packet[0]>>4 != 6 {
		return netip.Addr{}, netip.Addr{}, false
	}
	return netip.AddrFrom16([16]byte(packet[8:24])), netip.AddrFrom16([16]byte(packet[24:40])), true
}

func (p Plan) routed(address netip.Addr) bool {
	for _, route := range p.Routes {
		if route.Contains(address) {
			return true
		}
	}
	return false
}

// ForHost reports whether packet is an IPv6 packet addressed to the
// Connector itself.
func (p Plan) ForHost(packet []byte) bool {
	_, destination, ok := addresses(packet)
	return ok && destination == p.Host
}

// Behind reports whether packet is addressed to a host behind the Connector
// rather than to the Connector. Such a packet is translated or dropped, and
// never reaches the kernel interface as it is.
func (p Plan) Behind(packet []byte) bool {
	_, destination, ok := addresses(packet)
	return ok && destination != p.Host && p.Prefix.Contains(destination)
}

// Admit checks a packet from the gateway before it is forwarded to a host
// behind the Connector, and returns the IPv4 host it is for. Every peer in
// the VPC can send here, so a packet is taken only when it is well-formed
// TCP, UDP or an ICMPv6 echo request with hop limit left, comes from a VPC
// route outside the Connector's own range, and is for a host inside
// networks. A source inside the Connector's own range is refused, so a host
// behind the Connector cannot be made to look like a peer and nothing
// hairpins. The error is a [Reason].
func (p Plan) Admit(packet []byte, networks *Networks) (netip.Addr, error) {
	source, destination, ok := addresses(packet)
	if !ok {
		return netip.Addr{}, ReasonNotIPv6
	}
	body := packet[ipv6Header:]
	if int(word(packet[4:])) != len(body) {
		return netip.Addr{}, ReasonIPv6Length
	}
	if packet[7] == 0 {
		return netip.Addr{}, ReasonExpired
	}
	switch protocol := packet[6]; protocol {
	case protoTCP, protoUDP:
		if _, _, err := ports(protocol, body); err != nil {
			return netip.Addr{}, err
		}
		// IPv4 reads a UDP checksum of zero as none at all, which would
		// make a packet IPv6 forbids look whole.
		if protocol == protoUDP && word(body[6:]) == 0 {
			return netip.Addr{}, ReasonChecksum
		}
	case protoICMPv6:
		if len(body) < 8 || body[0] != icmp6EchoRequest || body[1] != 0 {
			return netip.Addr{}, ReasonNotEcho
		}
	default:
		return netip.Addr{}, ReasonNotEcho
	}
	if p.Prefix.Contains(source) || !p.routed(source) {
		return netip.Addr{}, ReasonSource
	}
	if destination == p.Host {
		return netip.Addr{}, ReasonConnector
	}
	host, ok := Embedded(p.Prefix, destination)
	if !ok {
		return netip.Addr{}, ReasonRange
	}
	if networks == nil || !networks.Allows(host) {
		return netip.Addr{}, ReasonNetwork
	}
	return host, nil
}

// Release checks a packet translated from a host behind the Connector
// before the gateway sees it: it must come from a mapped address, never
// from the Connector's own, and go to a VPC route.
func (p Plan) Release(packet []byte) bool {
	source, destination, ok := addresses(packet)
	return ok && source != p.Host && p.Prefix.Contains(source) && p.routed(destination)
}
