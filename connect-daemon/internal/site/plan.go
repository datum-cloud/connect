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
// rather than to the Connector. Such a packet belongs to a forwarder, never
// to the kernel interface.
func (p Plan) Behind(packet []byte) bool {
	_, destination, ok := addresses(packet)
	return ok && destination != p.Host && p.Prefix.Contains(destination)
}

// Admit checks a packet from the gateway before a forwarder sees it, and
// returns the IPv4 host it is for. Every peer in the VPC can send here, so a
// packet is taken only when it is well-formed TCP or UDP with a right
// checksum, comes from a VPC route outside the Connector's own range, and is
// for a host inside networks. The error is a [Reason].
func (p Plan) Admit(packet []byte, networks *Networks) (netip.Addr, error) {
	source, destination, ok := addresses(packet)
	if !ok {
		return netip.Addr{}, ReasonNotIPv6
	}
	body := packet[ipv6Header:]
	if int(packet[4])<<8|int(packet[5]) != len(body) {
		return netip.Addr{}, ReasonIPv6Length
	}
	protocol := packet[6]
	if _, _, err := ports(protocol, body); err != nil {
		return netip.Addr{}, err
	}
	// A forwarder follows flows by the packets it lets through, so it must
	// not count one a receiver would drop for a wrong checksum.
	if transportSum6(packet[8:40], protocol, body) != 0xffff {
		return netip.Addr{}, ReasonChecksum
	}
	// Nor one dropped for any other reason, such as a malformed TCP option
	// or a port of zero.
	if !stackParses(protocol, body) {
		return netip.Addr{}, ReasonUnparsed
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

// Release checks a packet from a forwarder before the gateway sees it: it
// must come from a mapped host, never from the Connector's own address, and
// go to a VPC route.
func (p Plan) Release(packet []byte) bool {
	source, destination, ok := addresses(packet)
	return ok && source != p.Host && p.Prefix.Contains(source) && p.routed(destination)
}

// stackParses reports whether a TCP/IP stack's parser would take a TCP or
// UDP body whose lengths ports already checked. It follows the rules of the
// smoltcp parser the Rust daemon asks: no port of zero (a UDP source port
// may be zero), at most one of SYN, FIN and RST, and TCP options that fit
// their lengths.
func stackParses(protocol byte, body []byte) bool {
	source := uint16(body[0])<<8 | uint16(body[1])
	destination := uint16(body[2])<<8 | uint16(body[3])
	if protocol == protoUDP {
		return destination != 0
	}
	if source == 0 || destination == 0 {
		return false
	}
	control := 0
	for _, flag := range []byte{flagSYN, flagFIN, flagRST} {
		if body[13]&flag != 0 {
			control++
		}
	}
	if control > 1 {
		return false
	}
	options := body[20 : int(body[12]>>4)*4]
	for len(options) > 0 {
		switch options[0] {
		case 0: // end of list
			return true
		case 1: // no operation
			options = options[1:]
			continue
		}
		if len(options) < 2 {
			return false
		}
		length := int(options[1])
		if length < 2 || length > len(options) {
			return false
		}
		switch options[0] {
		case 2: // maximum segment size
			if length != 4 {
				return false
			}
		case 3: // window scale
			if length != 3 {
				return false
			}
		case 4: // selective acknowledgement permitted
			if length != 2 {
				return false
			}
		case 5: // selective acknowledgement ranges
			if length < 10 || (length-2)%8 != 0 {
				return false
			}
		case 8: // timestamp
			if length != 10 {
				return false
			}
		}
		options = options[length:]
	}
	return true
}
