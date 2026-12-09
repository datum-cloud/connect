package site

const (
	ipv4Header = 20
	ipv6Header = 40

	protoICMP   = 1
	protoTCP    = 6
	protoUDP    = 17
	protoICMPv6 = 58

	flagFIN = 0x01
	flagSYN = 0x02
	flagRST = 0x04
	flagACK = 0x10
)

// sum adds b as big-endian 16-bit words, padding an odd last byte with zero.
func sum(b []byte) uint32 {
	var s uint32
	for len(b) >= 2 {
		s += uint32(b[0])<<8 | uint32(b[1])
		b = b[2:]
	}
	if len(b) == 1 {
		s += uint32(b[0]) << 8
	}
	return s
}

// fold reduces s to the 16-bit ones' complement sum.
func fold(s uint32) uint16 {
	for s>>16 != 0 {
		s = s&0xffff + s>>16
	}
	return uint16(s)
}

// transportSum6 is the ones' complement sum TCP and UDP checksums are built
// on, over the IPv6 pseudo header (the 32 address bytes in addrs, the body
// length and the protocol) and body. It is 0xffff for a body whose checksum
// is right, and its complement is the checksum of a body whose checksum
// field is zero.
func transportSum6(addrs []byte, protocol byte, body []byte) uint16 {
	return fold(sum(addrs) + uint32(len(body)>>16) + uint32(len(body)&0xffff) + uint32(protocol) + sum(body))
}

// readdress returns a TCP or UDP checksum after the addresses it covers
// changed from old to updated. The rest of the pseudo header sums to the
// same in IPv4 and IPv6. Adjusting the checksum, rather than computing a new
// one, keeps a packet that was damaged on the way here damaged.
func readdress(checksum uint16, old, updated []byte) uint16 {
	return ^fold(uint32(^checksum) + uint32(^fold(sum(old))) + sum(updated))
}

// checksumOffset is where the checksum sits in a TCP or UDP header.
func checksumOffset(protocol byte) int {
	if protocol == protoTCP {
		return 16
	}
	return 6
}

// Reason says why a packet was dropped. It is an error, and the values this
// package returns are the constants below, so they compare with ==.
type Reason string

func (r Reason) Error() string { return string(r) }

// The reasons a packet is refused.
const (
	ReasonNotIPv6        Reason = "not an IPv6 packet"
	ReasonIPv6Length     Reason = "length differs from the IPv6 header"
	ReasonMalformed      Reason = "malformed TCP or UDP header"
	ReasonProtocol       Reason = "neither TCP nor UDP"
	ReasonChecksum       Reason = "wrong TCP or UDP checksum"
	ReasonUnparsed       Reason = "a TCP/IP stack would not take the packet"
	ReasonSource         Reason = "source outside the VPC routes"
	ReasonConnector      Reason = "addressed to the Connector"
	ReasonRange          Reason = "destination outside the Connector range"
	ReasonNetwork        Reason = "host outside the advertised networks"
	ReasonNotIPv4        Reason = "not an IPv4 packet without options"
	ReasonIPv4Length     Reason = "length differs from the IPv4 header"
	ReasonFragment       Reason = "fragment"
	ReasonExpired        Reason = "time to live ran out"
	ReasonTooLarge       Reason = "too large for the VPC"
	ReasonNotLocal       Reason = "source is not a host of this site"
	ReasonNoRemote       Reason = "destination is not behind another Connector"
	ReasonFlowsFull      Reason = "every flow slot is in use"
	ReasonHostFlowsFull  Reason = "the host holds its share of flow slots"
	ReasonNoTCPForwarder Reason = "no TCP forwarder is configured"
)

// ports returns the source and destination ports of a TCP or UDP header that
// fits body.
func ports(protocol byte, body []byte) (source, destination uint16, err error) {
	switch protocol {
	case protoTCP:
		if len(body) < 20 {
			return 0, 0, ReasonMalformed
		}
		if offset := int(body[12]>>4) * 4; offset < 20 || offset > len(body) {
			return 0, 0, ReasonMalformed
		}
	case protoUDP:
		if len(body) < 8 || int(body[4])<<8|int(body[5]) != len(body) {
			return 0, 0, ReasonMalformed
		}
	default:
		return 0, 0, ReasonProtocol
	}
	return uint16(body[0])<<8 | uint16(body[1]), uint16(body[2])<<8 | uint16(body[3]), nil
}
