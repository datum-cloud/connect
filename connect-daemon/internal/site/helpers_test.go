package site

import (
	"net/netip"
	"sync"
	"testing"
	"time"
)

func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func ip(s string) netip.Addr    { return netip.MustParseAddr(s) }

func pfxs(values ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(values))
	for i, v := range values {
		out[i] = pfx(v)
	}
	return out
}

func networksOf(values ...string) *Networks {
	n := &Networks{}
	n.Set(pfxs(values...))
	return n
}

// checksum6 is the checksum of body under the IPv6 pseudo header, computed
// the long way: zero for a body whose checksum is right.
func checksum6(source, destination netip.Addr, protocol byte, body []byte) uint16 {
	s, d := source.As16(), destination.As16()
	bytes := append(append([]byte{}, s[:]...), d[:]...)
	n := len(body)
	bytes = append(bytes, byte(n>>24), byte(n>>16), byte(n>>8), byte(n), 0, 0, 0, protocol)
	bytes = append(bytes, body...)
	return ^fold(sum(bytes))
}

// packet6 builds an IPv6 packet and fills in the checksum at sumAt of body.
func packet6(source, destination netip.Addr, protocol byte, body []byte, sumAt int) []byte {
	body = append([]byte{}, body...)
	c := checksum6(source, destination, protocol, body)
	body[sumAt], body[sumAt+1] = byte(c>>8), byte(c)
	s, d := source.As16(), destination.As16()
	packet := []byte{0x60, 0, 0, 0, byte(len(body) >> 8), byte(len(body)), protocol, 64}
	packet = append(packet, s[:]...)
	packet = append(packet, d[:]...)
	return append(packet, body...)
}

func udpBody(sourcePort, destinationPort uint16, payload []byte) []byte {
	n := 8 + len(payload)
	body := []byte{byte(sourcePort >> 8), byte(sourcePort), byte(destinationPort >> 8), byte(destinationPort), byte(n >> 8), byte(n), 0, 0}
	return append(body, payload...)
}

func tcpBody(sourcePort, destinationPort uint16, sequence, acknowledged uint32, flags byte, payload []byte) []byte {
	body := []byte{
		byte(sourcePort >> 8), byte(sourcePort), byte(destinationPort >> 8), byte(destinationPort),
		byte(sequence >> 24), byte(sequence >> 16), byte(sequence >> 8), byte(sequence),
		byte(acknowledged >> 24), byte(acknowledged >> 16), byte(acknowledged >> 8), byte(acknowledged),
		0x50, flags, 0xff, 0xff, 0, 0, 0, 0,
	}
	return append(body, payload...)
}

func udp6Packet(source, destination netip.AddrPort, payload []byte) []byte {
	return packet6(source.Addr(), destination.Addr(), protoUDP, udpBody(source.Port(), destination.Port(), payload), 6)
}

func tcp6Packet(source, destination netip.AddrPort, sequence, acknowledged uint32, flags byte, payload []byte) []byte {
	return packet6(source.Addr(), destination.Addr(), protoTCP, tcpBody(source.Port(), destination.Port(), sequence, acknowledged, flags, payload), 16)
}

func pseudo4(source, destination netip.Addr, protocol byte, length int) []byte {
	s, d := source.As4(), destination.As4()
	return append(append(append([]byte{}, s[:]...), d[:]...), 0, protocol, byte(length>>8), byte(length))
}

func pseudo6(packet []byte) []byte {
	n := len(packet) - 40
	return append(append([]byte{}, packet[8:40]...), byte(n>>24), byte(n>>16), byte(n>>8), byte(n), 0, 0, 0, packet[6])
}

func checksumOver(pseudo, body []byte) uint16 { return ^fold(sum(pseudo) + sum(body)) }

// packet4 builds an IPv4 packet around a TCP or UDP body, with both
// checksums right. Other protocols get no transport checksum.
func packet4(source, destination netip.Addr, protocol byte, body []byte) []byte {
	body = append([]byte{}, body...)
	if at := checksumOffset(protocol); (protocol == protoTCP || protocol == protoUDP) && len(body) >= at+2 {
		c := checksumOver(pseudo4(source, destination, protocol, len(body)), body)
		body[at], body[at+1] = byte(c>>8), byte(c)
	}
	total := 20 + len(body)
	s, d := source.As4(), destination.As4()
	packet := []byte{0x45, 0, byte(total >> 8), byte(total), 0, 1, 0x40, 0, 63, protocol, 0, 0}
	packet = append(packet, s[:]...)
	packet = append(packet, d[:]...)
	h := ^fold(sum(packet))
	packet[10], packet[11] = byte(h>>8), byte(h)
	return append(packet, body...)
}

// answer6 is the other site's answer to sent, as its forwarder would send
// it: the addresses swapped around body.
func answer6(sent, body []byte) []byte {
	packet := []byte{0x60, 0, 0, 0, byte(len(body) >> 8), byte(len(body)), sent[6], 64}
	packet = append(packet, sent[24:40]...)
	packet = append(packet, sent[8:24]...)
	packet = append(packet, body...)
	at := 40 + checksumOffset(sent[6])
	packet[at], packet[at+1] = 0, 0
	c := checksumOver(pseudo6(packet), packet[40:])
	packet[at], packet[at+1] = byte(c>>8), byte(c)
	return packet
}

// clock is a time source a test moves by hand.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func newClock() *clock { return &clock{now: time.Unix(1_700_000_000, 0)} }

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) Advance(d time.Duration) {
	c.mu.Lock()
	c.now = c.now.Add(d)
	c.mu.Unlock()
}

func isReason(t *testing.T, err error, want Reason) {
	t.Helper()
	if err != want {
		t.Fatalf("got %v, want %q", err, want)
	}
}

// echo6Packet builds an ICMPv6 echo request or reply.
func echo6Packet(source, destination netip.Addr, kind byte, id, sequence uint16, payload []byte) []byte {
	body := append([]byte{kind, 0, 0, 0, byte(id >> 8), byte(id), byte(sequence >> 8), byte(sequence)}, payload...)
	return packet6(source, destination, protoICMPv6, body, 2)
}

// icmp4Packet builds an IPv4 packet around an ICMP message, with both
// checksums right.
func icmp4Packet(source, destination netip.Addr, message []byte) []byte {
	message = append([]byte{}, message...)
	message[2], message[3] = 0, 0
	c := ^fold(sum(message))
	message[2], message[3] = byte(c>>8), byte(c)
	return packet4(source, destination, protoICMP, message)
}

func echo4Packet(source, destination netip.Addr, kind byte, id, sequence uint16, payload []byte) []byte {
	return icmp4Packet(source, destination, append([]byte{kind, 0, 0, 0, byte(id >> 8), byte(id), byte(sequence >> 8), byte(sequence)}, payload...))
}

// whole4 reports what is wrong with an IPv4 packet, computing every
// checksum from scratch: "" when its header and its TCP, UDP or ICMP
// checksum are right.
func whole4(packet []byte) string {
	if len(packet) < 20 || packet[0] != 0x45 || int(packet[2])<<8|int(packet[3]) != len(packet) {
		return "bad IPv4 header"
	}
	if fold(sum(packet[:20])) != 0xffff {
		return "wrong IPv4 header checksum"
	}
	body := packet[20:]
	var c uint16
	switch packet[9] {
	case protoICMP:
		c = ^fold(sum(body))
	default:
		c = checksumOver(pseudo4(netip.AddrFrom4([4]byte(packet[12:16])), netip.AddrFrom4([4]byte(packet[16:20])), packet[9], len(body)), body)
	}
	if c != 0 {
		return "wrong transport checksum"
	}
	return ""
}

// whole6 is whole4 for an IPv6 packet.
func whole6(packet []byte) string {
	if len(packet) < 40 || packet[0]>>4 != 6 || int(packet[4])<<8|int(packet[5]) != len(packet)-40 {
		return "bad IPv6 header"
	}
	if checksumOver(pseudo6(packet), packet[40:]) != 0 {
		return "wrong transport checksum"
	}
	return ""
}

// testMTU is the largest IPv6 packet the test sessions carry.
const testMTU = 1280
