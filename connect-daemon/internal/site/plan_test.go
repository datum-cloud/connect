package site

import (
	"bytes"
	"net/netip"
	"testing"
)

var (
	testPrefix = pfx("fd20:0:4c::a:0:0/96")
	testClient = ip("fd20:0:4c::6:0:1")
)

func testPlan() Plan {
	return Plan{Prefix: testPrefix, Host: ip("fd20:0:4c::a:0:1"), Routes: pfxs("fd20:0:4c::/48")}
}

func ap(a netip.Addr, port uint16) netip.AddrPort { return netip.AddrPortFrom(a, port) }

func TestPlanValidate(t *testing.T) {
	if err := testPlan().Validate(); err != nil {
		t.Fatal(err)
	}
	for name, plan := range map[string]Plan{
		"not a /96":           {Prefix: pfx("fd20:0:4c::/64"), Host: ip("fd20:0:4c::1"), Routes: pfxs("fd20:0:4c::/48")},
		"IPv4":                {Prefix: pfx("10.0.0.0/8"), Host: ip("10.0.0.1"), Routes: pfxs("fd20:0:4c::/48")},
		"unmasked":            {Prefix: pfx("fd20:0:4c::a:0:1/96"), Host: ip("fd20:0:4c::a:0:1"), Routes: pfxs("fd20:0:4c::/48")},
		"host outside prefix": {Prefix: testPrefix, Host: ip("fd20:0:4c::b:0:1"), Routes: pfxs("fd20:0:4c::/48")},
		"no routes":           {Prefix: testPrefix, Host: ip("fd20:0:4c::a:0:1")},
		"zero":                {},
	} {
		if err := plan.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded", name)
		}
	}
}

func TestAdmissionTakesOnlyTCPAndUDPForAdvertisedHostsFromTheVPC(t *testing.T) {
	plan, allowed := testPlan(), networksOf("192.168.1.0/24")
	host := Mapped(testPrefix, ip("192.168.1.5"))
	good := udp6Packet(ap(testClient, 4000), ap(host, 53), []byte("query"))
	if got, err := plan.Admit(good, allowed); err != nil || got != ip("192.168.1.5") {
		t.Fatalf("Admit = %v, %v", got, err)
	}
	if !plan.Behind(good) || plan.ForHost(good) {
		t.Error("a packet for a mapped host must be behind the Connector")
	}

	outside := ip("fd20:0:4c::b:c0a8:105")
	long := append(append([]byte{}, good...), 0)
	tests := []struct {
		name   string
		packet []byte
		want   Reason
		behind bool
	}{
		{"host outside the advertised networks", udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, ip("192.168.2.5")), 53), []byte("q")), ReasonNetwork, true},
		{"the Connector itself", udp6Packet(ap(testClient, 4000), ap(plan.Host, 53), []byte("q")), ReasonConnector, false},
		{"outside the Connector range", udp6Packet(ap(testClient, 4000), ap(outside, 53), []byte("q")), ReasonRange, false},
		{"a stranger", udp6Packet(ap(ip("2001:db8::1"), 4000), ap(host, 53), []byte("q")), ReasonSource, true},
		{"a sibling behind the same Connector", udp6Packet(ap(Mapped(testPrefix, ip("192.168.1.9")), 4000), ap(host, 53), []byte("q")), ReasonSource, true},
		{"ICMPv6 echo", packet6(testClient, host, protoICMPv6, []byte{128, 0, 0, 0, 0, 0, 0, 0}, 2), ReasonProtocol, true},
		{"longer than its header says", long, ReasonIPv6Length, true},
		{"IPv4", bytes.Repeat([]byte{0x45}, 60), ReasonNotIPv6, false},
		{"too short", good[:39], ReasonNotIPv6, false},
		{"empty", nil, ReasonNotIPv6, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := plan.Admit(tt.packet, allowed)
			isReason(t, err, tt.want)
			if got := plan.Behind(tt.packet); got != tt.behind {
				t.Errorf("Behind = %v, want %v", got, tt.behind)
			}
		})
	}
	if !plan.ForHost(udp6Packet(ap(testClient, 4000), ap(plan.Host, 53), []byte("q"))) {
		t.Error("a packet for the Connector's address is the kernel's")
	}
	_, err := plan.Admit(good, networksOf())
	isReason(t, err, ReasonNetwork)
	_, err = plan.Admit(good, nil)
	isReason(t, err, ReasonNetwork)
}

func TestOnlyPacketsFromBehindTheConnectorToTheVPCAreReleased(t *testing.T) {
	plan := testPlan()
	host := Mapped(testPrefix, ip("192.168.1.5"))
	tests := []struct {
		name                string
		source, destination netip.Addr
		want                bool
	}{
		{"a mapped host to the VPC", host, testClient, true},
		{"the Connector's own address", plan.Host, testClient, false},
		{"a source outside the range", testClient, testClient, false},
		{"a destination outside the VPC", host, ip("2001:db8::1"), false},
	}
	for _, tt := range tests {
		if got := plan.Release(udp6Packet(ap(tt.source, 53), ap(tt.destination, 4000), []byte("a"))); got != tt.want {
			t.Errorf("%s: Release = %v, want %v", tt.name, got, tt.want)
		}
	}
	if plan.Release([]byte{0x45, 0}) {
		t.Error("a packet that is not IPv6 was released")
	}
}

func TestAdmissionRefusesTCPAndUDPHeadersThatDoNotFitThePacket(t *testing.T) {
	plan, allowed := testPlan(), networksOf("192.168.1.0/24")
	host := Mapped(testPrefix, ip("192.168.1.5"))
	from, to := ap(testClient, 4000), ap(host, 80)

	edit := func(packet []byte, at int, values ...byte) []byte {
		packet = append([]byte{}, packet...)
		copy(packet[at:], values)
		return packet
	}
	// A TCP segment with options, as the Rust test builds it.
	with := func(sourcePort, destinationPort uint16, flags byte, options []byte) []byte {
		body := []byte{byte(sourcePort >> 8), byte(sourcePort), byte(destinationPort >> 8), byte(destinationPort), 0, 0, 0, 1, 0, 0, 0, 0}
		body = append(body, byte((20+len(options))/4)<<4, flags, 0xff, 0xff, 0, 0, 0, 0)
		body = append(body, options...)
		return packet6(testClient, host, protoTCP, body, 16)
	}
	datagram := udp6Packet(ap(testClient, 4000), ap(host, 53), []byte("abcd"))
	syn := tcp6Packet(from, to, 1, 0, flagSYN, nil)

	tests := []struct {
		name   string
		packet []byte
		want   error
	}{
		{"UDP shorter than its header", packet6(testClient, host, protoUDP, make([]byte, 4), 0), ReasonMalformed},
		{"UDP length too small", edit(datagram, 44, 0, 4), ReasonMalformed},
		{"UDP length too large", edit(datagram, 44, 0, 200), ReasonMalformed},
		{"TCP shorter than its header", packet6(testClient, host, protoTCP, make([]byte, 12), 0), ReasonMalformed},
		{"TCP data offset too small", edit(syn, 52, 0x40), ReasonMalformed},
		{"TCP data offset too large", edit(syn, 52, 0xf0), ReasonMalformed},
		{"a good SYN", syn, nil},
		// A receiver would drop these, so the forwarder must not count them.
		{"TCP checksum wrong", edit(syn, 56, syn[56]^0xff), ReasonChecksum},
		{"UDP without a checksum", edit(datagram, 46, 0, 0), ReasonChecksum},
		// So would it drop a malformed option, a port of zero, or flags
		// that do not go together, whatever the checksum says.
		{"padding options", with(4000, 80, flagACK, []byte{1, 1, 1, 1}), nil},
		{"MSS with a wrong length", with(4000, 80, flagACK, []byte{2, 3, 0, 0}), ReasonUnparsed},
		{"timestamp longer than the options", with(4000, 80, flagACK, []byte{8, 10, 0, 0}), ReasonUnparsed},
		{"option length of zero", with(4000, 80, flagACK, []byte{30, 0, 0, 0}), ReasonUnparsed},
		{"option cut off before its length", with(4000, 80, flagACK, []byte{1, 1, 1, 30}), ReasonUnparsed},
		{"a good MSS and end of list", with(4000, 80, flagSYN, []byte{2, 4, 5, 0xb4, 0, 0, 0, 0}), nil},
		{"an unknown option that fits", with(4000, 80, flagACK, []byte{30, 4, 0, 0}), nil},
		{"TCP source port zero", with(0, 80, flagACK, nil), ReasonUnparsed},
		{"TCP destination port zero", with(4000, 0, flagACK, nil), ReasonUnparsed},
		{"SYN with FIN", with(4000, 80, flagSYN|flagFIN, nil), ReasonUnparsed},
		{"SYN with RST", with(4000, 80, flagSYN|flagRST, nil), ReasonUnparsed},
		{"UDP destination port zero", udp6Packet(ap(testClient, 4000), ap(host, 0), []byte("x")), ReasonUnparsed},
		{"UDP source port zero", udp6Packet(ap(testClient, 0), ap(host, 53), []byte("x")), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := plan.Admit(tt.packet, allowed); err != tt.want {
				t.Errorf("Admit = %v, want %v", err, tt.want)
			}
		})
	}
}

func TestTransportSumMatchesTheLongWay(t *testing.T) {
	// An odd body, and a checksum built by one routine and checked by the
	// other.
	source, destination := testClient, Mapped(testPrefix, ip("192.168.1.5"))
	for _, payload := range [][]byte{nil, []byte("a"), []byte("ab"), []byte("odd"), bytes.Repeat([]byte{0xff}, 1201)} {
		packet := udp6Packet(ap(source, 4000), ap(destination, 53), payload)
		if got := transportSum6(packet[8:40], protoUDP, packet[40:]); got != 0xffff {
			t.Errorf("payload of %d bytes: sum %#x, want 0xffff", len(payload), got)
		}
		built := udp6(ap(source, 4000), ap(destination, 53), payload)
		if !bytes.Equal(built, packet) {
			t.Errorf("payload of %d bytes: udp6 built %x, want %x", len(payload), built, packet)
		}
	}
}
