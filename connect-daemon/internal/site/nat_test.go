package site

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

// The NAT tests use the plan of the plan tests: the Connector's /96 is
// fd20:db8:4c::a:0:0/96 and its peers live in fd20:db8:4c::/48.
var (
	natHost   = ip("192.168.1.5")
	natMapped = Mapped(testPrefix, natHost)
	natPeer   = ip("192.0.0.1")
)

func testNAT(t *testing.T, allowed ...string) (*NAT, *Networks, *clock) {
	t.Helper()
	if len(allowed) == 0 {
		allowed = []string{"192.168.1.0/24"}
	}
	networks, c := networksOf(allowed...), newClock()
	n, err := newNAT(NATConfig{Plan: testPlan(), Networks: networks, MTU: 1280}, c.Now)
	if err != nil {
		t.Fatal(err)
	}
	return n, networks, c
}

func mustToLAN(t *testing.T, n *NAT, packet []byte) []byte {
	t.Helper()
	out, err := n.ToLAN(packet)
	if err != nil {
		t.Fatalf("ToLAN: %v", err)
	}
	if problem := whole4(out); problem != "" {
		t.Fatalf("ToLAN: %s in % x", problem, out)
	}
	return out
}

func mustFromLAN(t *testing.T, n *NAT, packet []byte) []byte {
	t.Helper()
	out, err := n.FromLAN(packet)
	if err != nil {
		t.Fatalf("FromLAN: %v", err)
	}
	if problem := whole6(out); problem != "" {
		t.Fatalf("FromLAN: %s in % x", problem, out)
	}
	return out
}

func addr4(b []byte) netip.Addr { return netip.AddrFrom4([4]byte(b)) }

func TestNewNATRefusesWhatItCannotRun(t *testing.T) {
	for name, cfg := range map[string]NATConfig{
		"no plan":     {Networks: &Networks{}, MTU: 1280},
		"no networks": {Plan: testPlan(), MTU: 1280},
		"a small MTU": {Plan: testPlan(), Networks: &Networks{}, MTU: 1279},
	} {
		if _, err := NewNAT(cfg); err == nil {
			t.Errorf("%s: NewNAT succeeded", name)
		}
	}
	if _, err := NewNAT(NATConfig{Plan: testPlan(), Networks: &Networks{}, MTU: 1280}); err != nil {
		t.Error(err)
	}
}

func TestTCPAndUDPGoToTheHostFromThePeerAddressAndComeBack(t *testing.T) {
	n, _, _ := testNAT(t)
	for _, tt := range []struct {
		name           string
		protocol       byte
		request, reply func(source, destination uint16) []byte
	}{
		{"TCP", protoTCP,
			func(s, d uint16) []byte { return tcpBody(s, d, 1000, 0, flagSYN, []byte("hello")) },
			func(s, d uint16) []byte { return tcpBody(s, d, 500, 1001, flagSYN|flagACK, []byte("world!")) }},
		{"UDP", protoUDP,
			func(s, d uint16) []byte { return udpBody(s, d, []byte("odd")) },
			func(s, d uint16) []byte { return udpBody(s, d, []byte("answer")) }},
	} {
		t.Run(tt.name, func(t *testing.T) {
			at := checksumOffset(tt.protocol)
			request := tt.request(4000, 80)
			sent := mustToLAN(t, n, packet6(testClient, natMapped, tt.protocol, request, at))
			if addr4(sent[12:16]) != natPeer || addr4(sent[16:20]) != natHost {
				t.Errorf("addresses % x", sent[12:20])
			}
			if sent[9] != tt.protocol || sent[8] != 64 || sent[6] != 0x40 {
				t.Errorf("header % x", sent[:20])
			}
			port := word(sent[20:])
			if port < natPortLow {
				t.Errorf("source port %d is outside the range", port)
			}
			if word(sent[22:]) != 80 {
				t.Errorf("destination port %d", word(sent[22:]))
			}
			// Nothing but the source port and the checksum changed.
			if !bytes.Equal(sent[22:20+at], request[2:at]) || !bytes.Equal(sent[20+at+2:], request[at+2:]) {
				t.Error("the body changed beyond its port and checksum")
			}

			// The kernel hands the host's answer back to the peer address.
			reply := tt.reply(80, port)
			back := mustFromLAN(t, n, packet4(natHost, natPeer, tt.protocol, reply))
			source, destination, _ := addresses(back)
			if source != natMapped || destination != testClient {
				t.Errorf("answer from %v to %v", source, destination)
			}
			if back[6] != tt.protocol || back[7] != 63 {
				t.Errorf("next header %d, hop limit %d", back[6], back[7])
			}
			if word(back[40:]) != 80 || word(back[42:]) != 4000 {
				t.Errorf("ports %d to %d", word(back[40:]), word(back[42:]))
			}
			if !bytes.Equal(back[40+at+2:], reply[at+2:]) {
				t.Error("the answer's body changed")
			}
			// The same flow keeps its port.
			again := mustToLAN(t, n, packet6(testClient, natMapped, tt.protocol, tt.request(4000, 80), at))
			if word(again[20:]) != port {
				t.Errorf("the flow moved from port %d to %d", port, word(again[20:]))
			}
		})
	}
	if n.Flows() != 2 {
		t.Errorf("%d flows, want 2", n.Flows())
	}
}

func TestAnEchoIsGivenAnIdentifierAndItsReplyComesBack(t *testing.T) {
	n, _, _ := testNAT(t)
	for _, payload := range [][]byte{nil, []byte("odd"), []byte("even"), bytes.Repeat([]byte{0xff}, 1000)} {
		sent := mustToLAN(t, n, echo6Packet(testClient, natMapped, icmp6EchoRequest, 0x1234, 7, payload))
		if sent[9] != protoICMP || sent[20] != icmp4EchoRequest || sent[21] != 0 {
			t.Fatalf("not an ICMPv4 echo request: % x", sent[:28])
		}
		id := word(sent[24:])
		if id < natPortLow || word(sent[26:]) != 7 || !bytes.Equal(sent[28:], payload) {
			t.Errorf("identifier %d, sequence %d, payload % x", id, word(sent[26:]), sent[28:])
		}
		back := mustFromLAN(t, n, echo4Packet(natHost, natPeer, icmp4EchoReply, id, 7, payload))
		if back[6] != protoICMPv6 || back[40] != icmp6EchoReply || word(back[44:]) != 0x1234 || word(back[46:]) != 7 {
			t.Errorf("not the reply the client waits for: % x", back[40:48])
		}
		if source, destination, _ := addresses(back); source != natMapped || destination != testClient {
			t.Errorf("reply from %v to %v", source, destination)
		}
		if !bytes.Equal(back[48:], payload) {
			t.Error("the payload changed")
		}
	}
	if n.Flows() != 1 {
		t.Errorf("%d flows, want 1", n.Flows())
	}
}

func TestUDPWithoutAChecksumFromTheHostIsGivenOne(t *testing.T) {
	n, _, _ := testNAT(t)
	sent := mustToLAN(t, n, udp6Packet(ap(testClient, 4000), ap(natMapped, 53), []byte("ask")))
	reply := packet4(natHost, natPeer, protoUDP, udpBody(53, word(sent[20:]), []byte("told")))
	reply[26], reply[27] = 0, 0
	back := mustFromLAN(t, n, reply)
	if word(back[46:]) == 0 {
		t.Error("the IPv6 packet has no UDP checksum")
	}
}

func TestADamagedPacketStaysDamagedThroughTheNAT(t *testing.T) {
	n, _, _ := testNAT(t)
	damage := func(packet []byte) []byte {
		packet = append([]byte{}, packet...)
		packet[len(packet)-1] ^= 0xff
		return packet
	}
	requests := map[string][]byte{
		"TCP":  tcp6Packet(ap(testClient, 4000), ap(natMapped, 80), 1, 0, flagSYN, []byte("hello")),
		"UDP":  udp6Packet(ap(testClient, 4000), ap(natMapped, 53), []byte("hello")),
		"echo": echo6Packet(testClient, natMapped, icmp6EchoRequest, 9, 1, []byte("hello")),
	}
	for name, request := range requests {
		sent, err := n.ToLAN(damage(request))
		if err != nil {
			t.Fatalf("%s: ToLAN: %v", name, err)
		}
		if whole4(sent) != "wrong transport checksum" {
			t.Errorf("%s: the translation repaired a damaged packet", name)
		}
		var reply []byte
		switch name {
		case "TCP":
			reply = packet4(natHost, natPeer, protoTCP, tcpBody(80, word(sent[20:]), 5, 2, flagACK, []byte("reply")))
		case "UDP":
			reply = packet4(natHost, natPeer, protoUDP, udpBody(53, word(sent[20:]), []byte("reply")))
		case "echo":
			reply = echo4Packet(natHost, natPeer, icmp4EchoReply, word(sent[24:]), 1, []byte("reply"))
		}
		back, err := n.FromLAN(damage(reply))
		if err != nil {
			t.Fatalf("%s: FromLAN: %v", name, err)
		}
		if whole6(back) != "wrong transport checksum" {
			t.Errorf("%s: the translation repaired a damaged answer", name)
		}
	}
}

func TestOnlyPeersOfTheVPCReachOnlyAdvertisedHosts(t *testing.T) {
	n, networks, _ := testNAT(t)
	to := ap(natMapped, 53)
	edit := func(packet []byte, at int, values ...byte) []byte {
		packet = append([]byte{}, packet...)
		copy(packet[at:], values)
		return packet
	}
	good := udp6Packet(ap(testClient, 4000), to, []byte("q"))
	tests := []struct {
		name   string
		packet []byte
		want   Reason
	}{
		{"a stranger", udp6Packet(ap(ip("2001:db8::1"), 4000), to, []byte("q")), ReasonSource},
		// A source inside the Connector's own range would hairpin, and
		// could pass for a host of this site.
		{"a host behind this Connector", udp6Packet(ap(Mapped(testPrefix, ip("192.168.1.9")), 4000), to, []byte("q")), ReasonSource},
		{"the Connector's own address", udp6Packet(ap(testPlan().Host, 4000), to, []byte("q")), ReasonSource},
		{"a host outside the advertised networks", udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, ip("192.168.2.5")), 53), []byte("q")), ReasonNetwork},
		{"the Connector itself", udp6Packet(ap(testClient, 4000), ap(testPlan().Host, 53), []byte("q")), ReasonConnector},
		{"another Connector's range", udp6Packet(ap(testClient, 4000), ap(ip("fd20:db8:4c::b:c0a8:105"), 53), []byte("q")), ReasonRange},
		{"an echo reply nobody asked for", echo6Packet(testClient, natMapped, icmp6EchoReply, 1, 1, nil), ReasonNotEcho},
		{"another protocol", packet6(testClient, natMapped, 47, make([]byte, 8), 2), ReasonNotEcho},
		{"an extension header", packet6(testClient, natMapped, 44, make([]byte, 16), 2), ReasonNotEcho},
		{"hop limit ran out", edit(good, 7, 0), ReasonExpired},
		{"UDP without a checksum", edit(good, 46, 0, 0), ReasonChecksum},
		{"a UDP length that does not fit", edit(good, 44, 0, 200), ReasonMalformed},
		{"a TCP header that does not fit", packet6(testClient, natMapped, protoTCP, make([]byte, 12), 0), ReasonMalformed},
		{"longer than its header says", append(append([]byte{}, good...), 0), ReasonIPv6Length},
		{"larger than the session carries", udp6Packet(ap(testClient, 4000), to, make([]byte, 1233)), ReasonTooLarge},
		{"IPv4", packet4(natPeer, natHost, protoUDP, udpBody(1, 2, nil)), ReasonNotIPv6},
		{"empty", nil, ReasonNotIPv6},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := n.ToLAN(tt.packet)
			isReason(t, err, tt.want)
		})
	}
	if n.Flows() != 0 {
		t.Errorf("%d flows were opened by refused packets", n.Flows())
	}
	mustToLAN(t, n, udp6Packet(ap(testClient, 4000), to, make([]byte, 1232)))

	// A network that is withdrawn takes its open flows with it, both ways.
	sent := mustToLAN(t, n, good)
	reply := packet4(natHost, natPeer, protoUDP, udpBody(53, word(sent[20:]), []byte("a")))
	mustFromLAN(t, n, reply)
	networks.Set(nil)
	_, err := n.ToLAN(good)
	isReason(t, err, ReasonNetwork)
	_, err = n.FromLAN(reply)
	isReason(t, err, ReasonNetwork)
}

func TestNothingLeavesTheLANThatAnswersNoOpenFlow(t *testing.T) {
	n, _, c := testNAT(t)
	sent := mustToLAN(t, n, tcp6Packet(ap(testClient, 4000), ap(natMapped, 80), 1, 0, flagSYN, nil))
	port := word(sent[20:])
	echo := mustToLAN(t, n, echo6Packet(testClient, natMapped, icmp6EchoRequest, 5, 1, nil))
	id := word(echo[24:])
	reply := func(source netip.Addr, sourcePort, destinationPort uint16) []byte {
		return packet4(source, natPeer, protoTCP, tcpBody(sourcePort, destinationPort, 1, 2, flagSYN|flagACK, nil))
	}
	good := reply(natHost, 80, port)
	edit := func(at int, values ...byte) []byte {
		packet := append([]byte{}, good...)
		copy(packet[at:], values)
		return packet
	}
	tests := []struct {
		name   string
		packet []byte
		want   Reason
	}{
		{"a port no flow holds", reply(natHost, 80, port+1), ReasonNoFlow},
		{"a port below the range", reply(natHost, 80, 80), ReasonNoFlow},
		{"another host on the flow's port", reply(ip("192.168.1.6"), 80, port), ReasonNoFlow},
		{"another port of the host", reply(natHost, 81, port), ReasonNoFlow},
		{"the other protocol on the flow's port", packet4(natHost, natPeer, protoUDP, udpBody(80, port, nil)), ReasonNoFlow},
		{"an echo reply with an identifier no echo holds", echo4Packet(natHost, natPeer, icmp4EchoReply, id+1, 1, nil), ReasonNoFlow},
		{"an echo reply from another host", echo4Packet(ip("192.168.1.6"), natPeer, icmp4EchoReply, id, 1, nil), ReasonNoFlow},
		{"an echo reply with a code", icmp4Packet(natHost, natPeer, []byte{0, 1, 0, 0, byte(id >> 8), byte(id), 0, 1}), ReasonICMP},
		{"an echo request from the host", echo4Packet(natHost, natPeer, icmp4EchoRequest, id, 1, nil), ReasonICMP},
		{"not for the peer address", packet4(natHost, ip("192.0.0.2"), protoTCP, tcpBody(80, port, 1, 2, flagACK, nil)), ReasonNotPeer},
		{"another protocol", packet4(natHost, natPeer, 47, make([]byte, 8)), ReasonNotEcho},
		{"a fragment", edit(6, 0x20), ReasonFragment},
		{"a later fragment", edit(6, 0, 9), ReasonFragment},
		{"IPv4 options", edit(0, 0x46), ReasonNotIPv4},
		{"time to live ran out", edit(8, 0), ReasonExpired},
		{"shorter than its header says", good[:len(good)-1], ReasonIPv4Length},
		{"a TCP header that does not fit", packet4(natHost, natPeer, protoTCP, make([]byte, 12)), ReasonMalformed},
		{"a short ICMP message", packet4(natHost, natPeer, protoICMP, []byte{0, 0, 0, 0}), ReasonMalformed},
		{"larger than the session carries", packet4(natHost, natPeer, protoUDP, udpBody(80, port, make([]byte, 1233))), ReasonTooLarge},
		{"IPv6", tcp6Packet(ap(testClient, 4000), ap(natMapped, 80), 1, 0, flagSYN, nil), ReasonNotIPv4},
		{"empty", nil, ReasonNotIPv4},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := n.FromLAN(tt.packet)
			isReason(t, err, tt.want)
		})
	}
	mustFromLAN(t, n, good)
	mustFromLAN(t, n, echo4Packet(natHost, natPeer, icmp4EchoReply, id, 1, nil))

	// An echo that fell silent is answered no more.
	c.Advance(echoIdle)
	_, err := n.FromLAN(echo4Packet(natHost, natPeer, icmp4EchoReply, id, 1, nil))
	isReason(t, err, ReasonNoFlow)
}

func TestEachFlowHasItsOwnPortUntilItEnds(t *testing.T) {
	n, _, c := testNAT(t)
	n.portLow, n.portHigh = 40000, 40003
	open := func(protocol byte, clientPort uint16) (uint16, error) {
		var packet []byte
		switch protocol {
		case protoUDP:
			packet = udp6Packet(ap(testClient, clientPort), ap(natMapped, 53), nil)
		case protoTCP:
			packet = tcp6Packet(ap(testClient, clientPort), ap(natMapped, 80), 1, 0, flagSYN, nil)
		default:
			packet = echo6Packet(testClient, natMapped, icmp6EchoRequest, clientPort, 1, nil)
		}
		out, err := n.ToLAN(packet)
		if err != nil {
			return 0, err
		}
		if protocol == protoICMP {
			return word(out[24:]), nil
		}
		return word(out[20:]), nil
	}
	seen := map[uint16]bool{}
	for client := range uint16(4) {
		port, err := open(protoUDP, 1000+client)
		if err != nil {
			t.Fatal(err)
		}
		if port < 40000 || port > 40003 || seen[port] {
			t.Fatalf("port %d is outside the range or already held", port)
		}
		seen[port] = true
	}
	_, err := open(protoUDP, 2000)
	isReason(t, err, ReasonPortsFull)
	// A flow already open keeps its port, and each protocol has its own.
	if port, err := open(protoUDP, 1000); err != nil || !seen[port] {
		t.Errorf("an open flow got port %d, %v", port, err)
	}
	for _, protocol := range []byte{protoTCP, protoICMP} {
		if _, err := open(protocol, 1000); err != nil {
			t.Errorf("protocol %d: %v", protocol, err)
		}
	}

	// One flow keeps talking and the rest fall silent. Only their ports
	// come back, and none is handed out while its flow is in the table.
	c.Advance(udpIdle - time.Second)
	kept, err := open(protoUDP, 1001)
	if err != nil {
		t.Fatal(err)
	}
	c.Advance(2 * time.Second)
	for client := range uint16(3) {
		port, err := open(protoUDP, 3000+client)
		if err != nil {
			t.Fatalf("no port after the old flows ended: %v", err)
		}
		if port == kept {
			t.Fatalf("port %d was reused while its flow is open", port)
		}
	}
	_, err = open(protoUDP, 4000)
	isReason(t, err, ReasonPortsFull)
	// An answer on a port goes to the flow that holds it now.
	back := mustFromLAN(t, n, packet4(natHost, natPeer, protoUDP, udpBody(53, kept, nil)))
	if word(back[42:]) != 1001 {
		t.Errorf("the answer went to client port %d, want 1001", word(back[42:]))
	}
}

func TestTheTableIsBoundedForEachSourceAndAltogether(t *testing.T) {
	n, _, c := testNAT(t)
	n.maxPerSource, n.maxFlows = 4, 6
	other := ip("fd20:db8:4c::8:0:1")
	open := func(client netip.Addr, port uint16) error {
		_, err := n.ToLAN(udp6Packet(ap(client, port), ap(natMapped, 53), nil))
		return err
	}
	for port := range uint16(4) {
		if err := open(testClient, port+1); err != nil {
			t.Fatal(err)
		}
	}
	isReason(t, open(testClient, 9000), ReasonSourceFull)
	// A flow already open keeps sending, and another source has room.
	if err := open(testClient, 1); err != nil {
		t.Errorf("an open flow was refused: %v", err)
	}
	for port := range uint16(2) {
		if err := open(other, port+1); err != nil {
			t.Fatal(err)
		}
	}
	isReason(t, open(other, 9000), ReasonFlowsFull)
	if n.Flows() != 6 {
		t.Errorf("%d flows, want 6", n.Flows())
	}
	// Flows that fell silent free their slots, for their source too.
	c.Advance(udpIdle + sweepInterval)
	for port := range uint16(4) {
		if err := open(testClient, 100+port); err != nil {
			t.Fatalf("no room after the old flows ended: %v", err)
		}
	}
	if n.Flows() != 4 || len(n.held) != 1 || n.held[testClient] != 4 || len(n.ports) != 4 {
		t.Errorf("%d flows, %d ports, held %v", n.Flows(), len(n.ports), n.held)
	}
}

func TestTheDefaultLimitsHold(t *testing.T) {
	n, _, _ := testNAT(t)
	for i := range natMaxFlows {
		client := netip.AddrFrom16([16]byte{0xfd, 0x20, 0x0d, 0xb8, 0, 0x4c, 0, 0, 0, 0, 0, 6, 0, byte(i / natMaxFlowsPerSource), 0, 1})
		if _, err := n.ToLAN(udp6Packet(ap(client, uint16(1+i%natMaxFlowsPerSource)), ap(natMapped, 53), nil)); err != nil {
			t.Fatalf("flow %d: %v", i, err)
		}
	}
	_, err := n.ToLAN(udp6Packet(ap(testClient, 4000), ap(natMapped, 53), nil))
	isReason(t, err, ReasonFlowsFull)
}

func TestANATFlowLastsAsLongAsItsConnection(t *testing.T) {
	n, _, c := testNAT(t)
	var port uint16
	out := func(flags byte) {
		t.Helper()
		sent := mustToLAN(t, n, tcp6Packet(ap(testClient, 4000), ap(natMapped, 22), 1, 0, flags, nil))
		port = word(sent[20:])
	}
	back := func(flags byte) bool {
		_, err := n.FromLAN(packet4(natHost, natPeer, protoTCP, tcpBody(22, port, 1, 2, flags, nil)))
		return err == nil
	}
	want := func(got, expected bool, what string) {
		t.Helper()
		if got != expected {
			t.Fatalf("%s: answer taken = %v, want %v", what, got, expected)
		}
	}
	// Unanswered, it is given up after four minutes.
	out(flagSYN)
	c.Advance(tcpOpening)
	want(back(flagSYN|flagACK), false, "an unanswered flow after four minutes")
	// Answered, it survives hours of silence, on the same port.
	out(flagSYN)
	first := port
	want(back(flagSYN|flagACK), true, "the answer to a SYN")
	c.Advance(tcpEstablished - time.Second)
	want(back(flagACK), true, "an established flow after hours")
	// One side's FIN leaves the other free to send. Both end it.
	out(flagFIN | flagACK)
	c.Advance(tcpClosed)
	want(back(flagFIN|flagACK), true, "the host's FIN")
	want(back(flagACK), true, "the last acknowledgement")
	c.Advance(tcpClosed)
	want(back(flagACK), false, "a flow both sides finished")
	// A new connection on the same ports starts over, and a reset from
	// either side ends it.
	out(flagSYN)
	want(back(flagSYN|flagACK), true, "a connection after a finished one")
	want(back(flagRST), true, "the host's reset")
	c.Advance(tcpClosed)
	want(back(flagACK), false, "a flow the host reset")
	out(flagSYN)
	want(back(flagSYN|flagACK), true, "a connection after a reset one")
	out(flagRST)
	c.Advance(tcpClosed)
	want(back(flagACK), false, "a flow the client reset")
	if port != first && n.Flows() > 1 {
		t.Errorf("the connection holds %d flows", n.Flows())
	}
	// UDP ends after a minute of silence.
	sent := mustToLAN(t, n, udp6Packet(ap(testClient, 4000), ap(natMapped, 53), nil))
	reply := packet4(natHost, natPeer, protoUDP, udpBody(53, word(sent[20:]), nil))
	c.Advance(udpIdle - time.Second)
	mustFromLAN(t, n, reply)
	c.Advance(udpIdle)
	if _, err := n.FromLAN(reply); err != ReasonNoFlow {
		t.Errorf("a UDP answer after the idle time: %v", err)
	}
}

// error4 builds an ICMPv4 error from reporter that quotes sent, the
// packet the NAT wrote, cut to the header and quote bytes of its body.
func error4(reporter netip.Addr, kind, code byte, mtu uint16, sent []byte, quote int) []byte {
	message := []byte{kind, code, 0, 0, 0, 0, byte(mtu >> 8), byte(mtu)}
	return icmp4Packet(reporter, natPeer, append(message, sent[:min(len(sent), 20+quote)]...))
}

// error6 builds an ICMPv6 error from reporter to the mapped host that
// quotes sent, a packet the NAT gave the tunnel.
func error6(reporter netip.Addr, kind, code byte, mtu uint32, sent []byte, quote int) []byte {
	message := []byte{kind, code, 0, 0, byte(mtu >> 24), byte(mtu >> 16), byte(mtu >> 8), byte(mtu)}
	message = append(message, sent[:min(len(sent), 40+quote)]...)
	return packet6(reporter, netip.AddrFrom16([16]byte(sent[8:24])), protoICMPv6, message, 2)
}

func TestAnICMPErrorFromTheLANReachesTheClientAsICMPv6(t *testing.T) {
	router := ip("192.168.1.1")
	tests := []struct {
		name               string
		kind, code         byte
		mtu                uint16
		wantKind, wantCode byte
		wantMTU            uint32
	}{
		{"network unreachable", 3, 0, 0, 1, 0, 0},
		{"host unreachable", 3, 1, 0, 1, 0, 0},
		{"port unreachable", 3, 3, 0, 1, 4, 0},
		{"fragmentation needed", 3, 4, 1400, 2, 0, 1280},
		{"fragmentation needed below what IPv6 allows", 3, 4, 576, 2, 0, 1280},
		{"fragmentation needed without an MTU", 3, 4, 0, 2, 0, 1280},
		{"host prohibited", 3, 10, 0, 1, 1, 0},
		{"filtered", 3, 13, 0, 1, 1, 0},
		{"time to live exceeded", 11, 0, 0, 3, 0, 0},
		{"reassembly time exceeded", 11, 1, 0, 3, 1, 0},
	}
	requests := map[string][]byte{
		"TCP":  tcp6Packet(ap(testClient, 4000), ap(natMapped, 80), 1000, 0, flagSYN, []byte("some data")),
		"UDP":  udp6Packet(ap(testClient, 4000), ap(natMapped, 53), []byte("some data")),
		"echo": echo6Packet(testClient, natMapped, icmp6EchoRequest, 4000, 3, []byte("some data")),
	}
	for protocol, request := range requests {
		for _, tt := range tests {
			t.Run(protocol+" "+tt.name, func(t *testing.T) {
				n, _, _ := testNAT(t)
				sent := mustToLAN(t, n, request)
				out := mustFromLAN(t, n, error4(router, tt.kind, tt.code, tt.mtu, sent, len(sent)))
				source, destination, _ := addresses(out)
				if source != Mapped(testPrefix, router) || destination != testClient {
					t.Errorf("error from %v to %v", source, destination)
				}
				message := out[40:]
				if out[6] != protoICMPv6 || message[0] != tt.wantKind || message[1] != tt.wantCode {
					t.Errorf("ICMPv6 type %d code %d, want %d and %d", message[0], message[1], tt.wantKind, tt.wantCode)
				}
				if got := uint32(word(message[4:]))<<16 | uint32(word(message[6:])); got != tt.wantMTU {
					t.Errorf("MTU %d, want %d", got, tt.wantMTU)
				}
				// The quote is the packet as the client sent it.
				if !bytes.Equal(message[8:], request) {
					t.Errorf("quoted % x\n   want % x", message[8:], request)
				}
			})
		}
	}
}

func TestAnICMPv6ErrorFromTheVPCReachesTheHostAsICMPv4(t *testing.T) {
	gateway := ip("fd20:db8:4c::1")
	tests := []struct {
		name               string
		kind, code         byte
		mtu                uint32
		wantKind, wantCode byte
		wantMTU            uint16
	}{
		{"no route", 1, 0, 0, 3, 1, 0},
		{"prohibited", 1, 1, 0, 3, 10, 0},
		{"address unreachable", 1, 3, 0, 3, 1, 0},
		{"port unreachable", 1, 4, 0, 3, 3, 0},
		{"packet too big", 2, 0, 1280, 3, 4, 1260},
		{"packet too big above the site interface's MTU", 2, 0, 1400, 3, 4, 1260},
		{"packet too big below what IPv6 allows", 2, 0, 1000, 3, 4, 1260},
		{"hop limit exceeded", 3, 0, 0, 11, 0, 0},
		{"reassembly time exceeded", 3, 1, 0, 11, 1, 0},
	}
	type exchange struct{ request, reply func(port uint16) []byte }
	exchanges := map[string]exchange{
		"TCP": {
			func(uint16) []byte { return tcp6Packet(ap(testClient, 4000), ap(natMapped, 80), 1000, 0, flagSYN, nil) },
			func(port uint16) []byte {
				return packet4(natHost, natPeer, protoTCP, tcpBody(80, port, 1, 1001, flagSYN|flagACK, []byte("some data")))
			}},
		"UDP": {
			func(uint16) []byte { return udp6Packet(ap(testClient, 4000), ap(natMapped, 53), nil) },
			func(port uint16) []byte {
				return packet4(natHost, natPeer, protoUDP, udpBody(53, port, []byte("some data")))
			}},
		"echo": {
			func(uint16) []byte { return echo6Packet(testClient, natMapped, icmp6EchoRequest, 4000, 3, nil) },
			func(port uint16) []byte {
				return echo4Packet(natHost, natPeer, icmp4EchoReply, port, 3, []byte("some data"))
			}},
	}
	for protocol, x := range exchanges {
		for _, tt := range tests {
			t.Run(protocol+" "+tt.name, func(t *testing.T) {
				n, _, _ := testNAT(t)
				sent := mustToLAN(t, n, x.request(0))
				port := word(sent[20:])
				if protocol == "echo" {
					port = word(sent[24:])
				}
				reply := x.reply(port)
				answer := mustFromLAN(t, n, reply)
				out := mustToLAN(t, n, error6(gateway, tt.kind, tt.code, tt.mtu, answer, len(answer)))
				if addr4(out[12:16]) != natPeer || addr4(out[16:20]) != natHost || out[9] != protoICMP {
					t.Errorf("header % x", out[:20])
				}
				message := out[20:]
				if message[0] != tt.wantKind || message[1] != tt.wantCode {
					t.Errorf("ICMP type %d code %d, want %d and %d", message[0], message[1], tt.wantKind, tt.wantCode)
				}
				if word(message[4:]) != 0 || word(message[6:]) != tt.wantMTU {
					t.Errorf("MTU field % x, want %d", message[4:8], tt.wantMTU)
				}
				// The quote is the packet as the kernel handed it over,
				// but for the fields a translation cannot keep: the
				// identification and the time to live.
				quoted, want := append([]byte{}, message[8:]...), append([]byte{}, reply...)
				for _, packet := range [][]byte{quoted, want} {
					packet[4], packet[5], packet[8], packet[10], packet[11] = 0, 0, 0, 0, 0
				}
				if !bytes.Equal(quoted, want) {
					t.Errorf("quoted % x\n   want % x", quoted, want)
				}
				if problem := whole4(message[8:]); problem != "" {
					t.Errorf("the quoted packet has a %s", problem)
				}
			})
		}
	}
}

func TestICMPErrorsAboutNoOpenFlowAreDropped(t *testing.T) {
	n, networks, _ := testNAT(t)
	request := udp6Packet(ap(testClient, 4000), ap(natMapped, 53), []byte("ask"))
	sent := mustToLAN(t, n, request)
	answer := mustFromLAN(t, n, packet4(natHost, natPeer, protoUDP, udpBody(53, word(sent[20:]), []byte("told"))))
	router, gateway := ip("192.168.1.1"), ip("fd20:db8:4c::1")
	edit := func(packet []byte, change func([]byte)) []byte {
		packet = append([]byte{}, packet...)
		change(packet)
		return packet
	}

	fromLAN := []struct {
		name   string
		packet []byte
		want   Reason
	}{
		{"another port", error4(router, 3, 3, 0, edit(sent, func(p []byte) { p[20]++ }), 8), ReasonNoFlow},
		{"another host", error4(router, 3, 3, 0, edit(sent, func(p []byte) { p[19]++ }), 8), ReasonNoFlow},
		{"another port of the host", error4(router, 3, 3, 0, edit(sent, func(p []byte) { p[23]++ }), 8), ReasonNoFlow},
		{"a quote not sent from the peer address", error4(router, 3, 3, 0, edit(sent, func(p []byte) { p[15] = 9 }), 8), ReasonNoFlow},
		{"another protocol in the quote", error4(router, 3, 3, 0, edit(sent, func(p []byte) { p[9] = 47 }), 8), ReasonICMP},
		{"a quoted echo reply", error4(router, 3, 3, 0, echo4Packet(natPeer, natHost, 0, 1, 1, nil), 8), ReasonICMP},
		{"a quote with options", error4(router, 3, 3, 0, edit(sent, func(p []byte) { p[0] = 0x46 }), 8), ReasonICMP},
		{"a quote cut too short", error4(router, 3, 3, 0, sent, 7), ReasonICMP},
		{"protocol unreachable", error4(router, 3, 2, 0, sent, 8), ReasonICMP},
		{"source quench", error4(router, 4, 0, 0, sent, 8), ReasonICMP},
		{"a redirect", error4(router, 5, 1, 0, sent, 8), ReasonICMP},
		{"a parameter problem", error4(router, 12, 0, 0, sent, 8), ReasonICMP},
		{"an unknown time exceeded code", error4(router, 11, 2, 0, sent, 8), ReasonICMP},
	}
	for _, tt := range fromLAN {
		t.Run("from the LAN: "+tt.name, func(t *testing.T) {
			_, err := n.FromLAN(tt.packet)
			isReason(t, err, tt.want)
		})
	}
	toLAN := []struct {
		name   string
		packet []byte
		want   Reason
	}{
		{"another client port", error6(gateway, 1, 4, 0, edit(answer, func(p []byte) { p[43]++ }), 8), ReasonNoFlow},
		{"another port of the host", error6(gateway, 1, 4, 0, edit(answer, func(p []byte) { p[41]++ }), 8), ReasonNoFlow},
		{"another client", error6(gateway, 1, 4, 0, edit(answer, func(p []byte) { p[39]++ }), 8), ReasonNoFlow},
		{"another host", error6(gateway, 1, 4, 0, edit(answer, func(p []byte) { p[23]++ }), 8), ReasonNoFlow},
		{"a quote from the Connector's own address", error6(gateway, 1, 4, 0, edit(answer, func(p []byte) { copy(p[8:24], p[8:20]); p[20], p[21], p[22], p[23] = 0, 0, 0, 1 }), 8), ReasonRange},
		{"a quote from outside the Connector's range", error6(gateway, 1, 4, 0, edit(answer, func(p []byte) { p[19] = 0xb }), 8), ReasonRange},
		{"not addressed to the quoted sender", edit(error6(gateway, 1, 4, 0, answer, 8), func(p []byte) { p[39]++ }), ReasonICMP},
		{"another protocol in the quote", error6(gateway, 1, 4, 0, edit(answer, func(p []byte) { p[6] = 47 }), 8), ReasonICMP},
		{"a quoted echo request", error6(gateway, 1, 4, 0, echo6Packet(natMapped, testClient, icmp6EchoRequest, 1, 1, nil), 8), ReasonICMP},
		{"a quote cut too short", error6(gateway, 1, 4, 0, answer, 7), ReasonICMP},
		{"a parameter problem", error6(gateway, 4, 0, 0, answer, 8), ReasonICMP},
		{"an unknown unreachable code", error6(gateway, 1, 5, 0, answer, 8), ReasonICMP},
		{"hop limit ran out", edit(error6(gateway, 1, 4, 0, answer, 8), func(p []byte) { p[7] = 0 }), ReasonExpired},
		{"longer than its header says", append(error6(gateway, 1, 4, 0, answer, 8), 0), ReasonIPv6Length},
	}
	for _, tt := range toLAN {
		t.Run("to the LAN: "+tt.name, func(t *testing.T) {
			_, err := n.ToLAN(tt.packet)
			isReason(t, err, tt.want)
		})
	}

	// A quote of only eight bytes is enough, each way.
	mustFromLAN(t, n, error4(router, 3, 3, 0, sent, 8))
	mustToLAN(t, n, error6(gateway, 1, 4, 0, answer, 8))
	// A withdrawn network takes its errors with it.
	networks.Set(nil)
	_, err := n.FromLAN(error4(router, 3, 3, 0, sent, 8))
	isReason(t, err, ReasonNetwork)
	_, err = n.ToLAN(error6(gateway, 1, 4, 0, answer, 8))
	isReason(t, err, ReasonNetwork)
}

func TestTranslatedErrorsFitTheirLimits(t *testing.T) {
	n, _, _ := testNAT(t)
	big := make([]byte, 1200)
	sent := mustToLAN(t, n, udp6Packet(ap(testClient, 4000), ap(natMapped, 53), big))
	// The LAN's router quotes all of a large packet: the ICMPv6 error is
	// cut to the smallest IPv6 MTU.
	out := mustFromLAN(t, n, error4(ip("192.168.1.1"), 3, 4, 1000, sent, len(sent)))
	if len(out) != 1280 {
		t.Errorf("an ICMPv6 error of %d bytes, want 1280", len(out))
	}
	answer := mustFromLAN(t, n, packet4(natHost, natPeer, protoUDP, udpBody(53, word(sent[20:]), big)))
	back := mustToLAN(t, n, error6(ip("fd20:db8:4c::1"), 2, 0, 1280, answer[:1232], 1192))
	if len(back) != icmp4ErrorSize {
		t.Errorf("an ICMPv4 error of %d bytes, want %d", len(back), icmp4ErrorSize)
	}
	if total := word(back[28+2:]); total != 1228 {
		t.Errorf("the quoted packet says it is %d bytes, want 1228", total)
	}
}

func TestMTUArithmetic(t *testing.T) {
	for _, tt := range []struct{ mtu4, tunnel, want int }{
		{1400, 1280, 1280}, {1260, 1280, 1280}, {1259, 1280, 1280}, {0, 1280, 1280},
		{1400, 1500, 1420}, {1480, 1500, 1500}, {1500, 1500, 1500}, {576, 1500, 1280}, {1261, 1500, 1281},
	} {
		if _, _, got, ok := icmp4To6(icmp4Unreachable, icmp4FragNeeded, tt.mtu4, tt.tunnel); !ok || got != tt.want {
			t.Errorf("fragmentation needed with MTU %d over a %d tunnel: %d, want %d", tt.mtu4, tt.tunnel, got, tt.want)
		}
	}
	for _, tt := range []struct{ mtu6, site, want int }{
		{1280, 1260, 1260}, {1400, 1260, 1260}, {1000, 1260, 1260},
		{1400, 1480, 1380}, {1500, 1480, 1480}, {1280, 1480, 1260}, {9000, 1480, 1480},
	} {
		if _, _, got, ok := icmp6To4(icmp6PacketTooBig, 0, tt.mtu6, tt.site); !ok || got != tt.want {
			t.Errorf("packet too big with MTU %d beside a %d interface: %d, want %d", tt.mtu6, tt.site, got, tt.want)
		}
	}
}

func TestToLANLeavesHeadroom(t *testing.T) {
	n, _, _ := testNAT(t)
	request := udp6Packet(ap(testClient, 4000), ap(natMapped, 53), []byte("ask"))
	plain := mustToLAN(t, n, request)
	roomy, err := n.toLAN(request, 16)
	if err != nil || !bytes.Equal(roomy[16:], plain) {
		t.Errorf("toLAN with headroom = % x, %v; want % x after 16 bytes", roomy, err, plain)
	}
	answer := mustFromLAN(t, n, packet4(natHost, natPeer, protoUDP, udpBody(53, word(plain[20:]), nil)))
	failure := error6(ip("fd20:db8:4c::1"), 1, 4, 0, answer, 8)
	plain = mustToLAN(t, n, failure)
	if roomy, err = n.toLAN(failure, 16); err != nil || !bytes.Equal(roomy[16:], plain) {
		t.Errorf("an error with headroom = % x, %v", roomy, err)
	}
}

func TestASiteFlowAndANATFlowDoNotMeet(t *testing.T) {
	// One /96 and one interface carry both: a host of this site talking to
	// another site, and that site's host talking to the same host here on
	// the same ports. Neither table takes the other's packets.
	remotes, c := &Remotes{}, newClock()
	far := ip("10.0.5.20")
	other := pfx("fd20:db8:4c::6:0:0/96")
	remotes.Set([]Remote{{Network: pfx("10.0.5.0/24"), Prefix: other}})
	tr := newTranslator(testPrefix, pfxs("192.168.1.0/24"), remotes, 1280, c.Now)
	n, err := newNAT(NATConfig{Plan: testPlan(), Networks: networksOf("192.168.1.0/24"), MTU: 1280}, c.Now)
	if err != nil {
		t.Fatal(err)
	}

	out := mustOutbound(t, tr, packet4(natHost, far, protoUDP, udpBody(4000, 53, []byte("ask"))))
	in := mustToLAN(t, n, udp6Packet(ap(Mapped(other, far), 4000), ap(natMapped, 53), []byte("ask")))

	// The other site's answer to the site flow is the Translator's alone.
	answer := answer6(out, udpBody(53, 4000, []byte("told")))
	if _, ok := tr.Inbound(answer); !ok {
		t.Error("the Translator refused the answer to its flow")
	}
	// The NAT would take it as a new flow of that peer, which is why the
	// Router asks the Translator first. It is no answer to the NAT's flow.
	if translated, err := n.ToLAN(answer); err != nil || word(translated[20:]) == word(in[20:]) {
		t.Errorf("the answer rode the NAT's flow: %v", err)
	}
	// The peer's packet on the NAT's flow answers nothing the host opened.
	if _, ok := tr.Inbound(udp6Packet(ap(Mapped(other, far), 4000), ap(natMapped, 53), []byte("ask"))); ok {
		t.Error("the Translator took a packet that answers no flow of its own")
	}
	// The host's answer to the peer address is the NAT's, and a packet to
	// the other site is not.
	if _, err := n.FromLAN(packet4(natHost, natPeer, protoUDP, udpBody(53, word(in[20:]), []byte("told")))); err != nil {
		t.Errorf("the NAT refused the answer to its flow: %v", err)
	}
	if _, err := n.FromLAN(packet4(natHost, far, protoUDP, udpBody(4000, 53, nil))); err != ReasonNotPeer {
		t.Errorf("the NAT took a packet for another site: %v", err)
	}
	if _, err := tr.Outbound(packet4(natHost, natPeer, protoUDP, udpBody(53, word(in[20:]), nil))); err != ReasonNoRemote {
		t.Errorf("the Translator took a packet for the peer address: %v", err)
	}
}
