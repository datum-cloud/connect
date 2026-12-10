package site

import (
	"bytes"
	"net/netip"
	"testing"
	"time"
)

var (
	sitePrefix  = pfx("fd20:db8:4c::6:0:0/96")
	otherPrefix = pfx("fd20:db8:4c::a:0:0/96")
	siteHost    = ip("192.168.1.10")
	farHost     = ip("10.0.5.20")
)

func testRemotes() *Remotes {
	r := &Remotes{}
	r.Set([]Remote{{Network: pfx("10.0.5.0/24"), Prefix: otherPrefix}})
	return r
}

func testTranslator() (*Translator, *Remotes, *clock) {
	remotes, c := testRemotes(), newClock()
	return newTranslator(sitePrefix, pfxs("192.168.1.0/24"), remotes, 1280, c.Now), remotes, c
}

// synBody is a TCP SYN with a payload, as the Rust tests build it.
func synBody(sourcePort, destinationPort uint16, payload []byte) []byte {
	return tcpBody(sourcePort, destinationPort, 1, 0, flagSYN, payload)
}

func mustOutbound(t *testing.T, tr *Translator, packet []byte) []byte {
	t.Helper()
	sent, err := tr.Outbound(packet)
	if err != nil {
		t.Fatalf("Outbound: %v", err)
	}
	return sent
}

func TestAPacketForAnotherSiteIsRewrittenBetweenTheMappedAddresses(t *testing.T) {
	tr, _, _ := testTranslator()
	for _, tt := range []struct {
		protocol byte
		body     []byte
	}{
		{protoTCP, synBody(4000, 80, []byte("hello"))},
		{protoUDP, udpBody(4000, 53, []byte("odd"))},
	} {
		original := packet4(siteHost, farHost, tt.protocol, tt.body)
		sent := mustOutbound(t, tr, original)
		if sent[0]>>4 != 6 || int(sent[4])<<8|int(sent[5]) != len(tt.body) {
			t.Errorf("protocol %d: bad IPv6 header % x", tt.protocol, sent[:8])
		}
		if sent[6] != tt.protocol || sent[7] != 63 {
			t.Errorf("protocol %d: next header %d, hop limit %d", tt.protocol, sent[6], sent[7])
		}
		from, to := Mapped(sitePrefix, siteHost).As16(), Mapped(otherPrefix, farHost).As16()
		if !bytes.Equal(sent[8:24], from[:]) || !bytes.Equal(sent[24:40], to[:]) {
			t.Errorf("protocol %d: addresses % x", tt.protocol, sent[8:40])
		}
		if c := checksumOver(pseudo6(sent), sent[40:]); c != 0 {
			t.Errorf("protocol %d: checksum is off by %#x", tt.protocol, c)
		}
		at := checksumOffset(tt.protocol)
		if !bytes.Equal(sent[40:40+at], original[20:20+at]) || !bytes.Equal(sent[40+at+2:], original[20+at+2:]) {
			t.Errorf("protocol %d: the body changed beyond its checksum", tt.protocol)
		}
	}
}

func TestUDPWithoutAChecksumIsGivenOne(t *testing.T) {
	tr, _, _ := testTranslator()
	packet := packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, []byte("ping")))
	packet[26], packet[27] = 0, 0
	sent := mustOutbound(t, tr, packet)
	if sent[46] == 0 && sent[47] == 0 {
		t.Error("the IPv6 packet has no UDP checksum")
	}
	if c := checksumOver(pseudo6(sent), sent[40:]); c != 0 {
		t.Errorf("checksum is off by %#x", c)
	}
}

func TestADamagedPacketStaysDamaged(t *testing.T) {
	tr, _, _ := testTranslator()
	packet := packet4(siteHost, farHost, protoTCP, synBody(4000, 80, []byte("hello")))
	packet[len(packet)-1] ^= 0xff
	sent := mustOutbound(t, tr, packet)
	if checksumOver(pseudo6(sent), sent[40:]) == 0 {
		t.Error("the rewrite repaired a damaged packet")
	}
	// And the same on the way back.
	good := mustOutbound(t, tr, packet4(siteHost, farHost, protoTCP, synBody(4000, 80, nil)))
	reply := answer6(good, synBody(80, 4000, []byte("page")))
	reply[len(reply)-1] ^= 0xff
	back, ok := tr.Inbound(reply)
	if !ok {
		t.Fatal("the answer was not taken")
	}
	if checksumOver(pseudo4(farHost, siteHost, protoTCP, len(back)-20), back[20:]) == 0 {
		t.Error("the rewrite repaired a damaged answer")
	}
}

func TestOnlyHostsOfThisSiteSendAndOnlyToOtherSites(t *testing.T) {
	tr, remotes, _ := testTranslator()
	good := packet4(siteHost, farHost, protoTCP, synBody(4000, 80, nil))
	edit := func(at int, value byte) []byte {
		packet := append([]byte{}, good...)
		packet[at] = value
		return packet
	}
	tests := []struct {
		name   string
		packet []byte
		want   error
	}{
		{"a good packet", good, nil},
		{"a source outside this site", packet4(ip("172.16.0.1"), farHost, protoTCP, synBody(1, 2, nil)), ReasonNotLocal},
		{"a destination behind no Connector", packet4(siteHost, ip("10.0.6.1"), protoTCP, synBody(1, 2, nil)), ReasonNoRemote},
		{"ICMP echo", packet4(siteHost, farHost, protoICMP, []byte{8, 0, 0, 0, 0, 0, 0, 0}), ReasonProtocol},
		{"a fragment", edit(6, 0x20), ReasonFragment},
		{"a later fragment", edit(7, 0x08), ReasonFragment},
		{"IPv4 options", edit(0, 0x46), ReasonNotIPv4},
		{"IPv6", edit(0, 0x60), ReasonNotIPv4},
		{"shorter than its header says", good[:len(good)-1], ReasonIPv4Length},
		{"shorter than a header", good[:19], ReasonNotIPv4},
		{"time to live ran out", edit(8, 0), ReasonExpired},
		{"a TCP header that does not fit", packet4(siteHost, farHost, protoTCP, make([]byte, 12)), ReasonMalformed},
		{"too large for the VPC", packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, make([]byte, 1233))), ReasonTooLarge},
		{"the largest that fits", packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, make([]byte, 1232))), nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := tr.Outbound(tt.packet); err != tt.want {
				t.Errorf("Outbound = %v, want %v", err, tt.want)
			}
		})
	}
	// A site that is withdrawn is no longer sent to.
	remotes.Set(nil)
	_, err := tr.Outbound(good)
	isReason(t, err, ReasonNoRemote)
}

func TestAnAnswerToAnOpenFlowIsRewrittenBackToIPv4(t *testing.T) {
	tr, _, _ := testTranslator()
	for _, tt := range []struct {
		protocol       byte
		request, reply []byte
	}{
		{protoTCP, synBody(4000, 80, nil), synBody(80, 4000, []byte("page"))},
		{protoUDP, udpBody(4000, 53, []byte("ask")), udpBody(53, 4000, []byte("told"))},
	} {
		sent := mustOutbound(t, tr, packet4(siteHost, farHost, tt.protocol, tt.request))
		back, ok := tr.Inbound(answer6(sent, tt.reply))
		if !ok {
			t.Fatalf("protocol %d: the answer was not taken", tt.protocol)
		}
		if back[0] != 0x45 || int(back[2])<<8|int(back[3]) != len(back) {
			t.Errorf("protocol %d: bad IPv4 header % x", tt.protocol, back[:20])
		}
		if back[6] != 0x40 || back[7] != 0 {
			t.Errorf("protocol %d: flags % x, want don't fragment alone", tt.protocol, back[6:8])
		}
		if back[8] != 64 || back[9] != tt.protocol {
			t.Errorf("protocol %d: time to live %d, protocol %d", tt.protocol, back[8], back[9])
		}
		if fold(sum(back[:20])) != 0xffff {
			t.Errorf("protocol %d: wrong IPv4 header checksum", tt.protocol)
		}
		if netip.AddrFrom4([4]byte(back[12:16])) != farHost || netip.AddrFrom4([4]byte(back[16:20])) != siteHost {
			t.Errorf("protocol %d: addresses % x", tt.protocol, back[12:20])
		}
		if c := checksumOver(pseudo4(farHost, siteHost, tt.protocol, len(tt.reply)), back[20:]); c != 0 {
			t.Errorf("protocol %d: checksum is off by %#x", tt.protocol, c)
		}
		if !bytes.Equal(back[20+len(tt.reply)-4:], tt.reply[len(tt.reply)-4:]) {
			t.Errorf("protocol %d: the payload changed", tt.protocol)
		}
	}
}

func TestNothingReachesTheLANThatNoHostAskedFor(t *testing.T) {
	tr, remotes, _ := testTranslator()
	sent := mustOutbound(t, tr, packet4(siteHost, farHost, protoTCP, synBody(4000, 80, nil)))
	edit := func(at int, values ...byte) []byte {
		packet := append([]byte{}, sent...)
		copy(packet[at:], values)
		return packet
	}
	outside := ip("fd20:db8:4c::1:0:0").As16()
	expired := answer6(sent, synBody(80, 4000, nil))
	expired[7] = 0
	short := answer6(sent, synBody(80, 4000, nil))
	tests := []struct {
		name   string
		packet []byte
	}{
		// Another port, another host of this site, another remote host,
		// and the other protocol are all different flows.
		{"another local port", answer6(sent, synBody(80, 4001, nil))},
		{"another remote port", answer6(sent, synBody(81, 4000, nil))},
		{"the other protocol", answer6(edit(6, protoUDP), udpBody(80, 4000, nil))},
		{"another host of this site", answer6(edit(23, 11), synBody(80, 4000, nil))},
		{"another remote host", answer6(edit(39, 21), synBody(80, 4000, nil))},
		// A sender outside every advertised site, even on the right ports.
		{"a sender outside every site", answer6(edit(24, outside[:]...), synBody(80, 4000, nil))},
		{"ICMPv6", answer6(edit(6, protoICMPv6), []byte{129, 0, 0, 0, 0, 0, 0, 0})},
		{"hop limit ran out", expired},
		{"shorter than its header says", short[:len(short)-1]},
		{"IPv4", packet4(farHost, siteHost, protoTCP, synBody(80, 4000, nil))},
		{"empty", nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, ok := tr.Inbound(tt.packet); ok {
				t.Error("a packet no host asked for was taken")
			}
		})
	}
	if _, ok := tr.Inbound(answer6(sent, synBody(80, 4000, nil))); !ok {
		t.Fatal("the real answer was not taken")
	}
	// Once the site is withdrawn, its answers stop too.
	remotes.Set(nil)
	if _, ok := tr.Inbound(answer6(sent, synBody(80, 4000, nil))); ok {
		t.Error("an answer from a withdrawn site was taken")
	}
}

func TestAFlowEndsWhenItFallsSilentAndTheTableIsBounded(t *testing.T) {
	tr, _, c := testTranslator()
	sent := mustOutbound(t, tr, packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, []byte("ask"))))
	c.Advance(udpIdle - time.Second)
	if _, ok := tr.Inbound(answer6(sent, udpBody(53, 4000, nil))); !ok {
		t.Fatal("an answer within the idle time was refused")
	}
	c.Advance(udpIdle)
	if _, ok := tr.Inbound(answer6(sent, udpBody(53, 4000, nil))); ok {
		t.Fatal("an answer after the idle time was taken")
	}

	for port := range maxFlowsPerHost {
		mustOutbound(t, tr, packet4(siteHost, farHost, protoUDP, udpBody(uint16(port), 53, nil)))
	}
	_, err := tr.Outbound(packet4(siteHost, farHost, protoUDP, udpBody(60000, 53, nil)))
	isReason(t, err, ReasonHostFlowsFull)
	// A flow already open keeps sending, and another host still has room.
	mustOutbound(t, tr, packet4(siteHost, farHost, protoUDP, udpBody(7, 53, nil)))
	mustOutbound(t, tr, packet4(ip("192.168.1.11"), farHost, protoUDP, udpBody(1, 53, nil)))
	c.Advance(udpIdle + sweepInterval)
	mustOutbound(t, tr, packet4(siteHost, farHost, protoUDP, udpBody(60000, 53, nil)))
	if len(tr.flows) != 1 {
		t.Errorf("%d flows after the sweep, want 1", len(tr.flows))
	}
}

func TestTheTableHoldsNoMoreThanItsLimit(t *testing.T) {
	remotes, c := testRemotes(), newClock()
	tr := newTranslator(sitePrefix, pfxs("192.168.0.0/16"), remotes, 1280, c.Now)
	for i := range maxFlows {
		host := netip.AddrFrom4([4]byte{192, 168, byte(1 + i/maxFlowsPerHost), 10})
		mustOutbound(t, tr, packet4(host, farHost, protoUDP, udpBody(uint16(i%maxFlowsPerHost), 53, nil)))
	}
	_, err := tr.Outbound(packet4(ip("192.168.200.1"), farHost, protoUDP, udpBody(1, 53, nil)))
	isReason(t, err, ReasonFlowsFull)
}

func TestATCPFlowLastsAsLongAsItsConnection(t *testing.T) {
	tr, _, c := testTranslator()
	out := func(flags byte) []byte {
		t.Helper()
		return mustOutbound(t, tr, packet4(siteHost, farHost, protoTCP, tcpBody(4000, 22, 1, 0, flags, nil)))
	}
	back := func(sent []byte, flags byte) bool {
		_, ok := tr.Inbound(answer6(sent, tcpBody(22, 4000, 1, 0, flags, nil)))
		return ok
	}
	want := func(got, expected bool, what string) {
		t.Helper()
		if got != expected {
			t.Fatalf("%s: answer taken = %v, want %v", what, got, expected)
		}
	}

	// Unanswered, it is given up after four minutes.
	sent := out(flagSYN)
	c.Advance(tcpOpening)
	want(back(sent, flagSYN|flagACK), false, "an unanswered flow after four minutes")

	// Answered, it survives hours of silence.
	sent = out(flagSYN)
	want(back(sent, flagSYN|flagACK), true, "the answer to a SYN")
	c.Advance(tcpEstablished - time.Second)
	want(back(sent, flagACK), true, "an established flow after hours")

	// A new SYN on the same ports is a new connection, unanswered again.
	sent = out(flagSYN)
	c.Advance(tcpOpening)
	want(back(sent, flagSYN|flagACK), false, "a new SYN left unanswered")
	sent = out(flagSYN)
	want(back(sent, flagSYN|flagACK), true, "the answer to the new SYN")

	// One side's FIN leaves the other free to send. Both end it.
	out(flagFIN | flagACK)
	c.Advance(tcpClosed)
	want(back(sent, flagFIN|flagACK), true, "the other side's FIN")
	want(back(sent, flagACK), true, "the last acknowledgement")
	c.Advance(tcpClosed)
	want(back(sent, flagACK), false, "a flow both sides finished")

	// A new connection on the same ports starts over, and a reset from
	// either side ends it.
	sent = out(flagSYN)
	want(back(sent, flagSYN|flagACK), true, "a connection after a finished one")
	want(back(sent, flagRST), true, "the other side's reset")
	c.Advance(tcpClosed)
	want(back(sent, flagACK), false, "a flow the other side reset")
	sent = out(flagSYN)
	want(back(sent, flagSYN|flagACK), true, "a connection after a reset one")
	out(flagRST)
	c.Advance(tcpClosed)
	want(back(sent, flagACK), false, "a flow this side reset")

	// Closed flows free their slots: a host can make more short
	// connections than it may hold open.
	for port := range 2 * maxFlowsPerHost {
		p := uint16(10000 + port)
		sent := mustOutbound(t, tr, packet4(siteHost, farHost, protoTCP, tcpBody(p, 80, 1, 0, flagSYN, nil)))
		if _, ok := tr.Inbound(answer6(sent, tcpBody(80, p, 1, 0, flagRST, nil))); !ok {
			t.Fatalf("connection %d: the reset was not taken", port)
		}
		c.Advance(tcpClosed / 100)
	}
}

func TestANetworkThatMovesToAnotherConnectorLeavesItsFlowsBehind(t *testing.T) {
	tr, remotes, _ := testTranslator()
	request := packet4(siteHost, farHost, protoTCP, synBody(4000, 80, nil))
	sent := mustOutbound(t, tr, request)
	elsewhere := pfx("fd20:db8:4c::b:0:0/96")
	remotes.Set([]Remote{{Network: pfx("10.0.5.0/24"), Prefix: elsewhere}})
	// The new Connector cannot answer a flow sent to the old one, and the
	// old one no longer speaks for the network.
	moved := append([]byte{}, sent...)
	to := Mapped(elsewhere, farHost).As16()
	copy(moved[24:40], to[:])
	if _, ok := tr.Inbound(answer6(moved, synBody(80, 4000, nil))); ok {
		t.Error("the new Connector answered a flow sent to the old one")
	}
	if _, ok := tr.Inbound(answer6(sent, synBody(80, 4000, nil))); ok {
		t.Error("the old Connector still speaks for the network")
	}
	// Once the host sends again, the flow follows the network.
	resent := mustOutbound(t, tr, request)
	if !bytes.Equal(resent[24:40], to[:]) {
		t.Errorf("resent to % x", resent[24:40])
	}
	if _, ok := tr.Inbound(answer6(resent, synBody(80, 4000, nil))); !ok {
		t.Error("the new Connector's answer was refused")
	}
}

func TestInboundLeavesHeadroom(t *testing.T) {
	tr, _, _ := testTranslator()
	sent := mustOutbound(t, tr, packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, []byte("ask"))))
	reply := answer6(sent, udpBody(53, 4000, []byte("told")))
	plain, ok := tr.Inbound(reply)
	if !ok {
		t.Fatal("the answer was not taken")
	}
	roomy, ok := tr.inbound(reply, 16)
	if !ok || !bytes.Equal(roomy[16:], plain) {
		t.Errorf("inbound with headroom = % x, want % x after 16 bytes", roomy, plain)
	}
}

func TestInterfaceMTU(t *testing.T) {
	if got := InterfaceMTU(1280); got != 1260 {
		t.Errorf("InterfaceMTU(1280) = %d, want 1260", got)
	}
}
