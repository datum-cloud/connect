package site

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"testing"
	"time"
)

const testMTU = 1280

var loopback = ip("127.0.0.1")

// loopbackLAN is a forwarder that reaches local listeners. Loopback is never
// forwardable in production, so the list is set directly and the refusal of
// the machine's own addresses is off unless refuseLocal is set.
func loopbackLAN(t *testing.T, refuseLocal bool, tcp SegmentHandler, allowed ...string) (*LAN, *Networks, chan []byte) {
	t.Helper()
	networks := networksOf(allowed...)
	out := make(chan []byte, 64)
	lan, err := newLAN(context.Background(), LANConfig{
		Plan:     testPlan(),
		Networks: networks,
		MTU:      testMTU,
		TCP:      tcp,
		Emit: func(packet []byte) bool {
			select {
			case out <- packet:
				return true
			default:
				return false
			}
		},
	}, refuseLocal)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lan.Close)
	return lan, networks, out
}

// echoServer answers every datagram with prefix and the datagram. A
// datagram that names a size is answered with that many bytes instead.
func echoServer(t *testing.T, prefix string) (uint16, chan netip.AddrPort) {
	t.Helper()
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	peers := make(chan netip.AddrPort, 256)
	go func() {
		buffer := make([]byte, 2048)
		for {
			n, peer, err := conn.ReadFromUDPAddrPort(buffer)
			if err != nil {
				return
			}
			select {
			case peers <- peer:
			default:
			}
			answer := append([]byte(prefix), buffer[:n]...)
			if n == 2 {
				answer = make([]byte, int(buffer[0])<<8|int(buffer[1]))
			}
			_, _ = conn.WriteToUDPAddrPort(answer, peer)
		}
	}()
	return conn.LocalAddr().(*net.UDPAddr).AddrPort().Port(), peers
}

func next(t *testing.T, out <-chan []byte) []byte {
	t.Helper()
	select {
	case packet := <-out:
		return packet
	case <-time.After(5 * time.Second):
		t.Fatal("the forwarder sent nothing")
		return nil
	}
}

func quiet(t *testing.T, out <-chan []byte, what string) {
	t.Helper()
	select {
	case packet := <-out:
		t.Fatalf("%s: the forwarder sent % x", what, packet)
	case <-time.After(300 * time.Millisecond):
	}
}

func TestUDPReachesAnAdvertisedHostAndTheReplyReturnsFromItsMappedAddress(t *testing.T) {
	port, peers := echoServer(t, "echo:")
	lan, _, out := loopbackLAN(t, false, nil, "127.0.0.0/8")
	target := Mapped(testPrefix, loopback)
	for _, payload := range []string{"one", "two"} {
		request := udp6Packet(ap(testClient, 4000), ap(target, port), []byte(payload))
		if !lan.Wants(request) {
			t.Fatal("the forwarder does not want a packet for a mapped host")
		}
		if err := lan.Offer(request); err != nil {
			t.Fatalf("Offer: %v", err)
		}
		reply := next(t, out)
		source, destination, _ := addresses(reply)
		if source != target || destination != testClient {
			t.Errorf("reply from %v to %v", source, destination)
		}
		if reply[6] != protoUDP {
			t.Errorf("reply protocol %d", reply[6])
		}
		if want := []byte{byte(port >> 8), byte(port), 4000 >> 8, 4000 & 0xff}; !bytes.Equal(reply[40:44], want) {
			t.Errorf("reply ports % x, want % x", reply[40:44], want)
		}
		if got := string(reply[48:]); got != "echo:"+payload {
			t.Errorf("reply payload %q", got)
		}
		if c := checksum6(target, testClient, protoUDP, reply[40:]); c != 0 {
			t.Errorf("reply checksum is off by %#x", c)
		}
		if peer := <-peers; !peer.Addr().IsLoopback() {
			t.Errorf("the host saw the datagram come from %v", peer)
		}
	}
	// Both datagrams went over one socket: one flow.
	lan.mu.Lock()
	flows := len(lan.flows)
	lan.mu.Unlock()
	if flows != 1 {
		t.Errorf("%d flows, want 1", flows)
	}
	if lan.Dropped() != 0 {
		t.Errorf("dropped %d", lan.Dropped())
	}
}

func TestNothingIsForwardedToAHostOutsideTheAdvertisedNetworks(t *testing.T) {
	port, peers := echoServer(t, "")
	lan, _, out := loopbackLAN(t, false, nil, "192.168.1.0/24")
	us, them := ap(testClient, 4000), ap(Mapped(testPrefix, loopback), port)
	isReason(t, lan.Offer(tcp6Packet(us, them, 1000, 0, flagSYN, nil)), ReasonNetwork)
	isReason(t, lan.Offer(udp6Packet(us, them, []byte("hello"))), ReasonNetwork)
	quiet(t, out, "a host outside the networks")
	select {
	case peer := <-peers:
		t.Errorf("a datagram from %v reached the host", peer)
	default:
	}
	if lan.Dropped() != 2 {
		t.Errorf("dropped %d, want 2", lan.Dropped())
	}
}

func TestWithdrawingANetworkStopsPacketsOfAFlowAlreadyOpen(t *testing.T) {
	port, _ := echoServer(t, "")
	lan, networks, out := loopbackLAN(t, false, nil, "127.0.0.0/8")
	request := func() []byte {
		return udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, loopback), port), []byte("ping"))
	}
	if err := lan.Offer(request()); err != nil {
		t.Fatal(err)
	}
	next(t, out)
	if !networks.Set(nil) {
		t.Fatal("the list did not change")
	}
	isReason(t, lan.Offer(request()), ReasonNetwork)
	quiet(t, out, "a withdrawn network")
}

func TestAReplyFromAWithdrawnNetworkIsDropped(t *testing.T) {
	// The host answers slowly, and the network is withdrawn in between.
	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	lan, networks, out := loopbackLAN(t, false, nil, "127.0.0.0/8")
	port := conn.LocalAddr().(*net.UDPAddr).AddrPort().Port()
	if err := lan.Offer(udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, loopback), port), []byte("ping"))); err != nil {
		t.Fatal(err)
	}
	buffer := make([]byte, 64)
	_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	n, peer, err := conn.ReadFromUDPAddrPort(buffer)
	if err != nil {
		t.Fatal(err)
	}
	networks.Set(nil)
	if _, err := conn.WriteToUDPAddrPort(buffer[:n], peer); err != nil {
		t.Fatal(err)
	}
	quiet(t, out, "a reply from a withdrawn network")
}

func TestMalformedUDPDoesNotStopTheForwarder(t *testing.T) {
	port, _ := echoServer(t, "")
	lan, _, out := loopbackLAN(t, false, nil, "127.0.0.0/8")
	target := Mapped(testPrefix, loopback)
	isReason(t, lan.Offer(packet6(testClient, target, protoUDP, make([]byte, 4), 0)), ReasonMalformed)
	wrong := udp6Packet(ap(testClient, 4000), ap(target, port), []byte("abcd"))
	wrong[44], wrong[45] = 0, 4
	isReason(t, lan.Offer(wrong), ReasonMalformed)
	for range 3 {
		if err := lan.Offer(udp6Packet(ap(testClient, 4000), ap(target, port), []byte("ping"))); err != nil {
			t.Fatal(err)
		}
		if got := string(next(t, out)[48:]); got != "ping" {
			t.Errorf("reply %q", got)
		}
	}
	if lan.Dropped() != 2 {
		t.Errorf("dropped %d, want 2", lan.Dropped())
	}
}

func TestTheMachinesOwnAddressesAreNotForwardedTo(t *testing.T) {
	port, peers := echoServer(t, "")
	lan, _, out := loopbackLAN(t, true, nil, "127.0.0.0/8")
	if err := lan.Offer(udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, loopback), port), []byte("ping"))); err != nil {
		t.Fatalf("Offer: %v", err)
	}
	quiet(t, out, "the machine's own address")
	select {
	case peer := <-peers:
		t.Errorf("a datagram from %v reached the machine's own address", peer)
	default:
	}
	if !isLocal(loopback) {
		t.Error("loopback is not counted as the machine's own")
	}
	// The flow that was refused holds no slot.
	lan.mu.Lock()
	flows := len(lan.flows)
	lan.mu.Unlock()
	if flows != 0 {
		t.Errorf("%d flows, want 0", flows)
	}
}

type segments chan []byte

func (s segments) Segment(packet []byte) { s <- packet }

func TestTCPGoesToTheSegmentHandlerOrIsDropped(t *testing.T) {
	us, them := ap(testClient, 4000), ap(Mapped(testPrefix, ip("192.168.1.5")), 80)
	syn := tcp6Packet(us, them, 1000, 0, flagSYN, nil)

	without, _, _ := loopbackLAN(t, false, nil, "192.168.1.0/24")
	isReason(t, without.Offer(append([]byte{}, syn...)), ReasonNoTCPForwarder)
	if without.Dropped() != 1 {
		t.Errorf("dropped %d, want 1", without.Dropped())
	}

	taken := make(segments, 1)
	with, _, out := loopbackLAN(t, false, taken, "192.168.1.0/24")
	if err := with.Offer(append([]byte{}, syn...)); err != nil {
		t.Fatalf("Offer: %v", err)
	}
	if got := <-taken; !bytes.Equal(got, syn) {
		t.Errorf("the handler was given % x", got)
	}
	// A segment the handler would never see does not reach it either.
	damaged := append([]byte{}, syn...)
	damaged[56] ^= 0xff
	isReason(t, with.Offer(damaged), ReasonChecksum)
	if len(taken) != 0 {
		t.Error("a damaged segment reached the handler")
	}

	// The handler answers through Emit, which lets out only packets from a
	// mapped host to the VPC.
	if !with.Emit(tcp6Packet(them, us, 500, 1001, flagSYN|flagACK, nil)) {
		t.Error("an answer from the mapped host was not released")
	}
	next(t, out)
	if with.Emit(tcp6Packet(ap(testPlan().Host, 80), us, 500, 1001, flagSYN|flagACK, nil)) {
		t.Error("a packet from the Connector's own address was released")
	}
	if with.Emit(tcp6Packet(them, ap(ip("2001:db8::1"), 4000), 500, 1001, flagSYN|flagACK, nil)) {
		t.Error("a packet for an address outside the VPC was released")
	}
}

func TestUDPFlowsAreBoundedForEachSource(t *testing.T) {
	port, _ := echoServer(t, "")
	lan, _, _ := loopbackLAN(t, false, nil, "127.0.0.0/8")
	target := ap(Mapped(testPrefix, loopback), port)
	for sourcePort := range maxUDPFlowsPerSource {
		if err := lan.Offer(udp6Packet(ap(testClient, uint16(1000+sourcePort)), target, []byte("x"))); err != nil {
			t.Fatalf("flow %d: %v", sourcePort, err)
		}
	}
	if err := lan.Offer(udp6Packet(ap(testClient, 9000), target, []byte("x"))); err == nil {
		t.Error("a source opened more flows than its share")
	}
	// A flow already open keeps sending, and another source still has room.
	if err := lan.Offer(udp6Packet(ap(testClient, 1000), target, []byte("x"))); err != nil {
		t.Errorf("an open flow was refused: %v", err)
	}
	if err := lan.Offer(udp6Packet(ap(ip("fd20:0:4c::8:0:1"), 1000), target, []byte("x"))); err != nil {
		t.Errorf("another source was refused: %v", err)
	}
	if lan.Dropped() != 1 {
		t.Errorf("dropped %d, want 1", lan.Dropped())
	}
}

func TestAUDPFlowEndsWhenItFallsSilent(t *testing.T) {
	port, peers := echoServer(t, "")
	lan, _, out := loopbackLAN(t, false, nil, "127.0.0.0/8")
	lan.idle = 50 * time.Millisecond
	request := func() []byte {
		return udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, loopback), port), []byte("ping"))
	}
	if err := lan.Offer(request()); err != nil {
		t.Fatal(err)
	}
	next(t, out)
	first := <-peers
	deadline := time.Now().Add(5 * time.Second)
	for {
		lan.mu.Lock()
		flows := len(lan.flows)
		lan.mu.Unlock()
		if flows == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the flow never ended")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// The next datagram starts the flow again, from a new socket.
	if err := lan.Offer(request()); err != nil {
		t.Fatal(err)
	}
	next(t, out)
	if second := <-peers; second == first {
		t.Errorf("the new flow reused the socket at %v", first)
	}
}

func TestAReplyTooLargeForOnePacketIsDropped(t *testing.T) {
	port, _ := echoServer(t, "")
	lan, _, out := loopbackLAN(t, false, nil, "127.0.0.0/8")
	ask := func(size int) {
		t.Helper()
		request := udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, loopback), port), []byte{byte(size >> 8), byte(size)})
		if err := lan.Offer(request); err != nil {
			t.Fatal(err)
		}
	}
	ask(testMTU - 48 + 1)
	quiet(t, out, "a reply one byte too large")
	ask(testMTU - 48)
	if got := len(next(t, out)); got != testMTU {
		t.Errorf("the largest reply is %d bytes, want %d", got, testMTU)
	}
}

func TestAStoppedForwarderTakesNothing(t *testing.T) {
	port, _ := echoServer(t, "")
	lan, _, _ := loopbackLAN(t, false, nil, "127.0.0.0/8")
	lan.Close()
	if err := lan.Offer(udp6Packet(ap(testClient, 4000), ap(Mapped(testPrefix, loopback), port), []byte("ping"))); err == nil {
		t.Error("a stopped forwarder took a packet")
	}
}

func TestNewLANRefusesWhatItCannotRun(t *testing.T) {
	emit := func([]byte) bool { return true }
	for name, cfg := range map[string]LANConfig{
		"no plan":     {Networks: &Networks{}, MTU: testMTU, Emit: emit},
		"no networks": {Plan: testPlan(), MTU: testMTU, Emit: emit},
		"no emit":     {Plan: testPlan(), Networks: &Networks{}, MTU: testMTU},
		"a small MTU": {Plan: testPlan(), Networks: &Networks{}, MTU: 1279, Emit: emit},
	} {
		if lan, err := NewLAN(context.Background(), cfg); err == nil {
			lan.Close()
			t.Errorf("%s: NewLAN succeeded", name)
		}
	}
}
