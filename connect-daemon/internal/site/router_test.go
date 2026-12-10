package site

import (
	"bytes"
	"context"
	"errors"
	"os"
	"testing"
	"time"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/packetio"
)

// testNetwork is the network a gateway assigns the site of the Translator
// tests.
func testNetwork() connect.Network {
	return connect.Network{
		Prefix:  sitePrefix,
		Address: ip("fd20:db8:4c::6:0:1"),
		Routes:  pfxs("fd20:db8:4c::/48"),
		MTU:     testMTU,
	}
}

type rig struct {
	t      *testing.T
	router *Router
	host   *packetio.Device
	site   *packetio.Device
	done   chan error
	cancel context.CancelFunc
}

// newRig starts a Router between in-memory devices. change may adjust the
// configuration first.
func newRig(t *testing.T, change func(*Config)) *rig {
	t.Helper()
	r := &rig{t: t, host: packetio.New(), site: packetio.New(), done: make(chan error, 1)}
	cfg := Config{
		Host:      r.host,
		Site:      r.site,
		Interface: NewInterface(testAttachment, testMTU, pfxs("192.168.1.0/24"), pfxs("10.0.0.0/8")),
		Remotes:   testRemotes(),
	}
	if change != nil {
		change(&cfg)
	}
	router, err := NewRouter(cfg)
	if err != nil {
		t.Fatal(err)
	}
	r.router = router
	ctx, cancel := context.WithCancel(context.Background())
	r.cancel = cancel
	go func() { r.done <- router.Run(ctx) }()
	t.Cleanup(func() {
		cancel()
		router.Close()
		r.host.Close()
		r.site.Close()
	})
	return r
}

// write hands the router packets as the tunnel does, at an offset.
func (r *rig) write(packets ...[]byte) {
	r.t.Helper()
	bufs := make([][]byte, len(packets))
	for i, packet := range packets {
		bufs[i] = append(make([]byte, deviceOffset), packet...)
	}
	if n, err := r.router.Write(bufs, deviceOffset); err != nil || n != len(packets) {
		r.t.Fatalf("Write = %d, %v", n, err)
	}
}

// read takes the next packet the router has for the tunnel.
func (r *rig) read() []byte {
	r.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	bufs, sizes := [][]byte{make([]byte, deviceOffset+maxPacket)}, []int{0}
	n, err := r.router.ReadContext(ctx, bufs, sizes, deviceOffset)
	if err != nil || n != 1 {
		r.t.Fatalf("ReadContext = %d, %v", n, err)
	}
	return bufs[0][deviceOffset : deviceOffset+sizes[0]]
}

func receive(t *testing.T, dev *packetio.Device) []byte {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	packet, err := dev.ReceivePacket(ctx)
	if err != nil {
		t.Fatalf("the device was given nothing: %v", err)
	}
	return packet
}

func nothing(t *testing.T, dev *packetio.Device, what string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if packet, err := dev.ReceivePacket(ctx); err == nil {
		t.Fatalf("%s: the device was given % x", what, packet)
	}
}

func send(t *testing.T, dev *packetio.Device, packet []byte) {
	t.Helper()
	if err := dev.SendPacket(context.Background(), packet); err != nil {
		t.Fatal(err)
	}
}

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatalf("never happened: %s", what)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestPacketsForTheConnectorPassBetweenTheTunnelAndItsInterface(t *testing.T) {
	r := newRig(t, nil)
	nw := testNetwork()
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	peer := ap(ip("fd20:db8:4c::9:0:1"), 4000)
	in := udp6Packet(peer, ap(nw.Address, 53), []byte("to the Connector"))
	other := udp6Packet(peer, ap(nw.Address, 54), []byte("and another"))
	r.write(in, other)
	if got := receive(t, r.host); !bytes.Equal(got, in) {
		t.Errorf("the interface was given % x", got)
	}
	if got := receive(t, r.host); !bytes.Equal(got, other) {
		t.Errorf("the interface was given % x", got)
	}
	out := udp6Packet(ap(nw.Address, 53), peer, []byte("from the Connector"))
	send(t, r.host, out)
	if got := r.read(); !bytes.Equal(got, out) {
		t.Errorf("the tunnel was given % x", got)
	}
	if s := r.router.Stats(); s.ToHost != 2 || s.Dropped != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestNothingFromTheTunnelPassesBeforeANetworkIsAttached(t *testing.T) {
	r := newRig(t, nil)
	nw := testNetwork()
	in := udp6Packet(ap(ip("fd20:db8:4c::9:0:1"), 4000), ap(nw.Address, 53), []byte("early"))
	r.write(in)
	nothing(t, r.host, "before Attach")
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	r.write(in)
	receive(t, r.host)
	r.router.Detach()
	r.write(in)
	nothing(t, r.host, "after Detach")
	if s := r.router.Stats(); s.Dropped != 2 || s.ToHost != 1 {
		t.Errorf("stats %+v", s)
	}
}

func TestAPacketForAMappedAddressNeverReachesTheKernelInterface(t *testing.T) {
	// No networks to forward to and no open flow: packets for the rest of the /96,
	// for addresses outside it, and packets that are not IPv6 are dropped.
	r := newRig(t, nil)
	nw := testNetwork()
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	peer := ap(ip("fd20:db8:4c::9:0:1"), 4000)
	r.write(
		udp6Packet(peer, ap(Mapped(sitePrefix, siteHost), 53), []byte("unasked")),
		udp6Packet(peer, ap(ip("fd20:db8:4c::7:0:1"), 53), []byte("elsewhere")),
		packet4(farHost, siteHost, protoUDP, udpBody(53, 4000, nil)),
		[]byte{0x60},
	)
	nothing(t, r.host, "a packet for a mapped address")
	nothing(t, r.site, "a packet no host asked for")
	if s := r.router.Stats(); s.Dropped != 4 || s.ToHost != 0 || s.ToSite != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestAHostOfThisSiteReachesAnotherSiteAndIsAnswered(t *testing.T) {
	r := newRig(t, nil)
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	send(t, r.site, packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, []byte("ask"))))
	sent := r.read()
	from, to := Mapped(sitePrefix, siteHost), Mapped(otherPrefix, farHost)
	if source, destination, ok := addresses(sent); !ok || source != from || destination != to {
		t.Fatalf("the tunnel was given a packet from %v to %v", source, destination)
	}
	if c := checksum6(from, to, protoUDP, sent[40:]); c != 0 {
		t.Errorf("checksum is off by %#x", c)
	}

	reply := udpBody(53, 4000, []byte("told"))
	r.write(answer6(sent, reply))
	back := receive(t, r.site)
	if want := packet4(farHost, siteHost, protoUDP, reply); !bytes.Equal(back[20:], want[20:]) || !bytes.Equal(back[12:20], want[12:20]) {
		t.Errorf("the host was given % x, want the body and addresses of % x", back, want)
	}
	nothing(t, r.host, "an answer for a host of this site")

	// What the helper's rule refuses never leaves the site: a sender that
	// is no host of this site, a destination the operator did not permit,
	// and a site no Connector advertises.
	send(t, r.site, packet4(ip("172.16.0.1"), farHost, protoUDP, udpBody(1, 53, nil)))
	send(t, r.site, packet4(siteHost, ip("8.8.8.8"), protoUDP, udpBody(1, 53, nil)))
	send(t, r.site, packet4(siteHost, ip("10.0.6.1"), protoUDP, udpBody(1, 53, nil)))
	eventually(t, "three packets dropped", func() bool { return r.router.Stats().SiteDropped == 3 })
	if s := r.router.Stats(); s.FromSite != 1 || s.ToSite != 1 || s.Dropped != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestHostsBehindTheConnectorAreReachedThroughTheSiteInterface(t *testing.T) {
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	peer, mapped := ip("fd20:db8:4c::9:0:1"), Mapped(sitePrefix, siteHost)
	site4 := InterfacePeer.Addr()
	tests := []struct {
		name    string
		request []byte
		reply   func(sent []byte) []byte
	}{
		{"TCP", tcp6Packet(ap(peer, 4000), ap(mapped, 80), 1000, 0, flagSYN, nil), func(sent []byte) []byte {
			return packet4(siteHost, site4, protoTCP, tcpBody(80, word(sent[20:]), 500, 1001, flagSYN|flagACK, nil))
		}},
		{"UDP", udp6Packet(ap(peer, 4000), ap(mapped, 53), []byte("ask")), func(sent []byte) []byte {
			return packet4(siteHost, site4, protoUDP, udpBody(53, word(sent[20:]), []byte("told")))
		}},
		{"echo", echo6Packet(peer, mapped, icmp6EchoRequest, 77, 1, []byte("ping")), func(sent []byte) []byte {
			return echo4Packet(siteHost, site4, icmp4EchoReply, word(sent[24:]), 1, []byte("ping"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r.write(tt.request)
			sent := receive(t, r.site)
			if problem := whole4(sent); problem != "" {
				t.Fatalf("%s in % x", problem, sent)
			}
			if addr4(sent[12:16]) != site4 || addr4(sent[16:20]) != siteHost {
				t.Errorf("the site interface was given a packet from %v to %v", addr4(sent[12:16]), addr4(sent[16:20]))
			}
			send(t, r.site, tt.reply(sent))
			back := r.read()
			if problem := whole6(back); problem != "" {
				t.Fatalf("%s in % x", problem, back)
			}
			if source, destination, _ := addresses(back); source != mapped || destination != peer {
				t.Errorf("the tunnel was given a packet from %v to %v", source, destination)
			}
		})
	}
	nothing(t, r.host, "a packet for a host behind the Connector")
	if s := r.router.Stats(); s.ToLAN != 3 || s.FromLAN != 3 || s.Dropped != 0 || s.SiteDropped != 0 {
		t.Errorf("stats %+v", s)
	}

	// What is refused is counted and reaches neither interface: a host
	// outside the networks, a source inside the Connector's own range,
	// and an answer to no open flow.
	r.write(
		udp6Packet(ap(peer, 4000), ap(Mapped(sitePrefix, ip("192.168.2.5")), 53), []byte("x")),
		udp6Packet(ap(Mapped(sitePrefix, ip("192.168.1.9")), 4000), ap(mapped, 53), []byte("x")),
	)
	send(t, r.site, packet4(siteHost, site4, protoUDP, udpBody(53, 9, []byte("unasked"))))
	eventually(t, "the answer to no flow is dropped", func() bool { return r.router.Stats().SiteDropped == 1 })
	nothing(t, r.site, "a refused packet")
	nothing(t, r.host, "a refused packet")
	if s := r.router.Stats(); s.Dropped != 2 || s.ToLAN != 3 || s.FromLAN != 3 {
		t.Errorf("stats %+v", s)
	}
}

func TestICMPErrorsCrossTheRouterBothWays(t *testing.T) {
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	peer, mapped := ip("fd20:db8:4c::9:0:1"), Mapped(sitePrefix, siteHost)
	request := udp6Packet(ap(peer, 4000), ap(mapped, 53), []byte("ask"))
	r.write(request)
	sent := receive(t, r.site)

	// The LAN's router cannot reach the host.
	lanRouter := ip("192.168.1.1")
	failure := icmp4Packet(lanRouter, InterfacePeer.Addr(), append([]byte{3, 1, 0, 0, 0, 0, 0, 0}, sent...))
	send(t, r.site, failure)
	got := r.read()
	if problem := whole6(got); problem != "" {
		t.Fatalf("%s in % x", problem, got)
	}
	if source, destination, _ := addresses(got); source != Mapped(sitePrefix, lanRouter) || destination != peer {
		t.Errorf("the error went from %v to %v", source, destination)
	}
	if got[40] != icmp6Unreachable || !bytes.Equal(got[48:], request) {
		t.Errorf("ICMPv6 type %d quoting % x", got[40], got[48:])
	}

	// The host answers, and the answer is too big for a link in the VPC.
	send(t, r.site, packet4(siteHost, InterfacePeer.Addr(), protoUDP, udpBody(53, word(sent[20:]), []byte("told"))))
	answer := r.read()
	tooBig := append([]byte{icmp6PacketTooBig, 0, 0, 0, 0, 0, 0x05, 0x00}, answer...)
	r.write(packet6(ip("fd20:db8:4c::1"), mapped, protoICMPv6, tooBig, 2))
	back := receive(t, r.site)
	if problem := whole4(back); problem != "" {
		t.Fatalf("%s in % x", problem, back)
	}
	if back[20] != icmp4Unreachable || back[21] != icmp4FragNeeded || word(back[26:]) != 1260 {
		t.Errorf("ICMP type %d code %d MTU %d, want fragmentation needed with 1260", back[20], back[21], word(back[26:]))
	}
	if addr4(back[28+12:28+16]) != siteHost || addr4(back[28+16:28+20]) != InterfacePeer.Addr() || word(back[48+2:]) != word(sent[20:]) {
		t.Errorf("the quote is not the host's own packet: % x", back[28:])
	}
}

func TestAnAnswerToASiteFlowIsNotMistakenForLANTraffic(t *testing.T) {
	// The same mapped address is where peers send to reach a host here and
	// where another site answers it. An answer goes to the host as it is,
	// from the other site's own address, and opens no flow in the NAT.
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	send(t, r.site, packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, []byte("ask"))))
	sent := r.read()
	r.write(answer6(sent, udpBody(53, 4000, []byte("told"))))
	back := receive(t, r.site)
	if addr4(back[12:16]) != farHost || word(back[22:]) != 4000 {
		t.Errorf("the answer came from %v to port %d", addr4(back[12:16]), word(back[22:]))
	}
	// The other site's host opens a flow of its own to the same host: that
	// one is translated.
	r.write(udp6Packet(ap(Mapped(otherPrefix, farHost), 5000), ap(Mapped(sitePrefix, siteHost), 53), []byte("ask")))
	forwarded := receive(t, r.site)
	if addr4(forwarded[12:16]) != InterfacePeer.Addr() {
		t.Errorf("a new flow came from %v, want the peer address", addr4(forwarded[12:16]))
	}
	if s := r.router.Stats(); s.ToSite != 1 || s.FromSite != 1 || s.ToLAN != 1 || s.Dropped != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestLosingTheSiteInterfaceEndsSiteRoutingAndNothingElse(t *testing.T) {
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	nw := testNetwork()
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	if err := r.router.SiteErr(); err != nil {
		t.Fatalf("SiteErr = %v before the failure", err)
	}
	r.site.Close()
	eventually(t, "the site error is reported", func() bool { return r.router.SiteErr() != nil })
	if !errors.Is(r.router.SiteErr(), os.ErrClosed) {
		t.Errorf("SiteErr = %v", r.router.SiteErr())
	}
	peer := ap(ip("fd20:db8:4c::9:0:1"), 4000)
	in := udp6Packet(peer, ap(nw.Address, 53), []byte("still here"))
	r.write(in)
	if got := receive(t, r.host); !bytes.Equal(got, in) {
		t.Errorf("the interface was given % x", got)
	}
	// Packets for hosts behind the Connector have nowhere to go.
	request := udp6Packet(peer, ap(Mapped(sitePrefix, siteHost), 53), []byte("x"))
	r.write(request)
	// A later network does not bring the interface back.
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	state := r.router.state.Load()
	if state.translator != nil || state.nat != nil || r.router.SiteErr() == nil {
		t.Error("site routing came back without its interface")
	}
	r.write(request)
	if s := r.router.Stats(); s.Dropped != 2 || s.ToLAN != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestASiteInterfaceThatDoesNotFitTheNetworkIsLeftOut(t *testing.T) {
	r := newRig(t, nil)
	nw := testNetwork()
	nw.MTU = 1400
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	if r.router.SiteErr() == nil {
		t.Fatal("an interface of the wrong MTU was accepted")
	}
	send(t, r.site, packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, nil)))
	eventually(t, "the packet is dropped", func() bool { return r.router.Stats().SiteDropped == 1 })
	// The next network fits, and site routing starts.
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	if err := r.router.SiteErr(); err != nil {
		t.Errorf("SiteErr = %v", err)
	}
	send(t, r.site, packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, nil)))
	r.read()
}

func TestLosingTheAttachmentInterfaceEndsTheRouter(t *testing.T) {
	r := newRig(t, nil)
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	r.host.Close()
	select {
	case err := <-r.done:
		if !errors.Is(err, os.ErrClosed) {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
	_, err := r.router.Read([][]byte{make([]byte, 2048)}, []int{0}, deviceOffset)
	if !errors.Is(err, os.ErrClosed) {
		t.Errorf("Read = %v", err)
	}
}

func TestRunEndsWithItsContextAndReadsEndWithTheirs(t *testing.T) {
	r := newRig(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := r.router.ReadContext(ctx, [][]byte{make([]byte, 2048)}, []int{0}, deviceOffset); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("ReadContext = %v", err)
	}
	r.cancel()
	select {
	case err := <-r.done:
		if err != nil {
			t.Errorf("Run = %v", err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not return")
	}
}

func TestAClosedRouterTakesAndGivesNothing(t *testing.T) {
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	if err := r.router.Close(); err != nil {
		t.Fatal(err)
	}
	if err := r.router.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := r.router.Read([][]byte{make([]byte, 2048)}, []int{0}, deviceOffset); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Read = %v", err)
	}
	if _, err := r.router.Write([][]byte{make([]byte, 64)}, deviceOffset); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Write = %v", err)
	}
	if err := r.router.Attach(testNetwork()); !errors.Is(err, os.ErrClosed) {
		t.Errorf("Attach = %v", err)
	}
	if r.router.state.Load() != nil {
		t.Error("a closed router kept an attachment")
	}
}

func TestNewRouterAndAttachRefuseWhatTheyCannotUse(t *testing.T) {
	if _, err := NewRouter(Config{}); err == nil {
		t.Error("a router without a device was made")
	}
	if _, err := NewRouter(Config{Host: packetio.New(), Networks: &Networks{}}); err == nil {
		t.Error("a router that forwards to the LAN without a site device was made")
	}
	if _, err := NewRouter(Config{Host: packetio.New(), Site: packetio.New()}); err != nil {
		t.Errorf("a router with no other sites: %v", err)
	}
	r := newRig(t, nil)
	for name, change := range map[string]func(*connect.Network){
		"a prefix that is not a /96":    func(nw *connect.Network) { nw.Prefix = pfx("fd20:db8:4c::/64") },
		"an address outside the prefix": func(nw *connect.Network) { nw.Address = ip("fd20:db8:4c::7:0:1") },
		"no routes":                     func(nw *connect.Network) { nw.Routes = nil },
	} {
		nw := testNetwork()
		change(&nw)
		if err := r.router.Attach(nw); err == nil {
			t.Errorf("%s: Attach succeeded", name)
		}
	}
	if r.router.state.Load() != nil {
		t.Error("a refused network was attached")
	}
}

func TestTheRouterIsTheHostDeviceToTheClient(t *testing.T) {
	r := newRig(t, nil)
	if r.router.BatchSize() != 1 {
		t.Errorf("BatchSize = %d", r.router.BatchSize())
	}
	if mtu, err := r.router.MTU(); err != nil || mtu != packetio.MaxPacketSize {
		t.Errorf("MTU = %d, %v", mtu, err)
	}
	if _, err := r.router.Name(); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("Name = %v", err)
	}
	if r.router.File() != nil || r.router.Events() != nil {
		t.Error("the router has a file or events its device does not")
	}
}

func TestANetworkTheRouterCannotRouteForKeepsItsOwnConnectivity(t *testing.T) {
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	nw := testNetwork()
	nw.Prefix = pfx("fd20:db8:4c::6:0:1/128") // a gateway that assigns one address
	err := r.router.Attach(nw)
	if err == nil {
		t.Fatal("Attach took a network without a /96")
	}
	if err := r.router.AttachHost(nw.Address, err); err != nil {
		t.Fatal(err)
	}
	if r.router.SiteErr() == nil {
		t.Error("SiteErr is nil for a network the router cannot route for")
	}
	peer := ap(ip("fd20:db8:4c::9:0:1"), 4000)
	in := udp6Packet(peer, ap(nw.Address, 53), []byte("to the Connector"))
	mapped := udp6Packet(peer, ap(Mapped(sitePrefix, siteHost), 53), []byte("to a host behind it"))
	r.write(in, mapped)
	if got := receive(t, r.host); !bytes.Equal(got, in) {
		t.Errorf("the interface was given % x", got)
	}
	nothing(t, r.site, "a host behind the Connector without a /96")
	nothing(t, r.host, "a mapped address")
	if s := r.router.Stats(); s.ToHost != 1 || s.Dropped != 1 || s.ToLAN != 0 || r.router.Flows() != 0 {
		t.Errorf("stats %+v, flows %d", s, r.router.Flows())
	}
}

func TestFlowsCountsTheOpenNATFlows(t *testing.T) {
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	if r.router.Flows() != 0 {
		t.Fatal("flows before Attach")
	}
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	peer, mapped := ip("fd20:db8:4c::9:0:1"), Mapped(sitePrefix, siteHost)
	r.write(udp6Packet(ap(peer, 4000), ap(mapped, 53), []byte("ask")))
	receive(t, r.site)
	if got := r.router.Flows(); got != 1 {
		t.Errorf("Flows = %d, want 1", got)
	}
	r.router.Detach()
	if got := r.router.Flows(); got != 0 {
		t.Errorf("Flows after Detach = %d, want 0", got)
	}
}
