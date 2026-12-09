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
		Address: ip("fd20:0:4c::6:0:1"),
		Routes:  pfxs("fd20:0:4c::/48"),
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
	// Tests reach listeners on loopback, which production refuses.
	router.startLAN = func(ctx context.Context, cfg LANConfig) (*LAN, error) { return newLAN(ctx, cfg, false) }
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
	peer := ap(ip("fd20:0:4c::9:0:1"), 4000)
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
	in := udp6Packet(ap(ip("fd20:0:4c::9:0:1"), 4000), ap(nw.Address, 53), []byte("early"))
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
	// No LAN forwarder and no open flow: packets for the rest of the /96,
	// for addresses outside it, and packets that are not IPv6 are dropped.
	r := newRig(t, nil)
	nw := testNetwork()
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	peer := ap(ip("fd20:0:4c::9:0:1"), 4000)
	r.write(
		udp6Packet(peer, ap(Mapped(sitePrefix, siteHost), 53), []byte("unasked")),
		udp6Packet(peer, ap(ip("fd20:0:4c::7:0:1"), 53), []byte("elsewhere")),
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

func TestHostsBehindTheConnectorAreReachedThroughTheForwarder(t *testing.T) {
	port, _ := echoServer(t, "echo:")
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("127.0.0.0/8") })
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	peer, target := ap(ip("fd20:0:4c::9:0:1"), 4000), ap(Mapped(sitePrefix, loopback), port)
	r.write(udp6Packet(peer, target, []byte("hello")))
	reply := r.read()
	if source, destination, _ := addresses(reply); source != target.Addr() || destination != peer.Addr() {
		t.Errorf("reply from %v to %v", source, destination)
	}
	if got := string(reply[48:]); got != "echo:hello" {
		t.Errorf("reply payload %q", got)
	}
	nothing(t, r.host, "a packet for a host behind the Connector")

	// TCP has no forwarder here, and a host outside the networks none
	// either. Both are counted.
	r.write(
		tcp6Packet(peer, target, 1000, 0, flagSYN, nil),
		udp6Packet(peer, ap(Mapped(sitePrefix, ip("192.168.1.5")), 53), []byte("x")),
	)
	if s := r.router.Stats(); s.ToLAN != 1 || s.LANDropped != 2 || s.Dropped != 0 {
		t.Errorf("stats %+v", s)
	}
	// The count outlives the attachment.
	r.router.Detach()
	if s := r.router.Stats(); s.LANDropped != 2 {
		t.Errorf("stats after Detach %+v", s)
	}
}

func TestAnAnswerToASiteFlowIsNotMistakenForLANTraffic(t *testing.T) {
	// The same mapped address is where peers send to reach a host here and
	// where another site answers it. An answer goes to the host.
	r := newRig(t, func(cfg *Config) { cfg.Networks = networksOf("192.168.1.0/24") })
	if err := r.router.Attach(testNetwork()); err != nil {
		t.Fatal(err)
	}
	send(t, r.site, packet4(siteHost, farHost, protoUDP, udpBody(4000, 53, []byte("ask"))))
	sent := r.read()
	r.write(answer6(sent, udpBody(53, 4000, []byte("told"))))
	receive(t, r.site)
	if s := r.router.Stats(); s.ToSite != 1 || s.ToLAN != 0 || s.LANDropped != 0 {
		t.Errorf("stats %+v", s)
	}
}

func TestLosingTheSiteInterfaceEndsSiteRoutingAndNothingElse(t *testing.T) {
	r := newRig(t, nil)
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
	peer := ap(ip("fd20:0:4c::9:0:1"), 4000)
	in := udp6Packet(peer, ap(nw.Address, 53), []byte("still here"))
	r.write(in)
	if got := receive(t, r.host); !bytes.Equal(got, in) {
		t.Errorf("the interface was given % x", got)
	}
	// A later network does not bring site routing back.
	if err := r.router.Attach(nw); err != nil {
		t.Fatal(err)
	}
	if r.router.state.Load().translator != nil || r.router.SiteErr() == nil {
		t.Error("site routing came back without its interface")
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
	if _, err := NewRouter(Config{Host: packetio.New(), Site: packetio.New()}); err == nil {
		t.Error("a router with a site device and no sites was made")
	}
	r := newRig(t, nil)
	for name, change := range map[string]func(*connect.Network){
		"a prefix that is not a /96":    func(nw *connect.Network) { nw.Prefix = pfx("fd20:0:4c::/64") },
		"an address outside the prefix": func(nw *connect.Network) { nw.Address = ip("fd20:0:4c::7:0:1") },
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
