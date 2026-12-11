package helper

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"go.datum.net/connect-go"
)

// The tests in this file run the helper against the real kernel and the
// real nft: the packet filter, and site routing. They need root,
// /dev/net/tun and nft, and are skipped without them. Run them in a
// throwaway VM:
//
//	sudo go test -run 'TestKernel' -v ./internal/helper

// kernelServer serves cfg as root with the real backend, and returns a
// client and the state directory.
func kernelServer(t *testing.T, cfg Config) (*Client, string) {
	t.Helper()
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("needs /dev/net/tun")
	}
	if _, err := exec.LookPath("/usr/sbin/nft"); err != nil {
		if _, err := exec.LookPath("/sbin/nft"); err != nil {
			t.Skip("needs nft")
		}
	}
	dir, err := os.MkdirTemp("", "h")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	socket := filepath.Join(dir, "s")
	l, err := listen(socket, 0, noTrust)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := NewKernelBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{
		UID:       1000,
		Approvals: func() (Config, error) { return cfg, nil },
		Backend:   backend,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		peerUID:   func(*net.UnixConn) (uint32, error) { return 1000, nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- server.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		<-served
	})
	return &Client{Socket: socket}, dir
}

// kernelTable is the table the kernel backend of stateDir loads for the
// interface.
func kernelTable(stateDir, name string) string {
	return tablePrefix + stateNamespace(stateDir) + "_" + name
}

func nftTable(t *testing.T, table string) (string, bool) {
	t.Helper()
	out, err := exec.Command("nft", "list", "table", "inet", table).CombinedOutput()
	return string(out), err == nil
}

// sum16 is the Internet checksum of data, folded but not inverted.
func sum16(data []byte, sum uint32) uint32 {
	for len(data) > 1 {
		sum += uint32(binary.BigEndian.Uint16(data))
		data = data[2:]
	}
	if len(data) == 1 {
		sum += uint32(data[0]) << 8
	}
	return sum
}

func fold(sum uint32) uint16 {
	for sum > 0xffff {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// udp6 is a whole IPv6 UDP packet. With hopByHop the UDP header follows a
// hop-by-hop options header.
func udp6(src, dst netip.Addr, port uint16, payload string, hopByHop bool) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:], 40000)
	binary.BigEndian.PutUint16(udp[2:], port)
	binary.BigEndian.PutUint16(udp[4:], uint16(len(udp)))
	copy(udp[8:], payload)
	pseudo := make([]byte, 40)
	copy(pseudo[0:], src.AsSlice())
	copy(pseudo[16:], dst.AsSlice())
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(udp)))
	pseudo[39] = 17
	binary.BigEndian.PutUint16(udp[6:], fold(sum16(udp, sum16(pseudo, 0))))

	var ext []byte
	next := byte(17)
	if hopByHop {
		ext = []byte{17, 0, 1, 4, 0, 0, 0, 0} // PadN
		next = 0
	}
	packet := make([]byte, 40, 40+len(ext)+len(udp))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:], uint16(len(ext)+len(udp)))
	packet[6], packet[7] = next, 64
	copy(packet[8:], src.AsSlice())
	copy(packet[24:], dst.AsSlice())
	return append(append(packet, ext...), udp...)
}

// udp6Fragments is an IPv6 UDP datagram split into two fragments, as a
// host in the VPC sends one larger than the path.
func udp6Fragments(src, dst netip.Addr, port uint16, payload string, id uint32) [][]byte {
	whole := udp6(src, dst, port, payload, false)
	udp := whole[40:]
	split := 8 * (len(udp) / 16) // a multiple of 8, as every fragment but the last must be
	var out [][]byte
	for _, part := range []struct {
		data []byte
		off  int
		more bool
	}{{udp[:split], 0, true}, {udp[split:], split, false}} {
		packet := make([]byte, 48, 48+len(part.data))
		copy(packet, whole[:40])
		binary.BigEndian.PutUint16(packet[4:], uint16(8+len(part.data)))
		packet[6] = 44
		packet[40] = 17
		field := uint16(part.off)
		if part.more {
			field |= 1
		}
		binary.BigEndian.PutUint16(packet[42:], field)
		binary.BigEndian.PutUint32(packet[44:], id)
		out = append(out, append(packet, part.data...))
	}
	return out
}

// unreachable6 is an ICMPv6 port unreachable message from src to dst that
// quotes the start of quoted.
func unreachable6(src, dst netip.Addr, quoted []byte) []byte {
	icmp := append([]byte{1, 4, 0, 0, 0, 0, 0, 0}, quoted...)
	pseudo := make([]byte, 40)
	copy(pseudo[0:], src.AsSlice())
	copy(pseudo[16:], dst.AsSlice())
	binary.BigEndian.PutUint32(pseudo[32:], uint32(len(icmp)))
	pseudo[39] = 58
	binary.BigEndian.PutUint16(icmp[2:], fold(sum16(icmp, sum16(pseudo, 0))))
	packet := make([]byte, 40, 40+len(icmp))
	packet[0] = 0x60
	binary.BigEndian.PutUint16(packet[4:], uint16(len(icmp)))
	packet[6], packet[7] = 58, 64
	copy(packet[8:], src.AsSlice())
	copy(packet[24:], dst.AsSlice())
	return append(packet, icmp...)
}

// udp4 is a whole IPv4 UDP packet without a UDP checksum.
func udp4(src, dst netip.Addr, port uint16, payload string) []byte {
	packet := make([]byte, 28+len(payload))
	packet[0], packet[8], packet[9] = 0x45, 64, 17
	binary.BigEndian.PutUint16(packet[2:], uint16(len(packet)))
	copy(packet[12:], src.AsSlice())
	copy(packet[16:], dst.AsSlice())
	binary.BigEndian.PutUint16(packet[10:], fold(sum16(packet[:20], 0)))
	binary.BigEndian.PutUint16(packet[20:], 40000)
	binary.BigEndian.PutUint16(packet[22:], port)
	binary.BigEndian.PutUint16(packet[24:], uint16(8+len(payload)))
	copy(packet[28:], payload)
	return packet
}

// write writes each packet into the device with room for a virtio header.
func write(t *testing.T, dev connect.Device, packets ...[]byte) {
	t.Helper()
	for _, packet := range packets {
		buf := append(make([]byte, 16), packet...)
		if _, err := dev.Write([][]byte{buf}, 16); err != nil {
			t.Fatalf("write packet: %v", err)
		}
	}
}

// received collects what a UDP socket gets until it is quiet for a while.
func received(t *testing.T, conn net.PacketConn) []string {
	t.Helper()
	var got []string
	buf := make([]byte, 2048)
	for {
		conn.SetReadDeadline(time.Now().Add(700 * time.Millisecond))
		n, _, err := conn.ReadFrom(buf)
		if err != nil {
			return got
		}
		got = append(got, string(buf[:n]))
	}
}

// TestKernelPacketFilter writes packets into the attachment interface the
// way a compromised daemon could and checks which reach a socket on the
// host.
func TestKernelPacketFilter(t *testing.T) {
	const name = "dcfeedbeef01"
	approval := Approval{
		Interface:       name,
		AddressPrefixes: prefixes("fd7a:115c:a1e0::/64"),
		Routes:          prefixes("fd7a:115c:a1e1::/64"),
		MTU:             1400,
	}
	client, dir := kernelServer(t, Config{Version: ConfigVersion, AllowedUID: 1000, Networks: []Approval{approval}})
	table := kernelTable(dir, name)

	s, err := client.Open(context.Background(), name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	if text, ok := nftTable(t, table); !ok || !strings.Contains(text, `iifname "`+name+`" drop`) {
		t.Fatalf("drop-all filter missing after Open:\n%s", text)
	}
	nw := connect.Network{
		Prefix:  netip.MustParsePrefix("fd7a:115c:a1e0::/64"),
		Address: netip.MustParseAddr("fd7a:115c:a1e0::1"),
		Routes:  prefixes("fd7a:115c:a1e1::/64"),
		MTU:     1300,
	}
	if err := s.Apply(nw); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if text, ok := nftTable(t, table); !ok || !strings.Contains(text, "jump admit") {
		t.Fatalf("admitting filter missing after Apply:\n%s", text)
	}

	conn, err := net.ListenPacket("udp", "[::]:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	routed := netip.MustParseAddr("fd7a:115c:a1e1::5")
	me := nw.Address
	write(t, s.Device(),
		udp6(routed, me, port, "allowed", false),
		udp6(netip.MustParseAddr("fd99::5"), me, port, "spoofed source", false),
		udp6(netip.MustParseAddr("fd7a:115c:a1e0::9"), me, port, "source in own prefix", false),
		udp6(routed, netip.MustParseAddr("::1"), port, "to loopback", false),
		udp6(routed, me, port, "hop-by-hop", true),
		udp4(netip.MustParseAddr("10.9.9.9"), netip.MustParseAddr("127.0.0.1"), port, "IPv4"),
	)
	if got := received(t, conn); len(got) != 1 || got[0] != "allowed" {
		t.Errorf("the host received %q, want only %q", got, "allowed")
	}

	// A datagram a routed host fragmented reaches the socket. The same
	// fragments from outside the routes do not.
	large := strings.Repeat("fragmented ", 40)
	write(t, s.Device(), udp6Fragments(netip.MustParseAddr("fd99::5"), me, port, "spoofed "+large, 1)...)
	write(t, s.Device(), udp6Fragments(routed, me, port, large, 2)...)
	if got := received(t, conn); len(got) != 1 || got[0] != large {
		t.Errorf("the host received %q, want only the routed fragmented datagram", got)
	}

	// A router outside the routes reports a destination as unreachable,
	// and the socket that sent to it learns at once.
	dialed, err := net.DialUDP("udp", &net.UDPAddr{IP: me.AsSlice()}, &net.UDPAddr{IP: routed.AsSlice(), Port: 9})
	if err != nil {
		t.Fatal(err)
	}
	defer dialed.Close()
	if _, err := dialed.Write([]byte("probe")); err != nil {
		t.Fatal(err)
	}
	local := dialed.LocalAddr().(*net.UDPAddr)
	sent := udp6(me, routed, 9, "probe", false)
	binary.BigEndian.PutUint16(sent[40:], uint16(local.Port))
	write(t, s.Device(), unreachable6(netip.MustParseAddr("fd99::1"), me, sent))
	dialed.SetReadDeadline(time.Now().Add(2 * time.Second))
	if _, err := dialed.Read(make([]byte, 16)); !errors.Is(err, syscall.ECONNREFUSED) {
		t.Errorf("read after a port unreachable from outside the routes: %v, want connection refused", err)
	}

	// After Clear the filter drops everything again.
	if err := s.Clear(nw); err != nil {
		t.Fatal(err)
	}
	if text, ok := nftTable(t, table); !ok || strings.Contains(text, "jump admit") || !strings.Contains(text, `iifname "`+name+`" drop`) {
		t.Errorf("filter after Clear:\n%s", text)
	}
	s.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, ok := nftTable(t, table); !ok {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the filter outlived the session")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := netlink.LinkByName(name); err == nil {
		t.Error("the interface outlived the session")
	}
}

// TestKernelSite opens a site interface beside a LAN made of a dummy
// interface and checks the kernel state, that nothing written into the site
// interface reaches the host itself, and that closing puts everything back.
func TestKernelSite(t *testing.T) {
	const name, siteName, lan = "dcfeedbeef02", "dsfeedbeef02", "dcktestlan0"
	approval := Approval{
		Interface:       name,
		AddressPrefixes: prefixes("fd7a:115c:a1e2::/64"),
		Routes:          prefixes("fd7a:115c:a1e3::/64"),
		MTU:             1280,
		Site: &SiteApproval{
			Interface:      siteName,
			LocalNetworks:  prefixes("192.168.77.0/24"),
			RemoteNetworks: prefixes("10.77.5.0/24"),
			MTU:            1260,
		},
	}
	client, dir := kernelServer(t, Config{Version: ConfigVersion, AllowedUID: 1000, Networks: []Approval{approval}})

	dummy := &netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: lan}}
	if err := netlink.LinkAdd(dummy); err != nil {
		t.Fatalf("add the LAN: %v", err)
	}
	defer netlink.LinkDel(dummy)
	if err := netlink.AddrAdd(dummy, &netlink.Addr{IPNet: ipNet(netip.MustParsePrefix("192.168.77.1/24"))}); err != nil {
		t.Fatal(err)
	}
	if err := netlink.LinkSetUp(dummy); err != nil {
		t.Fatal(err)
	}
	forwarding := "/proc/sys/net/ipv4/conf/" + lan + "/forwarding"
	before, err := os.ReadFile(forwarding)
	if err != nil {
		t.Fatal(err)
	}

	s, err := client.Open(context.Background(), name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	dev, err := s.OpenSite(prefixes("192.168.77.0/24"), prefixes("10.77.5.0/24"))
	if err != nil {
		t.Fatalf("OpenSite: %v", err)
	}
	link, err := netlink.LinkByName(siteName)
	if err != nil || link.Attrs().MTU != 1260 || link.Attrs().Flags&net.FlagUp == 0 {
		t.Fatalf("site interface %v, %v", link, err)
	}
	if got, _ := os.ReadFile(forwarding); string(got) != "1\n" {
		t.Errorf("LAN forwarding %q, want 1", got)
	}
	// Below an MTU of 1280 the kernel gives the interface no IPv6 at all,
	// and so no setting to read.
	if got, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + siteName + "/disable_ipv6"); !errors.Is(err, fs.ErrNotExist) && string(got) != "1\n" {
		t.Errorf("IPv6 on the site interface: disable_ipv6 %q, %v", got, err)
	}
	routes, _ := netlink.RouteGet(net.ParseIP("10.77.5.9"))
	if len(routes) != 1 || routes[0].LinkIndex != link.Attrs().Index {
		t.Errorf("route to the other site %+v", routes)
	}
	if text, ok := nftTable(t, kernelTable(dir, siteName)); !ok || !strings.Contains(text, "masquerade") {
		t.Errorf("site filter:\n%s", text)
	}
	if !bytes.Equal(before, []byte("1\n")) {
		if _, err := os.Stat(filepath.Join(dir, forwardingRecordName(siteName))); err != nil {
			t.Errorf("no record of the forwarding the helper turned on: %v", err)
		}
	}

	// Nothing written into the site interface is delivered to the host.
	conn, err := net.ListenPacket("udp4", "0.0.0.0:0")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	port := uint16(conn.LocalAddr().(*net.UDPAddr).Port)
	write(t, dev,
		udp4(netip.MustParseAddr("192.0.0.1"), netip.MustParseAddr("192.168.77.1"), port, "peer to host"),
		udp4(netip.MustParseAddr("10.77.5.9"), netip.MustParseAddr("192.168.77.1"), port, "site to host"),
		udp4(netip.MustParseAddr("192.0.0.1"), netip.MustParseAddr("192.0.0.2"), port, "peer to tunnel address"),
	)
	if got := received(t, conn); len(got) != 0 {
		t.Errorf("the host received %q from the site interface", got)
	}

	s.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, linkErr := netlink.LinkByName(siteName)
		_, tableThere := nftTable(t, kernelTable(dir, siteName))
		if linkErr != nil && !tableThere {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the site interface or its filter outlived the session")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if got, _ := os.ReadFile(forwarding); !bytes.Equal(got, before) {
		t.Errorf("LAN forwarding %q after close, want %q", got, before)
	}
	if _, err := os.Stat(filepath.Join(dir, forwardingRecordName(siteName))); !os.IsNotExist(err) {
		t.Errorf("the forwarding record outlived the site interface: %v", err)
	}
}

// TestKernelHelpersOfTwoUsers gives two helpers, as two users of one
// machine run them, the same interface name, which the same network gives
// both. The second must leave the first's interface and filter alone and
// refuse the name.
func TestKernelHelpersOfTwoUsers(t *testing.T) {
	const name = "dcfeedbeef03"
	approval := Approval{
		Interface:       name,
		AddressPrefixes: prefixes("fd7a:115c:a1e0::/64"),
		Routes:          prefixes("fd7a:115c:a1e1::/64"),
		MTU:             1400,
	}
	cfg := Config{Version: ConfigVersion, AllowedUID: 1000, Networks: []Approval{approval}}
	first, firstDir := kernelServer(t, cfg)
	s, err := first.Open(context.Background(), name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatal(err)
	}
	holds := func(when string) {
		t.Helper()
		got, err := netlink.LinkByName(name)
		if err != nil || got.Attrs().Index != link.Attrs().Index {
			t.Fatalf("%s: the first helper's interface is %v, %v", when, got, err)
		}
		if text, ok := nftTable(t, kernelTable(firstDir, name)); !ok || !strings.Contains(text, `iifname "`+name+`" drop`) {
			t.Fatalf("%s: the first helper's filter:\n%s", when, text)
		}
	}

	// The second helper starts, and its startup removes its leftovers.
	second, secondDir := kernelServer(t, cfg)
	if kernelTable(firstDir, name) == kernelTable(secondDir, name) {
		t.Fatal("two helpers share a filter table")
	}
	if _, err := second.Inspect(context.Background()); err != nil {
		t.Fatal(err)
	}
	holds("after the second helper started")

	if _, err := second.Open(context.Background(), name); !errors.Is(err, ErrBusy) {
		t.Fatalf("second Open = %v, want ErrBusy", err)
	}
	holds("after the second helper refused the name")
	if _, ok := nftTable(t, kernelTable(secondDir, name)); ok {
		t.Error("the second helper left a filter that matches the first's interface")
	}

	backend, err := NewKernelBackend(secondDir)
	if err != nil {
		t.Fatal(err)
	}
	if err := backend.Remove(name); !errors.Is(err, ErrInterfaceInUse) {
		t.Errorf("Remove of another helper's interface = %v, want ErrInterfaceInUse", err)
	}
	if _, err := backend.Create(name, 1280); !errors.Is(err, ErrInterfaceInUse) {
		t.Errorf("Create over another helper's interface = %v, want ErrInterfaceInUse", err)
	}
	if err := backend.Nftables(attachmentRemoval(name)); err != nil {
		t.Fatal(err)
	}
	holds("after the second backend's calls")
}
