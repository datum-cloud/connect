package helper

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"go.datum.net/connect-go"
)

// The tests in this file change the host: they create utun interfaces and
// load pf anchors. They are skipped unless CONNECT_PRIVILEGED_TESTS=1.

var (
	kernelApproval = Approval{
		Interface:       "dcfeedc0ffee",
		AddressPrefixes: prefixes("fd7a:115c:a1e0::/64"),
		Routes:          prefixes("fd7a:115c:a1e1::/64"),
		MTU:             1400,
	}
	kernelNetwork = connect.Network{
		Address: netip.MustParseAddr("fd7a:115c:a1e0::1"),
		Routes:  prefixes("fd7a:115c:a1e1::/64"),
		MTU:     1300,
	}
	// kernelPeer is a host in the network's routes.
	kernelPeer = netip.MustParseAddr("fd7a:115c:a1e1::5")
)

func requireKernelTests(t *testing.T, root bool) {
	t.Helper()
	if os.Getenv("CONNECT_PRIVILEGED_TESTS") != "1" {
		t.Skip("set CONNECT_PRIVILEGED_TESTS=1 to create utun interfaces and pf anchors")
	}
	if root && os.Geteuid() != 0 {
		t.Skip("needs root")
	}
}

// TestKernelSessionDarwin runs a session against the real kernel and the
// real pf: a utun interface passed over the socket, the address and route
// netconfig installs, and the anchor that filters it, checked with
// packets. The daemon's side runs as root here; TestKernelClientDarwin is
// the same as an ordinary user against a running helper.
func TestKernelSessionDarwin(t *testing.T) {
	requireKernelTests(t, true)
	before := pfSnapshot(t)

	dir, err := os.MkdirTemp("", "h")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	l, err := listen(socket, 0, noTrust)
	if err != nil {
		t.Fatal(err)
	}
	backend, err := NewKernelBackend(dir)
	if err != nil {
		t.Fatal(err)
	}
	b := backend.(*darwinBackend)
	cfg := Config{Version: ConfigVersion, AllowedUID: 1000, Networks: []Approval{kernelApproval}}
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
	defer func() {
		cancel()
		<-served
	}()

	s, err := (&Client{Socket: socket}).Open(ctx, kernelApproval.Interface)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	utun, err := s.Device().Name()
	if err != nil || utun != b.assigned[kernelApproval.Interface] {
		t.Fatalf("device %q, %v; the backend assigned %q", utun, err, b.assigned[kernelApproval.Interface])
	}
	anchor := b.anchor(utun)
	if rules := pfAnchorRules(t, anchor); len(rules) != 1 || rules[0] != "block drop in quick on "+utun+" all" {
		t.Fatalf("anchor before Apply:\n%s", strings.Join(rules, "\n"))
	}

	if err := s.Apply(kernelNetwork); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	// pfctl expands each set of protocols or types into one rule apiece.
	rules := pfAnchorRules(t, anchor)
	if len(rules) < 7 || slices.ContainsFunc(rules, func(r string) bool { return !strings.HasPrefix(r, "block drop in quick on "+utun+" ") }) {
		t.Errorf("anchor after Apply has %d rules:\n%s", len(rules), strings.Join(rules, "\n"))
	}
	checkPackets(t, s.Device(), kernelNetwork.Address)

	if err := s.Clear(kernelNetwork); err != nil {
		t.Fatal(err)
	}
	if rules := pfAnchorRules(t, anchor); len(rules) != 1 {
		t.Errorf("anchor after Clear:\n%s", strings.Join(rules, "\n"))
	}

	// The connection ends while this process still holds the descriptor:
	// the utun stays, so its anchor stays, dropping everything.
	if err := s.Apply(kernelNetwork); err != nil {
		t.Fatal(err)
	}
	s.conn.Close()
	time.Sleep(5 * time.Second) // past the helper's grace for the utun to go
	if !interfaceExists(utun) {
		t.Fatal("the utun went while this process holds its descriptor")
	}
	if rules := pfAnchorRules(t, anchor); len(rules) != 1 {
		t.Errorf("anchor of a lingering utun:\n%s", strings.Join(rules, "\n"))
	}
	s.Device().Close()
	waitFor(t, func() bool { return !interfaceExists(utun) && len(pfAnchorRules(t, anchor)) == 0 })
	waitFor(t, func() bool { return pfSnapshot(t) == before })
}

// TestKernelClientDarwin is the daemon's side of a session, run as an
// ordinary user against a helper already serving
// CONNECT_HELPER_SOCKET with kernelApproval approved. It checks that an
// unprivileged process can use the passed descriptor. It writes the utun's
// name to CONNECT_HELPER_REPORT and waits for CONNECT_HELPER_CONTINUE to
// exist before it ends the session, so a script running as root can look
// at pf meanwhile.
func TestKernelClientDarwin(t *testing.T) {
	requireKernelTests(t, false)
	socket := os.Getenv("CONNECT_HELPER_SOCKET")
	if socket == "" || os.Geteuid() == 0 {
		t.Skip("set CONNECT_HELPER_SOCKET and run as the user the helper serves")
	}
	ctx := context.Background()
	s, err := (&Client{Socket: socket}).Open(ctx, kernelApproval.Interface)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	utun, err := s.Device().Name()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Apply(kernelNetwork); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	ifc, err := net.InterfaceByName(utun)
	if err != nil {
		t.Fatal(err)
	}
	addrs, _ := ifc.Addrs()
	if !slices.ContainsFunc(addrs, func(a net.Addr) bool {
		return strings.HasPrefix(a.String(), kernelNetwork.Address.String()+"/")
	}) {
		t.Errorf("%s has %v, not %s", utun, addrs, kernelNetwork.Address)
	}
	checkPackets(t, s.Device(), kernelNetwork.Address)

	if report := os.Getenv("CONNECT_HELPER_REPORT"); report != "" {
		if err := os.WriteFile(report, []byte(utun+"\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		resume := os.Getenv("CONNECT_HELPER_CONTINUE")
		deadline := time.Now().Add(2 * time.Minute)
		for _, err := os.Stat(resume); err != nil; _, err = os.Stat(resume) {
			if time.Now().After(deadline) {
				t.Fatal("nothing created CONNECT_HELPER_CONTINUE")
			}
			time.Sleep(100 * time.Millisecond)
		}
	}
	if err := s.Clear(kernelNetwork); err != nil {
		t.Fatal(err)
	}
}

// checkPackets writes echo requests into the utun as the gateway would and
// checks which ones the host answers: one from a host in the routes, and
// none that the filter or the device must drop.
func checkPackets(t *testing.T, dev connect.Device, local netip.Addr) {
	t.Helper()
	replies := make(chan uint16, 16)
	stop := make(chan struct{})
	defer close(stop)
	go readEchoReplies(dev, replies, stop)

	send := func(src netip.Addr, id uint16, hopByHop bool) {
		pkt := echoRequest(src, local, id, hopByHop)
		buf := append(make([]byte, 16), pkt...)
		if _, err := dev.Write([][]byte{buf}, 16); err != nil {
			t.Fatalf("write echo request %d: %v", id, err)
		}
	}
	expect := func(id uint16, want bool, what string) {
		t.Helper()
		timeout := time.After(time.Second)
		for {
			select {
			case got := <-replies:
				if got == id {
					if !want {
						t.Errorf("%s: answered, want dropped", what)
					}
					return
				}
			case <-timeout:
				if want {
					t.Errorf("%s: no answer", what)
				}
				return
			}
		}
	}
	send(kernelPeer, 1, false)
	expect(1, true, "echo from a host in the routes")
	send(netip.MustParseAddr("fd7a:115c:a1e0::9"), 2, false)
	expect(2, false, "echo from inside the assigned prefix")
	send(netip.MustParseAddr("fd99::1"), 3, false)
	expect(3, false, "echo from outside the routes")
	send(kernelPeer, 4, true)
	expect(4, false, "echo behind a hop-by-hop header")
}

func readEchoReplies(dev connect.Device, out chan<- uint16, stop <-chan struct{}) {
	bufs := [][]byte{make([]byte, 2048)}
	sizes := []int{0}
	for {
		select {
		case <-stop:
			return
		default:
		}
		n, err := dev.Read(bufs, sizes, 16)
		if err != nil {
			return
		}
		if n != 1 {
			continue
		}
		p := bufs[0][16 : 16+sizes[0]]
		if len(p) >= 48 && p[0]>>4 == 6 && p[6] == 58 && p[40] == 129 {
			select {
			case out <- binary.BigEndian.Uint16(p[44:]):
			default:
			}
		}
	}
}

// echoRequest is an ICMPv6 echo request, behind a hop-by-hop options
// header if hopByHop.
func echoRequest(src, dst netip.Addr, id uint16, hopByHop bool) []byte {
	icmp := make([]byte, 16)
	icmp[0] = 128
	binary.BigEndian.PutUint16(icmp[4:], id)
	binary.BigEndian.PutUint16(icmp[6:], 1)
	copy(icmp[8:], "datumpng")
	var sum uint32
	add := func(b []byte) {
		for i := 0; i+1 < len(b); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(b[i:]))
		}
	}
	s, d := src.As16(), dst.As16()
	add(s[:])
	add(d[:])
	sum += uint32(len(icmp)) + 58
	add(icmp)
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	binary.BigEndian.PutUint16(icmp[2:], ^uint16(sum))

	var ext []byte
	next := byte(58)
	if hopByHop {
		// Next header ICMPv6, length 0, PadN of four bytes.
		ext = []byte{58, 0, 1, 4, 0, 0, 0, 0}
		next = 0
	}
	hdr := make([]byte, 40)
	hdr[0] = 0x60
	binary.BigEndian.PutUint16(hdr[4:], uint16(len(ext)+len(icmp)))
	hdr[6] = next
	hdr[7] = 64
	copy(hdr[8:], s[:])
	copy(hdr[24:], d[:])
	return slices.Concat(hdr, ext, icmp)
}

// pfAnchorRules is what pfctl shows of anchor's rules.
func pfAnchorRules(t *testing.T, anchor string) []string {
	t.Helper()
	out, err := exec.Command(pfctlPath, "-a", anchor, "-s", "rules").Output()
	if err != nil {
		t.Fatalf("pfctl -a %s -s rules: %v", anchor, err)
	}
	var rules []string
	for _, line := range strings.Split(string(out), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			rules = append(rules, line)
		}
	}
	return rules
}

// pfSnapshot is pf's state as far as the helper may change it: whether pf
// is on and which anchors com.apple has that filter anything. The helper's
// empty anchors are left out: macOS lists them until the next reboot.
func pfSnapshot(t *testing.T) string {
	t.Helper()
	info, err := exec.Command(pfctlPath, "-s", "info").Output()
	if err != nil {
		t.Fatal(err)
	}
	anchors, err := pfAnchors(execPfctl{})
	if err != nil {
		t.Fatal(err)
	}
	status, _, _ := strings.Cut(string(info), "\n")
	status, _, _ = strings.Cut(status, " for ")
	out := status + "\n"
	for _, a := range anchors {
		if strings.HasPrefix(a, pfAnchorPrefix) {
			empty, err := pfAnchorEmpty(execPfctl{}, a)
			if err != nil {
				t.Fatal(err)
			}
			if empty {
				continue
			}
		}
		out += a + "\n"
	}
	return out
}
