package helper

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"go.datum.net/connect-go"
)

// TestKernelSession runs a session against the real kernel: a real TUN
// interface, a real descriptor passed over the socket, real addresses and
// routes. It needs root and /dev/net/tun and is skipped without them.
//
// It runs the daemon's side as root too, so it does not prove that an
// unprivileged process can use the passed descriptor.
func TestKernelSession(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	if _, err := os.Stat("/dev/net/tun"); err != nil {
		t.Skip("needs /dev/net/tun")
	}
	const name = "dchelpertest0"
	approval := Approval{
		Interface:       name,
		AddressPrefixes: prefixes("fd7a:115c:a1e0::/64"),
		Routes:          prefixes("fd7a:115c:a1e1::/64"),
		MTU:             1400,
	}
	cfg := Config{Version: ConfigVersion, AllowedUID: 1000, Networks: []Approval{approval}}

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
	server := &Server{
		UID:       1000,
		Approvals: func() (Config, error) { return cfg, nil },
		Backend:   backend,
		Logger:    slog.New(slog.NewTextHandler(io.Discard, nil)),
		// The test is root, and the helper never serves root.
		peerUID: func(*net.UnixConn) (uint32, error) { return 1000, nil },
	}
	ctx, cancel := context.WithCancel(context.Background())
	served := make(chan error, 1)
	go func() { served <- server.Serve(ctx, l) }()
	defer func() {
		cancel()
		<-served
	}()

	client := &Client{Socket: socket}
	s, err := client.Open(ctx, name)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	if got, err := s.Device().Name(); err != nil || got != name {
		t.Fatalf("passed device is %q, %v", got, err)
	}
	link, err := netlink.LinkByName(name)
	if err != nil {
		t.Fatalf("interface missing after Open: %v", err)
	}
	if want := interfaceAlias(stateNamespace(dir)); link.Attrs().Alias != want {
		t.Errorf("alias %q, want the helper's mark %q", link.Attrs().Alias, want)
	}
	for _, setting := range []string{"accept_ra", "accept_redirects", "autoconf"} {
		got, err := os.ReadFile("/proc/sys/net/ipv6/conf/" + name + "/" + setting)
		if err != nil || string(got) != "0\n" {
			t.Errorf("%s = %q, %v; want 0", setting, got, err)
		}
	}

	nw := connect.Network{
		Address: netip.MustParseAddr("fd7a:115c:a1e0::1"),
		Routes:  prefixes("fd7a:115c:a1e1::/64"),
		MTU:     1300,
	}
	if err := s.Apply(nw); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if link, err = netlink.LinkByName(name); err != nil || link.Attrs().MTU != 1300 {
		t.Errorf("MTU after Apply: %v, %v", link, err)
	}
	routes, err := netlink.RouteList(link, netlink.FAMILY_V6)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range routes {
		if r.Dst != nil && r.Dst.String() == "fd7a:115c:a1e1::/64" {
			found = true
		}
		if r.Dst == nil || r.Dst.String() == "::/0" {
			t.Errorf("default route on %s: %+v", name, r)
		}
	}
	if !found {
		t.Errorf("approved route not installed: %+v", routes)
	}

	hostile := nw
	hostile.Routes = prefixes("::/0")
	if err := s.Apply(hostile); !errors.Is(err, ErrRefused) {
		t.Errorf("default route: Apply = %v, want ErrRefused", err)
	}

	// The daemon dies holding its descriptor. The interface must go anyway.
	s.conn.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		_, err := netlink.LinkByName(name)
		if errors.As(err, new(netlink.LinkNotFoundError)) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("interface still present after the connection closed: %v", err)
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := s.Device().Write([][]byte{make([]byte, 64)}, 10); err == nil {
		t.Error("the daemon's descriptor still accepts packets after the interface was deleted")
	}
}
