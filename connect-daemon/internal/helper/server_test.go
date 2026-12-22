//go:build linux || darwin

package helper

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
)

// A Session is the host the tunnel supervisor configures.
var _ interface {
	Apply(connect.Network) error
	Clear(connect.Network) error
} = (*Session)(nil)

// fakeBackend records what the server asks the kernel for. Each interface
// is a pipe: what the daemon writes to the passed descriptor, the test
// reads from the interface's other end.
type fakeBackend struct {
	mu       sync.Mutex
	log      []string
	ifaces   map[string]*fakeInterface
	policies []netconfig.RoutePolicy
	applyErr error
	dnsErr   error
	events   chan string

	// rulesets is every ruleset loaded, in order. nftErr fails the loads
	// whose call log entry it names.
	rulesets []string
	nftErr   map[string]error
	// sysctls are the settings below /proc/sys/net; a missing one does not
	// exist. routes maps a network to the interfaces that route it.
	sysctls map[string]string
	routes  map[netip.Prefix][]string
	records map[string][]byte
	// failOn fails the call whose log entry it names.
	failOn map[string]error
	// marked are the interfaces Leftovers reports, and markedErr its error.
	// Leftovers is not logged: every start calls it.
	marked    []string
	markedErr error
}

func (b *fakeBackend) Leftovers() ([]string, error) {
	b.mu.Lock()
	marked, err := slices.Clone(b.marked), b.markedErr
	b.mu.Unlock()
	return marked, err
}

func newFakeBackend() *fakeBackend {
	return &fakeBackend{
		ifaces:  map[string]*fakeInterface{},
		events:  make(chan string, 256),
		nftErr:  map[string]error{},
		sysctls: map[string]string{},
		routes:  map[netip.Prefix][]string{},
		records: map[string][]byte{},
		failOn:  map[string]error{},
	}
}

// fail records the call and returns the error failOn holds for it.
func (b *fakeBackend) fail(format string, args ...any) error {
	entry := fmt.Sprintf(format, args...)
	b.mu.Lock()
	err := b.failOn[entry]
	b.mu.Unlock()
	b.record("%s", entry)
	return err
}

// nftEntry names a ruleset in the call log: "nft drop T", "nft admit T"
// or "nft remove T" for table T without its datum_connect_ prefix.
func nftEntry(ruleset string) string {
	first, _, _ := strings.Cut(ruleset, "\n")
	table := strings.TrimPrefix(strings.TrimPrefix(first, "table inet "), "datum_connect_")
	switch {
	case !strings.Contains(ruleset, "{"):
		return "nft remove " + table
	case strings.Contains(ruleset, "chain admit"):
		return "nft admit " + table
	}
	return "nft drop " + table
}

func (b *fakeBackend) Nftables(ruleset string) error {
	entry := nftEntry(ruleset)
	b.mu.Lock()
	b.rulesets = append(b.rulesets, ruleset)
	err := b.nftErr[entry]
	b.mu.Unlock()
	b.record("%s", entry)
	return err
}

func (b *fakeBackend) ConfigureSite(name string, addresses, routes []netip.Prefix) error {
	return b.fail("configure %s %v %v", name, addresses, routes)
}

func (b *fakeBackend) RouteInterfaces(networks []netip.Prefix) ([]string, error) {
	b.mu.Lock()
	var names []string
	for _, n := range networks {
		for _, name := range b.routes[n] {
			if !slices.Contains(names, name) {
				names = append(names, name)
			}
		}
	}
	b.mu.Unlock()
	slices.Sort(names)
	return names, b.fail("routes %v", networks)
}

func (b *fakeBackend) ReadSysctl(path string) (string, error) {
	b.mu.Lock()
	value, ok := b.sysctls[path]
	b.mu.Unlock()
	if !ok {
		return "", fmt.Errorf("read %s: %w", path, os.ErrNotExist)
	}
	return value, nil
}

func (b *fakeBackend) WriteSysctl(path, value string) error {
	if err := b.fail("sysctl %s=%s", path, value); err != nil {
		return err
	}
	b.mu.Lock()
	b.sysctls[path] = value
	b.mu.Unlock()
	return nil
}

func (b *fakeBackend) sysctl(path string) string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sysctls[path]
}

func (b *fakeBackend) SaveRecord(name string, data []byte) error {
	if err := b.fail("save %s %s", name, data); err != nil {
		return err
	}
	b.mu.Lock()
	b.records[name] = slices.Clone(data)
	b.mu.Unlock()
	return nil
}

func (b *fakeBackend) LoadRecord(name string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.records[name]
	if !ok {
		return nil, os.ErrNotExist
	}
	return slices.Clone(data), nil
}

func (b *fakeBackend) DeleteRecord(name string) error {
	if err := b.fail("unsave %s", name); err != nil {
		return err
	}
	b.mu.Lock()
	delete(b.records, name)
	b.mu.Unlock()
	return nil
}

func (b *fakeBackend) record_(name string) ([]byte, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.records[name]
	return data, ok
}

func (b *fakeBackend) record(format string, args ...any) {
	entry := fmt.Sprintf(format, args...)
	b.mu.Lock()
	b.log = append(b.log, entry)
	b.mu.Unlock()
	b.events <- entry
}

func (b *fakeBackend) calls() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.log)
}

func (b *fakeBackend) Create(name string, mtu int) (Interface, error) {
	b.mu.Lock()
	err := b.failOn[fmt.Sprintf("create %s %d", name, mtu)]
	b.mu.Unlock()
	if err != nil {
		b.record("create %s %d", name, mtu)
		return nil, err
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	i := &fakeInterface{b: b, name: name, r: r, w: w}
	b.mu.Lock()
	b.ifaces[name] = i
	b.mu.Unlock()
	b.record("create %s %d", name, mtu)
	return i, nil
}

func (b *fakeBackend) Remove(name string) error {
	return b.fail("remove %s", name)
}

func (b *fakeBackend) Apply(name string, nw connect.Network, policy netconfig.RoutePolicy) error {
	b.mu.Lock()
	b.policies = append(b.policies, policy)
	err := b.applyErr
	b.mu.Unlock()
	b.record("apply %s %s", name, nw.Address)
	return err
}

func (b *fakeBackend) Clear(name string, nw connect.Network) error {
	b.record("clear %s %s", name, nw.Address)
	return nil
}

func (b *fakeBackend) ApplyDNS(_ context.Context, name string, dns DNS) error {
	b.mu.Lock()
	err := b.dnsErr
	b.mu.Unlock()
	b.record("dns %s %s %s", name, dns.Resolver, strings.Join(dns.Domains, ","))
	return err
}

func (b *fakeBackend) ClearDNS(_ context.Context, name string) error {
	b.record("cleardns %s", name)
	return nil
}

// applied returns the policy of each Apply so far.
func (b *fakeBackend) applied() []netconfig.RoutePolicy {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.policies)
}

func (b *fakeBackend) iface(name string) *fakeInterface {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.ifaces[name]
}

// wait blocks until the backend records want.
func (b *fakeBackend) wait(t *testing.T, want string) {
	t.Helper()
	timeout := time.After(5 * time.Second)
	for {
		select {
		case got := <-b.events:
			if got == want {
				return
			}
		case <-timeout:
			t.Fatalf("backend never recorded %q; calls: %q", want, b.calls())
		}
	}
}

type fakeInterface struct {
	b    *fakeBackend
	name string
	r, w *os.File
}

func (i *fakeInterface) Name() string   { return i.name }
func (i *fakeInterface) File() *os.File { return i.w }
func (i *fakeInterface) Close() error {
	i.w.Close()
	return i.b.fail("delete %s", i.name)
}

// fileDevice is a connect.Device over the passed descriptor.
type fileDevice struct{ f *os.File }

func (d fileDevice) File() *os.File { return d.f }
func (d fileDevice) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	n, err := d.f.Read(bufs[0][offset:])
	sizes[0] = n
	return 1, err
}
func (d fileDevice) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if _, err := d.f.Write(b[offset:]); err != nil {
			return 0, err
		}
	}
	return len(bufs), nil
}
func (d fileDevice) MTU() (int, error)          { return 1280, nil }
func (d fileDevice) Name() (string, error)      { return "fake", nil }
func (d fileDevice) Events() <-chan wgtun.Event { return nil }
func (d fileDevice) Close() error               { return d.f.Close() }
func (d fileDevice) BatchSize() int             { return 1 }

func noTrust(string, bool) error { return nil }

// harness is a server on a real unix socket with a fake backend.
type harness struct {
	t       *testing.T
	backend *fakeBackend
	server  *Server
	client  *Client
	socket  string
	stop    context.CancelFunc
	served  chan error

	mu  sync.Mutex
	cfg Config
}

const testUID = 1000

func (h *harness) setConfig(cfg Config) {
	h.mu.Lock()
	h.cfg = cfg
	h.mu.Unlock()
}

func startHarness(t *testing.T, networks ...Approval) *harness {
	t.Helper()
	return startHarnessWith(t, func(*harness) {}, networks...)
}

// startHarnessWith lets setup change the server before it starts serving.
func startHarnessWith(t *testing.T, setup func(*harness), networks ...Approval) *harness {
	t.Helper()
	// Unix socket paths are short, and t.TempDir is long on macOS.
	dir, err := os.MkdirTemp("", "h")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	h := &harness{
		t:       t,
		backend: newFakeBackend(),
		socket:  filepath.Join(dir, "s"),
		served:  make(chan error, 1),
		cfg:     testConfig(networks...),
	}
	l, err := listen(h.socket, uint32(os.Getuid()), noTrust)
	if err != nil {
		t.Fatal(err)
	}
	h.server = &Server{
		UID: testUID,
		Approvals: func() (Config, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.cfg, nil
		},
		Backend: h.backend,
		Logger:  slog.New(slog.NewTextHandler(io.Discard, nil)),
		peerUID: func(*net.UnixConn) (uint32, error) { return testUID, nil },
	}
	h.client = &Client{
		Socket:    h.socket,
		helperUID: uint32(os.Getuid()),
		anyOS:     true,
		device: func(fd, mtu int) (connect.Device, error) {
			return fileDevice{os.NewFile(uintptr(fd), "passed")}, nil
		},
	}
	setup(h)
	ctx, cancel := context.WithCancel(context.Background())
	h.stop = cancel
	go func() { h.served <- h.server.Serve(ctx, l) }()
	t.Cleanup(func() {
		cancel()
		select {
		case <-h.served:
		case <-time.After(5 * time.Second):
			t.Error("Serve did not return")
		}
		l.Close()
	})
	return h
}

func (h *harness) open(name string) *Session {
	h.t.Helper()
	s, err := h.client.Open(context.Background(), name)
	if err != nil {
		h.t.Fatalf("Open(%s): %v", name, err)
	}
	h.t.Cleanup(func() { s.Close() })
	return s
}

// raw is a connection that speaks the protocol by hand.
func (h *harness) raw() *net.UnixConn {
	h.t.Helper()
	conn, err := net.DialUnix("unix", nil, &net.UnixAddr{Name: h.socket, Net: "unix"})
	if err != nil {
		h.t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	h.t.Cleanup(func() { conn.Close() })
	return conn
}

func roundTrip(t *testing.T, conn *net.UnixConn, req any) Response {
	t.Helper()
	if err := writeFrame(conn, req); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := readFrame(conn, &resp); err != nil {
		t.Fatalf("reply to %+v: %v", req, err)
	}
	return resp
}

func wantClosed(t *testing.T, conn *net.UnixConn) {
	t.Helper()
	// Linux resets a socket closed with unread data, which is the case
	// when the helper refuses a peer before reading its request.
	if _, err := conn.Read(make([]byte, 1)); !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("connection still open: read error %v", err)
	}
}

func TestSessionLifecycle(t *testing.T) {
	h := startHarness(t, testApproval())
	h.backend.wait(t, "remove dc0123456789") // the startup sweep

	s := h.open("dc0123456789")
	if s.Name() != "dc0123456789" || s.MTU() != 1400 {
		t.Errorf("session %s MTU %d", s.Name(), s.MTU())
	}
	h.backend.wait(t, "create dc0123456789 1280")

	// The device is the interface the helper created.
	packet := []byte("a packet through the passed descriptor")
	if _, err := s.Device().Write([][]byte{packet}, 0); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(packet))
	h.backend.iface("dc0123456789").r.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.ReadFull(h.backend.iface("dc0123456789").r, got); err != nil || string(got) != string(packet) {
		t.Fatalf("interface read %q, %v", got, err)
	}

	nw := testNetwork()
	if err := s.Apply(nw); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if p := h.backend.applied()[0]; p.AllowDefaultRoute ||
		!slices.Equal(p.AllowedAddressPrefixes, testApproval().AddressPrefixes) ||
		!slices.Equal(p.AllowedPrefixes, testApproval().Routes) {
		t.Errorf("backend policy %+v", p)
	}

	status, err := h.client.Inspect(context.Background())
	if err != nil {
		t.Fatalf("Inspect: %v", err)
	}
	if status.AllowedUID != testUID || len(status.Networks) != 1 || !status.Networks[0].equal(testApproval()) {
		t.Errorf("status approvals %+v", status)
	}
	if len(status.Active) != 1 || status.Active[0].Interface != "dc0123456789" ||
		status.Active[0].Network == nil || status.Active[0].Network.Address != nw.Address {
		t.Errorf("status active %+v", status.Active)
	}

	// The helper clears what it applied, whatever the daemon names.
	if err := s.Clear(connect.Network{Address: netip.MustParseAddr("2001:db8::1")}); err != nil {
		t.Fatalf("Clear: %v", err)
	}
	if err := s.Clear(nw); err != nil {
		t.Fatalf("second Clear: %v", err)
	}
	if err := s.Apply(nw); err != nil {
		t.Fatalf("Apply again: %v", err)
	}
	if err := s.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	h.backend.wait(t, "nft remove dc0123456789")
	// The filter drops everything before the interface exists, admits the
	// network only after it is applied, drops everything again before it
	// is cleared, and goes only once the interface is gone. A second Clear
	// has nothing left to do.
	want := []string{
		"remove dc0123456789",
		"nft remove dc0123456789",
		"remove dc0123456789",
		"nft drop dc0123456789",
		"create dc0123456789 1280",
		"apply dc0123456789 fd20:db8:4c::6:0:1",
		"nft admit dc0123456789",
		"nft drop dc0123456789",
		"clear dc0123456789 fd20:db8:4c::6:0:1",
		"apply dc0123456789 fd20:db8:4c::6:0:1",
		"nft admit dc0123456789",
		"nft drop dc0123456789",
		"clear dc0123456789 fd20:db8:4c::6:0:1",
		"delete dc0123456789",
		"nft remove dc0123456789",
	}
	if got := h.backend.calls(); !slices.Equal(got, want) {
		t.Errorf("backend calls:\n got %q\nwant %q", got, want)
	}
	if err := s.Apply(nw); err == nil {
		t.Error("Apply worked on a closed session")
	}
	select {
	case <-s.Done():
	default:
		t.Error("Done is open after Close")
	}

	// The interface is free for the next session.
	h.open("dc0123456789")
}

func TestDisconnectClearsAndDeletes(t *testing.T) {
	h := startHarness(t, testApproval())
	s := h.open("dc0123456789")
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	// The daemon dies: its end of the socket closes with no goodbye.
	s.conn.Close()
	h.backend.wait(t, "clear dc0123456789 fd20:db8:4c::6:0:1")
	h.backend.wait(t, "delete dc0123456789")

	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("Done never closed")
	}
	// The helper drops the session from its active set after it deletes the
	// interface, so the set is read until it is empty rather than once.
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, err := h.client.Inspect(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		if len(status.Active) == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after disconnect: still active %+v", status.Active)
		}
		time.Sleep(5 * time.Millisecond)
	}
}

func TestDisconnectWithoutNetworkDeletes(t *testing.T) {
	h := startHarness(t, testApproval())
	conn := h.raw()
	if resp := roundTrip(t, conn, Request{Version: Version, Op: OpOpen, Interface: "dc0123456789"}); resp.Error != nil {
		t.Fatal(resp.Error)
	}
	conn.Close()
	h.backend.wait(t, "delete dc0123456789")
	if slices.Contains(h.backend.calls(), "clear dc0123456789 fd20:db8:4c::6:0:1") {
		t.Error("cleared a network that was never applied")
	}
}

func TestFailedApplyIsClearedAtTheEnd(t *testing.T) {
	h := startHarnessWith(t, func(h *harness) { h.backend.applyErr = errors.New("netlink said no") }, testApproval())
	s := h.open("dc0123456789")
	if err := s.Apply(testNetwork()); !errors.Is(err, ErrFailed) {
		t.Fatalf("Apply = %v, want ErrFailed", err)
	}
	s.Close()
	h.backend.wait(t, "clear dc0123456789 fd20:db8:4c::6:0:1")
	h.backend.wait(t, "delete dc0123456789")
}

func TestServerStopEndsSessions(t *testing.T) {
	h := startHarness(t, testApproval())
	s := h.open("dc0123456789")
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	h.stop()
	if err := <-h.served; err != nil {
		t.Fatalf("Serve = %v", err)
	}
	h.served <- nil
	calls := h.backend.calls()
	if n := len(calls); n < 3 || calls[n-3] != "clear dc0123456789 fd20:db8:4c::6:0:1" ||
		calls[n-2] != "delete dc0123456789" || calls[n-1] != "nft remove dc0123456789" {
		t.Errorf("Serve returned before cleanup: %q", calls)
	}
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the session did not see the helper stop")
	}
	if err := s.Apply(testNetwork()); err == nil {
		t.Error("Apply worked after the helper stopped")
	}
}

func TestPeerCredentialRefusal(t *testing.T) {
	t.Run("another user", func(t *testing.T) {
		refused(t, startHarnessWith(t, func(h *harness) {
			h.server.peerUID = func(*net.UnixConn) (uint32, error) { return testUID + 1, nil }
		}, testApproval()))
	})
	t.Run("root is not the approved user", func(t *testing.T) {
		refused(t, startHarnessWith(t, func(h *harness) {
			h.server.peerUID = func(*net.UnixConn) (uint32, error) { return 0, nil }
		}, testApproval()))
	})
	t.Run("credentials unreadable", func(t *testing.T) {
		refused(t, startHarnessWith(t, func(h *harness) {
			h.server.peerUID = func(*net.UnixConn) (uint32, error) { return testUID, errors.New("no credentials") }
		}, testApproval()))
	})
	t.Run("kernel credentials", func(t *testing.T) {
		// No hook: the server reads this process's real credentials from
		// the socket, and they are not the approved user's.
		refused(t, startHarnessWith(t, func(h *harness) {
			h.server.peerUID = nil
			h.server.UID = uint32(os.Getuid()) + 1
			h.cfg.AllowedUID = h.server.UID
		}, testApproval()))
	})
	t.Run("kernel credentials of the approved user", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("the helper never serves root")
		}
		h := startHarnessWith(t, func(h *harness) {
			h.server.peerUID = nil
			h.server.UID = uint32(os.Getuid())
			h.cfg.AllowedUID = h.server.UID
		}, testApproval())
		h.open("dc0123456789")
	})
}

// refused checks that the server gives a connection nothing: no session, no
// status, not even an error message.
func refused(t *testing.T, h *harness) {
	t.Helper()
	if s, err := h.client.Open(context.Background(), "dc0123456789"); err == nil {
		s.Close()
		t.Fatal("Open succeeded")
	}
	if _, err := h.client.Inspect(context.Background()); err == nil {
		t.Fatal("Inspect succeeded")
	}
	conn := h.raw()
	writeFrame(conn, Request{Version: Version, Op: OpInspect})
	wantClosed(t, conn)
	for _, call := range h.backend.calls() {
		if call != "remove dc0123456789" && call != "nft remove dc0123456789" {
			t.Errorf("backend was asked to %q", call)
		}
	}
}

func TestClientRefusesAHelperThatIsNotRoot(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root")
	}
	h := startHarness(t, testApproval())
	client := &Client{Socket: h.socket} // as the daemon builds it
	if s, err := client.Open(context.Background(), "dc0123456789"); err == nil {
		s.Close()
		t.Fatal("opened a session with a helper that does not run as root")
	}
	if _, err := client.Inspect(context.Background()); err == nil {
		t.Fatal("inspected a helper that does not run as root")
	}
}

func TestOpenRefusals(t *testing.T) {
	other := testApproval()
	other.Interface = "dcother"
	h := startHarness(t, testApproval(), other)
	ctx := context.Background()

	for _, name := range []string{"eth0", "lo", "dc0123456788", "dc0123456789 ", "DC0123456789", "dc/../eth0", "all", string(make([]byte, 4096))} {
		if s, err := h.client.Open(ctx, name); !errors.Is(err, ErrNotApproved) {
			if err == nil {
				s.Close()
			}
			t.Errorf("Open(%q) = %v, want ErrNotApproved", clip(name), err)
		}
	}
	if s, err := h.client.Open(ctx, ""); !errors.Is(err, ErrInvalid) {
		if err == nil {
			s.Close()
		}
		t.Errorf("Open(\"\") = %v, want ErrInvalid", err)
	}

	h.open("dc0123456789")
	if s, err := h.client.Open(ctx, "dc0123456789"); !errors.Is(err, ErrBusy) {
		if err == nil {
			s.Close()
		}
		t.Errorf("second Open = %v, want ErrBusy", err)
	}

	// One connection holds one session.
	conn := h.raw()
	if resp := roundTrip(t, conn, Request{Version: Version, Op: OpOpen, Interface: "dcother"}); resp.Error != nil {
		t.Fatal(resp.Error)
	}
	if resp := roundTrip(t, conn, Request{Version: Version, Op: OpOpen, Interface: "dcother"}); resp.Error == nil || resp.Error.Code != CodeInvalid {
		t.Errorf("second open on one connection: %+v", resp)
	}

	creates := 0
	for _, call := range h.backend.calls() {
		if len(call) > 6 && call[:6] == "create" {
			creates++
		}
	}
	if creates != 2 {
		t.Errorf("%d interfaces created, want 2: %q", creates, h.backend.calls())
	}
}

func TestApplyRefusals(t *testing.T) {
	h := startHarness(t, testApproval())
	s := h.open("dc0123456789")
	hostile := map[string]func(*connect.Network){
		"default route":                func(n *connect.Network) { n.Routes = prefixes("::/0") },
		"route outside the approval":   func(n *connect.Network) { n.Routes = prefixes("fd99::/48") },
		"route wider than approval":    func(n *connect.Network) { n.Routes = prefixes("fd20:db8::/32") },
		"address outside the prefix":   func(n *connect.Network) { n.Address = netip.MustParseAddr("fd20:db8:4c::7:0:1") },
		"prefix outside the approval":  func(n *connect.Network) { n.Prefix = netip.MustParsePrefix("fd20:db8:4c::/64") },
		"MTU above the approval":       func(n *connect.Network) { n.MTU = 1500 },
		"MTU below the IPv6 minimum":   func(n *connect.Network) { n.MTU = 576 },
		"more routes than the maximum": func(n *connect.Network) { n.Routes = slices.Repeat(prefixes("fd20:db8:4c::/48"), MaxRoutes+1) },
	}
	for name, change := range hostile {
		nw := testNetwork()
		change(&nw)
		if err := s.Apply(nw); !errors.Is(err, ErrRefused) {
			t.Errorf("%s: Apply = %v, want ErrRefused", name, err)
		}
	}
	for _, call := range h.backend.calls() {
		if len(call) > 5 && call[:5] == "apply" {
			t.Errorf("a refused network reached the backend: %q", call)
		}
	}
	// A refusal does not end the session.
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatalf("Apply after refusals: %v", err)
	}
}

func TestApplyAndClearNeedASession(t *testing.T) {
	h := startHarness(t, testApproval())
	conn := h.raw()
	for _, req := range []Request{
		{Version: Version, Op: OpApply, Network: wireNetwork(testNetwork())},
		{Version: Version, Op: OpClear},
	} {
		if resp := roundTrip(t, conn, req); resp.Error == nil || resp.Error.Code != CodeInvalid {
			t.Errorf("%s with no session: %+v", req.Op, resp)
		}
	}
	if calls := h.backend.calls(); len(calls) != 2 {
		t.Errorf("backend calls %q", calls)
	}
}

func TestApprovalChangeStopsApply(t *testing.T) {
	h := startHarness(t, testApproval())
	s := h.open("dc0123456789")
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}

	narrowed := testApproval()
	narrowed.Routes = prefixes("fd53::53/128")
	h.setConfig(testConfig(narrowed))
	if err := s.Apply(testNetwork()); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Apply after the approval narrowed = %v, want ErrNotApproved", err)
	}

	h.setConfig(testConfig())
	if err := s.Apply(testNetwork()); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Apply after the approval was revoked = %v, want ErrNotApproved", err)
	}

	// A file written for someone else approves nothing.
	h.setConfig(Config{Version: 1, AllowedUID: testUID + 1, Networks: []Approval{testApproval()}})
	if err := s.Apply(testNetwork()); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("Apply under another user's approvals = %v, want ErrNotApproved", err)
	}
	if s2, err := h.client.Open(context.Background(), "dc0123456789"); !errors.Is(err, ErrNotApproved) {
		if err == nil {
			s2.Close()
		}
		t.Fatalf("Open under another user's approvals = %v, want ErrNotApproved", err)
	}
	if n := len(h.backend.applied()); n != 1 {
		t.Errorf("backend applied %d times, want 1", n)
	}
}

func TestSessionsMayNotOverlap(t *testing.T) {
	a := testApproval()
	b := testApproval()
	b.Interface = "dcb"
	b.AddressPrefixes = prefixes("fd30::/64")
	h := startHarness(t, a, b)
	sa, sb := h.open(a.Interface), h.open(b.Interface)
	if err := sa.Apply(testNetwork()); err != nil {
		t.Fatal(err)
	}
	nw := connect.Network{Address: netip.MustParseAddr("fd30::1"), Routes: prefixes("fd20:db8:4c:1::/64")}
	if err := sb.Apply(nw); !errors.Is(err, ErrBusy) {
		t.Fatalf("overlapping Apply = %v, want ErrBusy", err)
	}
	if err := sa.Clear(connect.Network{}); err != nil {
		t.Fatal(err)
	}
	if err := sb.Apply(nw); err != nil {
		t.Fatalf("Apply once the other session cleared: %v", err)
	}
}

func TestMalformedRequestEndsTheSession(t *testing.T) {
	bad := map[string][]byte{
		"not JSON":         frame("delete everything"),
		"unknown field":    frame(`{"version":3,"op":"clear","approve":{"interface_name":"eth0"}}`),
		"unknown op":       frame(`{"version":3,"op":"approve"}`),
		"wrong version":    frame(`{"version":1,"op":"clear"}`),
		"oversized":        {0x7f, 0xff, 0xff, 0xff},
		"apply and an fd":  frame(`{"version":3,"op":"apply","interface":"eth0","network":{"address":"fd20:db8:4c::6:0:1"}}`),
		"two JSON values":  frame(`{"version":3,"op":"clear"}{"version":3,"op":"clear"}`),
		"route as garbage": frame(`{"version":3,"op":"apply","network":{"address":"fd20:db8:4c::6:0:1","routes":["::/0;rm"]}}`),
	}
	for name, in := range bad {
		t.Run(name, func(t *testing.T) {
			h := startHarness(t, testApproval())
			conn := h.raw()
			if resp := roundTrip(t, conn, Request{Version: Version, Op: OpOpen, Interface: "dc0123456789"}); resp.Error != nil {
				t.Fatal(resp.Error)
			}
			if _, err := conn.Write(in); err != nil {
				t.Fatal(err)
			}
			var resp Response
			if err := readFrame(conn, &resp); err != nil || resp.Error == nil {
				t.Fatalf("reply %+v, %v; want an error reply", resp, err)
			}
			wantClosed(t, conn)
			h.backend.wait(t, "delete dc0123456789")
			for _, call := range h.backend.calls() {
				if len(call) > 5 && call[:5] == "apply" {
					t.Errorf("backend was asked to %q", call)
				}
			}
		})
	}
}

func TestDescriptorsFromTheDaemonAreDropped(t *testing.T) {
	h := startHarness(t, testApproval())
	conn := h.raw()
	f, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	// The server reads without room for ancillary data, so a descriptor the
	// daemon sends is never installed in the helper.
	if err := writeFrameFD(conn, Request{Version: Version, Op: OpInspect}, f); err != nil {
		t.Fatal(err)
	}
	var resp Response
	if err := readFrame(conn, &resp); err != nil || resp.Status == nil {
		t.Fatalf("reply %+v, %v", resp, err)
	}
}

func TestServeRefusesABadSetup(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer l.Close()
	good := func() (Config, error) { return testConfig(testApproval()), nil }
	for name, s := range map[string]*Server{
		"root as the user":      {UID: 0, Approvals: good, Backend: newFakeBackend()},
		"no backend":            {UID: testUID, Approvals: good},
		"no approvals":          {UID: testUID, Backend: newFakeBackend()},
		"approvals for another": {UID: testUID + 1, Approvals: good, Backend: newFakeBackend()},
		"approvals unreadable":  {UID: testUID, Approvals: func() (Config, error) { return Config{}, errors.New("EACCES") }, Backend: newFakeBackend()},
		"approvals invalid":     {UID: testUID, Approvals: func() (Config, error) { return Config{AllowedUID: testUID}, nil }, Backend: newFakeBackend()},
	} {
		if err := s.Serve(context.Background(), l); err == nil {
			t.Errorf("%s: Serve started", name)
		}
	}
}

func TestListen(t *testing.T) {
	dir, err := os.MkdirTemp("", "h")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "s")
	uid := uint32(os.Getuid())

	l, err := listen(path, uid, noTrust)
	if err != nil {
		t.Fatal(err)
	}
	info, err := os.Lstat(path)
	if err != nil || info.Mode()&os.ModeSocket == 0 || info.Mode().Perm() != 0o600 {
		t.Fatalf("socket mode %v, %v", info.Mode(), err)
	}
	if _, err := listen(path, uid, noTrust); err == nil {
		t.Fatal("a second helper took the socket")
	}
	l.Close()

	// A socket left by a helper that died is replaced.
	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	stale.SetUnlinkOnClose(false)
	stale.Close()
	l, err = listen(path, uid, noTrust)
	if err != nil {
		t.Fatalf("listen over a stale socket: %v", err)
	}
	l.Close()

	// Anything else at the path is left alone.
	if err := os.WriteFile(path, []byte("precious"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listen(path, uid, noTrust); err == nil {
		t.Fatal("replaced a regular file with the socket")
	}
	if data, _ := os.ReadFile(path); string(data) != "precious" {
		t.Fatal("the file at the socket path was changed")
	}

	if os.Getuid() != 0 {
		if _, err := Listen(filepath.Join(dir, "t"), uid); err == nil {
			t.Fatal("listened in a directory root does not own")
		}
	}
}

func TestStore(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "networks.json")
	me := uint32(os.Getuid())
	cfg := testConfig(testApproval())

	if _, err := load(path, me, noTrust); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("load of a missing file = %v, want not exist", err)
	}
	if err := save(path, cfg, noTrust); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("saved file mode %v, %v", info.Mode(), err)
	}
	got, err := load(path, me, noTrust)
	if err != nil || len(got.Networks) != 1 || !got.Networks[0].equal(testApproval()) {
		t.Fatalf("load = %+v, %v", got, err)
	}

	bad := testConfig(testApproval())
	bad.Networks[0].Routes = prefixes("::/0")
	if err := save(path, bad, noTrust); err == nil {
		t.Fatal("saved a default route")
	}

	t.Run("owned by someone else", func(t *testing.T) {
		if _, err := load(path, me+1, noTrust); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("load = %v, want permission error", err)
		}
	})
	t.Run("readable by others", func(t *testing.T) {
		for _, mode := range []os.FileMode{0o640, 0o604, 0o620, 0o602, 0o666} {
			os.Chmod(path, mode)
			if _, err := load(path, me, noTrust); !errors.Is(err, os.ErrPermission) {
				t.Errorf("mode %o: load = %v, want permission error", mode, err)
			}
		}
		os.Chmod(path, 0o600)
	})
	t.Run("symlink", func(t *testing.T) {
		link := filepath.Join(dir, "link.json")
		if err := os.Symlink(path, link); err != nil {
			t.Fatal(err)
		}
		if _, err := load(link, me, noTrust); err == nil {
			t.Fatal("followed a symlink to the approval file")
		}
	})
	t.Run("directory", func(t *testing.T) {
		if _, err := load(dir, me, noTrust); err == nil {
			t.Fatal("loaded a directory")
		}
	})
	t.Run("oversized", func(t *testing.T) {
		big := filepath.Join(dir, "big.json")
		if err := os.WriteFile(big, make([]byte, MaxConfigSize+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := load(big, me, noTrust); err == nil {
			t.Fatal("loaded an oversized file")
		}
	})
	t.Run("invalid contents", func(t *testing.T) {
		raw := filepath.Join(dir, "raw.json")
		os.WriteFile(raw, []byte(`{"version":1,"allowed_uid":0,"networks":[]}`), 0o600)
		if _, err := load(raw, me, noTrust); err == nil {
			t.Fatal("loaded approvals for root")
		}
	})
	t.Run("untrusted path", func(t *testing.T) {
		if os.Getuid() == 0 {
			t.Skip("running as root")
		}
		// The real checks: this directory is the test user's, not root's.
		if _, err := Load(path); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Load = %v, want permission error", err)
		}
		if err := Save(path, cfg); !errors.Is(err, os.ErrPermission) {
			t.Fatalf("Save = %v, want permission error", err)
		}
	})
}

func TestTrustedPath(t *testing.T) {
	for _, path := range []string{"", "relative/networks.json", "/var/lib/../../etc/passwd", "/var//lib", "/var/lib/"} {
		if err := trustedPath(path, false); err == nil {
			t.Errorf("trustedPath(%q) passed", path)
		}
	}
	if err := trustedPath("/", true); err != nil {
		t.Errorf("trustedPath(/) = %v", err)
	}
	if os.Getuid() == 0 {
		return
	}
	dir := t.TempDir()
	if err := trustedPath(dir, true); !errors.Is(err, os.ErrPermission) {
		t.Errorf("a directory the test user owns passed: %v", err)
	}
}
