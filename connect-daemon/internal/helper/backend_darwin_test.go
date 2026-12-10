package helper

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"

	"go.datum.net/connect-daemon/internal/site"
)

// fakePf is pf as pfctl shows it: an enable count held by tokens, a main
// ruleset, and anchors with their rules and table. As macOS does, it keeps
// listing an anchor once a load or a flush has named it, even when the
// anchor is empty.
type fakePf struct {
	mu        sync.Mutex
	enabled   bool
	tokens    map[string]bool
	pids      map[string]string // the pid pf lists for each token
	next      int
	mainRules string
	anchors   map[string]string
	calls     []string
	// fail fails the calls whose arguments, joined by spaces, it names.
	fail map[string]error
}

func newFakePf() *fakePf {
	return &fakePf{
		tokens:    map[string]bool{},
		pids:      map[string]string{},
		next:      7000,
		mainRules: "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n",
		anchors:   map[string]string{"com.apple/200.AirDrop": "pass in quick on awdl0 all\n"},
		fail:      map[string]error{},
	}
}

func (p *fakePf) run(args []string, input string) (string, string, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	key := strings.Join(args, " ")
	p.calls = append(p.calls, key)
	if err := p.fail[key]; err != nil {
		return "", "", err
	}
	switch {
	case key == "-E":
		p.next++
		token := fmt.Sprint(13853764920121300000 + uint64(p.next))
		p.tokens[token] = true
		p.pids[token] = fmt.Sprint(40000 + p.next)
		p.enabled = true
		return "", "pf enabled\nToken : " + token + "\n", nil
	case key == "-s References":
		out := "TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n"
		for _, token := range slices.Sorted(maps.Keys(p.tokens)) {
			out += fmt.Sprintf("%-8s %-28s %-24s 0 days 00:00:01\n", p.pids[token], "pfctl", token)
		}
		return out, "", nil
	case args[0] == "-X":
		if !p.tokens[args[1]] {
			return "", "", errors.New("pfctl: DIOCSTOPREF: Invalid argument")
		}
		delete(p.tokens, args[1])
		if len(p.tokens) == 0 {
			p.enabled = false
		}
		return "", "", nil
	case key == "-s info":
		if p.enabled {
			return "Status: Enabled for 0 days 00:00:01           Debug: Urgent\n", "", nil
		}
		return "Status: Disabled for 0 days 00:00:01          Debug: Urgent\n", "", nil
	case key == "-s rules":
		return p.mainRules, "", nil
	case len(args) == 4 && args[0] == "-a" && args[2] == "-f":
		p.anchors[args[1]] = input
		return "", "", nil
	case len(args) == 4 && args[0] == "-a" && args[2] == "-F":
		rules, table := splitAnchor(p.anchors[args[1]])
		switch args[3] {
		case "rules":
			p.anchors[args[1]] = table
		case "Tables":
			p.anchors[args[1]] = rules
		default:
			return "", "", fmt.Errorf("fakePf: unexpected flush %q", key)
		}
		return "", "", nil
	case len(args) == 4 && args[0] == "-a" && args[2] == "-s" && args[1] != pfAnchorParent:
		text, ok := p.anchors[args[1]]
		if !ok {
			return "", "", errors.New("pfctl: DIOCGETRULES: Invalid argument")
		}
		rules, table := splitAnchor(text)
		switch args[3] {
		case "rules":
			return rules, "", nil
		case "Tables":
			if table != "" {
				return "routes\n", "", nil
			}
			return "", "", nil
		}
		return "", "", fmt.Errorf("fakePf: unexpected show %q", key)
	case key == "-a com.apple -s Anchors":
		var out strings.Builder
		for _, a := range slices.Sorted(maps.Keys(p.anchors)) {
			fmt.Fprintf(&out, "  %s\n", a)
		}
		return out.String(), "", nil
	}
	return "", "", fmt.Errorf("fakePf: unexpected call %q", key)
}

// splitAnchor splits an anchor's text into its rules and its table.
func splitAnchor(text string) (rules, table string) {
	for _, line := range strings.SplitAfter(text, "\n") {
		if strings.HasPrefix(line, "table ") {
			table += line
		} else {
			rules += line
		}
	}
	return rules, table
}

// anchor returns the text of an anchor and whether it filters anything:
// an anchor pf still lists with no rules and no table is a removed one.
func (p *fakePf) anchor(name string) (string, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	text := p.anchors[name]
	return text, text != ""
}

// listed reports whether pfctl lists the anchor, empty or not.
func (p *fakePf) listed(name string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	_, ok := p.anchors[name]
	return ok
}

func (p *fakePf) on() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.enabled
}

// fakeHost holds the utun interfaces that exist and what netconfig was
// asked for.
type fakeHost struct {
	mu      sync.Mutex
	ifaces  map[string]bool
	held    map[string]bool // still open in "another process" after Close
	applied map[string]connect.Network
	calls   []string
}

func newFakeHost() *fakeHost {
	return &fakeHost{ifaces: map[string]bool{}, held: map[string]bool{}, applied: map[string]connect.Network{}}
}

func (h *fakeHost) exists(name string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.ifaces[name]
}

func (h *fakeHost) setExists(name string, v bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if v {
		h.ifaces[name] = true
	} else {
		delete(h.ifaces, name)
	}
}

func (h *fakeHost) create(name string, mtu int) (connect.Device, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.ifaces[name] {
		return nil, errors.New("resource busy")
	}
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	r.Close()
	h.ifaces[name] = true
	h.calls = append(h.calls, fmt.Sprintf("create %s %d", name, mtu))
	return &fakeUtun{h: h, name: name, f: w}, nil
}

func (h *fakeHost) apply(name string, nw connect.Network, _ netconfig.RoutePolicy) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.applied[name] = nw
	h.calls = append(h.calls, "apply "+name+" "+nw.Address.String())
	return nil
}

func (h *fakeHost) clear(name string, nw connect.Network) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.applied, name)
	h.calls = append(h.calls, "clear "+name+" "+nw.Address.String())
	return nil
}

// fakeUtun is the helper's device for a fake utun. Closing it removes the
// interface unless the interface is held.
type fakeUtun struct {
	h    *fakeHost
	name string
	f    *os.File
}

func (d *fakeUtun) File() *os.File                         { return d.f }
func (d *fakeUtun) Read([][]byte, []int, int) (int, error) { return 0, errors.New("not readable") }
func (d *fakeUtun) Write(b [][]byte, _ int) (int, error)   { return len(b), nil }
func (d *fakeUtun) MTU() (int, error)                      { return 1280, nil }
func (d *fakeUtun) Name() (string, error)                  { return d.name, nil }
func (d *fakeUtun) Events() <-chan wgtun.Event             { return nil }
func (d *fakeUtun) BatchSize() int                         { return 1 }
func (d *fakeUtun) Close() error {
	d.f.Close()
	d.h.mu.Lock()
	defer d.h.mu.Unlock()
	if !d.h.held[d.name] {
		delete(d.h.ifaces, d.name)
	}
	return nil
}

const testBoot = 1765000000

func newTestDarwinBackend(t *testing.T) (*darwinBackend, *fakePf, *fakeHost) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "datum-connect-network-1000")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	pf, host := newFakePf(), newFakeHost()
	b := newDarwinBackend(dir, darwinDeps{
		pf:         pf,
		exists:     host.exists,
		create:     host.create,
		apply:      host.apply,
		clear:      host.clear,
		bootTime:   func() (int64, error) { return testBoot, nil },
		pollEvery:  10 * time.Millisecond,
		closeGrace: 50 * time.Millisecond,
	})
	return b, pf, host
}

var darwinNetwork = connect.Network{
	Prefix:  netip.MustParsePrefix("fd20:db8:4c::6:0:0/96"),
	Address: netip.MustParseAddr("fd20:db8:4c::6:0:1"),
	Routes:  []netip.Prefix{netip.MustParsePrefix("fd20:db8:4c::/48"), netip.MustParsePrefix("fd53::53/128")},
	MTU:     1280,
}

// TestDarwinBackendSession drives the backend through the calls the
// server makes for one session, as filter_server_test.go records them.
func TestDarwinBackendSession(t *testing.T) {
	b, pf, host := newTestDarwinBackend(t)
	const name = "dc0123456789"
	if err := b.Remove(name); err != nil { // the startup sweep
		t.Fatal(err)
	}
	if err := b.Nftables(attachmentRemoval(name)); err != nil {
		t.Fatal(err)
	}
	if pf.on() {
		t.Fatal("the sweep left pf enabled with nothing to filter")
	}

	// Open: the filter goes in before the interface exists.
	if err := b.Nftables(attachmentRuleset(name, nil)); err != nil {
		t.Fatal(err)
	}
	utun := b.assigned[name]
	if !utunName.MatchString(utun) || host.exists(utun) {
		t.Fatalf("assigned %q, exists %v", utun, host.exists(utun))
	}
	anchor := pfAnchor("u1000", utun)
	if rules, ok := pf.anchor(anchor); !ok || rules != pfDropRules(utun) {
		t.Fatalf("anchor %s = %q, %v; want the drop rules", anchor, rules, ok)
	}
	if !pf.on() {
		t.Fatal("pf is off with a filter loaded")
	}
	if _, err := os.Stat(filepath.Join(b.stateDir, tokenFile)); err != nil {
		t.Errorf("token not recorded: %v", err)
	}
	iface, err := b.Create(name, MinMTU)
	if err != nil {
		t.Fatal(err)
	}
	if iface.Name() != name || !host.exists(utun) {
		t.Fatalf("interface %q, utun exists %v", iface.Name(), host.exists(utun))
	}

	// Apply, then admit.
	policy := netconfig.RoutePolicy{AllowedAddressPrefixes: []netip.Prefix{darwinNetwork.Prefix}, AllowedPrefixes: darwinNetwork.Routes}
	if err := b.Apply(name, darwinNetwork, policy); err != nil {
		t.Fatal(err)
	}
	if host.applied[utun].Address != darwinNetwork.Address {
		t.Fatalf("netconfig applied %+v to %s", host.applied, utun)
	}
	admit := admissionFor(darwinNetwork)
	if err := b.Nftables(attachmentRuleset(name, &admit)); err != nil {
		t.Fatal(err)
	}
	if rules, _ := pf.anchor(anchor); rules != pfRules(utun, &admit) {
		t.Fatalf("anchor after apply = %q", rules)
	}
	// A filter for any other network is refused and changes nothing.
	other := darwinNetwork
	other.Routes = []netip.Prefix{netip.MustParsePrefix("fd20:db8:4c::/40")}
	wider := admissionFor(other)
	if err := b.Nftables(attachmentRuleset(name, &wider)); err == nil {
		t.Fatal("a filter for a network that was not applied was loaded")
	}
	if rules, _ := pf.anchor(anchor); rules != pfRules(utun, &admit) {
		t.Fatal("a refused filter changed the anchor")
	}

	// Clear and end, in the server's order.
	if err := b.Nftables(attachmentRuleset(name, nil)); err != nil {
		t.Fatal(err)
	}
	if rules, _ := pf.anchor(anchor); rules != pfDropRules(utun) {
		t.Fatalf("anchor after clear = %q", rules)
	}
	if err := b.Clear(name, darwinNetwork); err != nil {
		t.Fatal(err)
	}
	if err := iface.Close(); err != nil {
		t.Fatal(err)
	}
	if host.exists(utun) {
		t.Fatal("utun still exists after Close")
	}
	if err := b.Nftables(attachmentRemoval(name)); err != nil {
		t.Fatal(err)
	}
	if _, ok := pf.anchor(anchor); ok {
		t.Fatal("anchor still loaded after the session ended")
	}
	if pf.on() || len(pf.tokens) != 0 {
		t.Fatalf("pf on %v with tokens %v after the last session", pf.on(), pf.tokens)
	}
	if _, err := os.Stat(filepath.Join(b.stateDir, tokenFile)); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("token file after release: %v", err)
	}
	if _, ok := pf.anchor("com.apple/200.AirDrop"); !ok {
		t.Error("the backend removed an anchor that is not its own")
	}
}

func TestDarwinBackendFailsClosed(t *testing.T) {
	const name = "dc0123456789"
	for _, tc := range []struct {
		name  string
		setup func(*fakePf)
	}{
		{"no com.apple reference", func(p *fakePf) { p.mainRules = "block drop in all\n" }},
		{"pfctl -E fails", func(p *fakePf) { p.fail["-E"] = errors.New("pfctl: /dev/pf: Permission denied") }},
		{"rules refused", func(p *fakePf) {
			// Refuse every unit, wherever the hash starts.
			for u := range utunUnitSpan {
				p.fail[fmt.Sprintf("-a %s -f -", pfAnchor("u1000", fmt.Sprintf("utun%d", utunUnitBase+u)))] = errors.New("syntax error")
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, pf, host := newTestDarwinBackend(t)
			tc.setup(pf)
			if err := b.Nftables(attachmentRuleset(name, nil)); err == nil {
				t.Fatal("the filter loaded")
			}
			if len(b.assigned) != 0 {
				t.Errorf("assigned %v after a failed filter", b.assigned)
			}
			// Without a filter there is no interface.
			if _, err := b.Create(name, MinMTU); err == nil {
				t.Error("Create succeeded without a filter")
			}
			if len(host.ifaces) != 0 {
				t.Errorf("interfaces %v", host.ifaces)
			}
			if len(pf.tokens) != 0 {
				t.Errorf("pf references left: %v", pf.tokens)
			}
		})
	}
}

func TestDarwinBackendRefusesOtherRulesets(t *testing.T) {
	b, pf, _ := newTestDarwinBackend(t)
	const name = "dc0123456789"
	for _, ruleset := range []string{
		"",
		"flush ruleset\n",
		"table inet datum_connect_" + name + "\n",
		strings.Replace(attachmentRuleset(name, nil), "drop", "accept", 1),
		attachmentRuleset("dcother", nil) + "\n",
		"table inet datum_connect_../x\ndelete table inet datum_connect_../x\n",
	} {
		if err := b.Nftables(ruleset); err == nil {
			t.Errorf("Nftables(%q) succeeded", ruleset)
		}
	}
	admit := admissionFor(darwinNetwork)
	if err := b.Nftables(attachmentRuleset(name, &admit)); err == nil {
		t.Error("an admitting filter loaded before any network was applied")
	}
	siteName := "ds0123456789"
	if err := b.Nftables(site.RulesetRemoval(siteName)); err != nil {
		t.Errorf("removing a site filter that was never loaded: %v", err)
	}
	if err := b.Nftables("table inet datum_connect_" + siteName + "\n{}\n"); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("site filter: %v, want ErrUnsupported", err)
	}
	if err := b.ConfigureSite(siteName, nil, nil); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("ConfigureSite: %v", err)
	}
	if _, err := b.LoadRecord("forwarding-" + siteName + ".json"); !errors.Is(err, fs.ErrNotExist) {
		t.Errorf("LoadRecord: %v, want ErrNotExist", err)
	}
	for _, a := range pf.anchors {
		if strings.Contains(a, "datum") {
			t.Errorf("an anchor was loaded: %q", a)
		}
	}
}

// TestDarwinBackendSweep checks what a helper does with a predecessor's
// filters: it gives back the old pf reference, removes the anchors of
// interfaces that are gone, and keeps those of interfaces still open
// dropping everything until they go. Other helpers' and Apple's anchors
// stay.
func TestDarwinBackendSweep(t *testing.T) {
	b, pf, host := newTestDarwinBackend(t)
	old, err := pfEnable(pf)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.saveToken(old, pf.pids[old]); err != nil {
		t.Fatal(err)
	}
	gone := pfAnchor("u1000", "utun1500")
	open := pfAnchor("u1000", "utun1501")
	otherUser := pfAnchor("u1001", "utun1502")
	pf.anchors[gone] = "block drop in quick on utun1500 all\n"
	pf.anchors[open] = pfRules("utun1501", &testAdmission) // it was admitting
	pf.anchors[otherUser] = "block drop in quick on utun1502 all\n"
	host.setExists("utun1501", true)
	host.setExists("utun1502", true)

	if err := b.Remove("dc0123456789"); err != nil {
		t.Fatal(err)
	}
	if _, ok := pf.anchor(gone); ok {
		t.Error("the anchor of a utun that is gone still filters")
	}
	if rules, _ := pf.anchor(open); rules != pfDropRules("utun1501") {
		t.Errorf("anchor of an open utun = %q, want the drop rules", rules)
	}
	if _, ok := pf.anchor(otherUser); !ok {
		t.Error("another user's helper's anchor was removed")
	}
	if pf.tokens[old] {
		t.Error("the predecessor's pf reference was not given back")
	}
	if !pf.on() {
		t.Fatal("pf is off while an anchor must drop")
	}
	// A new session does not take the lingering unit.
	if err := b.Nftables(attachmentRuleset("dc0123456789", nil)); err != nil {
		t.Fatal(err)
	}
	if b.assigned["dc0123456789"] == "utun1501" {
		t.Error("a new session took a lingering utun")
	}
	if err := b.Nftables(attachmentRemoval("dc0123456789")); err != nil {
		t.Fatal(err)
	}

	// Once the old utun goes, so do its anchor and the reference.
	host.setExists("utun1501", false)
	waitFor(t, func() bool { _, ok := pf.anchor(open); return !ok && !pf.on() })
}

// TestDarwinBackendSweepLeavesEmptyAnchors checks that the sweep leaves
// alone the empty anchors macOS keeps listing after a flush: an interface
// of the same name now is not a session's, and must not be filtered.
func TestDarwinBackendSweepLeavesEmptyAnchors(t *testing.T) {
	b, pf, host := newTestDarwinBackend(t)
	reused := pfAnchor("u1000", "utun1600")
	gone := pfAnchor("u1000", "utun1601")
	pf.anchors[reused] = ""
	pf.anchors[gone] = ""
	host.setExists("utun1600", true)

	if err := b.Remove("dc0123456789"); err != nil {
		t.Fatal(err)
	}
	if rules, _ := pf.anchor(reused); rules != "" {
		t.Errorf("an empty anchor whose interface exists now was loaded with %q", rules)
	}
	for _, call := range pf.calls {
		if strings.Contains(call, " -F ") || strings.Contains(call, " -f ") {
			t.Errorf("the sweep changed an empty anchor: %q", call)
		}
	}
	if len(b.lingering) != 0 || pf.on() {
		t.Errorf("lingering %v, pf on %v after a sweep of empty anchors", b.lingering, pf.on())
	}

	// A session can still take a unit that has an empty anchor.
	host.setExists("utun1600", false)
	b.assigned["dc0123456789"] = "utun1601"
	if err := b.Nftables(attachmentRuleset("dc0123456789", nil)); err != nil {
		t.Fatal(err)
	}
	if rules, _ := pf.anchor(gone); rules != pfDropRules("utun1601") {
		t.Errorf("anchor of a new session on a unit with an empty anchor = %q", rules)
	}
	if err := b.Nftables(attachmentRemoval("dc0123456789")); err != nil {
		t.Fatal(err)
	}
	if _, ok := pf.anchor(gone); ok || !pf.listed(gone) {
		t.Errorf("after the session the anchor filters %v, listed %v; want empty and still listed", ok, pf.listed(gone))
	}
}

// TestDarwinBackendSweepChecksTokenHolder checks that a helper gives
// back its predecessor's pf reference only while pf lists the token with
// the pid it was taken with: a token given back before the crash can be
// handed to another program.
func TestDarwinBackendSweepChecksTokenHolder(t *testing.T) {
	for _, tc := range []struct {
		name      string
		recordPID func(pf *fakePf, token string) string
		listedPID func(pf *fakePf, token string) string
		release   bool
	}{
		{"same holder", func(pf *fakePf, tok string) string { return pf.pids[tok] }, nil, true},
		{"another holder", func(pf *fakePf, tok string) string { return pf.pids[tok] }, func(*fakePf, string) string { return "1" }, false},
		{"no pid recorded", func(*fakePf, string) string { return "" }, nil, false},
		// pf lists no holder for the token, which must not count as the
		// holder of a record that names none.
		{"no pid recorded or listed", func(*fakePf, string) string { return "" }, func(*fakePf, string) string { return "" }, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b, pf, _ := newTestDarwinBackend(t)
			token, err := pfEnable(pf)
			if err != nil {
				t.Fatal(err)
			}
			if err := b.saveToken(token, tc.recordPID(pf, token)); err != nil {
				t.Fatal(err)
			}
			if tc.listedPID != nil {
				pf.pids[token] = tc.listedPID(pf, token)
			}
			if err := b.Remove("dc0123456789"); err != nil {
				t.Fatal(err)
			}
			if released := !pf.tokens[token]; released != tc.release {
				t.Errorf("token released %v, want %v", released, tc.release)
			}
			if _, err := os.Stat(filepath.Join(b.stateDir, tokenFile)); !errors.Is(err, fs.ErrNotExist) {
				t.Errorf("the predecessor's token file stays: %v", err)
			}
		})
	}
}

// A failed listing of pf's references leaves the predecessor's record in
// place, and the next call gives the reference back.
func TestDarwinBackendSweepKeepsTokenWhenListingFails(t *testing.T) {
	b, pf, _ := newTestDarwinBackend(t)
	token, err := pfEnable(pf)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.saveToken(token, pf.pids[token]); err != nil {
		t.Fatal(err)
	}
	pf.fail["-s References"] = errors.New("pfctl: failed")
	if err := b.Remove("dc0123456789"); err == nil {
		t.Fatal("Remove succeeded although pf's references could not be listed")
	}
	if _, err := os.Stat(filepath.Join(b.stateDir, tokenFile)); err != nil {
		t.Fatalf("the predecessor's token record is gone: %v", err)
	}
	if !pf.tokens[token] {
		t.Fatal("the token was given back without a listing")
	}
	delete(pf.fail, "-s References")
	if err := b.Remove("dc0123456789"); err != nil {
		t.Fatal(err)
	}
	if pf.tokens[token] {
		t.Error("the token was not given back once pf could be listed")
	}
}

func TestDarwinBackendRecordsTokenHolder(t *testing.T) {
	b, pf, _ := newTestDarwinBackend(t)
	if err := b.Nftables(attachmentRuleset("dc0123456789", nil)); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(b.stateDir, tokenFile))
	if err != nil {
		t.Fatal(err)
	}
	var rec tokenRecord
	if err := json.Unmarshal(data, &rec); err != nil {
		t.Fatal(err)
	}
	if rec.Token != b.token || rec.PID == "" || rec.PID != pf.pids[b.token] {
		t.Errorf("token record %+v; pf lists %s with pid %s", rec, b.token, pf.pids[b.token])
	}
}

func TestDarwinBackendIgnoresTokenOfAnotherBoot(t *testing.T) {
	b, pf, _ := newTestDarwinBackend(t)
	token, _ := pfEnable(pf)
	data := fmt.Sprintf(`{"token":%q,"boot":%d}`, token, testBoot-1)
	if err := os.WriteFile(filepath.Join(b.stateDir, tokenFile), []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := b.Remove("dc0123456789"); err != nil {
		t.Fatal(err)
	}
	if !pf.tokens[token] {
		t.Error("a token from another boot was given back; it may be another program's")
	}
}

// TestDarwinInterfaceLingers is a session whose utun outlives the helper's
// descriptor, as when the daemon has not closed its own yet.
func TestDarwinInterfaceLingers(t *testing.T) {
	b, pf, host := newTestDarwinBackend(t)
	const name = "dc0123456789"
	if err := b.Nftables(attachmentRuleset(name, nil)); err != nil {
		t.Fatal(err)
	}
	iface, err := b.Create(name, MinMTU)
	if err != nil {
		t.Fatal(err)
	}
	utun := b.assigned[name]
	host.mu.Lock()
	host.held[utun] = true
	host.mu.Unlock()
	if err := iface.Close(); err == nil {
		t.Fatal("Close succeeded while the utun is still open elsewhere")
	}
	anchor := pfAnchor("u1000", utun)
	if rules, _ := pf.anchor(anchor); rules != pfDropRules(utun) {
		t.Fatalf("lingering anchor = %q, want the drop rules", rules)
	}
	// The server keeps the filter; the name is free for a new session.
	if err := b.Nftables(attachmentRuleset(name, nil)); err != nil {
		t.Fatal(err)
	}
	if next := b.assigned[name]; next == utun {
		t.Fatal("the new session took the lingering utun")
	}
	if err := b.Nftables(attachmentRemoval(name)); err != nil {
		t.Fatal(err)
	}
	if !pf.on() {
		t.Fatal("pf was released while an anchor must drop")
	}

	host.mu.Lock()
	delete(host.held, utun)
	delete(host.ifaces, utun)
	host.mu.Unlock()
	waitFor(t, func() bool { _, ok := pf.anchor(anchor); return !ok && !pf.on() })
}

func TestDarwinBackendCreateRefusesTakenUtun(t *testing.T) {
	b, _, host := newTestDarwinBackend(t)
	const name = "dc0123456789"
	if err := b.Nftables(attachmentRuleset(name, nil)); err != nil {
		t.Fatal(err)
	}
	// Another program took the unit between the filter and the interface.
	host.setExists(b.assigned[name], true)
	if _, err := b.Create(name, MinMTU); err == nil {
		t.Fatal("Create adopted an interface it did not make")
	}
}

func TestPickUtun(t *testing.T) {
	b, _, host := newTestDarwinBackend(t)
	first, err := b.pickUtun("dc0123456789")
	if err != nil {
		t.Fatal(err)
	}
	// FNV-1a of "u1000/dc0123456789" modulo 4096, plus 1000.
	if first != "utun3224" {
		t.Errorf("pickUtun = %s, want utun3224", first)
	}
	if again, _ := b.pickUtun("dc0123456789"); again != first {
		t.Errorf("pickUtun is not stable: %s then %s", first, again)
	}
	host.setExists(first, true)
	next, err := b.pickUtun("dc0123456789")
	if err != nil || next != "utun3225" {
		t.Errorf("pickUtun = %s, %v with %s taken; want the next unit, utun3225", next, err, first)
	}
	var unit int
	if _, err := fmt.Sscanf(next, "utun%d", &unit); err != nil || unit < utunUnitBase || unit >= utunUnitBase+utunUnitSpan {
		t.Errorf("unit %s is outside the range", next)
	}
}

// TestDarwinBackendWithServer runs a session through the server and the
// client with the darwin backend, on fake utun interfaces and a fake pf.
func TestDarwinBackendWithServer(t *testing.T) {
	approval := testApproval()
	var b *darwinBackend
	var pf *fakePf
	var host *fakeHost
	h := startHarnessWith(t, func(h *harness) {
		b, pf, host = newTestDarwinBackend(t)
		h.server.Backend = b
	}, approval)

	s := h.open(approval.Interface)
	if s.Name() != approval.Interface {
		t.Errorf("session name %q", s.Name())
	}
	utun := func() string {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.assigned[approval.Interface]
	}()
	anchor := pfAnchor("u1000", utun)
	if rules, _ := pf.anchor(anchor); rules != pfDropRules(utun) {
		t.Fatalf("anchor after open = %q", rules)
	}
	nw := connect.Network{
		Address: approval.AddressPrefixes[0].Addr().Next(),
		Routes:  approval.Routes,
		MTU:     approval.MTU,
	}
	if err := s.Apply(nw); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	admit := admissionFor(nw)
	if rules, _ := pf.anchor(anchor); rules != pfRules(utun, &admit) {
		t.Fatalf("anchor after apply = %q", rules)
	}
	if err := s.Clear(nw); err != nil {
		t.Fatal(err)
	}
	if rules, _ := pf.anchor(anchor); rules != pfDropRules(utun) {
		t.Fatalf("anchor after clear = %q", rules)
	}
	s.Close()
	waitFor(t, func() bool { _, ok := pf.anchor(anchor); return !ok && !host.exists(utun) && !pf.on() })
}

// TestDarwinPolicySession is a session the administrator's policy grants,
// served by the darwin backend: the server records the interface in the
// helper's state directory before it exists and removes the record when
// the session ends, and site routing stays refused.
func TestDarwinPolicySession(t *testing.T) {
	var b *darwinBackend
	var pf *fakePf
	var host *fakeHost
	h := startHarnessWith(t, func(h *harness) {
		b, pf, host = newTestDarwinBackend(t)
		h.server.Backend = b
		h.cfg = policyConfig()
	})
	record := filepath.Join(b.stateDir, policyRecordName)

	want := policyWant()
	want.DNS = nil // hostdns would change this host's resolver
	s := h.openNetwork(want)
	data, err := os.ReadFile(record)
	if err != nil || !strings.Contains(string(data), want.Interface) {
		t.Fatalf("policy record %q, %v", data, err)
	}
	if info, err := os.Stat(record); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("policy record mode %v, %v", info.Mode(), err)
	}
	if err := s.Apply(testNetwork()); err != nil {
		t.Fatalf("Apply: %v", err)
	}
	if _, err := s.OpenSite(prefixes("192.168.1.0/24"), nil); !errors.Is(err, ErrNotApproved) {
		t.Fatalf("OpenSite = %v, want ErrNotApproved", err)
	}
	b.mu.Lock()
	utun := b.assigned[want.Interface]
	b.mu.Unlock()
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	waitFor(t, func() bool {
		_, recorded := os.Stat(record)
		_, anchored := pf.anchor(pfAnchor("u1000", utun))
		return errors.Is(recorded, fs.ErrNotExist) && !anchored && !host.exists(utun)
	})

	// Only the policy's record is kept: the site router's are refused.
	if err := b.SaveRecord("forwarding-ds0123456789.json", []byte("{}")); !errors.Is(err, errors.ErrUnsupported) {
		t.Errorf("SaveRecord of a site record: %v, want ErrUnsupported", err)
	}
}

func TestCheckPlatform(t *testing.T) {
	a := testApproval()
	if err := CheckPlatform(Config{Networks: []Approval{a}}); err != nil {
		t.Errorf("CheckPlatform without a site: %v", err)
	}
	a.Site = &SiteApproval{Interface: "ds0123456789"}
	if err := CheckPlatform(Config{Networks: []Approval{a}}); err == nil || !strings.Contains(err.Error(), "Linux only") {
		t.Errorf("CheckPlatform with a site: %v", err)
	}
}

func waitFor(t *testing.T, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatal("condition not met within 5s")
		}
		time.Sleep(5 * time.Millisecond)
	}
}
