package helper

import (
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"

	"go.datum.net/connect-go"
)

var testAdmission = admission{
	address: netip.MustParseAddr("fd20:db8:4c::6:0:1"),
	own:     netip.MustParsePrefix("fd20:db8:4c::6:0:0/96"),
	routes: []netip.Prefix{
		netip.MustParsePrefix("fd20:db8:4c::/48"),
		netip.MustParsePrefix("fd20:db8:4c:1::/64"), // inside the /48
		netip.MustParsePrefix("fd53::53/128"),
	},
}

func TestPfDropRules(t *testing.T) {
	want := "block drop in quick on utun1234 all\n"
	if got := pfRules("utun1234", nil); got != want {
		t.Errorf("drop rules = %q, want %q", got, want)
	}
	noRoutes := testAdmission
	noRoutes.routes = nil
	if got := pfRules("utun1234", &noRoutes); got != want {
		t.Errorf("rules without routes = %q, want %q", got, want)
	}
}

func TestPfAdmitRules(t *testing.T) {
	got := pfRules("utun1234", &testAdmission)
	lines := strings.Split(strings.TrimSuffix(got, "\n"), "\n")
	if want := "table <routes> const { fd20:db8:4c::/48, fd53::53/128 }"; lines[0] != want {
		t.Errorf("table = %q, want %q", lines[0], want)
	}
	protocols := complement([]int{1, 6, 17, 58}, true)
	types := complement([]int{1, 2, 3, 4, 128, 129, 255}, false)
	want := []string{
		"block drop in quick on utun1234 inet all",
		"block drop in quick on utun1234 inet6 proto icmp6 all fragment",
		"block drop in quick on utun1234 inet6 from any to ! fd20:db8:4c::6:0:1",
		"block drop in quick on utun1234 inet6 from fd20:db8:4c::6:0:0/96 to any",
		"block drop in quick on utun1234 inet6 proto { 6 17 } from ! <routes> to any",
		"block drop in quick on utun1234 inet6 proto icmp6 from ! <routes> to any icmp6-type { 128 129 }",
		"block drop in quick on utun1234 inet6 proto { " + strings.Join(protocols, " ") + " }",
		"block drop in quick on utun1234 proto 1 all",
		"block drop in quick on utun1234 inet6 proto icmp6 icmp6-type { " + strings.Join(types, " ") + " }",
	}
	if !slices.Equal(lines[1:], want) {
		t.Errorf("rules =\n%s\nwant\n%s", strings.Join(lines[1:], "\n"), strings.Join(want, "\n"))
	}
	if strings.Contains(got, "pass") {
		t.Error("the anchor has a pass rule; it must only block")
	}
	// pfctl refuses "inet6 proto icmp": protocol 1 is in a rule of its own.
	if len(protocols) != 251 || slices.Contains(protocols, "0") || slices.Contains(protocols, "1") || slices.Contains(protocols, "6") ||
		slices.Contains(protocols, "17") || slices.Contains(protocols, "58") || !slices.Contains(protocols, "255") {
		t.Errorf("blocked protocols = %v", protocols)
	}
	// pf reads "icmp6-type 255" as every ICMPv6 type; see pfICMPv6TypeAny.
	if len(types) != 249 || !slices.Contains(types, "0") || !slices.Contains(types, "134") || slices.Contains(types, "128") ||
		slices.Contains(types, "255") {
		t.Errorf("blocked ICMPv6 types = %v", types)
	}
}

// pfPacket is what an anchor's rules can see of a packet.
type pfPacket struct {
	iface    string
	ipv6     bool
	src, dst netip.Addr
	proto    int
	icmpType int
	fragment bool
}

var (
	tableRE = regexp.MustCompile(`^table <routes> const \{ (.*) \}$`)
	ruleRE  = regexp.MustCompile(`^block drop in quick on (utun[0-9]+) (.*)$`)
)

// pfBlocks evaluates rules the way pf does for the subset pfRules
// writes: every rule is a quick block, so a packet is blocked when any
// rule matches. A rule of any other form fails the test, so a new rule
// cannot slip past the comparison below.
func pfBlocks(t *testing.T, rules string, p pfPacket) bool {
	t.Helper()
	var table []netip.Prefix
	set := func(list string) []int {
		var out []int
		for _, s := range strings.Fields(list) {
			v, err := strconv.Atoi(s)
			if err != nil {
				t.Fatalf("list item %q", s)
			}
			out = append(out, v)
		}
		return out
	}
	routed := func(a netip.Addr) bool {
		return slices.ContainsFunc(table, func(r netip.Prefix) bool { return r.Contains(a) })
	}
	blocked := false
	for _, line := range strings.Split(strings.TrimSuffix(rules, "\n"), "\n") {
		if m := tableRE.FindStringSubmatch(line); m != nil {
			for _, s := range strings.Split(m[1], ", ") {
				table = append(table, netip.MustParsePrefix(s))
			}
			continue
		}
		m := ruleRE.FindStringSubmatch(line)
		if m == nil {
			t.Fatalf("unexpected rule %q", line)
		}
		if m[1] != p.iface {
			continue
		}
		body := m[2]
		var match bool
		switch {
		case body == "all":
			match = true
		case body == "inet all":
			match = !p.ipv6
		case body == "inet6 proto icmp6 all fragment":
			match = p.ipv6 && p.fragment && p.proto == 58
		case strings.HasPrefix(body, "inet6 from any to ! "):
			match = p.ipv6 && p.dst != netip.MustParseAddr(strings.TrimPrefix(body, "inet6 from any to ! "))
		case strings.HasPrefix(body, "inet6 proto { ") && strings.HasSuffix(body, " } from ! <routes> to any"):
			list := strings.TrimSuffix(strings.TrimPrefix(body, "inet6 proto { "), " } from ! <routes> to any")
			match = p.ipv6 && !routed(p.src) && slices.Contains(set(list), p.proto)
		case strings.HasPrefix(body, "inet6 proto icmp6 from ! <routes> to any icmp6-type { "):
			list := strings.TrimSuffix(strings.TrimPrefix(body, "inet6 proto icmp6 from ! <routes> to any icmp6-type { "), " }")
			if slices.Contains(set(list), pfICMPv6TypeAny) {
				t.Fatalf("rule %q: pf reads icmp6-type %d as every ICMPv6 type", line, pfICMPv6TypeAny)
			}
			// pf skips rules with an ICMP type for fragments.
			match = p.ipv6 && !p.fragment && !routed(p.src) && p.proto == 58 && slices.Contains(set(list), p.icmpType)
		case strings.HasPrefix(body, "inet6 from ") && strings.HasSuffix(body, " to any"):
			own := netip.MustParsePrefix(strings.TrimSuffix(strings.TrimPrefix(body, "inet6 from "), " to any"))
			match = p.ipv6 && own.Contains(p.src)
		case strings.HasPrefix(body, "inet6 proto icmp6 icmp6-type { "):
			list := strings.TrimSuffix(strings.TrimPrefix(body, "inet6 proto icmp6 icmp6-type { "), " }")
			if slices.Contains(set(list), pfICMPv6TypeAny) {
				t.Fatalf("rule %q: pf reads icmp6-type %d as every ICMPv6 type", line, pfICMPv6TypeAny)
			}
			// pf skips rules with an ICMP type for fragments.
			match = p.ipv6 && !p.fragment && p.proto == 58 && slices.Contains(set(list), p.icmpType)
		case strings.HasPrefix(body, "inet6 proto { "):
			list := strings.TrimSuffix(strings.TrimPrefix(body, "inet6 proto { "), " }")
			match = p.ipv6 && slices.Contains(set(list), p.proto)
		case strings.HasPrefix(body, "proto ") && strings.HasSuffix(body, " all"):
			// No address family: pf matches IPv4 and IPv6 on the protocol.
			proto, err := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(body, "proto "), " all"))
			if err != nil {
				t.Fatalf("unexpected rule body %q", body)
			}
			match = p.proto == proto
		default:
			t.Fatalf("unexpected rule body %q", body)
		}
		blocked = blocked || match
	}
	return blocked
}

// admitted is the Linux filter's policy, from filter.go, for a packet
// without extension headers other than a fragment header. The proto of a
// fragment is the one its fragment header names.
func admitted(a admission, p pfPacket) bool {
	if !p.ipv6 || p.dst != a.address || a.own.Contains(p.src) {
		return false
	}
	if p.proto == 58 && !p.fragment && slices.Contains(admittedICMPv6ErrorTypes, p.icmpType) {
		return true
	}
	if !slices.ContainsFunc(a.routes, func(r netip.Prefix) bool { return r.Contains(p.src) }) {
		return false
	}
	switch p.proto {
	case 6, 17:
		return true
	case 58:
		return !p.fragment && slices.Contains(admittedICMPv6EchoTypes, p.icmpType)
	}
	return false
}

// pfAdmitted is what the anchor should admit: what the Linux filter
// admits, and also ICMPv6 type 255 where it admits an error message, from
// any source, since pf cannot match that type. The daemon's device drops
// it instead (see TestDirectTransportOnly).
func pfAdmitted(a admission, p pfPacket) bool {
	if p.proto == 58 && p.icmpType == pfICMPv6TypeAny {
		p.icmpType = 1
	}
	return admitted(a, p)
}

// TestPfRulesMatchTheLinuxFilter checks, packet by packet, that the
// anchor's rules drop exactly what the Linux filter drops, but for the
// one ICMPv6 type pf cannot match, and nothing on another interface.
func TestPfRulesMatchTheLinuxFilter(t *testing.T) {
	rules := pfRules("utun1234", &testAdmission)
	drop := pfRules("utun1234", nil)
	addrs := []netip.Addr{
		netip.MustParseAddr("fd20:db8:4c::6:0:1"), // the assigned address
		netip.MustParseAddr("fd20:db8:4c::6:0:2"), // another in the assigned prefix
		netip.MustParseAddr("fd20:db8:4c::9"),     // inside the /48 route
		netip.MustParseAddr("fd20:db8:4c:1::9"),   // inside the nested /64
		netip.MustParseAddr("fd53::53"),           // the /128 route
		netip.MustParseAddr("fd53::54"),           // next to it
		netip.MustParseAddr("fd99::1"),            // outside every route
		netip.MustParseAddr("::1"),                // loopback
		netip.MustParseAddr("fe80::1"),            // link-local
		netip.MustParseAddr("::ffff:192.168.1.1"), // IPv4-mapped
	}
	protos := []int{6, 17, 58, 1, 2, 41, 43, 44, 47, 50, 51, 59, 60, 103, 132, 135, 136, 253, 255}
	types := []int{0, 1, 2, 3, 4, 100, 127, 128, 129, 130, 133, 134, 135, 136, 137, 143, 255}
	checked, admittedCount := 0, 0
	for _, iface := range []string{"utun1234", "utun99"} {
		for _, ipv6 := range []bool{true, false} {
			for _, src := range addrs {
				for _, dst := range addrs {
					for _, proto := range protos {
						for _, fragment := range []bool{false, true} {
							icmpTypes := []int{0}
							if proto == 58 {
								icmpTypes = types
							}
							for _, typ := range icmpTypes {
								p := pfPacket{iface, ipv6, src, dst, proto, typ, fragment}
								want := iface == "utun1234" && !pfAdmitted(testAdmission, p)
								if got := pfBlocks(t, rules, p); got != want {
									t.Fatalf("%+v: blocked = %v, want %v", p, got, want)
								}
								if got := pfBlocks(t, drop, p); got != (iface == "utun1234") {
									t.Fatalf("%+v under the drop rules: blocked = %v", p, got)
								}
								checked++
								if !want && iface == "utun1234" {
									admittedCount++
								}
							}
						}
					}
				}
			}
		}
	}
	if admittedCount == 0 {
		t.Fatalf("none of %d packets was admitted; the test checks nothing", checked)
	}
}

func TestPfAnchorNames(t *testing.T) {
	if got := pfAnchor("u501", "utun1234"); got != "com.apple/000.datum-connect.u501.utun1234" {
		t.Errorf("pfAnchor = %q", got)
	}
	for anchor, want := range map[string]string{
		"com.apple/000.datum-connect.u501.utun1234": "utun1234",
		"com.apple/000.datum-connect.u502.utun1234": "",
		"com.apple/000.datum-connect.u501.en0":      "",
		"com.apple/000.datum-connect.u501.utun1x":   "",
		"com.apple/250.ApplicationFirewall":         "",
		"000.datum-connect.u501.utun1234":           "",
	} {
		got, ok := pfAnchorUtun("u501", anchor)
		if got != want || ok != (want != "") {
			t.Errorf("pfAnchorUtun(%q) = %q, %v; want %q", anchor, got, ok, want)
		}
	}
	if got := stateNamespace("/private/var/db/datum-connect-network-501"); got != "u501" {
		t.Errorf("namespace of the default directory = %q", got)
	}
	a, b := stateNamespace("/tmp/a"), stateNamespace("/tmp/b")
	if a == b || !pfNamespaceRE.MatchString(a) || !strings.HasPrefix(a, "s") {
		t.Errorf("namespaces of other directories = %q, %q", a, b)
	}
}

// scriptedPfctl answers pfctl calls from a table and records them.
type scriptedPfctl struct {
	answers map[string][3]string // args joined by spaces: stdout, stderr, error text
	calls   []string
	inputs  []string
}

func (p *scriptedPfctl) run(args []string, input string) (string, string, error) {
	key := strings.Join(args, " ")
	p.calls = append(p.calls, key)
	p.inputs = append(p.inputs, input)
	a := p.answers[key]
	var err error
	if a[2] != "" {
		err = errors.New(a[2])
	}
	return a[0], a[1], err
}

func TestPfEnable(t *testing.T) {
	p := &scriptedPfctl{answers: map[string][3]string{
		"-E": {"", "No ALTQ support in kernel\nALTQ related functions disabled\npf enabled\nToken : 13853764920121315795\n", ""},
	}}
	token, err := pfEnable(p)
	if err != nil || token != "13853764920121315795" {
		t.Fatalf("pfEnable = %q, %v", token, err)
	}
	p.answers["-E"] = [3]string{"", "pf enabled\n", ""}
	if _, err := pfEnable(p); err == nil {
		t.Error("pfEnable accepted output without a token")
	}
	if err := pfRelease(p, "1; rm -rf /"); err == nil {
		t.Error("pfRelease accepted a token that is not a number")
	}
	if err := pfRelease(p, "42"); err != nil || p.calls[len(p.calls)-1] != "-X 42" {
		t.Errorf("pfRelease = %v, calls %v", err, p.calls)
	}
}

func TestPfTokenHolders(t *testing.T) {
	p := &scriptedPfctl{answers: map[string][3]string{
		"-s References": {"TOKENS:\nPID      Process Name                 TOKEN                    TIMESTAMP\n" +
			"21432    pfd                          10258396161828675683     3 days 01:10:21\n" +
			"512      pfctl                        768814972789992798       0 days 00:00:03\n" +
			"77       My Firewall Agent            17914147376355741917     0 days 00:01:00\n", "No ALTQ support in kernel\n", ""},
	}}
	got, err := pfTokenHolders(p)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"10258396161828675683": "21432", "768814972789992798": "512", "17914147376355741917": "77"}
	if !maps.Equal(got, want) {
		t.Errorf("holders = %v, want %v", got, want)
	}
}

func TestPfCheck(t *testing.T) {
	enabled := "Status: Enabled for 0 days 00:00:03           Debug: Urgent\n"
	appleRules := "scrub-anchor \"com.apple/*\" all fragment reassemble\nanchor \"com.apple/*\" all\n"
	for _, tc := range []struct {
		name, info, rules string
		ok                bool
	}{
		{"default ruleset", enabled, appleRules, true},
		{"disabled", "Status: Disabled for 0 days 00:00:03\n", appleRules, false},
		{"no reference", enabled, "block drop in all\n", false},
		{"reference limited to one interface", enabled, "anchor \"com.apple/*\" in on en0 all\n", false},
		{"other anchor", enabled, "anchor \"mullvad\" all\n", false},
	} {
		p := &scriptedPfctl{answers: map[string][3]string{
			"-s info":  {tc.info, "", ""},
			"-s rules": {tc.rules, "No ALTQ support in kernel\n", ""},
		}}
		if err := pfCheck(p); (err == nil) != tc.ok {
			t.Errorf("%s: pfCheck = %v, want ok %v", tc.name, err, tc.ok)
		}
	}
}

func TestPfLoadAndFlushNameTheirAnchor(t *testing.T) {
	p := &scriptedPfctl{answers: map[string][3]string{}}
	anchor := pfAnchor("u501", "utun1234")
	if err := pfLoad(p, anchor, "block drop in quick on utun1234 all\n"); err != nil {
		t.Fatal(err)
	}
	if err := pfFlush(p, anchor); err != nil {
		t.Fatal(err)
	}
	want := []string{"-a " + anchor + " -f -", "-a " + anchor + " -F rules", "-a " + anchor + " -F Tables"}
	if !slices.Equal(p.calls, want) {
		t.Errorf("calls = %v, want %v", p.calls, want)
	}
	if p.inputs[0] != "block drop in quick on utun1234 all\n" {
		t.Errorf("rules on stdin = %q", p.inputs[0])
	}
	p.calls = nil
	for _, anchor := range []string{"", "com.apple", "com.apple/250.ApplicationFirewall", "mullvad"} {
		if err := pfLoad(p, anchor, ""); err == nil {
			t.Errorf("pfLoad(%q) succeeded", anchor)
		}
		if err := pfFlush(p, anchor); err == nil {
			t.Errorf("pfFlush(%q) succeeded", anchor)
		}
	}
	if len(p.calls) != 0 {
		t.Errorf("refused loads and flushes ran pfctl: %v", p.calls)
	}
}

func TestPfAnchorEmpty(t *testing.T) {
	anchor := pfAnchor("u501", "utun1234")
	for _, tc := range []struct {
		name, rules, tables string
		empty               bool
	}{
		{"flushed", "", "", true},
		{"flushed, blank lines", "\n", "\n", true},
		{"rules", "block drop in quick on utun1234 all\n", "", false},
		{"only a table", "", "routes\n", false},
	} {
		p := &scriptedPfctl{answers: map[string][3]string{
			"-a " + anchor + " -s rules":  {tc.rules, "No ALTQ support in kernel\n", ""},
			"-a " + anchor + " -s Tables": {tc.tables, "No ALTQ support in kernel\n", ""},
		}}
		if empty, err := pfAnchorEmpty(p, anchor); err != nil || empty != tc.empty {
			t.Errorf("%s: pfAnchorEmpty = %v, %v; want %v", tc.name, empty, err, tc.empty)
		}
	}
	p := &scriptedPfctl{answers: map[string][3]string{}}
	if _, err := pfAnchorEmpty(p, "com.apple/250.ApplicationFirewall"); err == nil || len(p.calls) != 0 {
		t.Errorf("pfAnchorEmpty read another program's anchor: %v, calls %v", err, p.calls)
	}
}

func TestPfAnchors(t *testing.T) {
	p := &scriptedPfctl{answers: map[string][3]string{
		"-a com.apple -s Anchors": {"  com.apple/000.datum-connect.u501.utun1234\n  com.apple/200.AirDrop\n  250.ApplicationFirewall\n\n", "", ""},
	}}
	got, err := pfAnchors(p)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"com.apple/000.datum-connect.u501.utun1234", "com.apple/200.AirDrop", "com.apple/250.ApplicationFirewall"}
	if !slices.Equal(got, want) {
		t.Errorf("anchors = %v, want %v", got, want)
	}
}

// pfctlBanner is what macOS's pfctl prints on standard error for every
// "-f", whatever the rules.
var pfctlBanner = []string{
	"pfctl: Use of -f option, could result in flushing of rules",
	"present in the main ruleset added by the system at startup.",
	"See /etc/pf.conf for further details.",
}

// TestPfctlParsesEveryRuleset has the real pfctl parse, without loading,
// every kind of ruleset pfRules writes, into an anchor of the helper's
// form. "pfctl -n" needs no root. pfctl refuses a whole ruleset for one bad
// rule, and a refused ruleset means no network opens, so any error or
// warning fails the test.
func TestPfctlParsesEveryRuleset(t *testing.T) {
	if _, err := os.Stat(pfctlPath); err != nil {
		t.Skipf("no %s: %v", pfctlPath, err)
	}
	var many []netip.Prefix
	for i := range 32 {
		many = append(many, netip.MustParsePrefix(fmt.Sprintf("fd20:db8:%x::/48", i+1)))
	}
	hostOnly := admissionFor(connect.Network{
		Address: netip.MustParseAddr("fd20:db8:4c::6:0:1"),
		Routes:  []netip.Prefix{netip.MustParsePrefix("fd20:db8:4c::/48")},
	})
	withoutDNS := testAdmission
	withoutDNS.routes = []netip.Prefix{netip.MustParsePrefix("fd20:db8:4c::/48")}
	onlyDNS := testAdmission
	onlyDNS.routes = []netip.Prefix{netip.MustParsePrefix("fd53::53/128")}
	manyRoutes := testAdmission
	manyRoutes.routes = many
	noRoutes := testAdmission
	noRoutes.routes = nil
	for _, tc := range []struct {
		name  string
		utun  string
		admit *admission
	}{
		{"drop everything", "utun1001", nil},
		{"admission without routes", "utun1001", &noRoutes},
		{"routes and a DNS resolver", "utun1001", &testAdmission},
		{"routes without DNS", "utun1001", &withoutDNS},
		{"only the DNS resolver", "utun1001", &onlyDNS},
		{"no assigned prefix", "utun1001", &hostOnly},
		{"thirty-two routes", "utun1001", &manyRoutes},
		{"largest unit", "utun999999999", &testAdmission},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rules := pfRules(tc.utun, tc.admit)
			cmd := exec.Command(pfctlPath, "-n", "-a", pfAnchor("u501", tc.utun), "-f", "-")
			cmd.Stdin = strings.NewReader(rules)
			cmd.Env = []string{"LC_ALL=C"}
			var stdout, stderr strings.Builder
			cmd.Stdout, cmd.Stderr = &stdout, &stderr
			if err := cmd.Run(); err != nil {
				t.Fatalf("pfctl -n refused the rules: %v\n%s\nrules:\n%s", err, stderr.String(), rules)
			}
			for _, line := range strings.Split(stderr.String()+stdout.String(), "\n") {
				line = strings.TrimSpace(line)
				if line != "" && !slices.Contains(pfctlBanner, line) {
					t.Errorf("pfctl -n printed %q for the rules:\n%s", line, rules)
				}
			}
		})
	}
}

// TestPfctlReadsEveryICMPv6Type has the real pfctl parse the admitting
// rules and checks that it reads every ICMPv6 type the anchor blocks as
// that type: a type pfctl reads as "any type" would drop the admitted
// messages too, and "pfctl -n" would accept it without a warning.
func TestPfctlReadsEveryICMPv6Type(t *testing.T) {
	if _, err := os.Stat(pfctlPath); err != nil {
		t.Skipf("no %s: %v", pfctlPath, err)
	}
	const utun = "utun1001"
	cmd := exec.Command(pfctlPath, "-n", "-v", "-a", pfAnchor("u501", utun), "-f", "-")
	cmd.Stdin = strings.NewReader(pfRules(utun, &testAdmission))
	cmd.Env = []string{"LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("pfctl -n -v: %v", err)
	}
	// pfctl prints the types it has a name for by name.
	names := map[string]string{
		"groupqry": "130", "grouprep": "131", "groupterm": "132", "routersol": "133",
		"routeradv": "134", "neighbrsol": "135", "neighbradv": "136", "redir": "137",
		"routrrenum": "138", "wrureq": "139", "wrurep": "140", "mtraceresp": "200", "mtrace": "201",
		"echoreq": "128", "echorep": "129",
	}
	prefix := `^block drop in quick on ` + utun + ` inet6 proto ipv6-icmp `
	typeRE := regexp.MustCompile(prefix + `all icmp6-type ([0-9a-z]+)$`)
	unroutedRE := regexp.MustCompile(prefix + `from ! <routes> to any icmp6-type ([0-9a-z]+)$`)
	fragmentRE := regexp.MustCompile(prefix + `all fragment$`)
	var got, unrouted []string
	fragments := 0
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.Contains(line, "ipv6-icmp") {
			continue
		}
		if fragmentRE.MatchString(line) {
			// pf matches fragments only on this rule; it skips rules with
			// a type for them.
			fragments++
			continue
		}
		list := &got
		m := typeRE.FindStringSubmatch(line)
		if m == nil {
			m = unroutedRE.FindStringSubmatch(line)
			list = &unrouted
		}
		if m == nil {
			t.Errorf("pfctl read an ICMPv6 rule without a type, which drops every ICMPv6 message: %q", line)
			continue
		}
		if name, ok := names[m[1]]; ok {
			m[1] = name
		}
		*list = append(*list, m[1])
	}
	if fragments != 1 {
		t.Errorf("pfctl read %d rules for ICMPv6 fragments, want 1", fragments)
	}
	if want := pfBlockedICMPv6Types(); !slices.Equal(got, want) {
		t.Errorf("pfctl read the blocked ICMPv6 types as %v, want %v", got, want)
	}
	if want := itoa(admittedICMPv6EchoTypes); !slices.Equal(unrouted, want) {
		t.Errorf("pfctl read the ICMPv6 types blocked from outside the routes as %v, want %v", unrouted, want)
	}
}

func TestComplement(t *testing.T) {
	got := complement([]int{1, 255}, true)
	if len(got) != 253 || got[0] != "2" || got[len(got)-1] != "254" {
		t.Errorf("complement = %v", got)
	}
	if got := complement(nil, false); len(got) != 256 || got[0] != fmt.Sprint(0) {
		t.Errorf("complement of nothing = %d values", len(got))
	}
}
