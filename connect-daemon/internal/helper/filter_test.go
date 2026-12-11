package helper

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.datum.net/connect-daemon/internal/site"
)

func TestAttachmentRulesetDropsEverythingUntilApplied(t *testing.T) {
	want := `table inet datum_connect_dc0123456789
delete table inet datum_connect_dc0123456789
table inet datum_connect_dc0123456789 {
	chain prerouting {
		type filter hook prerouting priority -450; policy accept;
		iifname "dc0123456789" drop
	}
	chain input {
		type filter hook input priority -450; policy accept;
		iifname "dc0123456789" drop
	}
	chain forward {
		type filter hook forward priority -450; policy accept;
		iifname "dc0123456789" drop
	}
}
`
	if got := attachmentRuleset("dc0123456789", nil); got != want {
		t.Errorf("drop-all ruleset:\n%s\nwant:\n%s", got, want)
	}
}

func TestAttachmentRulesetAdmitsTheAppliedNetwork(t *testing.T) {
	admit := admissionFor(testNetwork())
	want := `table inet datum_connect_dc0123456789
delete table inet datum_connect_dc0123456789
table inet datum_connect_dc0123456789 {
	chain admit {
		meta nfproto != ipv6 drop
		ip6 daddr != fd20:db8:4c::6:0:1 drop
		ip6 saddr fd20:db8:4c::6:0:0/96 drop
		ip6 nexthdr 58 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept
		ip6 saddr != { fd20:db8:4c::/48, fd53::53/128 } drop
		ip6 nexthdr { 6, 17 } accept
		ip6 nexthdr 44 frag nexthdr { 6, 17 } accept
		ip6 nexthdr 58 icmpv6 type { echo-request, echo-reply } accept
		drop
	}
	chain prerouting {
		type filter hook prerouting priority -450; policy accept;
		iifname "dc0123456789" jump admit
	}
	chain input {
		type filter hook input priority -450; policy accept;
		iifname "dc0123456789" jump admit
	}
	chain forward {
		type filter hook forward priority -450; policy accept;
		iifname "dc0123456789" drop
	}
}
`
	if got := attachmentRuleset("dc0123456789", &admit); got != want {
		t.Errorf("applied ruleset:\n%s\nwant:\n%s", got, want)
	}
}

// The gateway forwards fragments, which a host in the VPC sends for a UDP
// datagram larger than the path, such as a large DNS response. The filter
// admits fragments of TCP and UDP from a routed source, and checks them
// before the kernel reassembles them.
func TestAttachmentRulesetAdmitsFragmentsOfRoutedTransport(t *testing.T) {
	admit := admissionFor(testNetwork())
	rules := admitRules(t, attachmentRuleset("dc0123456789", &admit))
	fragments := slices.Index(rules, "ip6 nexthdr 44 frag nexthdr { 6, 17 } accept")
	if fragments < 0 {
		t.Fatalf("no rule admits fragments of TCP and UDP:\n%s", strings.Join(rules, "\n"))
	}
	for _, check := range []string{"ip6 daddr != ", "ip6 saddr fd20:db8:4c::6:0:0/96 drop", "ip6 saddr != { "} {
		i := slices.IndexFunc(rules, func(r string) bool { return strings.HasPrefix(r, check) })
		if i < 0 || i > fragments {
			t.Errorf("fragments are admitted before the check %q:\n%s", check, strings.Join(rules, "\n"))
		}
	}
	for _, rule := range rules {
		if strings.Contains(rule, "nexthdr 44") && rule != rules[fragments] {
			t.Errorf("another rule admits fragments: %q", rule)
		}
	}
}

// Routers outside the routes send ICMPv6 errors about packets of this
// Connector, and the gateway forwards them. The filter admits the four
// error types from any source outside the assigned prefix, and echo only
// from a routed source.
func TestAttachmentRulesetAdmitsICMPv6ErrorsFromAnySource(t *testing.T) {
	admit := admissionFor(testNetwork())
	rules := admitRules(t, attachmentRuleset("dc0123456789", &admit))
	errorsRule := slices.Index(rules, "ip6 nexthdr 58 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept")
	routed := slices.IndexFunc(rules, func(r string) bool { return strings.HasPrefix(r, "ip6 saddr != { ") })
	own := slices.Index(rules, "ip6 saddr fd20:db8:4c::6:0:0/96 drop")
	echo := slices.Index(rules, "ip6 nexthdr 58 icmpv6 type { echo-request, echo-reply } accept")
	if errorsRule < 0 || routed < 0 || own < 0 || echo < 0 {
		t.Fatalf("missing rules:\n%s", strings.Join(rules, "\n"))
	}
	if !(own < errorsRule && errorsRule < routed && routed < echo) {
		t.Errorf("want the own prefix dropped, then errors admitted, then the routed-source check, then echo:\n%s", strings.Join(rules, "\n"))
	}
}

// admitRules returns the rules of the admit chain of ruleset.
func admitRules(t *testing.T, ruleset string) []string {
	t.Helper()
	_, chain, ok := strings.Cut(ruleset, "\tchain admit {\n")
	if !ok {
		t.Fatalf("no admit chain:\n%s", ruleset)
	}
	chain, _, _ = strings.Cut(chain, "\t}\n")
	var rules []string
	for _, line := range strings.Split(strings.TrimSuffix(chain, "\n"), "\n") {
		rules = append(rules, strings.TrimSpace(line))
	}
	return rules
}

func TestAttachmentRulesetWithoutRoutesAdmitsNothing(t *testing.T) {
	nw := testNetwork()
	nw.Routes = nil
	nw.Prefix = netip.Prefix{}
	admit := admissionFor(nw)
	got := attachmentRuleset("dc0123456789", &admit)
	wantAdmit := `	chain admit {
		meta nfproto != ipv6 drop
		ip6 daddr != fd20:db8:4c::6:0:1 drop
		ip6 saddr fd20:db8:4c::6:0:1/128 drop
		drop
	}
`
	if !strings.Contains(got, wantAdmit) {
		t.Errorf("ruleset without routes:\n%s\nwant an admit chain of:\n%s", got, wantAdmit)
	}
	if strings.Contains(got, "accept\n") {
		t.Errorf("a network without routes admits something:\n%s", got)
	}
}

// TestAttachmentRulesetShape checks what holds for every ruleset: the
// replace idiom first, every hooked rule matching only the interface, no
// accept outside admit, and forward always dropping.
func TestAttachmentRulesetShape(t *testing.T) {
	const name = "dcabcdef0123"
	admit := admissionFor(testNetwork())
	for _, ruleset := range []string{attachmentRuleset(name, nil), attachmentRuleset(name, &admit)} {
		lines := strings.Split(strings.TrimSuffix(ruleset, "\n"), "\n")
		header := []string{
			"table inet datum_connect_" + name,
			"delete table inet datum_connect_" + name,
			"table inet datum_connect_" + name + " {",
		}
		if !slices.Equal(lines[:3], header) {
			t.Errorf("header %q", lines[:3])
		}
		chain := ""
		hooked := 0
		for _, line := range lines[3:] {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "chain "):
				chain = strings.Fields(line)[1]
			case line == "}" || strings.HasPrefix(line, "type "):
			case chain == "admit":
			default:
				hooked++
				if !strings.HasPrefix(line, `iifname "`+name+`" `) {
					t.Errorf("chain %s rule %q does not match only the interface", chain, line)
				}
				if chain == "forward" && line != `iifname "`+name+`" drop` {
					t.Errorf("forward rule %q", line)
				}
			}
			if strings.HasSuffix(line, " accept") && chain != "admit" {
				t.Errorf("chain %s accepts: %q", chain, line)
			}
		}
		if hooked != 3 {
			t.Errorf("%d hooked rules, want 3", hooked)
		}
	}
}

func TestAttachmentRemoval(t *testing.T) {
	want := "table inet datum_connect_dc0123456789\ndelete table inet datum_connect_dc0123456789\n"
	if got := attachmentRemoval("dc0123456789"); got != want {
		t.Errorf("removal %q, want %q", got, want)
	}
}

func TestOutermost(t *testing.T) {
	tests := []struct {
		in, want []netip.Prefix
	}{
		{nil, nil},
		{prefixes("fd53::53/128", "fd20:db8:4c::/48"), prefixes("fd20:db8:4c::/48", "fd53::53/128")},
		{prefixes("fd20:db8:4c::/48", "fd20:db8:4c:1::/64", "fd20::/16"), prefixes("fd20::/16")},
		{prefixes("fd20::/16", "fd20::/16"), prefixes("fd20::/16")},
		{prefixes("fd20::/32", "fd20::/48", "fd21::/32"), prefixes("fd20::/32", "fd21::/32")},
	}
	for _, tt := range tests {
		if got := outermost(tt.in); !slices.Equal(got, tt.want) {
			t.Errorf("outermost(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
}

// The Linux backend loads every table under its helper's namespace, so two
// users of one machine who join the same network never share a table.
func TestNamespacedRuleset(t *testing.T) {
	const name = "dc0123456789"
	admit := admissionFor(testNetwork())
	iface := site.Interface{
		Name:    "ds0123456789",
		Address: site.InterfaceAddress,
		Peer:    site.InterfacePeer,
		MTU:     1260,
		Local:   prefixes("192.168.1.0/24"),
	}
	for _, ruleset := range []string{
		attachmentRuleset(name, nil),
		attachmentRuleset(name, &admit),
		attachmentRemoval(name),
		iface.Setup().Ruleset,
		site.RulesetRemoval(iface.Name),
	} {
		got, err := namespacedRuleset(ruleset, "u1000")
		if err != nil {
			t.Fatalf("%q: %v", ruleset, err)
		}
		if want := strings.ReplaceAll(ruleset, "table inet datum_connect_", "table inet datum_connect_u1000_"); got != want {
			t.Errorf("got:\n%s\nwant:\n%s", got, want)
		}
		if strings.Count(got, "datum_connect_u1000_") != strings.Count(ruleset, "datum_connect_") {
			t.Errorf("a table kept its shared name:\n%s", got)
		}
		other, err := namespacedRuleset(ruleset, "u1001")
		if err != nil || other == got {
			t.Errorf("two users share the tables of %q: %v", ruleset, err)
		}
	}
	for name, ruleset := range map[string]string{
		"another table":         "table inet filter\ndelete table inet filter\n",
		"another table deleted": "table inet datum_connect_dc0123456789\ndelete table inet filter\n",
	} {
		if got, err := namespacedRuleset(ruleset, "u1000"); err == nil {
			t.Errorf("%s: loaded as %q", name, got)
		}
	}
	if _, err := namespacedRuleset(attachmentRemoval(name), ""); err == nil {
		t.Error("a ruleset without a namespace was accepted")
	}
}
