package helper

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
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
		ip6 daddr != fd20:0:4c::6:0:1 drop
		ip6 saddr fd20:0:4c::6:0:0/96 drop
		ip6 saddr != { fd20:0:4c::/48, fd53::53/128 } drop
		ip6 nexthdr { 6, 17 } accept
		ip6 nexthdr 58 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem, echo-request, echo-reply } accept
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

func TestAttachmentRulesetWithoutRoutesAdmitsNothing(t *testing.T) {
	nw := testNetwork()
	nw.Routes = nil
	nw.Prefix = netip.Prefix{}
	admit := admissionFor(nw)
	got := attachmentRuleset("dc0123456789", &admit)
	wantAdmit := `	chain admit {
		meta nfproto != ipv6 drop
		ip6 daddr != fd20:0:4c::6:0:1 drop
		ip6 saddr fd20:0:4c::6:0:1/128 drop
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
		{prefixes("fd53::53/128", "fd20:0:4c::/48"), prefixes("fd20:0:4c::/48", "fd53::53/128")},
		{prefixes("fd20:0:4c::/48", "fd20:0:4c:1::/64", "fd20::/16"), prefixes("fd20::/16")},
		{prefixes("fd20::/16", "fd20::/16"), prefixes("fd20::/16")},
		{prefixes("fd20::/32", "fd20::/48", "fd21::/32"), prefixes("fd20::/32", "fd21::/32")},
	}
	for _, tt := range tests {
		if got := outermost(tt.in); !slices.Equal(got, tt.want) {
			t.Errorf("outermost(%v) = %v, want %v", tt.in, got, tt.want)
		}
	}
}
