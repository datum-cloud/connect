package site

import (
	"net/netip"
	"slices"
	"testing"
)

func TestOnlyForwardableNetworksTheOperatorPermittedAreSelected(t *testing.T) {
	permitted, err := ParsePermitted("192.168.0.0/16, 10.0.0.5/32")
	if err != nil {
		t.Fatal(err)
	}
	kept, refused := SelectNetworks([]string{
		"192.168.1.0/24",
		"10.0.0.5/32",
		"192.168.1.0/24",
		"192.168.1.7/24",
		"10.0.0.0/8",
		"172.16.0.0/12",
		"0.0.0.0/0",
		"127.0.0.1/32",
		"169.254.169.254/32",
		"168.0.0.0/6",
		"224.0.0.1/32",
		"255.255.255.255/32",
		"fd00::/64",
		"home",
	}, permitted)
	if want := pfxs("10.0.0.5/32", "192.168.1.0/24"); !slices.Equal(kept, want) {
		t.Errorf("kept %v, want %v", kept, want)
	}
	if len(refused) != 11 || !slices.Contains(refused, "10.0.0.0/8") {
		t.Errorf("refused %v, want 11 values with 10.0.0.0/8", refused)
	}
	if kept, _ := SelectNetworks([]string{"192.168.1.0/24"}, nil); len(kept) != 0 {
		t.Errorf("kept %v with nothing permitted", kept)
	}
}

func TestParsePermitted(t *testing.T) {
	for _, refused := range []string{"127.0.0.0/8", "0.0.0.0/0", "192.168.1.7/24", "fd00::/64", "lan", "::ffff:10.0.0.0/104", "10.0.0.0/8,lan"} {
		if _, err := ParsePermitted(refused); err == nil {
			t.Errorf("ParsePermitted(%q) succeeded", refused)
		}
	}
	for value, want := range map[string][]netip.Prefix{
		" ":                           nil,
		"":                            nil,
		"10.0.0.0/8":                  pfxs("10.0.0.0/8"),
		" 10.0.5.0/24 ,,192.0.2.1/32": pfxs("10.0.5.0/24", "192.0.2.1/32"),
	} {
		got, err := ParsePermitted(value)
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("ParsePermitted(%q) = %v, %v; want %v", value, got, err, want)
		}
	}
}

func TestForwardable(t *testing.T) {
	for value, want := range map[string]bool{
		"192.168.1.0/24":     true,
		"10.0.0.0/8":         true,
		"1.0.0.0/8":          true,
		"223.255.255.0/24":   true,
		"192.168.1.1/24":     false,
		"0.0.0.0/0":          false,
		"0.0.0.0/8":          false,
		"0.1.2.0/24":         false,
		"127.0.0.1/32":       false,
		"169.254.0.0/16":     false,
		"169.254.169.254/32": false,
		"168.0.0.0/6":        false,
		"224.0.0.0/4":        false,
		"239.1.1.1/32":       false,
		"240.0.0.0/4":        false,
		"255.255.255.255/32": false,
		"128.0.0.0/1":        false,
		"fd00::/64":          false,
	} {
		if got := Forwardable(pfx(value)); got != want {
			t.Errorf("Forwardable(%s) = %v, want %v", value, got, want)
		}
	}
	if Forwardable(netip.Prefix{}) {
		t.Error("the zero prefix is forwardable")
	}
}

func TestAHostIsTheLast32BitsOfItsAddressInTheRange(t *testing.T) {
	prefix := pfx("fd20:db8:4c::a:0:0/96")
	host := ip("192.168.1.5")
	address := ip("fd20:db8:4c::a:c0a8:105")
	if got := Mapped(prefix, host); got != address {
		t.Errorf("Mapped = %v, want %v", got, address)
	}
	if got, ok := Embedded(prefix, address); !ok || got != host {
		t.Errorf("Embedded = %v, %v; want %v", got, ok, host)
	}
	if _, ok := Embedded(prefix, ip("fd20:db8:4c::b:c0a8:105")); ok {
		t.Error("an address outside the range has a host")
	}
	if _, ok := Embedded(pfx("fd20:db8:4c::/64"), address); ok {
		t.Error("a range that is not a /96 has hosts")
	}
	if _, ok := Embedded(pfx("10.0.0.0/8"), ip("10.1.2.3")); ok {
		t.Error("an IPv4 range has hosts")
	}
}

func TestNetworksSetReportsChanges(t *testing.T) {
	n := &Networks{}
	if n.Allows(ip("192.168.1.5")) {
		t.Error("an empty list allows a host")
	}
	if !n.Set(pfxs("192.168.1.0/24")) || n.Set(pfxs("192.168.1.0/24")) {
		t.Error("Set must report a change exactly once")
	}
	if !n.Allows(ip("192.168.1.5")) || n.Allows(ip("192.168.2.5")) {
		t.Error("Allows does not follow the list")
	}
	if got := n.List(); !slices.Equal(got, pfxs("192.168.1.0/24")) {
		t.Errorf("List = %v", got)
	}
	if !n.Set(nil) || n.Allows(ip("192.168.1.5")) {
		t.Error("clearing the list must stop it allowing")
	}
}
