package site

import (
	"slices"
	"testing"
)

func TestOnlyPermittedRoutesInsideTheVPCForOtherSitesAreSelected(t *testing.T) {
	permitted := pfxs("10.0.0.0/8")
	local := pfxs("192.168.1.0/24", "10.9.0.0/16")
	vpc := pfxs("fd20:db8:4c::/48")
	taken, refused := SelectRemotes([]Advertised{
		{"b", "10.0.5.0/24", "fd20:db8:4c::a:a00:500/120"},
		// The same route again, through a second binding.
		{"b", "10.0.5.0/24", "fd20:db8:4c::a:a00:500/120"},
		// The same network through another binding of that Connector.
		{"b", "10.0.5.0/24", "fd20:db8:4c::c:a00:500/120"},
		// Two Connectors claim overlapping networks: neither is taken.
		{"c", "10.0.20.0/24", "fd20:db8:4c::d:a00:1400/120"},
		{"d", "10.0.20.128/25", "fd20:db8:4c::e:a00:1480/121"},
		// Overlaps a route already taken.
		{"b", "10.0.5.128/25", "fd20:db8:4c::b:a00:580/121"},
		// Not permitted by the operator.
		{"b", "172.16.0.0/24", "fd20:db8:4c::a:ac10:0/120"},
		// One of this site's own networks.
		{"b", "10.9.1.0/24", "fd20:db8:4c::a:a09:100/120"},
		// A range that is not the network's mapping.
		{"b", "10.0.6.0/24", "fd20:db8:4c::a:a00:700/120"},
		{"b", "10.0.7.0/24", "fd20:db8:4c::a:a00:700/96"},
		// A range outside the attached VPC.
		{"b", "10.0.8.0/24", "fd20:db8:99::a:a00:800/120"},
		// Never forwarded to.
		{"b", "127.0.0.0/8", "fd20:db8:4c::a:7f00:0/104"},
		{"b", "nonsense", "fd20:db8:4c::a:a00:500/120"},
	}, permitted, local, vpc)
	if want := []Remote{{Network: pfx("10.0.5.0/24"), Prefix: pfx("fd20:db8:4c::a:0:0/96")}}; !slices.Equal(taken, want) {
		t.Errorf("taken %v, want %v", taken, want)
	}
	want := []string{
		"10.0.20.0/24",
		"10.0.20.128/25",
		"10.0.5.128/25",
		"172.16.0.0/24",
		"10.9.1.0/24",
		"10.0.6.0/24",
		"10.0.7.0/24",
		"10.0.8.0/24",
		"127.0.0.0/8",
		"nonsense",
	}
	if !slices.Equal(refused, want) {
		t.Errorf("refused %v, want %v", refused, want)
	}
}

func TestSelectRemotesRefusesRangesThatAreNotIPv6(t *testing.T) {
	permitted, vpc := pfxs("10.0.0.0/8"), pfxs("fd20:db8:4c::/48")
	for _, a := range []Advertised{
		{"b", "10.0.5.0/24", "nonsense"},
		{"b", "10.0.5.0/24", "10.0.5.0/24"},
		{"b", "10.0.5.0/24", ""},
		{"b", "10.0.5.7/24", "fd20:db8:4c::a:a00:500/120"},
		// A site that overlaps this site's network only in part.
		{"b", "10.0.0.0/8", "fd20:db8:4c::a:a00:0/104"},
	} {
		taken, refused := SelectRemotes([]Advertised{a}, permitted, pfxs("10.9.0.0/16"), vpc)
		if len(taken) != 0 || len(refused) != 1 {
			t.Errorf("%+v: taken %v, refused %v", a, taken, refused)
		}
	}
	// Nothing permitted, or nothing attached, takes nothing.
	good := []Advertised{{"b", "10.0.5.0/24", "fd20:db8:4c::a:a00:500/120"}}
	if taken, _ := SelectRemotes(good, nil, nil, vpc); len(taken) != 0 {
		t.Errorf("taken %v with nothing permitted", taken)
	}
	if taken, _ := SelectRemotes(good, permitted, nil, nil); len(taken) != 0 {
		t.Errorf("taken %v with no VPC routes", taken)
	}
	if taken, _ := SelectRemotes(good, permitted, nil, vpc); len(taken) != 1 {
		t.Errorf("taken %v, want the one good route", taken)
	}
}

func TestRemotesSetReportsChanges(t *testing.T) {
	r := &Remotes{}
	one := []Remote{{Network: pfx("10.0.5.0/24"), Prefix: pfx("fd20:db8:4c::a:0:0/96")}}
	if !r.Set(one) || r.Set(one) {
		t.Error("Set must report a change exactly once")
	}
	if got := r.List(); !slices.Equal(got, one) {
		t.Errorf("List = %v", got)
	}
	if _, ok := r.toward(ip("10.0.5.20")); !ok {
		t.Error("no site toward a host of a listed network")
	}
	if _, ok := r.toward(ip("10.0.6.20")); ok {
		t.Error("a site toward a host of no listed network")
	}
	if host, ok := r.from(ip("fd20:db8:4c::a:a00:514")); !ok || host != ip("10.0.5.20") {
		t.Errorf("from = %v, %v", host, ok)
	}
	// Inside the Connector's range, but not a host of its network.
	if _, ok := r.from(ip("fd20:db8:4c::a:a00:614")); ok {
		t.Error("an address outside the site's network stands for a host")
	}
}
