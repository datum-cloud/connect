package helper

import (
	"net/netip"
	"testing"

	"go.datum.net/connect-go"
)

func TestOverlapsSharingResolver(t *testing.T) {
	resolver := netip.MustParseAddr("fd53::53")
	a := connect.Network{Address: netip.MustParseAddr("fd20:1::1"), Routes: prefixes("fd20:1::/48", "fd53::53/128")}
	tests := []struct {
		name string
		b    connect.Network
		want bool
	}{
		{"disjoint apart from the resolver", connect.Network{Address: netip.MustParseAddr("fd30:1::1"), Routes: prefixes("fd30:1::/48", "fd53::53/128")}, false},
		{"routes overlap", connect.Network{Address: netip.MustParseAddr("fd30:1::1"), Routes: prefixes("fd20:1:0:5::/64", "fd53::53/128")}, true},
		{"address inside the other's routes", connect.Network{Address: netip.MustParseAddr("fd20:1::9"), Routes: prefixes("fd30:1::/48", "fd53::53/128")}, true},
		{"same address", connect.Network{Address: a.Address, Routes: prefixes("fd30:1::/48", "fd53::53/128")}, true},
		{"wider route takes in the resolver", connect.Network{Address: netip.MustParseAddr("fd30:1::1"), Routes: prefixes("fd53::/32", "fd53::53/128")}, true},
		{"address is the resolver", connect.Network{Address: resolver, Routes: prefixes("fd30:1::/48", "fd53::53/128")}, true},
	}
	for _, tt := range tests {
		if got := overlapsSharingResolver(a, tt.b, resolver); got != tt.want {
			t.Errorf("%s: overlaps = %v, want %v", tt.name, got, tt.want)
		}
		if got := overlapsSharingResolver(tt.b, a, resolver); got != tt.want {
			t.Errorf("%s reversed: overlaps = %v, want %v", tt.name, got, tt.want)
		}
	}
	if len(a.Routes) != 2 {
		t.Errorf("the caller's routes changed: %v", a.Routes)
	}
}

func TestResolverMetricIsPerInterface(t *testing.T) {
	seen := map[int]int{}
	for index := 1; index <= 64; index++ {
		m := resolverMetric(index)
		if other, dup := seen[m]; dup {
			t.Fatalf("interfaces %d and %d share metric %d", other, index, m)
		}
		seen[m] = index
	}
}
