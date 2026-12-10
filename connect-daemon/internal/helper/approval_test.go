package helper

import (
	"fmt"
	"math"
	"net/netip"
	"runtime"
	"strings"
	"testing"

	"go.datum.net/connect-go"
)

func prefixes(s ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(s))
	for i, p := range s {
		out[i] = netip.MustParsePrefix(p)
	}
	return out
}

func testApproval() Approval {
	return Approval{
		Interface:       "dc0123456789",
		AddressPrefixes: prefixes("fd20:db8:4c::6:0:0/96"),
		Routes:          prefixes("fd20:db8:4c::/48", "fd53::53/128"),
		MTU:             1400,
	}
}

func testNetwork() connect.Network {
	return connect.Network{
		Prefix:  netip.MustParsePrefix("fd20:db8:4c::6:0:0/96"),
		Address: netip.MustParseAddr("fd20:db8:4c::6:0:1"),
		Routes:  prefixes("fd20:db8:4c::/48", "fd53::53/128"),
		MTU:     1280,
	}
}

func testConfig(networks ...Approval) Config {
	return Config{Version: ConfigVersion, AllowedUID: 1000, Networks: networks}
}

func TestApprovalValidate(t *testing.T) {
	many := func(n int, format string) []netip.Prefix {
		var out []netip.Prefix
		for i := range n {
			out = append(out, netip.MustParsePrefix(fmt.Sprintf(format, i)))
		}
		return out
	}
	tests := []struct {
		name   string
		change func(*Approval)
		ok     bool
	}{
		{"valid", func(*Approval) {}, true},
		{"no routes", func(a *Approval) { a.Routes = nil }, true},
		{"shortest name", func(a *Approval) { a.Interface = "dc0" }, true},
		{"longest name", func(a *Approval) { a.Interface = "dc" + strings.Repeat("a", 13) }, true},
		{"limits", func(a *Approval) {
			a.AddressPrefixes = many(MaxAddressPrefixes, "fd00:%x::/64")
			a.Routes = many(MaxRoutes, "fd01:%x::/64")
			a.MTU = MaxMTU
		}, true},

		{"empty name", func(a *Approval) { a.Interface = "" }, false},
		{"bare prefix", func(a *Approval) { a.Interface = "dc" }, false},
		{"another interface", func(a *Approval) { a.Interface = "eth0" }, false},
		{"loopback", func(a *Approval) { a.Interface = "lo" }, false},
		{"docker bridge", func(a *Approval) { a.Interface = "docker0" }, false},
		{"sysctl wildcard", func(a *Approval) { a.Interface = "all" }, false},
		{"name of 16 bytes", func(a *Approval) { a.Interface = "dc" + strings.Repeat("a", 14) }, false},
		{"huge name", func(a *Approval) { a.Interface = "dc" + strings.Repeat("a", 1<<16) }, false},
		{"path in name", func(a *Approval) { a.Interface = "dc/../eth0" }, false},
		{"format verb in name", func(a *Approval) { a.Interface = "dc%d" }, false},
		{"NUL in name", func(a *Approval) { a.Interface = "dc\x00a" }, false},
		{"newline in name", func(a *Approval) { a.Interface = "dca\n" }, false},
		{"upper case name", func(a *Approval) { a.Interface = "DCabc" }, false},

		{"no address prefix", func(a *Approval) { a.AddressPrefixes = nil }, false},
		{"too many address prefixes", func(a *Approval) { a.AddressPrefixes = many(MaxAddressPrefixes+1, "fd00:%x::/64") }, false},
		{"IPv4 address prefix", func(a *Approval) { a.AddressPrefixes = prefixes("10.0.0.0/8") }, false},
		{"mapped IPv4 address prefix", func(a *Approval) { a.AddressPrefixes = prefixes("::ffff:10.0.0.0/104") }, false},
		{"public address prefix", func(a *Approval) { a.AddressPrefixes = prefixes("2001:db8::/32") }, false},
		{"everything as address prefix", func(a *Approval) { a.AddressPrefixes = prefixes("::/0") }, false},
		{"address prefix wider than ULA", func(a *Approval) { a.AddressPrefixes = prefixes("f000::/4") }, false},
		{"address prefix with host bits", func(a *Approval) { a.AddressPrefixes = prefixes("fd20::1/64") }, false},
		{"zero address prefix", func(a *Approval) { a.AddressPrefixes = []netip.Prefix{{}} }, false},

		{"too many routes", func(a *Approval) { a.Routes = many(MaxRoutes+1, "fd01:%x::/64") }, false},
		{"default route", func(a *Approval) { a.Routes = prefixes("::/0") }, false},
		{"IPv4 default route", func(a *Approval) { a.Routes = prefixes("0.0.0.0/0") }, false},
		{"IPv4 route", func(a *Approval) { a.Routes = prefixes("192.168.0.0/16") }, false},
		{"public route", func(a *Approval) { a.Routes = prefixes("2000::/16") }, false},
		{"all of ULA", func(a *Approval) { a.Routes = prefixes("fc00::/7") }, false},
		{"route wider than /16", func(a *Approval) { a.Routes = prefixes("fd00::/15") }, false},
		{"link-local route", func(a *Approval) { a.Routes = prefixes("fe80::/64") }, false},
		{"multicast route", func(a *Approval) { a.Routes = prefixes("ff02::/16") }, false},
		{"route with host bits", func(a *Approval) { a.Routes = prefixes("fd20:db8:4c::1/48") }, false},
		{"zero route", func(a *Approval) { a.Routes = []netip.Prefix{{}} }, false},

		{"zero MTU", func(a *Approval) { a.MTU = 0 }, false},
		{"MTU below IPv6 minimum", func(a *Approval) { a.MTU = 1279 }, false},
		{"jumbo MTU", func(a *Approval) { a.MTU = 9000 }, false},
		{"negative MTU", func(a *Approval) { a.MTU = -1 }, false},
		{"MTU overflow", func(a *Approval) { a.MTU = math.MaxInt }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := testApproval()
			tt.change(&a)
			err := a.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok %v", err, tt.ok)
			}
			if err != nil && len(err.Error()) > 300 {
				t.Errorf("error of %d bytes echoes hostile input", len(err.Error()))
			}
		})
	}
}

func TestConfigValidate(t *testing.T) {
	var full []Approval
	for i := range MaxNetworks + 1 {
		a := testApproval()
		a.Interface = fmt.Sprintf("dc%d", i)
		full = append(full, a)
	}
	other := testApproval()
	other.Interface = "dcother"
	bad := testApproval()
	bad.Routes = prefixes("::/0")
	tests := []struct {
		name string
		cfg  Config
		ok   bool
	}{
		{"valid", testConfig(testApproval(), other), true},
		{"no networks", testConfig(), true},
		{"most networks", testConfig(full[:MaxNetworks]...), true},
		{"too many networks", testConfig(full...), false},
		{"no version", Config{AllowedUID: 1000}, false},
		{"future version", Config{Version: 2, AllowedUID: 1000}, false},
		{"root", Config{Version: 1, AllowedUID: 0}, false},
		{"nobody sentinel", Config{Version: 1, AllowedUID: math.MaxUint32}, false},
		{"same interface twice", testConfig(testApproval(), testApproval()), false},
		{"one bad approval", testConfig(testApproval(), bad), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.cfg.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok %v", err, tt.ok)
			}
		})
	}
}

func TestApprovalCheck(t *testing.T) {
	addr := netip.MustParseAddr
	var manyRoutes []netip.Prefix
	for i := range MaxRoutes + 1 {
		manyRoutes = append(manyRoutes, netip.MustParsePrefix(fmt.Sprintf("fd20:db8:4c:%x::/64", i)))
	}
	tests := []struct {
		name   string
		change func(*connect.Network)
		ok     bool
	}{
		{"the approved network", func(*connect.Network) {}, true},
		{"no routes", func(n *connect.Network) { n.Routes = nil }, true},
		{"no prefix means a /128", func(n *connect.Network) { n.Prefix = netip.Prefix{} }, true},
		{"a narrower assignment", func(n *connect.Network) { n.Prefix = netip.MustParsePrefix("fd20:db8:4c::6:0:0/112") }, true},
		{"a narrower route", func(n *connect.Network) { n.Routes = prefixes("fd20:db8:4c:1::/64") }, true},
		{"MTU left alone", func(n *connect.Network) { n.MTU = 0 }, true},
		{"the approved MTU", func(n *connect.Network) { n.MTU = 1400 }, true},
		{"the most routes", func(n *connect.Network) { n.Routes = manyRoutes[:MaxRoutes] }, true},

		{"default route", func(n *connect.Network) { n.Routes = prefixes("::/0") }, false},
		{"default route among good ones", func(n *connect.Network) { n.Routes = append(n.Routes, netip.MustParsePrefix("::/0")) }, false},
		{"IPv4 default route", func(n *connect.Network) { n.Routes = prefixes("0.0.0.0/0") }, false},
		{"mapped IPv4 default route", func(n *connect.Network) { n.Routes = prefixes("::ffff:0.0.0.0/96") }, false},
		{"half the internet", func(n *connect.Network) { n.Routes = prefixes("::/1", "8000::/1") }, false},
		{"route outside the approval", func(n *connect.Network) { n.Routes = prefixes("fd99::/48") }, false},
		{"public route", func(n *connect.Network) { n.Routes = prefixes("2001:4860::/32") }, false},
		{"route wider than the approval", func(n *connect.Network) { n.Routes = prefixes("fd20:db8::/32") }, false},
		{"route that contains the approval", func(n *connect.Network) { n.Routes = prefixes("fd20:db8:4c::/47") }, false},
		{"next to the approved host route", func(n *connect.Network) { n.Routes = prefixes("fd53::52/127") }, false},
		{"IPv4 route", func(n *connect.Network) { n.Routes = prefixes("10.0.0.0/8") }, false},
		{"route with host bits", func(n *connect.Network) { n.Routes = prefixes("fd20:db8:4c::1/48") }, false},
		{"zero route", func(n *connect.Network) { n.Routes = []netip.Prefix{{}} }, false},
		{"link-local route", func(n *connect.Network) { n.Routes = prefixes("fe80::/64") }, false},
		{"loopback route", func(n *connect.Network) { n.Routes = prefixes("::1/128") }, false},
		{"too many routes", func(n *connect.Network) { n.Routes = manyRoutes }, false},

		{"no address", func(n *connect.Network) { n.Address = netip.Addr{} }, false},
		{"address outside the approved prefix", func(n *connect.Network) {
			n.Address = addr("fd20:db8:4c::7:0:1")
			n.Prefix = netip.Prefix{}
		}, false},
		{"address outside its own prefix", func(n *connect.Network) { n.Address = addr("fd20:db8:4c::7:0:1") }, false},
		{"prefix outside the approval", func(n *connect.Network) {
			n.Prefix = netip.MustParsePrefix("fd20:db8:4d::/96")
			n.Address = addr("fd20:db8:4d::1")
		}, false},
		{"prefix wider than the approval", func(n *connect.Network) { n.Prefix = netip.MustParsePrefix("fd20:db8:4c::/64") }, false},
		{"everything as prefix", func(n *connect.Network) { n.Prefix = netip.MustParsePrefix("::/0") }, false},
		{"prefix with host bits", func(n *connect.Network) { n.Prefix = netip.MustParsePrefix("fd20:db8:4c::6:0:1/96") }, false},
		{"public address", func(n *connect.Network) {
			n.Address = addr("2001:db8::1")
			n.Prefix = netip.Prefix{}
		}, false},
		{"IPv4 address", func(n *connect.Network) {
			n.Address = addr("192.0.2.1")
			n.Prefix = netip.Prefix{}
		}, false},
		{"mapped IPv4 address", func(n *connect.Network) {
			n.Address = addr("::ffff:192.0.2.1")
			n.Prefix = netip.Prefix{}
		}, false},
		{"zoned address", func(n *connect.Network) { n.Address = addr("fd20:db8:4c::6:0:1%eth0") }, false},
		{"link-local address", func(n *connect.Network) {
			n.Address = addr("fe80::1")
			n.Prefix = netip.Prefix{}
		}, false},
		{"loopback address", func(n *connect.Network) {
			n.Address = addr("::1")
			n.Prefix = netip.Prefix{}
		}, false},
		{"unspecified address", func(n *connect.Network) {
			n.Address = addr("::")
			n.Prefix = netip.Prefix{}
		}, false},
		{"multicast address", func(n *connect.Network) {
			n.Address = addr("ff02::1")
			n.Prefix = netip.Prefix{}
		}, false},

		{"MTU above the approval", func(n *connect.Network) { n.MTU = 1401 }, false},
		{"MTU below IPv6 minimum", func(n *connect.Network) { n.MTU = 1279 }, false},
		{"MTU of one", func(n *connect.Network) { n.MTU = 1 }, false},
		{"negative MTU", func(n *connect.Network) { n.MTU = -1280 }, false},
		{"jumbo MTU", func(n *connect.Network) { n.MTU = 65535 }, false},
		{"MTU overflow", func(n *connect.Network) { n.MTU = math.MaxInt }, false},
	}
	a := testApproval()
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			nw := testNetwork()
			tt.change(&nw)
			if err := a.Check(nw); (err == nil) != tt.ok {
				t.Fatalf("Check(%v) = %v, want ok %v", nw, err, tt.ok)
			}
		})
	}

	t.Run("an approval with no routes allows none", func(t *testing.T) {
		a := testApproval()
		a.Routes = nil
		if err := a.Check(testNetwork()); err == nil {
			t.Fatal("a route passed an approval that has none")
		}
	})
	t.Run("the policy never allows a default route", func(t *testing.T) {
		if testApproval().Policy().AllowDefaultRoute {
			t.Fatal("policy allows a default route")
		}
	})
}

func TestParseConfig(t *testing.T) {
	const good = `{
  "version": 1,
  "allowed_uid": 1000,
  "networks": [
    {
      "interface_name": "dc0123456789",
      "address_prefixes": ["fd20:db8:4c::6:0:0/96"],
      "routes": ["fd20:db8:4c::/48", "fd53::53/128"],
      "mtu": 1400
    }
  ]
}`
	cfg, err := ParseConfig([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := cfg.Lookup("dc0123456789"); !ok || !got.equal(testApproval()) {
		t.Errorf("parsed %+v", cfg)
	}
	out, err := marshalConfig(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if again, err := ParseConfig(out); err != nil || !again.Networks[0].equal(testApproval()) {
		t.Errorf("written file does not read back: %v\n%s", err, out)
	}

	for name, in := range map[string]string{
		"unknown top-level field": `{"version":1,"allowed_uid":1000,"networks":[],"managed_policy":{}}`,
		"unknown approval field":  `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dca","address_prefixes":["fd00::/64"],"routes":[],"mtu":1280,"allow_default_route":true}]}`,
		"the Rust helper's file":  `{"allowed_uid":1000,"approvals":[]}`,
		"trailing document":       `{"version":1,"allowed_uid":1000,"networks":[]} {"allowed_uid":0}`,
		"negative uid":            `{"version":1,"allowed_uid":-1,"networks":[]}`,
		"uid overflow":            `{"version":1,"allowed_uid":4294967296,"networks":[]}`,
		"route as a number":       `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dca","address_prefixes":["fd00::/64"],"routes":[0],"mtu":1280}]}`,
		"empty":                   ``,
	} {
		if cfg, err := ParseConfig([]byte(in)); err == nil {
			t.Errorf("%s: accepted as %+v", name, cfg)
		}
	}
}

func TestMerge(t *testing.T) {
	a := testApproval()
	b := testApproval()
	b.Interface = "dcb"
	wider := testApproval()
	wider.Routes = prefixes("fd00::/16")

	t.Run("first approval", func(t *testing.T) {
		got, changed, err := Merge(Config{}, testConfig(a), false)
		if err != nil || !changed || len(got.Networks) != 1 || got.AllowedUID != 1000 || got.Version != ConfigVersion {
			t.Fatalf("Merge = %+v, %v, %v", got, changed, err)
		}
	})
	t.Run("same approval again", func(t *testing.T) {
		got, changed, err := Merge(testConfig(a), testConfig(a), false)
		if err != nil || changed || len(got.Networks) != 1 {
			t.Fatalf("Merge = %+v, %v, %v", got, changed, err)
		}
	})
	t.Run("second network", func(t *testing.T) {
		got, changed, err := Merge(testConfig(a), testConfig(b), false)
		if err != nil || !changed || len(got.Networks) != 2 {
			t.Fatalf("Merge = %+v, %v, %v", got, changed, err)
		}
	})
	t.Run("a wider approval needs replace", func(t *testing.T) {
		if _, _, err := Merge(testConfig(a), testConfig(wider), false); err == nil {
			t.Fatal("widened an approval without replace")
		}
		got, changed, err := Merge(testConfig(a, b), testConfig(wider), true)
		if err != nil || !changed || len(got.Networks) != 2 || !got.Networks[0].equal(wider) {
			t.Fatalf("Merge = %+v, %v, %v", got, changed, err)
		}
	})
	t.Run("another user's file", func(t *testing.T) {
		other := testConfig(a)
		other.AllowedUID = 1001
		if _, _, err := Merge(testConfig(a), other, true); err == nil {
			t.Fatal("merged approvals for a different user")
		}
	})
	t.Run("invalid request", func(t *testing.T) {
		bad := testApproval()
		bad.Routes = prefixes("::/0")
		if _, _, err := Merge(testConfig(a), testConfig(bad), true); err == nil {
			t.Fatal("merged a default route")
		}
		if _, _, err := Merge(Config{}, Config{Version: 1, Networks: []Approval{a}}, true); err == nil {
			t.Fatal("merged approvals for root")
		}
	})
	t.Run("too many", func(t *testing.T) {
		var all []Approval
		for i := range MaxNetworks {
			n := testApproval()
			n.Interface = fmt.Sprintf("dcn%d", i)
			all = append(all, n)
		}
		if _, _, err := Merge(testConfig(all...), testConfig(a), false); err == nil {
			t.Fatal("merged past the limit")
		}
	})
	t.Run("revoke", func(t *testing.T) {
		cfg, removed := testConfig(a, b).Revoke("dcb")
		if !removed || len(cfg.Networks) != 1 || cfg.Networks[0].Interface != a.Interface {
			t.Fatalf("Revoke = %+v, %v", cfg, removed)
		}
		if _, removed := cfg.Revoke("dcb"); removed {
			t.Fatal("revoked an approval that is not there")
		}
	})
}

func TestOverlaps(t *testing.T) {
	base := testNetwork()
	tests := []struct {
		name string
		b    connect.Network
		want bool
	}{
		{"same routes", connect.Network{Address: netip.MustParseAddr("fd77::1"), Routes: prefixes("fd20:db8:4c::/48")}, true},
		{"route inside", connect.Network{Address: netip.MustParseAddr("fd77::1"), Routes: prefixes("fd20:db8:4c:1::/64")}, true},
		{"route around", connect.Network{Address: netip.MustParseAddr("fd77::1"), Routes: prefixes("fd20:db8::/32")}, true},
		{"route over the address", connect.Network{Address: netip.MustParseAddr("fd77::1"), Routes: prefixes("fd20:db8:4c::6:0:0/96")}, true},
		{"address inside a route", connect.Network{Address: netip.MustParseAddr("fd20:db8:4c::9")}, true},
		{"same address", connect.Network{Address: base.Address}, true},
		{"apart", connect.Network{Address: netip.MustParseAddr("fd77::1"), Routes: prefixes("fd88::/48")}, false},
	}
	for _, tt := range tests {
		if got := overlaps(base, tt.b); got != tt.want {
			t.Errorf("%s: overlaps = %v, want %v", tt.name, got, tt.want)
		}
		if got := overlaps(tt.b, base); got != tt.want {
			t.Errorf("%s reversed: overlaps = %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestPaths(t *testing.T) {
	dir := "/var/lib/datum-connect-network-1000"
	if runtime.GOOS == "darwin" {
		dir = "/private/var/db/datum-connect-network-1000"
	}
	if got := ConfigPath(1000); got != dir+"/networks.json" {
		t.Error(got)
	}
	if got := SocketPath(1000); got != dir+"/connectd.sock" {
		t.Error(got)
	}
}
