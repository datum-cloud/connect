package helper

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

func testPolicy() Policy { return RustDefaultPolicy([]string{"internal.example"}) }

func policyConfig(networks ...Approval) Config {
	cfg := testConfig(networks...)
	p := testPolicy()
	cfg.Policy = &p
	return cfg
}

// policyWant is the approval the daemon asks the policy for: the plan's
// network, with private DNS under the policy's domain.
func policyWant() Approval {
	a := testApproval()
	a.MTU = 1280
	a.DNS = &DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{"net.internal.example"}}
	return a
}

func TestPolicyValidate(t *testing.T) {
	many := func(n int) []netip.Prefix {
		var out []netip.Prefix
		for i := range n {
			out = append(out, netip.MustParsePrefix(fmt.Sprintf("fd%02x::/16", i)))
		}
		return out
	}
	tests := []struct {
		name   string
		change func(*Policy)
		ok     bool
	}{
		{"default", func(*Policy) {}, true},
		{"no DNS", func(p *Policy) { p.DNSDomains = nil }, true},
		{"narrowed", func(p *Policy) {
			p.AddressRanges = prefixes("fd20::/16")
			p.RouteRanges = prefixes("fd20::/16", "fd53::53/128")
			p.MinAddressBits, p.MinRouteBits, p.MaxRoutes, p.MaxActive = 128, 48, 1, 1
		}, true},
		{"most ranges", func(p *Policy) { p.AddressRanges, p.RouteRanges = many(MaxPolicyRanges), many(MaxPolicyRanges) }, true},
		{"too many address ranges", func(p *Policy) { p.AddressRanges = many(MaxPolicyRanges + 1) }, false},
		{"too many route ranges", func(p *Policy) { p.RouteRanges = many(MaxPolicyRanges + 1) }, false},
		{"no address range", func(p *Policy) { p.AddressRanges = nil }, false},
		{"no route range", func(p *Policy) { p.RouteRanges = nil }, false},
		{"global address range", func(p *Policy) { p.AddressRanges = prefixes("2001:db8::/32") }, false},
		{"global route range", func(p *Policy) { p.RouteRanges = prefixes("2000::/3") }, false},
		{"default route range", func(p *Policy) { p.RouteRanges = prefixes("::/0") }, false},
		{"IPv4 route range", func(p *Policy) { p.RouteRanges = prefixes("10.0.0.0/8") }, false},
		{"unmasked range", func(p *Policy) { p.RouteRanges = prefixes("fd20::1/16") }, false},
		{"route minimum too wide", func(p *Policy) { p.MinRouteBits = MinRouteBits - 1 }, false},
		{"route minimum past 128", func(p *Policy) { p.MinRouteBits = 129 }, false},
		{"address minimum too wide", func(p *Policy) { p.MinAddressBits = MinPolicyAddressBits - 1 }, false},
		{"address minimum past 128", func(p *Policy) { p.MinAddressBits = 129 }, false},
		{"no routes", func(p *Policy) { p.MaxRoutes = 0 }, false},
		{"too many routes", func(p *Policy) { p.MaxRoutes = MaxRoutes + 1 }, false},
		{"MTU below IPv6", func(p *Policy) { p.MinMTU = 1279 }, false},
		{"MTU above the limit", func(p *Policy) { p.MaxMTU = MaxMTU + 1 }, false},
		{"MTU range inverted", func(p *Policy) { p.MinMTU, p.MaxMTU = 1400, 1300 }, false},
		{"no networks at once", func(p *Policy) { p.MaxActive = 0 }, false},
		{"too many networks at once", func(p *Policy) { p.MaxActive = MaxPolicyActive + 1 }, false},
		{"single label domain", func(p *Policy) { p.DNSDomains = []string{"internal"} }, false},
		{"root domain", func(p *Policy) { p.DNSDomains = []string{"."} }, false},
		{"bad domain", func(p *Policy) { p.DNSDomains = []string{"Internal_Example"} }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testPolicy()
			tt.change(&p)
			err := p.Validate()
			if (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok %v", err, tt.ok)
			}
			cfg := testConfig()
			cfg.Policy = &p
			if err := cfg.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Config.Validate = %v, want ok %v", err, tt.ok)
			}
		})
	}
}

// TestPolicyGrant is the matrix of what a policy grants: everything the
// daemon may ask for one network inside its bounds, and nothing outside
// them. Site routing is never granted.
func TestPolicyGrant(t *testing.T) {
	tests := []struct {
		name   string
		policy func(*Policy)
		want   func(*Approval)
		ok     bool
	}{
		{"the plan's network", nil, nil, true},
		{"no routes", nil, func(a *Approval) { a.Routes = nil; a.DNS = nil }, true},
		{"narrowest MTU", nil, func(a *Approval) { a.MTU = 1280 }, true},
		{"widest MTU", nil, func(a *Approval) { a.MTU = 1500 }, true},
		{"route of exactly the minimum", nil, func(a *Approval) { a.Routes = prefixes("fd20::/16", "fd53::53/128") }, true},
		{"host address", nil, func(a *Approval) { a.AddressPrefixes = prefixes("fd20:db8:4c::6:0:1/128") }, true},

		{"interface name too short", nil, func(a *Approval) { a.Interface = "dc01234567" }, false},
		{"interface name too long", nil, func(a *Approval) { a.Interface = "dc0123456789a" }, false},
		{"interface name not hex", nil, func(a *Approval) { a.Interface = "dc012345678z" }, false},
		{"interface name upper case", nil, func(a *Approval) { a.Interface = "dc012345678A" }, false},
		{"site interface name", nil, func(a *Approval) { a.Interface = "ds0123456789" }, false},
		{"other interface", nil, func(a *Approval) { a.Interface = "eth0" }, false},
		{"address prefix too wide", nil, func(a *Approval) { a.AddressPrefixes = prefixes("fd20:db8:4c::/64") }, false},
		{"two address prefixes", nil, func(a *Approval) {
			a.AddressPrefixes = prefixes("fd20:db8:4c::6:0:0/96", "fd20:db8:4c::7:0:0/96")
		}, false},
		{"address outside the ranges", func(p *Policy) { p.AddressRanges = prefixes("fd30::/16") }, nil, false},
		{"route outside the ranges", func(p *Policy) { p.RouteRanges = prefixes("fd20::/16") }, nil, false},
		{"route wider than the minimum", nil, func(a *Approval) { a.Routes = prefixes("fd00::/12") }, false},
		{"route wider than the policy's minimum", func(p *Policy) { p.MinRouteBits = 64 }, nil, false},
		{"global route", nil, func(a *Approval) { a.Routes = prefixes("2001:db8::/32") }, false},
		{"default route", nil, func(a *Approval) { a.Routes = prefixes("::/0") }, false},
		{"too many routes", func(p *Policy) { p.MaxRoutes = 1 }, nil, false},
		{"MTU above the policy", func(p *Policy) { p.MaxMTU = 1400 }, func(a *Approval) { a.MTU = 1500 }, false},
		{"MTU below the policy", func(p *Policy) { p.MinMTU = 1400 }, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := testPolicy()
			if tt.policy != nil {
				tt.policy(&p)
			}
			want := policyWant()
			if tt.want != nil {
				tt.want(&want)
			}
			got, withheld, err := p.Grant(want)
			if (err == nil) != tt.ok {
				t.Fatalf("Grant = %+v, %v; want ok %v", got, err, tt.ok)
			}
			if err != nil {
				return
			}
			if withheld != "" || got.Site != nil || !got.equal(want) {
				t.Errorf("Grant = %+v, %q; want the request unchanged", got, withheld)
			}
		})
	}
}

func TestPolicyNeverGrantsSiteRouting(t *testing.T) {
	want := policyWant()
	want.Site = &SiteApproval{
		Interface:     "ds0123456789",
		LocalNetworks: prefixes("192.168.1.0/24"),
		MTU:           1260,
	}
	if err := want.Validate(); err != nil {
		t.Fatalf("the request is not a valid approval: %v", err)
	}
	got, _, err := testPolicy().Grant(want)
	if err != nil {
		t.Fatal(err)
	}
	if got.Site != nil {
		t.Fatalf("the policy granted site routing: %+v", got.Site)
	}
	if want.Site == nil {
		t.Fatal("Grant changed the request")
	}

	// Nor through the configuration: with no exact approval, the session
	// runs without site routing.
	granted, byPolicy, _, err := policyConfig().Grant(want.Interface, &want)
	if err != nil || !byPolicy || granted.Site != nil {
		t.Fatalf("Config.Grant = %+v, %v, %v", granted, byPolicy, err)
	}
}

func TestPolicyDNS(t *testing.T) {
	tests := []struct {
		domains []string
		granted bool
	}{
		{[]string{"internal.example"}, true},
		{[]string{"net.internal.example"}, true},
		{[]string{"a.b.internal.example"}, true},
		{[]string{"internal.example", "net.internal.example"}, true},
		{[]string{"evilinternal.example"}, false},
		{[]string{"internal.example.org"}, false},
		{[]string{"other.example"}, false},
		{[]string{"net.internal.example", "other.example"}, false},
	}
	for _, tt := range tests {
		want := policyWant()
		want.DNS.Domains = tt.domains
		got, withheld, err := testPolicy().Grant(want)
		if err != nil {
			t.Fatalf("%v: Grant: %v", tt.domains, err)
		}
		if tt.granted && (got.DNS == nil || withheld != "") {
			t.Errorf("%v: DNS withheld: %q", tt.domains, withheld)
		}
		if !tt.granted && (got.DNS != nil || !strings.Contains(withheld, "outside the administrator's policy")) {
			t.Errorf("%v: DNS granted %+v, withheld %q", tt.domains, got.DNS, withheld)
		}
	}

	// A policy without domains grants no DNS change at all.
	p := testPolicy()
	p.DNSDomains = nil
	if got, withheld, err := p.Grant(policyWant()); err != nil || got.DNS != nil || withheld == "" {
		t.Errorf("policy without DNS: %+v, %q, %v", got.DNS, withheld, err)
	}
}

func TestConfigGrant(t *testing.T) {
	want := policyWant()
	exact := testApproval()

	t.Run("an exact approval that covers the network wins", func(t *testing.T) {
		got, byPolicy, _, err := policyConfig(exact).Grant(exact.Interface, &want)
		if err != nil || byPolicy || !got.equal(exact) {
			t.Fatalf("Grant = %+v, %v, %v", got, byPolicy, err)
		}
	})
	t.Run("the interface alone opens an exact approval", func(t *testing.T) {
		got, byPolicy, _, err := testConfig(exact).Grant(exact.Interface, nil)
		if err != nil || byPolicy || !got.equal(exact) {
			t.Fatalf("Grant = %+v, %v, %v", got, byPolicy, err)
		}
	})
	t.Run("the policy grants what an exact approval does not cover", func(t *testing.T) {
		narrow := exact
		narrow.Routes = prefixes("fd53::53/128")
		got, byPolicy, _, err := policyConfig(narrow).Grant(exact.Interface, &want)
		if err != nil || !byPolicy || !got.equal(want) {
			t.Fatalf("Grant = %+v, %v, %v", got, byPolicy, err)
		}
	})
	t.Run("an exact approval holds when the policy refuses", func(t *testing.T) {
		wide := want
		wide.Routes = prefixes("fd00::/12")
		got, byPolicy, _, err := policyConfig(exact).Grant(exact.Interface, &wide)
		if err != nil || byPolicy || !got.equal(exact) {
			t.Fatalf("Grant = %+v, %v, %v", got, byPolicy, err)
		}
	})
	t.Run("the policy grants a network with no approval", func(t *testing.T) {
		got, byPolicy, _, err := policyConfig().Grant(want.Interface, &want)
		if err != nil || !byPolicy || !got.equal(want) {
			t.Fatalf("Grant = %+v, %v, %v", got, byPolicy, err)
		}
	})
	refusals := map[string]struct {
		cfg  Config
		name string
		want *Approval
	}{
		"no policy":                {testConfig(), want.Interface, &want},
		"no request":               {policyConfig(), want.Interface, nil},
		"request for another name": {policyConfig(), "dc9876543210", &want},
		"outside the policy": {policyConfig(), want.Interface, func() *Approval {
			w := want
			w.Routes = prefixes("fd00::/12")
			return &w
		}()},
	}
	for name, tt := range refusals {
		t.Run(name, func(t *testing.T) {
			if got, byPolicy, _, err := tt.cfg.Grant(tt.name, tt.want); err == nil {
				t.Fatalf("Grant = %+v, %v; want a refusal", got, byPolicy)
			}
		})
	}
}

func TestMergePolicy(t *testing.T) {
	p := testPolicy()
	withPolicy := Config{Version: ConfigVersion, AllowedUID: testConfig().AllowedUID, Policy: &p}

	merged, changed, err := Merge(Config{}, withPolicy, false)
	if err != nil || !changed || !merged.Policy.equal(&p) {
		t.Fatalf("first policy: %+v, %v, %v", merged, changed, err)
	}
	if _, changed, err := Merge(merged, withPolicy, false); err != nil || changed {
		t.Fatalf("same policy again: changed %v, %v", changed, err)
	}

	// A network approval leaves the policy as it is.
	added, changed, err := Merge(merged, testConfig(testApproval()), false)
	if err != nil || !changed || !added.Policy.equal(&p) || len(added.Networks) != 1 {
		t.Fatalf("network beside the policy: %+v, %v, %v", added, changed, err)
	}

	wider := testPolicy()
	wider.MaxActive = 16
	widerCfg := Config{Version: ConfigVersion, AllowedUID: testConfig().AllowedUID, Policy: &wider}
	if _, _, err := Merge(added, widerCfg, false); err == nil {
		t.Fatal("a different policy replaced the existing one without -replace")
	}
	replaced, changed, err := Merge(added, widerCfg, true)
	if err != nil || !changed || !replaced.Policy.equal(&wider) || len(replaced.Networks) != 1 {
		t.Fatalf("replace: %+v, %v, %v", replaced, changed, err)
	}

	// Someone else's file is never merged into.
	other := withPolicy
	other.AllowedUID = testConfig().AllowedUID + 1
	if _, _, err := Merge(merged, other, true); err == nil {
		t.Fatal("merged a policy for another user")
	}

	bad := testPolicy()
	bad.RouteRanges = prefixes("2000::/3")
	if _, _, err := Merge(merged, Config{Version: ConfigVersion, AllowedUID: testConfig().AllowedUID, Policy: &bad}, true); err == nil {
		t.Fatal("merged a policy for global routes")
	}

	revoked, removed := replaced.RevokePolicy()
	if !removed || revoked.Policy != nil || len(revoked.Networks) != 1 {
		t.Fatalf("RevokePolicy = %+v, %v", revoked, removed)
	}
	if _, removed := revoked.RevokePolicy(); removed {
		t.Fatal("revoked a policy twice")
	}
}

func TestParsePolicyFile(t *testing.T) {
	good := `{"version":1,"allowed_uid":1000,"networks":[],"policy":{"address_ranges":["fc00::/7"],"minimum_address_prefix":96,` +
		`"route_ranges":["fc00::/7"],"minimum_route_prefix":16,"maximum_routes_per_attachment":32,"minimum_mtu":1280,"maximum_mtu":1500,` +
		`"maximum_active_attachments":8,"dns_domains":["internal.example"]}}`
	cfg, err := ParseConfig([]byte(good))
	if err != nil {
		t.Fatal(err)
	}
	if p := testPolicy(); !cfg.Policy.equal(&p) {
		t.Fatalf("policy = %+v", cfg.Policy)
	}
	for name, doc := range map[string]string{
		"unknown policy field": strings.Replace(good, `"dns_domains"`, `"site":true,"dns_domains"`, 1),
		"policy for root":      strings.Replace(good, `"allowed_uid":1000`, `"allowed_uid":0`, 1),
		"global ranges":        strings.Replace(good, `"route_ranges":["fc00::/7"]`, `"route_ranges":["::/0"]`, 1),
	} {
		if _, err := ParseConfig([]byte(doc)); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// TestNetworkPolicy: the policy proposed for one network holds that
// network's ranges and grants nothing else of the unique local range.
func TestNetworkPolicy(t *testing.T) {
	want := policyWant()
	want.DNS.Domains = []string{"internal.example"}
	p := NetworkPolicy(want)
	if err := p.Validate(); err != nil {
		t.Fatalf("the proposal is not a valid policy: %v", err)
	}
	if !slices.Equal(p.AddressRanges, prefixes("fd20:db8:4c::6:0:0/96")) || p.MinAddressBits != 96 ||
		!slices.Equal(p.RouteRanges, prefixes("fd20:db8:4c::/48", "fd53::53/128")) || p.MinRouteBits != 48 ||
		!slices.Equal(p.DNSDomains, []string{"internal.example"}) || p.MaxActive != 8 || p.MaxRoutes != MaxRoutes {
		t.Fatalf("NetworkPolicy = %+v", p)
	}
	if got, withheld, err := p.Grant(want); err != nil || withheld != "" || !got.equal(want) {
		t.Fatalf("the proposal does not grant its own network: %+v, %q, %v", got, withheld, err)
	}

	refused := map[string]func(*Approval){
		"a unique local /16 route":          func(a *Approval) { a.Routes = prefixes("fd99::/16") },
		"a route beside the network":        func(a *Approval) { a.Routes = prefixes("fd20:db8:4d::/48") },
		"a route wider than the network":    func(a *Approval) { a.Routes = prefixes("fd20:db8::/32") },
		"an address beside the assignment":  func(a *Approval) { a.AddressPrefixes = prefixes("fd20:db8:4c::7:0:0/96") },
		"an address elsewhere in the range": func(a *Approval) { a.AddressPrefixes = prefixes("fd99::/96") },
	}
	for name, change := range refused {
		other := want
		other.DNS = nil
		change(&other)
		if got, _, err := p.Grant(other); err == nil {
			t.Errorf("%s: granted %+v", name, got)
		}
		cfg := testConfig()
		cfg.Policy = &p
		if _, _, _, err := cfg.Grant(other.Interface, &other); err == nil {
			t.Errorf("%s: the approval file granted it", name)
		}
	}

	// A network without routes still gets a valid policy, routing only
	// inside its own assignment.
	bare := want
	bare.Routes, bare.DNS = nil, nil
	if p := NetworkPolicy(bare); p.Validate() != nil || !slices.Equal(p.RouteRanges, bare.AddressPrefixes) || p.MinRouteBits != 96 {
		t.Errorf("NetworkPolicy without routes = %+v", p)
	}
	// Routes inside one another are listed once.
	nested := want
	nested.Routes = prefixes("fd20:db8:4c::/64", "fd20:db8:4c::/48", "fd20:db8:4c::53/128")
	nested.DNS = nil
	if p := NetworkPolicy(nested); !slices.Equal(p.RouteRanges, prefixes("fd20:db8:4c::/48")) {
		t.Errorf("nested routes = %v", p.RouteRanges)
	}
}

// TestRustDefaultPolicyStillGrants: a helper holding the wide policy of
// earlier builds keeps granting what it granted, such as any unique local
// /16 route.
func TestRustDefaultPolicyStillGrants(t *testing.T) {
	want := policyWant()
	want.DNS = nil
	want.Routes = prefixes("fd99::/16")
	if _, _, err := RustDefaultPolicy(nil).Grant(want); err != nil {
		t.Fatalf("the Rust default policy refuses a /16: %v", err)
	}
	if _, _, err := NetworkPolicy(policyWant()).Grant(want); err == nil {
		t.Fatal("the proposed policy grants a /16 outside its network")
	}
}

// TestPolicyWithNetwork: widening a policy by a second network adds
// exactly that network's ranges and keeps every grant of the first.
func TestPolicyWithNetwork(t *testing.T) {
	first := policyWant()
	first.DNS.Domains = []string{"internal.example"}
	held := NetworkPolicy(first)

	second := Approval{
		Interface:       "dc9876543210",
		AddressPrefixes: prefixes("fd30:0:1::6:0:0/96"),
		Routes:          prefixes("fd30::/32", "fd53::53/128"),
		MTU:             1280,
		DNS:             &DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{"other.example"}},
	}
	if _, _, err := held.Grant(second); err == nil {
		t.Fatal("the first network's policy grants the second")
	}
	wider, err := held.WithNetwork(second)
	if err != nil {
		t.Fatal(err)
	}
	want := held
	want.AddressRanges = prefixes("fd20:db8:4c::6:0:0/96", "fd30:0:1::6:0:0/96")
	want.RouteRanges = prefixes("fd20:db8:4c::/48", "fd53::53/128", "fd30::/32")
	want.MinRouteBits = 32
	want.DNSDomains = []string{"internal.example", "other.example"}
	if !wider.equal(&want) {
		t.Fatalf("WithNetwork = %+v\nwant %+v", wider, want)
	}
	for _, network := range []Approval{first, second} {
		if _, withheld, err := wider.Grant(network); err != nil || withheld != "" {
			t.Errorf("%s: the widened policy refuses: %q, %v", network.Interface, withheld, err)
		}
	}
	// Nothing outside the two networks.
	stray := second
	stray.DNS = nil
	stray.Routes = prefixes("fd99::/16")
	if _, _, err := wider.Grant(stray); err == nil {
		t.Error("the widened policy grants a /16 outside both networks")
	}
	// The held policy is unchanged.
	if !slices.Equal(held.RouteRanges, prefixes("fd20:db8:4c::/48", "fd53::53/128")) || held.MinRouteBits != 48 {
		t.Errorf("WithNetwork changed the held policy: %+v", held)
	}
	// A network the policy covers already widens nothing.
	if same, err := wider.WithNetwork(first); err != nil || !same.equal(&wider) {
		t.Errorf("widening by a covered network: %+v, %v", same, err)
	}

	// A range a new one covers is replaced, not kept beside it.
	covering := second
	covering.Interface = "dc1111111111"
	covering.AddressPrefixes = prefixes("fd20:db8:4c::6:0:0/96")
	covering.Routes = prefixes("fd20:db8::/32")
	covering.DNS = nil
	merged, err := held.WithNetwork(covering)
	if err != nil || !slices.Equal(merged.RouteRanges, prefixes("fd53::53/128", "fd20:db8::/32")) {
		t.Errorf("merged route ranges %v, %v", merged.RouteRanges, err)
	}
}

func TestPolicyWithNetworkOverTheLimit(t *testing.T) {
	held := NetworkPolicy(policyWant())
	held.RouteRanges = nil
	for i := range MaxPolicyRanges {
		held.RouteRanges = append(held.RouteRanges, netip.MustParsePrefix(fmt.Sprintf("fd%02x::/16", 0x40+i)))
	}
	if err := held.Validate(); err != nil {
		t.Fatal(err)
	}
	_, err := held.WithNetwork(policyWant())
	var full *PolicyFullError
	if !errors.As(err, &full) || full.RouteRanges != MaxPolicyRanges+2 || full.AddressRanges != 1 {
		t.Fatalf("WithNetwork over the limit: %v", err)
	}
}

// A policy replaces the held one only when it grants everything that one
// grants. The daemon writes the request, so a request built against an
// earlier policy, or a hostile one, must not take ranges away from
// networks already joined.
func TestMergeReplacesAPolicyOnlyWithOneThatKeepsIt(t *testing.T) {
	first := policyWant()
	first.DNS.Domains = []string{"internal.example"}
	second := Approval{
		Interface:       "dc9876543210",
		AddressPrefixes: prefixes("fd30:0:1::6:0:0/96"),
		Routes:          prefixes("fd30::/32"),
		MTU:             1280,
	}
	third := Approval{
		Interface:       "dc1111111111",
		AddressPrefixes: prefixes("fd40:0:1::6:0:0/96"),
		Routes:          prefixes("fd40::/32"),
		MTU:             1280,
	}
	config := func(p Policy) Config { return Config{Version: ConfigVersion, AllowedUID: 1000, Policy: &p} }
	held := NetworkPolicy(first)
	withSecond, err := held.WithNetwork(second)
	if err != nil {
		t.Fatal(err)
	}
	withThird, err := held.WithNetwork(third)
	if err != nil {
		t.Fatal(err)
	}

	// The widened policy replaces the held one.
	merged, changed, err := Merge(config(held), config(withSecond), true)
	if err != nil || !changed || !merged.Policy.equal(&withSecond) {
		t.Fatalf("Merge of a widened policy = %+v, %v, %v", merged.Policy, changed, err)
	}
	// A proposal built before that approval no longer keeps the policy:
	// approving it would drop the second network's ranges.
	if _, _, err := Merge(merged, config(withThird), true); err == nil || !strings.Contains(err.Error(), "does not keep") {
		t.Errorf("Merge of a stale proposal = %v, want a refusal", err)
	}
	// Nor does an unrelated one.
	if _, _, err := Merge(merged, config(NetworkPolicy(third)), true); err == nil {
		t.Error("the policy was replaced by one that does not keep it")
	}
	// A policy the saved one covers changes nothing, asked with or without
	// replace: it never narrows the saved policy and never fails.
	for _, replace := range []bool{false, true} {
		kept, changed, err := Merge(merged, config(held), replace)
		if err != nil || changed || !kept.Policy.equal(&withSecond) {
			t.Errorf("replace %v: a covered policy gave %+v, changed %v, %v", replace, kept.Policy, changed, err)
		}
	}

	// Each bound counts.
	for name, change := range map[string]func(*Policy){
		"address range":   func(p *Policy) { p.AddressRanges = p.AddressRanges[1:] },
		"route range":     func(p *Policy) { p.RouteRanges = p.RouteRanges[1:] },
		"minimum address": func(p *Policy) { p.MinAddressBits++ },
		"minimum route":   func(p *Policy) { p.MinRouteBits++ },
		"routes":          func(p *Policy) { p.MaxRoutes-- },
		"minimum MTU":     func(p *Policy) { p.MinMTU++ },
		"maximum MTU":     func(p *Policy) { p.MaxMTU-- },
		"active":          func(p *Policy) { p.MaxActive-- },
		"DNS domains":     func(p *Policy) { p.DNSDomains = nil },
	} {
		tighter := withSecond
		tighter.AddressRanges = slices.Clone(tighter.AddressRanges)
		tighter.RouteRanges = slices.Clone(tighter.RouteRanges)
		change(&tighter)
		if tighter.keeps(withSecond) {
			t.Errorf("%s: a tighter policy keeps the held one", name)
		}
	}
	if !withSecond.keeps(held) || !withSecond.keeps(withSecond) {
		t.Error("a widened policy does not keep the one it widened")
	}
	parent := withSecond
	parent.DNSDomains = []string{"example"}
	if !parent.keeps(withSecond) {
		t.Error("a parent DNS domain does not keep its subdomains")
	}
}

// An upgraded machine holds the wide policy an earlier build proposed,
// and the helper could not be asked when the plan was made, so the request
// is the network with or without a policy of its own. Approving it must
// work, keep the wide policy, and add the network.
func TestMergeOverASavedWidePolicy(t *testing.T) {
	wide := RustDefaultPolicy([]string{"internal.example"})
	saved := Config{Version: ConfigVersion, AllowedUID: 1000, Policy: &wide}
	want := policyWant()
	narrow := NetworkPolicy(want)
	requests := map[string]Config{
		"the network alone":       {Version: ConfigVersion, AllowedUID: 1000, Networks: []Approval{want}},
		"a policy of the network": {Version: ConfigVersion, AllowedUID: 1000, Policy: &narrow},
		"both":                    {Version: ConfigVersion, AllowedUID: 1000, Policy: &narrow, Networks: []Approval{want}},
	}
	for name, request := range requests {
		for _, replace := range []bool{false, true} {
			merged, changed, err := Merge(saved, request, replace)
			if err != nil {
				t.Errorf("%s, replace %v: %v", name, replace, err)
				continue
			}
			if !merged.Policy.equal(&wide) {
				t.Errorf("%s, replace %v: the saved policy became %+v", name, replace, merged.Policy)
			}
			if changed != (len(request.Networks) > 0) || len(merged.Networks) != len(request.Networks) {
				t.Errorf("%s, replace %v: changed %v, networks %d", name, replace, changed, len(merged.Networks))
			}
			if _, _, _, err := merged.Grant(want.Interface, &want); err != nil {
				t.Errorf("%s, replace %v: the network is not granted: %v", name, replace, err)
			}
		}
	}
}
