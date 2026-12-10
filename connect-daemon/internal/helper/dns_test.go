//go:build linux || darwin

package helper

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"go.datum.net/connect-daemon/internal/hostdns"
)

func dnsApproval() Approval {
	a := testApproval()
	a.DNS = &DNS{Resolver: netip.MustParseAddr("fd53::53"), Domains: []string{"datum.internal"}}
	return a
}

func TestApprovalDNSValidate(t *testing.T) {
	tests := []struct {
		name   string
		change func(*Approval)
		want   string
	}{
		{"resolver and one domain", func(*Approval) {}, ""},
		{"no dns", func(a *Approval) { a.DNS = nil }, ""},
		{"resolver outside the routes", func(a *Approval) { a.DNS.Resolver = netip.MustParseAddr("fd99::53") }, "outside the approved routes"},
		{"IPv4 resolver", func(a *Approval) { a.DNS.Resolver = netip.MustParseAddr("10.0.0.53") }, "not an IPv6 address"},
		{"no resolver", func(a *Approval) { a.DNS.Resolver = netip.Addr{} }, "resolver address is required"},
		{"no domains", func(a *Approval) { a.DNS.Domains = nil }, "at least one domain"},
		{"root domain", func(a *Approval) { a.DNS.Domains = []string{"."} }, "empty label"},
		{"top-level domain", func(a *Approval) { a.DNS.Domains = []string{"com"} }, "at least two labels"},
		{"option as a domain", func(a *Approval) { a.DNS.Domains = []string{"--help.internal"} }, "starts or ends with a hyphen"},
	}
	for _, tt := range tests {
		a := dnsApproval()
		tt.change(&a)
		err := a.Validate()
		switch {
		case tt.want == "" && err != nil:
			t.Errorf("%s: %v", tt.name, err)
		case tt.want != "" && (err == nil || !strings.Contains(err.Error(), tt.want)):
			t.Errorf("%s: err = %v, want one containing %q", tt.name, err, tt.want)
		}
	}
}

func TestApprovalFileDNS(t *testing.T) {
	const file = `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dc0123456789",` +
		`"address_prefixes":["fd20:db8:4c::6:0:0/96"],"routes":["fd20:db8:4c::/48","fd53::53/128"],"mtu":1400,` +
		`"dns":{"resolver":"fd53::53","domains":["datum.internal"]}}]}`
	cfg, err := ParseConfig([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Networks[0]; !got.equal(dnsApproval()) {
		t.Errorf("parsed %+v", got)
	}
	// The file stays strict inside dns, and a file without dns is unchanged.
	if _, err := ParseConfig([]byte(strings.Replace(file, `"domains"`, `"search":[],"domains"`, 1))); err == nil {
		t.Error("an unknown dns field was accepted")
	}
	data, err := marshalConfig(testConfig(testApproval()))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "dns") {
		t.Errorf("an approval without DNS was written with a dns member: %s", data)
	}
	// Adding DNS to an approval is a change an administrator must confirm.
	if _, _, err := Merge(testConfig(testApproval()), testConfig(dnsApproval()), false); err == nil {
		t.Error("Merge added DNS to an existing approval without -replace")
	}
	if merged, changed, err := Merge(testConfig(testApproval()), testConfig(dnsApproval()), true); err != nil || !changed || merged.Networks[0].DNS == nil {
		t.Errorf("Merge with replace: %+v, %v, %v", merged, changed, err)
	}
}

func TestDNSAppliedOnlyWhenApprovedAndRouted(t *testing.T) {
	const name = "dc0123456789"
	routed := testNetwork()
	unrouted := testNetwork()
	unrouted.Routes = prefixes("fd20:db8:4c::/48")
	tests := []struct {
		name     string
		approval Approval
		first    bool // apply the routed network before the one under test
		network  func() []netip.Prefix
		warning  string
		calls    []string
	}{
		{
			name: "approved and routed", approval: dnsApproval(), network: func() []netip.Prefix { return routed.Routes },
			calls: []string{"apply " + name + " fd20:db8:4c::6:0:1", "dns " + name + " fd53::53 datum.internal"},
		},
		{
			name: "not approved", approval: testApproval(), network: func() []netip.Prefix { return routed.Routes },
			calls: []string{"apply " + name + " fd20:db8:4c::6:0:1"},
		},
		{
			name: "approved and not routed", approval: dnsApproval(), network: func() []netip.Prefix { return unrouted.Routes },
			warning: "does not route the approved resolver fd53::53",
			calls:   []string{"apply " + name + " fd20:db8:4c::6:0:1"},
		},
		{
			name: "route withdrawn mid-session", approval: dnsApproval(), first: true, network: func() []netip.Prefix { return unrouted.Routes },
			warning: "does not route the approved resolver",
			calls: []string{
				"apply " + name + " fd20:db8:4c::6:0:1", "dns " + name + " fd53::53 datum.internal",
				"apply " + name + " fd20:db8:4c::6:0:1", "cleardns " + name,
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := startHarness(t, tt.approval)
			s := h.open(name)
			if tt.first {
				if err := s.Apply(routed); err != nil || s.Warning() != "" {
					t.Fatalf("first Apply: %v, warning %q", err, s.Warning())
				}
			}
			nw := testNetwork()
			nw.Routes = tt.network()
			if err := s.Apply(nw); err != nil {
				t.Fatalf("Apply: %v", err)
			}
			if got := s.Warning(); (tt.warning == "") != (got == "") || !strings.Contains(got, tt.warning) {
				t.Errorf("warning = %q, want one containing %q", got, tt.warning)
			}
			var got []string
			for _, call := range h.backend.calls() {
				if !strings.HasPrefix(call, "remove ") && !strings.HasPrefix(call, "create ") && !strings.HasPrefix(call, "nft ") {
					got = append(got, call)
				}
			}
			if !slices.Equal(got, tt.calls) {
				t.Errorf("backend calls = %q, want %q", got, tt.calls)
			}
		})
	}
}

func TestDNSClearedOnClearAndTeardown(t *testing.T) {
	const name = "dc0123456789"
	t.Run("clear", func(t *testing.T) {
		h := startHarness(t, dnsApproval())
		s := h.open(name)
		if err := s.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		if err := s.Clear(testNetwork()); err != nil {
			t.Fatal(err)
		}
		calls := h.backend.calls()
		dns, network := slices.Index(calls, "cleardns "+name), slices.Index(calls, "clear "+name+" fd20:db8:4c::6:0:1")
		if dns < 0 || network < 0 || dns > network {
			t.Errorf("DNS must be cleared before the network: %q", calls)
		}
		// A second clear has nothing left to remove.
		if err := s.Clear(testNetwork()); err != nil {
			t.Fatal(err)
		}
		if again := h.backend.calls(); len(again) != len(calls) {
			t.Errorf("a second clear reached the backend: %q", again[len(calls):])
		}
	})
	t.Run("session teardown", func(t *testing.T) {
		h := startHarness(t, dnsApproval())
		s := h.open(name)
		if err := s.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		s.Close()
		h.backend.wait(t, "cleardns "+name)
		h.backend.wait(t, "clear "+name+" fd20:db8:4c::6:0:1")
		h.backend.wait(t, "delete "+name)
	})
	t.Run("without DNS nothing is cleared", func(t *testing.T) {
		h := startHarness(t, testApproval())
		s := h.open(name)
		if err := s.Apply(testNetwork()); err != nil {
			t.Fatal(err)
		}
		if err := s.Clear(testNetwork()); err != nil {
			t.Fatal(err)
		}
		if calls := h.backend.calls(); slices.Contains(calls, "cleardns "+name) {
			t.Errorf("host DNS was touched without an approval for it: %q", calls)
		}
	})
}

func TestDNSFailureIsAWarning(t *testing.T) {
	const name = "dc0123456789"
	unsupported := &hostdns.UnsupportedError{
		Reason:   "/etc/resolv.conf lists nameserver 192.0.2.1",
		Resolver: netip.MustParseAddr("fd53::53"),
		Domains:  []string{"datum.internal"},
	}
	tests := []struct {
		name    string
		err     error
		warning string
		cleared bool
	}{
		{"unsupported host", unsupported, "configure the host's resolver by hand to send queries for datum.internal to [fd53::53]:53", false},
		{"resolvectl failed", errors.New("resolvectl: exit status 1"), "configure the host's resolver by hand to send queries for datum.internal to [fd53::53]:53", true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := startHarnessWith(t, func(h *harness) { h.backend.dnsErr = tt.err }, dnsApproval())
			s := h.open(name)
			if err := s.Apply(testNetwork()); err != nil {
				t.Fatalf("a DNS failure failed the apply: %v", err)
			}
			if got := s.Warning(); !strings.Contains(got, tt.warning) {
				t.Errorf("warning = %q, want one containing %q", got, tt.warning)
			}
			if got := slices.Contains(h.backend.calls(), "cleardns "+name); got != tt.cleared {
				t.Errorf("host DNS cleared after the failure = %v, want %v", got, tt.cleared)
			}
			status, err := h.client.Inspect(t.Context())
			if err != nil || len(status.Active) != 1 || status.Active[0].Network == nil {
				t.Errorf("the network is not applied: %+v, %v", status, err)
			}
			if err := s.Clear(testNetwork()); err != nil || s.Warning() != "" {
				t.Errorf("Clear: %v, warning %q", err, s.Warning())
			}
		})
	}
}
