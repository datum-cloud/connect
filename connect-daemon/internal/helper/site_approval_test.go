package helper

import (
	"fmt"
	"strings"
	"testing"
)

func siteApproval() Approval {
	a := testApproval()
	a.Site = &SiteApproval{
		Interface:      "ds0123456789",
		LocalNetworks:  prefixes("192.168.1.0/24"),
		RemoteNetworks: prefixes("10.0.5.0/24", "10.0.6.0/24"),
		MTU:            1380,
	}
	return a
}

func TestApprovalSiteValidate(t *testing.T) {
	tests := []struct {
		name   string
		change func(*SiteApproval)
		ok     bool
	}{
		{"valid", func(*SiteApproval) {}, true},
		{"local networks alone", func(s *SiteApproval) { s.RemoteNetworks = nil }, true},
		{"smallest MTU", func(s *SiteApproval) { s.MTU = 1260 }, true},

		{"no local network", func(s *SiteApproval) { s.LocalNetworks = nil }, false},
		{"MTU above the attachment's less 20", func(s *SiteApproval) { s.MTU = 1381 }, false},
		{"MTU below 1260", func(s *SiteApproval) { s.MTU = 1259 }, false},
		{"another attachment's name", func(s *SiteApproval) { s.Interface = "ds0123456780" }, false},
		{"a LAN interface", func(s *SiteApproval) { s.Interface = "eth0" }, false},
		{"the attachment's own name", func(s *SiteApproval) { s.Interface = "dc0123456789" }, false},
		{"path in name", func(s *SiteApproval) { s.Interface = "ds/../eth0" }, false},
		{"default route", func(s *SiteApproval) { s.LocalNetworks = prefixes("0.0.0.0/0") }, false},
		{"wider than a /8", func(s *SiteApproval) { s.RemoteNetworks = prefixes("10.0.0.0/7") }, false},
		{"unmasked", func(s *SiteApproval) { s.LocalNetworks = prefixes("192.168.1.1/24") }, false},
		{"IPv6", func(s *SiteApproval) { s.LocalNetworks = prefixes("fd00::/64") }, false},
		{"loopback", func(s *SiteApproval) { s.RemoteNetworks = prefixes("127.0.0.0/8") }, false},
		{"multicast", func(s *SiteApproval) { s.RemoteNetworks = prefixes("224.0.0.0/8") }, false},
		{"tunnel addresses", func(s *SiteApproval) { s.LocalNetworks = prefixes("192.0.0.0/24") }, false},
		{"local and remote overlap", func(s *SiteApproval) { s.RemoteNetworks = prefixes("192.168.0.0/16") }, false},
		{"duplicate", func(s *SiteApproval) { s.LocalNetworks = prefixes("192.168.1.0/24", "192.168.1.0/24") }, false},
		{"too many networks", func(s *SiteApproval) {
			s.RemoteNetworks = nil
			for i := range 33 {
				s.RemoteNetworks = append(s.RemoteNetworks, prefixes(fmt.Sprintf("10.0.%d.0/24", i))...)
			}
		}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a := siteApproval()
			tt.change(a.Site)
			if err := a.Validate(); (err == nil) != tt.ok {
				t.Fatalf("Validate = %v, want ok %v", err, tt.ok)
			}
		})
	}
}

func TestConfigAllowsOneSite(t *testing.T) {
	other := siteApproval()
	other.Interface = "dcabcdefabcd"
	other.AddressPrefixes = prefixes("fd20:db8:4d::6:0:0/96")
	other.Routes = prefixes("fd20:db8:4d::/48")
	other.Site.Interface = "dsabcdefabcd"
	if err := testConfig(siteApproval(), other).Validate(); err == nil {
		t.Error("two site approvals were accepted")
	}
	other.Site = nil
	if err := testConfig(siteApproval(), other).Validate(); err != nil {
		t.Errorf("one site approval: %v", err)
	}
}

func TestApprovalFileSite(t *testing.T) {
	const file = `{"version":1,"allowed_uid":1000,"networks":[{"interface_name":"dc0123456789",` +
		`"address_prefixes":["fd20:db8:4c::6:0:0/96"],"routes":["fd20:db8:4c::/48","fd53::53/128"],"mtu":1400,` +
		`"site":{"interface_name":"ds0123456789","local_networks":["192.168.1.0/24"],` +
		`"remote_networks":["10.0.5.0/24","10.0.6.0/24"],"mtu":1380}}]}`
	cfg, err := ParseConfig([]byte(file))
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.Networks[0]; !got.equal(siteApproval()) {
		t.Errorf("parsed %+v", got)
	}
	if _, err := ParseConfig([]byte(strings.Replace(file, `"mtu":1380`, `"mtu":1380,"nat":true`, 1))); err == nil {
		t.Error("an unknown site field was accepted")
	}
	data, err := marshalConfig(testConfig(siteApproval()))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"site": {`) || !strings.Contains(string(data), `"interface_name": "ds0123456789"`) {
		t.Errorf("written without its site: %s", data)
	}
	if data, _ := marshalConfig(testConfig(testApproval())); strings.Contains(string(data), "site") {
		t.Errorf("an approval without site routing was written with a site member: %s", data)
	}
	if _, _, err := Merge(testConfig(testApproval()), testConfig(siteApproval()), false); err == nil {
		t.Error("Merge added site routing to an existing approval without -replace")
	}
}
