package site

import (
	"fmt"
	"net/netip"
	"reflect"
	"strings"
	"testing"
)

const testAttachment = "dc0123456789"

func testInterface() Interface {
	return NewInterface(testAttachment, 1280, pfxs("192.168.1.0/24"), pfxs("10.0.5.0/24", "10.0.6.0/24"))
}

func TestASiteInterfaceAsksForAnApprovalTheHelperAccepts(t *testing.T) {
	got := testInterface()
	want := Interface{
		Name:    "ds0123456789",
		Address: pfx("192.0.0.2/32"),
		Peer:    pfx("192.0.0.1/32"),
		MTU:     1260,
		Routes:  pfxs("10.0.5.0/24", "10.0.6.0/24"),
		Local:   pfxs("192.168.1.0/24"),
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("NewInterface = %+v, want %+v", got, want)
	}
	if err := got.Validate(testAttachment, 1280); err != nil {
		t.Errorf("Validate: %v", err)
	}
	setup := got.Setup()
	wantSetup := Setup{
		Link:      Link{Name: "ds0123456789", MTU: 1260},
		Addresses: pfxs("192.0.0.2/32"),
		Routes:    pfxs("10.0.5.0/24", "10.0.6.0/24", "192.0.0.1/32"),
		Sysctls: []Sysctl{
			{Key: "net.ipv4.conf.ds0123456789.forwarding", Value: "1"},
			{Key: "net.ipv6.conf.ds0123456789.disable_ipv6", Value: "1"},
		},
		ForwardingFor: pfxs("192.168.1.0/24"),
		Table:         "datum_connect_ds0123456789",
		Ruleset: `table inet datum_connect_ds0123456789
delete table inet datum_connect_ds0123456789
table inet datum_connect_ds0123456789 {
	chain admit {
		meta nfproto != ipv4 drop
		ip hdrlength != 5 drop
		ip frag-off & 0xbfff != 0 drop
		ip saddr 192.0.0.1 ip daddr { 192.168.1.0/24 } ip protocol { 6, 17 } accept
		ip saddr 192.0.0.1 ip daddr { 192.168.1.0/24 } icmp type { echo-request, destination-unreachable, time-exceeded } accept
		ip saddr { 10.0.5.0/24, 10.0.6.0/24 } ip daddr { 192.168.1.0/24 } ip protocol { 6, 17 } accept
		ip saddr { 10.0.5.0/24, 10.0.6.0/24 } ip daddr { 192.168.1.0/24 } icmp type { echo-request, echo-reply } accept
		drop
	}
	chain prerouting {
		type filter hook prerouting priority -450; policy accept;
		iifname "ds0123456789" jump admit
	}
	chain input {
		type filter hook input priority -450; policy accept;
		iifname "ds0123456789" drop
	}
	chain forward {
		type filter hook forward priority -450; policy accept;
		iifname "ds0123456789" jump admit
	}
	chain postrouting {
		type nat hook postrouting priority 100; policy accept;
		iifname "ds0123456789" oifname != "ds0123456789" ip saddr 192.0.0.1 ip daddr { 192.168.1.0/24 } masquerade
	}
}
`,
		RulesetRemoval: "table inet datum_connect_ds0123456789\ndelete table inet datum_connect_ds0123456789\n",
		Filter:         want,
	}
	if !reflect.DeepEqual(setup, wantSetup) {
		t.Errorf("Setup = %+v, want %+v", setup, wantSetup)
	}
}

func TestValidateRefusesWhatTheHelperAndThePluginRefuse(t *testing.T) {
	many := func(n int) []netip.Prefix {
		out := make([]netip.Prefix, n)
		for i := range out {
			out[i] = pfx(fmt.Sprintf("10.1.%d.0/24", i))
		}
		return out
	}
	tests := []struct {
		name       string
		attachment string
		mtu        int
		change     func(*Interface)
		ok         bool
	}{
		{name: "the interface as built", ok: true},
		{name: "the widest networks", change: func(i *Interface) { i.Routes = pfxs("10.0.0.0/8") }, ok: true},
		{name: "host routes", change: func(i *Interface) { i.Routes = pfxs("10.0.5.20/32") }, ok: true},
		{name: "32 networks", change: func(i *Interface) { i.Routes = many(31) }, ok: true},
		{name: "the largest attachment MTU", mtu: 1500, change: func(i *Interface) { i.MTU = 1480 }, ok: true},

		// The plugin's cases.
		{name: "another interface", change: func(i *Interface) { i.Name = "ds9999999999" }},
		{name: "another address", change: func(i *Interface) { i.Address = pfx("192.168.1.1/32") }},
		{name: "another peer address", change: func(i *Interface) { i.Peer = pfx("10.0.5.1/32") }},
		{name: "an MTU the VPC cannot fit", change: func(i *Interface) { i.MTU = 1280 }},
		// Unlike the plugin: forwarding to this site alone needs the interface.
		{name: "no remote network", change: func(i *Interface) { i.Routes = nil }, ok: true},
		{name: "no local network", change: func(i *Interface) { i.Local = nil }},
		{name: "an IPv6 route", change: func(i *Interface) { i.Routes = pfxs("fd20:27::/48") }},
		{name: "a default route", change: func(i *Interface) { i.Routes = pfxs("0.0.0.0/0") }},
		{name: "an unmasked network", change: func(i *Interface) { i.Routes = pfxs("10.0.5.1/24") }},
		{name: "overlapping sides", change: func(i *Interface) { i.Routes = pfxs("192.168.0.0/16") }},
		{name: "a loopback network", change: func(i *Interface) { i.Routes = pfxs("127.0.0.0/8") }},
		{name: "a multicast network", change: func(i *Interface) { i.Routes = pfxs("224.0.0.0/8") }},
		{name: "a link-local network", change: func(i *Interface) { i.Routes = pfxs("169.254.0.0/16") }},
		{name: "its own tunnel addresses", change: func(i *Interface) { i.Routes = pfxs("192.0.0.0/24") }},
		{name: "an attachment that is not a managed interface", attachment: "dc", change: func(i *Interface) { i.Name = "ds" }},
		{name: "an MTU no interface can have", mtu: 65535, change: func(i *Interface) { i.MTU = 65515 }},

		// The helper's and the daemon's.
		{name: "an attachment with upper case digits", attachment: "dc0123456ABC", change: func(i *Interface) { i.Name = "ds0123456ABC" }},
		{name: "an attachment with a longer name", attachment: "dc01234567890", change: func(i *Interface) { i.Name = "ds01234567890" }},
		{name: "an attachment MTU below IPv6's", mtu: 1279, change: func(i *Interface) { i.MTU = 1259 }},
		{name: "an attachment MTU above Ethernet's", mtu: 1501, change: func(i *Interface) { i.MTU = 1481 }},
		{name: "a network wider than a /8", change: func(i *Interface) { i.Routes = pfxs("10.0.0.0/7") }},
		{name: "33 networks", change: func(i *Interface) { i.Routes = many(32) }},
		{name: "overlap within one side", change: func(i *Interface) { i.Routes = pfxs("10.0.5.0/24", "10.0.5.128/25") }},
		{name: "the same network twice", change: func(i *Interface) { i.Local = pfxs("192.168.1.0/24", "192.168.1.0/24") }},
		{name: "a network that ends in multicast", change: func(i *Interface) { i.Routes = pfxs("192.0.0.0/2") }},
		{name: "a reserved network", change: func(i *Interface) { i.Routes = pfxs("240.0.0.0/8") }},
		{name: "the zero network", change: func(i *Interface) { i.Routes = pfxs("0.0.0.0/8") }},
		{name: "a local network over the tunnel addresses", change: func(i *Interface) { i.Local = pfxs("192.0.0.2/32") }},
		{name: "an IPv4-mapped IPv6 network", change: func(i *Interface) { i.Routes = pfxs("::ffff:10.0.5.0/120") }},
		{name: "an invalid network", change: func(i *Interface) { i.Routes = []netip.Prefix{{}} }},
		{name: "a wider address", change: func(i *Interface) { i.Address = pfx("192.0.0.2/29") }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			iface := testInterface()
			if tt.change != nil {
				tt.change(&iface)
			}
			attachment, mtu := tt.attachment, tt.mtu
			if attachment == "" {
				attachment = testAttachment
			}
			if mtu == 0 {
				mtu = 1280
			}
			err := iface.Validate(attachment, mtu)
			if (err == nil) != tt.ok {
				t.Errorf("Validate = %v, want ok %v", err, tt.ok)
			}
		})
	}
}

func TestLastAddress(t *testing.T) {
	for network, want := range map[string]string{
		"10.0.5.0/24":   "10.0.5.255",
		"10.0.0.0/8":    "10.255.255.255",
		"10.0.5.20/32":  "10.0.5.20",
		"10.0.5.128/25": "10.0.5.255",
		"192.0.0.0/2":   "255.255.255.255",
	} {
		if got := lastAddress(pfx(network)); got != ip(want) {
			t.Errorf("lastAddress(%s) = %v, want %s", network, got, want)
		}
	}
}

func TestEveryRuleOfTheSetupMatchesOnlyTheSiteInterface(t *testing.T) {
	iface := NewInterface(testAttachment, 1280, pfxs("192.168.1.0/24", "172.16.0.0/12"), nil)
	setup := iface.Setup()
	lines := strings.Split(strings.TrimSpace(setup.Ruleset), "\n")
	if lines[0] != "table inet "+setup.Table || lines[1] != "delete table inet "+setup.Table || lines[2] != "table inet "+setup.Table+" {" {
		t.Errorf("the ruleset does not replace its own table in one transaction: %q", lines[:3])
	}
	chain, hooked, rules := "", false, 0
	for _, line := range lines[3:] {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "chain "):
			chain, hooked = strings.Fields(line)[1], false
		case strings.HasPrefix(line, "type "):
			hooked = true
		case line == "}" || line == "":
		case hooked:
			rules++
			if !strings.HasPrefix(line, `iifname "ds0123456789" `) {
				t.Errorf("chain %s has a rule that matches packets from other interfaces: %s", chain, line)
			}
		case chain != "admit":
			t.Errorf("a rule outside a hooked chain and admit: %s", line)
		}
		if strings.Contains(line, "jump") && !strings.HasSuffix(line, "jump admit") {
			t.Errorf("a jump to another chain: %s", line)
		}
		if strings.HasSuffix(line, " accept") && chain != "admit" {
			t.Errorf("a hooked chain accepts: %s", line)
		}
		if strings.Contains(line, "masquerade") && !strings.Contains(line, "ip saddr 192.0.0.1 ip daddr { 192.168.1.0/24, 172.16.0.0/12 } masquerade") {
			t.Errorf("the masquerade is wider than the peer address toward this site: %s", line)
		}
	}
	if rules != 4 {
		t.Errorf("%d rules in hooked chains, want 4", rules)
	}
	// Without other sites, nothing but the peer address may write.
	if strings.Contains(setup.Ruleset, "echo-reply") {
		t.Errorf("an interface with no other sites admits their answers:\n%s", setup.Ruleset)
	}
	if got := setup.Routes; len(got) != 1 || got[0] != InterfacePeer {
		t.Errorf("routes %v, want the peer address alone", got)
	}
	if got := RulesetRemoval("ds0123456789"); got != "table inet datum_connect_ds0123456789\ndelete table inet datum_connect_ds0123456789\n" {
		t.Errorf("RulesetRemoval = %q", got)
	}
}

func TestASiteInterfaceCarriesOnlyItsOwnHostsToTheOtherSites(t *testing.T) {
	iface := NewInterface(testAttachment, 1280, pfxs("192.168.1.0/24"), pfxs("10.0.5.0/24"))
	host, far, peer, router := ip("192.168.1.10"), ip("10.0.5.20"), ip("192.0.0.1"), ip("192.168.1.1")
	tcp := func(source, destination netip.Addr) []byte {
		return packet4(source, destination, protoTCP, synBody(4000, 80, nil))
	}
	udp := func(source, destination netip.Addr) []byte {
		return packet4(source, destination, protoUDP, udpBody(4000, 53, nil))
	}
	failure := func(source, destination netip.Addr, kind byte) []byte {
		return icmp4Packet(source, destination, append([]byte{kind, 1, 0, 0, 0, 0, 0, 0}, tcp(peer, host)[:28]...))
	}
	edit := func(packet []byte, change func([]byte)) []byte {
		packet = append([]byte{}, packet...)
		change(packet)
		return packet
	}
	const read, written = true, false
	tests := []struct {
		name    string
		packet  []byte
		sending bool
		want    bool
	}{
		// This site's connections to other sites.
		{"a host of this site to another site", tcp(host, far), read, true},
		{"the same packet written", tcp(host, far), written, false},
		{"the answer written", tcp(far, host), written, true},
		{"the answer read", tcp(far, host), read, false},
		{"a host outside the site", tcp(ip("192.168.2.10"), far), read, false},
		{"a destination outside the other sites", tcp(host, ip("10.0.6.20")), read, false},
		{"UDP to another site", udp(host, far), read, true},
		{"an echo to another site", echo4Packet(host, far, 8, 1, 1, nil), read, true},
		{"an ICMP error to another site", failure(host, far, 3), read, false},
		{"to the interface's own address", tcp(host, ip("192.0.0.2")), read, false},

		// The project network's connections to this site.
		{"from the peer to a host", tcp(peer, host), written, true},
		{"UDP from the peer to a host", udp(peer, host), written, true},
		{"an echo request from the peer", echo4Packet(peer, host, 8, 1, 1, nil), written, true},
		{"an echo reply from the peer", echo4Packet(peer, host, 0, 1, 1, nil), written, false},
		{"an unreachable error from the peer", failure(peer, host, 3), written, true},
		{"a time exceeded error from the peer", failure(peer, host, 11), written, true},
		{"from the peer to another site", tcp(peer, far), written, false},
		{"from the peer to anywhere else", tcp(peer, ip("8.8.8.8")), written, false},
		{"from the peer, read", tcp(peer, host), read, false},
		{"a host answering the peer", tcp(host, peer), read, true},
		{"a host answering the peer over UDP", udp(host, peer), read, true},
		{"an echo reply to the peer", echo4Packet(host, peer, 0, 1, 1, nil), read, true},
		{"an echo request to the peer", echo4Packet(host, peer, 8, 1, 1, nil), read, false},
		{"another site sending to the peer", tcp(far, peer), read, false},
		{"a stranger sending to the peer", tcp(ip("8.8.8.8"), peer), read, false},
		{"to the peer, written", tcp(host, peer), written, false},
		{"an error to the peer from a router", failure(router, peer, 3), read, true},
		{"an error to the peer from outside the site", failure(ip("203.0.113.1"), peer, 11), read, true},
		{"an error to the peer from the peer", failure(peer, peer, 3), read, false},
		{"an error to the peer from a multicast address", failure(ip("224.0.0.1"), peer, 3), read, false},
		{"a redirect to the peer", failure(host, peer, 5), read, false},

		// Shapes nothing carries.
		{"another protocol", edit(tcp(host, far), func(p []byte) { p[9] = 47 }), read, false},
		{"IPv4 options", edit(tcp(host, far), func(p []byte) { p[0] = 0x46 }), read, false},
		{"a wrong length", edit(tcp(host, far), func(p []byte) { p[3]++ }), read, false},
		{"a fragment", edit(tcp(host, far), func(p []byte) { p[6] = 0x20 }), read, false},
		{"a later fragment", edit(tcp(host, far), func(p []byte) { p[6], p[7] = 0, 1 }), read, false},
		{"the reserved flag", edit(tcp(host, far), func(p []byte) { p[6] = 0x80 }), read, false},
		{"no flags", edit(tcp(host, far), func(p []byte) { p[6] = 0 }), read, true},
		{"time to live ran out", edit(tcp(host, far), func(p []byte) { p[8] = 0 }), read, false},
		{"a short ICMP message", packet4(host, far, protoICMP, []byte{8, 0, 0, 0}), read, false},
		{"too short", tcp(host, far)[:19], read, false},
		{"IPv6", make([]byte, 40), read, false},
		{"empty", nil, read, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := iface.Permits(tt.packet, tt.sending); got != tt.want {
				t.Errorf("Permits = %v, want %v", got, tt.want)
			}
		})
	}
}
