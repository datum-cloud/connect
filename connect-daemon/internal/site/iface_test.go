package site

import (
	"fmt"
	"net/netip"
	"reflect"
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
		Routes:    pfxs("10.0.5.0/24", "10.0.6.0/24"),
		Requires:  []Sysctl{{Key: "net.ipv4.ip_forward", Value: "1"}},
		Filter:    want,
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
		{name: "no remote network", change: func(i *Interface) { i.Routes = nil }},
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

func TestASiteInterfaceCarriesOnlyItsOwnHostsToTheOtherSites(t *testing.T) {
	iface := NewInterface(testAttachment, 1280, pfxs("192.168.1.0/24"), pfxs("10.0.5.0/24"))
	// The helper's test vector: a 40 byte TCP packet with no checksums.
	base := func() []byte {
		packet := make([]byte, 40)
		packet[0], packet[3], packet[8], packet[9] = 0x45, 40, 64, protoTCP
		copy(packet[12:16], []byte{192, 168, 1, 10})
		copy(packet[16:20], []byte{10, 0, 5, 20})
		return packet
	}
	edit := func(change func([]byte)) []byte {
		packet := base()
		change(packet)
		return packet
	}
	answer := edit(func(p []byte) {
		copy(p[12:16], []byte{10, 0, 5, 20})
		copy(p[16:20], []byte{192, 168, 1, 10})
	})
	echo := make([]byte, 28)
	echo[0], echo[3], echo[8], echo[9], echo[20] = 0x45, 28, 64, protoICMP, 8
	copy(echo[12:16], []byte{192, 168, 1, 10})
	copy(echo[16:20], []byte{10, 0, 5, 20})
	unreachable := append([]byte{}, echo...)
	unreachable[20] = 3

	tests := []struct {
		name    string
		packet  []byte
		sending bool
		want    bool
	}{
		{"a host of this site to another site", base(), true, true},
		{"the same packet arriving", base(), false, false},
		{"the answer arriving", answer, false, true},
		{"the answer leaving", answer, true, false},
		{"a host outside the site", edit(func(p []byte) { p[14] = 2 }), true, false},
		{"a destination outside the other sites", edit(func(p []byte) { p[18] = 6 }), true, false},
		{"UDP", edit(func(p []byte) { p[9] = protoUDP }), true, true},
		{"an ICMP echo", echo, true, true},
		{"another ICMP type", unreachable, true, false},
		{"another protocol", edit(func(p []byte) { p[9] = 47 }), true, false},
		{"IPv4 options", edit(func(p []byte) { p[0] = 0x46 }), true, false},
		{"a wrong length", edit(func(p []byte) { p[3] = 41 }), true, false},
		{"a fragment", edit(func(p []byte) { p[6] = 0x20 }), true, false},
		{"a later fragment", edit(func(p []byte) { p[7] = 1 }), true, false},
		{"the reserved flag", edit(func(p []byte) { p[6] = 0x80 }), true, false},
		{"don't fragment", edit(func(p []byte) { p[6] = 0x40 }), true, true},
		{"time to live ran out", edit(func(p []byte) { p[8] = 0 }), true, false},
		{"too short", base()[:19], true, false},
		{"IPv6", make([]byte, 40), true, false},
		{"empty", nil, true, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := iface.Permits(tt.packet, tt.sending); got != tt.want {
				t.Errorf("Permits = %v, want %v", got, tt.want)
			}
		})
	}
}
