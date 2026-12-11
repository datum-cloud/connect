package helper

import (
	"errors"
	"slices"
	"testing"

	wgtun "golang.zx2c4.com/wireguard/tun"
)

// recordingDevice records what reaches the utun and fails the write of the
// packet at failAt, if set.
type recordingDevice struct {
	wgtun.Device
	written [][]byte
	failAt  int
}

func (d *recordingDevice) Write(bufs [][]byte, offset int) (int, error) {
	for i, b := range bufs {
		if d.failAt >= 0 && len(d.written) == d.failAt {
			return i, errors.New("no buffer space")
		}
		d.written = append(d.written, b[offset:])
	}
	return len(bufs), nil
}

func ipv6Packet(next byte) []byte {
	p := make([]byte, 48)
	p[0] = 0x60
	p[6] = next
	return p
}

// fragmentPacket is an IPv6 packet with a fragment header whose next
// header is next.
func fragmentPacket(next byte) []byte {
	p := ipv6Packet(44)
	p[40] = next
	return p
}

func icmpv6Packet(typ byte) []byte {
	p := ipv6Packet(58)
	p[40] = typ
	return p
}

func TestDirectTransportOnly(t *testing.T) {
	const offset = 4
	withOffset := func(p []byte) []byte { return append(make([]byte, offset), p...) }
	ipv4 := make([]byte, 40)
	ipv4[0] = 0x45
	ipv4[9] = 6
	packets := map[string]struct {
		pkt  []byte
		pass bool
	}{
		"tcp":             {ipv6Packet(6), true},
		"udp":             {ipv6Packet(17), true},
		"echo request":    {icmpv6Packet(128), true},
		"echo reply":      {icmpv6Packet(129), true},
		"unreachable":     {icmpv6Packet(1), true},
		"too big":         {icmpv6Packet(2), true},
		"time exceeded":   {icmpv6Packet(3), true},
		"param problem":   {icmpv6Packet(4), true},
		"icmpv6 type 0":   {icmpv6Packet(0), false},
		"neighbor solic":  {icmpv6Packet(135), false},
		"redirect":        {icmpv6Packet(137), false},
		"icmpv6 type 255": {icmpv6Packet(255), false},
		"icmpv6 no type":  {ipv6Packet(58)[:40], false},
		"hop-by-hop":      {ipv6Packet(0), false},
		"routing header":  {ipv6Packet(43), false},
		"fragment":        {ipv6Packet(44), false},
		"udp fragment":    {fragmentPacket(17), true},
		"tcp fragment":    {fragmentPacket(6), true},
		"icmpv6 fragment": {fragmentPacket(58), false},
		"hbh fragment":    {fragmentPacket(0), false},
		"short fragment":  {fragmentPacket(17)[:47], false},
		"esp":             {ipv6Packet(50), false},
		"ah":              {ipv6Packet(51), false},
		"dest options":    {ipv6Packet(60), false},
		"no next header":  {ipv6Packet(59), false},
		"sctp":            {ipv6Packet(132), false},
		"ipv4":            {ipv4, false},
		"short":           {ipv6Packet(6)[:39], false},
		"empty":           {nil, false},
	}
	for name, tc := range packets {
		dev := &recordingDevice{failAt: -1}
		n, err := directTransportOnly{dev}.Write([][]byte{withOffset(tc.pkt)}, offset)
		if n != 1 || err != nil {
			t.Errorf("%s: Write = %d, %v; want 1, nil", name, n, err)
		}
		if got := len(dev.written) == 1; got != tc.pass {
			t.Errorf("%s: reached the utun %v, want %v", name, got, tc.pass)
		}
	}
}

func TestDirectTransportOnlyBatch(t *testing.T) {
	tcp, hbh, udp := ipv6Packet(6), ipv6Packet(0), ipv6Packet(17)
	batch := [][]byte{hbh, tcp, hbh, udp, hbh}

	dev := &recordingDevice{failAt: -1}
	n, err := directTransportOnly{dev}.Write(batch, 0)
	if n != len(batch) || err != nil {
		t.Fatalf("Write = %d, %v", n, err)
	}
	if !slices.EqualFunc(dev.written, [][]byte{tcp, udp}, func(a, b []byte) bool { return &a[0] == &b[0] }) {
		t.Errorf("wrote %d packets, want the TCP and UDP ones", len(dev.written))
	}

	// The UDP packet, batch index 3, fails: the caller learns that 3
	// packets were handled before it.
	dev = &recordingDevice{failAt: 1}
	n, err = directTransportOnly{dev}.Write(batch, 0)
	if n != 3 || err == nil {
		t.Errorf("Write with a failure = %d, %v; want 3 and the error", n, err)
	}
}
