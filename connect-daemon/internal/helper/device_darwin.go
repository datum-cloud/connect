package helper

import (
	"fmt"
	"os"
	"slices"

	"golang.org/x/sys/unix"
	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
)

// wrapDevice turns the utun descriptor the helper passed into a device.
//
// It does not use connect-go's tun.FromFD, which sets the interface's MTU
// through SIOCSIFMTU. That needs root, which the daemon does not have; the
// helper sets the MTU instead. wireguard-go's CreateTUNFromFile with an MTU
// of 0 changes nothing on the interface: it reads the interface's name from
// the descriptor and watches a routing socket, neither of which needs
// privileges.
//
// The device also drops any packet bound for the host that is not IPv6
// with TCP, UDP or ICMPv6 directly after the header, or a fragment of TCP
// or UDP. See directTransportOnly.
func wrapDevice(fd, mtu int) (connect.Device, error) {
	// As tun.FromFD does: a non-blocking descriptor is polled by Go's
	// runtime, so the device supports read deadlines.
	if err := unix.SetNonblock(fd, true); err != nil {
		unix.Close(fd)
		return nil, fmt.Errorf("helper: wrap utun descriptor: %w", err)
	}
	dev, err := wgtun.CreateTUNFromFile(os.NewFile(uintptr(fd), "utun"), 0)
	if err != nil {
		return nil, fmt.Errorf("helper: wrap utun descriptor: %w", err)
	}
	return directTransportOnly{dev}, nil
}

// directTransportOnly drops, before they reach the host, packets with an
// IPv6 extension header other than a fragment header naming TCP or UDP, of
// any version or protocol other than IPv6 with TCP, UDP or ICMPv6, and
// ICMPv6 messages of a type the filter does not admit.
//
// On Linux the helper's nftables filter drops these in the kernel. pf,
// which filters the utun interface on macOS, walks past hop-by-hop,
// destination options and authentication headers to the protocol after
// them and has no rule that matches the headers themselves, and cannot
// match ICMPv6 type 255 (see pfICMPv6TypeAny), so this check stands in for
// that part of the filter. It guards against a gateway or a peer in the
// network sending them, not against this process: the kernel filter alone
// does that.
type directTransportOnly struct {
	wgtun.Device
}

// directTransport reports whether pkt is an IPv6 packet whose next header
// is TCP (6), UDP (17), ICMPv6 (58) of an admitted type, or a fragment
// header (44) whose next header is TCP or UDP.
func directTransport(pkt []byte) bool {
	if len(pkt) < 40 || pkt[0]>>4 != 6 {
		return false
	}
	switch pkt[6] {
	case unix.IPPROTO_TCP, unix.IPPROTO_UDP:
		return true
	case unix.IPPROTO_FRAGMENT:
		return len(pkt) >= 48 && (pkt[40] == unix.IPPROTO_TCP || pkt[40] == unix.IPPROTO_UDP)
	case unix.IPPROTO_ICMPV6:
		return len(pkt) > 40 && slices.Contains(admittedICMPv6Types, int(pkt[40]))
	}
	return false
}

// Write writes the packets that pass and counts the others as written, so
// a dropped packet does not end the caller's batch with an error.
func (d directTransportOnly) Write(bufs [][]byte, offset int) (int, error) {
	pass := make([][]byte, 0, len(bufs))
	index := make([]int, 0, len(bufs))
	for i, buf := range bufs {
		if len(buf) >= offset && directTransport(buf[offset:]) {
			pass = append(pass, buf)
			index = append(index, i)
		}
	}
	if len(pass) == 0 {
		return len(bufs), nil
	}
	n, err := d.Device.Write(pass, offset)
	if err != nil {
		// Report how many of bufs come before the first that was not
		// written.
		if n < len(index) {
			return index[n], err
		}
		return len(bufs), err
	}
	return len(bufs), nil
}
