package helper

import (
	"fmt"

	wgtun "golang.zx2c4.com/wireguard/tun"

	"go.datum.net/connect-go"
)

// wrapDevice turns the TUN descriptor the helper passed into a device.
//
// It does not use connect-go's tun.FromFD. On Linux that sets the
// interface's MTU through SIOCSIFMTU, which needs CAP_NET_ADMIN, and the
// daemon has none: the helper sets the MTU instead. The device this returns
// reads and writes the same way but changes nothing on the interface and
// reports no link events, which connect-go does not use.
func wrapDevice(fd, mtu int) (connect.Device, error) {
	dev, _, err := wgtun.CreateUnmonitoredTUNFromFD(fd)
	if err != nil {
		return nil, fmt.Errorf("helper: wrap TUN descriptor: %w", err)
	}
	return dev, nil
}
