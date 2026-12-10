//go:build !linux && !darwin

package helper

import (
	"go.datum.net/connect-go"
	"go.datum.net/connect-go/tun"
)

// wrapDevice turns the TUN descriptor the helper passed into a device.
func wrapDevice(fd, mtu int) (connect.Device, error) { return tun.FromFD(fd, mtu) }
