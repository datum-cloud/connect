//go:build !linux

package hostdns

import (
	"context"
	"runtime"
)

// Apply validates cfg and then returns an error matching ErrUnsupported,
// because host DNS setup is only built for Linux.
func Apply(_ context.Context, cfg Config) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	return &UnsupportedError{
		Reason:   "host DNS setup is only available on Linux, not " + runtime.GOOS,
		Resolver: cfg.Resolver,
		Domains:  append([]string(nil), cfg.Domains...),
	}
}

// Clear validates the interface name and then returns an error matching
// ErrUnsupported, because host DNS setup is only built for Linux.
func Clear(_ context.Context, iface string) error {
	if err := validateInterface(iface); err != nil {
		return err
	}
	return &UnsupportedError{Reason: "host DNS setup is only available on Linux, not " + runtime.GOOS}
}
