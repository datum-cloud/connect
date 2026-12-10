//go:build linux

package hostdns

import (
	"context"
	"errors"
	"net"
	"os"
	"os/exec"
	"syscall"
	"time"
)

// commandTimeout bounds one resolvectl call.
const commandTimeout = 10 * time.Second

// Apply sends queries for cfg.Domains to cfg.Resolver over cfg.Interface and
// leaves all other DNS alone. Calling it again with the same or a new Config
// replaces the interface's settings. It needs root.
//
// It returns an error matching ErrInvalidConfig for a bad Config and one
// matching ErrUnsupported when systemd-resolved is not the host's active
// resolver.
func Apply(ctx context.Context, cfg Config) error {
	return manager{sys: linuxSystem{}}.apply(ctx, cfg)
}

// Clear removes what Apply set on the interface. It succeeds when there is
// nothing to remove, including when the interface is already gone.
func Clear(ctx context.Context, iface string) error {
	return manager{sys: linuxSystem{}}.clear(ctx, iface)
}

type linuxSystem struct{}

func (linuxSystem) ReadFile(path string) ([]byte, error) { return os.ReadFile(path) }

func (linuxSystem) Executable(path string) bool {
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0
}

func (linuxSystem) InterfaceExists(name string) (bool, error) {
	_, err := net.InterfaceByName(name)
	if err == nil {
		return true, nil
	}
	// The net package reports a missing interface with an unexported
	// error, or with ENODEV or ENXIO from the kernel.
	var op *net.OpError
	if errors.Is(err, syscall.ENODEV) || errors.Is(err, syscall.ENXIO) ||
		errors.As(err, &op) && op.Err != nil && op.Err.Error() == "no such network interface" {
		return false, nil
	}
	return false, err
}

func (linuxSystem) Run(ctx context.Context, argv []string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	// A fixed environment keeps the caller's from steering resolvectl.
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin", "SYSTEMD_PAGER="}
	cmd.WaitDelay = time.Second
	return cmd.CombinedOutput()
}
