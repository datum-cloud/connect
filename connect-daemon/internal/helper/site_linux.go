//go:build linux

package helper

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func (kernelBackend) Nftables(ruleset string) error { return runNft(ruleset) }

func (kernelBackend) ConfigureSite(name string, addresses, routes []netip.Prefix) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("helper: look up %s: %w", name, err)
	}
	for _, address := range addresses {
		if err := netlink.AddrAdd(link, &netlink.Addr{IPNet: ipNet(address)}); err != nil {
			return fmt.Errorf("helper: add %v to %s: %w", address, name, err)
		}
	}
	if err := netlink.LinkSetUp(link); err != nil {
		return fmt.Errorf("helper: bring up %s: %w", name, err)
	}
	for _, route := range routes {
		r := &netlink.Route{LinkIndex: link.Attrs().Index, Dst: ipNet(route), Scope: netlink.SCOPE_LINK}
		if err := netlink.RouteAdd(r); err != nil {
			return fmt.Errorf("helper: route %v through %s: %w", route, name, err)
		}
	}
	return nil
}

// RouteInterfaces returns the interfaces the kernel routes each network's
// first address through, and those of every route in the main table inside
// a network.
func (kernelBackend) RouteInterfaces(networks []netip.Prefix) ([]string, error) {
	var indexes []int
	add := func(r netlink.Route) {
		if r.LinkIndex > 0 {
			indexes = append(indexes, r.LinkIndex)
		}
		for _, hop := range r.MultiPath {
			if hop.LinkIndex > 0 {
				indexes = append(indexes, hop.LinkIndex)
			}
		}
	}
	main, err := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{Table: unix.RT_TABLE_MAIN}, netlink.RT_FILTER_TABLE)
	if err != nil {
		return nil, fmt.Errorf("helper: list routes: %w", err)
	}
	for _, network := range networks {
		found, err := netlink.RouteGet(network.Masked().Addr().AsSlice())
		if err != nil && !errors.Is(err, unix.ENETUNREACH) {
			return nil, fmt.Errorf("helper: route to %v: %w", network, err)
		}
		for _, r := range found {
			add(r)
		}
		for _, r := range main {
			if r.Dst == nil {
				continue
			}
			dst, ok := netipPrefix(r.Dst)
			if ok && dst.Bits() >= network.Bits() && network.Contains(dst.Addr()) {
				add(r)
			}
		}
	}
	var names []string
	for _, index := range indexes {
		link, err := netlink.LinkByIndex(index)
		if err != nil {
			return nil, fmt.Errorf("helper: look up interface %d: %w", index, err)
		}
		if name := link.Attrs().Name; !slices.Contains(names, name) {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names, nil
}

// sysctlName accepts a path below /proc/sys/net the helper may read or
// write: plain names joined by slashes.
var sysctlName = regexp.MustCompile(`^[a-z0-9]+(/[A-Za-z0-9_][A-Za-z0-9_.-]*)+$`)

func sysctlFile(path string) (string, error) {
	if !sysctlName.MatchString(path) || slices.Contains(strings.Split(path, "/"), "..") {
		return "", fmt.Errorf("helper: refusing setting %q", path)
	}
	return filepath.Join("/proc/sys/net", path), nil
}

func (kernelBackend) ReadSysctl(path string) (string, error) {
	file, err := sysctlFile(path)
	if err != nil {
		return "", err
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return "", fmt.Errorf("helper: read %s: %w", path, err)
	}
	return strings.TrimSpace(string(data)), nil
}

func (kernelBackend) WriteSysctl(path, value string) error {
	file, err := sysctlFile(path)
	if err != nil {
		return err
	}
	if err := os.WriteFile(file, []byte(value+"\n"), 0); err != nil {
		return fmt.Errorf("helper: set %s: %w", path, err)
	}
	return nil
}

// recordName accepts the names of the helper's records.
var recordName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,63}\.json$`)

func (b kernelBackend) recordPath(name string) (string, error) {
	if !recordName.MatchString(name) {
		return "", fmt.Errorf("helper: refusing record name %q", name)
	}
	return filepath.Join(b.stateDir, name), nil
}

func (b kernelBackend) SaveRecord(name string, data []byte) error {
	path, err := b.recordPath(name)
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	os.Remove(tmp)
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL|unix.O_NOFOLLOW, 0o600)
	if err != nil {
		return fmt.Errorf("helper: create record: %w", err)
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, path)
	}
	if err != nil {
		os.Remove(tmp)
		return fmt.Errorf("helper: write record %s: %w", name, err)
	}
	return nil
}

func (b kernelBackend) LoadRecord(name string) ([]byte, error) {
	path, err := b.recordPath(name)
	if err != nil {
		return nil, err
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("helper: open record: %w", &os.PathError{Op: "open", Path: path, Err: err})
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return nil, fmt.Errorf("helper: stat record: %w", err)
	}
	if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Uid != 0 || st.Mode&0o077 != 0 || st.Size > MaxConfigSize {
		return nil, fmt.Errorf("helper: record %s must be a private regular file that root owns: %w", path, os.ErrPermission)
	}
	data := make([]byte, st.Size)
	if _, err := f.ReadAt(data, 0); err != nil {
		return nil, fmt.Errorf("helper: read record: %w", err)
	}
	return data, nil
}

func (b kernelBackend) DeleteRecord(name string) error {
	path, err := b.recordPath(name)
	if err != nil {
		return err
	}
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("helper: delete record: %w", err)
	}
	return nil
}

func ipNet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func netipPrefix(n *net.IPNet) (netip.Prefix, bool) {
	addr, ok := netip.AddrFromSlice(n.IP)
	if !ok {
		return netip.Prefix{}, false
	}
	bits, _ := n.Mask.Size()
	return netip.PrefixFrom(addr.Unmap(), bits).Masked(), true
}
