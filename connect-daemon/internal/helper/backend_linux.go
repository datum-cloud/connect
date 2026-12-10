package helper

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"

	"github.com/vishvananda/netlink"

	"go.datum.net/connect-go"
	"go.datum.net/connect-go/netconfig"
	"go.datum.net/connect-go/tun"

	"go.datum.net/connect-daemon/internal/hostdns"
)

// NewKernelBackend returns the backend that changes the host: it creates
// TUN interfaces through /dev/net/tun, configures them over netlink, loads
// their packet filters with nft, and sets split DNS on them through
// systemd-resolved. It keeps its records in stateDir, a root-owned
// directory. It needs root with CAP_NET_ADMIN.
func NewKernelBackend(stateDir string) (Backend, error) {
	if stateDir == "" {
		return nil, errors.New("helper: the kernel backend needs a state directory")
	}
	return kernelBackend{stateDir: stateDir, alias: interfaceAlias(stateNamespace(stateDir))}, nil
}

type kernelBackend struct {
	stateDir string
	// alias marks every interface this backend creates as its own; see
	// Leftovers.
	alias string
}

// interfaceAlias is the alias the helper of a state namespace gives each
// attachment interface it creates. Only root can set an alias.
func interfaceAlias(namespace string) string {
	return "datum-connect-network " + namespace
}

// Leftovers returns the TUN interfaces of the attachment naming whose alias
// is this helper's. An interface of another user's helper has another
// alias, and one of another program has none of this form.
func (b kernelBackend) Leftovers() ([]string, error) {
	links, err := netlink.LinkList()
	if err != nil {
		return nil, fmt.Errorf("helper: list interfaces: %w", err)
	}
	return markedInterfaces(links, b.alias), nil
}

// markedInterfaces returns the names of the links that are TUN interfaces
// of the attachment naming with the alias.
func markedInterfaces(links []netlink.Link, alias string) []string {
	var names []string
	for _, link := range links {
		attrs := link.Attrs()
		if isTUN(link) && attrs.Alias == alias && policyInterface.MatchString(attrs.Name) {
			names = append(names, attrs.Name)
		}
	}
	slices.Sort(names)
	return names
}

func (b kernelBackend) Create(name string, mtu int) (Interface, error) {
	// A TUN interface of this name with no session behind it is left over
	// from a helper that died while the daemon kept its descriptor. Delete
	// it rather than attach to it.
	if err := b.Remove(name); err != nil {
		return nil, err
	}
	dev, err := tun.Create(name, mtu)
	if err != nil {
		return nil, err
	}
	got, err := dev.Name()
	if err == nil && got != name {
		err = fmt.Errorf("helper: the kernel named the interface %q, not %q", got, name)
	}
	var link netlink.Link
	if err == nil {
		link, err = netlink.LinkByName(name)
	}
	if err == nil {
		err = harden(name)
	}
	if err == nil {
		// The mark that lets a helper started after a crash find the
		// interface when nothing else names it.
		if err = netlink.LinkSetAlias(link, b.alias); err != nil {
			err = fmt.Errorf("mark the interface: %w", err)
		}
	}
	if err != nil {
		dev.Close()
		if link != nil {
			netlink.LinkDel(link)
		}
		return nil, fmt.Errorf("helper: create %s: %w", name, err)
	}
	return &kernelInterface{dev: dev, name: name, index: link.Attrs().Index}, nil
}

func (kernelBackend) Remove(name string) error {
	link, err := netlink.LinkByName(name)
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("helper: look up %s: %w", name, err)
	}
	if !isTUN(link) {
		return fmt.Errorf("helper: %s exists and is not a TUN interface; refusing to touch it", name)
	}
	if err := netlink.LinkDel(link); err != nil {
		return fmt.Errorf("helper: delete leftover %s: %w", name, err)
	}
	return nil
}

func (kernelBackend) Apply(name string, nw connect.Network, policy netconfig.RoutePolicy) error {
	return netconfig.ApplyWithPolicy(name, nw, policy)
}

func (kernelBackend) Clear(name string, nw connect.Network) error {
	return netconfig.Clear(name, nw)
}

func (kernelBackend) ApplyDNS(ctx context.Context, name string, dns DNS) error {
	return hostdns.Apply(ctx, hostdns.Config{Interface: name, Resolver: dns.Resolver, Domains: dns.Domains})
}

func (kernelBackend) ClearDNS(ctx context.Context, name string) error {
	return hostdns.Clear(ctx, name)
}

type kernelInterface struct {
	dev   connect.Device
	name  string
	index int
}

func (i *kernelInterface) Name() string   { return i.name }
func (i *kernelInterface) File() *os.File { return i.dev.File() }

// Close closes the helper's descriptor and then deletes the link. Closing
// alone is not enough: the daemon holds a descriptor of its own, and the
// interface, with its address and routes, lives as long as any descriptor
// does.
func (i *kernelInterface) Close() error {
	closeErr := i.dev.Close()
	link, err := netlink.LinkByIndex(i.index)
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return closeErr
	}
	if err != nil {
		return errors.Join(closeErr, fmt.Errorf("helper: look up %s: %w", i.name, err))
	}
	// The index could have been reused if the interface was already gone.
	if link.Attrs().Name != i.name || !isTUN(link) {
		return closeErr
	}
	if err := netlink.LinkDel(link); err != nil && !errors.As(err, new(netlink.LinkNotFoundError)) {
		return errors.Join(closeErr, fmt.Errorf("helper: delete %s: %w", i.name, err))
	}
	return closeErr
}

func isTUN(link netlink.Link) bool {
	t := link.Type()
	return t == "tuntap" || t == "tun"
}

// harden turns off what the kernel would otherwise do on the word of
// packets alone. The daemon can write any packet into the interface, so a
// forged router advertisement or redirect must not be able to add a route
// or an address, a default route included, and the host must not forward
// IPv4 that arrives on it.
//
// A setting that does not exist, because the protocol is not loaded, is
// skipped. Any other failure fails the session.
func harden(name string) error {
	for _, setting := range []string{
		"ipv6/conf/" + name + "/accept_ra",
		"ipv6/conf/" + name + "/accept_redirects",
		"ipv6/conf/" + name + "/autoconf",
		"ipv4/conf/" + name + "/accept_redirects",
		"ipv4/conf/" + name + "/forwarding",
	} {
		path := filepath.Join("/proc/sys/net", setting)
		if err := os.WriteFile(path, []byte("0\n"), 0); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("helper: harden %s: %w", name, err)
		}
	}
	return nil
}
