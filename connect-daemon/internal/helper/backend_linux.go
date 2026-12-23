package helper

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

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
	namespace := stateNamespace(stateDir)
	return kernelBackend{stateDir: stateDir, namespace: namespace, alias: interfaceAlias(namespace)}, nil
}

type kernelBackend struct {
	stateDir string
	// namespace is part of the name of every nftables table this backend
	// loads, so helpers of different users never share a table.
	namespace string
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
	// A TUN interface of this name that carries this helper's mark and has
	// no session behind it is left over from a helper that died while the
	// daemon kept its descriptor. Delete it rather than attach to it. An
	// interface of another helper or another program fails the call.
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
	return &kernelInterface{dev: dev, name: name, index: link.Attrs().Index, alias: b.alias}, nil
}

// Remove deletes the interface only when this helper created it. Interface
// names come from the project and network, not from the user, so two users
// of one machine can hold the same name, and a name alone never shows whose
// the interface is.
func (b kernelBackend) Remove(name string) error {
	link, err := netlink.LinkByName(name)
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("helper: look up %s: %w", name, err)
	}
	if err := ownedLink(link, b.alias); err != nil {
		return err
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

// resolverRouteProtocol marks the resolver routes this backend installs. It
// is not the protocol netconfig uses for its own routes, so netconfig
// neither plans around these routes nor removes them as stale.
const resolverRouteProtocol netlink.RouteProtocol = 252

// resolverRoute is the route that carries the resolver's host address out
// of the interface. Its metric is the interface's own, so every interface
// can hold a route to the same address; systemd-resolved binds the queries
// for a link's domains to that link, and so reaches the resolver through
// the route of that interface, whatever the other routes' metrics.
func resolverRoute(index int, src, resolver netip.Addr) netlink.Route {
	return netlink.Route{
		LinkIndex: index,
		Dst:       &net.IPNet{IP: net.IP(resolver.AsSlice()), Mask: net.CIDRMask(resolver.BitLen(), resolver.BitLen())},
		Src:       net.IP(src.AsSlice()),
		Scope:     netlink.SCOPE_LINK,
		Protocol:  resolverRouteProtocol,
		Family:    netlink.FAMILY_V6,
		Table:     unix.RT_TABLE_MAIN,
		Priority:  resolverMetric(index),
	}
}

func (b kernelBackend) ApplyResolverRoute(name string, src, resolver netip.Addr) error {
	link, err := netlink.LinkByName(name)
	if err != nil {
		return fmt.Errorf("helper: look up %s: %w", name, err)
	}
	if err := ownedLink(link, b.alias); err != nil {
		return err
	}
	route := resolverRoute(link.Attrs().Index, src, resolver)
	// Like netconfig, refuse a destination another party already routes in
	// the main table. Only this helper's own routes (protocol 252 on an
	// interface it created) may be there.
	existing, err := netlink.RouteListFiltered(netlink.FAMILY_V6, &netlink.Route{Table: unix.RT_TABLE_MAIN, Dst: route.Dst}, netlink.RT_FILTER_TABLE|netlink.RT_FILTER_DST)
	if err != nil {
		return fmt.Errorf("helper: list routes to %s: %w", resolver, err)
	}
	for _, r := range existing {
		if r.Dst == nil || !r.Dst.IP.Equal(route.Dst.IP) || r.Protocol != resolverRouteProtocol {
			return fmt.Errorf("helper: %s already has a route in the main table that this helper did not add; refusing to add another", resolver)
		}
		other, err := netlink.LinkByIndex(r.LinkIndex)
		if err != nil || ownedLink(other, b.alias) != nil {
			return fmt.Errorf("helper: %s is already routed by an interface this helper does not own; refusing to add another", resolver)
		}
		// Our own route on this interface with another source address is
		// out of date; the add below puts the current one in its place.
		if r.LinkIndex == route.LinkIndex && !r.Src.Equal(route.Src) {
			stale := r
			if err := netlink.RouteDel(&stale); err != nil && !errors.Is(err, unix.ESRCH) {
				return fmt.Errorf("helper: replace the route to %s on %s: %w", resolver, name, err)
			}
		}
	}
	// RouteAdd, not replace: an identical route of ours is success, and
	// anything else that collides is an error.
	if err := netlink.RouteAdd(&route); err != nil && !errors.Is(err, unix.EEXIST) {
		return fmt.Errorf("helper: route %s through %s: %w", resolver, name, err)
	}
	return nil
}

func (b kernelBackend) ClearResolverRoute(name string, resolver netip.Addr) error {
	link, err := netlink.LinkByName(name)
	if errors.As(err, new(netlink.LinkNotFoundError)) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("helper: look up %s: %w", name, err)
	}
	if err := ownedLink(link, b.alias); err != nil {
		return err
	}
	// The source address is not part of the route's identity.
	route := resolverRoute(link.Attrs().Index, netip.Addr{}, resolver)
	route.Src = nil
	if err := netlink.RouteDel(&route); err != nil && !errors.Is(err, unix.ESRCH) {
		return fmt.Errorf("helper: remove the route to %s from %s: %w", resolver, name, err)
	}
	return nil
}

// ownedLink reports whether link is an interface the helper with the alias
// created and may delete. Its error matches ErrInterfaceInUse when the
// interface is a TUN interface that another helper or another program
// holds.
func ownedLink(link netlink.Link, alias string) error {
	name := link.Attrs().Name
	if !isTUN(link) {
		return fmt.Errorf("helper: %s exists and is not a TUN interface; refusing to touch it", name)
	}
	if link.Attrs().Alias != alias {
		return fmt.Errorf("helper: %s was not created by this helper; refusing to touch it: %w", name, ErrInterfaceInUse)
	}
	return nil
}

type kernelInterface struct {
	dev   connect.Device
	name  string
	index int
	alias string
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
	if link.Attrs().Name != i.name || ownedLink(link, i.alias) != nil {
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
