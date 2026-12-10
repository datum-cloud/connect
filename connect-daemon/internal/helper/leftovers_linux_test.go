package helper

import (
	"errors"
	"slices"
	"testing"

	"github.com/vishvananda/netlink"
)

// Only TUN interfaces of the attachment naming that carry this helper's
// alias are leftovers: never another user's, another program's, or an
// interface of another kind.
func TestMarkedInterfaces(t *testing.T) {
	mine := interfaceAlias(stateNamespace("/var/lib/datum-connect-network-1000"))
	other := interfaceAlias(stateNamespace("/var/lib/datum-connect-network-1001"))
	if mine == other {
		t.Fatalf("two users share the alias %q", mine)
	}
	tun := func(name, alias string) netlink.Link {
		return &netlink.Tuntap{LinkAttrs: netlink.LinkAttrs{Name: name, Alias: alias}}
	}
	links := []netlink.Link{
		tun("dc0123456789", mine),
		tun("dcabcdef0123", other), // another user's helper
		tun("dcfedcba9876", ""),    // another program, or an older build
		tun("tun0", mine),          // not the attachment naming
		&netlink.Dummy{LinkAttrs: netlink.LinkAttrs{Name: "dc1111111111", Alias: mine}}, // not TUN
		tun("dc2222222222", mine+" "),
	}
	if got := markedInterfaces(links, mine); !slices.Equal(got, []string{"dc0123456789"}) {
		t.Errorf("markedInterfaces = %q", got)
	}
}

// Only a TUN interface with this helper's alias may be deleted. Another
// user's, or one with no alias, is in use by someone else.
func TestOwnedLink(t *testing.T) {
	mine := interfaceAlias(stateNamespace("/var/lib/datum-connect-network-1000"))
	other := interfaceAlias(stateNamespace("/var/lib/datum-connect-network-1001"))
	attrs := func(alias string) netlink.LinkAttrs { return netlink.LinkAttrs{Name: "dc0123456789", Alias: alias} }
	if err := ownedLink(&netlink.Tuntap{LinkAttrs: attrs(mine)}, mine); err != nil {
		t.Errorf("own interface: %v", err)
	}
	for _, alias := range []string{other, "", mine + " "} {
		if err := ownedLink(&netlink.Tuntap{LinkAttrs: attrs(alias)}, mine); !errors.Is(err, ErrInterfaceInUse) {
			t.Errorf("alias %q: %v, want ErrInterfaceInUse", alias, err)
		}
	}
	if err := ownedLink(&netlink.Dummy{LinkAttrs: attrs(mine)}, mine); err == nil || errors.Is(err, ErrInterfaceInUse) {
		t.Errorf("not a TUN interface: %v", err)
	}
}
