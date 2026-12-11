package helper

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"

	"go.datum.net/connect-go"
)

// The packet filter of an attachment interface.
//
// The helper passes the interface's TUN descriptor to the daemon, so the
// daemon can write any packet into the host through it. The Rust helper
// relayed every packet and checked it in user space. This helper has the
// kernel check them instead: one nftables table per interface, owned by the
// interface and named after it and the helper's namespace, whose rules
// match only packets that arrived on it.
//
// From the moment a session opens until a network is applied, the table
// drops everything that arrives on the interface. Once a network is
// applied, it admits only IPv6 to exactly the assigned address: TCP, UDP,
// fragments of TCP and UDP, and ICMPv6 echo from a source inside the
// applied routes, and ICMPv6 error messages from any source but the
// assigned prefix. It drops the rest.
// Every change is one nftables transaction that deletes the old table and
// creates the new one, so the interface is never without a filter and never
// admits more than the newer policy.
//
// Hooks and priorities:
//
//   - prerouting, priority -450, filters every packet that arrives on the
//     interface. -450 is before the kernel's defragmentation at -400, its
//     connection tracking at -200 and destination NAT at -100, so a packet
//     that is refused leaves no conntrack entry, is never reassembled and is
//     never rewritten.
//   - input, priority -450, checks again whatever is delivered to the host.
//     A destination NAT rule in another table can rewrite a packet after
//     prerouting has passed it, and this catches it.
//   - forward, priority -450, drops everything that arrived on the
//     interface. The attachment is a client: nothing from the VPC is routed
//     through this machine by way of its interface. Site routing does not
//     change that, because the site router writes the packets it forwards
//     into its own interface, never this one.
//
// A drop in any table is final in nftables, so these rules never widen what
// another table allows; an accept here only ends this table's chain.

// filterPriority is the priority of every chain of the filter.
const filterPriority = -450

// filterTable is the name of the nftables table of an interface's filter.
func filterTable(name string) string { return tablePrefix + name }

// tablePrefix starts the name of every nftables table the helper loads.
const tablePrefix = "datum_connect_"

// namespacedRuleset returns ruleset with the namespace added to the name of
// every table it names, "datum_connect_<namespace>_<interface>". Interface
// names come from the project and network, not from the user, so without
// the namespace the helpers of two users of one machine would replace and
// delete each other's filter. Only a table statement names a table in the
// text the server generates; a statement that names a table outside the
// prefix is refused.
func namespacedRuleset(ruleset, namespace string) (string, error) {
	if namespace == "" {
		return "", errors.New("helper: the packet filter needs a namespace")
	}
	lines := strings.SplitAfter(ruleset, "\n")
	for i, line := range lines {
		for _, statement := range []string{"table inet ", "delete table inet "} {
			rest, ok := strings.CutPrefix(line, statement)
			if !ok {
				continue
			}
			name, ok := strings.CutPrefix(rest, tablePrefix)
			if !ok {
				return "", errors.New("helper: unrecognized packet filter")
			}
			lines[i] = statement + tablePrefix + namespace + "_" + name
		}
	}
	return strings.Join(lines, ""), nil
}

// admission is what the filter of an interface admits once a network is
// applied to it.
type admission struct {
	// address is the assigned address, the only destination admitted.
	address netip.Addr
	// own is the assigned prefix. No source inside it is admitted: the
	// gateway routes the whole prefix to this Connector, so nothing in the
	// VPC sends from it.
	own netip.Prefix
	// routes are the applied routes, the only sources admitted.
	routes []netip.Prefix
}

// admissionFor is what an applied network admits. The network has passed
// Approval.Check.
func admissionFor(nw connect.Network) admission {
	own := nw.Prefix
	if !own.IsValid() {
		own = netip.PrefixFrom(nw.Address, 128)
	}
	return admission{address: nw.Address, own: own, routes: slices.Clone(nw.Routes)}
}

// admittedICMPv6Errors are the ICMPv6 error messages the filter admits to
// the assigned address from any source outside the assigned prefix.
// Destination unreachable, packet too big, time exceeded and parameter
// problem report on packets this host sent, and packet too big is what
// path MTU discovery runs on: dropping it would black-hole any connection
// whose packets do not fit the path. A router on the way to a destination
// sends them from its own address, which is rarely inside the routes, and
// the gateway forwards them when they quote a packet of this Connector, so
// the source check would break traceroute and fast failure on unreachable
// destinations. The host acts on an error only for a socket of its own
// that the quoted packet matches.
var admittedICMPv6Errors = []string{
	"destination-unreachable", "packet-too-big", "time-exceeded", "parameter-problem",
}

// admittedICMPv6Echo are the ICMPv6 messages the filter admits only from a
// routed source: echo request and reply, which carry ping both ways.
//
// Every other ICMPv6 message is dropped, in particular router
// solicitations and advertisements, neighbor solicitations and
// advertisements, redirects and multicast listener messages. The
// interface is point to point and has no neighbors to discover, and the
// host must not take a route or an address on the word of a packet the
// daemon wrote.
var admittedICMPv6Echo = []string{"echo-request", "echo-reply"}

// attachmentRuleset returns the nftables text that replaces the filter of
// the interface named name. A nil admit drops everything that arrives on
// the interface. The name has passed Approval.Validate and every address
// and prefix is formatted by netip, so nothing in the text comes from the
// daemon as text.
//
// The next header must be TCP (6), UDP (17) or ICMPv6 (58) directly after
// the IPv6 header, as the Rust helper required, or a fragment header (44)
// whose next header is TCP or UDP. A packet with any other extension
// header is dropped: hop-by-hop options and routing headers are a known
// attack surface.
//
// Fragments are admitted because a host in the VPC that sends a UDP
// datagram larger than the path allows, such as a DNS response over 1232
// bytes, must fragment it at the source, and the gateway forwards the
// fragments. The prerouting chain runs before the kernel reassembles, so
// every fragment passes the address checks on its own, and the fragment
// header must name TCP or UDP, so the reassembled packet is one of them.
// With connection tracking loaded, the input chain sees the reassembled
// packet without its fragment header and checks it again. Fragmented
// ICMPv6 is dropped: a later fragment does not carry the message type.
func attachmentRuleset(name string, admit *admission) string {
	table := filterTable(name)
	var b strings.Builder
	fmt.Fprintf(&b, "table inet %[1]s\ndelete table inet %[1]s\ntable inet %[1]s {\n", table)
	entry := "drop"
	if admit != nil {
		entry = "jump admit"
		b.WriteString("\tchain admit {\n")
		b.WriteString("\t\tmeta nfproto != ipv6 drop\n")
		fmt.Fprintf(&b, "\t\tip6 daddr != %s drop\n", admit.address)
		fmt.Fprintf(&b, "\t\tip6 saddr %s drop\n", admit.own.Masked())
		if routes := outermost(admit.routes); len(routes) > 0 {
			text := make([]string, len(routes))
			for i, route := range routes {
				text[i] = route.String()
			}
			fmt.Fprintf(&b, "\t\tip6 nexthdr 58 icmpv6 type { %s } accept\n", strings.Join(admittedICMPv6Errors, ", "))
			fmt.Fprintf(&b, "\t\tip6 saddr != { %s } drop\n", strings.Join(text, ", "))
			b.WriteString("\t\tip6 nexthdr { 6, 17 } accept\n")
			b.WriteString("\t\tip6 nexthdr 44 frag nexthdr { 6, 17 } accept\n")
			fmt.Fprintf(&b, "\t\tip6 nexthdr 58 icmpv6 type { %s } accept\n", strings.Join(admittedICMPv6Echo, ", "))
		}
		b.WriteString("\t\tdrop\n\t}\n")
	}
	chain := func(hook, rule string) {
		fmt.Fprintf(&b, "\tchain %[1]s {\n\t\ttype filter hook %[1]s priority %[2]d; policy accept;\n\t\tiifname %[3]q %[4]s\n\t}\n",
			hook, filterPriority, name, rule)
	}
	chain("prerouting", entry)
	chain("input", entry)
	chain("forward", "drop")
	b.WriteString("}\n")
	return b.String()
}

// attachmentRemoval returns the nftables text that removes the filter of
// the interface named name. It succeeds when there is none.
func attachmentRemoval(name string) string {
	table := filterTable(name)
	return "table inet " + table + "\ndelete table inet " + table + "\n"
}

// outermost returns the prefixes that no other prefix of the list covers,
// sorted and without duplicates. An nftables set refuses elements that
// overlap, and a prefix inside another adds nothing to the set.
func outermost(prefixes []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range prefixes {
		p = p.Masked()
		covered := slices.ContainsFunc(prefixes, func(q netip.Prefix) bool {
			q = q.Masked()
			return q != p && q.Bits() < p.Bits() && q.Contains(p.Addr())
		})
		if !covered && !slices.Contains(out, p) {
			out = append(out, p)
		}
	}
	slices.SortFunc(out, func(a, b netip.Prefix) int {
		if c := a.Addr().Compare(b.Addr()); c != 0 {
			return c
		}
		return a.Bits() - b.Bits()
	})
	return out
}
