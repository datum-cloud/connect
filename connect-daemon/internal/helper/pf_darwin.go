package helper

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The packet filter of an attachment interface on macOS.
//
// macOS has pf, not nftables. The helper keeps the guarantees of the Linux
// filter (see filter.go) with one pf anchor per utun interface, loaded with
// pfctl:
//
//   - From before the descriptor is handed out until a network is applied,
//     the anchor drops everything that arrives on the interface.
//   - Once a network is applied, it drops everything that arrives on the
//     interface except IPv6 from a source outside the assigned prefix to
//     exactly the assigned address, as TCP, UDP, fragments of TCP and UDP,
//     or ICMPv6 echo request or echo reply, from a source inside the
//     applied routes, or as ICMPv6 destination unreachable, packet too
//     big, time exceeded or parameter problem from any source. Fragmented
//     ICMPv6 is dropped.
//   - Nothing that arrives on the interface is forwarded: a forwarded
//     packet's destination is not the assigned address, so it is dropped
//     on the way in.
//
// Every rule is "block drop in quick on <utun>". The anchor has no pass
// rule, so it never admits what the rest of the ruleset blocks, and a
// quick block ends pf's evaluation, so nothing later in the ruleset admits
// what the anchor drops. That is the nftables filter's "a drop in any
// table is final" in pf terms. pf has no rule that matches anything but a
// whole set, so "only these protocols" is written as a block of every other
// protocol, and "only these ICMPv6 types" as a block of every other type.
//
// Each change loads the whole anchor with "pfctl -a <anchor> -f -", which
// replaces its rules and its table in one transaction, so the interface is
// never without a filter and never admits more than the newer policy.
//
// How pf reaches the anchor. pf evaluates only the anchors that the main
// ruleset references. macOS's own /etc/pf.conf references every anchor
// directly under com.apple with `anchor "com.apple/*"`, and Apple's own
// services hang their rules there, so the helper's anchors are
// com.apple/000.datum-connect.<user>.<utun>: the main ruleset is never
// read, changed or reloaded, and a reload of /etc/pf.conf by anyone keeps
// them in force. "000." sorts them first among com.apple's anchors. Before
// each load the helper checks that pf is enabled and that the main ruleset
// holds that reference, and refuses the session when either is missing: a
// Mac whose administrator loaded a ruleset without `anchor "com.apple/*"`
// cannot use the helper until it is put back.
//
// Enabling pf. pf is off on a new Mac. The helper turns it on with
// "pfctl -E", which takes a reference on pf's enable count rather than
// turning it on outright, and gives the reference back with "pfctl -X"
// once it holds no anchor. pf stays on while anyone else holds a reference
// or turned it on with "pfctl -e". The reference's token is kept in the
// state directory with the pid pf lists for it, so a helper started after
// a crash gives back its predecessor's, and only while pf still lists it
// for that pid (see tokenRecord).
//
// What pf cannot do that nftables does:
//
//   - pf does not reassemble fragments unless a scrub rule asks it to. It
//     evaluates each fragment with the protocol its fragment header names
//     and skips the rules that name an ICMP type, so the anchor drops
//     fragmented ICMPv6 with a rule of its own.
//   - pf reads past hop-by-hop, destination options and authentication
//     headers to the protocol after them, so a rule cannot drop a packet
//     for having one. pf itself drops packets with a routing header. The
//     daemon's device drops the rest (see directTransportOnly).
//   - pf cannot match ICMPv6 type 255 (see pfICMPv6TypeAny), so the
//     anchor admits it. The daemon's device drops it.
//   - pf keeps an anchor listed after it is emptied, until the next
//     reboot (see pfFlush). An empty anchor filters nothing.
//   - pf checks a packet against its state table before its rules. A
//     state that another part of the ruleset created, such as a "pass out
//     ... keep state" rule for a connection of the host's, admits the
//     packets that match it without reaching the anchor. macOS's default
//     ruleset creates no state.
//   - A "pfctl -d", or a main ruleset without the com.apple reference
//     loaded while a session is open, turns the filter off until the next
//     change the helper makes, which then fails and ends the network.

// pfctlPath is the only pfctl the helper runs.
const pfctlPath = "/sbin/pfctl"

// pfctlTimeout bounds one pfctl call.
const pfctlTimeout = 10 * time.Second

// pfAnchorParent is the anchor whose children /etc/pf.conf evaluates.
const pfAnchorParent = "com.apple"

// pfMainReference is how "pfctl -s rules" prints the main ruleset's
// reference to pfAnchorParent's children.
const pfMainReference = `anchor "com.apple/*" all`

// pfAnchorPrefix starts the name of every anchor of the helper.
const pfAnchorPrefix = pfAnchorParent + "/000.datum-connect."

var (
	utunName      = regexp.MustCompile(`^utun[0-9]{1,9}$`)
	pfNamespaceRE = regexp.MustCompile(`^[a-z0-9]{1,16}$`)
)

// pfAnchor is the anchor of a utun interface's filter. namespace keeps the
// anchors of the helpers of different users apart.
func pfAnchor(namespace, utun string) string {
	return pfAnchorPrefix + namespace + "." + utun
}

// pfAnchorUtun returns the utun interface an anchor of the namespace
// filters, or false for any other anchor.
func pfAnchorUtun(namespace, anchor string) (string, bool) {
	utun, ok := strings.CutPrefix(anchor, pfAnchorPrefix+namespace+".")
	if !ok || !utunName.MatchString(utun) {
		return "", false
	}
	return utun, true
}

// pfDropRules are the rules of an anchor that drops everything that
// arrives on utun.
func pfDropRules(utun string) string {
	return fmt.Sprintf("block drop in quick on %s all\n", utun)
}

// admittedICMPv6ErrorTypes and admittedICMPv6EchoTypes are the messages of
// admittedICMPv6Errors and admittedICMPv6Echo on Linux, as ICMPv6 types:
// destination unreachable, packet too big, time exceeded and parameter
// problem from any source, and echo request and echo reply from a routed
// source.
var (
	admittedICMPv6ErrorTypes = []int{1, 2, 3, 4}
	admittedICMPv6EchoTypes  = []int{128, 129}
)

// admittedICMPv6Types are the ICMPv6 types the filter admits from some
// source.
var admittedICMPv6Types = slices.Concat(admittedICMPv6ErrorTypes, admittedICMPv6EchoTypes)

// admittedTransports are the protocols the filter admits from a routed
// source whole or in fragments: TCP and UDP.
var admittedTransports = []int{6, 17}

// admittedProtocols are the IPv6 next headers the filter admits: TCP, UDP
// and ICMPv6.
var admittedProtocols = []int{6, 17, 58}

// complement returns 0 to 255 without the values in keep, and without 0
// when skipZero is set.
func complement(keep []int, skipZero bool) []string {
	var out []string
	for v := range 256 {
		if (v == 0 && skipZero) || slices.Contains(keep, v) {
			continue
		}
		out = append(out, strconv.Itoa(v))
	}
	return out
}

// itoa formats each value in decimal.
func itoa(values []int) []string {
	out := make([]string, len(values))
	for i, v := range values {
		out[i] = strconv.Itoa(v)
	}
	return out
}

// pfRules returns the rules of utun's anchor. A nil admit, or one with no
// routes, drops everything that arrives on the interface. Every address
// and prefix is formatted by netip and the interface name has matched
// utunName, so nothing in the text comes from the daemon as text.
func pfRules(utun string, admit *admission) string {
	if admit == nil {
		return pfDropRules(utun)
	}
	routes := outermost(admit.routes)
	if len(routes) == 0 {
		return pfDropRules(utun)
	}
	text := make([]string, len(routes))
	for i, r := range routes {
		text[i] = r.String()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "table <routes> const { %s }\n", strings.Join(text, ", "))
	rule := func(format string, args ...any) {
		fmt.Fprintf(&b, "block drop in quick on %s ", utun)
		fmt.Fprintf(&b, format, args...)
		b.WriteByte('\n')
	}
	rule("inet all")
	rule("inet6 proto icmp6 all fragment")
	rule("inet6 from any to ! %s", admit.address)
	rule("inet6 from %s to any", admit.own.Masked())
	// ICMPv6 errors are admitted from any source. Every other protocol
	// but TCP, UDP and ICMPv6 is blocked below whatever its source.
	rule("inet6 proto { %s } from ! <routes> to any", strings.Join(itoa(admittedTransports), " "))
	rule("inet6 proto icmp6 from ! <routes> to any icmp6-type { %s }", strings.Join(itoa(admittedICMPv6EchoTypes), " "))
	// Protocol 0 would mean any protocol to pfctl. pf never reports it for
	// a packet: it is the hop-by-hop header, which pf reads past.
	//
	// pfctl refuses "inet6 proto icmp" (protocol 1), because it takes
	// protocol 1 for IPv4's ICMP, and refuses the whole ruleset with it. An
	// IPv6 packet can still carry next header 1, so it is blocked by a rule
	// without an address family, which pf matches on the protocol alone.
	// IPv4 is blocked by the "inet all" rule above either way.
	rule("inet6 proto { %s }", strings.Join(complement(append([]int{1}, admittedProtocols...), true), " "))
	rule("proto 1 all")
	rule("inet6 proto icmp6 icmp6-type { %s }", strings.Join(pfBlockedICMPv6Types(), " "))
	return b.String()
}

// pfICMPv6TypeAny is the one ICMPv6 type pfctl cannot write in a rule. pf
// keeps a rule's ICMP type plus one in a byte, with zero for no type, so
// "icmp6-type 255" becomes a rule for every ICMPv6 message, which would
// drop the admitted ones too. The daemon's device drops type 255 instead
// (see directTransportOnly).
const pfICMPv6TypeAny = 255

// pfBlockedICMPv6Types are the ICMPv6 types the anchor blocks: every type
// but the admitted ones and pfICMPv6TypeAny.
func pfBlockedICMPv6Types() []string {
	return complement(append([]int{pfICMPv6TypeAny}, admittedICMPv6Types...), false)
}

// pfctl runs pfctl. Tests replace it.
type pfctl interface {
	// run runs pfctl with args and input on its standard input, and
	// returns its standard output and standard error.
	run(args []string, input string) (stdout, stderr string, err error)
}

// maxPfctlOutput is how much of pfctl's output an error quotes.
const maxPfctlOutput = 512

// execPfctl runs /sbin/pfctl.
type execPfctl struct{}

func (execPfctl) run(args []string, input string) (string, string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), pfctlTimeout)
	defer cancel()
	// argv is fixed apart from anchor names the helper built and a token
	// pfctl printed, and the rules go on stdin, so no file and no shell is
	// involved.
	cmd := exec.CommandContext(ctx, pfctlPath, args...)
	cmd.Stdin = strings.NewReader(input)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	cmd.WaitDelay = time.Second
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return stdout.String(), stderr.String(), fmt.Errorf("helper: pfctl did not finish in %v", pfctlTimeout)
	}
	if err != nil {
		text := strings.TrimSpace(stderr.String())
		if len(text) > maxPfctlOutput {
			text = text[:maxPfctlOutput] + "..."
		}
		return stdout.String(), stderr.String(), fmt.Errorf("helper: pfctl %s: %w: %s", args[0], err, text)
	}
	return stdout.String(), stderr.String(), nil
}

var pfTokenRE = regexp.MustCompile(`(?m)^Token : ([0-9]{1,20})$`)

// pfEnable takes a reference on pf's enable count and returns its token.
func pfEnable(p pfctl) (string, error) {
	stdout, stderr, err := p.run([]string{"-E"}, "")
	if err != nil {
		return "", err
	}
	m := pfTokenRE.FindStringSubmatch(stderr + "\n" + stdout)
	if m == nil {
		return "", errors.New("helper: pfctl -E printed no token")
	}
	return m[1], nil
}

// pfTokenHolders returns the pid pf lists for each enable reference, from
// "pfctl -s References":
//
//	TOKENS:
//	PID      Process Name                 TOKEN                    TIMESTAMP
//	21432    pfctl                        10258396161828675683     0 days 00:00:03
//
// The pid is that of the process that took the reference: for the
// helper's, the pfctl it ran.
func pfTokenHolders(p pfctl) (map[string]string, error) {
	stdout, _, err := p.run([]string{"-s", "References"}, "")
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, line := range strings.Split(stdout, "\n") {
		f := strings.Fields(line)
		if len(f) < 3 || !pfDigitsRE.MatchString(f[0]) {
			continue
		}
		for _, v := range f[1:] {
			if pfTokenValueRE.MatchString(v) {
				out[v] = f[0]
				break
			}
		}
	}
	return out, nil
}

var (
	pfDigitsRE     = regexp.MustCompile(`^[0-9]{1,10}$`)
	pfTokenValueRE = regexp.MustCompile(`^[0-9]{11,20}$`)
)

// pfRelease gives back the reference of a token from pfEnable.
func pfRelease(p pfctl, token string) error {
	if _, err := strconv.ParseUint(token, 10, 64); err != nil {
		return fmt.Errorf("helper: invalid pf token %q", clip(token))
	}
	_, _, err := p.run([]string{"-X", token}, "")
	return err
}

// pfCheck fails unless pf is enabled and the main ruleset evaluates the
// children of com.apple, where the helper's anchors are.
func pfCheck(p pfctl) error {
	info, _, err := p.run([]string{"-s", "info"}, "")
	if err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(info), "Status: Enabled") {
		return errors.New("helper: pf is disabled; something turned it off after the helper enabled it")
	}
	rules, _, err := p.run([]string{"-s", "rules"}, "")
	if err != nil {
		return err
	}
	for _, line := range strings.Split(rules, "\n") {
		if strings.TrimSpace(line) == pfMainReference {
			return nil
		}
	}
	return fmt.Errorf("helper: pf's main ruleset has no %q rule, so pf would not evaluate the helper's filter; "+
		"put the line `anchor \"com.apple/*\"` back in the ruleset (it is in macOS's /etc/pf.conf) and reload it", pfMainReference)
}

// pfLoad replaces the rules and table of one of the helper's anchors.
func pfLoad(p pfctl, anchor, rules string) error {
	if !strings.HasPrefix(anchor, pfAnchorPrefix) {
		return fmt.Errorf("helper: refusing to load anchor %q", anchor)
	}
	_, _, err := p.run([]string{"-a", anchor, "-f", "-"}, rules)
	return err
}

// pfFlush empties one of the helper's anchors: its rules first, so its
// table is no longer referenced, then its table. Every flush names the
// anchor: a flush without one would clear the main ruleset.
//
// An empty anchor filters nothing, but macOS keeps listing it until the
// next reboot: the kernel counts references to an anchor, and loading or
// flushing one with pfctl leaves references that are never given back, so
// the count never returns to zero and the anchor is never freed. No pfctl
// command removes it. So the helper takes an anchor with no rules and no
// table as removed (see pfAnchorEmpty), whether or not pf still lists it.
func pfFlush(p pfctl, anchor string) error {
	if !strings.HasPrefix(anchor, pfAnchorPrefix) {
		return fmt.Errorf("helper: refusing to flush anchor %q", anchor)
	}
	_, _, rerr := p.run([]string{"-a", anchor, "-F", "rules"}, "")
	_, _, terr := p.run([]string{"-a", anchor, "-F", "Tables"}, "")
	return errors.Join(rerr, terr)
}

// pfAnchorEmpty reports whether one of the helper's anchors has no rules
// and no table, which is all that is left of a removed anchor.
func pfAnchorEmpty(p pfctl, anchor string) (bool, error) {
	if !strings.HasPrefix(anchor, pfAnchorPrefix) {
		return false, fmt.Errorf("helper: refusing to read anchor %q", anchor)
	}
	for _, what := range []string{"rules", "Tables"} {
		stdout, _, err := p.run([]string{"-a", anchor, "-s", what}, "")
		if err != nil {
			return false, err
		}
		if strings.TrimSpace(stdout) != "" {
			return false, nil
		}
	}
	return true, nil
}

// pfAnchors lists the anchors under com.apple.
func pfAnchors(p pfctl) ([]string, error) {
	stdout, _, err := p.run([]string{"-a", pfAnchorParent, "-s", "Anchors"}, "")
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		// pfctl prints each child's full path. Accept a bare name too.
		if !strings.Contains(line, "/") {
			line = pfAnchorParent + "/" + line
		}
		out = append(out, line)
	}
	return out, nil
}
