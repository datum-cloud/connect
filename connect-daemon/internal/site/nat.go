package site

import (
	"errors"
	"fmt"
	"net/netip"
	"sync"
	"time"
)

// The limits of a NAT's flow table.
const (
	// natMaxFlows is how many flows are open at once, and
	// natMaxFlowsPerSource how many of them one VPC address may hold.
	natMaxFlows          = 4096
	natMaxFlowsPerSource = 512
	// The ports, and echo identifiers, a NAT sends from. Each protocol
	// has the whole range to itself.
	natPortLow  = 16384
	natPortHigh = 65535
	// icmp4ErrorSize is the most an ICMPv4 error may weigh (RFC 1812).
	icmp4ErrorSize = 576
	// ipv6MinMTU is the smallest MTU an IPv6 link may have.
	ipv6MinMTU = 1280
)

// natKey names a flow as the VPC client opened it. protocol is the IPv4
// protocol number, with protoICMP for an echo. For an echo clientPort is
// the client's identifier and hostPort is zero.
type natKey struct {
	protocol   byte
	client     netip.Addr
	clientPort uint16
	host       [4]byte
	hostPort   uint16
}

type natPort struct {
	protocol byte
	port     uint16
}

type natFlow struct {
	key natKey
	// port is the port, or echo identifier, the flow has on the site peer
	// address. No other flow of the protocol has it while this one is in
	// the table.
	port  uint16
	state flowState
}

// NATConfig configures a NAT.
type NATConfig struct {
	// Plan is the attachment's addressing.
	Plan Plan
	// Networks are the networks behind the Connector that may be reached.
	// The NAT reads the list for every packet, so a change takes effect at
	// once, for open flows too.
	Networks *Networks
	// MTU is the largest IPv6 packet the session carries.
	MTU int
}

// NAT carries connections that the project network opens to IPv4 hosts
// behind the Connector. It translates addresses, ports and protocol
// (NAPT64): there is no TCP/IP stack and no socket in it.
//
// ToLAN rewrites an IPv6 packet for an address in the Connector's /96 into
// an IPv4 packet for the host in its last 32 bits. Many IPv6 senders become
// one IPv4 sender, the site peer address 192.0.0.1, so each flow is given a
// port there, and each ICMP echo an identifier. The packet goes to the site
// interface, and the kernel forwards and masquerades it, so the host sees
// the Connector machine's own LAN address and needs no route back.
//
// FromLAN rewrites the host's answer, which the kernel delivers to
// 192.0.0.1 on the site interface, back into IPv6: from the host's mapped
// address to the client that opened the flow. An answer to no open flow is
// refused, so a host behind the Connector can send into the VPC only as the
// other end of a flow a VPC peer opened.
//
// It carries TCP, UDP, ICMP echo, and the ICMP errors about those flows. It
// never fragments and takes no IPv4 options or IPv6 extension headers. It
// is safe for concurrent use.
type NAT struct {
	plan     Plan
	networks *Networks
	mtu      int
	now      func() time.Time
	peer     [4]byte

	// Limits, fixed outside tests.
	portLow, portHigh      uint16
	maxFlows, maxPerSource int

	mu     sync.Mutex
	flows  map[natKey]*natFlow
	ports  map[natPort]*natFlow
	held   map[netip.Addr]int
	cursor map[byte]uint16
	swept  time.Time
}

// NewNAT returns a NAT for one attachment.
func NewNAT(cfg NATConfig) (*NAT, error) {
	return newNAT(cfg, time.Now)
}

func newNAT(cfg NATConfig, now func() time.Time) (*NAT, error) {
	if err := cfg.Plan.Validate(); err != nil {
		return nil, err
	}
	if cfg.Networks == nil {
		return nil, errors.New("site: a NAT needs the networks it may reach")
	}
	if cfg.MTU < ipv6MinMTU {
		return nil, fmt.Errorf("site: MTU %d is below the IPv6 minimum of %d", cfg.MTU, ipv6MinMTU)
	}
	return &NAT{
		plan:         cfg.Plan,
		networks:     cfg.Networks,
		mtu:          cfg.MTU,
		now:          now,
		peer:         InterfacePeer.Addr().As4(),
		portLow:      natPortLow,
		portHigh:     natPortHigh,
		maxFlows:     natMaxFlows,
		maxPerSource: natMaxFlowsPerSource,
		flows:        make(map[natKey]*natFlow),
		ports:        make(map[natPort]*natFlow),
		held:         make(map[netip.Addr]int),
		cursor:       make(map[byte]uint16),
		swept:        now(),
	}, nil
}

// Flows returns how many flows the table holds.
func (n *NAT) Flows() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	return len(n.flows)
}

// ToLAN rewrites an IPv6 packet from the gateway into the IPv4 packet to
// write to the site interface, in a new slice. It takes what [Plan.Admit]
// admits, and ICMPv6 errors about a flow it holds. The error is a [Reason].
func (n *NAT) ToLAN(packet []byte) ([]byte, error) {
	return n.toLAN(packet, 0)
}

// toLAN is ToLAN that leaves headroom unused bytes before the packet.
func (n *NAT) toLAN(packet []byte, headroom int) ([]byte, error) {
	if len(packet) > ipv6Header && packet[0]>>4 == 6 && packet[6] == protoICMPv6 && packet[ipv6Header] < icmp6FirstInformation {
		return n.errorToLAN(packet, headroom)
	}
	host, err := n.plan.Admit(packet, n.networks)
	if err != nil {
		return nil, err
	}
	if len(packet) > n.mtu {
		return nil, ReasonTooLarge
	}
	body := packet[ipv6Header:]
	key := natKey{protocol: packet[6], client: netip.AddrFrom16([16]byte(packet[8:24])), host: host.As4()}
	if key.protocol == protoICMPv6 {
		key.protocol = protoICMP
		key.clientPort = word(body[4:])
	} else {
		key.clientPort, key.hostPort = word(body), word(body[2:])
	}
	port, err := n.open(key, tcpFlags(key.protocol, body))
	if err != nil {
		return nil, err
	}

	buffer := make([]byte, headroom+ipv4Header+len(body))
	out := buffer[headroom:]
	n.header4(out, key.protocol, packet[7], n.peer, key.host)
	transport := out[ipv4Header:]
	copy(transport, body)
	if key.protocol == protoICMP {
		// ICMPv6 sums a pseudo header, ICMPv4 does not.
		transport[0] = icmp4EchoRequest
		put(transport[4:], port)
		put(transport[2:], replace(word(body[2:]),
			pseudo6Sum(packet[8:40], protoICMPv6, len(body))+icmp6EchoRequest<<8+uint32(key.clientPort),
			icmp4EchoRequest<<8+uint32(port)))
		return buffer, nil
	}
	put(transport, port)
	at := checksumOffset(key.protocol)
	updated := replace(word(body[at:]), sum(packet[8:40])+uint32(key.clientPort), sum(out[12:20])+uint32(port))
	if key.protocol == protoUDP && updated == 0 {
		updated = 0xffff
	}
	put(transport[at:], updated)
	return buffer, nil
}

// header4 writes an IPv4 header without options for a packet that fills
// out. It is never a fragment and may not become one.
func (n *NAT) header4(out []byte, protocol, ttl byte, source, destination [4]byte) {
	out[0] = 0x45
	put(out[2:], uint16(len(out)))
	out[6] = 0x40
	out[8], out[9] = ttl, protocol
	copy(out[12:16], source[:])
	copy(out[16:20], destination[:])
	put(out[10:], ^fold(sum(out[:ipv4Header])))
}

// header6 writes an IPv6 header for a packet that fills out.
func header6(out []byte, protocol, hopLimit byte, source, destination netip.Addr) {
	out[0] = 0x60
	put(out[4:], uint16(len(out)-ipv6Header))
	out[6], out[7] = protocol, hopLimit
	s, d := source.As16(), destination.As16()
	copy(out[8:24], s[:])
	copy(out[24:40], d[:])
}

// FromLAN rewrites an IPv4 packet read from the site interface and
// addressed to the site peer address into the IPv6 packet for the gateway,
// in a new slice. It takes the answers of flows ToLAN opened, from the host
// and port the flow went to, and ICMPv4 errors about such flows. The error
// is a [Reason].
func (n *NAT) FromLAN(packet []byte) ([]byte, error) {
	if len(packet) < ipv4Header || packet[0] != 0x45 {
		return nil, ReasonNotIPv4
	}
	if int(word(packet[2:])) != len(packet) {
		return nil, ReasonIPv4Length
	}
	if word(packet[6:])&0x3fff != 0 {
		return nil, ReasonFragment
	}
	if packet[8] == 0 {
		return nil, ReasonExpired
	}
	if [4]byte(packet[16:20]) != n.peer {
		return nil, ReasonNotPeer
	}
	protocol := packet[9]
	body := packet[ipv4Header:]
	var hostPort, port uint16
	switch protocol {
	case protoTCP, protoUDP:
		var err error
		if hostPort, port, err = ports(protocol, body); err != nil {
			return nil, err
		}
	case protoICMP:
		if len(body) < 8 {
			return nil, ReasonMalformed
		}
		if body[0] != icmp4EchoReply {
			return n.errorFromLAN(packet)
		}
		if body[1] != 0 {
			return nil, ReasonICMP
		}
		port = word(body[4:])
	default:
		return nil, ReasonNotEcho
	}
	if len(body)+ipv6Header > n.mtu {
		return nil, ReasonTooLarge
	}
	host := netip.AddrFrom4([4]byte(packet[12:16]))
	flags := tcpFlags(protocol, body)

	n.mu.Lock()
	now := n.now()
	flow := n.ports[natPort{protocol, port}]
	if flow == nil || flow.key.host != host.As4() || flow.key.hostPort != hostPort || !flow.state.live(protocol, now) {
		n.mu.Unlock()
		return nil, ReasonNoFlow
	}
	// A withdrawn network takes its answers with it.
	if !n.networks.Allows(host) {
		n.mu.Unlock()
		return nil, ReasonNetwork
	}
	flow.state.seen = now
	flow.state.answered = true
	flow.state.finishedIn = flow.state.finishedIn || flags&flagFIN != 0
	flow.state.reset = flow.state.reset || flags&flagRST != 0
	key := flow.key
	n.mu.Unlock()

	out := make([]byte, ipv6Header+len(body))
	transport := out[ipv6Header:]
	copy(transport, body)
	if protocol == protoICMP {
		header6(out, protoICMPv6, packet[8], Mapped(n.plan.Prefix, host), key.client)
		transport[0] = icmp6EchoReply
		put(transport[4:], key.clientPort)
		put(transport[2:], replace(word(body[2:]),
			icmp4EchoReply<<8+uint32(port),
			pseudo6Sum(out[8:40], protoICMPv6, len(body))+icmp6EchoReply<<8+uint32(key.clientPort)))
	} else {
		header6(out, protocol, packet[8], Mapped(n.plan.Prefix, host), key.client)
		put(transport[2:], key.clientPort)
		at := checksumOffset(protocol)
		old := word(body[at:])
		var updated uint16
		if protocol == protoUDP && old == 0 {
			// IPv4 lets UDP go without a checksum. IPv6 does not.
			put(transport[at:], 0)
			updated = ^transportSum6(out[8:40], protocol, transport)
		} else {
			updated = replace(old, sum(packet[12:20])+uint32(port), sum(out[8:40])+uint32(key.clientPort))
		}
		if protocol == protoUDP && updated == 0 {
			updated = 0xffff
		}
		put(transport[at:], updated)
	}
	if !n.plan.Release(out) {
		return nil, ReasonSource
	}
	return out, nil
}

// open notes a packet a client sent on a flow and returns the flow's port,
// giving it one if the flow is new and the limits leave room.
func (n *NAT) open(key natKey, flags byte) (uint16, error) {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := n.now()
	if now.Sub(n.swept) >= sweepInterval {
		n.sweep(now)
	}
	fresh := flowState{seen: now, finishedOut: flags&flagFIN != 0, reset: flags&flagRST != 0}
	if flow := n.flows[key]; flow != nil {
		// A new connection on the ports of an old one starts the flow
		// over. It keeps its port, which the kernel's own table follows.
		if flags&(flagSYN|flagACK) == flagSYN || !flow.state.live(key.protocol, now) {
			flow.state = fresh
		} else {
			flow.state.seen = now
			flow.state.finishedOut = flow.state.finishedOut || fresh.finishedOut
			flow.state.reset = flow.state.reset || fresh.reset
		}
		return flow.port, nil
	}
	if len(n.flows) >= n.maxFlows {
		return 0, ReasonFlowsFull
	}
	if n.held[key.client] >= n.maxPerSource {
		return 0, ReasonSourceFull
	}
	port, ok := n.allocate(key.protocol)
	if !ok {
		// Ports of flows that ended are free once they are swept.
		n.sweep(now)
		if port, ok = n.allocate(key.protocol); !ok {
			return 0, ReasonPortsFull
		}
	}
	flow := &natFlow{key: key, port: port, state: fresh}
	n.flows[key] = flow
	n.ports[natPort{key.protocol, port}] = flow
	n.held[key.client]++
	return port, nil
}

// allocate returns a port of the range that no flow of protocol holds.
func (n *NAT) allocate(protocol byte) (uint16, bool) {
	size := int(n.portHigh) - int(n.portLow) + 1
	next := n.cursor[protocol]
	if next < n.portLow || next > n.portHigh {
		next = n.portLow
	}
	for range size {
		port := next
		if next == n.portHigh {
			next = n.portLow
		} else {
			next++
		}
		if n.ports[natPort{protocol, port}] == nil {
			n.cursor[protocol] = next
			return port, true
		}
	}
	return 0, false
}

// sweep forgets the flows that fell silent, and frees their ports.
func (n *NAT) sweep(now time.Time) {
	for key, flow := range n.flows {
		if flow.state.live(key.protocol, now) {
			continue
		}
		delete(n.flows, key)
		delete(n.ports, natPort{key.protocol, flow.port})
		if n.held[key.client]--; n.held[key.client] <= 0 {
			delete(n.held, key.client)
		}
	}
	n.swept = now
}

// errorFromLAN rewrites an ICMPv4 error that quotes a packet ToLAN sent
// into an ICMPv6 error for the client that sent the original. It follows
// RFC 7915 section 4.2.
func (n *NAT) errorFromLAN(packet []byte) ([]byte, error) {
	body := packet[ipv4Header:]
	quoted := body[8:]
	if len(quoted) < ipv4Header+8 || quoted[0] != 0x45 {
		return nil, ReasonICMP
	}
	inner := quoted[ipv4Header:]
	protocol := quoted[9]
	var hostPort, port uint16
	switch protocol {
	case protoTCP, protoUDP:
		port, hostPort = word(inner), word(inner[2:])
	case protoICMP:
		if inner[0] != icmp4EchoRequest {
			return nil, ReasonICMP
		}
		port = word(inner[4:])
	default:
		return nil, ReasonICMP
	}
	kind, code, mtu, ok := icmp4To6(body[0], body[1], int(word(body[6:])), n.mtu)
	if !ok {
		return nil, ReasonICMP
	}
	host := netip.AddrFrom4([4]byte(quoted[16:20]))
	n.mu.Lock()
	flow := n.ports[natPort{protocol, port}]
	if flow == nil || [4]byte(quoted[12:16]) != n.peer || flow.key.host != host.As4() || flow.key.hostPort != hostPort {
		n.mu.Unlock()
		return nil, ReasonNoFlow
	}
	key := flow.key
	n.mu.Unlock()
	if !n.networks.Allows(host) {
		return nil, ReasonNetwork
	}

	// The error must fit the smallest IPv6 MTU, so the quote is cut short.
	size := min(ipv6Header+8+ipv6Header+len(inner), ipv6MinMTU, n.mtu)
	out := make([]byte, size)
	reporter := Mapped(n.plan.Prefix, netip.AddrFrom4([4]byte(packet[12:16])))
	header6(out, protoICMPv6, packet[8], reporter, key.client)
	message := out[ipv6Header:]
	message[0], message[1] = kind, code
	if kind == icmp6PacketTooBig {
		put(message[6:], uint16(mtu))
	}
	// The quoted packet, as the client sent it.
	q := message[8:]
	innerLength := int(word(quoted[2:])) - ipv4Header
	next := protocol
	if protocol == protoICMP {
		next = protoICMPv6
	}
	q[0] = 0x60
	put(q[4:], uint16(max(innerLength, 0)))
	q[6], q[7] = next, quoted[8]
	client, mapped := key.client.As16(), Mapped(n.plan.Prefix, host).As16()
	copy(q[8:24], client[:])
	copy(q[24:40], mapped[:])
	t := q[ipv6Header:]
	copied := copy(t, inner)
	if protocol == protoICMP {
		t[0] = icmp6EchoRequest
		put(t[4:], key.clientPort)
		put(t[2:], replace(word(inner[2:]),
			icmp4EchoRequest<<8+uint32(port),
			pseudo6Sum(q[8:40], protoICMPv6, innerLength)+icmp6EchoRequest<<8+uint32(key.clientPort)))
	} else {
		put(t, key.clientPort)
		if at := checksumOffset(protocol); copied >= at+2 && !(protocol == protoUDP && word(inner[at:]) == 0) {
			put(t[at:], replace(word(inner[at:]), sum(quoted[12:20])+uint32(port), sum(q[8:40])+uint32(key.clientPort)))
		}
	}
	put(message[2:], ^transportSum6(out[8:40], protoICMPv6, message))
	if !n.plan.Release(out) {
		return nil, ReasonSource
	}
	return out, nil
}

// errorToLAN rewrites an ICMPv6 error that quotes a packet FromLAN sent
// into an ICMPv4 error for the host that sent the original. It follows RFC
// 7915 section 5.2. An error may come from any router on the way, so its
// sender is not checked: the packet it quotes must belong to an open flow.
func (n *NAT) errorToLAN(packet []byte, headroom int) ([]byte, error) {
	body := packet[ipv6Header:]
	if int(word(packet[4:])) != len(body) {
		return nil, ReasonIPv6Length
	}
	if packet[7] == 0 {
		return nil, ReasonExpired
	}
	if len(body) < 8+ipv6Header+8 || body[8]>>4 != 6 {
		return nil, ReasonICMP
	}
	quoted := body[8:]
	inner := quoted[ipv6Header:]
	// The error goes to whoever sent the quoted packet: a mapped host.
	if [16]byte(quoted[8:24]) != [16]byte(packet[24:40]) {
		return nil, ReasonICMP
	}
	mapped := netip.AddrFrom16([16]byte(quoted[8:24]))
	host, ok := Embedded(n.plan.Prefix, mapped)
	if !ok || mapped == n.plan.Host {
		return nil, ReasonRange
	}
	key := natKey{protocol: quoted[6], client: netip.AddrFrom16([16]byte(quoted[24:40])), host: host.As4()}
	switch key.protocol {
	case protoTCP, protoUDP:
		key.hostPort, key.clientPort = word(inner), word(inner[2:])
	case protoICMPv6:
		if inner[0] != icmp6EchoReply {
			return nil, ReasonICMP
		}
		key.protocol = protoICMP
		key.clientPort = word(inner[4:])
	default:
		return nil, ReasonICMP
	}
	kind, code, mtu, ok := icmp6To4(body[0], body[1], int(uint32(word(body[4:]))<<16|uint32(word(body[6:]))), InterfaceMTU(n.mtu))
	if !ok {
		return nil, ReasonICMP
	}
	n.mu.Lock()
	flow := n.flows[key]
	if flow == nil {
		n.mu.Unlock()
		return nil, ReasonNoFlow
	}
	port := flow.port
	n.mu.Unlock()
	if !n.networks.Allows(host) {
		return nil, ReasonNetwork
	}

	size := min(ipv4Header+8+ipv4Header+len(inner), icmp4ErrorSize)
	buffer := make([]byte, headroom+size)
	out := buffer[headroom:]
	n.header4(out, protoICMP, packet[7], n.peer, key.host)
	message := out[ipv4Header:]
	message[0], message[1] = kind, code
	if kind == icmp4Unreachable && code == icmp4FragNeeded {
		put(message[6:], uint16(mtu))
	}
	// The quoted packet, as the host sent it after the kernel's own
	// translation: from the host to the site peer address.
	q := message[8:]
	innerLength := int(word(quoted[4:]))
	q[0] = 0x45
	put(q[2:], uint16(min(ipv4Header+innerLength, 0xffff)))
	q[6] = 0x40
	q[8], q[9] = quoted[7], key.protocol
	copy(q[12:16], key.host[:])
	copy(q[16:20], n.peer[:])
	put(q[10:], ^fold(sum(q[:ipv4Header])))
	t := q[ipv4Header:]
	copied := copy(t, inner)
	if key.protocol == protoICMP {
		t[0] = icmp4EchoReply
		put(t[4:], port)
		put(t[2:], replace(word(inner[2:]),
			pseudo6Sum(quoted[8:40], protoICMPv6, innerLength)+icmp6EchoReply<<8+uint32(key.clientPort),
			icmp4EchoReply<<8+uint32(port)))
	} else {
		put(t[2:], port)
		if at := checksumOffset(key.protocol); copied >= at+2 {
			updated := replace(word(inner[at:]), sum(quoted[8:40])+uint32(key.clientPort), sum(q[12:20])+uint32(port))
			if key.protocol == protoUDP && updated == 0 {
				updated = 0xffff
			}
			put(t[at:], updated)
		}
	}
	put(message[2:], ^fold(sum(message)))
	return buffer, nil
}

// icmp4To6 maps the type and code of an ICMPv4 error to ICMPv6 (RFC 7915
// section 4.2). mtu4 is the next-hop MTU of a fragmentation-needed error,
// and tunnel the largest IPv6 packet the session carries. The MTU it
// returns is for a packet too big error: 20 bytes more, because an IPv6
// header is that much longer, within what IPv6 and the tunnel allow.
func icmp4To6(kind, code byte, mtu4, tunnel int) (kind6, code6 byte, mtu int, ok bool) {
	switch kind {
	case icmp4Unreachable:
		switch code {
		case 0, 1, 5, 6, 7, 8, 11, 12: // network or host unreachable
			return icmp6Unreachable, 0, 0, true
		case 3: // port unreachable
			return icmp6Unreachable, 4, 0, true
		case icmp4FragNeeded:
			mtu = mtu4 + (ipv6Header - ipv4Header)
			if mtu4 == 0 || mtu < ipv6MinMTU {
				// A router that names no MTU, or one IPv6 cannot have.
				mtu = ipv6MinMTU
			}
			return icmp6PacketTooBig, 0, min(mtu, tunnel), true
		case 9, 10, 13, 15: // administratively prohibited
			return icmp6Unreachable, 1, 0, true
		}
	case icmp4TimeExceeded:
		if code <= 1 {
			return icmp6TimeExceeded, code, 0, true
		}
	}
	return 0, 0, 0, false
}

// icmp6To4 maps the type and code of an ICMPv6 error to ICMPv4 (RFC 7915
// section 5.2). mtu6 is the MTU of a packet too big error, and site the MTU
// of the site interface. The MTU it returns is for a fragmentation-needed
// error: 20 bytes less, and no more than the site interface carries.
func icmp6To4(kind, code byte, mtu6, site int) (kind4, code4 byte, mtu int, ok bool) {
	switch kind {
	case icmp6Unreachable:
		switch code {
		case 0, 2, 3: // no route, beyond scope, address unreachable
			return icmp4Unreachable, 1, 0, true
		case 1: // administratively prohibited
			return icmp4Unreachable, 10, 0, true
		case 4: // port unreachable
			return icmp4Unreachable, 3, 0, true
		}
	case icmp6PacketTooBig:
		if code == 0 {
			return icmp4Unreachable, icmp4FragNeeded, min(max(mtu6, ipv6MinMTU)-(ipv6Header-ipv4Header), site), true
		}
	case icmp6TimeExceeded:
		if code <= 1 {
			return icmp4TimeExceeded, code, 0, true
		}
	}
	return 0, 0, 0, false
}
