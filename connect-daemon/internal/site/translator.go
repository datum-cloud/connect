package site

import (
	"net/netip"
	"sync"
	"time"
)

// The limits and timeouts of the Translator's flow table.
const (
	// maxFlows is how many flows are open at once, and maxFlowsPerHost how
	// many of them one LAN host may hold.
	maxFlows        = 4096
	maxFlowsPerHost = 1024
	// How long a TCP flow may stay silent: before the other site answers,
	// once it has (RFC 5382 asks for at least 2 hours 4 minutes), and after
	// a reset or both sides' FIN.
	tcpOpening     = 4 * time.Minute
	tcpEstablished = 2*time.Hour + 4*time.Minute
	tcpClosed      = 10 * time.Second
	udpIdle        = 60 * time.Second
	// echoIdle is how long an ICMP echo flow waits for its reply.
	echoIdle      = 30 * time.Second
	sweepInterval = time.Second
)

// flow is a flow a LAN host opened: protocol, the host and its port, the
// remote host and its port.
type flow struct {
	protocol   byte
	host       [4]byte
	hostPort   uint16
	remote     [4]byte
	remotePort uint16
}

type flowState struct {
	seen time.Time
	// remote is the /96 the flow was sent to. Only that Connector may
	// answer it, so a network that moves to another Connector does not
	// take its open flows along.
	remote   netip.Prefix
	answered bool
	// A FIN went out, and one came back.
	finishedOut, finishedIn bool
	reset                   bool
}

func (s *flowState) idle(protocol byte) time.Duration {
	switch {
	case protocol == protoICMP:
		return echoIdle
	case protocol != protoTCP:
		return udpIdle
	case s.reset || (s.finishedOut && s.finishedIn):
		return tcpClosed
	case s.answered:
		return tcpEstablished
	default:
		return tcpOpening
	}
}

func (s *flowState) live(protocol byte, now time.Time) bool {
	return now.Sub(s.seen) < s.idle(protocol)
}

// tcpFlags returns the flags of a TCP header already checked by ports. UDP
// has none.
func tcpFlags(protocol byte, body []byte) byte {
	if protocol == protoTCP {
		return body[13]
	}
	return 0
}

// Translator rewrites packets between this site's IPv4 hosts and the VPC.
//
// Outbound rewrites an IPv4 packet from a LAN host into IPv6: the sender
// becomes its address inside this Connector's /96, and the destination the
// same inside the other Connector's /96. Answers come back to an address in
// this Connector's /96, which is also where peers send to reach hosts here.
// A table of the flows LAN hosts have opened tells the two apart: Inbound
// rewrites a packet that answers one back to IPv4 and leaves anything else
// alone. So a peer can put an IPv4 packet on this LAN only as the answer to
// a flow a LAN host opened.
//
// It carries TCP and UDP only, never fragments, and never IPv4 options. It
// is safe for concurrent use.
type Translator struct {
	prefix  netip.Prefix
	local   []netip.Prefix
	remotes *Remotes
	mtu     int
	now     func() time.Time

	mu    sync.Mutex
	flows map[flow]*flowState
	swept time.Time
}

// NewTranslator returns a Translator for the Connector's /96 prefix. local
// are the IPv4 networks of this site whose hosts may send, remotes the other
// sites, and mtu the largest IPv6 packet the session carries.
func NewTranslator(prefix netip.Prefix, local []netip.Prefix, remotes *Remotes, mtu int) *Translator {
	return newTranslator(prefix, local, remotes, mtu, time.Now)
}

func newTranslator(prefix netip.Prefix, local []netip.Prefix, remotes *Remotes, mtu int, now func() time.Time) *Translator {
	return &Translator{
		prefix:  prefix,
		local:   append([]netip.Prefix(nil), local...),
		remotes: remotes,
		mtu:     mtu,
		now:     now,
		flows:   make(map[flow]*flowState),
		swept:   now(),
	}
}

// InterfaceMTU is the MTU of the IPv4 interface for a session that carries
// IPv6 packets of up to mtu bytes: an IPv6 header is 20 bytes longer than
// the IPv4 header it replaces.
func InterfaceMTU(mtu int) int { return mtu - (ipv6Header - ipv4Header) }

// Outbound rewrites an IPv4 packet from a LAN host for the VPC and returns
// the IPv6 packet in a new slice. The error is a [Reason].
func (t *Translator) Outbound(packet []byte) ([]byte, error) {
	if len(packet) < ipv4Header || packet[0] != 0x45 {
		return nil, ReasonNotIPv4
	}
	if int(packet[2])<<8|int(packet[3]) != len(packet) {
		return nil, ReasonIPv4Length
	}
	if (uint16(packet[6])<<8|uint16(packet[7]))&0x3fff != 0 {
		return nil, ReasonFragment
	}
	if packet[8] == 0 {
		return nil, ReasonExpired
	}
	protocol := packet[9]
	body := packet[ipv4Header:]
	hostPort, remotePort, err := ports(protocol, body)
	if err != nil {
		return nil, err
	}
	if len(body)+ipv6Header > t.mtu {
		return nil, ReasonTooLarge
	}
	source := netip.AddrFrom4([4]byte(packet[12:16]))
	destination := netip.AddrFrom4([4]byte(packet[16:20]))
	local := false
	for _, network := range t.local {
		if network.Contains(source) {
			local = true
			break
		}
	}
	if !local {
		return nil, ReasonNotLocal
	}
	remote, ok := t.remotes.toward(destination)
	if !ok {
		return nil, ReasonNoRemote
	}
	key := flow{protocol: protocol, host: source.As4(), hostPort: hostPort, remote: destination.As4(), remotePort: remotePort}
	if err := t.open(key, remote.Prefix, tcpFlags(protocol, body)); err != nil {
		return nil, err
	}

	from, to := Mapped(t.prefix, source).As16(), Mapped(remote.Prefix, destination).As16()
	out := make([]byte, ipv6Header+len(body))
	out[0] = 0x60
	out[4], out[5] = byte(len(body)>>8), byte(len(body))
	out[6], out[7] = protocol, packet[8]
	copy(out[8:24], from[:])
	copy(out[24:40], to[:])
	copy(out[ipv6Header:], body)
	at := ipv6Header + checksumOffset(protocol)
	old := uint16(out[at])<<8 | uint16(out[at+1])
	var updated uint16
	if protocol == protoUDP && old == 0 {
		// IPv4 lets UDP go without a checksum. IPv6 does not.
		updated = ^transportSum6(out[8:40], protocol, out[ipv6Header:])
	} else {
		updated = readdress(old, packet[12:20], out[8:40])
	}
	if protocol == protoUDP && updated == 0 {
		updated = 0xffff
	}
	out[at], out[at+1] = byte(updated>>8), byte(updated)
	return out, nil
}

// Inbound rewrites an IPv6 packet from the VPC for a LAN host, when it
// answers a flow that host opened, and returns the IPv4 packet in a new
// slice. It reports false for anything else, which is not this
// Translator's.
func (t *Translator) Inbound(packet []byte) ([]byte, bool) {
	return t.inbound(packet, 0)
}

// inbound is Inbound that leaves headroom unused bytes before the packet.
func (t *Translator) inbound(packet []byte, headroom int) ([]byte, bool) {
	if len(packet) < ipv6Header || packet[0]>>4 != 6 ||
		int(packet[4])<<8|int(packet[5])+ipv6Header != len(packet) || packet[7] == 0 {
		return nil, false
	}
	protocol := packet[6]
	body := packet[ipv6Header:]
	remotePort, hostPort, err := ports(protocol, body)
	if err != nil {
		return nil, false
	}
	from := netip.AddrFrom16([16]byte(packet[8:24]))
	to := netip.AddrFrom16([16]byte(packet[24:40]))
	host, ok := Embedded(t.prefix, to)
	if !ok {
		return nil, false
	}
	remote, ok := t.remotes.from(from)
	if !ok {
		return nil, false
	}
	flags := tcpFlags(protocol, body)

	t.mu.Lock()
	now := t.now()
	state := t.flows[flow{protocol: protocol, host: host.As4(), hostPort: hostPort, remote: remote.As4(), remotePort: remotePort}]
	if state == nil || !state.live(protocol, now) || !state.remote.Contains(from) {
		t.mu.Unlock()
		return nil, false
	}
	state.seen = now
	state.answered = true
	state.finishedIn = state.finishedIn || flags&flagFIN != 0
	state.reset = state.reset || flags&flagRST != 0
	t.mu.Unlock()

	total := ipv4Header + len(body)
	buffer := make([]byte, headroom+total)
	out := buffer[headroom:]
	out[0] = 0x45
	out[2], out[3] = byte(total>>8), byte(total)
	// Never fragmented: the interface MTU already fits the VPC's.
	out[6] = 0x40
	out[8], out[9] = packet[7], protocol
	r4, h4 := remote.As4(), host.As4()
	copy(out[12:16], r4[:])
	copy(out[16:20], h4[:])
	header := ^fold(sum(out[:ipv4Header]))
	out[10], out[11] = byte(header>>8), byte(header)
	copy(out[ipv4Header:], body)
	at := ipv4Header + checksumOffset(protocol)
	old := uint16(out[at])<<8 | uint16(out[at+1])
	updated := readdress(old, packet[8:40], out[12:20])
	// In IPv4 a UDP checksum of zero means there is none.
	if protocol == protoUDP && updated == 0 {
		updated = 0xffff
	}
	out[at], out[at+1] = byte(updated>>8), byte(updated)
	return buffer, true
}

// open notes a packet a LAN host sent on a flow, within the limits.
func (t *Translator) open(key flow, remote netip.Prefix, flags byte) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if now.Sub(t.swept) >= sweepInterval {
		for known, state := range t.flows {
			if !state.live(known.protocol, now) {
				delete(t.flows, known)
			}
		}
		t.swept = now
	}
	fresh := flowState{seen: now, remote: remote, finishedOut: flags&flagFIN != 0, reset: flags&flagRST != 0}
	if state := t.flows[key]; state != nil {
		// A new connection on the ports of an old one, or a network that
		// now leads to another Connector, starts the flow over.
		if flags&(flagSYN|flagACK) == flagSYN || state.remote != remote || !state.live(key.protocol, now) {
			*state = fresh
		} else {
			state.seen = now
			state.finishedOut = state.finishedOut || fresh.finishedOut
			state.reset = state.reset || fresh.reset
		}
		return nil
	}
	if len(t.flows) >= maxFlows {
		return ReasonFlowsFull
	}
	held := 0
	for known := range t.flows {
		if known.host == key.host {
			held++
		}
	}
	if held >= maxFlowsPerHost {
		return ReasonHostFlowsFull
	}
	t.flows[key] = &fresh
	return nil
}
