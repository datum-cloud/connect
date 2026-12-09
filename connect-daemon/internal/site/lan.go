package site

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

// The limits of the LAN forwarder's UDP flows.
const (
	// maxUDPFlows is how many UDP flows are forwarded at once. A flow is
	// one client socket and one target.
	maxUDPFlows = 256
	// maxUDPFlowsPerSource is how many flows one VPC address may hold.
	maxUDPFlowsPerSource = 64
	// udpFlowQueue is how many datagrams wait for one flow's socket.
	udpFlowQueue = 32
)

// SegmentHandler takes the TCP segments a LAN forwarder admitted. Carrying
// TCP needs a TCP stack in the daemon, which this package does not have.
type SegmentHandler interface {
	// Segment takes one admitted IPv6 TCP packet, which it owns. It must
	// not block.
	Segment(packet []byte)
}

// LANConfig configures a LAN forwarder.
type LANConfig struct {
	// Plan is the attachment's addressing.
	Plan Plan
	// Networks are the networks the forwarder may reach. The forwarder
	// reads the list for every packet, so a change takes effect at once.
	Networks *Networks
	// MTU is the largest IPv6 packet the session carries.
	MTU int
	// Emit queues one IPv6 packet for the gateway and reports whether it
	// had room. It must not block.
	Emit func(packet []byte) bool
	// TCP takes admitted TCP segments. Nil drops them.
	TCP SegmentHandler
}

// LAN forwards traffic for the rest of a Connector's /96 to IPv4 hosts
// behind it. Each UDP flow is opened again from an ordinary socket, so the
// host sees the Connector machine's own LAN address and needs no route back,
// and the daemon needs no privilege. Only hosts inside an advertised network
// are reachable. The Connector machine's own addresses are never reachable
// this way.
type LAN struct {
	plan        Plan
	networks    *Networks
	emit        func([]byte) bool
	tcp         SegmentHandler
	largest     int
	refuseLocal bool
	idle        time.Duration

	ctx     context.Context
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	dropped atomic.Uint64

	mu     sync.Mutex
	flows  map[udpKey]*udpFlow
	nextID uint64
}

type udpKey struct {
	client netip.AddrPort
	target netip.AddrPort // the mapped address, as the client names it
}

type udpFlow struct {
	id        uint64
	datagrams chan []byte
}

// NewLAN starts a forwarder for one attachment. It runs until ctx ends or
// Close is called.
func NewLAN(ctx context.Context, cfg LANConfig) (*LAN, error) {
	return newLAN(ctx, cfg, true)
}

// newLAN is NewLAN with the refusal of the machine's own addresses optional,
// so that tests can reach listeners on loopback.
func newLAN(ctx context.Context, cfg LANConfig, refuseLocal bool) (*LAN, error) {
	if err := cfg.Plan.Validate(); err != nil {
		return nil, err
	}
	if cfg.Networks == nil || cfg.Emit == nil {
		return nil, errors.New("site: a LAN forwarder needs its networks and somewhere to send")
	}
	if cfg.MTU < minAttachmentMTU {
		return nil, fmt.Errorf("site: MTU %d is below the IPv6 minimum of %d", cfg.MTU, minAttachmentMTU)
	}
	ctx, cancel := context.WithCancel(ctx)
	return &LAN{
		plan:        cfg.Plan,
		networks:    cfg.Networks,
		emit:        cfg.Emit,
		tcp:         cfg.TCP,
		largest:     cfg.MTU - ipv6Header - 8,
		refuseLocal: refuseLocal,
		idle:        udpIdle,
		ctx:         ctx,
		cancel:      cancel,
		flows:       make(map[udpKey]*udpFlow),
	}, nil
}

// Close stops the forwarder and waits for its flows to end.
func (l *LAN) Close() {
	l.cancel()
	// No flow starts once the lock is released: offer checks ctx under it.
	l.mu.Lock()
	l.mu.Unlock()
	l.wg.Wait()
}

// Wants reports whether packet, received from the gateway, is for a host
// behind the Connector. Such a packet belongs to Offer, never to the kernel
// interface.
func (l *LAN) Wants(packet []byte) bool { return l.plan.Behind(packet) }

// Dropped returns how many offered packets the forwarder did not forward.
func (l *LAN) Dropped() uint64 { return l.dropped.Load() }

// Offer hands the forwarder a packet from the gateway, which the forwarder
// then owns. A packet it will not forward, or has no room for, is dropped
// and counted. It returns nil, or the [Reason] the packet was dropped for.
// Offer does not block.
func (l *LAN) Offer(packet []byte) error {
	err := l.offer(packet)
	if err != nil {
		l.dropped.Add(1)
	}
	return err
}

func (l *LAN) offer(packet []byte) error {
	if _, err := l.plan.Admit(packet, l.networks); err != nil {
		return err
	}
	if packet[6] == protoTCP {
		if l.tcp == nil {
			return ReasonNoTCPForwarder
		}
		l.tcp.Segment(packet)
		return nil
	}
	source, destination, _ := addresses(packet)
	body := packet[ipv6Header:]
	key := udpKey{
		client: netip.AddrPortFrom(source, uint16(body[0])<<8|uint16(body[1])),
		target: netip.AddrPortFrom(destination, uint16(body[2])<<8|uint16(body[3])),
	}
	payload := body[8:]

	l.mu.Lock()
	defer l.mu.Unlock()
	if l.ctx.Err() != nil {
		return Reason("the forwarder stopped")
	}
	if known := l.flows[key]; known != nil {
		select {
		case known.datagrams <- payload:
			return nil
		default:
			return Reason("the UDP flow's queue is full")
		}
	}
	if len(l.flows) >= maxUDPFlows {
		return Reason("every UDP flow slot is in use")
	}
	held := 0
	for known := range l.flows {
		if known.client.Addr() == source {
			held++
		}
	}
	if held >= maxUDPFlowsPerSource {
		return Reason("the source holds its share of UDP flow slots")
	}
	host, _ := Embedded(l.plan.Prefix, destination)
	l.nextID++
	started := &udpFlow{id: l.nextID, datagrams: make(chan []byte, udpFlowQueue)}
	started.datagrams <- payload
	l.flows[key] = started
	l.wg.Add(1)
	go l.carry(key, started, netip.AddrPortFrom(host, key.target.Port()))
	return nil
}

// carry runs one UDP flow until it has been quiet for the idle timeout. A
// reply too large for one packet to the client is dropped: the forwarder
// does not fragment.
func (l *LAN) carry(key udpKey, f *udpFlow, target netip.AddrPort) {
	defer l.wg.Done()
	defer func() {
		l.mu.Lock()
		if l.flows[key] == f {
			delete(l.flows, key)
		}
		l.mu.Unlock()
	}()
	if l.refuseLocal && isLocal(target.Addr()) {
		return
	}
	conn, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(target))
	if err != nil {
		return
	}
	defer conn.Close()

	started := time.Now()
	var last atomic.Int64 // when the flow last carried something, since started
	l.wg.Add(1)
	go func() {
		defer l.wg.Done()
		buffer := make([]byte, 65535)
		for {
			n, err := conn.Read(buffer)
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if err != nil {
				// The host refused an earlier datagram. The pause keeps
				// an error that repeats from spinning.
				time.Sleep(10 * time.Millisecond)
				continue
			}
			last.Store(int64(time.Since(started)))
			// A withdrawn network takes its replies with it.
			if n > l.largest || !l.networks.Allows(target.Addr()) {
				continue
			}
			l.Emit(udp6(key.target, key.client, buffer[:n]))
		}
	}()

	timer := time.NewTimer(l.idle)
	defer timer.Stop()
	for {
		select {
		case <-l.ctx.Done():
			return
		case datagram := <-f.datagrams:
			_, _ = conn.Write(datagram)
			last.Store(int64(time.Since(started)))
		case <-timer.C:
			quiet := time.Since(started) - time.Duration(last.Load())
			if quiet >= l.idle {
				return
			}
			timer.Reset(l.idle - quiet)
		}
	}
}

// Emit sends a packet from a host behind the Connector to the gateway, when
// the plan releases it and there is room. A SegmentHandler sends its
// segments through it.
func (l *LAN) Emit(packet []byte) bool {
	return l.plan.Release(packet) && l.emit(packet)
}

// isLocal reports whether target is one of this machine's own addresses, or
// cannot be routed to at all. A connection to an own address arrives over
// loopback, where firewalls rarely look, and would reach services no LAN
// host can. The Connector's own address in the VPC is the way to reach the
// machine.
func isLocal(target netip.Addr) bool {
	// Connecting a UDP socket sends nothing. It only makes the system
	// choose the source address, which for an own address is that same
	// address.
	probe, err := net.DialUDP("udp4", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(target, 9)))
	if err != nil {
		return true
	}
	defer probe.Close()
	chosen, ok := probe.LocalAddr().(*net.UDPAddr)
	return !ok || chosen.AddrPort().Addr().Unmap() == target
}

// udp6 builds an IPv6 UDP packet.
func udp6(source, destination netip.AddrPort, payload []byte) []byte {
	length := 8 + len(payload)
	packet := make([]byte, ipv6Header+length)
	packet[0] = 0x60
	packet[4], packet[5] = byte(length>>8), byte(length)
	packet[6], packet[7] = protoUDP, 64
	from, to := source.Addr().As16(), destination.Addr().As16()
	copy(packet[8:24], from[:])
	copy(packet[24:40], to[:])
	body := packet[ipv6Header:]
	body[0], body[1] = byte(source.Port()>>8), byte(source.Port())
	body[2], body[3] = byte(destination.Port()>>8), byte(destination.Port())
	body[4], body[5] = byte(length>>8), byte(length)
	copy(body[8:], payload)
	checksum := ^transportSum6(packet[8:40], protoUDP, body)
	if checksum == 0 {
		checksum = 0xffff
	}
	body[6], body[7] = byte(checksum>>8), byte(checksum)
	return packet
}
