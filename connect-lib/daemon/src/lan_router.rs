//! Forwards traffic for the rest of a Connector's /96 to IPv4 hosts behind it.
//!
//! Galactic routes the whole /96 to the Connector's session. Its first address
//! is the Connector itself and stays on the kernel interface. Every other
//! address stands for the IPv4 host in its last 32 bits. Packets for those end
//! in a userspace TCP/IP stack here, and each TCP connection or UDP flow is
//! opened again from an ordinary socket. The host therefore sees the
//! Connector's own LAN address and needs no route back, and the daemon needs
//! no privilege beyond what it has. Only hosts inside an advertised network
//! are reachable, and only over TCP and UDP. The Connector machine's own
//! addresses are never reachable this way.
//!
//! Every peer in the VPC can send here, so nothing reaches the stack before
//! [`Plan::admit`] has checked it, and the stack holds no TCP connection the
//! [`Connections`] table does not know about.

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use ipnet::{Ipv4Net, Ipv6Net};
use netstack_smoltcp::{StackBuilder, TcpStream as StackStream, udp::UdpMsg};
use std::{
    collections::HashMap,
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::mpsc,
    time::Instant,
};
use tokio_util::sync::CancellationToken;

/// TCP connections the stack holds at once, across every advertised network.
/// With [`TCP_WINDOW`] this bounds the stack's buffers to about 64 MiB.
const TCP_FLOWS: usize = 512;
/// TCP connections one VPC address may hold at once.
const TCP_FLOWS_PER_SOURCE: usize = 128;
/// UDP flows forwarded at once. A flow is one client socket and one target.
const UDP_FLOWS: usize = 256;
/// UDP flows one VPC address may hold at once.
const UDP_FLOWS_PER_SOURCE: usize = 64;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A client that has not completed the TCP handshake by now loses its slot.
const TCP_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// A TCP connection that carries nothing either way for this long is closed.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// How long a finished connection may take to close in the stack before the
/// forwarder resets it there.
const TCP_CLOSE_GRACE: Duration = Duration::from_secs(2);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-direction buffer of each forwarded TCP connection.
const TCP_WINDOW: u32 = 64 * 1024;
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const QUEUE: usize = 256;
const IPV6_HEADER: usize = 40;
const TCP: u8 = 6;
const UDP: u8 = 17;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// IPv4 ranges a Connector never forwards to: its own loopback, link-local
/// (which holds cloud metadata services), multicast and the reserved blocks.
/// The controller refuses an advertisement that overlaps one; the daemon
/// checks again because it must not depend on that.
const UNROUTED: [(Ipv4Addr, u8); 5] = [
    (Ipv4Addr::new(0, 0, 0, 0), 8),
    (Ipv4Addr::new(127, 0, 0, 0), 8),
    (Ipv4Addr::new(169, 254, 0, 0), 16),
    (Ipv4Addr::new(224, 0, 0, 0), 4),
    (Ipv4Addr::new(240, 0, 0, 0), 4),
];

/// Whether a Connector may forward to `network`: masked, and clear of every
/// unrouted range. `0.0.0.0/0` overlaps them all, so it is never forwardable.
pub fn forwardable(network: &Ipv4Net) -> bool {
    network.trunc() == *network
        && UNROUTED.iter().all(|(address, length)| {
            let unrouted = Ipv4Net::new(*address, *length).expect("constant prefix length");
            !unrouted.contains(&network.network()) && !network.contains(&unrouted.network())
        })
}

/// The networks a forwarder may reach, shared between it and whatever keeps
/// them current. Cloning shares the same list.
#[derive(Clone, Debug, Default)]
pub struct Networks(Arc<RwLock<Vec<Ipv4Net>>>);

impl Networks {
    /// The networks among `advertised` this machine forwards to: forwardable,
    /// and wholly inside a network the machine's operator `permitted`. The
    /// second list is every advertised value that was left out.
    pub fn select<'a>(
        advertised: impl IntoIterator<Item = &'a str>,
        permitted: &[Ipv4Net],
    ) -> (Vec<Ipv4Net>, Vec<String>) {
        let (mut kept, mut refused) = (Vec::new(), Vec::new());
        for value in advertised {
            match value.parse::<Ipv4Net>() {
                Ok(network)
                    if forwardable(&network)
                        && permitted.iter().any(|allowed| allowed.contains(&network)) =>
                {
                    kept.push(network);
                }
                _ => refused.push(value.to_owned()),
            }
        }
        kept.sort();
        kept.dedup();
        refused.sort();
        refused.dedup();
        (kept, refused)
    }

    /// Replaces the list and reports whether it changed.
    pub fn set(&self, networks: Vec<Ipv4Net>) -> bool {
        let mut current = self.0.write().expect("networks lock");
        if *current == networks {
            return false;
        }
        *current = networks;
        true
    }

    pub fn allows(&self, host: Ipv4Addr) -> bool {
        self.0
            .read()
            .expect("networks lock")
            .iter()
            .any(|network| network.contains(&host))
    }

    pub fn list(&self) -> Vec<String> {
        self.0
            .read()
            .expect("networks lock")
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// A handle that does not keep the list alive, for a task that should
    /// stop once the forwarder using the list is gone.
    pub fn downgrade(&self) -> WeakNetworks {
        WeakNetworks(Arc::downgrade(&self.0))
    }
}

#[derive(Clone, Debug)]
pub struct WeakNetworks(Weak<RwLock<Vec<Ipv4Net>>>);

impl WeakNetworks {
    pub fn upgrade(&self) -> Option<Networks> {
        self.0.upgrade().map(Networks)
    }
}

/// Parses the operator's comma-separated list of networks this machine may
/// forward to. Unlike an advertisement, a mistake here is an error.
pub fn permitted_networks(value: &str) -> Result<Vec<Ipv4Net>, String> {
    value
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(|item| {
            item.parse::<Ipv4Net>()
                .ok()
                .filter(forwardable)
                .ok_or_else(|| {
                    format!(
                        "{item:?} is not a masked IPv4 network a Connector can forward to; loopback, link-local, multicast and reserved ranges are refused"
                    )
                })
        })
        .collect()
}

/// The IPv4 host that `address` stands for inside the Connector's /96.
pub fn embedded(prefix: Ipv6Net, address: Ipv6Addr) -> Option<Ipv4Addr> {
    (prefix.prefix_len() == 96 && prefix.contains(&address))
        .then(|| Ipv4Addr::from(u128::from(address) as u32))
}

/// The address inside the Connector's /96 that stands for `host`.
pub fn mapped(prefix: Ipv6Net, host: Ipv4Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(prefix.network()) | u128::from(u32::from(host)))
}

/// The addressing of one attachment: the Connector's /96, the one address in
/// it that is the Connector itself, and the VPC routes its peers live in.
#[derive(Clone, Debug)]
struct Plan {
    prefix: Ipv6Net,
    host: Ipv6Addr,
    routes: Vec<Ipv6Net>,
}

impl Plan {
    /// Whether `packet` is addressed to a host behind the Connector rather
    /// than to the Connector.
    fn behind(&self, packet: &[u8]) -> bool {
        addresses(packet).is_some_and(|(_, destination)| {
            destination != self.host && self.prefix.contains(&destination)
        })
    }

    /// Checks a packet from the gateway before the stack sees it, and returns
    /// the host it is for. The stack is not written for hostile input, so a
    /// packet whose TCP or UDP header does not fit its length stops here.
    fn admit(&self, packet: &[u8], networks: &Networks) -> Result<Ipv4Addr, &'static str> {
        let (source, destination) = addresses(packet).ok_or("not an IPv6 packet")?;
        let payload = packet.len() - IPV6_HEADER;
        if usize::from(u16::from_be_bytes([packet[4], packet[5]])) != payload {
            return Err("length differs from the IPv6 header");
        }
        match packet[6] {
            TCP if payload >= 20
                && (20..=payload).contains(&(usize::from(packet[IPV6_HEADER + 12] >> 4) * 4)) => {}
            UDP if payload >= 8
                && usize::from(u16::from_be_bytes([
                    packet[IPV6_HEADER + 4],
                    packet[IPV6_HEADER + 5],
                ])) == payload => {}
            TCP | UDP => return Err("malformed TCP or UDP header"),
            _ => return Err("neither TCP nor UDP"),
        }
        // The stack drops a segment whose checksum is wrong. The forwarder
        // follows connections by the segments it lets through, so it must
        // not count one the stack will not.
        if folded_sum(&source, &destination, packet[6], &packet[IPV6_HEADER..]) != 0xffff {
            return Err("wrong TCP or UDP checksum");
        }
        // Nor one it drops for any other reason, such as a malformed TCP
        // option or a port of zero. The stack's own parser decides that.
        if !stack_parses(packet, source, destination) {
            return Err("the stack would not take the packet");
        }
        if self.prefix.contains(&source) || !self.routes.iter().any(|route| route.contains(&source))
        {
            return Err("source outside the VPC routes");
        }
        if destination == self.host {
            return Err("addressed to the Connector");
        }
        let host =
            embedded(self.prefix, destination).ok_or("destination outside the Connector range")?;
        if !networks.allows(host) {
            return Err("host outside the advertised networks");
        }
        Ok(host)
    }

    /// Checks a packet from the stack before the gateway sees it.
    fn release(&self, packet: &[u8]) -> bool {
        addresses(packet).is_some_and(|(source, destination)| {
            source != self.host
                && self.prefix.contains(&source)
                && self.routes.iter().any(|route| route.contains(&destination))
        })
    }
}

fn addresses(packet: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr)> {
    if packet.len() < IPV6_HEADER || packet[0] >> 4 != 6 {
        return None;
    }
    let address = |range: std::ops::Range<usize>| {
        Ipv6Addr::from(<[u8; 16]>::try_from(&packet[range]).expect("sixteen bytes"))
    };
    Some((address(8..24), address(24..40)))
}

/// One TCP connection as the client names it: its address and port, then the
/// mapped target's.
type Tuple = (Ipv6Addr, u16, Ipv6Addr, u16);

struct Segment {
    source: (Ipv6Addr, u16),
    destination: (Ipv6Addr, u16),
    sequence: u32,
    acknowledged: u32,
    flags: u8,
}

fn segment(packet: &[u8]) -> Option<Segment> {
    let (source, destination) = addresses(packet)?;
    if packet[6] != TCP || packet.len() < IPV6_HEADER + 20 {
        return None;
    }
    let tcp = &packet[IPV6_HEADER..];
    Some(Segment {
        source: (source, u16::from_be_bytes([tcp[0], tcp[1]])),
        destination: (destination, u16::from_be_bytes([tcp[2], tcp[3]])),
        sequence: u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]),
        acknowledged: u32::from_be_bytes([tcp[8], tcp[9], tcp[10], tcp[11]]),
        flags: tcp[13],
    })
}

/// The ones' complement sum TCP and UDP checksums are built on, over the IPv6
/// pseudo header and `body`. It is `0xffff` for a body whose checksum is right.
fn folded_sum(source: &Ipv6Addr, destination: &Ipv6Addr, protocol: u8, body: &[u8]) -> u16 {
    let mut sum = 0_u32;
    let mut add = |bytes: &[u8]| {
        for pair in bytes.chunks(2) {
            sum += u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]));
        }
    };
    add(&source.octets());
    add(&destination.octets());
    add(&(body.len() as u32).to_be_bytes());
    add(&[0, 0, 0, protocol]);
    add(body);
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// Whether the stack's parser takes a TCP or UDP packet. A segment it drops
/// changes nothing in the stack, so it must change nothing here either.
fn stack_parses(packet: &[u8], source: Ipv6Addr, destination: Ipv6Addr) -> bool {
    use netstack_smoltcp::smoltcp::{
        phy::ChecksumCapabilities,
        wire::{IpAddress, Ipv6Packet, Ipv6Repr, TcpPacket, TcpRepr, UdpPacket, UdpRepr},
    };
    let Ok(ip) = Ipv6Packet::new_checked(packet) else {
        return false;
    };
    if Ipv6Repr::parse(&ip).is_err() {
        return false;
    }
    let (source, destination) = (IpAddress::Ipv6(source), IpAddress::Ipv6(destination));
    let checksums = ChecksumCapabilities::default();
    let body = &packet[IPV6_HEADER..];
    match packet[6] {
        TCP => TcpPacket::new_checked(body)
            .and_then(|tcp| TcpRepr::parse(&tcp, &source, &destination, &checksums))
            .is_ok(),
        UDP => UdpPacket::new_checked(body)
            .and_then(|udp| UdpRepr::parse(&udp, &source, &destination, &checksums))
            .is_ok(),
        _ => false,
    }
}

/// A reset from the client's side of `tuple`, for the stack only, at the
/// sequence number the stack expects next.
fn reset((client, client_port, target, target_port): Tuple, sequence: u32) -> Vec<u8> {
    let mut tcp = Vec::with_capacity(20);
    tcp.extend_from_slice(&client_port.to_be_bytes());
    tcp.extend_from_slice(&target_port.to_be_bytes());
    tcp.extend_from_slice(&sequence.to_be_bytes());
    tcp.extend_from_slice(&[0, 0, 0, 0, 0x50, RST, 0, 0, 0, 0, 0, 0]);
    let sum = !folded_sum(&client, &target, TCP, &tcp);
    tcp[16..18].copy_from_slice(&sum.to_be_bytes());
    let mut packet = vec![0x60, 0, 0, 0, 0, 20, TCP, 64];
    packet.extend_from_slice(&client.octets());
    packet.extend_from_slice(&target.octets());
    packet.extend_from_slice(&tcp);
    packet
}

struct Connection {
    /// Stops the task carrying the connection.
    stop: CancellationToken,
    opened: Instant,
    /// The client has acknowledged the stack's SYN-ACK.
    established: bool,
    /// Cancelled once the handshake is over: the task may contact the host.
    ready: CancellationToken,
    /// Since when the forwarder is done with the connection.
    closing: Option<Instant>,
    /// The stack's own first sequence number, from its SYN-ACK.
    initial: Option<u32>,
    /// The acknowledgement number the stack last sent the client: the
    /// sequence number it expects next.
    expected: Option<u32>,
    /// A reset was injected and the stack has sent nothing since.
    reset: bool,
}

/// Every TCP connection the stack holds. Left to itself the stack makes a
/// socket for each SYN it is given, keeps one whose client went away for up
/// to two hours, and never frees one that is reset during its handshake. It
/// also answers a wrong handshake acknowledgement with a reset while keeping
/// the socket. So the forwarder decides which SYNs the stack sees, lets
/// nothing but the right acknowledgement end a handshake, keeps client
/// resets from it, and closes what it has finished with there itself. An
/// entry leaves only once the stack has let go of the connection, which makes
/// [`TCP_FLOWS`] a bound on the stack's sockets.
#[derive(Default)]
struct Connections(Mutex<HashMap<Tuple, Connection>>);

impl Connections {
    /// Whether a segment from the gateway may reach the stack. A SYN is taken
    /// once per connection, within the limits; anything else must belong to a
    /// connection already taken. A reset never reaches the stack: it ends
    /// the connection here, and [`sweep`](Self::sweep) closes it there.
    fn admit(&self, segment: &Segment, parent: &CancellationToken) -> Result<(), &'static str> {
        let tuple = (
            segment.source.0,
            segment.source.1,
            segment.destination.0,
            segment.destination.1,
        );
        let mut connections = self.0.lock().expect("connections lock");
        if segment.flags & (SYN | ACK) != SYN {
            let Some(connection) = connections.get_mut(&tuple) else {
                return Err("no such TCP connection");
            };
            if segment.flags & RST != 0 {
                connection.stop.cancel();
                connection.closing.get_or_insert_with(Instant::now);
                return Err("reset by the client");
            }
            if segment.flags & SYN != 0 {
                return Err("SYN on an open TCP connection");
            }
            if !connection.established {
                // Until the handshake is over, the stack sees only the
                // segment that ends it.
                let ends_handshake = segment.flags & ACK != 0
                    && connection.expected == Some(segment.sequence)
                    && connection.initial.map(|initial| initial.wrapping_add(1))
                        == Some(segment.acknowledged);
                if !ends_handshake {
                    return Err("not the end of the TCP handshake");
                }
                connection.established = true;
                connection.ready.cancel();
            }
            return Ok(());
        }
        if connections.contains_key(&tuple) {
            return Err("repeated SYN");
        }
        if connections.len() >= TCP_FLOWS {
            return Err("every TCP slot is in use");
        }
        if connections
            .keys()
            .filter(|known| known.0 == tuple.0)
            .count()
            >= TCP_FLOWS_PER_SOURCE
        {
            return Err("the source holds its share of TCP slots");
        }
        connections.insert(
            tuple,
            Connection {
                stop: parent.child_token(),
                opened: Instant::now(),
                established: false,
                ready: CancellationToken::new(),
                closing: None,
                initial: None,
                expected: None,
                reset: false,
            },
        );
        Ok(())
    }

    /// The tokens that stop the task carrying a connection and that tell it
    /// the handshake is over.
    fn tokens(&self, tuple: &Tuple) -> Option<(CancellationToken, CancellationToken)> {
        self.0
            .lock()
            .expect("connections lock")
            .get(tuple)
            .map(|connection| (connection.stop.clone(), connection.ready.clone()))
    }

    /// The forwarder is done with the connection.
    fn close(&self, tuple: &Tuple) {
        if let Some(connection) = self.0.lock().expect("connections lock").get_mut(tuple) {
            connection.stop.cancel();
            connection.closing.get_or_insert_with(Instant::now);
        }
    }

    /// Notes a segment the stack sent the client.
    fn sent(&self, segment: &Segment) {
        let tuple = (
            segment.destination.0,
            segment.destination.1,
            segment.source.0,
            segment.source.1,
        );
        let mut connections = self.0.lock().expect("connections lock");
        let Some(connection) = connections.get_mut(&tuple) else {
            return;
        };
        if segment.flags & RST != 0 {
            // The stack gave up on the connection, but may still hold its
            // socket. The entry stays until `sweep` has closed that too.
            connection.stop.cancel();
            connection.closing.get_or_insert_with(Instant::now);
        } else if segment.flags & ACK != 0 {
            if segment.flags & SYN != 0 {
                connection.initial = Some(segment.sequence);
            }
            connection.expected = Some(segment.acknowledged);
            connection.reset = false;
        }
    }

    /// Closes connections that stalled in the handshake or whose host is no
    /// longer `allowed`, and returns the resets that make the stack drop the
    /// ones the forwarder is done with. A reset waits [`TCP_CLOSE_GRACE`]
    /// after the connection's task was stopped: by then the task has dropped
    /// its stream, which takes the stack's socket out of the handshake, where
    /// a reset would leave it behind for good.
    fn sweep(&self, allowed: impl Fn(&Tuple) -> bool) -> Vec<Vec<u8>> {
        let now = Instant::now();
        let mut resets = Vec::new();
        self.0
            .lock()
            .expect("connections lock")
            .retain(|tuple, connection| {
                let stalled = !connection.established
                    && now.duration_since(connection.opened) >= TCP_HANDSHAKE_TIMEOUT;
                if connection.closing.is_none() && (stalled || !allowed(tuple)) {
                    connection.stop.cancel();
                    connection.closing = Some(now);
                }
                let Some(closing) = connection.closing else {
                    return true;
                };
                if now.duration_since(closing) < TCP_CLOSE_GRACE {
                    return true;
                }
                // A reset the stack accepted is answered with silence. One it
                // refused is answered with the number it wants, and goes again.
                match connection.expected {
                    Some(expected) if !connection.reset => {
                        connection.reset = true;
                        resets.push(reset(*tuple, expected));
                        true
                    }
                    _ => false,
                }
            });
        resets
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.0.lock().expect("connections lock").len()
    }
}

/// Packets handed to and taken from a running forwarder.
pub struct LanRouter {
    plan: Plan,
    networks: Networks,
    inbound: mpsc::Sender<Bytes>,
    outbound: mpsc::Receiver<Bytes>,
    dropped: Arc<AtomicU64>,
    stopped: CancellationToken,
    #[cfg(test)]
    connections: Arc<Connections>,
}

impl LanRouter {
    /// Starts a forwarder for one attachment. It runs until `cancel` fires.
    pub fn start(
        prefix: Ipv6Net,
        host: Ipv6Addr,
        routes: Vec<Ipv6Net>,
        networks: Networks,
        mtu: u16,
        cancel: &CancellationToken,
    ) -> std::io::Result<Self> {
        Self::start_with(prefix, host, routes, networks, mtu, cancel, true)
    }

    fn start_with(
        prefix: Ipv6Net,
        host: Ipv6Addr,
        routes: Vec<Ipv6Net>,
        networks: Networks,
        mtu: u16,
        cancel: &CancellationToken,
        refuse_local: bool,
    ) -> std::io::Result<Self> {
        let plan = Plan {
            prefix,
            host,
            routes,
        };
        let (stack, runner, udp, tcp) = StackBuilder::default()
            .enable_tcp(true)
            .enable_udp(true)
            .mtu(usize::from(mtu))
            .tcp_recv_buffer_size(TCP_WINDOW)
            .tcp_send_buffer_size(TCP_WINDOW)
            .build()?;
        let (Some(runner), Some(udp), Some(mut tcp)) = (runner, udp, tcp) else {
            return Err(std::io::Error::other(
                "userspace network stack has no TCP or UDP",
            ));
        };
        let (mut to_stack, mut from_stack) = stack.split();
        let (inbound, mut offered) = mpsc::channel::<Bytes>(QUEUE);
        let (released, outbound) = mpsc::channel::<Bytes>(QUEUE);
        let dropped = Arc::new(AtomicU64::new(0));
        let connections = Arc::new(Connections::default());
        // Any of the tasks below ending means the forwarder no longer works.
        // `stopped` says so to whoever is reading from it.
        let stopped = cancel.child_token();

        run_all(&stopped, async move {
            if let Err(error) = runner.await {
                tracing::warn!(%error, "LAN forwarder stack stopped");
            }
        });

        let (ingress_plan, ingress_networks, ingress_dropped, ingress_connections, ingress_stopped) = (
            plan.clone(),
            networks.clone(),
            dropped.clone(),
            connections.clone(),
            stopped.clone(),
        );
        run_all(&stopped, async move {
            let mut sweep = tokio::time::interval(SWEEP_INTERVAL);
            loop {
                let packet = tokio::select! {
                    packet = offered.recv() => match packet {
                        Some(packet) => packet,
                        None => break,
                    },
                    _ = sweep.tick() => {
                        let resets = ingress_connections.sweep(|tuple| {
                            embedded(ingress_plan.prefix, tuple.2)
                                .is_some_and(|host| ingress_networks.allows(host))
                        });
                        for reset in resets {
                            let _ = to_stack.send(reset).await;
                        }
                        continue;
                    }
                };
                let refused = match ingress_plan.admit(&packet, &ingress_networks) {
                    Err(reason) => Some(reason),
                    Ok(_) => segment(&packet).and_then(|segment| {
                        ingress_connections.admit(&segment, &ingress_stopped).err()
                    }),
                };
                if let Some(reason) = refused {
                    ingress_dropped.fetch_add(1, Ordering::Relaxed);
                    tracing::trace!(reason, "LAN forwarder dropped a packet");
                    continue;
                }
                match to_stack.send(packet.to_vec()).await {
                    Ok(()) => {}
                    // The stack refused this one packet.
                    Err(error) if error.kind() == std::io::ErrorKind::InvalidInput => {
                        ingress_dropped.fetch_add(1, Ordering::Relaxed);
                    }
                    Err(error) => {
                        tracing::warn!(%error, "LAN forwarder stack takes no more packets");
                        break;
                    }
                }
            }
        });

        let (egress_plan, egress_connections) = (plan.clone(), connections.clone());
        run_all(&stopped, async move {
            while let Some(Ok(packet)) = from_stack.next().await {
                if let Some(segment) = segment(&packet) {
                    egress_connections.sent(&segment);
                }
                if egress_plan.release(&packet) && released.send(Bytes::from(packet)).await.is_err()
                {
                    break;
                }
            }
        });

        let (tcp_plan, tcp_networks, tcp_connections) =
            (plan.clone(), networks.clone(), connections.clone());
        run_all(&stopped, async move {
            while let Some((stream, client, mapped_target)) = tcp.next().await {
                let (SocketAddr::V6(client), SocketAddr::V6(mapped)) = (client, mapped_target)
                else {
                    continue;
                };
                let tuple = (*client.ip(), client.port(), *mapped.ip(), mapped.port());
                // The stack has already answered the SYN. Dropping the stream
                // closes the connection the client believes it opened.
                let (Some((stop, ready)), Some(target)) = (
                    tcp_connections.tokens(&tuple),
                    target_of(&tcp_plan, &tcp_networks, mapped_target),
                ) else {
                    tcp_connections.close(&tuple);
                    continue;
                };
                let connections = tcp_connections.clone();
                tokio::spawn(async move {
                    tokio::select! {
                        () = stop.cancelled() => {}
                        () = async {
                            // The host is contacted only once the client has
                            // finished the handshake. A host that speaks
                            // first would otherwise fill the send buffer of
                            // a socket that cannot send yet, and the stack
                            // does not close such a socket when it is dropped.
                            ready.cancelled().await;
                            if refuse_local && local(target).await {
                                return;
                            }
                            let Ok(Ok(upstream)) =
                                tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(target)).await
                            else {
                                return;
                            };
                            let _ = upstream.set_nodelay(true);
                            relay(stream, upstream).await;
                        } => {}
                    }
                    connections.close(&tuple);
                });
            }
        });

        let (udp_plan, udp_networks, udp_stopped) =
            (plan.clone(), networks.clone(), stopped.clone());
        let largest_reply = usize::from(mtu).saturating_sub(IPV6_HEADER + 8);
        run_all(&stopped, async move {
            let (mut requests, mut replies) = udp.split();
            let (reply, mut pending) = mpsc::channel::<UdpMsg>(QUEUE);
            run(&udp_stopped, async move {
                while let Some(message) = pending.recv().await {
                    if replies.send(message).await.is_err() {
                        break;
                    }
                }
            });
            let flows = Arc::new(Mutex::new(
                HashMap::<(SocketAddr, SocketAddr), UdpFlow>::new(),
            ));
            let mut next_id = 0_u64;
            while let Some((mut payload, client, mapped_target)) = requests.next().await {
                let key = (client, mapped_target);
                let known = flows
                    .lock()
                    .expect("flows lock")
                    .get(&key)
                    .map(|flow| flow.datagrams.clone());
                if let Some(datagrams) = known {
                    match datagrams.try_send(payload) {
                        Ok(()) | Err(mpsc::error::TrySendError::Full(_)) => continue,
                        // The flow just idled out. Start it again with this datagram.
                        Err(mpsc::error::TrySendError::Closed(returned)) => payload = returned,
                    }
                }
                let Some(target) = target_of(&udp_plan, &udp_networks, mapped_target) else {
                    continue;
                };
                let (datagrams, queued) = mpsc::channel::<Vec<u8>>(32);
                let _ = datagrams.try_send(payload);
                next_id += 1;
                let id = next_id;
                {
                    let mut flows = flows.lock().expect("flows lock");
                    let replaces = flows.contains_key(&key);
                    let held = flows
                        .keys()
                        .filter(|known| known.0.ip() == client.ip())
                        .count();
                    if !replaces && (flows.len() >= UDP_FLOWS || held >= UDP_FLOWS_PER_SOURCE) {
                        continue;
                    }
                    flows.insert(key, UdpFlow { id, datagrams });
                }
                let (flows, reply, networks) = (flows.clone(), reply.clone(), udp_networks.clone());
                run(&udp_stopped, async move {
                    if !(refuse_local && local(target).await) {
                        udp_flow(target, queued, largest_reply, |data| {
                            // A withdrawn network takes its replies with it.
                            networks.allows(*target.ip())
                                && reply.try_send((data, mapped_target, client)).is_ok()
                        })
                        .await;
                    }
                    let mut flows = flows.lock().expect("flows lock");
                    if flows.get(&key).is_some_and(|flow| flow.id == id) {
                        flows.remove(&key);
                    }
                });
            }
        });

        Ok(Self {
            plan,
            networks,
            inbound,
            outbound,
            dropped,
            stopped,
            #[cfg(test)]
            connections,
        })
    }

    /// Whether `packet`, received from the gateway, is for a host behind the
    /// Connector. Such a packet belongs to [`offer`](Self::offer), never to
    /// the kernel interface.
    pub fn wants(&self, packet: &[u8]) -> bool {
        self.plan.behind(packet)
    }

    /// Hands the forwarder a packet from the gateway. A packet it will not
    /// forward, or has no room for, is dropped.
    pub fn offer(&self, packet: Bytes) {
        if self.inbound.try_send(packet).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// The next packet for the gateway, or `None` once the forwarder stopped,
    /// whether it was cancelled or part of it failed.
    pub async fn next(&mut self) -> Option<Bytes> {
        tokio::select! {
            () = self.stopped.cancelled() => None,
            packet = self.outbound.recv() => packet,
        }
    }

    pub fn networks(&self) -> &Networks {
        &self.networks
    }

    pub fn dropped(&self) -> Arc<AtomicU64> {
        self.dropped.clone()
    }
}

struct UdpFlow {
    id: u64,
    datagrams: mpsc::Sender<Vec<u8>>,
}

/// Runs `work` until it ends or `cancel` fires.
fn run(cancel: &CancellationToken, work: impl Future<Output = ()> + Send + 'static) {
    let cancel = cancel.clone();
    tokio::spawn(async move {
        tokio::select! {
            () = cancel.cancelled() => {}
            () = work => {}
        }
    });
}

/// Runs a task the forwarder cannot work without: when it ends, so does
/// everything else under `stopped`.
fn run_all(stopped: &CancellationToken, work: impl Future<Output = ()> + Send + 'static) {
    let stopped = stopped.clone();
    tokio::spawn(async move {
        tokio::select! {
            () = stopped.cancelled() => {}
            () = work => stopped.cancel(),
        }
    });
}

/// The LAN socket address a connection to `mapped_target` is for. The list is
/// read again here because it may have changed since the packet was admitted.
fn target_of(plan: &Plan, networks: &Networks, mapped_target: SocketAddr) -> Option<SocketAddrV4> {
    let SocketAddr::V6(mapped_target) = mapped_target else {
        return None;
    };
    embedded(plan.prefix, *mapped_target.ip())
        .filter(|host| *mapped_target.ip() != plan.host && networks.allows(*host))
        .map(|host| SocketAddrV4::new(host, mapped_target.port()))
}

/// Whether `target` is one of this machine's own addresses, or cannot be
/// routed to at all. A connection to an own address arrives over loopback,
/// where firewalls rarely look, and would reach services no LAN host can.
/// The Connector's own address in the VPC is the way to reach the machine.
async fn local(target: SocketAddrV4) -> bool {
    let Ok(probe) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
        return true;
    };
    // Connecting a UDP socket sends nothing. It only makes the system choose
    // the source address, which for an own address is that same address.
    probe.connect((*target.ip(), 9)).await.is_err()
        || probe
            .local_addr()
            .map_or(true, |chosen| chosen.ip() == IpAddr::V4(*target.ip()))
}

async fn relay(client: StackStream, upstream: TcpStream) {
    let started = Instant::now();
    let last = AtomicU64::new(0);
    let (from_client, to_client) = tokio::io::split(client);
    let (from_upstream, to_upstream) = upstream.into_split();
    let both = async {
        let _ = tokio::try_join!(
            copy(from_client, to_upstream, &last, started),
            copy(from_upstream, to_client, &last, started),
        );
    };
    let idle = async {
        loop {
            let quiet = started
                .elapsed()
                .saturating_sub(Duration::from_millis(last.load(Ordering::Relaxed)));
            if quiet >= TCP_IDLE_TIMEOUT {
                break;
            }
            tokio::time::sleep(TCP_IDLE_TIMEOUT - quiet).await;
        }
    };
    tokio::select! {
        () = both => {}
        () = idle => {}
    }
}

async fn copy(
    mut from: impl AsyncRead + Unpin,
    mut to: impl AsyncWrite + Unpin,
    last: &AtomicU64,
    started: Instant,
) -> std::io::Result<()> {
    let mut buffer = vec![0_u8; 16 * 1024];
    loop {
        let length = from.read(&mut buffer).await?;
        if length == 0 {
            return to.shutdown().await;
        }
        to.write_all(&buffer[..length]).await?;
        last.store(
            u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }
}

/// Carries one UDP flow until it has been quiet for [`UDP_IDLE_TIMEOUT`].
/// A reply too large for one packet to the client is dropped: the forwarder
/// does not fragment.
async fn udp_flow(
    target: SocketAddrV4,
    mut datagrams: mpsc::Receiver<Vec<u8>>,
    largest_reply: usize,
    reply: impl Fn(Vec<u8>) -> bool,
) {
    let Ok(socket) = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await else {
        return;
    };
    if socket.connect(target).await.is_err() {
        return;
    }
    let mut buffer = vec![0_u8; 65_535];
    loop {
        tokio::select! {
            datagram = datagrams.recv() => {
                let Some(datagram) = datagram else { break };
                let _ = socket.send(&datagram).await;
            }
            received = socket.recv(&mut buffer) => {
                // An error here is the host refusing an earlier datagram.
                if let Ok(length) = received && length <= largest_reply {
                    reply(buffer[..length].to_vec());
                }
            }
            () = tokio::time::sleep(UDP_IDLE_TIMEOUT) => break,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MTU: u16 = 1280;

    fn prefix() -> Ipv6Net {
        "fd20:0:4c::a:0:0/96".parse().unwrap()
    }

    fn plan() -> Plan {
        Plan {
            prefix: prefix(),
            host: "fd20:0:4c::a:0:1".parse().unwrap(),
            routes: vec!["fd20:0:4c::/48".parse().unwrap()],
        }
    }

    fn client() -> Ipv6Addr {
        "fd20:0:4c::6:0:1".parse().unwrap()
    }

    fn networks(values: &[&str]) -> Networks {
        let networks = Networks::default();
        networks.set(values.iter().map(|value| value.parse().unwrap()).collect());
        networks
    }

    fn checksum(source: Ipv6Addr, destination: Ipv6Addr, protocol: u8, body: &[u8]) -> u16 {
        let mut bytes = source.octets().to_vec();
        bytes.extend_from_slice(&destination.octets());
        bytes.extend_from_slice(&(body.len() as u32).to_be_bytes());
        bytes.extend_from_slice(&[0, 0, 0, protocol]);
        bytes.extend_from_slice(body);
        let mut sum = bytes
            .chunks(2)
            .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
            .sum::<u32>();
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn ipv6(
        source: Ipv6Addr,
        destination: Ipv6Addr,
        protocol: u8,
        mut body: Vec<u8>,
        sum_at: usize,
    ) -> Bytes {
        let sum = checksum(source, destination, protocol, &body);
        body[sum_at..sum_at + 2].copy_from_slice(&sum.to_be_bytes());
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[protocol, 64]);
        packet.extend_from_slice(&source.octets());
        packet.extend_from_slice(&destination.octets());
        packet.extend_from_slice(&body);
        Bytes::from(packet)
    }

    fn udp(source: (Ipv6Addr, u16), destination: (Ipv6Addr, u16), payload: &[u8]) -> Bytes {
        let mut body = source.1.to_be_bytes().to_vec();
        body.extend_from_slice(&destination.1.to_be_bytes());
        body.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(payload);
        ipv6(source.0, destination.0, UDP, body, 6)
    }

    fn tcp(
        source: (Ipv6Addr, u16),
        destination: (Ipv6Addr, u16),
        sequence: u32,
        acknowledged: u32,
        flags: u8,
        payload: &[u8],
    ) -> Bytes {
        let mut body = source.1.to_be_bytes().to_vec();
        body.extend_from_slice(&destination.1.to_be_bytes());
        body.extend_from_slice(&sequence.to_be_bytes());
        body.extend_from_slice(&acknowledged.to_be_bytes());
        body.extend_from_slice(&[0x50, flags, 0xff, 0xff, 0, 0, 0, 0]);
        body.extend_from_slice(payload);
        ipv6(source.0, destination.0, TCP, body, 16)
    }

    async fn next(router: &mut LanRouter) -> Bytes {
        tokio::time::timeout(Duration::from_secs(5), router.next())
            .await
            .expect("the forwarder sent nothing")
            .expect("the forwarder stopped")
    }

    #[test]
    fn only_forwardable_networks_the_operator_permitted_are_selected() {
        let permitted = permitted_networks("192.168.0.0/16, 10.0.0.5/32").unwrap();
        let (kept, refused) = Networks::select(
            [
                "192.168.1.0/24",
                "10.0.0.5/32",
                "192.168.1.0/24",
                "192.168.1.7/24",
                "10.0.0.0/8",
                "172.16.0.0/12",
                "0.0.0.0/0",
                "127.0.0.1/32",
                "169.254.169.254/32",
                "168.0.0.0/6",
                "224.0.0.1/32",
                "255.255.255.255/32",
                "fd00::/64",
                "home",
            ],
            &permitted,
        );
        assert_eq!(
            kept,
            vec![
                "10.0.0.5/32".parse().unwrap(),
                "192.168.1.0/24".parse::<Ipv4Net>().unwrap()
            ]
        );
        assert_eq!(refused.len(), 11);
        assert!(refused.contains(&"10.0.0.0/8".to_owned()));
        assert_eq!(Networks::select(["192.168.1.0/24"], &[]).0, Vec::new());
        for refused in [
            "127.0.0.0/8",
            "0.0.0.0/0",
            "192.168.1.7/24",
            "fd00::/64",
            "lan",
        ] {
            assert!(permitted_networks(refused).is_err(), "{refused}");
        }
        assert_eq!(permitted_networks(" ").unwrap(), Vec::new());
    }

    #[test]
    fn a_host_is_the_last_32_bits_of_its_address_in_the_range() {
        let host = Ipv4Addr::new(192, 168, 1, 5);
        let address: Ipv6Addr = "fd20:0:4c::a:c0a8:105".parse().unwrap();
        assert_eq!(mapped(prefix(), host), address);
        assert_eq!(embedded(prefix(), address), Some(host));
        assert_eq!(
            embedded(prefix(), "fd20:0:4c::b:c0a8:105".parse().unwrap()),
            None
        );
        assert_eq!(embedded("fd20:0:4c::/64".parse().unwrap(), address), None);
    }

    #[test]
    fn admission_takes_only_tcp_and_udp_for_advertised_hosts_from_the_vpc() {
        let (plan, allowed) = (plan(), networks(&["192.168.1.0/24"]));
        let host = mapped(prefix(), Ipv4Addr::new(192, 168, 1, 5));
        let good = udp((client(), 4000), (host, 53), b"query");
        assert_eq!(
            plan.admit(&good, &allowed),
            Ok(Ipv4Addr::new(192, 168, 1, 5))
        );
        assert!(plan.behind(&good));

        let refused = |packet: Bytes| plan.admit(&packet, &allowed).unwrap_err();
        let elsewhere = mapped(prefix(), Ipv4Addr::new(192, 168, 2, 5));
        assert_eq!(
            refused(udp((client(), 4000), (elsewhere, 53), b"q")),
            "host outside the advertised networks"
        );
        assert_eq!(
            refused(udp((client(), 4000), (plan.host, 53), b"q")),
            "addressed to the Connector"
        );
        assert!(!plan.behind(&udp((client(), 4000), (plan.host, 53), b"q")));
        let outside: Ipv6Addr = "fd20:0:4c::b:c0a8:105".parse().unwrap();
        assert_eq!(
            refused(udp((client(), 4000), (outside, 53), b"q")),
            "destination outside the Connector range"
        );
        assert!(!plan.behind(&udp((client(), 4000), (outside, 53), b"q")));
        let stranger: Ipv6Addr = "2001:db8::1".parse().unwrap();
        assert_eq!(
            refused(udp((stranger, 4000), (host, 53), b"q")),
            "source outside the VPC routes"
        );
        let sibling = mapped(prefix(), Ipv4Addr::new(192, 168, 1, 9));
        assert_eq!(
            refused(udp((sibling, 4000), (host, 53), b"q")),
            "source outside the VPC routes"
        );
        assert_eq!(
            refused(ipv6(client(), host, 58, vec![128, 0, 0, 0, 0, 0, 0, 0], 2)),
            "neither TCP nor UDP"
        );
        let mut long = good.to_vec();
        long.push(0);
        assert_eq!(
            refused(Bytes::from(long)),
            "length differs from the IPv6 header"
        );
        assert_eq!(
            refused(Bytes::from_static(&[0x45; 60])),
            "not an IPv6 packet"
        );
        assert_eq!(
            plan.admit(&good, &networks(&[])),
            Err("host outside the advertised networks")
        );
    }

    #[test]
    fn only_packets_from_behind_the_connector_to_the_vpc_are_released() {
        let plan = plan();
        let host = mapped(prefix(), Ipv4Addr::new(192, 168, 1, 5));
        assert!(plan.release(&udp((host, 53), (client(), 4000), b"a")));
        assert!(!plan.release(&udp((plan.host, 53), (client(), 4000), b"a")));
        assert!(!plan.release(&udp((client(), 53), (client(), 4000), b"a")));
        assert!(!plan.release(&udp(
            (host, 53),
            ("2001:db8::1".parse().unwrap(), 4000),
            b"a"
        )));
    }

    /// A forwarder that reaches local listeners. Loopback is never
    /// forwardable in production, so the list is set directly and the refusal
    /// of the machine's own addresses is off.
    fn loopback_router(allowed: &[&str]) -> (LanRouter, CancellationToken) {
        router(allowed, false)
    }

    fn router(allowed: &[&str], refuse_local: bool) -> (LanRouter, CancellationToken) {
        let cancel = CancellationToken::new();
        let plan = plan();
        let router = LanRouter::start_with(
            plan.prefix,
            plan.host,
            plan.routes,
            networks(allowed),
            MTU,
            &cancel,
            refuse_local,
        )
        .unwrap();
        (router, cancel)
    }

    #[tokio::test]
    async fn udp_reaches_an_advertised_host_and_the_reply_returns_from_its_mapped_address() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 2048];
            while let Ok((length, peer)) = echo.recv_from(&mut buffer).await {
                assert!(peer.ip().is_loopback());
                let mut answer = b"echo:".to_vec();
                answer.extend_from_slice(&buffer[..length]);
                echo.send_to(&answer, peer).await.unwrap();
            }
        });
        let (mut router, cancel) = loopback_router(&["127.0.0.0/8"]);
        let target = mapped(prefix(), Ipv4Addr::LOCALHOST);
        for payload in [&b"one"[..], b"two"] {
            let request = udp((client(), 4000), (target, port), payload);
            assert!(router.wants(&request));
            router.offer(request);
            let reply = next(&mut router).await;
            let mut expected = b"echo:".to_vec();
            expected.extend_from_slice(payload);
            assert_eq!(addresses(&reply), Some((target, client())));
            assert_eq!(reply[6], UDP);
            assert_eq!(
                &reply[40..44],
                &[port.to_be_bytes(), 4000_u16.to_be_bytes()].concat()[..]
            );
            assert_eq!(&reply[48..], &expected[..]);
            assert_eq!(checksum(target, client(), UDP, &reply[40..]), 0);
        }
        cancel.cancel();
    }

    #[tokio::test]
    async fn tcp_reaches_an_advertised_host_and_carries_data_both_ways() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, peer) = listener.accept().await.unwrap();
            assert!(peer.ip().is_loopback());
            let mut buffer = [0_u8; 5];
            stream.read_exact(&mut buffer).await.unwrap();
            stream
                .write_all(&[&b"echo:"[..], &buffer].concat())
                .await
                .unwrap();
        });
        let (mut router, cancel) = loopback_router(&["127.0.0.0/8"]);
        let (us, them) = (
            (client(), 4000),
            (mapped(prefix(), Ipv4Addr::LOCALHOST), port),
        );

        router.offer(tcp(us, them, 1000, 0, 0x02, b""));
        let accepted = next(&mut router).await;
        assert_eq!(addresses(&accepted), Some((them.0, us.0)));
        assert_eq!(accepted[53] & 0x12, 0x12, "expected SYN-ACK");
        assert_eq!(
            u32::from_be_bytes(accepted[48..52].try_into().unwrap()),
            1001
        );
        let theirs = u32::from_be_bytes(accepted[44..48].try_into().unwrap()).wrapping_add(1);

        router.offer(tcp(us, them, 1001, theirs, 0x18, b"hello"));
        let mut received = Vec::new();
        while received.len() < 10 {
            let segment = next(&mut router).await;
            assert_eq!(addresses(&segment), Some((them.0, us.0)));
            assert_eq!(checksum(them.0, us.0, TCP, &segment[40..]), 0);
            let header = usize::from(segment[52] >> 4) * 4;
            received.extend_from_slice(&segment[40 + header..]);
        }
        assert_eq!(received, b"echo:hello");
        cancel.cancel();
    }

    #[tokio::test]
    async fn nothing_is_forwarded_to_a_host_outside_the_advertised_networks() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (mut router, cancel) = loopback_router(&["192.168.1.0/24"]);
        let dropped = router.dropped();
        let (us, them) = (
            (client(), 4000),
            (mapped(prefix(), Ipv4Addr::LOCALHOST), port),
        );
        router.offer(tcp(us, them, 1000, 0, 0x02, b""));
        router.offer(udp(us, them, b"hello"));
        let quiet = tokio::time::timeout(Duration::from_millis(500), async {
            tokio::select! {
                packet = router.next() => packet.map(|_| "a packet for the gateway"),
                accepted = listener.accept() => accepted.ok().map(|_| "a connection to the host"),
            }
        })
        .await;
        assert_eq!(quiet.ok().flatten(), None);
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        cancel.cancel();
    }

    #[tokio::test]
    async fn withdrawing_a_network_stops_packets_of_a_flow_already_open() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 64];
            while let Ok((length, peer)) = echo.recv_from(&mut buffer).await {
                echo.send_to(&buffer[..length], peer).await.unwrap();
            }
        });
        let (mut router, cancel) = loopback_router(&["127.0.0.0/8"]);
        let request = udp(
            (client(), 4000),
            (mapped(prefix(), Ipv4Addr::LOCALHOST), port),
            b"ping",
        );
        router.offer(request.clone());
        next(&mut router).await;
        assert!(router.networks().set(Vec::new()));
        router.offer(request);
        assert!(
            tokio::time::timeout(Duration::from_millis(500), router.next())
                .await
                .is_err()
        );
        cancel.cancel();
    }

    #[test]
    fn admission_refuses_tcp_and_udp_headers_that_do_not_fit_the_packet() {
        let (plan, allowed) = (plan(), networks(&["192.168.1.0/24"]));
        let host = mapped(prefix(), Ipv4Addr::new(192, 168, 1, 5));
        let refused = |packet: Bytes| plan.admit(&packet, &allowed);
        let malformed = Err("malformed TCP or UDP header");
        assert_eq!(refused(ipv6(client(), host, UDP, vec![0; 4], 0)), malformed);
        let mut short = udp((client(), 4000), (host, 53), b"abcd").to_vec();
        short[44..46].copy_from_slice(&4_u16.to_be_bytes());
        assert_eq!(refused(Bytes::from(short.clone())), malformed);
        short[44..46].copy_from_slice(&200_u16.to_be_bytes());
        assert_eq!(refused(Bytes::from(short)), malformed);
        assert_eq!(
            refused(ipv6(client(), host, TCP, vec![0; 12], 0)),
            malformed
        );
        let mut offset = tcp((client(), 4000), (host, 80), 1, 0, SYN, b"").to_vec();
        offset[52] = 0x40;
        assert_eq!(refused(Bytes::from(offset.clone())), malformed);
        offset[52] = 0xf0;
        assert_eq!(refused(Bytes::from(offset)), malformed);
        assert!(refused(tcp((client(), 4000), (host, 80), 1, 0, SYN, b"")).is_ok());

        // The stack would drop these, so the forwarder must not count them.
        let wrong = Err("wrong TCP or UDP checksum");
        let mut segment = tcp((client(), 4000), (host, 80), 1, 0, SYN, b"").to_vec();
        segment[56] ^= 0xff;
        assert_eq!(refused(Bytes::from(segment)), wrong);
        let mut datagram = udp((client(), 4000), (host, 53), b"abcd").to_vec();
        datagram[46..48].copy_from_slice(&[0, 0]);
        assert_eq!(refused(Bytes::from(datagram)), wrong);

        // So would it drop a malformed option, a port of zero, or flags that
        // do not go together, whatever the checksum says.
        let unparsed = Err("the stack would not take the packet");
        let with = |ports: (u16, u16), flags: u8, options: &[u8]| {
            let mut body = ports.0.to_be_bytes().to_vec();
            body.extend_from_slice(&ports.1.to_be_bytes());
            body.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0]);
            body.push(((20 + options.len()) as u8 / 4) << 4);
            body.extend_from_slice(&[flags, 0xff, 0xff, 0, 0, 0, 0]);
            body.extend_from_slice(options);
            ipv6(client(), host, TCP, body, 16)
        };
        assert!(refused(with((4000, 80), ACK, &[1, 1, 1, 1])).is_ok());
        assert_eq!(refused(with((4000, 80), ACK, &[2, 3, 0, 0])), unparsed);
        assert_eq!(refused(with((4000, 80), ACK, &[8, 10, 0, 0])), unparsed);
        assert_eq!(refused(with((0, 80), ACK, &[])), unparsed);
        assert_eq!(refused(with((4000, 0), ACK, &[])), unparsed);
        assert_eq!(refused(with((4000, 80), SYN | 0x01, &[])), unparsed);
    }

    #[tokio::test]
    async fn malformed_udp_does_not_stop_the_forwarder() {
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buffer = [0_u8; 64];
            while let Ok((length, peer)) = echo.recv_from(&mut buffer).await {
                echo.send_to(&buffer[..length], peer).await.unwrap();
            }
        });
        let (mut router, cancel) = loopback_router(&["127.0.0.0/8"]);
        let target = mapped(prefix(), Ipv4Addr::LOCALHOST);
        let dropped = router.dropped();
        router.offer(ipv6(client(), target, UDP, vec![0; 4], 0));
        let mut wrong = udp((client(), 4000), (target, port), b"abcd").to_vec();
        wrong[44..46].copy_from_slice(&4_u16.to_be_bytes());
        router.offer(Bytes::from(wrong));
        for _ in 0..3 {
            router.offer(udp((client(), 4000), (target, port), b"ping"));
            assert_eq!(&next(&mut router).await[48..], b"ping");
        }
        assert_eq!(dropped.load(Ordering::Relaxed), 2);
        cancel.cancel();
    }

    #[tokio::test]
    async fn a_repeated_syn_opens_one_connection_to_the_host() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (mut router, cancel) = loopback_router(&["127.0.0.0/8"]);
        let (us, them) = (
            (client(), 4000),
            (mapped(prefix(), Ipv4Addr::LOCALHOST), port),
        );
        for _ in 0..3 {
            router.offer(tcp(us, them, 1000, 0, SYN, b""));
        }
        let accepted = next(&mut router).await;
        let theirs = u32::from_be_bytes(accepted[44..48].try_into().unwrap()).wrapping_add(1);
        router.offer(tcp(us, them, 1001, theirs, ACK, b""));
        let _first = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .expect("no connection reached the host")
            .unwrap();
        let second = tokio::time::timeout(Duration::from_millis(500), listener.accept()).await;
        assert!(second.is_err(), "a repeated SYN opened a second connection");
        assert_eq!(router.connections.len(), 1);
        assert_eq!(router.dropped().load(Ordering::Relaxed), 2);
        cancel.cancel();
    }

    #[tokio::test]
    async fn a_connection_the_forwarder_is_done_with_is_closed_in_the_stack() {
        // The host speaks first, as an SSH or SMTP server does, and the
        // client never completes the handshake: the stack is left holding a
        // half-open connection. Had the host been contacted, its greeting
        // would sit in a socket that cannot send, which the stack never
        // closes.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let greeted = Arc::new(AtomicU64::new(0));
        let greetings = greeted.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                greetings.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let _ = stream.write_all(b"greeting").await;
                    let _ = stream.read(&mut [0_u8; 1]).await;
                });
            }
        });
        let (mut router, cancel) = loopback_router(&["127.0.0.0/8"]);
        let (us, them) = (
            (client(), 4000),
            (mapped(prefix(), Ipv4Addr::LOCALHOST), port),
        );
        router.offer(tcp(us, them, 1000, 0, SYN, b""));
        let accepted = next(&mut router).await;
        assert_eq!(accepted[53] & 0x12, 0x12);

        // An acknowledgement the stack drops, here for a malformed option,
        // does not count as the end of the handshake either.
        let mut body = us.1.to_be_bytes().to_vec();
        body.extend_from_slice(&them.1.to_be_bytes());
        body.extend_from_slice(&1001_u32.to_be_bytes());
        let theirs = u32::from_be_bytes(accepted[44..48].try_into().unwrap()).wrapping_add(1);
        body.extend_from_slice(&theirs.to_be_bytes());
        body.extend_from_slice(&[0x60, ACK, 0xff, 0xff, 0, 0, 0, 0, 2, 3, 0, 0]);
        router.offer(ipv6(us.0, them.0, TCP, body, 16));

        // The table lets go only once the stack has. After that the stack
        // must stay silent instead of sending its SYN-ACK or a FIN again.
        let connections = router.connections.clone();
        let emptied = tokio::time::timeout(Duration::from_secs(20), async {
            loop {
                tokio::select! {
                    _ = router.next() => {}
                    () = tokio::time::sleep(Duration::from_millis(100)) => {
                        if connections.len() == 0 { break }
                    }
                }
            }
        })
        .await;
        assert!(emptied.is_ok(), "the connection was never released");
        assert_eq!(
            greeted.load(Ordering::Relaxed),
            0,
            "the host was contacted before the handshake was over"
        );
        let later = tokio::time::timeout(Duration::from_secs(4), router.next()).await;
        assert!(
            later.is_err(),
            "the stack still holds the connection: {later:?}"
        );

        // The same client port can be used again, and the connection it
        // opens starts with the host's greeting rather than anything older.
        router.offer(tcp(us, them, 5000, 0, SYN, b""));
        let again = next(&mut router).await;
        assert_eq!(again[53] & 0x12, 0x12);
        assert_eq!(u32::from_be_bytes(again[48..52].try_into().unwrap()), 5001);
        let theirs = u32::from_be_bytes(again[44..48].try_into().unwrap()).wrapping_add(1);
        router.offer(tcp(us, them, 5001, theirs, ACK, b""));
        let mut received = Vec::new();
        while received.len() < 8 {
            let segment = next(&mut router).await;
            let header = usize::from(segment[52] >> 4) * 4;
            if segment.len() > 40 + header {
                assert_eq!(
                    u32::from_be_bytes(segment[44..48].try_into().unwrap()),
                    theirs.wrapping_add(received.len() as u32)
                );
                received.extend_from_slice(&segment[40 + header..]);
            }
        }
        assert_eq!(received, b"greeting");
        assert_eq!(greeted.load(Ordering::Relaxed), 1);
        cancel.cancel();
    }

    #[tokio::test(start_paused = true)]
    async fn the_table_bounds_connections_and_closes_the_ones_it_is_done_with() {
        let connections = Connections::default();
        let parent = CancellationToken::new();
        let host = mapped(prefix(), Ipv4Addr::new(192, 168, 1, 5));
        let from_client = |source: Ipv6Addr, port: u16, flags: u8, numbers: (u32, u32)| Segment {
            source: (source, port),
            destination: (host, 80),
            sequence: numbers.0,
            acknowledged: numbers.1,
            flags,
        };
        let other: Ipv6Addr = "fd20:0:4c::8:0:1".parse().unwrap();
        let admit = |segment: Segment| connections.admit(&segment, &parent);
        for port in 0..TCP_FLOWS_PER_SOURCE as u16 {
            assert_eq!(admit(from_client(client(), port, SYN, (76, 0))), Ok(()));
        }
        assert_eq!(
            admit(from_client(client(), 9000, SYN, (76, 0))),
            Err("the source holds its share of TCP slots")
        );
        assert_eq!(
            admit(from_client(client(), 0, SYN, (76, 0))),
            Err("repeated SYN")
        );
        assert_eq!(admit(from_client(other, 1, SYN, (76, 0))), Ok(()));
        assert_eq!(
            admit(from_client(other, 2, ACK, (77, 501))),
            Err("no such TCP connection")
        );

        // The stack answered four SYNs: it starts at 500 and expects 77.
        let from_stack = |port: u16, flags: u8, acknowledged: u32| Segment {
            source: (host, 80),
            destination: (client(), port),
            sequence: 500,
            acknowledged,
            flags,
        };
        for port in 0..4 {
            connections.sent(&from_stack(port, SYN | ACK, 77));
        }
        // Only the acknowledgement of that SYN-ACK ends a handshake. Anything
        // else would have the stack reset the client and keep the socket.
        let unfinished = Err("not the end of the TCP handshake");
        assert_eq!(admit(from_client(client(), 0, ACK, (77, 508))), unfinished);
        assert_eq!(admit(from_client(client(), 0, ACK, (78, 501))), unfinished);
        assert_eq!(admit(from_client(client(), 0, 0, (77, 501))), unfinished);
        assert_eq!(
            admit(from_client(client(), 5, ACK, (77, 501))),
            unfinished,
            "no SYN-ACK yet"
        );
        assert_eq!(
            admit(from_client(client(), 0, SYN | ACK, (77, 501))),
            Err("SYN on an open TCP connection")
        );
        assert_eq!(admit(from_client(client(), 0, ACK, (77, 501))), Ok(()));
        assert_eq!(
            admit(from_client(client(), 0, ACK, (90, 600))),
            Ok(()),
            "established"
        );

        // One client resets, and the stack resets another. Neither entry
        // leaves before the stack's socket has been closed.
        let reset_by_client = connections.tokens(&(client(), 2, host, 80)).unwrap().0;
        assert_eq!(
            admit(from_client(client(), 2, RST, (77, 0))),
            Err("reset by the client")
        );
        assert!(reset_by_client.is_cancelled());
        let reset_by_stack = connections.tokens(&(client(), 3, host, 80)).unwrap().0;
        connections.sent(&from_stack(3, RST, 0));
        assert!(reset_by_stack.is_cancelled());
        assert_eq!(connections.len(), TCP_FLOWS_PER_SOURCE + 1);
        assert!(
            connections.sweep(|_| true).is_empty(),
            "closing has a grace period"
        );

        tokio::time::advance(TCP_CLOSE_GRACE).await;
        let closing = connections.sweep(|_| true);
        assert_eq!(closing.len(), 2);
        for packet in &closing {
            assert_eq!(packet[53], RST);
            assert_eq!(&packet[44..48], &77_u32.to_be_bytes());
            assert_eq!(checksum(client(), host, TCP, &packet[40..]), 0);
        }
        assert!(connections.sweep(|_| true).is_empty());
        assert_eq!(
            connections.len(),
            TCP_FLOWS_PER_SOURCE - 1,
            "silence after a reset releases the slot"
        );

        // Every handshake still open stalls, and waits out the grace period
        // so that its task has let go of the stream before the reset.
        let stalled = connections.tokens(&(client(), 1, host, 80)).unwrap().0;
        tokio::time::advance(TCP_HANDSHAKE_TIMEOUT).await;
        assert!(connections.sweep(|_| true).is_empty());
        assert!(stalled.is_cancelled());
        tokio::time::advance(TCP_CLOSE_GRACE).await;
        assert_eq!(
            connections.sweep(|_| true).len(),
            1,
            "the one the stack answered"
        );
        // Stalled connections the stack never answered are simply forgotten.
        assert_eq!(connections.len(), 2);
        assert!(connections.sweep(|_| true).is_empty());
        assert_eq!(connections.len(), 1, "the established connection");

        // A withdrawn network closes what is still open.
        assert!(connections.sweep(|_| false).is_empty());
        tokio::time::advance(TCP_CLOSE_GRACE).await;
        assert_eq!(connections.sweep(|_| false).len(), 1);
        // The stack answers a reset it refused, and the reset goes again.
        connections.sent(&from_stack(0, ACK, 99));
        let again = connections.sweep(|_| false);
        assert_eq!(&again[0][44..48], &99_u32.to_be_bytes());
        assert!(connections.sweep(|_| false).is_empty());
        assert_eq!(connections.len(), 0);
    }

    #[tokio::test]
    async fn a_wrong_handshake_acknowledgement_never_reaches_the_stack() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (mut router, cancel) = loopback_router(&["127.0.0.0/8"]);
        let (us, them) = (
            (client(), 4000),
            (mapped(prefix(), Ipv4Addr::LOCALHOST), port),
        );
        router.offer(tcp(us, them, 1000, 0, SYN, b""));
        let accepted = next(&mut router).await;
        let theirs = u32::from_be_bytes(accepted[44..48].try_into().unwrap());

        // Given this acknowledgement the stack would reset the client and
        // keep its socket, with nothing left here to close it.
        router.offer(tcp(us, them, 1001, theirs.wrapping_add(8), ACK, b""));
        let reset = tokio::time::timeout(Duration::from_millis(1500), async {
            loop {
                let packet = router.next().await.expect("the forwarder stopped");
                if packet[53] & RST != 0 {
                    break;
                }
            }
        })
        .await;
        assert!(reset.is_err(), "the stack saw the wrong acknowledgement");
        assert_eq!(router.dropped().load(Ordering::Relaxed), 1);
        assert_eq!(router.connections.len(), 1);

        // The right one still completes the handshake and carries data.
        router.offer(tcp(us, them, 1001, theirs.wrapping_add(1), 0x18, b"hello"));
        let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
            .await
            .unwrap()
            .unwrap();
        let mut buffer = [0_u8; 5];
        tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buffer))
            .await
            .expect("the data never reached the host")
            .unwrap();
        assert_eq!(&buffer, b"hello");
        cancel.cancel();
    }

    #[tokio::test]
    async fn the_machines_own_addresses_are_not_forwarded_to() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let echo = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (mut router, cancel) = router(&["127.0.0.0/8"], true);
        let target = mapped(prefix(), Ipv4Addr::LOCALHOST);
        router.offer(tcp((client(), 4000), (target, port), 1000, 0, SYN, b""));
        router.offer(udp(
            (client(), 4000),
            (target, echo.local_addr().unwrap().port()),
            b"ping",
        ));
        let mut buffer = [0_u8; 8];
        let reached = tokio::time::timeout(Duration::from_millis(700), async {
            tokio::select! {
                accepted = listener.accept() => accepted.map(|_| "tcp").ok(),
                received = echo.recv_from(&mut buffer) => received.map(|_| "udp").ok(),
            }
        })
        .await;
        assert_eq!(reached.ok().flatten(), None);
        assert!(local(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 80)).await);
        while tokio::time::timeout(Duration::from_millis(50), router.next())
            .await
            .is_ok()
        {}
        cancel.cancel();
    }
}
