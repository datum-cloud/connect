//! Forwards traffic for the rest of a Connector's /96 to IPv4 hosts behind it.
//!
//! Galactic routes the whole /96 to the Connector's session. Its first address
//! is the Connector itself and stays on the kernel interface. Every other
//! address stands for the IPv4 host in its last 32 bits. Packets for those end
//! in a userspace TCP/IP stack here, and each TCP connection or UDP flow is
//! opened again from an ordinary socket. The host therefore sees the
//! Connector's own LAN address and needs no route back, and the daemon needs
//! no privilege beyond what it has. Only hosts inside an advertised network
//! are reachable, and only over TCP and UDP.

use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use ipnet::{Ipv4Net, Ipv6Net};
use netstack_smoltcp::{StackBuilder, TcpStream as StackStream, udp::UdpMsg};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4},
    sync::{
        Arc, Mutex, RwLock, Weak,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpStream, UdpSocket},
    sync::{Semaphore, mpsc},
    time::Instant,
};
use tokio_util::sync::CancellationToken;

/// TCP connections forwarded at once, across every advertised network.
const TCP_FLOWS: usize = 512;
/// UDP flows forwarded at once. A flow is one client socket and one target.
const UDP_FLOWS: usize = 256;
const TCP_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A TCP connection that carries nothing either way for this long is closed.
/// It also bounds how long a handshake the client never finishes holds a slot.
const TCP_IDLE_TIMEOUT: Duration = Duration::from_secs(15 * 60);
const UDP_IDLE_TIMEOUT: Duration = Duration::from_secs(60);
/// Per-direction buffer of each forwarded TCP connection.
const TCP_WINDOW: u32 = 128 * 1024;
const QUEUE: usize = 256;
const IPV6_HEADER: usize = 40;
const TCP: u8 = 6;
const UDP: u8 = 17;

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

/// The advertised networks, shared between the forwarder and whatever keeps
/// them current. Cloning shares the same list.
#[derive(Clone, Debug, Default)]
pub struct Networks(Arc<RwLock<Vec<Ipv4Net>>>);

impl Networks {
    /// Keeps the forwardable IPv4 networks among `values` and drops the rest.
    pub fn parse<'a>(values: impl IntoIterator<Item = &'a str>) -> Vec<Ipv4Net> {
        let mut networks = values
            .into_iter()
            .filter_map(|value| value.parse::<Ipv4Net>().ok())
            .filter(forwardable)
            .collect::<Vec<_>>();
        networks.sort();
        networks.dedup();
        networks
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
    /// the host it is for.
    fn admit(&self, packet: &[u8], networks: &Networks) -> Result<Ipv4Addr, &'static str> {
        let (source, destination) = addresses(packet).ok_or("not an IPv6 packet")?;
        if usize::from(u16::from_be_bytes([packet[4], packet[5]])) != packet.len() - IPV6_HEADER {
            return Err("length differs from the IPv6 header");
        }
        if !matches!(packet[6], TCP | UDP) {
            return Err("neither TCP nor UDP");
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

/// A TCP segment that opens a connection: SYN without ACK.
fn opens_connection(packet: &[u8]) -> bool {
    packet[6] == TCP && packet.len() >= IPV6_HEADER + 14 && packet[IPV6_HEADER + 13] & 0x12 == 0x02
}

/// Packets handed to and taken from a running forwarder.
pub struct LanRouter {
    plan: Plan,
    networks: Networks,
    inbound: mpsc::Sender<Bytes>,
    outbound: mpsc::Receiver<Bytes>,
    dropped: Arc<AtomicU64>,
}

impl LanRouter {
    /// Starts a forwarder for one attachment. It runs until `cancel` fires.
    pub fn start(
        prefix: Ipv6Net,
        host: Ipv6Addr,
        routes: Vec<Ipv6Net>,
        networks: Networks,
        mtu: u16,
        cancel: CancellationToken,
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
        let slots = Arc::new(Semaphore::new(TCP_FLOWS));

        run(&cancel, async move {
            if let Err(error) = runner.await {
                tracing::warn!(%error, "LAN forwarder stack stopped");
            }
        });

        let (ingress_plan, ingress_networks, ingress_dropped, ingress_slots) = (
            plan.clone(),
            networks.clone(),
            dropped.clone(),
            slots.clone(),
        );
        run(&cancel, async move {
            while let Some(packet) = offered.recv().await {
                let refused = match ingress_plan.admit(&packet, &ingress_networks) {
                    Err(reason) => Some(reason),
                    Ok(_)
                        if opens_connection(&packet) && ingress_slots.available_permits() == 0 =>
                    {
                        Some("every TCP slot is in use")
                    }
                    Ok(_) => None,
                };
                if let Some(reason) = refused {
                    ingress_dropped.fetch_add(1, Ordering::Relaxed);
                    tracing::trace!(reason, "LAN forwarder dropped a packet");
                    continue;
                }
                if to_stack.send(packet.to_vec()).await.is_err() {
                    break;
                }
            }
        });

        let egress_plan = plan.clone();
        run(&cancel, async move {
            while let Some(Ok(packet)) = from_stack.next().await {
                if egress_plan.release(&packet) && released.send(Bytes::from(packet)).await.is_err()
                {
                    break;
                }
            }
        });

        let (tcp_plan, tcp_networks, tcp_cancel) = (plan.clone(), networks.clone(), cancel.clone());
        run(&cancel, async move {
            while let Some((stream, _client, target)) = tcp.next().await {
                // The stack has already answered the SYN. Dropping the stream
                // here closes the connection the client believes it opened.
                let Some(target) = target_of(&tcp_plan, &tcp_networks, target) else {
                    continue;
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                run(&tcp_cancel, async move {
                    let _slot = slot;
                    let Ok(Ok(upstream)) =
                        tokio::time::timeout(TCP_CONNECT_TIMEOUT, TcpStream::connect(target)).await
                    else {
                        return;
                    };
                    let _ = upstream.set_nodelay(true);
                    relay(stream, upstream).await;
                });
            }
        });

        let (udp_plan, udp_networks, udp_cancel) = (plan.clone(), networks.clone(), cancel.clone());
        let largest_reply = usize::from(mtu).saturating_sub(IPV6_HEADER + 8);
        run(&cancel, async move {
            let (mut requests, mut replies) = udp.split();
            let (reply, mut pending) = mpsc::channel::<UdpMsg>(QUEUE);
            run(&udp_cancel, async move {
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
                    if !flows.contains_key(&key) && flows.len() >= UDP_FLOWS {
                        continue;
                    }
                    flows.insert(key, UdpFlow { id, datagrams });
                }
                let (flows, reply) = (flows.clone(), reply.clone());
                run(&udp_cancel, async move {
                    udp_flow(target, queued, largest_reply, |data| {
                        reply.try_send((data, mapped_target, client)).is_ok()
                    })
                    .await;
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

    /// The next packet for the gateway, or `None` once the forwarder stopped.
    pub async fn next(&mut self) -> Option<Bytes> {
        self.outbound.recv().await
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

fn run(cancel: &CancellationToken, work: impl Future<Output = ()> + Send + 'static) {
    let cancel = cancel.clone();
    tokio::spawn(async move {
        tokio::select! {
            () = cancel.cancelled() => {}
            () = work => {}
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
    fn only_masked_networks_clear_of_unrouted_ranges_are_forwardable() {
        let kept = Networks::parse([
            "192.168.1.0/24",
            "10.0.0.5/32",
            "192.168.1.0/24",
            "192.168.1.7/24",
            "0.0.0.0/0",
            "127.0.0.1/32",
            "169.254.169.254/32",
            "168.0.0.0/6",
            "224.0.0.1/32",
            "255.255.255.255/32",
            "fd00::/64",
            "home",
        ]);
        assert_eq!(
            kept,
            vec![
                "10.0.0.5/32".parse().unwrap(),
                "192.168.1.0/24".parse::<Ipv4Net>().unwrap()
            ]
        );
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

    fn loopback_router(allowed: &[&str]) -> (LanRouter, CancellationToken) {
        let cancel = CancellationToken::new();
        let plan = plan();
        // Loopback is never forwardable in production. The tests reach local
        // listeners through it by setting the list directly.
        let router = LanRouter::start(
            plan.prefix,
            plan.host,
            plan.routes,
            networks(allowed),
            MTU,
            cancel.clone(),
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
}
