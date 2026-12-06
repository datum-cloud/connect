//! Carries connections that hosts behind this Connector open to hosts behind
//! another Connector.
//!
//! A LAN host addresses the other site by its IPv4 address. The LAN routes
//! that network to this machine, the kernel forwards the packet into an IPv4
//! interface, and it arrives here. The VPC carries only IPv6, so each packet
//! is rewritten: the sender becomes its IPv4 address inside this Connector's
//! /96, and the destination the same inside the range the other Connector's
//! advertisement was given. The other Connector's forwarder delivers it.
//!
//! Replies come back to an address in this Connector's /96, which is also
//! where peers send to reach hosts here. A table of the flows LAN hosts have
//! opened tells the two apart: a packet that answers one is rewritten back to
//! IPv4, and anything else is left for the forwarder. So a peer can put an
//! IPv4 packet on this LAN only as the answer to a flow a LAN host opened.

use crate::lan_router::{embedded, forwardable, mapped};
use bytes::Bytes;
use ipnet::{Ipv4Net, Ipv6Net};
use std::{
    collections::HashMap,
    net::{Ipv4Addr, Ipv6Addr},
    sync::{Arc, RwLock, Weak},
    time::Duration,
};
use tokio::time::Instant;

const IPV4_HEADER: usize = 20;
const IPV6_HEADER: usize = 40;
const TCP: u8 = 6;
const UDP: u8 = 17;

/// The tunnel endpoints of the IPv4 interface. RFC 7335 sets 192.0.0.0/29
/// aside for the IPv4 ends of a tunnel that carries IPv4 over IPv6, so these
/// collide with nothing on a LAN.
pub const INTERFACE_ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 2);
pub const INTERFACE_PEER: Ipv4Addr = Ipv4Addr::new(192, 0, 0, 1);

/// Flows open at once, and how many of them one LAN host may hold.
const FLOWS: usize = 4096;
const FLOWS_PER_HOST: usize = 1024;
/// How long a TCP flow may stay silent: before the other site answers, once
/// it has (RFC 5382 asks for at least 2 hours 4 minutes), and after a reset
/// or both sides' FIN.
const TCP_OPENING: Duration = Duration::from_secs(4 * 60);
const TCP_ESTABLISHED: Duration = Duration::from_secs(2 * 60 * 60 + 4 * 60);
const TCP_CLOSED: Duration = Duration::from_secs(10);
const UDP_IDLE: Duration = Duration::from_secs(60);
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);

/// An IPv4 network behind another Connector, and that Connector's /96.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Remote {
    pub network: Ipv4Net,
    pub prefix: Ipv6Net,
}

/// The other sites this Connector routes to. The list follows the project's
/// advertisements while an attachment is up.
#[derive(Clone, Debug, Default)]
pub struct Remotes(Arc<RwLock<Vec<Remote>>>);

#[derive(Clone, Debug)]
pub struct WeakRemotes(Weak<RwLock<Vec<Remote>>>);

impl WeakRemotes {
    pub fn upgrade(&self) -> Option<Remotes> {
        self.0.upgrade().map(Remotes)
    }
}

impl Remotes {
    /// The routes among `advertised` this machine sends to. `advertised`
    /// holds each route another Connector's advertisement was given: the
    /// Connector, the IPv4 network and the IPv6 range it maps to. A route is
    /// taken when the operator permitted its network, the network is none of
    /// this site's own, and the range lies in the attached VPC. A Connector
    /// with several bindings has a range in each, and the first is taken.
    /// Networks that two Connectors claim are refused for both. Returns what
    /// was taken and the networks refused.
    pub fn select<'a>(
        advertised: impl IntoIterator<Item = (&'a str, &'a str, &'a str)>,
        permitted: &[Ipv4Net],
        local: &[Ipv4Net],
        vpc: &[Ipv6Net],
    ) -> (Vec<Remote>, Vec<String>) {
        let (mut taken, mut refused) = (Vec::<Remote>::new(), Vec::new());
        let mut candidates = Vec::<(&str, &str, Option<Remote>)>::new();
        for (connector, network, range) in advertised {
            let remote = network
                .parse::<Ipv4Net>()
                .ok()
                .zip(range.parse::<Ipv6Net>().ok())
                .filter(|(network, range)| {
                    forwardable(network)
                        && range.prefix_len() == 96 + network.prefix_len()
                        && embedded(prefix_of(range), range.network()) == Some(network.network())
                        && permitted.iter().any(|allowed| allowed.contains(network))
                        && !local.iter().any(|own| overlap(own, network))
                        && vpc.iter().any(|route| route.contains(range))
                })
                .map(|(network, range)| Remote {
                    network,
                    prefix: prefix_of(&range),
                });
            candidates.push((connector, network, remote));
        }
        for (connector, network, remote) in &candidates {
            // A network two Connectors both claim leads to neither: which of
            // them is the site is not for this machine to guess.
            let contested = remote.is_some_and(|remote| {
                candidates.iter().any(|(other, _, claim)| {
                    other != connector
                        && claim.is_some_and(|claim| overlap(&claim.network, &remote.network))
                })
            });
            match remote {
                Some(remote)
                    if !contested && taken.iter().any(|known| known.network == remote.network) => {}
                Some(remote)
                    if !contested
                        && !taken
                            .iter()
                            .any(|known| overlap(&known.network, &remote.network)) =>
                {
                    taken.push(*remote);
                }
                _ => refused.push((*network).to_owned()),
            }
        }
        (taken, refused)
    }

    /// Replaces the list. Returns whether it changed.
    pub fn set(&self, remotes: Vec<Remote>) -> bool {
        let mut current = self.0.write().expect("remotes lock");
        let changed = *current != remotes;
        *current = remotes;
        changed
    }

    pub fn list(&self) -> Vec<String> {
        self.0
            .read()
            .expect("remotes lock")
            .iter()
            .map(|remote| remote.network.to_string())
            .collect()
    }

    pub fn downgrade(&self) -> WeakRemotes {
        WeakRemotes(Arc::downgrade(&self.0))
    }

    fn toward(&self, host: Ipv4Addr) -> Option<Remote> {
        self.0
            .read()
            .expect("remotes lock")
            .iter()
            .find(|remote| remote.network.contains(&host))
            .copied()
    }

    fn from(&self, address: Ipv6Addr) -> Option<Ipv4Addr> {
        self.0
            .read()
            .expect("remotes lock")
            .iter()
            .find_map(|remote| {
                embedded(remote.prefix, address).filter(|host| remote.network.contains(host))
            })
    }
}

fn overlap(left: &Ipv4Net, right: &Ipv4Net) -> bool {
    left.contains(&right.network()) || right.contains(&left.network())
}

/// The /96 a mapped range belongs to.
fn prefix_of(range: &Ipv6Net) -> Ipv6Net {
    Ipv6Net::new(range.network(), 96)
        .expect("constant prefix length")
        .trunc()
}

/// A flow a LAN host opened: protocol, the host and its port, the remote
/// host and its port.
type Flow = (u8, Ipv4Addr, u16, Ipv4Addr, u16);

#[derive(Debug)]
struct State {
    seen: Instant,
    /// The /96 the flow was sent to. Only that Connector may answer it, so
    /// a network that moves to another Connector does not take its open
    /// flows along.
    remote: Ipv6Net,
    answered: bool,
    /// A FIN went out, and one came back.
    finished: (bool, bool),
    reset: bool,
}

impl State {
    fn idle(&self, protocol: u8) -> Duration {
        if protocol != TCP {
            UDP_IDLE
        } else if self.reset || self.finished == (true, true) {
            TCP_CLOSED
        } else if self.answered {
            TCP_ESTABLISHED
        } else {
            TCP_OPENING
        }
    }

    fn live(&self, protocol: u8, now: Instant) -> bool {
        now.duration_since(self.seen) < self.idle(protocol)
    }
}

const FIN: u8 = 0x01;
const SYN: u8 = 0x02;
const RST: u8 = 0x04;
const ACK: u8 = 0x10;

/// The flags of a TCP header already checked by [`ports`]. UDP has none.
fn flags(protocol: u8, body: &[u8]) -> u8 {
    if protocol == TCP { body[13] } else { 0 }
}

/// Rewrites packets between this site's IPv4 hosts and the VPC.
#[derive(Debug)]
pub struct SiteRouter {
    /// This Connector's /96.
    prefix: Ipv6Net,
    /// The IPv4 networks of this site whose hosts may send.
    local: Vec<Ipv4Net>,
    remotes: Remotes,
    /// The largest IPv6 packet the session carries.
    mtu: usize,
    flows: HashMap<Flow, State>,
    swept: Instant,
}

impl SiteRouter {
    pub fn new(prefix: Ipv6Net, local: Vec<Ipv4Net>, remotes: Remotes, mtu: u16) -> Self {
        Self {
            prefix,
            local,
            remotes,
            mtu: usize::from(mtu),
            flows: HashMap::new(),
            swept: Instant::now(),
        }
    }

    pub fn remotes(&self) -> &Remotes {
        &self.remotes
    }

    /// The MTU of the IPv4 interface: an IPv6 header is 20 bytes longer than
    /// the IPv4 header it replaces.
    pub fn interface_mtu(mtu: u16) -> u16 {
        mtu - (IPV6_HEADER - IPV4_HEADER) as u16
    }

    /// Rewrites an IPv4 packet from a LAN host for the VPC.
    pub fn outbound(&mut self, packet: &[u8]) -> Result<Bytes, &'static str> {
        if packet.len() < IPV4_HEADER || packet[0] != 0x45 {
            return Err("not an IPv4 packet without options");
        }
        if usize::from(u16::from_be_bytes([packet[2], packet[3]])) != packet.len() {
            return Err("length differs from the IPv4 header");
        }
        if u16::from_be_bytes([packet[6], packet[7]]) & 0x3fff != 0 {
            return Err("fragment");
        }
        if packet[8] == 0 {
            return Err("time to live ran out");
        }
        let protocol = packet[9];
        let body = &packet[IPV4_HEADER..];
        let (local_port, remote_port) = ports(protocol, body)?;
        if body.len() + IPV6_HEADER > self.mtu {
            return Err("too large for the VPC");
        }
        let source = Ipv4Addr::new(packet[12], packet[13], packet[14], packet[15]);
        let destination = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
        if !self.local.iter().any(|network| network.contains(&source)) {
            return Err("source is not a host of this site");
        }
        let remote = self
            .remotes
            .toward(destination)
            .ok_or("destination is not behind another Connector")?;
        self.open(
            (protocol, source, local_port, destination, remote_port),
            remote.prefix,
            flags(protocol, body),
        )?;

        let (from, to) = (
            mapped(self.prefix, source),
            mapped(remote.prefix, destination),
        );
        let mut rewritten = Vec::with_capacity(IPV6_HEADER + body.len());
        rewritten.extend_from_slice(&[0x60, 0, 0, 0]);
        rewritten.extend_from_slice(&(body.len() as u16).to_be_bytes());
        rewritten.extend_from_slice(&[protocol, packet[8]]);
        rewritten.extend_from_slice(&from.octets());
        rewritten.extend_from_slice(&to.octets());
        rewritten.extend_from_slice(body);
        let at = IPV6_HEADER + checksum_offset(protocol);
        let old = u16::from_be_bytes([rewritten[at], rewritten[at + 1]]);
        let new = if protocol == UDP && old == 0 {
            // IPv4 lets UDP go without a checksum. IPv6 does not.
            rewritten[at..at + 2].copy_from_slice(&[0, 0]);
            let mut pseudo = Vec::with_capacity(40);
            pseudo.extend_from_slice(&from.octets());
            pseudo.extend_from_slice(&to.octets());
            pseudo.extend_from_slice(&(body.len() as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, protocol]);
            !fold(sum(&pseudo) + sum(&rewritten[IPV6_HEADER..]))
        } else {
            readdress(old, &packet[12..20], &[from.octets(), to.octets()].concat())
        };
        let new = if protocol == UDP && new == 0 {
            0xffff
        } else {
            new
        };
        rewritten[at..at + 2].copy_from_slice(&new.to_be_bytes());
        Ok(Bytes::from(rewritten))
    }

    /// Rewrites an IPv6 packet from the VPC for a LAN host, when it answers
    /// a flow that host opened. Anything else is not this router's.
    pub fn inbound(&mut self, packet: &[u8]) -> Option<Bytes> {
        if packet.len() < IPV6_HEADER
            || packet[0] >> 4 != 6
            || usize::from(u16::from_be_bytes([packet[4], packet[5]])) + IPV6_HEADER != packet.len()
            || packet[7] == 0
        {
            return None;
        }
        let protocol = packet[6];
        let body = &packet[IPV6_HEADER..];
        let (remote_port, local_port) = ports(protocol, body).ok()?;
        let from = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).ok()?);
        let to = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).ok()?);
        let local = embedded(self.prefix, to)?;
        let remote = self.remotes.from(from)?;
        let now = Instant::now();
        let state = self
            .flows
            .get_mut(&(protocol, local, local_port, remote, remote_port))?;
        if !state.live(protocol, now) || !state.remote.contains(&from) {
            return None;
        }
        let flags = flags(protocol, body);
        state.seen = now;
        state.answered = true;
        state.finished.1 |= flags & FIN != 0;
        state.reset |= flags & RST != 0;

        let mut rewritten = Vec::with_capacity(IPV4_HEADER + body.len());
        rewritten.extend_from_slice(&[0x45, 0]);
        rewritten.extend_from_slice(&((IPV4_HEADER + body.len()) as u16).to_be_bytes());
        // Never fragmented: the interface MTU already fits the VPC's.
        rewritten.extend_from_slice(&[0, 0, 0x40, 0, packet[7], protocol, 0, 0]);
        rewritten.extend_from_slice(&remote.octets());
        rewritten.extend_from_slice(&local.octets());
        let header = !fold(sum(&rewritten));
        rewritten[10..12].copy_from_slice(&header.to_be_bytes());
        rewritten.extend_from_slice(body);
        let at = IPV4_HEADER + checksum_offset(protocol);
        let old = u16::from_be_bytes([rewritten[at], rewritten[at + 1]]);
        let new = readdress(
            old,
            &packet[8..40],
            &[remote.octets(), local.octets()].concat(),
        );
        // In IPv4 a UDP checksum of zero means there is none.
        let new = if protocol == UDP && new == 0 {
            0xffff
        } else {
            new
        };
        rewritten[at..at + 2].copy_from_slice(&new.to_be_bytes());
        Some(Bytes::from(rewritten))
    }

    /// Notes a packet a LAN host sent on a flow, within the limits.
    fn open(&mut self, flow: Flow, remote: Ipv6Net, flags: u8) -> Result<(), &'static str> {
        let now = Instant::now();
        if now.duration_since(self.swept) >= SWEEP_INTERVAL {
            self.flows.retain(|flow, state| state.live(flow.0, now));
            self.swept = now;
        }
        let fresh = State {
            seen: now,
            remote,
            answered: false,
            finished: (flags & FIN != 0, false),
            reset: flags & RST != 0,
        };
        if let Some(state) = self.flows.get_mut(&flow) {
            // A new connection on the ports of an old one, or a network that
            // now leads to another Connector, starts the flow over.
            if flags & (SYN | ACK) == SYN || state.remote != remote || !state.live(flow.0, now) {
                *state = fresh;
            } else {
                state.seen = now;
                state.finished.0 |= fresh.finished.0;
                state.reset |= fresh.reset;
            }
            return Ok(());
        }
        if self.flows.len() >= FLOWS {
            return Err("every flow slot is in use");
        }
        if self.flows.keys().filter(|known| known.1 == flow.1).count() >= FLOWS_PER_HOST {
            return Err("the host holds its share of flow slots");
        }
        self.flows.insert(flow, fresh);
        Ok(())
    }
}

/// The source and destination ports of a TCP or UDP header that fits `body`.
fn ports(protocol: u8, body: &[u8]) -> Result<(u16, u16), &'static str> {
    match protocol {
        TCP if body.len() >= 20
            && (20..=body.len()).contains(&(usize::from(body[12] >> 4) * 4)) => {}
        UDP if body.len() >= 8
            && usize::from(u16::from_be_bytes([body[4], body[5]])) == body.len() => {}
        TCP | UDP => return Err("malformed TCP or UDP header"),
        _ => return Err("neither TCP nor UDP"),
    }
    Ok((
        u16::from_be_bytes([body[0], body[1]]),
        u16::from_be_bytes([body[2], body[3]]),
    ))
}

fn checksum_offset(protocol: u8) -> usize {
    if protocol == TCP { 16 } else { 6 }
}

fn sum(bytes: &[u8]) -> u32 {
    bytes
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum()
}

fn fold(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum as u16
}

/// A TCP or UDP checksum after the addresses it covers changed from `old` to
/// `new`. The rest of the pseudo header sums to the same in IPv4 and IPv6.
/// Adjusting the checksum, rather than computing a new one, keeps a packet
/// that was damaged on the way here damaged.
fn readdress(checksum: u16, old: &[u8], new: &[u8]) -> u16 {
    !fold(u32::from(!checksum) + u32::from(!fold(sum(old))) + sum(new))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn prefix() -> Ipv6Net {
        "fd20:0:4c::6:0:0/96".parse().unwrap()
    }

    fn other() -> Ipv6Net {
        "fd20:0:4c::a:0:0/96".parse().unwrap()
    }

    fn remotes() -> Remotes {
        let remotes = Remotes::default();
        remotes.set(vec![Remote {
            network: "10.0.5.0/24".parse().unwrap(),
            prefix: other(),
        }]);
        remotes
    }

    fn router() -> SiteRouter {
        SiteRouter::new(
            prefix(),
            vec!["192.168.1.0/24".parse().unwrap()],
            remotes(),
            1280,
        )
    }

    fn checksum(pseudo: &[u8], body: &[u8]) -> u16 {
        !fold(sum(pseudo) + sum(body))
    }

    fn pseudo4(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, length: usize) -> Vec<u8> {
        let mut pseudo = source.octets().to_vec();
        pseudo.extend_from_slice(&destination.octets());
        pseudo.extend_from_slice(&[0, protocol]);
        pseudo.extend_from_slice(&(length as u16).to_be_bytes());
        pseudo
    }

    fn pseudo6(packet: &[u8]) -> Vec<u8> {
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&((packet.len() - 40) as u32).to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, packet[6]]);
        pseudo
    }

    fn ipv4(source: Ipv4Addr, destination: Ipv4Addr, protocol: u8, mut body: Vec<u8>) -> Vec<u8> {
        let at = checksum_offset(protocol);
        let sum = checksum(&pseudo4(source, destination, protocol, body.len()), &body);
        body[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        let mut packet = vec![0x45, 0];
        packet.extend_from_slice(&((20 + body.len()) as u16).to_be_bytes());
        packet.extend_from_slice(&[0, 1, 0x40, 0, 63, protocol, 0, 0]);
        packet.extend_from_slice(&source.octets());
        packet.extend_from_slice(&destination.octets());
        let header = !fold(sum_of(&packet));
        packet[10..12].copy_from_slice(&header.to_be_bytes());
        packet.extend_from_slice(&body);
        packet
    }

    fn sum_of(bytes: &[u8]) -> u32 {
        sum(bytes)
    }

    fn udp(ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
        let mut body = ports.0.to_be_bytes().to_vec();
        body.extend_from_slice(&ports.1.to_be_bytes());
        body.extend_from_slice(&((8 + payload.len()) as u16).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend_from_slice(payload);
        body
    }

    fn tcp(ports: (u16, u16), payload: &[u8]) -> Vec<u8> {
        let mut body = ports.0.to_be_bytes().to_vec();
        body.extend_from_slice(&ports.1.to_be_bytes());
        body.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 0, 0x50, 0x02, 0xff, 0xff, 0, 0, 0, 0]);
        body.extend_from_slice(payload);
        body
    }

    /// The other site's answer to `sent`, as its forwarder would send it.
    fn answer(sent: &[u8], body: Vec<u8>) -> Vec<u8> {
        let mut packet = vec![0x60, 0, 0, 0];
        packet.extend_from_slice(&(body.len() as u16).to_be_bytes());
        packet.extend_from_slice(&[sent[6], 64]);
        packet.extend_from_slice(&sent[24..40]);
        packet.extend_from_slice(&sent[8..24]);
        packet.extend_from_slice(&body);
        let at = 40 + checksum_offset(sent[6]);
        let sum = checksum(&pseudo6(&packet), &packet[40..]);
        packet[at..at + 2].copy_from_slice(&sum.to_be_bytes());
        packet
    }

    const HOST: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const FAR: Ipv4Addr = Ipv4Addr::new(10, 0, 5, 20);

    #[tokio::test]
    async fn a_packet_for_another_site_is_rewritten_between_the_mapped_addresses() {
        let mut router = router();
        for (protocol, body) in [
            (TCP, tcp((4000, 80), b"hello")),
            (UDP, udp((4000, 53), b"odd")),
        ] {
            let sent = router
                .outbound(&ipv4(HOST, FAR, protocol, body.clone()))
                .unwrap();
            assert_eq!(sent[0] >> 4, 6);
            assert_eq!(
                usize::from(u16::from_be_bytes([sent[4], sent[5]])),
                body.len()
            );
            assert_eq!((sent[6], sent[7]), (protocol, 63));
            assert_eq!(sent[8..24], mapped(prefix(), HOST).octets());
            assert_eq!(sent[24..40], mapped(other(), FAR).octets());
            assert_eq!(checksum(&pseudo6(&sent), &sent[40..]), 0);
            let at = 40 + checksum_offset(protocol);
            assert_eq!(sent[40..at], body[..at - 40]);
            assert_eq!(sent[at + 2..], body[at - 40 + 2..]);
        }
    }

    #[tokio::test]
    async fn udp_without_a_checksum_is_given_one() {
        let mut router = router();
        let mut packet = ipv4(HOST, FAR, UDP, udp((4000, 53), b"ping"));
        packet[26..28].copy_from_slice(&[0, 0]);
        let sent = router.outbound(&packet).unwrap();
        assert_ne!(sent[46..48], [0, 0]);
        assert_eq!(checksum(&pseudo6(&sent), &sent[40..]), 0);
    }

    #[tokio::test]
    async fn a_damaged_packet_stays_damaged() {
        let mut router = router();
        let mut packet = ipv4(HOST, FAR, TCP, tcp((4000, 80), b"hello"));
        *packet.last_mut().unwrap() ^= 0xff;
        let sent = router.outbound(&packet).unwrap();
        assert_ne!(checksum(&pseudo6(&sent), &sent[40..]), 0);
    }

    #[tokio::test]
    async fn only_hosts_of_this_site_send_and_only_to_other_sites() {
        let mut router = router();
        let refused = |router: &mut SiteRouter, packet: Vec<u8>| router.outbound(&packet).err();
        let good = ipv4(HOST, FAR, TCP, tcp((4000, 80), b""));
        assert_eq!(refused(&mut router, good.clone()), None);
        assert_eq!(
            refused(
                &mut router,
                ipv4(Ipv4Addr::new(172, 16, 0, 1), FAR, TCP, tcp((1, 2), b""))
            ),
            Some("source is not a host of this site")
        );
        assert_eq!(
            refused(
                &mut router,
                ipv4(HOST, Ipv4Addr::new(10, 0, 6, 1), TCP, tcp((1, 2), b""))
            ),
            Some("destination is not behind another Connector")
        );
        assert_eq!(
            refused(
                &mut router,
                ipv4(HOST, FAR, 1, vec![8, 0, 0, 0, 0, 0, 0, 0])
            ),
            Some("neither TCP nor UDP")
        );
        let mut fragment = good.clone();
        fragment[6] = 0x20;
        assert_eq!(refused(&mut router, fragment), Some("fragment"));
        let mut options = good.clone();
        options[0] = 0x46;
        assert_eq!(
            refused(&mut router, options),
            Some("not an IPv4 packet without options")
        );
        let mut short = good.clone();
        short.pop();
        assert_eq!(
            refused(&mut router, short),
            Some("length differs from the IPv4 header")
        );
        let mut expired = good;
        expired[8] = 0;
        assert_eq!(refused(&mut router, expired), Some("time to live ran out"));
        assert_eq!(
            refused(
                &mut router,
                ipv4(HOST, FAR, UDP, udp((4000, 53), &[0; 1233]))
            ),
            Some("too large for the VPC")
        );
        assert!(
            router
                .outbound(&ipv4(HOST, FAR, UDP, udp((4000, 53), &[0; 1232])))
                .is_ok()
        );

        // A site that is withdrawn is no longer sent to.
        router.remotes().set(Vec::new());
        assert_eq!(
            refused(&mut router, ipv4(HOST, FAR, TCP, tcp((4000, 80), b""))),
            Some("destination is not behind another Connector")
        );
    }

    #[tokio::test]
    async fn an_answer_to_an_open_flow_is_rewritten_back_to_ipv4() {
        let mut router = router();
        for (protocol, request, reply) in [
            (TCP, tcp((4000, 80), b""), tcp((80, 4000), b"page")),
            (UDP, udp((4000, 53), b"ask"), udp((53, 4000), b"told")),
        ] {
            let sent = router
                .outbound(&ipv4(HOST, FAR, protocol, request))
                .unwrap();
            let back = router.inbound(&answer(&sent, reply.clone())).unwrap();
            assert_eq!(back[0], 0x45);
            assert_eq!(
                usize::from(u16::from_be_bytes([back[2], back[3]])),
                back.len()
            );
            assert_eq!((back[8], back[9]), (64, protocol));
            assert_eq!(fold(sum(&back[..20])), 0xffff);
            assert_eq!(back[12..16], FAR.octets());
            assert_eq!(back[16..20], HOST.octets());
            assert_eq!(
                checksum(&pseudo4(FAR, HOST, protocol, reply.len()), &back[20..]),
                0
            );
        }
    }

    #[tokio::test]
    async fn nothing_reaches_the_lan_that_no_host_asked_for() {
        let mut router = router();
        let sent = router
            .outbound(&ipv4(HOST, FAR, TCP, tcp((4000, 80), b"")))
            .unwrap();
        // Another port, another host of this site, another remote host, and
        // the other protocol are all different flows.
        assert!(
            router
                .inbound(&answer(&sent, tcp((80, 4001), b"")))
                .is_none()
        );
        assert!(
            router
                .inbound(&answer(&sent, tcp((81, 4000), b"")))
                .is_none()
        );
        let mut datagram = sent.to_vec();
        datagram[6] = UDP;
        assert!(
            router
                .inbound(&answer(&datagram, udp((80, 4000), b"")))
                .is_none()
        );
        let mut elsewhere = sent.to_vec();
        elsewhere[23] = 11;
        assert!(
            router
                .inbound(&answer(&elsewhere, tcp((80, 4000), b"")))
                .is_none()
        );
        let mut stranger = sent.to_vec();
        stranger[39] = 21;
        assert!(
            router
                .inbound(&answer(&stranger, tcp((80, 4000), b"")))
                .is_none()
        );
        // A sender outside every advertised site, even on the right ports.
        let mut outside = sent.to_vec();
        outside[24..40].copy_from_slice(&"fd20:0:4c::1:0:0".parse::<Ipv6Addr>().unwrap().octets());
        assert!(
            router
                .inbound(&answer(&outside, tcp((80, 4000), b"")))
                .is_none()
        );
        assert!(
            router
                .inbound(&answer(&sent, tcp((80, 4000), b"")))
                .is_some()
        );

        // Once the site is withdrawn, its answers stop too.
        router.remotes().set(Vec::new());
        assert!(
            router
                .inbound(&answer(&sent, tcp((80, 4000), b"")))
                .is_none()
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_flow_ends_when_it_falls_silent_and_the_table_is_bounded() {
        let mut router = router();
        let sent = router
            .outbound(&ipv4(HOST, FAR, UDP, udp((4000, 53), b"ask")))
            .unwrap();
        tokio::time::advance(UDP_IDLE - Duration::from_secs(1)).await;
        assert!(
            router
                .inbound(&answer(&sent, udp((53, 4000), b"")))
                .is_some()
        );
        tokio::time::advance(UDP_IDLE).await;
        assert!(
            router
                .inbound(&answer(&sent, udp((53, 4000), b"")))
                .is_none()
        );

        for port in 0..FLOWS_PER_HOST as u16 {
            router
                .outbound(&ipv4(HOST, FAR, UDP, udp((port, 53), b"")))
                .unwrap();
        }
        assert_eq!(
            router.outbound(&ipv4(HOST, FAR, UDP, udp((60000, 53), b""))),
            Err("the host holds its share of flow slots")
        );
        // A flow already open keeps sending, and another host still has room.
        assert!(
            router
                .outbound(&ipv4(HOST, FAR, UDP, udp((7, 53), b"")))
                .is_ok()
        );
        let neighbour = Ipv4Addr::new(192, 168, 1, 11);
        assert!(
            router
                .outbound(&ipv4(neighbour, FAR, UDP, udp((1, 53), b"")))
                .is_ok()
        );
        tokio::time::advance(UDP_IDLE + SWEEP_INTERVAL).await;
        assert!(
            router
                .outbound(&ipv4(HOST, FAR, UDP, udp((60000, 53), b"")))
                .is_ok()
        );
        assert_eq!(router.flows.len(), 1);
    }

    fn segment(ports: (u16, u16), flags: u8) -> Vec<u8> {
        let mut body = tcp(ports, b"");
        body[13] = flags;
        body
    }

    #[tokio::test(start_paused = true)]
    async fn a_tcp_flow_lasts_as_long_as_its_connection() {
        let mut router = router();
        let out = |router: &mut SiteRouter, flags| {
            router
                .outbound(&ipv4(HOST, FAR, TCP, segment((4000, 22), flags)))
                .unwrap()
        };
        let back = |router: &mut SiteRouter, sent: &[u8], flags| {
            router
                .inbound(&answer(sent, segment((22, 4000), flags)))
                .is_some()
        };

        // Unanswered, it is given up after four minutes.
        let sent = out(&mut router, SYN);
        tokio::time::advance(TCP_OPENING).await;
        assert!(!back(&mut router, &sent, SYN | ACK));

        // Answered, it survives hours of silence.
        let sent = out(&mut router, SYN);
        assert!(back(&mut router, &sent, SYN | ACK));
        tokio::time::advance(TCP_ESTABLISHED - Duration::from_secs(1)).await;
        assert!(back(&mut router, &sent, ACK));

        // A new SYN on the same ports is a new connection, unanswered again.
        let sent = out(&mut router, SYN);
        tokio::time::advance(TCP_OPENING).await;
        assert!(!back(&mut router, &sent, SYN | ACK));
        let sent = out(&mut router, SYN);
        assert!(back(&mut router, &sent, SYN | ACK));

        // One side's FIN leaves the other free to send. Both end it.
        out(&mut router, FIN | ACK);
        tokio::time::advance(TCP_CLOSED).await;
        assert!(back(&mut router, &sent, FIN | ACK));
        assert!(back(&mut router, &sent, ACK));
        tokio::time::advance(TCP_CLOSED).await;
        assert!(!back(&mut router, &sent, ACK));

        // A new connection on the same ports starts over, and a reset from
        // either side ends it.
        let sent = out(&mut router, SYN);
        assert!(back(&mut router, &sent, SYN | ACK));
        assert!(back(&mut router, &sent, RST));
        tokio::time::advance(TCP_CLOSED).await;
        assert!(!back(&mut router, &sent, ACK));
        let sent = out(&mut router, SYN);
        assert!(back(&mut router, &sent, SYN | ACK));
        out(&mut router, RST);
        tokio::time::advance(TCP_CLOSED).await;
        assert!(!back(&mut router, &sent, ACK));

        // Closed flows free their slots: a host can make more short
        // connections than it may hold open.
        for port in 0..2 * FLOWS_PER_HOST as u16 {
            let request = ipv4(HOST, FAR, TCP, segment((10000 + port, 80), SYN));
            let sent = router.outbound(&request).unwrap();
            assert!(
                router
                    .inbound(&answer(&sent, segment((80, 10000 + port), RST)))
                    .is_some()
            );
            tokio::time::advance(TCP_CLOSED / 100).await;
        }
    }

    #[tokio::test]
    async fn a_network_that_moves_to_another_connector_leaves_its_flows_behind() {
        let mut router = router();
        let sent = router
            .outbound(&ipv4(HOST, FAR, TCP, tcp((4000, 80), b"")))
            .unwrap();
        let elsewhere: Ipv6Net = "fd20:0:4c::b:0:0/96".parse().unwrap();
        router.remotes().set(vec![Remote {
            network: "10.0.5.0/24".parse().unwrap(),
            prefix: elsewhere,
        }]);
        // The new Connector cannot answer a flow sent to the old one, and
        // the old one no longer speaks for the network.
        let mut moved = sent.to_vec();
        moved[24..40].copy_from_slice(&mapped(elsewhere, FAR).octets());
        assert!(
            router
                .inbound(&answer(&moved, tcp((80, 4000), b"")))
                .is_none()
        );
        assert!(
            router
                .inbound(&answer(&sent, tcp((80, 4000), b"")))
                .is_none()
        );
        // Once the host sends again, the flow follows the network.
        let resent = router
            .outbound(&ipv4(HOST, FAR, TCP, tcp((4000, 80), b"")))
            .unwrap();
        assert_eq!(resent[24..40], mapped(elsewhere, FAR).octets());
        assert!(
            router
                .inbound(&answer(&resent, tcp((80, 4000), b"")))
                .is_some()
        );
    }

    #[test]
    fn only_permitted_routes_inside_the_vpc_for_other_sites_are_selected() {
        let permitted = ["10.0.0.0/8".parse().unwrap()];
        let local = [
            "192.168.1.0/24".parse().unwrap(),
            "10.9.0.0/16".parse().unwrap(),
        ];
        let vpc = ["fd20:0:4c::/48".parse().unwrap()];
        let (taken, refused) = Remotes::select(
            [
                ("b", "10.0.5.0/24", "fd20:0:4c::a:a00:500/120"),
                // The same route again, through a second binding.
                ("b", "10.0.5.0/24", "fd20:0:4c::a:a00:500/120"),
                // The same network through another binding of that Connector.
                ("b", "10.0.5.0/24", "fd20:0:4c::c:a00:500/120"),
                // Two Connectors claim overlapping networks: neither is taken.
                ("c", "10.0.20.0/24", "fd20:0:4c::d:a00:1400/120"),
                ("d", "10.0.20.128/25", "fd20:0:4c::e:a00:1480/121"),
                // Overlaps a route already taken.
                ("b", "10.0.5.128/25", "fd20:0:4c::b:a00:580/121"),
                // Not permitted by the operator.
                ("b", "172.16.0.0/24", "fd20:0:4c::a:ac10:0/120"),
                // One of this site's own networks.
                ("b", "10.9.1.0/24", "fd20:0:4c::a:a09:100/120"),
                // A range that is not the network's mapping.
                ("b", "10.0.6.0/24", "fd20:0:4c::a:a00:700/120"),
                ("b", "10.0.7.0/24", "fd20:0:4c::a:a00:700/96"),
                // A range outside the attached VPC.
                ("b", "10.0.8.0/24", "fd20:0:99::a:a00:800/120"),
                // Never forwarded to.
                ("b", "127.0.0.0/8", "fd20:0:4c::a:7f00:0/104"),
                ("b", "nonsense", "fd20:0:4c::a:a00:500/120"),
            ],
            &permitted,
            &local,
            &vpc,
        );
        assert_eq!(
            taken,
            vec![Remote {
                network: "10.0.5.0/24".parse().unwrap(),
                prefix: other(),
            }]
        );
        assert_eq!(
            refused,
            [
                "10.0.20.0/24",
                "10.0.20.128/25",
                "10.0.5.128/25",
                "172.16.0.0/24",
                "10.9.1.0/24",
                "10.0.6.0/24",
                "10.0.7.0/24",
                "10.0.8.0/24",
                "127.0.0.0/8",
                "nonsense"
            ]
        );
    }
}
