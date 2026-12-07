use super::{ConnectionDescriptor, Ipv6Net};
use bytes::Bytes;
use chrono::{DateTime, Utc};
use http::HeaderMap;
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, mpsc};
use tokio_util::sync::CancellationToken;

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ResolverIntent {
    pub project: String,
    pub network: String,
    pub binding: String,
    pub policy_revision: String,
    pub vpc_selector: String,
    pub authority: String,
    pub host: Ipv6Net,
    pub suffix: String,
    pub not_after: DateTime<Utc>,
}

#[derive(Clone)]
pub(super) struct StreamResolver {
    intent: ResolverIntent,
    stream: CancellationToken,
    deadline: std::time::Instant,
}

impl StreamResolver {
    pub(super) fn active(&self, now: DateTime<Utc>) -> Option<&ResolverIntent> {
        (!self.stream.is_cancelled()
            && now < self.intent.not_after
            && std::time::Instant::now() < self.deadline)
            .then_some(&self.intent)
    }

    pub(super) fn matches(
        &self,
        project: &str,
        network: &str,
        descriptor: &ConnectionDescriptor,
    ) -> bool {
        self.intent.project == project
            && self.intent.network == network
            && descriptor.network_plan.resolver_intent.as_ref() == Some(&self.intent)
            && scoped(&self.intent, descriptor)
    }
}

fn scoped(intent: &ResolverIntent, descriptor: &ConnectionDescriptor) -> bool {
    intent.binding == descriptor.binding
        && intent.authority == descriptor.transport.authority
        && intent.vpc_selector == descriptor.transport.vpc_selector
        && intent.policy_revision == descriptor.policy_revision
}

#[cfg(target_os = "linux")]
pub(super) async fn hold_link(
    resolver: Option<&StreamResolver>,
    link: Option<&(std::path::PathBuf, String, u32)>,
) {
    use connect_ip_adapter::helper::resolver::{Lease, Scope, hold};
    if let (Some(resolver), Some((socket, interface, index))) = (resolver, link)
        && let Some(intent) = resolver.active(Utc::now())
        && let Ok(until_ms) = u64::try_from(intent.not_after.timestamp_millis())
    {
        let scope = Scope {
            project: intent.project.clone(),
            network: intent.network.clone(),
            binding: intent.binding.clone(),
            authority: intent.authority.clone(),
            selector: intent.vpc_selector.clone(),
            interface: interface.clone(),
            host: intent.host.addr(),
            suffix: intent.suffix.clone(),
        };
        tokio::select! { _=resolver.stream.cancelled()=>{}, _=tokio::time::sleep_until(resolver.deadline.into())=>{}, result=hold(socket,Lease{scope,index:*index,until_ms})=>{if let Err(error)=result { tracing::debug!(%error,"resolver helper lease ended"); }} }
    }
    std::future::pending::<()>().await;
}

fn unique<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

pub(super) fn verify(
    descriptor: &ConnectionDescriptor,
    headers: &HeaderMap,
    assigned: Ipv6Net,
    advertised: &mut Vec<Ipv6Net>,
    stream: &CancellationToken,
) -> Option<StreamResolver> {
    let intent = descriptor.network_plan.resolver_intent.as_ref()?;
    let now = Utc::now();
    let host = unique(headers, "galactic-resolver-host")?
        .parse::<Ipv6Net>()
        .ok()?;
    let until = DateTime::parse_from_rfc3339(unique(headers, "galactic-resolver-not-after")?)
        .ok()?
        .to_utc();
    let addr = host.addr();
    if !scoped(intent, descriptor)
        || intent.project.is_empty()
        || intent.network.is_empty()
        || host != intent.host
        || host.prefix_len() != 128
        || addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.is_unicast_link_local()
        || addr.to_ipv4_mapped().is_some()
        || until != intent.not_after
        || until <= now
        || descriptor
            .network_plan
            .destination_prefixes
            .iter()
            .any(|route| route.contains(&addr))
        || intent.suffix.len() > 253
        || !intent.suffix.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        })
    {
        return None;
    }
    let mut baseline = advertised.clone();
    baseline.remove(baseline.iter().position(|route| *route == host)?);
    descriptor.verify_provider_plan(assigned, &baseline).ok()?;
    let deadline = std::time::Instant::now().checked_add((until - now).to_std().ok()?)?;
    *advertised = baseline;
    Some(StreamResolver {
        intent: intent.clone(),
        stream: stream.clone(),
        deadline,
    })
}

pub(super) fn packet_filter(
    assigned: Ipv6Net,
    baseline: Vec<Ipv6Net>,
    resolver: Option<StreamResolver>,
) -> impl Fn(&[u8], bool) -> bool {
    move |packet, sending| {
        super::packet_allowed(packet, assigned, &baseline, sending)
            || resolver
                .as_ref()
                .and_then(|lease| lease.active(Utc::now()))
                .is_some_and(|intent| {
                    super::packet_allowed(packet, assigned, &[intent.host], sending)
                })
    }
}

pub(super) async fn receive(
    queue: &Mutex<mpsc::Receiver<Bytes>>,
    resolver: Option<&StreamResolver>,
) -> Option<Bytes> {
    let mut incoming = queue.lock().await;
    while let Some(packet) = incoming.recv().await {
        if resolver.is_some_and(|lease| {
            packet.get(8..24) == Some(lease.intent.host.addr().octets().as_slice())
                && lease.active(Utc::now()).is_none()
        }) {
            continue;
        }
        return Some(packet);
    }
    None
}
