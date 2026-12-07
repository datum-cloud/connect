use super::{ConnectionDescriptor, Ipv6Net};
use serde::{Deserialize, Serialize};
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
}

#[derive(Clone)]
pub(super) struct StreamResolver {
    intent: ResolverIntent,
    stream: CancellationToken,
}

impl StreamResolver {
    pub(super) fn active(&self) -> Option<&ResolverIntent> {
        (!self.stream.is_cancelled()).then_some(&self.intent)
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
        && let Some(intent) = resolver.active()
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
        tokio::select! { _=resolver.stream.cancelled()=>{}, result=hold(socket,Lease{scope,index:*index})=>{if let Err(error)=result { tracing::debug!(%error,"resolver helper lease ended"); }} }
    }
    std::future::pending::<()>().await;
}

pub(super) fn verify(
    descriptor: &ConnectionDescriptor,
    advertised: &[Ipv6Net],
    stream: &CancellationToken,
) -> Option<StreamResolver> {
    let intent = descriptor.network_plan.resolver_intent.as_ref()?;
    let host = intent.host;
    let addr = host.addr();
    if !scoped(intent, descriptor)
        || intent.project.is_empty()
        || intent.network.is_empty()
        || host.prefix_len() != 128
        || addr.is_unspecified()
        || addr.is_loopback()
        || addr.is_multicast()
        || addr.is_unicast_link_local()
        || addr.to_ipv4_mapped().is_some()
        || !descriptor.network_plan.destination_prefixes.contains(&host)
        || !advertised.contains(&host)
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
    Some(StreamResolver {
        intent: intent.clone(),
        stream: stream.clone(),
    })
}
