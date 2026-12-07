//! Versioned client contract for the native Galactic CONNECT-IP provider.
//!
//! This module owns descriptor parsing and fail-closed plan verification. It
//! intentionally shares no field meanings with the legacy iroh gateway path.

use std::{
    collections::{BTreeSet, HashMap},
    fmt,
    net::{Ipv6Addr, SocketAddr},
    sync::{Arc, Weak},
};

use bytes::{Buf, Bytes, BytesMut};
use chrono::{DateTime, Utc};
use h3::ext::Protocol;
use http::{Method, Request};
use ipnet::Ipv6Net;
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::{Mutex, mpsc};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;
use url::Url;

use async_trait::async_trait;

pub const TRANSPORT_TYPE: &str = "masque.connect.datum.net/v1";
pub const CONNECT_IP_PATH: &str = "/.well-known/masque/ip/*/*/";
pub const EFFECTIVE_MTU: u16 = 1280;

pub mod binding_status;
pub mod key_token;
#[cfg(test)]
mod pool_tests;
mod resolver;

#[derive(Clone, Deserialize)]
#[serde(transparent)]
pub struct SensitiveCredential(String);

impl SensitiveCredential {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for SensitiveCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl fmt::Display for SensitiveCredential {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionDescriptor {
    pub binding: String,
    pub policy_revision: String,
    pub network_plan: NetworkPlan,
    pub transport: TransportDescriptor,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct NetworkPlan {
    pub resolver_intent: Option<resolver::ResolverIntent>,
    pub expected_prefix: Ipv6Net,
    pub destination_prefixes: Vec<Ipv6Net>,
    pub mtu: u16,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(from = "BrokerTransport")]
pub struct TransportDescriptor {
    pub kind: String,
    pub authority: String,
    pub vpc_selector: String,
    pub transports: Vec<String>,
    pub auth: GatewayAuth,
}

/// How the daemon proves to the gateway that it may open a session.
#[derive(Clone)]
pub enum GatewayAuth {
    /// The gateway authorizes the Connector's device key. The daemon signs a
    /// fresh token for every connection attempt; the session then lives as
    /// long as the gateway's authorization record, so nothing is renewed.
    ConnectorKey(iroh::SecretKey),
    /// Older control planes: a secret minted by the credential broker. The
    /// session ends when it expires and is replaced before then.
    BrokerCredential {
        credential: SensitiveCredential,
        expires_at: DateTime<Utc>,
    },
}

impl GatewayAuth {
    /// When the session must be replaced, if ever.
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        match self {
            Self::ConnectorKey(_) => None,
            Self::BrokerCredential { expires_at, .. } => Some(*expires_at),
        }
    }

    /// The bearer for one CONNECT-IP request. Key tokens are signed here, per
    /// request, so no attempt ever reuses one.
    fn bearer(&self, vpc_selector: &str, authority: &str) -> Result<String, AttemptFailure> {
        match self {
            Self::ConnectorKey(key) => key_token::sign(key, vpc_selector, authority)
                .map_err(|_| AttemptFailure::PlanMismatch),
            Self::BrokerCredential { credential, .. } => Ok(credential.expose().to_owned()),
        }
    }

    /// How long a session opened now may live before it must be replaced.
    fn session_lifetime(&self) -> Option<std::time::Duration> {
        self.expires_at()
            .map(|expires| (expires - Utc::now()).to_std().unwrap_or_default())
    }
}

impl fmt::Debug for GatewayAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectorKey(_) => f.write_str("ConnectorKey([REDACTED])"),
            Self::BrokerCredential { expires_at, .. } => f
                .debug_struct("BrokerCredential")
                .field("credential", &"[REDACTED]")
                .field("expires_at", expires_at)
                .finish(),
        }
    }
}

/// The transport member of a credential broker descriptor.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct BrokerTransport {
    #[serde(rename = "type")]
    kind: String,
    authority: String,
    vpc_selector: String,
    credential: SensitiveCredential,
    expires_at: DateTime<Utc>,
    transports: Vec<String>,
}

impl From<BrokerTransport> for TransportDescriptor {
    fn from(value: BrokerTransport) -> Self {
        Self {
            kind: value.kind,
            authority: value.authority,
            vpc_selector: value.vpc_selector,
            transports: value.transports,
            auth: GatewayAuth::BrokerCredential {
                credential: value.credential,
                expires_at: value.expires_at,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerifiedPlan {
    pub host_address: Ipv6Addr,
    pub prefix: Ipv6Net,
    pub routes: Vec<Ipv6Net>,
    pub mtu: u16,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum DescriptorError {
    #[error("unsupported managed transport descriptor")]
    UnsupportedTransport,
    #[error("invalid MASQUE authority")]
    InvalidAuthority,
    #[error("invalid or expired credential descriptor")]
    InvalidCredential,
    #[error("gateway authority or VPC selector cannot be named in a Connector key token")]
    InvalidKeyTokenScope,
    #[error("managed CONNECT-IP requires an IPv6 /96 and MTU 1280")]
    InvalidNetworkPlan,
    #[error("assigned prefix differs from the authorized network plan")]
    PrefixMismatch,
    #[error("advertised routes differ from the authorized network plan")]
    RouteMismatch,
}

impl ConnectionDescriptor {
    /// Parse a credential broker descriptor.
    pub fn parse(input: &[u8], now: DateTime<Utc>) -> Result<Self, DescriptorError> {
        let descriptor: Self =
            serde_json::from_slice(input).map_err(|_| DescriptorError::UnsupportedTransport)?;
        descriptor.validate(now)?;
        Ok(descriptor)
    }

    pub(crate) fn validate(&self, now: DateTime<Utc>) -> Result<(), DescriptorError> {
        if self.binding.is_empty()
            || self.policy_revision.is_empty()
            || self.transport.kind != TRANSPORT_TYPE
            || self.transport.transports.is_empty()
            || self
                .transport
                .transports
                .iter()
                .any(|transport| transport != "h3" && transport != "h2")
            || self.transport.transports[0] != "h3"
        {
            return Err(DescriptorError::UnsupportedTransport);
        }
        let authority = Url::parse(&format!("https://{}", self.transport.authority))
            .map_err(|_| DescriptorError::InvalidAuthority)?;
        if authority.host_str().is_none()
            || authority.username() != ""
            || authority.password().is_some()
            || authority.path() != "/"
            || authority.query().is_some()
            || authority.fragment().is_some()
            || self.transport.vpc_selector.is_empty()
        {
            return Err(DescriptorError::InvalidAuthority);
        }
        match &self.transport.auth {
            GatewayAuth::BrokerCredential {
                credential,
                expires_at,
            } => {
                if credential.0.is_empty() || *expires_at <= now {
                    return Err(DescriptorError::InvalidCredential);
                }
            }
            // Refuse here what signing would refuse, so a dial never fails
            // on a token that cannot be built.
            GatewayAuth::ConnectorKey(key) => {
                key_token::sign(key, &self.transport.vpc_selector, &self.transport.authority)
                    .map_err(|_| DescriptorError::InvalidKeyTokenScope)?;
            }
        }
        if self.network_plan.expected_prefix.prefix_len() != 96
            || self.network_plan.mtu != EFFECTIVE_MTU
            || self.network_plan.destination_prefixes.is_empty()
            || self
                .network_plan
                .destination_prefixes
                .iter()
                .any(|prefix| prefix.prefix_len() == 0)
        {
            return Err(DescriptorError::InvalidNetworkPlan);
        }
        Ok(())
    }

    /// Verify provider capsules before the networking helper is asked to
    /// create an interface or route. Equality is intentional: a subset is a
    /// stale plan and a superset broadens authority.
    pub fn verify_provider_plan(
        &self,
        assigned: Ipv6Net,
        advertised: &[Ipv6Net],
    ) -> Result<VerifiedPlan, DescriptorError> {
        if assigned != self.network_plan.expected_prefix {
            return Err(DescriptorError::PrefixMismatch);
        }
        let expected = self
            .network_plan
            .destination_prefixes
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        let observed = advertised.iter().copied().collect::<BTreeSet<_>>();
        if expected != observed || advertised.len() != observed.len() {
            return Err(DescriptorError::RouteMismatch);
        }
        let host = Ipv6Addr::from(u128::from(assigned.network()) + 1);
        Ok(VerifiedPlan {
            host_address: host,
            prefix: assigned,
            routes: expected.into_iter().collect(),
            mtu: EFFECTIVE_MTU,
        })
    }
}

/// The helper protocol retains a peer-host field for legacy point-to-point
/// attachments. Galactic routes a delegated prefix instead, so select a
/// deterministic, non-routed ULA sentinel that can never become a TUN route.
pub fn helper_peer_address(plan: &VerifiedPlan) -> Result<Ipv6Addr, DescriptorError> {
    for segment in 0xfc00u16..=0xfdff {
        let candidate = Ipv6Addr::from((u128::from(segment) << 112) | 1);
        if !plan.prefix.contains(&candidate)
            && plan.routes.iter().all(|route| !route.contains(&candidate))
            && candidate != plan.host_address
        {
            return Ok(candidate);
        }
    }
    Err(DescriptorError::InvalidNetworkPlan)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttemptFailure {
    Connectivity,
    HttpStatus(u16),
    UnavailableWithDelay(u8),
    TlsIdentity,
    PlanMismatch,
}

fn http_refusal<T>(response: &http::Response<T>) -> AttemptFailure {
    let status = response.status().as_u16();
    let mut values = response.headers().get_all(http::header::RETRY_AFTER).iter();
    if status == 503
        && let Some(value) = values.next()
        && values.next().is_none()
        && let Ok(text) = value.to_str()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && let Ok(seconds @ 1..=30) = text.parse::<u8>()
    {
        return AttemptFailure::UnavailableWithDelay(seconds);
    }
    AttemptFailure::HttpStatus(status)
}

const HANDOFF_BUDGET: std::time::Duration = std::time::Duration::from_secs(60);
const MAX_HANDOFF_ATTEMPTS: usize = 13;

async fn retry_delayed_unavailable<T, F: Future<Output = Result<T, AttemptFailure>>>(
    key_auth: bool,
    cancel: &CancellationToken,
    mut attempt: impl FnMut() -> F,
) -> Result<T, AttemptFailure> {
    use tokio::time::{Duration, Instant, sleep_until};
    let start = Instant::now();
    let deadline = start + HANDOFF_BUDGET;
    let mut last_hint = None;
    let mut number = 1;
    loop {
        let redial = async {
            if number > 1 {
                tracing::info!(target: "connect_handoff", attempt = number,
                    elapsed_ms = start.elapsed().as_millis() as u64, "retrying attachment");
            }
            attempt().await
        };
        let result = tokio::select! {
            biased;
            _ = cancel.cancelled() => return Err(AttemptFailure::Connectivity),
            _ = sleep_until(deadline), if last_hint.is_some() => return Err(last_hint.unwrap()),
            result = redial => result,
        };
        match result {
            Err(hint @ AttemptFailure::UnavailableWithDelay(seconds)) if key_auth => {
                let retry_at = Instant::now() + Duration::from_secs(seconds.into());
                let retry = number < MAX_HANDOFF_ATTEMPTS && retry_at < deadline;
                tracing::info!(target: "connect_handoff", status = 503, attempt = number,
                    retry_after_secs = seconds, elapsed_ms = start.elapsed().as_millis() as u64,
                    retry, "gateway refused attachment");
                if !retry {
                    return Err(hint);
                }
                last_hint = Some(hint);
                number += 1;
                tokio::select! {
                    biased;
                    _ = cancel.cancelled() => return Err(AttemptFailure::Connectivity),
                    _ = sleep_until(retry_at) => (),
                }
            }
            other => return other,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Recovery {
    TryHttp2,
    RemintOnce,
    StopUntilBindingChanges,
    RetryWithBackoff,
    TerminalSecurityFailure,
    FailClosed,
    TerminalProtocolFailure,
}

pub fn recovery_for(transport: &str, failure: AttemptFailure) -> Recovery {
    match failure {
        AttemptFailure::Connectivity if transport == "h3" => Recovery::TryHttp2,
        AttemptFailure::HttpStatus(401) => Recovery::RemintOnce,
        AttemptFailure::HttpStatus(403) => Recovery::StopUntilBindingChanges,
        AttemptFailure::HttpStatus(503) | AttemptFailure::UnavailableWithDelay(_) => {
            Recovery::RetryWithBackoff
        }
        AttemptFailure::TlsIdentity => Recovery::TerminalSecurityFailure,
        AttemptFailure::PlanMismatch => Recovery::FailClosed,
        _ => Recovery::TerminalProtocolFailure,
    }
}

#[derive(Clone, Debug)]
pub struct ObservedProviderPlan {
    pub assigned: Ipv6Net,
    pub advertised: Vec<Ipv6Net>,
}

#[async_trait]
pub trait ConnectIpDialer: Send + Sync {
    async fn dial(
        &self,
        transport: &str,
        descriptor: &ConnectionDescriptor,
    ) -> Result<ObservedProviderPlan, AttemptFailure>;
}

#[async_trait]
pub trait NetworkActivator: Send + Sync {
    async fn activate(&self, plan: VerifiedPlan) -> Result<(), String>;
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum EstablishError {
    #[error("CONNECT-IP failed: {0:?}")]
    Transport(AttemptFailure),
    #[error(transparent)]
    Plan(#[from] DescriptorError),
    #[error("local networking activation failed")]
    Activation,
}

/// Dedicated Galactic adapter orchestration. H2 is attempted only after an H3
/// connectivity failure. Provider setup is verified before activation.
pub async fn establish<D: ConnectIpDialer, A: NetworkActivator>(
    descriptor: &ConnectionDescriptor,
    dialer: &D,
    activator: &A,
) -> Result<VerifiedPlan, EstablishError> {
    let observed = match dialer.dial("h3", descriptor).await {
        Ok(plan) => plan,
        Err(failure)
            if recovery_for("h3", failure) == Recovery::TryHttp2
                && descriptor
                    .transport
                    .transports
                    .iter()
                    .any(|transport| transport == "h2") =>
        {
            dialer
                .dial("h2", descriptor)
                .await
                .map_err(EstablishError::Transport)?
        }
        Err(failure) => return Err(EstablishError::Transport(failure)),
    };
    let verified = descriptor
        .verify_provider_plan(observed.assigned, &observed.advertised)
        .map_err(EstablishError::Plan)?;
    activator
        .activate(verified.clone())
        .await
        .map_err(|_| EstablishError::Activation)?;
    Ok(verified)
}

const MAX_CAPSULE: usize = 16 * 1024;
const SETUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// A live RFC 9484 HTTP/3 association. The credential is consumed while the
/// request is built and is never retained in diagnostics.
pub struct H3Session {
    resolver: Option<resolver::StreamResolver>,
    #[cfg(test)]
    worker: JoinHandle<()>,
    pub observed: ObservedProviderPlan,
    stream_id: u64,
    transport: Arc<H3Transport>,
    outgoing: mpsc::Sender<Bytes>,
    incoming: Mutex<mpsc::Receiver<Bytes>>,
    cancel: CancellationToken,
}

pub struct H2Session {
    resolver: Option<resolver::StreamResolver>,
    transport: Arc<H2Transport>,
    stream_id: u32,
    pub observed: ObservedProviderPlan,
    outgoing: mpsc::Sender<Bytes>,
    incoming: Mutex<mpsc::Receiver<Bytes>>,
    cancel: CancellationToken,
}

pub enum ManagedSession {
    H3(H3Session),
    H2(H2Session),
}

impl ManagedSession {
    fn resolver(&self) -> Option<&resolver::StreamResolver> {
        match self {
            Self::H3(session) => session.resolver.as_ref(),
            Self::H2(session) => session.resolver.as_ref(),
        }
    }

    pub fn observed(&self) -> &ObservedProviderPlan {
        match self {
            Self::H3(session) => &session.observed,
            Self::H2(session) => &session.observed,
        }
    }

    pub fn transport(&self) -> &'static str {
        match self {
            Self::H3(_) => "h3",
            Self::H2(_) => "h2",
        }
    }

    pub async fn send(&self, packet: impl Into<Bytes>) -> Result<(), AttemptFailure> {
        match self {
            Self::H3(session) => session.send(packet).await,
            Self::H2(session) => session.send(packet).await,
        }
    }

    pub async fn recv(&self) -> Option<Bytes> {
        match self {
            Self::H3(session) => session.recv().await,
            Self::H2(session) => session.recv().await,
        }
    }

    pub fn cancel(&self) {
        match self {
            Self::H3(session) => session.cancel(),
            Self::H2(session) => session.cancel(),
        }
    }
}

pub struct ManagedAttachment {
    project: String,
    network: String,
    binding: String,
    authority: String,
    transport: Arc<Mutex<&'static str>>,
    resolver: Arc<Mutex<Option<resolver::StreamResolver>>>,
    interface_name: String,
    routes: Vec<String>,
    assigned_address: String,
    cancel: CancellationToken,
    pub task: JoinHandle<()>,
    sent: Arc<std::sync::atomic::AtomicU64>,
    received: Arc<std::sync::atomic::AtomicU64>,
    failure: Arc<Mutex<Option<String>>>,
    forwarded_networks: Option<crate::lan_router::Networks>,
    forwarder_dropped: Option<Arc<std::sync::atomic::AtomicU64>>,
    site: Option<SiteStatus>,
}

/// The other sites an attachment routes this site's hosts to.
#[derive(Clone, Debug)]
pub struct Site {
    /// This site's networks, whose hosts may send.
    pub local: Vec<ipnet::Ipv4Net>,
    /// The networks the operator permits sending to. The interface carries
    /// all of them; packets go only to those another Connector advertises.
    pub permitted: Vec<ipnet::Ipv4Net>,
    pub remotes: crate::site_router::Remotes,
}

struct SiteStatus {
    interface_name: Option<String>,
    remotes: crate::site_router::Remotes,
    dropped: Arc<std::sync::atomic::AtomicU64>,
    error: Arc<std::sync::Mutex<Option<String>>>,
}

impl ManagedAttachment {
    pub fn is_finished(&self) -> bool {
        self.cancel.is_cancelled() || self.task.is_finished()
    }
    pub async fn status(&self) -> serde_json::Value {
        use std::sync::atomic::Ordering;
        serde_json::json!({
            "network": self.network,
            "project": self.project,
            "binding_name": self.binding,
            "mode": "gateway",
            "transport_type": TRANSPORT_TYPE,
            "transport": *self.transport.lock().await,
            "authority": self.authority,
            "assigned_address": self.assigned_address,
            "routes": self.routes,
            "interface_name": self.interface_name,
            "attachment_resolver": self.resolver.lock().await.as_ref().and_then(|lease| lease.active()).filter(|_| !self.is_finished()),
            "mtu": EFFECTIVE_MTU,
            "running": !self.task.is_finished(),
            "connected": !self.task.is_finished() && self.failure.lock().await.is_none(),
            "state": if self.task.is_finished() { "inactive" } else { "connected" },
            "managed_gateway": true,
            "persistent": true,
            "ephemeral": false,
            "prototype": true,
            "packets_sent": self.sent.load(Ordering::Relaxed),
            "packets_received": self.received.load(Ordering::Relaxed),
            "last_error": self.failure.lock().await.clone(),
            "forwarded_networks": self.forwarded_networks.as_ref().map(crate::lan_router::Networks::list).unwrap_or_default(),
            "forwarder_packets_dropped": self.forwarder_dropped.as_ref().map_or(0, |dropped| dropped.load(Ordering::Relaxed)),
            "site_interface_name": self.site.as_ref().and_then(|site| site.interface_name.clone()),
            "site_networks": self.site.as_ref().map(|site| site.remotes.list()).unwrap_or_default(),
            "site_packets_dropped": self.site.as_ref().map_or(0, |site| site.dropped.load(Ordering::Relaxed)),
            "site_error": self.site.as_ref().and_then(|site| site.error.lock().expect("site error lock").clone()),
        })
    }

    pub async fn stop(self) {
        self.cancel.cancel();
        let _ = self.task.await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn activate<F, R>(
    project: &str,
    network: &str,
    binding: &str,
    interface_name: &str,
    descriptor: &ConnectionDescriptor,
    session: ManagedSession,
    cancel: CancellationToken,
    helper: Option<&std::path::Path>,
    rejoin: Arc<tokio::sync::Notify>,
    forwarded: Option<crate::lan_router::Networks>,
    site: Option<Site>,
    renew: F,
) -> Result<ManagedAttachment, crate::error::ApiError>
where
    F: Fn() -> R + Send + Sync + 'static,
    R: std::future::Future<
            Output = Result<(ConnectionDescriptor, ManagedSession), crate::error::ApiError>,
        > + Send,
{
    use connect_ip_adapter::{IpNet, PacketDevice};
    use std::sync::atomic::{AtomicU64, Ordering};

    if descriptor.binding != binding
        || session
            .resolver()
            .is_some_and(|lease| !lease.matches(project, network, descriptor))
    {
        return Err(crate::error::ApiError::bad_request(
            "Managed descriptor binding mismatch",
        ));
    }
    let verified = descriptor
        .verify_provider_plan(session.observed().assigned, &session.observed().advertised)
        .map_err(|error| {
            session.cancel();
            crate::error::ApiError::new(
                axum::http::StatusCode::FORBIDDEN,
                format!("Galactic assignment does not match the authorized network plan: {error}; no interface was created"),
            )
            .with_code("managed_network_plan_mismatch")
        })?;
    let assigned: IpNet = format!("{}/128", verified.host_address)
        .parse()
        .map_err(|_| crate::error::ApiError::internal("Invalid verified Galactic host address"))?;
    let dns_host = descriptor
        .network_plan
        .resolver_intent
        .as_ref()
        .map(|intent| intent.host);
    let routes = verified
        .routes
        .iter()
        .filter(|route| Some(**route) != dns_host)
        .map(|route| route.to_string().parse::<IpNet>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| crate::error::ApiError::internal("Invalid verified Galactic route"))?;
    let peer: IpNet = format!(
        "{}/128",
        helper_peer_address(&verified).map_err(|_| {
            crate::error::ApiError::bad_request(
                "Managed network plan leaves no safe helper peer sentinel",
            )
        })?
    )
    .parse()
    .map_err(|_| crate::error::ApiError::internal("Invalid helper peer sentinel"))?;

    let tun = PacketDevice::create_gateway(
        interface_name,
        assigned,
        peer,
        EFFECTIVE_MTU,
        &routes,
        helper,
    )
    .await
    .map_err(|error| {
        session.cancel();
        crate::error::ApiError::internal(format!(
            "Could not create managed CONNECT-IP interface using {}: {error}",
            connect_ip_adapter::backend()
        ))
    })?;
    let actual_interface = tun.name().to_owned();
    #[cfg(target_os = "linux")]
    let dns_link = helper.and_then(|socket| {
        connect_ip_adapter::helper::resolver::index(&actual_interface)
            .ok()
            .map(|index| (socket.to_owned(), actual_interface.clone(), index))
    });
    let attachment_cancel = cancel.child_token();
    // Packets for the rest of the /96 never reach the kernel interface. With
    // a forwarder they go to the hosts behind this Connector; without one
    // they are dropped.
    let host_address = verified.host_address;
    let mut lan = match forwarded {
        Some(networks) => Some(
            crate::lan_router::LanRouter::start(
                verified.prefix,
                host_address,
                verified.routes.clone(),
                networks,
                EFFECTIVE_MTU,
                &attachment_cancel,
            )
            .map_err(|error| {
                session.cancel();
                attachment_cancel.cancel();
                crate::error::ApiError::internal(format!(
                    "Could not start the LAN forwarder: {error}"
                ))
            })?,
        ),
        None => None,
    };
    // Hosts of this site reach other sites through a second, IPv4 interface.
    // Without it the attachment still works in every other way, so a
    // failure to open it is reported and not fatal.
    let site_dropped = Arc::new(AtomicU64::new(0));
    let site_error = Arc::new(std::sync::Mutex::new(None));
    let (mut site_router, mut site_tun, site_status) = match site {
        Some(site) => {
            let status = |interface_name, error| {
                *site_error.lock().expect("site error lock") = error;
                SiteStatus {
                    interface_name,
                    remotes: site.remotes.clone(),
                    dropped: site_dropped.clone(),
                    error: site_error.clone(),
                }
            };
            match site_device(interface_name, &site, helper).await {
                Ok(device) => {
                    let name = device.name().to_owned();
                    tracing::info!(project, network, interface = %name, local = ?site.local, permitted = ?site.permitted, "site routing started");
                    (
                        Some(crate::site_router::SiteRouter::new(
                            verified.prefix,
                            site.local.clone(),
                            site.remotes.clone(),
                            EFFECTIVE_MTU,
                        )),
                        Some(device),
                        Some(status(Some(name), None)),
                    )
                }
                Err(error) => {
                    tracing::warn!(project, network, %error, "could not open the site interface; hosts of this site cannot reach other sites");
                    (None, None, Some(status(None, Some(error.to_string()))))
                }
            }
        }
        None => (None, None, None),
    };
    let forwarded_networks = lan.as_ref().map(|router| router.networks().clone());
    let forwarder_dropped = lan.as_ref().map(crate::lan_router::LanRouter::dropped);
    let task_cancel = attachment_cancel.clone();
    let transport = Arc::new(Mutex::new(session.transport()));
    let current_transport = transport.clone();
    let resolver = Arc::new(Mutex::new(session.resolver().cloned()));
    let current_resolver = resolver.clone();
    let project_scope = project.to_owned();
    let network_scope = network.to_owned();
    let mut task_session = session;
    let mut expires = descriptor.transport.auth.expires_at();
    let binding_scope = binding.to_owned();
    let authority = descriptor.transport.authority.clone();
    let selector = descriptor.transport.vpc_selector.clone();
    let approved = verified.clone();
    let sent = Arc::new(AtomicU64::new(0));
    let received = Arc::new(AtomicU64::new(0));
    let task_sent = sent.clone();
    let task_received = received.clone();
    let failure = Arc::new(Mutex::new(None));
    let task_failure = failure.clone();
    let task_site_dropped = site_dropped;
    let task_site_error = site_error;
    let task = tokio::spawn(async move {
        let mut buffer = vec![0u8; usize::from(EFFECTIVE_MTU)];
        let mut site_buffer = vec![0u8; usize::from(EFFECTIVE_MTU)];
        loop {
            let forward = async {
                #[cfg(target_os = "linux")]
                let dns = resolver::hold_link(task_session.resolver(), dns_link.as_ref());
                #[cfg(not(target_os = "linux"))]
                let dns = std::future::pending::<()>();
                tokio::pin!(dns);
                loop {
                    tokio::select! {
                        _ = &mut dns => unreachable!(),
                        _ = task_cancel.cancelled() => break,
                        packet = task_session.recv() => {
                            let Some(packet) = packet else {
                                *task_failure.lock().await = Some("Galactic CONNECT-IP session ended".into());
                                break;
                            };
                            if destination(&packet) != Some(host_address) {
                                // An answer to a flow a host of this site
                                // opened goes back to that host. Anything
                                // else is for the forwarder.
                                if let (Some(router), Some(device)) = (site_router.as_mut(), site_tun.as_ref())
                                    && let Some(answer) = router.inbound(&packet)
                                {
                                    // Losing the site interface ends site
                                    // routing and nothing else.
                                    match device.write_packet(&answer).await {
                                        Ok(()) => {
                                            task_received.fetch_add(1, Ordering::Relaxed);
                                        }
                                        Err(error) => {
                                            tracing::warn!(%error, "site interface failed; site routing stopped");
                                            *task_site_error.lock().expect("site error lock") = Some(format!("write to site interface: {error}"));
                                            (site_router, site_tun) = (None, None);
                                        }
                                    }
                                    continue;
                                }
                                if let Some(router) = lan.as_ref().filter(|router| router.wants(&packet)) {
                                    router.offer(packet);
                                    task_received.fetch_add(1, Ordering::Relaxed);
                                }
                                continue;
                            }
                            if let Err(error) = tun.write_packet(&packet).await {
                                *task_failure.lock().await = Some(format!("write to managed CONNECT-IP interface: {error}"));
                                break;
                            }
                            task_received.fetch_add(1, Ordering::Relaxed);
                        }
                        packet = next_forwarded(&mut lan) => {
                            let Some(packet) = packet else {
                                *task_failure.lock().await = Some("LAN forwarder stopped".into());
                                break;
                            };
                            if task_session.send(packet).await.is_err() {
                                *task_failure.lock().await = Some("Galactic CONNECT-IP packet transport ended".into());
                                break;
                            }
                            task_sent.fetch_add(1, Ordering::Relaxed);
                        }
                        packet = read_site(site_tun.as_ref(), &mut site_buffer) => {
                            let length = match packet {
                                Ok(length) if length > 0 => length,
                                closed => {
                                    let error = match closed {
                                        Err(error) => format!("read from site interface: {error}"),
                                        Ok(_) => "site interface closed".into(),
                                    };
                                    tracing::warn!(%error, "site interface failed; site routing stopped");
                                    *task_site_error.lock().expect("site error lock") = Some(error);
                                    (site_router, site_tun) = (None, None);
                                    continue;
                                }
                            };
                            let Some(router) = site_router.as_mut() else { continue };
                            match router.outbound(&site_buffer[..length]) {
                                Ok(packet) => {
                                    if task_session.send(packet).await.is_err() {
                                        *task_failure.lock().await = Some("Galactic CONNECT-IP packet transport ended".into());
                                        break;
                                    }
                                    task_sent.fetch_add(1, Ordering::Relaxed);
                                }
                                Err(reason) => {
                                    if task_site_dropped.fetch_add(1, Ordering::Relaxed).is_multiple_of(1024) {
                                        tracing::debug!(reason, "site router dropped a packet");
                                    }
                                }
                            }
                        }
                        packet = tun.read_packet(&mut buffer) => {
                            let length = match packet {
                                Ok(length) if length > 0 => length,
                                Ok(_) => {
                                    *task_failure.lock().await = Some("managed CONNECT-IP interface closed".into());
                                    break;
                                }
                                Err(error) => {
                                    *task_failure.lock().await = Some(format!("read from managed CONNECT-IP interface: {error}"));
                                    break;
                                }
                            };
                            if task_session.send(Bytes::copy_from_slice(&buffer[..length])).await.is_err() {
                                *task_failure.lock().await = Some("Galactic CONNECT-IP packet transport ended".into());
                                break;
                            }
                            task_sent.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                }
            };
            // A Connector key session has no expiry: it lives until the
            // gateway ends it or the attachment is cancelled, and is never
            // renewed. Only a broker credential is replaced before it expires.
            let Some(expires_at) = expires else {
                forward.await;
                break;
            };
            let remaining = (expires_at - Utc::now()).to_std().unwrap_or_default();
            let deadline = tokio::time::Instant::now() + remaining;
            let replacement = retry_renewal(
                deadline - (remaining / 2).min(std::time::Duration::from_secs(30)),
                &renew,
            );
            let Some(next) =
                forward_until_replacement(&task_cancel, deadline, forward, replacement).await
            else {
                if !task_cancel.is_cancelled() && tokio::time::Instant::now() >= deadline {
                    *task_failure.lock().await = Some("Managed grant expired".into());
                }
                break;
            };
            let Ok((fresh, next_session)) = next else {
                *task_failure.lock().await = Some("Managed grant renewal failed".into());
                break;
            };
            if !replacement_eligible(
                &fresh,
                &binding_scope,
                &authority,
                &selector,
                &approved,
                next_session.observed(),
                expires_at,
                Utc::now(),
            ) || next_session
                .resolver()
                .is_some_and(|lease| !lease.matches(&project_scope, &network_scope, &fresh))
            {
                *task_failure.lock().await =
                    Some("Managed grant replacement differs from approved attachment".into());
                break;
            }
            expires = fresh.transport.auth.expires_at();
            task_session.cancel();
            *current_resolver.lock().await = next_session.resolver().cloned();
            *current_transport.lock().await = next_session.transport();
            task_session = next_session;
        }
        task_session.cancel();
        let unexpected = !task_cancel.is_cancelled();
        task_cancel.cancel();
        if unexpected {
            rejoin.notify_one();
        }
    });

    Ok(ManagedAttachment {
        project: project.to_owned(),
        network: network.to_owned(),
        binding: binding.to_owned(),
        authority: descriptor.transport.authority.clone(),
        transport,
        resolver,
        interface_name: actual_interface,
        routes: verified.routes.iter().map(ToString::to_string).collect(),
        assigned_address: format!("{}/128", verified.host_address),
        cancel: attachment_cancel,
        task,
        sent,
        received,
        failure,
        forwarded_networks,
        forwarder_dropped,
        site: site_status,
    })
}

/// The IPv4 interface of a site router: what the daemon asks the helper to
/// open, and so what an administrator approves.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteInterface {
    pub name: String,
    pub address: connect_ip_adapter::IpNet,
    pub peer_address: connect_ip_adapter::IpNet,
    pub mtu: u16,
    /// The other sites' networks, which the interface carries.
    pub routes: Vec<connect_ip_adapter::IpNet>,
    /// This site's networks, whose hosts send through it.
    pub local: Vec<connect_ip_adapter::IpNet>,
}

impl SiteInterface {
    pub fn new(
        attachment_interface: &str,
        local: &[ipnet::Ipv4Net],
        permitted: &[ipnet::Ipv4Net],
    ) -> Self {
        use crate::site_router::{INTERFACE_ADDRESS, INTERFACE_PEER, SiteRouter};
        use connect_ip_adapter::IpNet;
        let networks = |networks: &[ipnet::Ipv4Net]| -> Vec<IpNet> {
            networks.iter().copied().map(IpNet::V4).collect()
        };
        let host =
            |address| IpNet::V4(ipnet::Ipv4Net::new(address, 32).expect("constant prefix length"));
        Self {
            // The attachment's interface is named `dc` and ten hex digits.
            // The site interface keeps the digits, so the two are easy to
            // pair.
            name: match attachment_interface.strip_prefix("dc") {
                Some(digits) => format!("ds{digits}"),
                None => format!("ds{attachment_interface}"),
            },
            address: host(INTERFACE_ADDRESS),
            peer_address: host(INTERFACE_PEER),
            mtu: SiteRouter::interface_mtu(EFFECTIVE_MTU),
            routes: networks(permitted),
            local: networks(local),
        }
    }

    /// The exact approval the helper must hold to open the interface.
    #[cfg(unix)]
    pub fn approval(&self) -> connect_ip_adapter::helper::Approval {
        connect_ip_adapter::helper::Approval {
            interface_name: self.name.clone(),
            assigned_address: self.address,
            peer_address: self.peer_address,
            mtu: self.mtu,
            routes: self.routes.clone(),
            advertise_routes: self.local.clone(),
        }
    }
}

/// Opens the IPv4 interface of a site router, beside the attachment's own.
async fn site_device(
    attachment_interface: &str,
    site: &Site,
    helper: Option<&std::path::Path>,
) -> std::io::Result<connect_ip_adapter::PacketDevice> {
    let interface = SiteInterface::new(attachment_interface, &site.local, &site.permitted);
    connect_ip_adapter::PacketDevice::create_site(
        &interface.name,
        interface.address,
        interface.peer_address,
        interface.mtu,
        &interface.routes,
        &interface.local,
        helper,
    )
    .await
}

async fn read_site(
    device: Option<&connect_ip_adapter::PacketDevice>,
    buffer: &mut [u8],
) -> std::io::Result<usize> {
    match device {
        Some(device) => device.read_packet(buffer).await,
        None => std::future::pending().await,
    }
}

fn destination(packet: &[u8]) -> Option<Ipv6Addr> {
    (packet.len() >= 40 && packet[0] >> 4 == 6)
        .then(|| Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).expect("checked length")))
}

async fn next_forwarded(router: &mut Option<crate::lan_router::LanRouter>) -> Option<Bytes> {
    match router {
        Some(router) => router.next().await,
        None => std::future::pending().await,
    }
}

async fn retry_renewal<T, F: std::future::Future<Output = Result<T, crate::error::ApiError>>>(
    start: tokio::time::Instant,
    renew: impl Fn() -> F,
) -> Result<T, crate::error::ApiError> {
    use tokio::time::{Duration, sleep, sleep_until};
    sleep_until(start).await;
    let mut delay = Duration::from_secs(1);
    loop {
        match renew().await {
            Err(error)
                if matches!(
                    error.code.as_deref(),
                    Some(
                        "managed_broker_unavailable"
                            | "managed_provider_unavailable"
                            | "managed_provider_unreachable"
                    )
                ) =>
            {
                sleep(delay).await;
                delay = (delay * 2).min(Duration::from_secs(8));
            }
            result => return result,
        }
    }
}

async fn forward_until_replacement<T>(
    cancel: &CancellationToken,
    deadline: tokio::time::Instant,
    forward: impl std::future::Future<Output = ()>,
    replacement: impl std::future::Future<Output = T>,
) -> Option<T> {
    if cancel.is_cancelled() || tokio::time::Instant::now() >= deadline {
        return None;
    }
    tokio::select! { biased;
        _ = cancel.cancelled() => None,
        _ = tokio::time::sleep_until(deadline) => None,
        _ = forward => None,
        result = replacement => (!cancel.is_cancelled() && tokio::time::Instant::now() < deadline).then_some(result),
    }
}

#[allow(clippy::too_many_arguments)]
fn replacement_eligible(
    fresh: &ConnectionDescriptor,
    binding: &str,
    authority: &str,
    selector: &str,
    approved: &VerifiedPlan,
    observed: &ObservedProviderPlan,
    expires: DateTime<Utc>,
    now: DateTime<Utc>,
) -> bool {
    expires > now
        && fresh
            .transport
            .auth
            .expires_at()
            .is_some_and(|fresh| fresh > expires)
        && fresh.binding == binding
        && fresh.transport.authority == authority
        && fresh.transport.vpc_selector == selector
        && fresh
            .verify_provider_plan(observed.assigned, &observed.advertised)
            .as_ref()
            == Ok(approved)
}

impl H3Session {
    pub fn connection_id(&self) -> usize {
        Arc::as_ptr(&self.transport) as usize
    }
    pub async fn send(&self, packet: impl Into<Bytes>) -> Result<(), AttemptFailure> {
        self.outgoing
            .send(packet.into())
            .await
            .map_err(|_| AttemptFailure::Connectivity)
    }

    pub async fn recv(&self) -> Option<Bytes> {
        self.incoming.lock().await.recv().await
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    pub fn stream_id(&self) -> u64 {
        self.stream_id
    }
}

impl Drop for H3Session {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

impl H2Session {
    pub fn stream_id(&self) -> u32 {
        self.stream_id
    }
    pub fn connection_id(&self) -> usize {
        Arc::as_ptr(&self.transport) as usize
    }
    pub async fn send(&self, packet: impl Into<Bytes>) -> Result<(), AttemptFailure> {
        self.outgoing
            .send(packet.into())
            .await
            .map_err(|_| AttemptFailure::Connectivity)
    }

    pub async fn recv(&self) -> Option<Bytes> {
        self.incoming.lock().await.recv().await
    }

    pub fn cancel(&self) {
        self.cancel.cancel();
    }
}

impl Drop for H2Session {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// Establish a WebPKI-authenticated HTTP/3 CONNECT-IP association to Galactic.
/// The assignment and advertisement are returned with the live packet channel;
/// callers must verify them against the descriptor before creating an adapter.
pub async fn connect_h3(
    descriptor: &ConnectionDescriptor,
    cancel: CancellationToken,
) -> Result<H3Session, AttemptFailure> {
    TransportPool::default()
        .connect_h3(descriptor, cancel)
        .await
}

pub async fn connect_preferred(
    descriptor: &ConnectionDescriptor,
    cancel: CancellationToken,
) -> Result<ManagedSession, AttemptFailure> {
    TransportPool::default()
        .connect_preferred(descriptor, cancel)
        .await
}

pub struct TransportPool {
    selection: Mutex<()>,
    h3: Mutex<HashMap<String, Weak<H3Transport>>>,
    h2: Mutex<HashMap<String, Weak<H2Transport>>>,
    roots: rustls::RootCertStore,
}

impl Default for TransportPool {
    fn default() -> Self {
        Self {
            selection: Mutex::new(()),
            h3: Mutex::new(HashMap::new()),
            h2: Mutex::new(HashMap::new()),
            roots: rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        }
    }
}

struct H3Transport {
    sender: Mutex<h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>>,
    connection: quinn::Connection,
    endpoint: quinn::Endpoint,
    datagrams: Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>>,
}

impl Drop for H3Transport {
    fn drop(&mut self) {
        self.connection
            .close(0u32.into(), b"last attachment closed");
        self.endpoint.close(0u32.into(), b"last attachment closed");
    }
}

struct H2Transport {
    sender: h2::client::SendRequest<Bytes>,
    closed: CancellationToken,
}

impl Drop for H2Transport {
    fn drop(&mut self) {
        self.closed.cancel();
    }
}

impl TransportPool {
    pub async fn connect_preferred(
        &self,
        descriptor: &ConnectionDescriptor,
        cancel: CancellationToken,
    ) -> Result<ManagedSession, AttemptFailure> {
        retry_delayed_unavailable(
            matches!(descriptor.transport.auth, GatewayAuth::ConnectorKey(_)),
            &cancel,
            || self.connect_preferred_once(descriptor, cancel.child_token()),
        )
        .await
    }

    async fn connect_preferred_once(
        &self,
        descriptor: &ConnectionDescriptor,
        cancel: CancellationToken,
    ) -> Result<ManagedSession, AttemptFailure> {
        let _selection = self.selection.lock().await;
        let http2_active = self
            .h2
            .lock()
            .await
            .get(&descriptor.transport.authority)
            .and_then(Weak::upgrade)
            .is_some_and(|value| !value.closed.is_cancelled());
        if http2_active
            && descriptor
                .transport
                .transports
                .iter()
                .any(|value| value == "h2")
        {
            return self
                .connect_h2_once(descriptor, cancel)
                .await
                .map(ManagedSession::H2);
        }
        match self.connect_h3_once(descriptor, cancel.child_token()).await {
            Ok(session) => Ok(ManagedSession::H3(session)),
            Err(AttemptFailure::Connectivity)
                if descriptor
                    .transport
                    .transports
                    .iter()
                    .any(|value| value == "h2") =>
            {
                self.connect_h2_once(descriptor, cancel)
                    .await
                    .map(ManagedSession::H2)
            }
            Err(error) => Err(error),
        }
    }

    pub async fn connect_h3(
        &self,
        descriptor: &ConnectionDescriptor,
        cancel: CancellationToken,
    ) -> Result<H3Session, AttemptFailure> {
        retry_delayed_unavailable(
            matches!(descriptor.transport.auth, GatewayAuth::ConnectorKey(_)),
            &cancel,
            || self.connect_h3_once(descriptor, cancel.child_token()),
        )
        .await
    }

    async fn connect_h3_once(
        &self,
        descriptor: &ConnectionDescriptor,
        cancel: CancellationToken,
    ) -> Result<H3Session, AttemptFailure> {
        tokio::time::timeout(SETUP_TIMEOUT, async {
            let mut entries = self.h3.lock().await;
            entries.retain(|_, value| value.strong_count() > 0);
            let transport = match entries
                .get(&descriptor.transport.authority)
                .and_then(Weak::upgrade)
                .filter(|value| value.connection.close_reason().is_none())
            {
                Some(value) => value,
                None => {
                    let value = Arc::new(
                        dial_h3(&descriptor.transport.authority, self.roots.clone()).await?,
                    );
                    entries.insert(
                        descriptor.transport.authority.clone(),
                        Arc::downgrade(&value),
                    );
                    value
                }
            };
            drop(entries);
            open_h3(descriptor, cancel, transport).await
        })
        .await
        .map_err(|_| AttemptFailure::Connectivity)?
    }

    pub async fn connect_h2(
        &self,
        descriptor: &ConnectionDescriptor,
        cancel: CancellationToken,
    ) -> Result<H2Session, AttemptFailure> {
        retry_delayed_unavailable(
            matches!(descriptor.transport.auth, GatewayAuth::ConnectorKey(_)),
            &cancel,
            || self.connect_h2_once(descriptor, cancel.child_token()),
        )
        .await
    }

    async fn connect_h2_once(
        &self,
        descriptor: &ConnectionDescriptor,
        cancel: CancellationToken,
    ) -> Result<H2Session, AttemptFailure> {
        tokio::time::timeout(SETUP_TIMEOUT, async {
            let mut entries = self.h2.lock().await;
            entries.retain(|_, value| value.strong_count() > 0);
            let transport = match entries
                .get(&descriptor.transport.authority)
                .and_then(Weak::upgrade)
                .filter(|value| !value.closed.is_cancelled())
            {
                Some(value) => value,
                None => {
                    let value = Arc::new(
                        dial_h2(&descriptor.transport.authority, self.roots.clone()).await?,
                    );
                    entries.insert(
                        descriptor.transport.authority.clone(),
                        Arc::downgrade(&value),
                    );
                    value
                }
            };
            drop(entries);
            open_h2(descriptor, cancel, transport).await
        })
        .await
        .map_err(|_| AttemptFailure::Connectivity)?
    }
}

async fn dial_h3(
    authority: &str,
    roots: rustls::RootCertStore,
) -> Result<H3Transport, AttemptFailure> {
    let authority =
        Url::parse(&format!("https://{authority}")).map_err(|_| AttemptFailure::TlsIdentity)?;
    let host = authority.host_str().ok_or(AttemptFailure::TlsIdentity)?;
    let port = authority.port().unwrap_or(443);
    let addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| AttemptFailure::Connectivity)?
        .collect::<Vec<_>>();
    let remote = addresses
        .iter()
        .copied()
        .find(SocketAddr::is_ipv6)
        .or_else(|| addresses.first().copied())
        .ok_or(AttemptFailure::Connectivity)?;

    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| AttemptFailure::TlsIdentity)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|_| AttemptFailure::TlsIdentity)?;
    let bind: SocketAddr = if remote.is_ipv4() {
        "0.0.0.0:0".parse().expect("valid IPv4 wildcard")
    } else {
        "[::]:0".parse().expect("valid IPv6 wildcard")
    };
    let mut endpoint = quinn::Endpoint::client(bind).map_err(|_| AttemptFailure::Connectivity)?;
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(quic_tls)));
    let connecting = endpoint
        .connect(remote, host)
        .map_err(|_| AttemptFailure::TlsIdentity)?;
    let connection = connecting.await.map_err(classify_quinn_failure)?;
    if connection.max_datagram_size().is_none() {
        return Err(AttemptFailure::Connectivity);
    }

    let (mut driver, sender) = h3::client::builder()
        .enable_datagram(true)
        .enable_extended_connect(true)
        .build::<_, _, Bytes>(h3_quinn::Connection::new(connection.clone()))
        .await
        .map_err(|_| AttemptFailure::Connectivity)?;
    let datagrams: Arc<Mutex<HashMap<u64, mpsc::Sender<Bytes>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    let destinations = datagrams.clone();
    let reader = connection.clone();
    tokio::spawn(async move {
        let drive = std::future::poll_fn(|cx| driver.poll_close(cx));
        tokio::pin!(drive);
        loop {
            tokio::select! {
                _ = &mut drive => break,
                wire = reader.read_datagram() => {
                    let Ok(wire) = wire else { break };
                    let Some((quarter_id, _)) = decode_varint(&wire) else { continue };
                    let Some(stream_id) = quarter_id.checked_mul(4) else { continue };
                    if let Some(sender) = destinations.lock().await.get(&stream_id) {
                        let _ = sender.try_send(wire);
                    }
                }
            }
        }
        reader.close(0u32.into(), b"transport ended");
        destinations.lock().await.clear();
    });
    Ok(H3Transport {
        sender: Mutex::new(sender),
        connection,
        endpoint,
        datagrams,
    })
}

async fn open_h3(
    descriptor: &ConnectionDescriptor,
    cancel: CancellationToken,
    transport: Arc<H3Transport>,
) -> Result<H3Session, AttemptFailure> {
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!(
            "https://{}{CONNECT_IP_PATH}",
            descriptor.transport.authority
        ))
        .header("capsule-protocol", "?1")
        .header(
            http::header::AUTHORIZATION,
            format!(
                "Bearer {}",
                descriptor.transport.auth.bearer(
                    &descriptor.transport.vpc_selector,
                    &descriptor.transport.authority
                )?
            ),
        )
        .header("Galactic-VPC", &descriptor.transport.vpc_selector)
        .body(())
        .map_err(|_| AttemptFailure::Connectivity)?;
    request.extensions_mut().insert(Protocol::CONNECT_IP);
    let mut stream = transport
        .sender
        .lock()
        .await
        .send_request(request)
        .await
        .map_err(|_| AttemptFailure::Connectivity)?;
    let stream_id = stream.id().into_inner();
    let response = stream
        .recv_response()
        .await
        .map_err(|_| AttemptFailure::Connectivity)?;
    if !response.status().is_success() {
        return Err(http_refusal(&response));
    }
    if response
        .headers()
        .get("capsule-protocol")
        .and_then(|value| value.to_str().ok())
        != Some("?1")
    {
        return Err(AttemptFailure::PlanMismatch);
    }

    let mut capsule_bytes = BytesMut::new();
    let (kind, assignment) = next_capsule(&mut stream, &mut capsule_bytes).await?;
    if kind != 1 {
        return Err(AttemptFailure::PlanMismatch);
    }
    let assigned = decode_assignment_prefix(&assignment)?;
    let (kind, routes) = next_capsule(&mut stream, &mut capsule_bytes).await?;
    if kind != 3 {
        return Err(AttemptFailure::PlanMismatch);
    }
    let advertised = decode_route_advertisement(&routes)?;

    let session_lifetime = descriptor.transport.auth.session_lifetime();
    let local = cancel.child_token();
    let task_cancel = local.clone();
    let task_connection = transport.connection.clone();
    let resolver = resolver::verify(descriptor, &advertised, &local);
    if descriptor.network_plan.resolver_intent.is_some() && resolver.is_none() {
        return Err(AttemptFailure::PlanMismatch);
    }
    descriptor
        .verify_provider_plan(assigned, &advertised)
        .map_err(|_| AttemptFailure::PlanMismatch)?;
    let destinations = transport.datagrams.clone();
    let (datagram_sender, mut datagram_receiver) = mpsc::channel(64);
    destinations.lock().await.insert(stream_id, datagram_sender);
    let allowed = {
        let routes = advertised.clone();
        move |packet: &[u8], sending| packet_allowed(packet, assigned, &routes, sending)
    };
    let (outgoing, mut packets_to_provider) = mpsc::channel::<Bytes>(64);
    let (packets_from_provider, incoming) = mpsc::channel::<Bytes>(64);
    let _worker = tokio::spawn(async move {
        let refresh = session_expiry(session_lifetime);
        tokio::pin!(refresh);
        while capsule_bytes.is_empty() {
            tokio::select! {
                _ = task_cancel.cancelled() => break,
                _ = &mut refresh => break,
                _ = task_connection.closed() => break,
                update = stream.recv_data() => {
                    // Dynamic address or route changes require a fresh descriptor.
                    let _ = update;
                    break;
                }
                packet = packets_to_provider.recv() => {
                    let Some(packet) = packet else { break };
                    if !allowed(&packet, true) { continue; }
                    let wire = encode_http_datagram(stream_id, &packet);
                    if task_connection.send_datagram(wire).is_err() { break; }
                }
                wire = datagram_receiver.recv() => {
                    let Some(wire) = wire else { break };
                    let Ok(Some(packet)) = decode_http_datagram(wire, stream_id) else { continue };
                    if !allowed(&packet, false) { continue; }
                    if let Err(mpsc::error::TrySendError::Closed(_)) = packets_from_provider.try_send(packet) { break; }
                }
            }
        }
        task_cancel.cancel();
        destinations.lock().await.remove(&stream_id);
        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
        drop(stream);
    });

    Ok(H3Session {
        resolver,
        #[cfg(test)]
        worker: _worker,
        observed: ObservedProviderPlan {
            assigned,
            advertised,
        },
        stream_id,
        transport,
        outgoing,
        incoming: Mutex::new(incoming),
        cancel: local,
    })
}

pub async fn connect_h2(
    descriptor: &ConnectionDescriptor,
    cancel: CancellationToken,
) -> Result<H2Session, AttemptFailure> {
    TransportPool::default()
        .connect_h2(descriptor, cancel)
        .await
}

async fn dial_h2(
    authority: &str,
    roots: rustls::RootCertStore,
) -> Result<H2Transport, AttemptFailure> {
    let authority =
        Url::parse(&format!("https://{authority}")).map_err(|_| AttemptFailure::TlsIdentity)?;
    let host = authority.host_str().ok_or(AttemptFailure::TlsIdentity)?;
    let port = authority.port().unwrap_or(443);
    let addresses = tokio::net::lookup_host((host, port))
        .await
        .map_err(|_| AttemptFailure::Connectivity)?
        .collect::<Vec<_>>();
    let mut tcp = None;
    for address in addresses {
        if let Ok(Ok(stream)) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            tokio::net::TcpStream::connect(address),
        )
        .await
        {
            tcp = Some(stream);
            break;
        }
    }
    let tcp = tcp.ok_or(AttemptFailure::Connectivity)?;
    let mut tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .map_err(|_| AttemptFailure::TlsIdentity)?
    .with_root_certificates(roots)
    .with_no_client_auth();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let server_name = rustls::pki_types::ServerName::try_from(host.to_owned())
        .map_err(|_| AttemptFailure::TlsIdentity)?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(tls))
        .connect(server_name, tcp)
        .await
        .map_err(|_| AttemptFailure::TlsIdentity)?;
    let (sender, connection) = h2::client::handshake(tls)
        .await
        .map_err(|_| AttemptFailure::Connectivity)?;
    let closed = CancellationToken::new();
    let task_closed = closed.clone();
    tokio::spawn(async move {
        tokio::select! {
            _ = task_closed.cancelled() => {},
            _ = connection => {},
        }
        task_closed.cancel();
    });
    Ok(H2Transport { sender, closed })
}

async fn open_h2(
    descriptor: &ConnectionDescriptor,
    cancel: CancellationToken,
    transport: Arc<H2Transport>,
) -> Result<H2Session, AttemptFailure> {
    let mut sender = transport.sender.clone();
    sender = sender
        .ready()
        .await
        .map_err(|_| AttemptFailure::Connectivity)?;
    while !sender.is_extended_connect_protocol_enabled() {
        if transport.closed.is_cancelled() {
            return Err(AttemptFailure::Connectivity);
        }
        tokio::time::sleep(std::time::Duration::from_millis(2)).await;
    }
    let mut request = Request::builder()
        .method(Method::CONNECT)
        .uri(format!(
            "https://{}{CONNECT_IP_PATH}",
            descriptor.transport.authority
        ))
        .header("capsule-protocol", "?1")
        .header(
            http::header::AUTHORIZATION,
            format!(
                "Bearer {}",
                descriptor.transport.auth.bearer(
                    &descriptor.transport.vpc_selector,
                    &descriptor.transport.authority
                )?
            ),
        )
        .header("Galactic-VPC", &descriptor.transport.vpc_selector)
        .body(())
        .map_err(|_| AttemptFailure::Connectivity)?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-ip"));
    let (response, mut send_stream) = sender
        .send_request(request, false)
        .map_err(|_| AttemptFailure::Connectivity)?;
    let stream_id = send_stream.stream_id().as_u32();
    let response = response.await.map_err(|_| AttemptFailure::Connectivity)?;
    if !response.status().is_success() {
        return Err(http_refusal(&response));
    }
    if response
        .headers()
        .get("capsule-protocol")
        .and_then(|value| value.to_str().ok())
        != Some("?1")
    {
        return Err(AttemptFailure::PlanMismatch);
    }
    let mut recv_stream = response.into_body();
    let mut capsule_bytes = BytesMut::new();
    let (kind, assignment) = next_h2_capsule(&mut recv_stream, &mut capsule_bytes).await?;
    if kind != 1 {
        return Err(AttemptFailure::PlanMismatch);
    }
    let assigned = decode_assignment_prefix(&assignment)?;
    let (kind, routes) = next_h2_capsule(&mut recv_stream, &mut capsule_bytes).await?;
    if kind != 3 {
        return Err(AttemptFailure::PlanMismatch);
    }
    let advertised = decode_route_advertisement(&routes)?;

    let session_lifetime = descriptor.transport.auth.session_lifetime();
    let local = cancel.child_token();
    let task_cancel = local.clone();
    let (outgoing, mut packets_to_provider) = mpsc::channel::<Bytes>(64);
    let (packets_from_provider, incoming) = mpsc::channel::<Bytes>(64);
    let transport_closed = transport.closed.clone();
    let resolver = resolver::verify(descriptor, &advertised, &local);
    if descriptor.network_plan.resolver_intent.is_some() && resolver.is_none() {
        return Err(AttemptFailure::PlanMismatch);
    }
    descriptor
        .verify_provider_plan(assigned, &advertised)
        .map_err(|_| AttemptFailure::PlanMismatch)?;
    let allowed = {
        let routes = advertised.clone();
        move |packet: &[u8], sending| packet_allowed(packet, assigned, &routes, sending)
    };
    tokio::spawn(async move {
        let read = async {
            loop {
                let capsule = next_h2_capsule(&mut recv_stream, &mut capsule_bytes).await;
                let Ok((kind, payload)) = capsule else { break };
                if kind != 0 {
                    break;
                }
                let Some((context, context_len)) = decode_varint(&payload) else {
                    break;
                };
                if context != 0 {
                    continue;
                }
                let packet = payload.slice(context_len..);
                if !allowed(&packet, false) {
                    continue;
                }
                if let Err(mpsc::error::TrySendError::Closed(_)) =
                    packets_from_provider.try_send(packet)
                {
                    break;
                }
            }
        };
        let write = async {
            while let Some(packet) = packets_to_provider.recv().await {
                if !allowed(&packet, true) {
                    continue;
                }
                let mut payload = Vec::with_capacity(packet.len() + 1);
                encode_varint(0, &mut payload);
                payload.extend_from_slice(&packet);
                let capsule = encode_capsule(0, &payload);
                if send_h2_data(&mut send_stream, capsule, || allowed(&packet, true))
                    .await
                    .is_err()
                {
                    break;
                }
            }
        };
        tokio::select! { biased;
            _ = task_cancel.cancelled() => {},
            _ = session_expiry(session_lifetime) => {},
            _ = transport_closed.cancelled() => {},
            _ = read => {},
            _ = write => {},
        }
        let _ = send_stream.send_data(Bytes::new(), true);
        task_cancel.cancel();
    });

    Ok(H2Session {
        resolver,
        transport,
        stream_id,
        observed: ObservedProviderPlan {
            assigned,
            advertised,
        },
        outgoing,
        incoming: Mutex::new(incoming),
        cancel: local,
    })
}

/// Resolves when a session opened with a broker credential must end. A
/// Connector key session has no lifetime of its own and never resolves.
async fn session_expiry(lifetime: Option<std::time::Duration>) {
    match lifetime {
        Some(lifetime) => tokio::time::sleep(lifetime).await,
        None => std::future::pending().await,
    }
}

async fn next_h2_capsule(
    stream: &mut h2::RecvStream,
    buffered: &mut BytesMut,
) -> Result<(u64, Bytes), AttemptFailure> {
    loop {
        if let Some(capsule) = take_capsule(buffered)? {
            return Ok(capsule);
        }
        let chunk = stream
            .data()
            .await
            .ok_or(AttemptFailure::Connectivity)?
            .map_err(|_| AttemptFailure::Connectivity)?;
        if buffered.len().saturating_add(chunk.len()) > MAX_CAPSULE + 16 {
            return Err(AttemptFailure::PlanMismatch);
        }
        buffered.extend_from_slice(&chunk);
    }
}

async fn send_h2_data(
    stream: &mut h2::SendStream<Bytes>,
    bytes: Bytes,
    still_allowed: impl FnOnce() -> bool,
) -> Result<(), AttemptFailure> {
    let length = bytes.len();
    stream.reserve_capacity(length);
    while stream.capacity() < length {
        let capacity = std::future::poll_fn(|cx| stream.poll_capacity(cx))
            .await
            .ok_or(AttemptFailure::Connectivity)?
            .map_err(|_| AttemptFailure::Connectivity)?;
        if capacity == 0 {
            return Err(AttemptFailure::Connectivity);
        }
    }
    if !still_allowed() {
        stream.reserve_capacity(0);
        return Ok(());
    }
    stream
        .send_data(bytes, false)
        .map_err(|_| AttemptFailure::Connectivity)
}

fn encode_capsule(kind: u64, payload: &[u8]) -> Bytes {
    let mut capsule = Vec::with_capacity(payload.len() + 16);
    encode_varint(kind, &mut capsule);
    encode_varint(payload.len() as u64, &mut capsule);
    capsule.extend_from_slice(payload);
    Bytes::from(capsule)
}

fn classify_quinn_failure(error: quinn::ConnectionError) -> AttemptFailure {
    let message = error.to_string().to_ascii_lowercase();
    if message.contains("certificate")
        || message.contains("unknown issuer")
        || message.contains("not valid for")
        || message.contains("invalid peer")
    {
        AttemptFailure::TlsIdentity
    } else {
        AttemptFailure::Connectivity
    }
}

async fn next_capsule(
    stream: &mut h3::client::RequestStream<h3_quinn::BidiStream<Bytes>, Bytes>,
    buffered: &mut BytesMut,
) -> Result<(u64, Bytes), AttemptFailure> {
    loop {
        if let Some(capsule) = take_capsule(buffered)? {
            return Ok(capsule);
        }
        let mut chunk = stream
            .recv_data()
            .await
            .map_err(|_| AttemptFailure::Connectivity)?
            .ok_or(AttemptFailure::Connectivity)?;
        let remaining = chunk.remaining();
        if buffered.len().saturating_add(remaining) > MAX_CAPSULE + 16 {
            return Err(AttemptFailure::PlanMismatch);
        }
        buffered.extend_from_slice(&chunk.copy_to_bytes(remaining));
    }
}

fn take_capsule(buffered: &mut BytesMut) -> Result<Option<(u64, Bytes)>, AttemptFailure> {
    let Some((kind, kind_len)) = decode_varint(buffered) else {
        return Ok(None);
    };
    let Some((length, length_len)) = decode_varint(&buffered[kind_len..]) else {
        return Ok(None);
    };
    if length > MAX_CAPSULE as u64 {
        return Err(AttemptFailure::PlanMismatch);
    }
    let header = kind_len + length_len;
    let total = header + length as usize;
    if buffered.len() < total {
        return Ok(None);
    }
    buffered.advance(header);
    let payload = buffered.split_to(length as usize).freeze();
    Ok(Some((kind, payload)))
}

fn decode_assignment_prefix(mut payload: &[u8]) -> Result<Ipv6Net, AttemptFailure> {
    let mut assignment = None;
    while !payload.is_empty() {
        let (_, id_len) = decode_varint(payload).ok_or(AttemptFailure::PlanMismatch)?;
        payload = &payload[id_len..];
        let family = *payload.first().ok_or(AttemptFailure::PlanMismatch)?;
        payload = &payload[1..];
        let width = match family {
            4 => 4,
            6 => 16,
            _ => return Err(AttemptFailure::PlanMismatch),
        };
        if payload.len() < width + 1 {
            return Err(AttemptFailure::PlanMismatch);
        }
        let prefix_len = payload[width];
        if family == 6 {
            let address = Ipv6Addr::from(
                <[u8; 16]>::try_from(&payload[..width])
                    .map_err(|_| AttemptFailure::PlanMismatch)?,
            );
            if !address.is_unspecified() {
                let prefix =
                    Ipv6Net::new(address, prefix_len).map_err(|_| AttemptFailure::PlanMismatch)?;
                if prefix.network() != address || assignment.replace(prefix).is_some() {
                    return Err(AttemptFailure::PlanMismatch);
                }
            }
        }
        payload = &payload[width + 1..];
    }
    assignment.ok_or(AttemptFailure::PlanMismatch)
}

fn decode_route_advertisement(mut payload: &[u8]) -> Result<Vec<Ipv6Net>, AttemptFailure> {
    let mut routes = Vec::new();
    while !payload.is_empty() {
        if payload.first() != Some(&6) || payload.len() < 34 || payload[33] != 0 {
            return Err(AttemptFailure::PlanMismatch);
        }
        let start = Ipv6Addr::from(
            <[u8; 16]>::try_from(&payload[1..17]).map_err(|_| AttemptFailure::PlanMismatch)?,
        );
        let end = Ipv6Addr::from(
            <[u8; 16]>::try_from(&payload[17..33]).map_err(|_| AttemptFailure::PlanMismatch)?,
        );
        let size = u128::from(end)
            .checked_sub(u128::from(start))
            .and_then(|range| range.checked_add(1))
            .filter(|size| size.is_power_of_two())
            .ok_or(AttemptFailure::PlanMismatch)?;
        let prefix_len = 128 - size.trailing_zeros() as u8;
        let route = Ipv6Net::new(start, prefix_len).map_err(|_| AttemptFailure::PlanMismatch)?;
        if route.network() != start
            || routes
                .last()
                .is_some_and(|last: &Ipv6Net| last.broadcast() >= start)
        {
            return Err(AttemptFailure::PlanMismatch);
        }
        routes.push(route);
        payload = &payload[34..];
    }
    if routes.is_empty() {
        return Err(AttemptFailure::PlanMismatch);
    }
    Ok(routes)
}

fn encode_http_datagram(stream_id: u64, packet: &[u8]) -> Bytes {
    let mut wire = Vec::with_capacity(packet.len() + 9);
    encode_varint(stream_id / 4, &mut wire);
    encode_varint(0, &mut wire);
    wire.extend_from_slice(packet);
    Bytes::from(wire)
}

fn decode_http_datagram(wire: Bytes, stream_id: u64) -> Result<Option<Bytes>, AttemptFailure> {
    let Some((quarter_stream, stream_len)) = decode_varint(&wire) else {
        return Err(AttemptFailure::PlanMismatch);
    };
    if quarter_stream != stream_id / 4 {
        return Ok(None);
    }
    let Some((context, context_len)) = decode_varint(&wire[stream_len..]) else {
        return Err(AttemptFailure::PlanMismatch);
    };
    if context != 0 {
        return Ok(None);
    }
    Ok(Some(wire.slice(stream_len + context_len..)))
}

fn packet_allowed(packet: &[u8], assigned: Ipv6Net, routes: &[Ipv6Net], sending: bool) -> bool {
    if packet.len() < 40 || packet.len() > usize::from(EFFECTIVE_MTU) || packet[0] >> 4 != 6 {
        return false;
    }
    let source = Ipv6Addr::from(<[u8; 16]>::try_from(&packet[8..24]).expect("checked length"));
    let destination =
        Ipv6Addr::from(<[u8; 16]>::try_from(&packet[24..40]).expect("checked length"));
    let (local, remote) = if sending {
        (source, destination)
    } else {
        (destination, source)
    };
    // The whole assigned /96 is the Connector's: its first address is the
    // Connector, the rest stand for hosts behind it. Which of those a packet
    // may reach is decided where the session is used, not here.
    assigned.contains(&local) && routes.iter().any(|route| route.contains(&remote))
}

fn encode_varint(value: u64, output: &mut Vec<u8>) {
    if value < 64 {
        output.push(value as u8);
    } else if value < 16_384 {
        output.extend_from_slice(&(value as u16 | 0x4000).to_be_bytes());
    } else if value < 1_073_741_824 {
        output.extend_from_slice(&(value as u32 | 0x8000_0000).to_be_bytes());
    } else {
        output.extend_from_slice(&(value | 0xc000_0000_0000_0000).to_be_bytes());
    }
}

fn decode_varint(bytes: &[u8]) -> Option<(u64, usize)> {
    let first = *bytes.first()?;
    let length = 1usize << (first >> 6);
    if bytes.len() < length {
        return None;
    }
    let mut value = u64::from(first & 63);
    for byte in &bytes[1..length] {
        value = (value << 8) | u64::from(*byte);
    }
    Some((value, length))
}

#[cfg(test)]
mod tests {
    #[tokio::test(start_paused = true)]
    async fn delayed_retry_is_sequential_bounded_and_key_only() {
        use super::AttemptFailure::*;
        let delay = UnavailableWithDelay(5);
        for (key_auth, first, second, count, expected) in [
            (true, delay, Ok(()), 2, Ok(())),
            (true, delay, Err(HttpStatus(403)), 2, Err(HttpStatus(403))),
            (false, delay, Ok(()), 1, Err(delay)),
            (true, HttpStatus(503), Ok(()), 1, Err(HttpStatus(503))),
            (true, HttpStatus(401), Ok(()), 1, Err(HttpStatus(401))),
            (true, HttpStatus(403), Ok(()), 1, Err(HttpStatus(403))),
            (true, PlanMismatch, Ok(()), 1, Err(PlanMismatch)),
            (true, delay, Err(TlsIdentity), 2, Err(TlsIdentity)),
        ] {
            let mut times = Vec::new();
            let result =
                super::retry_delayed_unavailable(key_auth, &CancellationToken::new(), || {
                    times.push(tokio::time::Instant::now());
                    std::future::ready(if times.len() == 1 { Err(first) } else { second })
                })
                .await;
            assert_eq!(result, expected);
            assert_eq!(times.len(), count);
            if count == 2 {
                assert_eq!(times[1] - times[0], std::time::Duration::from_secs(5));
            }
        }
    }

    #[tokio::test(start_paused = true)]
    async fn repeated_hints_wait_in_full_or_stop() {
        use super::AttemptFailure::UnavailableWithDelay as Hint;
        use tokio::time::Instant;
        for (hints, starts, expected) in [
            (vec![5, 7], vec![0, 5, 12], Ok(())),
            (vec![30, 29, 5], vec![0, 30, 59], Err(Hint(5))),
            (
                vec![1; MAX_HANDOFF_ATTEMPTS],
                (0..MAX_HANDOFF_ATTEMPTS as u64).collect(),
                Err(Hint(1)),
            ),
        ] {
            let start = Instant::now();
            let mut times = Vec::new();
            let mut hints = hints.into_iter();
            let result = retry_delayed_unavailable(true, &CancellationToken::new(), || {
                times.push(start.elapsed().as_secs());
                std::future::ready(hints.next().map_or(Ok(()), |seconds| Err(Hint(seconds))))
            })
            .await;
            assert_eq!(times, starts);
            assert_eq!(result, expected);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_or_cancellation_interrupts_redial() {
        use tokio::time::{Duration, Instant, sleep};
        for cancelled in [false, true] {
            let cancel = CancellationToken::new();
            let start = Instant::now();
            let mut calls = 0;
            let hint = AttemptFailure::UnavailableWithDelay(5);
            let work = retry_delayed_unavailable(true, &cancel, || {
                calls += 1;
                let hung = calls > 1;
                async move {
                    if hung {
                        std::future::pending::<()>().await;
                    }
                    Err::<(), _>(hint)
                }
            });
            let (result, ()) = tokio::join!(work, async {
                if cancelled {
                    sleep(Duration::from_secs(6)).await;
                    cancel.cancel();
                }
            });
            assert_eq!(calls, 2);
            assert_eq!(
                (result, start.elapsed()),
                if cancelled {
                    (Err(AttemptFailure::Connectivity), Duration::from_secs(6))
                } else {
                    (Err(hint), HANDOFF_BUDGET)
                }
            );
        }
    }

    #[tokio::test(start_paused = true)]
    async fn cancellation_during_delay_prevents_redial() {
        let cancel = CancellationToken::new();
        let mut calls = 0;
        let result = super::retry_delayed_unavailable(true, &cancel, || {
            calls += 1;
            std::future::ready(Err::<(), _>(super::AttemptFailure::UnavailableWithDelay(5)))
        });
        let (result, ()) = tokio::join!(result, async {
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            cancel.cancel();
        });
        assert_eq!(result, Err(super::AttemptFailure::Connectivity));
        assert_eq!(calls, 1);
    }

    #[test]
    fn preserves_only_bounded_unambiguous_503_delay() {
        for (status, values, delay) in [
            (503, vec!["5"], Some(5)),
            (503, vec!["30"], Some(30)),
            (503, vec![], None),
            (503, vec!["0"], None),
            (503, vec!["31"], None),
            (503, vec!["+5"], None),
            (503, vec!["1, 2"], None),
            (503, vec!["1", "2"], None),
            (401, vec!["1"], None),
            (403, vec!["1"], None),
        ] {
            let mut response = http::Response::builder().status(status);
            for value in values {
                response = response.header(http::header::RETRY_AFTER, value);
            }
            assert_eq!(
                super::http_refusal(&response.body(()).unwrap()),
                delay.map_or(
                    super::AttemptFailure::HttpStatus(status),
                    super::AttemptFailure::UnavailableWithDelay
                ),
            );
        }
    }
    use super::*;
    use chrono::TimeZone;
    use std::sync::Mutex;

    fn now() -> DateTime<Utc> {
        Utc.with_ymd_and_hms(2026, 11, 4, 20, 0, 0).unwrap()
    }

    fn descriptor() -> ConnectionDescriptor {
        let input = br#"{
          "binding":"laptop-production","policyRevision":"rev-1",
          "networkPlan":{"expectedPrefix":"fd20:0:27:10:1:1::/96","destinationPrefixes":["fd20:0:27::/48"],"mtu":1280},
          "transport":{"type":"masque.connect.datum.net/v1","authority":"masque.example.test","vpcSelector":"default/vpc","credential":"opaque-secret","expiresAt":"2026-11-04T20:01:00Z","transports":["h3","h2"]}
        }"#;
        ConnectionDescriptor::parse(input, now()).unwrap()
    }

    #[test]
    fn parses_and_redacts_descriptor() {
        let descriptor = descriptor();
        let GatewayAuth::BrokerCredential { credential, .. } = &descriptor.transport.auth else {
            panic!("a broker descriptor carries a broker credential");
        };
        assert_eq!(credential.expose(), "opaque-secret");
        let rendered = format!("{descriptor:?}");
        assert!(!rendered.contains("opaque-secret"));
        assert!(rendered.contains("REDACTED"));
    }

    #[tokio::test]
    async fn renewal_cannot_outlive_session_or_authorization() {
        use std::future::{pending, ready};
        use tokio::time::{Duration, Instant};
        let cancel = CancellationToken::new();
        let future = Instant::now() + Duration::from_secs(3);
        assert_eq!(
            forward_until_replacement(&cancel, future, pending(), ready(Ok::<_, ()>(2))).await,
            Some(Ok(2))
        );
        assert_eq!(
            forward_until_replacement(&cancel, future, pending(), ready(Err::<(), _>(403))).await,
            Some(Err(403))
        );
        assert_eq!(
            forward_until_replacement(&cancel, future, ready(()), ready(2)).await,
            None
        );
        assert_eq!(
            forward_until_replacement(&cancel, Instant::now(), pending(), pending::<u8>()).await,
            None
        );
        cancel.cancel();
        assert_eq!(
            forward_until_replacement(&cancel, future, pending(), ready(2)).await,
            None
        );
    }

    #[test]
    fn renewal_requires_same_approved_plan_and_fresh_scoped_grant() {
        let fresh = descriptor();
        let observed = ObservedProviderPlan {
            assigned: fresh.network_plan.expected_prefix,
            advertised: fresh.network_plan.destination_prefixes.clone(),
        };
        let approved = fresh
            .verify_provider_plan(observed.assigned, &observed.advertised)
            .unwrap();
        let expires = fresh.transport.auth.expires_at().unwrap() - chrono::Duration::seconds(5);
        let check = |candidate: &ConnectionDescriptor, now| {
            replacement_eligible(
                candidate,
                &fresh.binding,
                &fresh.transport.authority,
                &fresh.transport.vpc_selector,
                &approved,
                &observed,
                expires,
                now,
            )
        };
        assert!(check(&fresh, now()));
        assert!(!check(&fresh, expires));
        let mut changed = fresh.clone();
        changed.binding.push('x');
        assert!(!check(&changed, now()));
        let mut changed = fresh.clone();
        changed.network_plan.destination_prefixes.clear();
        assert!(!check(&changed, now()));
        let mut changed = fresh.clone();
        changed.transport.vpc_selector.push('x');
        assert!(!check(&changed, now()));
    }

    #[tokio::test(start_paused = true)]
    async fn retries_transient_renewals_but_not_denial_or_mismatch() {
        use crate::error::ApiError;
        use tokio::time::{Duration, Instant};
        for final_error in [
            None,
            Some("managed_authorization_revoked"),
            Some("managed_provider_plan_invalid"),
        ] {
            let start = Instant::now();
            let attempts = std::cell::RefCell::new(Vec::new());
            let result = retry_renewal(start, || {
                let mut attempts = attempts.borrow_mut();
                attempts.push(start.elapsed().as_secs());
                let code = if attempts.len() < 3 {
                    Some("managed_broker_unavailable")
                } else {
                    final_error
                };
                std::future::ready(match code {
                    Some(code) => Err(ApiError::internal("test").with_code(code)),
                    None => Ok(()),
                })
            })
            .await;
            assert_eq!(
                result.err().and_then(|error| error.code).as_deref(),
                final_error
            );
            assert_eq!(*attempts.borrow(), [0, 1, 3]);
        }
        let start = Instant::now();
        let attempts = std::cell::Cell::new(0);
        let result = forward_until_replacement(
            &CancellationToken::new(),
            start + Duration::from_secs(10),
            std::future::pending(),
            retry_renewal(start, || {
                attempts.set(attempts.get() + 1);
                std::future::ready(Err::<(), _>(
                    ApiError::internal("test").with_code("managed_provider_unreachable"),
                ))
            }),
        )
        .await;
        assert!(result.is_none());
        assert_eq!(attempts.get(), 4);
        assert_eq!(start.elapsed(), Duration::from_secs(10));
    }

    #[test]
    fn verifies_assignment_and_routes_before_activation() {
        let descriptor = descriptor();
        let assigned = "fd20:0:27:10:1:1::/96".parse().unwrap();
        let routes = vec!["fd20:0:27::/48".parse().unwrap()];
        let verified = descriptor.verify_provider_plan(assigned, &routes).unwrap();
        assert_eq!(
            verified.host_address,
            "fd20:0:27:10:1:1::1".parse::<Ipv6Addr>().unwrap()
        );
        assert_eq!(verified.mtu, 1280);
        assert_eq!(
            descriptor.verify_provider_plan("fd20:0:27:10:1:2::/96".parse().unwrap(), &routes),
            Err(DescriptorError::PrefixMismatch)
        );
        assert_eq!(
            descriptor.verify_provider_plan(assigned, &["fd20:0:27::/49".parse().unwrap()]),
            Err(DescriptorError::RouteMismatch)
        );
    }

    #[test]
    fn fallback_and_application_failures_are_distinct() {
        assert_eq!(
            recovery_for("h3", AttemptFailure::Connectivity),
            Recovery::TryHttp2
        );
        assert_eq!(
            recovery_for("h3", AttemptFailure::HttpStatus(401)),
            Recovery::RemintOnce
        );
        assert_eq!(
            recovery_for("h3", AttemptFailure::HttpStatus(403)),
            Recovery::StopUntilBindingChanges
        );
        assert_eq!(
            recovery_for("h3", AttemptFailure::HttpStatus(503)),
            Recovery::RetryWithBackoff
        );
        assert_eq!(
            recovery_for("h3", AttemptFailure::TlsIdentity),
            Recovery::TerminalSecurityFailure
        );
        assert_eq!(
            recovery_for("h3", AttemptFailure::PlanMismatch),
            Recovery::FailClosed
        );
        assert_eq!(
            recovery_for("h3", AttemptFailure::HttpStatus(500)),
            Recovery::TerminalProtocolFailure
        );
    }

    #[test]
    fn decodes_galactic_assignment_routes_and_datagrams() {
        let prefix: Ipv6Net = "fd20:0:27:10:1:1::/96".parse().unwrap();
        let mut assignment = Vec::new();
        encode_varint(0, &mut assignment);
        assignment.push(6);
        assignment.extend_from_slice(&prefix.network().octets());
        assignment.push(96);
        assert_eq!(decode_assignment_prefix(&assignment), Ok(prefix));

        let route: Ipv6Net = "fd20:0:27::/48".parse().unwrap();
        let mut advertisement = vec![6];
        advertisement.extend_from_slice(&route.network().octets());
        advertisement.extend_from_slice(&route.broadcast().octets());
        advertisement.push(0);
        assert_eq!(decode_route_advertisement(&advertisement), Ok(vec![route]));

        let packet = Bytes::from_static(&[0x60; 40]);
        let wire = encode_http_datagram(12, &packet);
        assert_eq!(decode_http_datagram(wire, 12).unwrap(), Some(packet));
    }

    #[cfg(unix)]
    #[test]
    fn a_site_interface_asks_for_an_approval_the_helper_accepts() {
        let interface = SiteInterface::new(
            "dc0123456789",
            &["192.168.1.0/24".parse().unwrap()],
            &[
                "10.0.5.0/24".parse().unwrap(),
                "10.0.6.0/24".parse().unwrap(),
            ],
        );
        let approval = interface.approval();
        assert_eq!(
            serde_json::to_value(&approval).unwrap(),
            serde_json::json!({
                "interface_name": "ds0123456789",
                "assigned_address": "192.0.0.2/32",
                "peer_address": "192.0.0.1/32",
                "mtu": 1260,
                "routes": ["10.0.5.0/24", "10.0.6.0/24"],
                "advertise_routes": ["192.168.1.0/24"],
            })
        );
        connect_ip_adapter::helper::Config {
            allowed_uid: 501,
            approvals: vec![approval],
            managed_policy: Some(connect_ip_adapter::helper::ManagedPolicy::managed_vpc_default()),
        }
        .validate()
        .unwrap();
    }

    #[test]
    fn packet_policy_uses_the_assigned_range_and_authorized_routes() {
        let assigned: Ipv6Net = "fd20:0:27:10:1:1::/96".parse().unwrap();
        let route: Ipv6Net = "fd20:0:27::/48".parse().unwrap();
        let host = Ipv6Addr::from(u128::from(assigned.network()) + 1);
        let destination: Ipv6Addr = "fd20:0:27::1234".parse().unwrap();
        let mut packet = vec![0u8; 40];
        packet[0] = 0x60;
        packet[8..24].copy_from_slice(&host.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        assert!(packet_allowed(&packet, assigned, &[route], true));
        packet[8..24].copy_from_slice(&destination.octets());
        packet[24..40].copy_from_slice(&host.octets());
        assert!(packet_allowed(&packet, assigned, &[route], false));
        packet[24..40].copy_from_slice(&"fd20:0:28::1".parse::<Ipv6Addr>().unwrap().octets());
        assert!(!packet_allowed(&packet, assigned, &[route], true));

        // The rest of the /96 stands for hosts behind the Connector.
        let behind = Ipv6Addr::from(u128::from(assigned.network()) | 0xc0a8_0105);
        packet[8..24].copy_from_slice(&destination.octets());
        packet[24..40].copy_from_slice(&behind.octets());
        assert!(packet_allowed(&packet, assigned, &[route], false));
        packet[8..24].copy_from_slice(&behind.octets());
        packet[24..40].copy_from_slice(&destination.octets());
        assert!(packet_allowed(&packet, assigned, &[route], true));
        let beside = Ipv6Addr::from(u128::from(assigned.network()) + (1 << 32));
        packet[8..24].copy_from_slice(&beside.octets());
        assert!(!packet_allowed(&packet, assigned, &[route], true));
        packet[8..24].copy_from_slice(&destination.octets());
        packet[24..40].copy_from_slice(&beside.octets());
        assert!(!packet_allowed(&packet, assigned, &[route], false));
    }

    #[test]
    fn helper_sentinel_is_outside_assignment_and_routes() {
        let plan = descriptor()
            .verify_provider_plan(
                "fd20:0:27:10:1:1::/96".parse().unwrap(),
                &["fd20:0:27::/48".parse().unwrap()],
            )
            .unwrap();
        let peer = helper_peer_address(&plan).unwrap();
        assert!(!plan.prefix.contains(&peer));
        assert!(plan.routes.iter().all(|route| !route.contains(&peer)));
    }

    struct FakeDialer {
        failures: Mutex<Vec<Result<ObservedProviderPlan, AttemptFailure>>>,
        attempts: Mutex<Vec<String>>,
    }

    #[async_trait]
    impl ConnectIpDialer for FakeDialer {
        async fn dial(
            &self,
            transport: &str,
            _descriptor: &ConnectionDescriptor,
        ) -> Result<ObservedProviderPlan, AttemptFailure> {
            self.attempts.lock().unwrap().push(transport.to_owned());
            self.failures.lock().unwrap().remove(0)
        }
    }

    #[derive(Default)]
    struct FakeActivator(Mutex<Vec<VerifiedPlan>>);

    #[async_trait]
    impl NetworkActivator for FakeActivator {
        async fn activate(&self, plan: VerifiedPlan) -> Result<(), String> {
            self.0.lock().unwrap().push(plan);
            Ok(())
        }
    }

    fn observed(prefix: &str, route: &str) -> ObservedProviderPlan {
        ObservedProviderPlan {
            assigned: prefix.parse().unwrap(),
            advertised: vec![route.parse().unwrap()],
        }
    }

    #[tokio::test]
    async fn activation_waits_for_verified_provider_plan() {
        let dialer = FakeDialer {
            failures: Mutex::new(vec![Ok(observed(
                "fd20:0:27:10:1:2::/96",
                "fd20:0:27::/48",
            ))]),
            attempts: Mutex::new(vec![]),
        };
        let activator = FakeActivator::default();
        assert_eq!(
            establish(&descriptor(), &dialer, &activator).await,
            Err(EstablishError::Plan(DescriptorError::PrefixMismatch))
        );
        assert!(activator.0.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn falls_back_only_for_h3_connectivity() {
        let dialer = FakeDialer {
            failures: Mutex::new(vec![
                Err(AttemptFailure::Connectivity),
                Ok(observed("fd20:0:27:10:1:1::/96", "fd20:0:27::/48")),
            ]),
            attempts: Mutex::new(vec![]),
        };
        let activator = FakeActivator::default();
        establish(&descriptor(), &dialer, &activator).await.unwrap();
        assert_eq!(&*dialer.attempts.lock().unwrap(), &["h3", "h2"]);
        assert_eq!(activator.0.lock().unwrap().len(), 1);

        let denied = FakeDialer {
            failures: Mutex::new(vec![Err(AttemptFailure::HttpStatus(403))]),
            attempts: Mutex::new(vec![]),
        };
        assert_eq!(
            establish(&descriptor(), &denied, &activator).await,
            Err(EstablishError::Transport(AttemptFailure::HttpStatus(403)))
        );
        assert_eq!(&*denied.attempts.lock().unwrap(), &["h3"]);
    }
}
