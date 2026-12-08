use std::{
    collections::{HashMap, HashSet},
    net::Ipv4Addr,
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use crate::galactic_masque::binding_status::ConnectionSource;
use async_trait::async_trait;
use connect_lib::successor::{
    CloudConnector, ConnectionDetails as CloudConnectionDetails, Credentials, PeerIdentity,
    ServiceIntent,
};
use connect_transport::{
    Access, DestinationId, DestinationPolicy, Policy, Target, Transport, TransportConfig,
};
use iroh::{EndpointAddr, EndpointId, SecretKey};
use sha2::{Digest, Sha256};
use tokio::{
    io::copy_bidirectional,
    net::{TcpListener, UdpSocket},
    sync::{Mutex, mpsc},
    task::{JoinHandle, JoinSet},
};
use tokio_util::sync::CancellationToken;

use crate::{
    control::{Control, PingResult, ServiceOutcome},
    error::ApiError,
    model::{ConnectorState, DialState, Protocol, ServiceState},
    store::{Store, atomic_write_private},
};

#[derive(Default)]
struct NetworkBackoff(HashMap<String, (tokio::time::Instant, Duration)>);

async fn wait_for_refresh(
    interval: &mut tokio::time::Interval,
    wake: &tokio::sync::Notify,
    next_wake: &mut tokio::time::Instant,
) {
    tokio::select! {
        _ = interval.tick() => (),
        _ = async { tokio::time::sleep_until(*next_wake).await; wake.notified().await } => {
            *next_wake = tokio::time::Instant::now() + Duration::from_secs(5);
        }
    }
}

impl NetworkBackoff {
    fn retain_desired(&mut self, desired: &[String]) {
        self.0.retain(|name, _| desired.contains(name));
    }

    fn due(&self, network: &str, now: tokio::time::Instant) -> bool {
        self.0.get(network).is_none_or(|(next, _)| now >= *next)
    }

    fn record(
        &mut self,
        network: &str,
        now: tokio::time::Instant,
        error: Option<&ApiError>,
    ) -> Option<Duration> {
        let Some(error) = error else {
            self.0.remove(network);
            return None;
        };
        let (floor, cap) = if error.code.as_deref() == Some("quota_exceeded") {
            (300, 3600)
        } else {
            (30, 600)
        };
        let floor = Duration::from_secs(floor);
        let delay = self.0.get(network).map_or(floor, |(_, previous)| {
            previous
                .saturating_mul(2)
                .clamp(floor, Duration::from_secs(cap))
        });
        self.0.insert(network.into(), (now + delay, delay));
        Some(delay)
    }
}

#[derive(Clone)]
pub struct RealControl {
    repo: PathBuf,
    store: Arc<Store>,
    projects: Arc<Mutex<HashMap<String, Arc<ProjectRuntime>>>>,
    up_lock: Arc<Mutex<()>>,
    mutation_lock: Arc<Mutex<()>>,
    local_ip: Option<Arc<crate::local_ip::LocalIpConfig>>,
    relay_urls: Option<Vec<iroh::RelayUrl>>,
    /// IPv4 networks behind this machine its operator lets it forward to.
    forward_networks: Arc<Vec<ipnet::Ipv4Net>>,
    site_networks: Arc<Vec<ipnet::Ipv4Net>>,
}

struct ProjectRuntime {
    managed_rejoin: Arc<tokio::sync::Notify>,
    managed_pool: crate::galactic_masque::TransportPool,
    underlay: Option<std::net::IpAddr>,
    cloud: CloudConnector,
    transport: Transport,
    services: Mutex<HashMap<String, ServiceState>>,
    dials: Mutex<HashMap<u16, DialRuntime>>,
    networks: Mutex<HashMap<String, crate::local_ip::NetworkAttachment>>,
    policy_lock: Mutex<()>,
    cancel: CancellationToken,
    refresh_task: Mutex<Option<JoinHandle<()>>>,
    liveness_task: Mutex<Option<JoinHandle<()>>>,
    authorized: AtomicBool,
    identity: ConnectorState,
}

struct DialRuntime {
    cancel: CancellationToken,
    task: JoinHandle<()>,
}

struct CloudPeerResolver {
    cloud: CloudConnector,
    config: Arc<crate::local_ip::LocalIpConfig>,
}

#[async_trait]
impl crate::peer_ip::PeerResolver for CloudPeerResolver {
    async fn resolve(&self, peer: EndpointId) -> Result<EndpointAddr, ApiError> {
        let mut identity = self
            .cloud
            .resolve_peer(&peer.to_string())
            .await
            .map_err(cloud_error)?;
        if identity.public_key != peer.to_string() {
            return Err(ApiError::bad_request(
                "Discovered Connector key differs from approved peer",
            ));
        }
        identity
            .addresses
            .retain(|address| self.config.permits_peer_socket(*address));
        if !identity.relay_url.is_empty() {
            let relays = crate::relays::parse(&identity.relay_url)?;
            if relays.len() != 1 {
                return Err(ApiError::bad_request(
                    "Peer must publish one HTTPS home relay",
                ));
            }
            // Literal relay addresses obey the same no-overlay recursion rule.
            if let Some(host) = relays[0].host_str()
                && let Ok(ip) = host.trim_matches(['[', ']']).parse::<std::net::IpAddr>()
                && !self.config.permits_peer_socket(std::net::SocketAddr::new(
                    ip,
                    relays[0].port().unwrap_or(443),
                ))
            {
                return Err(ApiError::bad_request(
                    "Peer relay address overlaps an overlay or uses an unsupported underlay family",
                ));
            }
        }
        if identity.addresses.is_empty() && identity.relay_url.is_empty() {
            return Err(ApiError::bad_request(
                "Approved peer has no usable underlay addresses or relay",
            ));
        }
        tracing::debug!(%peer, direct_addresses=identity.addresses.len(), relay_available=!identity.relay_url.is_empty(), stage="peer_ip_discovery", "peer_ip_resolved");
        endpoint_addr(&identity)
    }
}

impl RealControl {
    fn discovered_peer_binding<'a>(
        config: &'a crate::local_ip::LocalIpConfig,
        project: &str,
        network: &str,
    ) -> Option<&'a crate::peer_ip::Binding> {
        config.peer_bindings.iter().find(|binding| {
            binding.project == project && binding.network == network && binding.discover
        })
    }

    async fn ip_config(
        &self,
        runtime: &ProjectRuntime,
    ) -> Result<Option<Arc<crate::local_ip::LocalIpConfig>>, ApiError> {
        if let Some(config) = &self.local_ip {
            return Ok(Some(config.clone()));
        }
        let state = self.store.snapshot().await;
        if state.projects.values().all(|p| p.peer_networks.is_empty()) {
            return Ok(None);
        }
        let underlay = runtime.underlay.ok_or_else(|| ApiError::bad_request("No physical underlay is available; reconnect with connect up after restoring your network"))?;
        Ok(Some(Arc::new(crate::networking::config(&state, underlay)?)))
    }
    pub fn new(repo: PathBuf, store: Arc<Store>, mutation_lock: Arc<Mutex<()>>) -> Self {
        Self {
            repo,
            store,
            projects: Arc::new(Mutex::new(HashMap::new())),
            up_lock: Arc::new(Mutex::new(())),
            mutation_lock,
            local_ip: None,
            relay_urls: None,
            forward_networks: Arc::default(),
            site_networks: Arc::default(),
        }
    }

    /// Lets this machine forward to hosts in `networks` when the project
    /// advertises them for its Connector. Without any, it forwards nothing.
    /// The networks behind other Connectors this machine may route its own
    /// site's hosts to. The hosts that may send are those of the networks
    /// given to [`with_forward_networks`](Self::with_forward_networks).
    pub fn with_site_networks(mut self, networks: Vec<ipnet::Ipv4Net>) -> Self {
        self.site_networks = Arc::new(networks);
        self
    }

    pub fn with_forward_networks(mut self, networks: Vec<ipnet::Ipv4Net>) -> Self {
        self.forward_networks = Arc::new(networks);
        self
    }

    pub fn with_local_ip_config(mut self, config: Option<crate::local_ip::LocalIpConfig>) -> Self {
        self.local_ip = config.map(Arc::new);
        self
    }

    pub fn with_relay_urls(mut self, relays: Option<Vec<iroh::RelayUrl>>) -> Self {
        self.relay_urls = relays;
        self
    }

    async fn project(&self, project: &str) -> Result<Arc<ProjectRuntime>, ApiError> {
        let runtime = self
            .projects
            .lock()
            .await
            .get(project)
            .cloned()
            .ok_or_else(|| {
                ApiError::new(axum::http::StatusCode::CONFLICT, "project is down")
                    .with_code("project_down")
            })?;
        if !runtime.authorized.load(Ordering::Acquire) || runtime.cancel.is_cancelled() {
            return Err(ApiError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Connector authorization is unavailable; inspect status",
            ));
        }
        Ok(runtime)
    }

    async fn refresh_policy(runtime: &ProjectRuntime) -> Result<(), ApiError> {
        let _policy_guard = runtime.policy_lock.lock().await;
        if runtime.cancel.is_cancelled() {
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                "project is shutting down",
            ));
        }
        let services: Vec<_> = runtime.services.lock().await.values().cloned().collect();
        let mut destinations = HashMap::new();
        let mut first_error = None;
        for service in services.iter().filter(|service| service.desired_active) {
            let resolved = async {
                let target = resolve_target(service).await?;
                let peers = resolve_service_peers(&runtime.cloud, service).await?;
                let destination = match service.protocol {
                    Protocol::Tcp => DestinationId::tcp(endpoint_port(&service.endpoint)?),
                    Protocol::Udp => DestinationId::udp(endpoint_port(&service.endpoint)?),
                };
                Ok::<_, ApiError>((
                    destination,
                    DestinationPolicy {
                        target,
                        // Public means platform-approved gateways, never arbitrary peers.
                        access: Access::Peers(peers),
                    },
                ))
            }
            .await;
            match resolved {
                Ok((destination, policy)) if !destinations.contains_key(&destination) => {
                    destinations.insert(destination, policy);
                }
                Ok(_) => {
                    first_error.get_or_insert_with(|| {
                        ApiError::new(
                            axum::http::StatusCode::CONFLICT,
                            "duplicate transport destination",
                        )
                    });
                }
                Err(error) => {
                    first_error.get_or_insert(error);
                }
            };
        }
        if runtime.cancel.is_cancelled() {
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                "project is shutting down",
            ));
        }
        runtime
            .transport
            .replace_policy(Policy { destinations })
            .await
            .map_err(transport_error)?;
        first_error.map_or(Ok(()), Err)
    }

    async fn fail_closed(&self, project: &str, runtime: &ProjectRuntime, stage: &str, error: &str) {
        runtime.authorized.store(false, Ordering::Release);
        tracing::warn!(project, stage, error, "connector_fail_closed");
        for (_, attachment) in std::mem::take(&mut *runtime.networks.lock().await) {
            attachment.stop().await;
        }
        let _policy_guard = runtime.policy_lock.lock().await;
        let _ = runtime.transport.replace_policy(Policy::default()).await;
        let dials = std::mem::take(&mut *runtime.dials.lock().await);
        for (_, dial) in dials {
            dial.cancel.cancel();
            let _ = dial.task.await;
        }
        let _ = self
            .store
            .transact(|root| {
                if let Some(current) = root.projects.get_mut(project) {
                    current.running = false;
                    current.last_error_stage = Some(stage.to_owned());
                    current.last_error = Some(error.to_owned());
                    for service in current.services.values_mut() {
                        service.running = false;
                        service.ready = false;
                        service.last_error_stage = Some(stage.to_owned());
                        service.last_error = Some(error.to_owned());
                    }
                    for dial in current.dials.values_mut() {
                        dial.running = false;
                        dial.last_error_stage = Some(stage.to_owned());
                        dial.last_error = Some(error.to_owned());
                    }
                    for network in current.managed_networks.values_mut() {
                        network.running = false;
                        network.state = "reconnecting".into();
                        network.last_error_stage = Some(stage.to_owned());
                        network.last_error = Some(error.to_owned());
                    }
                }
                Ok(())
            })
            .await;
    }

    async fn spawn_refresh(&self, project: String, runtime: Arc<ProjectRuntime>) {
        let control = self.clone();
        let task_runtime = runtime.clone();
        let task = tokio::spawn(async move {
            let runtime = task_runtime;
            let mut interval = tokio::time::interval(Duration::from_secs(30));
            // Per-network retry backoff for managed VPC re-joins, so a
            // persistent failure is not retried on every refresh tick.
            let mut network_backoff = NetworkBackoff::default();
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            let mut next_wake = tokio::time::Instant::now();
            loop {
                tokio::select! {
                    _ = runtime.cancel.cancelled() => break,
                    _ = wait_for_refresh(&mut interval, &runtime.managed_rejoin, &mut next_wake) => {
                        let _mutation_guard = tokio::select! {
                            _ = runtime.cancel.cancelled() => break,
                            guard = control.mutation_lock.lock() => guard,
                        };
                        if runtime.cancel.is_cancelled() { break; }
                        let details = cloud_details(&runtime.transport);
                        let result = async {
                            let identity = runtime.cloud.refresh_connect_connector(&details).await.map_err(cloud_error)?;
                            if identity.uid != runtime.identity.uid || identity.public_key != runtime.identity.public_key {
                                return Err(ApiError::new(axum::http::StatusCode::CONFLICT, "Connector identity changed"));
                            }
                            let desired = control.store.snapshot().await;
                            if let Some(project_state) = desired.projects.get(&project) {
                                for dial in project_state.dials.values().filter(|dial| dial.desired_active) {
                                    runtime.cloud.resolve_peer(&dial.connector).await.map_err(cloud_error)?;
                                }
                            }
                            // Resolve direct peers while revoking listeners waiting for a peer.
                            // Managed gateway bindings are control-plane resources, not entries
                            // in the local peer-approval file; their absence there is expected.
                            if let Some(config) = control.ip_config(&runtime).await? {
                                let networks: Vec<_> = runtime.networks.lock().await.keys().cloned().collect();
                                for network in networks {
                                    if let Some(binding) = Self::discovered_peer_binding(&config, &project, &network) {
                                        runtime.cloud.resolve_peer(&binding.peer).await.map_err(cloud_error)?;
                                    }
                                }
                            }
                            Self::refresh_policy(&runtime).await
                        }.await;
                        if let Err(error) = result {
                            control.fail_closed(&project, &runtime, "authorization_refresh", &error.message).await;
                        } else {
                            runtime.authorized.store(true, Ordering::Release);
                            let services: Vec<_> = runtime.services.lock().await.values().cloned().collect();
                            for service in services.iter().filter(|service| service.desired_active) {
                                let observed = runtime.cloud.reconcile_service(&ServiceIntent {
                                    name: service.id.clone(), endpoint: service.endpoint.clone(), public: service.public,
                                    hostname: service.hostname.clone(), protocol: protocol_name(service.protocol).into(),
                                }).await;
                                let _ = control.store.transact(|root| {
                                    if let Some(current) = root.projects.get_mut(&project).and_then(|p| p.services.get_mut(&service.id)) {
                                        match observed {
                                            Ok(value) => { current.ready = value.ready; current.hostnames = value.hostnames; current.running = true; current.last_error = None; current.last_error_stage = None; }
                                            Err(error) => { current.ready = false; current.last_error = Some(error.to_string()); current.last_error_stage = Some("service_reconcile".into()); }
                                        }
                                    }
                                    Ok(())
                                }).await;
                            }
                            let _ = control.store.transact(|root| {
                                if let Some(current) = root.projects.get_mut(&project) {
                                    current.running = true;
                                    current.last_error = None;
                                    current.last_error_stage = None;
                                }
                                Ok(())
                            }).await;
                            let desired_dials: Vec<_> = control.store.snapshot().await.projects
                                .get(&project).into_iter().flat_map(|state| state.dials.values())
                                .filter(|dial| dial.desired_active).cloned().collect();
                            let active: HashSet<_> = runtime.dials.lock().await.keys().copied().collect();
                            for dial in desired_dials {
                                let key = dial.local_port.unwrap_or(dial.bind);
                                if active.contains(&key) { continue; }
                                match control.reconcile_dial(&project, &dial).await {
                                    Ok(bound) => { let _ = control.store.transact(|root| {
                                        if let Some(mut current) = root.projects.get_mut(&project).and_then(|state| state.dials.remove(&key)) {
                                            current.bind = bound;
                                            current.local_port = Some(bound);
                                            current.running = true;
                                            if let Some(project) = root.projects.get_mut(&project) { project.dials.insert(bound, current); }
                                        }
                                        Ok(())
                                    }).await; }
                                    Err(error) => { control.fail_closed(&project, &runtime, "dial_authorization_refresh", &error.message).await; break; }
                                }
                            }
                            // Managed VPC intent is durable. Re-run the
                            // idempotent join during the normal authorization
                            // refresh so startup-time gateway outages and a
                            // newly installed exact helper approval recover
                            // without another CLI command.
                            let desired_networks: Vec<_> = control.store.snapshot().await.projects
                                .get(&project).into_iter().flat_map(|state| state.managed_networks.values())
                                .filter(|network| network.desired_attached).map(|network| network.network.clone()).collect();
                            network_backoff.retain_desired(&desired_networks);
                            for network in desired_networks {
                                if !network_backoff.due(&network, tokio::time::Instant::now()) {
                                    continue;
                                }
                                let observed = control.join_network(&project, &network).await;
                                let error = observed.as_ref().err();
                                if let (Some(error), Some(delay)) = (error, network_backoff.record(&network, tokio::time::Instant::now(), error)) {
                                    tracing::warn!(project = %project, network = %network, retry_in_s = delay.as_secs(), error = %error.message, stage = "network_reconcile_backoff", "managed network re-join failed; backing off");
                                }
                                let _ = control.store.transact(|root| {
                                    if let Some(current) = root.projects.get_mut(&project).and_then(|state| state.managed_networks.get_mut(&network)) {
                                        match &observed {
                                            Ok(_) => {
                                                current.running = true;
                                                current.state = "connected".into();
                                                current.last_error = None;
                                                current.last_error_stage = None;
                                            }
                                            Err(error) => {
                                                current.running = false;
                                                current.state = if error.code.as_deref() == Some("network_setup_required") || error.message.to_ascii_lowercase().contains("approv") {
                                                    "approval_required".into()
                                                } else {
                                                    "reconnecting".into()
                                                };
                                                current.last_error = Some(error.message.clone());
                                                current.last_error_stage = Some("network_reconcile".into());
                                            }
                                        }
                                    }
                                    Ok(())
                                }).await;
                            }
                        }
                    }
                }
            }
        });
        *runtime.refresh_task.lock().await = Some(task);
    }

    async fn spawn_liveness_refresh(&self, project: String, runtime: Arc<ProjectRuntime>) {
        let cloud = runtime.cloud.clone();
        let cancel = runtime.cancel.clone();
        let task = tokio::spawn(async move {
            let mut interval = tokio::time::interval(Duration::from_secs(10));
            interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            interval.tick().await;
            loop {
                tokio::select! {
                    _ = cancel.cancelled() => break,
                    _ = interval.tick() => {
                        let result = tokio::select! {
                            _ = cancel.cancelled() => break,
                            result = cloud.renew_connect_connector_liveness() => result,
                        };
                        if let Err(error) = result {
                            tracing::warn!(%project, %error, stage="connector_liveness", "connector_liveness_renewal_failed");
                        }
                    }
                }
            }
        });
        *runtime.liveness_task.lock().await = Some(task);
    }

    async fn stop_runtime(
        runtime: Arc<ProjectRuntime>,
        remove_cloud_services: bool,
    ) -> Result<(), ApiError> {
        runtime.cancel.cancel();
        if let Some(task) = runtime.refresh_task.lock().await.take()
            && let Err(error) = task.await
        {
            tracing::error!(%error, "authorization_refresh_task_failed");
        }
        if let Some(task) = runtime.liveness_task.lock().await.take()
            && let Err(error) = task.await
        {
            tracing::error!(%error, "connector_liveness_task_failed");
        }
        let mut first_error = {
            let _policy_guard = runtime.policy_lock.lock().await;
            runtime
                .transport
                .replace_policy(Policy::default())
                .await
                .err()
                .map(transport_error)
        };
        let dials = std::mem::take(&mut *runtime.dials.lock().await);
        for (_, dial) in dials {
            dial.cancel.cancel();
            let _ = dial.task.await;
        }
        if remove_cloud_services {
            let services: Vec<_> = runtime.services.lock().await.keys().cloned().collect();
            for service in services {
                if let Err(error) = runtime.cloud.delete_service(&service).await
                    && first_error.is_none()
                {
                    first_error = Some(cloud_error(error));
                }
            }
        }
        for (_, attachment) in std::mem::take(&mut *runtime.networks.lock().await) {
            attachment.stop().await;
        }
        runtime.transport.shutdown().await;
        first_error.map_or(Ok(()), Err)
    }

    async fn start_project(
        &self,
        project: &str,
        credentials_file: &str,
        expected: Option<&ConnectorState>,
    ) -> Result<ConnectorState, ApiError> {
        let _up_guard = self.up_lock.lock().await;
        let credentials = Credentials::load(credentials_file)
            .await
            .map_err(cloud_error)?;
        let key = load_project_key(&self.repo, project).await?;
        let public_key = key.public().to_string();
        if let Some(previous) = self.projects.lock().await.remove(project) {
            Self::stop_runtime(previous, false).await?;
        }
        let mut transport_config = TransportConfig::new(key);
        if let Some(mode) =
            crate::relays::select(&credentials.api_endpoint, self.relay_urls.as_deref())?
        {
            transport_config = transport_config.relay_mode(mode);
        }
        let underlay = if let Some(config) = &self.local_ip {
            Some(config.underlay_address)
        } else {
            default_underlay().await
        };
        if let Some(address) = underlay {
            // Bind before publishing the Connector or creating any TUN. A
            // wildcard socket can discover overlay addresses and recurse into
            // a CONNECT-IP route after an attachment is established.
            transport_config = transport_config.bind_addr(std::net::SocketAddr::from((
                address,
                self.local_ip
                    .as_ref()
                    .map_or(0, |config| config.underlay_port),
            )));
        }
        let transport = Transport::bind(transport_config)
            .await
            .map_err(transport_error)?;
        // Binding only opens sockets. Publishing before relay discovery completes
        // sends an empty homeRelay, which the control plane rejects with HTTP 422.
        let relay_started = std::time::Instant::now();
        if tokio::time::timeout(Duration::from_secs(15), transport.endpoint().online())
            .await
            .is_err()
        {
            tracing::warn!(
                project,
                duration_ms = relay_started.elapsed().as_millis() as u64,
                "relay_startup_timeout"
            );
            transport.shutdown().await;
            return Err(ApiError::new(axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Could not connect to an iroh relay within 15 seconds. Check network connectivity, relay DNS/TLS, and the daemon's DATUM_CONNECT_RELAY_URLS configuration; retry connect up.")
                .with_code("relay_unavailable"));
        }
        let initial_details = cloud_details(&transport);
        if initial_details.relay_url.is_empty() {
            transport.shutdown().await;
            return Err(ApiError::new(
                axum::http::StatusCode::SERVICE_UNAVAILABLE,
                "Relay connection has no published address; retry connect up.",
            )
            .with_code("relay_unavailable"));
        }
        tracing::info!(project, relay = %initial_details.relay_url, direct_address_count = initial_details.addresses.len(), duration_ms = relay_started.elapsed().as_millis() as u64, "relay_ready");
        let mut cloud = CloudConnector::new(credentials, project.to_owned(), public_key)
            .map_err(cloud_error)?;
        let saved = self.store.snapshot().await;
        let name = expected.map(|identity| identity.name.as_str()).or_else(|| {
            saved
                .projects
                .get(project)
                .and_then(|p| p.device_name.as_deref())
        });
        if let Some(name) = name {
            cloud = cloud.with_name(name).map_err(cloud_error)?;
        }
        // Enrollment and liveness use Connect-owned resources. Managed gateway
        // joins must work with Connect permissions alone.
        let identity_result = if expected.is_some() {
            cloud.refresh_connect_connector(&initial_details).await
        } else {
            cloud.ensure_connect_connector(&initial_details).await
        };
        let identity = match identity_result {
            Ok(identity) => identity,
            Err(error) => {
                transport.shutdown().await;
                if expected.is_none()
                    && matches!(error, connect_lib::successor::Error::Ownership(_))
                {
                    return Err(ApiError::new(
                        axum::http::StatusCode::CONFLICT,
                        format!(
                            "Device name {} is already owned by another Connector. Nothing was adopted. Choose a different name with datumctl connect up --name YOUR-DEVICE --project {}.",
                            cloud.name(),
                            project
                        ),
                    ));
                }
                return Err(cloud_error(error));
            }
        };
        if let Some(expected) = expected
            && (identity.name != expected.name || identity.public_key != expected.public_key)
        {
            transport.shutdown().await;
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                "persisted Connector identity no longer matches the control plane",
            ));
        }
        let runtime = Arc::new(ProjectRuntime {
            managed_pool: crate::galactic_masque::TransportPool::default(),
            managed_rejoin: Arc::default(),
            underlay,
            cloud,
            transport,
            services: Mutex::new(HashMap::new()),
            dials: Mutex::new(HashMap::new()),
            networks: Mutex::new(HashMap::new()),
            policy_lock: Mutex::new(()),
            cancel: CancellationToken::new(),
            refresh_task: Mutex::new(None),
            liveness_task: Mutex::new(None),
            authorized: AtomicBool::new(true),
            identity: connector_state(identity.clone()),
        });
        self.projects
            .lock()
            .await
            .insert(project.to_owned(), Arc::clone(&runtime));
        self.spawn_refresh(project.to_owned(), runtime.clone())
            .await;
        self.spawn_liveness_refresh(project.to_owned(), runtime)
            .await;
        Ok(connector_state(identity))
    }
}

#[async_trait]
impl Control for RealControl {
    async fn managed_network_setup(
        &self,
        project: &str,
        network: &str,
    ) -> Result<Option<serde_json::Value>, ApiError> {
        #[cfg(unix)]
        {
            let runtime = self.project(project).await?;
            let Some(status) = runtime
                .cloud
                .join_gateway_network(network, &cloud_details(&runtime.transport))
                .await
                .map_err(cloud_error)?
            else {
                return Ok(None);
            };
            if status["contractVersion"] == "managed-network-v1" {
                let binding_name = json_string(&status, "bindingName")?;
                let descriptor = setup_descriptor(
                    &binding_name,
                    &status,
                    runtime.transport.endpoint().secret_key().clone(),
                    mint_managed_descriptor(&runtime.cloud, &binding_name),
                )
                .await?;
                let plan = descriptor
                    .verify_provider_plan(
                        descriptor.network_plan.expected_prefix,
                        &descriptor.network_plan.destination_prefixes,
                    )
                    .map_err(|error| {
                        ApiError::bad_request(format!(
                            "Invalid managed network descriptor: {error}"
                        ))
                    })?;
                let mut digest = Sha256::new();
                digest.update(project.as_bytes());
                digest.update([0]);
                digest.update(network.as_bytes());
                let hash = digest.finalize();
                let interface_name = format!(
                    "dc{:02x}{:02x}{:02x}{:02x}{:02x}",
                    hash[0], hash[1], hash[2], hash[3], hash[4]
                );
                let assigned_address: connect_ip_adapter::IpNet =
                    format!("{}/128", plan.host_address)
                        .parse()
                        .map_err(|_| ApiError::internal("Invalid managed host assignment"))?;
                let peer_address: connect_ip_adapter::IpNet = format!(
                    "{}/128",
                    crate::galactic_masque::helper_peer_address(&plan).map_err(|_| {
                        ApiError::bad_request("Managed plan has no safe helper peer sentinel")
                    })?
                )
                .parse()
                .map_err(|_| ApiError::internal("Invalid managed helper peer sentinel"))?;
                let routes = plan
                    .routes
                    .iter()
                    .map(|route| route.to_string().parse::<connect_ip_adapter::IpNet>())
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|_| ApiError::internal("Invalid managed route"))?;
                let approval = connect_ip_adapter::helper::Approval {
                    interface_name: interface_name.clone(),
                    assigned_address,
                    peer_address,
                    mtu: plan.mtu,
                    routes: routes.clone(),
                    advertise_routes: vec![],
                };
                // A site router needs a second interface, which the managed
                // policy does not cover: it gets an exact approval of its
                // own, shown to the administrator with the rest.
                let site_approval = (!self.site_networks.is_empty()
                    && !self.forward_networks.is_empty())
                .then(|| {
                    crate::galactic_masque::SiteInterface::new(
                        &interface_name,
                        &self.forward_networks,
                        &self.site_networks,
                    )
                    .approval()
                });
                // The site router is optional, so an approval the helper
                // would refuse is left out instead of failing the join: the
                // attachment comes up and reports the site router's error.
                // The helper refuses networks that overlap, and a second
                // attachment asking for the addresses the first one holds.
                let site_approval = match site_approval {
                    Some(approval) => {
                        let mut approvals = match crate::networking::helper_socket() {
                            Ok(socket) => connect_ip_adapter::helper::inspect(&socket)
                                .await
                                .map(|helper| helper.approvals)
                                .unwrap_or_default(),
                            Err(_) => Vec::new(),
                        };
                        approvals.retain(|held| held.interface_name != approval.interface_name);
                        approvals.push(approval.clone());
                        let merged = connect_ip_adapter::helper::Config {
                            allowed_uid: unsafe { libc::geteuid() },
                            approvals,
                            managed_policy: Some(
                                connect_ip_adapter::helper::ManagedPolicy::managed_vpc_default(),
                            ),
                        };
                        match merged.validate() {
                            Ok(()) => Some(approval),
                            Err(error) => {
                                tracing::warn!(
                                    %error,
                                    network,
                                    "site routing cannot be approved for this network and is left out of its setup"
                                );
                                None
                            }
                        }
                    }
                    None => None,
                };
                let config = connect_ip_adapter::helper::Config {
                    allowed_uid: unsafe { libc::geteuid() },
                    approvals: site_approval.iter().cloned().collect(),
                    managed_policy: Some(
                        connect_ip_adapter::helper::ManagedPolicy::managed_vpc_default(),
                    ),
                };
                config
                    .managed_policy
                    .as_ref()
                    .expect("managed policy")
                    .approve(&approval)
                    .map_err(|error| {
                        ApiError::bad_request(format!(
                            "VPC attachment is outside the safe managed networking policy: {error}"
                        ))
                    })?;
                config
                    .validate()
                    .map_err(|error| ApiError::bad_request(error.to_string()))?;
                return Ok(Some(serde_json::json!({
                    "network": network,
                    "managed_gateway": true,
                    "gateway_resource": status["gateway"],
                    "gateway_location": status["gateway_location"],
                    "binding": {
                        "assigned_address": assigned_address,
                        "peer_address": peer_address,
                        "interface_name": interface_name,
                        "mtu": plan.mtu,
                        "routes": routes,
                        "advertise_routes": []
                    },
                    "helper_socket": crate::networking::helper_socket()?,
                    "helper_config": config,
                    "managed_approval": approval,
                    "site_approval": site_approval
                })));
            }
            let endpoint_id = json_string(&status, "gatewayEndpointID")?;
            let assigned_address = json_string(&status, "assignedAddress")?;
            let peer_address = json_string(&status, "peerAddress")?;
            let routes = status["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|route| {
                    route.as_str().map(str::to_owned).ok_or_else(|| {
                        ApiError::bad_request("ConnectNetworkBinding returned an invalid route")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut digest = Sha256::new();
            digest.update(project.as_bytes());
            digest.update([0]);
            digest.update(network.as_bytes());
            let hash = digest.finalize();
            let interface_name = format!(
                "dc{:02x}{:02x}{:02x}{:02x}{:02x}",
                hash[0], hash[1], hash[2], hash[3], hash[4]
            );
            let binding = crate::local_ip::Binding {
                project: project.to_owned(),
                network: network.to_owned(),
                gateway: endpoint_id,
                addresses: vec![],
                relay_urls: status["relayURLs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(serde_json::Value::as_str)
                    .map(str::to_owned)
                    .collect(),
                assigned_address: assigned_address.clone(),
                routes: routes.clone(),
                interface_name: interface_name.clone(),
                mtu: 1280,
            };
            let local = binding.address()?;
            if local.prefix_len() != 128 || local.addr().is_ipv4() {
                return Err(ApiError::bad_request(
                    "ConnectNetworkBinding assignedAddress must be IPv6 /128",
                ));
            }
            let remote: connect_ip_adapter::IpNet = peer_address.parse().map_err(|_| {
                ApiError::bad_request("ConnectNetworkBinding peerAddress is invalid")
            })?;
            if remote.prefix_len() != 128 || remote.addr().is_ipv4() {
                return Err(ApiError::bad_request(
                    "ConnectNetworkBinding peerAddress must be IPv6 /128",
                ));
            }
            let parsed_routes = binding.parsed_routes()?;
            let approval = connect_ip_adapter::helper::Approval {
                interface_name: interface_name.clone(),
                assigned_address: local,
                peer_address: remote,
                mtu: 1280,
                routes: parsed_routes,
                advertise_routes: vec![],
            };
            let config = connect_ip_adapter::helper::Config {
                allowed_uid: unsafe { libc::geteuid() },
                approvals: vec![],
                managed_policy: Some(
                    connect_ip_adapter::helper::ManagedPolicy::managed_vpc_default(),
                ),
            };
            config.managed_policy.as_ref().expect("managed policy").approve(&approval)
                .map_err(|error| ApiError::bad_request(format!("VPC attachment is outside the safe managed networking policy: {error}. No interface or route was created; configure IPv6 ULA client addresses and routes /16 or narrower, then retry")))?;
            config
                .validate()
                .map_err(|error| ApiError::bad_request(error.to_string()))?;
            return Ok(Some(serde_json::json!({
                "network": network,
                "managed_gateway": true,
                "gateway_resource": status["gateway"],
                "gateway_location": status["gateway_location"],
                "binding": {
                    "peer": status["gatewayEndpointID"],
                    "assigned_address": assigned_address,
                    "peer_address": peer_address,
                    "interface_name": interface_name,
                    "mtu": 1280,
                    "routes": routes,
                    "advertise_routes": [],
                    "allow_inbound": [],
                    "allow_outbound": []
                },
                "helper_socket": crate::networking::helper_socket()?,
                "helper_config": config,
                "managed_approval": approval
            })));
        }
        #[cfg(not(unix))]
        {
            let _ = (project, network);
            Ok(None)
        }
    }

    async fn prepare_network(
        &self,
        project: &str,
        request: &crate::networking::PrepareRequest,
    ) -> Result<crate::peer_ip::Binding, ApiError> {
        if self.local_ip.is_some() {
            return Err(ApiError::bad_request(
                "This daemon uses operator-managed --local-ip-config; remove that override before using guided peer setup",
            ));
        }
        crate::networking::helper_socket()?;
        let runtime = self.project(project).await?;
        require_network_authorization(&runtime.authorized, &runtime.cancel)?;
        let peer = runtime
            .cloud
            .resolve_peer(&request.peer)
            .await
            .map_err(cloud_error)?;
        let binding = crate::networking::binding(
            project,
            &runtime.identity.public_key,
            &peer.public_key,
            request,
        )?;
        let mut snapshot = self.store.snapshot().await;
        snapshot
            .projects
            .entry(project.into())
            .or_default()
            .peer_networks
            .insert(request.network.clone(), binding.clone());
        let underlay = runtime.underlay.ok_or_else(|| {
            ApiError::bad_request(
                "No physical underlay is available; restore your network and run connect up",
            )
        })?;
        crate::networking::config(&snapshot, underlay)?;
        Ok(binding)
    }
    async fn resolve_peer_key(&self, project: &str, peer: &str) -> Result<String, ApiError> {
        Ok(self
            .project(project)
            .await?
            .cloud
            .resolve_peer(peer)
            .await
            .map_err(cloud_error)?
            .public_key)
    }
    async fn validate_credentials(&self, credentials_file: &str) -> Result<(), ApiError> {
        Credentials::load(credentials_file)
            .await
            .map(|_| ())
            .map_err(cloud_error)
    }

    async fn up(&self, project: &str, credentials_file: &str) -> Result<ConnectorState, ApiError> {
        self.start_project(project, credentials_file, None).await
    }

    async fn resume(
        &self,
        project: &str,
        credentials_file: &str,
        expected: &ConnectorState,
    ) -> Result<ConnectorState, ApiError> {
        self.start_project(project, credentials_file, Some(expected))
            .await
    }

    async fn down(&self, project: &str) -> Result<(), ApiError> {
        let Some(runtime) = self.projects.lock().await.remove(project) else {
            return Ok(());
        };
        Self::stop_runtime(runtime, true).await
    }

    async fn reconcile_service(
        &self,
        project: &str,
        service: &ServiceState,
    ) -> Result<ServiceOutcome, ApiError> {
        if service.public && service.protocol == Protocol::Udp {
            return Err(ApiError::new(
                axum::http::StatusCode::NOT_IMPLEMENTED,
                "public UDP services are not supported by the control plane",
            ));
        }
        let runtime = self.project(project).await?;
        let cloud_service = runtime
            .cloud
            .reconcile_service(&ServiceIntent {
                name: service.id.clone(),
                endpoint: service.endpoint.clone(),
                public: service.public,
                hostname: service.hostname.clone(),
                protocol: protocol_name(service.protocol).to_owned(),
            })
            .await
            .map_err(cloud_error)?;
        runtime
            .services
            .lock()
            .await
            .insert(service.id.clone(), service.clone());
        if let Err(error) = Self::refresh_policy(&runtime).await {
            let _ = runtime.transport.replace_policy(Policy::default()).await;
            self.fail_closed(project, &runtime, "service_authorization", &error.message)
                .await;
            return Err(error);
        }
        Ok(ServiceOutcome {
            hostnames: cloud_service.hostnames,
            ready: cloud_service.ready,
        })
    }

    async fn pause_service(&self, project: &str, service: &ServiceState) -> Result<(), ApiError> {
        let runtime = self.project(project).await?;
        runtime.services.lock().await.remove(&service.id);
        Self::refresh_policy(&runtime).await?;
        runtime
            .cloud
            .delete_service(&service.id)
            .await
            .map_err(cloud_error)
    }

    async fn delete_service(&self, project: &str, service: &ServiceState) -> Result<(), ApiError> {
        self.pause_service(project, service).await
    }

    async fn reconcile_dial(&self, project: &str, dial: &DialState) -> Result<u16, ApiError> {
        let runtime = self.project(project).await?;
        let peer = runtime
            .cloud
            .resolve_peer(&dial.connector)
            .await
            .map_err(cloud_error)?;
        let peer = endpoint_addr(&peer)?;
        let cancel = runtime.cancel.child_token();
        let destination = match dial.protocol {
            Protocol::Tcp => DestinationId::tcp(dial.port),
            Protocol::Udp => DestinationId::udp(dial.port),
        };
        let (local_port, task) = match dial.protocol {
            Protocol::Tcp => {
                start_tcp_dial(
                    runtime.transport.clone(),
                    peer,
                    destination,
                    dial.bind,
                    cancel.clone(),
                )
                .await?
            }
            Protocol::Udp => {
                start_udp_dial(
                    runtime.transport.clone(),
                    peer,
                    destination,
                    dial.bind,
                    cancel.clone(),
                )
                .await?
            }
        };
        let mut dials = runtime.dials.lock().await;
        if dials.contains_key(&local_port) {
            cancel.cancel();
            task.abort();
            return Err(ApiError::new(
                axum::http::StatusCode::CONFLICT,
                "local dial port is already active",
            ));
        }
        dials.insert(local_port, DialRuntime { cancel, task });
        Ok(local_port)
    }

    async fn delete_dial(&self, project: &str, port: u16) -> Result<(), ApiError> {
        // Saved intent can exist even when binding failed or the project is down.
        // The API verifies ownership and existence before removing that intent.
        let Some(runtime) = self.projects.lock().await.get(project).cloned() else {
            return Ok(());
        };
        let Some(dial) = runtime.dials.lock().await.remove(&port) else {
            return Ok(());
        };
        dial.cancel.cancel();
        let _ = dial.task.await;
        Ok(())
    }

    async fn ping(&self, project: &str, address: &str) -> Result<PingResult, ApiError> {
        let runtime = self.project(project).await?;
        let peer = runtime
            .cloud
            .resolve_peer(address)
            .await
            .map_err(cloud_error)?;
        let latency = runtime
            .transport
            .ping(endpoint_addr(&peer)?)
            .await
            .map_err(transport_error)?;
        Ok(PingResult {
            address: peer.public_key,
            latency_ms: latency.as_millis().try_into().unwrap_or(u64::MAX),
        })
    }

    async fn diagnostics(&self, project: &str) -> serde_json::Value {
        let runtime = self.projects.lock().await.get(project).cloned();
        let Some(runtime) = runtime else {
            return serde_json::Value::Null;
        };
        let stats = runtime.transport.stats();
        let snapshot = self.store.snapshot().await;
        let mut peers = Vec::new();
        if let Some(project) = snapshot.projects.get(project) {
            for dial in project.dials.values() {
                if let Ok(id) = dial.connector.parse::<EndpointId>()
                    && let Some(observed) = runtime.transport.peer_diagnostics(id)
                {
                    peers.push(serde_json::json!({"connector":dial.connector,"path":format!("{:?}",observed.path).to_lowercase(),"remote":observed.detail,"rtt_ms":observed.latency.map(|duration| duration.as_secs_f64()*1000.0)}));
                }
            }
        }
        serde_json::json!({"active_tcp":stats.active_tcp,"active_udp":stats.active_udp,"bytes_sent":stats.bytes_sent,"bytes_received":stats.bytes_received,"errors":stats.errors,"revoked":stats.revoked,"datagrams_dropped":stats.datagrams_dropped,"peers":peers})
    }

    async fn shutdown(&self) {
        let projects = std::mem::take(&mut *self.projects.lock().await);
        for (_, runtime) in projects {
            let _ = Self::stop_runtime(runtime, false).await;
        }
    }

    async fn join_network(
        &self,
        project: &str,
        network: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let runtime = self.project(project).await?;
        // Prefer the project-scoped Connect API. The resource controller owns
        // gateway selection and address assignment; the daemon only applies
        // the returned, approved configuration to the local CONNECT-IP stack.
        if let Some(status) = runtime
            .cloud
            .join_gateway_network(network, &cloud_details(&runtime.transport))
            .await
            .map_err(cloud_error)?
        {
            if status["contractVersion"] == "managed-network-v1" {
                let binding_name = json_string(&status, "bindingName")?;
                let mut digest = Sha256::new();
                digest.update(project.as_bytes());
                digest.update([0]);
                digest.update(network.as_bytes());
                let hash = digest.finalize();
                let interface_name = format!(
                    "dc{:02x}{:02x}{:02x}{:02x}{:02x}",
                    hash[0], hash[1], hash[2], hash[3], hash[4]
                );
                let mut networks = runtime.networks.lock().await;
                require_network_authorization(&runtime.authorized, &runtime.cancel)?;
                if let Some(existing) = networks
                    .get(network)
                    .filter(|attachment| !attachment.is_finished())
                {
                    let mut result = existing.status().await;
                    result["gateway_resource"] = status["gateway"].clone();
                    result["gateway_location"] = status["gateway_location"].clone();
                    result["desired_attached"] = serde_json::json!(true);
                    return Ok(result);
                }
                if let Some(previous) = networks.remove(network) {
                    previous.stop().await;
                }
                // The binding was just re-read and is Ready. A control plane
                // that authorizes the Connector key publishes the connection
                // details in its status; an older one has the daemon ask the
                // credential broker.
                let source = crate::galactic_masque::binding_status::connection_source(&status);
                let (descriptor, session) = match source {
                    ConnectionSource::BindingStatus => {
                        // Sign with the Connector key the endpoint already
                        // holds: its public half is the Connector's
                        // spec.publicKey. Every attempt signs a fresh token.
                        let descriptor = published_managed_descriptor(
                            &binding_name,
                            &status,
                            runtime.transport.endpoint().secret_key().clone(),
                        )?;
                        let session = runtime
                            .managed_pool
                            .connect_preferred(&descriptor, runtime.cancel.child_token())
                            .await
                            .map_err(|failure| managed_key_connect_error(&binding_name, failure))?;
                        (descriptor, session)
                    }
                    ConnectionSource::CredentialBroker => {
                        let mut descriptor =
                            mint_managed_descriptor(&runtime.cloud, &binding_name).await?;
                        let mut session = runtime
                            .managed_pool
                            .connect_preferred(&descriptor, runtime.cancel.child_token())
                            .await;
                        if matches!(
                            session,
                            Err(crate::galactic_masque::AttemptFailure::HttpStatus(401))
                        ) {
                            descriptor =
                                mint_managed_descriptor(&runtime.cloud, &binding_name).await?;
                            session = runtime
                                .managed_pool
                                .connect_preferred(&descriptor, runtime.cancel.child_token())
                                .await;
                        }
                        (descriptor, session.map_err(managed_connect_error)?)
                    }
                };
                tracing::info!(project, network, binding = %binding_name, source = ?source, transport = session.transport(), stage = "managed_gateway_connected", "managed gateway session opened");
                #[cfg(unix)]
                let helper_socket = Some(crate::networking::helper_socket()?);
                #[cfg(not(unix))]
                let helper_socket: Option<PathBuf> = None;
                let renewal_runtime = Arc::downgrade(&runtime);
                let renewal_binding = binding_name.clone();
                let renewal_authority = descriptor.transport.authority.clone();
                let renewal_selector = descriptor.transport.vpc_selector.clone();
                let original_plan = session.observed().clone();
                // This Connector forwards to a network behind it only when
                // the project advertises it and this machine's operator
                // permits it. With nothing permitted there is no forwarder.
                let forwarded = if self.forward_networks.is_empty() {
                    None
                } else {
                    let forwarded = crate::lan_router::Networks::default();
                    match runtime.cloud.advertised_networks().await {
                        Ok(advertised) => {
                            let (networks, refused) = crate::lan_router::Networks::select(
                                advertised.iter().map(String::as_str),
                                &self.forward_networks,
                            );
                            forwarded.set(networks);
                            tracing::info!(project, network, networks = ?forwarded.list(), ?refused, "forwarding to advertised networks");
                        }
                        // Nothing is forwarded until a later read succeeds.
                        Err(error) => {
                            tracing::warn!(project, network, %error, "could not read advertised networks; forwarding none");
                        }
                    }
                    tokio::spawn(follow_advertised_networks(
                        Arc::downgrade(&runtime),
                        forwarded.downgrade(),
                        self.forward_networks.clone(),
                    ));
                    Some(forwarded)
                };
                // Hosts of this site reach another site only when the
                // operator permits both ends: the networks here that may
                // send, and the networks elsewhere they may send to. Which
                // of those exist follows the project's advertisements.
                let site = if self.site_networks.is_empty() || self.forward_networks.is_empty() {
                    None
                } else {
                    let remotes = crate::site_router::Remotes::default();
                    let vpc = Arc::new(original_plan.advertised.clone());
                    match runtime.cloud.advertised_routes().await {
                        Ok(advertised) => {
                            let (taken, refused) = crate::site_router::Remotes::select(
                                advertised.iter().map(|(connector, network, range)| {
                                    (connector.as_str(), network.as_str(), range.as_str())
                                }),
                                &self.site_networks,
                                &self.forward_networks,
                                &vpc,
                            );
                            remotes.set(taken);
                            tracing::info!(project, network, networks = ?remotes.list(), ?refused, "routing to other sites");
                        }
                        // Nothing is routed until a later read succeeds.
                        Err(error) => {
                            tracing::warn!(project, network, %error, "could not read other sites' routes; routing to none");
                        }
                    }
                    tokio::spawn(follow_advertised_routes(
                        Arc::downgrade(&runtime),
                        remotes.downgrade(),
                        self.site_networks.clone(),
                        self.forward_networks.clone(),
                        vpc,
                    ));
                    Some(crate::galactic_masque::Site {
                        local: self.forward_networks.to_vec(),
                        permitted: self.site_networks.to_vec(),
                        remotes,
                    })
                };
                let attachment = crate::local_ip::NetworkAttachment::Galactic(
                    crate::galactic_masque::activate(
                        project,
                        network,
                        &binding_name,
                        &interface_name,
                        &descriptor,
                        session,
                        runtime.cancel.child_token(),
                        helper_socket.as_deref(),
                        runtime.managed_rejoin.clone(),
                        forwarded,
                        site,
                        // Replaces a broker credential before it expires. A
                        // Connector key session is never renewed, so this is
                        // not called for one.
                        move || {
                            let runtime = renewal_runtime.upgrade();
                            let binding = renewal_binding.clone();
                            let authority = renewal_authority.clone();
                            let selector = renewal_selector.clone();
                            let plan = original_plan.clone();
                            async move {
                                let runtime =
                                    runtime.ok_or_else(|| ApiError::internal("project stopped"))?;
                                require_network_authorization(
                                    &runtime.authorized,
                                    &runtime.cancel,
                                )?;
                                let descriptor =
                                    mint_managed_descriptor(&runtime.cloud, &binding).await?;
                                if descriptor.binding != binding
                                    || descriptor.transport.authority != authority
                                    || descriptor.transport.vpc_selector != selector
                                    || descriptor
                                        .verify_provider_plan(plan.assigned, &plan.advertised)
                                        .is_err()
                                {
                                    return Err(managed_connect_error(
                                        crate::galactic_masque::AttemptFailure::PlanMismatch,
                                    ));
                                }
                                let attempt = runtime.cancel.child_token();
                                let guard = attempt.clone().drop_guard();
                                let session = runtime
                                    .managed_pool
                                    .connect_preferred(&descriptor, attempt)
                                    .await
                                    .map_err(managed_connect_error)?;
                                require_network_authorization(
                                    &runtime.authorized,
                                    &runtime.cancel,
                                )?;
                                guard.disarm();
                                Ok((descriptor, session))
                            }
                        },
                    )
                    .await?,
                );
                if let Err(error) =
                    require_network_authorization(&runtime.authorized, &runtime.cancel)
                {
                    attachment.stop().await;
                    return Err(error);
                }
                let mut result = attachment.status().await;
                result["gateway_resource"] = status["gateway"].clone();
                result["gateway_location"] = status["gateway_location"].clone();
                result["desired_attached"] = serde_json::json!(true);
                networks.insert(network.to_owned(), attachment);
                return Ok(result);
            }
            let endpoint_id = json_string(&status, "gatewayEndpointID")?;
            let assigned_address = json_string(&status, "assignedAddress")?;
            let peer_address = json_string(&status, "peerAddress")?;
            let routes = status["routes"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|route| {
                    route.as_str().map(str::to_owned).ok_or_else(|| {
                        ApiError::bad_request("ConnectNetworkBinding returned an invalid route")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let relay_urls = status["relayURLs"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|relay| {
                    relay.as_str().map(str::to_owned).ok_or_else(|| {
                        ApiError::bad_request("ConnectNetworkBinding returned an invalid relay URL")
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            let mut digest = Sha256::new();
            digest.update(project.as_bytes());
            digest.update([0]);
            digest.update(network.as_bytes());
            let hash = digest.finalize();
            let interface_name = format!(
                "dc{:02x}{:02x}{:02x}{:02x}{:02x}",
                hash[0], hash[1], hash[2], hash[3], hash[4]
            );
            let binding = crate::local_ip::Binding {
                project: project.to_owned(),
                network: network.to_owned(),
                gateway: endpoint_id.clone(),
                addresses: vec![],
                relay_urls,
                assigned_address,
                routes: routes.clone(),
                interface_name,
                mtu: 1280,
            };
            let assigned = binding.address()?;
            let peer: connect_ip_adapter::IpNet = peer_address.parse().map_err(|_| {
                ApiError::bad_request("ConnectNetworkBinding peerAddress is invalid")
            })?;
            if assigned.addr().is_ipv4()
                || assigned.prefix_len() != 128
                || peer.addr().is_ipv4()
                || peer.prefix_len() != 128
            {
                return Err(ApiError::bad_request(
                    "ConnectNetworkBinding must assign IPv6 /128 host addresses",
                ));
            }
            #[cfg(unix)]
            let helper_validation: Result<Option<PathBuf>, ApiError> = async {
                let parsed_routes = binding.parsed_routes()?;
                let helper_socket = crate::networking::helper_socket()?;
                let expected = connect_ip_adapter::helper::Approval {
                    interface_name: binding.interface_name.clone(),
                    assigned_address: assigned,
                    peer_address: peer,
                    mtu: binding.mtu,
                    routes: parsed_routes.clone(),
                    advertise_routes: vec![],
                };
                let helper = connect_ip_adapter::helper::inspect(&helper_socket)
                    .await
                    .map_err(|error| {
                        ApiError::new(
                            axum::http::StatusCode::CONFLICT,
                            format!("Administrator approval is required for this VPC attachment: {error}"),
                        )
                        .with_code("network_setup_required")
                    })?;
                if !helper_approves_managed_attachment(&helper, &expected) {
                    return Err(ApiError::new(
                        axum::http::StatusCode::CONFLICT,
                        "Administrator approval is required for the exact VPC address and routes; no interface was created",
                    )
                    .with_code("network_setup_required"));
                }
                Ok(Some(helper_socket))
            }
            .await;
            #[cfg(not(unix))]
            let helper_validation: Result<Option<PathBuf>, ApiError> = Ok(None);
            let mut networks = runtime.networks.lock().await;
            require_network_authorization(&runtime.authorized, &runtime.cancel)?;
            let helper_socket = match helper_validation {
                Ok(socket) => socket,
                Err(error) => {
                    // Approval is continuously authoritative. If it is removed
                    // or the controller proposes new routes, close any old
                    // attachment before reporting that interactive approval is
                    // required.
                    if let Some(previous) = networks.remove(network) {
                        previous.stop().await;
                    }
                    return Err(error);
                }
            };
            if let Some(existing) = networks
                .get(network)
                .filter(|attachment| !attachment.is_finished())
            {
                let mut result = existing.status().await;
                result["gateway_resource"] = status["gateway"].clone();
                result["gateway_location"] = status["gateway_location"].clone();
                result["managed_gateway"] = serde_json::json!(true);
                result["persistent"] = serde_json::json!(true);
                result["ephemeral"] = serde_json::json!(false);
                result["desired_attached"] = serde_json::json!(true);
                return Ok(result);
            }
            if let Some(previous) = networks.remove(network) {
                previous.stop().await;
            }
            let attachment = crate::local_ip::NetworkAttachment::Gateway(
                crate::local_ip::join(
                    binding,
                    Some(peer),
                    runtime.transport.endpoint(),
                    runtime.cancel.child_token(),
                    helper_socket.as_deref(),
                )
                .await?,
            );
            if let Err(error) = require_network_authorization(&runtime.authorized, &runtime.cancel)
            {
                attachment.stop().await;
                return Err(error);
            }
            let mut result = attachment.status().await;
            result["gateway"] = serde_json::json!(endpoint_id);
            result["gateway_resource"] = status["gateway"].clone();
            result["gateway_location"] = status["gateway_location"].clone();
            result["routes"] = serde_json::json!(routes);
            result["managed_gateway"] = serde_json::json!(true);
            result["persistent"] = serde_json::json!(true);
            result["ephemeral"] = serde_json::json!(false);
            result["desired_attached"] = serde_json::json!(true);
            networks.insert(network.to_owned(), attachment);
            return Ok(result);
        }
        let config = self.ip_config(&runtime).await?.ok_or_else(|| ApiError::new(axum::http::StatusCode::NOT_IMPLEMENTED, "No saved IP attachment. For a direct peer, run connect join NETWORK --peer CONNECTOR with explicit traffic permissions. VPC membership is not implemented.").with_code("network_not_configured"))?;
        let binding = config.approval(project, network)?;
        let mut networks = runtime.networks.lock().await;
        require_network_authorization(&runtime.authorized, &runtime.cancel)?;
        if let Some(existing) = networks.get(network)
            && !existing.is_finished()
        {
            return Ok(existing.status().await);
        }
        if let Some(previous) = networks.remove(network) {
            previous.stop().await;
        }
        let attachment = match binding {
            crate::local_ip::Approval::Gateway(binding) => {
                crate::local_ip::NetworkAttachment::Gateway(
                    crate::local_ip::join(
                        binding,
                        None,
                        runtime.transport.endpoint(),
                        runtime.cancel.child_token(),
                        config.network_helper.as_deref(),
                    )
                    .await?,
                )
            }
            crate::local_ip::Approval::Peer(binding) => crate::local_ip::NetworkAttachment::Peer(
                crate::peer_ip::join(
                    // Names never retarget an approval: the config pins a public key.
                    binding.clone(),
                    runtime.transport.clone(),
                    runtime.cancel.child_token(),
                    config.network_helper.as_deref(),
                    binding.discover.then(|| {
                        Arc::new(CloudPeerResolver {
                            cloud: runtime.cloud.clone(),
                            config: config.clone(),
                        }) as Arc<dyn crate::peer_ip::PeerResolver>
                    }),
                )
                .await?,
            ),
        };
        if let Err(error) = require_network_authorization(&runtime.authorized, &runtime.cancel) {
            attachment.stop().await;
            return Err(error);
        }
        let status = attachment.status().await;
        networks.insert(network.to_owned(), attachment);
        Ok(status)
    }

    async fn leave_network(
        &self,
        project: &str,
        network: &str,
    ) -> Result<serde_json::Value, ApiError> {
        let runtime = self.projects.lock().await.get(project).cloned();
        // Remove the local data path first. A control-plane deletion failure
        // must not leave traffic flowing after the user requested leave.
        if let Some(runtime) = &runtime
            && let Some(attachment) = runtime.networks.lock().await.remove(network)
        {
            attachment.stop().await;
        }
        let mut gateway_left = false;
        if let Some(runtime) = &runtime {
            gateway_left = runtime
                .cloud
                .leave_gateway_network(network)
                .await
                .map_err(cloud_error)?;
        }
        if let Some(config) = &self.local_ip
            && !gateway_left
        {
            config.approval(project, network)?;
        }
        Ok(serde_json::json!({
            "network":network,
            "left":true,
            "control_plane_binding_removed":gateway_left
        }))
    }

    async fn networks(&self, project: &str) -> serde_json::Value {
        let Some(runtime) = self.projects.lock().await.get(project).cloned() else {
            return serde_json::json!([]);
        };
        let mut values = Vec::new();
        for attachment in runtime.networks.lock().await.values() {
            values.push(attachment.status().await);
        }
        match runtime.cloud.managed_network_bindings().await {
            Ok(bindings) => {
                for binding in bindings {
                    let network = binding.get("network").and_then(serde_json::Value::as_str);
                    if let Some(active) = values.iter_mut().find(|value| {
                        value.get("network").and_then(serde_json::Value::as_str) == network
                    }) {
                        active["gateway_resource"] = binding["gateway_resource"].clone();
                        active["gateway_location"] = binding["gateway_location"].clone();
                    } else {
                        values.push(binding);
                    }
                }
            }
            Err(error) => {
                tracing::warn!(project, error = %error, "managed_connect_network_status_failed")
            }
        }
        serde_json::json!(values)
    }
}

// UDP connect selects a route/source without sending a packet. Bind transport
// before opening overlays so it cannot advertise or recurse through their IPs.
async fn default_underlay() -> Option<std::net::IpAddr> {
    for (bind, destination) in [("0.0.0.0:0", "192.0.2.1:9"), ("[::]:0", "[2001:db8::1]:9")] {
        if let Ok(socket) = UdpSocket::bind(bind).await
            && socket.connect(destination).await.is_ok()
            && let Ok(address) = socket.local_addr()
            && !address.ip().is_unspecified()
            && !address.ip().is_loopback()
        {
            tracing::info!(underlay=%address.ip(), stage="network_underlay", "physical_underlay_selected");
            return Some(address.ip());
        }
    }
    None
}

fn require_network_authorization(
    authorized: &AtomicBool,
    cancel: &CancellationToken,
) -> Result<(), ApiError> {
    if !authorized.load(Ordering::Acquire) || cancel.is_cancelled() {
        return Err(ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "Connector authorization changed while joining the network; inspect status and reconnect before retrying",
        ));
    }
    Ok(())
}

/// How often an attached Connector re-reads the networks it forwards to.
const ADVERTISED_NETWORKS_INTERVAL: std::time::Duration = std::time::Duration::from_secs(30);
/// Reads in a row that may fail before the Connector stops forwarding.
const ADVERTISED_NETWORKS_FAILURES: u32 = 4;

/// Keeps an attachment's forwarded networks in step with the project's
/// ConnectorAdvertisements until the attachment, or the project, is gone.
/// Access must not outlive the means to check it: a read the control plane
/// refuses clears the list at once, and any other failure does after
/// [`ADVERTISED_NETWORKS_FAILURES`] reads in a row.
async fn follow_advertised_networks(
    runtime: std::sync::Weak<ProjectRuntime>,
    forwarded: crate::lan_router::WeakNetworks,
    permitted: Arc<Vec<ipnet::Ipv4Net>>,
) {
    let mut failures = 0;
    loop {
        tokio::time::sleep(ADVERTISED_NETWORKS_INTERVAL).await;
        let (Some(runtime), Some(forwarded)) = (runtime.upgrade(), forwarded.upgrade()) else {
            return;
        };
        if runtime.cancel.is_cancelled() {
            return;
        }
        match runtime.cloud.advertised_networks().await {
            Ok(advertised) => {
                failures = 0;
                let (networks, refused) = crate::lan_router::Networks::select(
                    advertised.iter().map(String::as_str),
                    &permitted,
                );
                if forwarded.set(networks) {
                    tracing::info!(networks = ?forwarded.list(), ?refused, "advertised networks changed");
                }
            }
            Err(error) => {
                failures += 1;
                let refused = matches!(
                    error,
                    connect_lib::successor::Error::Authentication(_)
                        | connect_lib::successor::Error::Api(401 | 403)
                );
                if refused || failures >= ADVERTISED_NETWORKS_FAILURES {
                    if forwarded.set(Vec::new()) {
                        tracing::warn!(%error, failures, "could not re-read advertised networks; forwarding stopped");
                    }
                } else {
                    tracing::warn!(%error, failures, "could not re-read advertised networks; keeping the last list for now");
                }
            }
        }
    }
}

/// Keeps the sites an attachment routes to in step with the project's
/// advertisements, under the same failure rules as
/// [`follow_advertised_networks`].
async fn follow_advertised_routes(
    runtime: std::sync::Weak<ProjectRuntime>,
    remotes: crate::site_router::WeakRemotes,
    permitted: Arc<Vec<ipnet::Ipv4Net>>,
    local: Arc<Vec<ipnet::Ipv4Net>>,
    vpc: Arc<Vec<ipnet::Ipv6Net>>,
) {
    let mut failures = 0;
    loop {
        tokio::time::sleep(ADVERTISED_NETWORKS_INTERVAL).await;
        let (Some(runtime), Some(remotes)) = (runtime.upgrade(), remotes.upgrade()) else {
            return;
        };
        if runtime.cancel.is_cancelled() {
            return;
        }
        match runtime.cloud.advertised_routes().await {
            Ok(advertised) => {
                failures = 0;
                let (taken, refused) = crate::site_router::Remotes::select(
                    advertised.iter().map(|(connector, network, range)| {
                        (connector.as_str(), network.as_str(), range.as_str())
                    }),
                    &permitted,
                    &local,
                    &vpc,
                );
                if remotes.set(taken) {
                    tracing::info!(networks = ?remotes.list(), ?refused, "other sites' routes changed");
                }
            }
            Err(error) => {
                failures += 1;
                let refused = matches!(
                    error,
                    connect_lib::successor::Error::Authentication(_)
                        | connect_lib::successor::Error::Api(401 | 403)
                );
                if refused || failures >= ADVERTISED_NETWORKS_FAILURES {
                    if remotes.set(Vec::new()) {
                        tracing::warn!(%error, failures, "could not re-read other sites' routes; routing to them stopped");
                    }
                } else {
                    tracing::warn!(%error, failures, "could not re-read other sites' routes; keeping the last list for now");
                }
            }
        }
    }
}

async fn mint_managed_descriptor(
    cloud: &CloudConnector,
    binding: &str,
) -> Result<crate::galactic_masque::ConnectionDescriptor, ApiError> {
    let bytes = cloud
        .mint_network_credentials(binding)
        .await
        .map_err(managed_mint_error)?;
    crate::galactic_masque::ConnectionDescriptor::parse(&bytes, chrono::Utc::now()).map_err(
        |error| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                format!("Managed credential broker returned an invalid descriptor: {error}"),
            )
            .with_code("managed_descriptor_invalid")
        },
    )
}

#[cfg(any(unix, test))]
async fn setup_descriptor(
    binding: &str,
    status: &serde_json::Value,
    key: SecretKey,
    broker: impl std::future::Future<
        Output = Result<crate::galactic_masque::ConnectionDescriptor, ApiError>,
    >,
) -> Result<crate::galactic_masque::ConnectionDescriptor, ApiError> {
    match crate::galactic_masque::binding_status::connection_source(status) {
        ConnectionSource::BindingStatus => published_managed_descriptor(binding, status, key),
        ConnectionSource::CredentialBroker => broker.await,
    }
}

/// Build the dial plan from the connection details a Ready binding publishes
/// in its status, to be signed with the Connector's device key.
fn published_managed_descriptor(
    binding: &str,
    status: &serde_json::Value,
    connector_key: SecretKey,
) -> Result<crate::galactic_masque::ConnectionDescriptor, ApiError> {
    crate::galactic_masque::binding_status::descriptor_from_binding_status(
        binding,
        status,
        connector_key,
        chrono::Utc::now(),
    )
    .map_err(|error| {
        ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            format!("ConnectNetworkBinding {binding} {error}; no interface was created"),
        )
        .with_code("managed_binding_status_invalid")
    })
}

/// A gateway that answers 401 or 403 to a Connector key token has no
/// authorization record for this device and VPC, or has removed it. That is
/// an authorization answer, not a transport failure: HTTP/2 is not tried, and
/// the next join re-reads the binding and backs off.
fn managed_key_connect_error(
    binding: &str,
    failure: crate::galactic_masque::AttemptFailure,
) -> ApiError {
    use crate::galactic_masque::AttemptFailure;
    match failure {
        AttemptFailure::HttpStatus(status @ (401 | 403)) => ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            format!(
                "The managed gateway does not authorize this Connector's device key for the network (HTTP {status}). The daemon re-reads ConnectNetworkBinding {binding} and retries with backoff; inspect it with `datumctl get connectnetworkbindings {binding}`"
            ),
        )
        .with_code("managed_gateway_not_authorized"),
        other => managed_connect_error(other),
    }
}

fn managed_mint_error(error: connect_lib::successor::Error) -> ApiError {
    use connect_lib::successor::Error;
    let transient = match &error {
        Error::Api(status) | Error::Authentication(status) => transient_status(*status),
        Error::Http(error) => {
            error.is_connect() || error.is_timeout() || error.is_body() || error.is_request()
        }
        _ => false,
    };
    let error = cloud_error(error);
    if transient {
        error.with_code("managed_broker_unavailable")
    } else {
        error
    }
}

fn transient_status(status: u16) -> bool {
    matches!(status, 408 | 429 | 500 | 502 | 503 | 504)
}

fn managed_connect_error(failure: crate::galactic_masque::AttemptFailure) -> ApiError {
    use crate::galactic_masque::AttemptFailure;
    match failure {
        AttemptFailure::HttpStatus(401) => ApiError::new(
            axum::http::StatusCode::UNAUTHORIZED,
            "Galactic rejected the refreshed managed-network credential",
        )
        .with_code("managed_credential_rejected"),
        AttemptFailure::HttpStatus(403) => ApiError::new(
            axum::http::StatusCode::FORBIDDEN,
            "Galactic authorization was revoked or the VPC selector no longer matches",
        )
        .with_code("managed_authorization_revoked"),
        AttemptFailure::UnavailableWithDelay(_) => {
            managed_connect_error(AttemptFailure::HttpStatus(503))
        }
        AttemptFailure::HttpStatus(status) if transient_status(status) => ApiError::new(
            axum::http::StatusCode::SERVICE_UNAVAILABLE,
            "Galactic managed-network capacity is temporarily unavailable",
        )
        .with_code("managed_provider_unavailable"),
        AttemptFailure::TlsIdentity => ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "Galactic TLS identity verification failed; no interface was created",
        )
        .with_code("managed_tls_identity_failed"),
        AttemptFailure::PlanMismatch => ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "Galactic returned an invalid CONNECT-IP plan; no interface was created",
        )
        .with_code("managed_provider_plan_invalid"),
        AttemptFailure::HttpStatus(status) => ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            format!("Galactic rejected CONNECT-IP with HTTP {status}"),
        )
        .with_code("managed_provider_rejected"),
        AttemptFailure::Connectivity => ApiError::new(
            axum::http::StatusCode::BAD_GATEWAY,
            "Could not establish HTTP/3 CONNECT-IP to the managed provider",
        )
        .with_code("managed_provider_unreachable"),
    }
}

#[cfg(unix)]
fn helper_approves_managed_attachment(
    helper: &connect_ip_adapter::helper::Status,
    expected: &connect_ip_adapter::helper::Approval,
) -> bool {
    helper.approvals.contains(expected)
        || helper
            .managed_policy
            .as_ref()
            .is_some_and(|policy| policy.approve(expected).is_ok())
}

#[cfg(test)]
mod network_authorization_tests {
    use super::*;

    #[test]
    fn missing_network_has_a_stable_not_found_error() {
        let error = cloud_error(connect_lib::successor::Error::NotFound(
            "Network \"missing-vpc\" was not found in this project.".into(),
        ));
        assert_eq!(error.status, axum::http::StatusCode::NOT_FOUND);
        assert_eq!(error.code.as_deref(), Some("network_not_found"));
    }

    #[test]
    fn managed_gateway_attachment_is_not_required_in_local_peer_approvals() {
        let config = crate::local_ip::LocalIpConfig {
            network_helper: None,
            underlay_address: "192.0.2.10".parse().unwrap(),
            underlay_port: 0,
            bindings: vec![],
            peer_bindings: vec![],
        };
        assert!(
            RealControl::discovered_peer_binding(&config, "datum-cloud", "connect-subnet-lab-vpc")
                .is_none()
        );
    }

    #[test]
    fn authorization_recheck_rejects_revocation_and_shutdown_without_preventing_recovery() {
        let authorized = AtomicBool::new(true);
        let cancel = CancellationToken::new();
        require_network_authorization(&authorized, &cancel).unwrap();
        authorized.store(false, Ordering::Release);
        assert!(require_network_authorization(&authorized, &cancel).is_err());
        assert!(
            !cancel.is_cancelled(),
            "membership loss must allow existing runtime reauthorization"
        );
        authorized.store(true, Ordering::Release);
        require_network_authorization(&authorized, &cancel).unwrap();
        cancel.cancel();
        assert!(require_network_authorization(&authorized, &cancel).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn managed_policy_approves_managed_vpc_attachment_without_exact_approval() {
        let helper = connect_ip_adapter::helper::Status {
            version: 2,
            approvals: vec![],
            managed_policy: Some(connect_ip_adapter::helper::ManagedPolicy::managed_vpc_default()),
        };
        let approval = connect_ip_adapter::helper::Approval {
            interface_name: "dc12345678ab".into(),
            assigned_address: "fd60::1/128".parse().unwrap(),
            peer_address: "fd8f::1/128".parse().unwrap(),
            mtu: 1280,
            routes: vec!["fd20:0:27::1:0:0/128".parse().unwrap()],
            advertise_routes: vec![],
        };

        assert!(helper_approves_managed_attachment(&helper, &approval));
    }

    #[cfg(unix)]
    #[test]
    fn managed_policy_does_not_approve_out_of_policy_routes() {
        let helper = connect_ip_adapter::helper::Status {
            version: 2,
            approvals: vec![],
            managed_policy: Some(connect_ip_adapter::helper::ManagedPolicy::managed_vpc_default()),
        };
        let approval = connect_ip_adapter::helper::Approval {
            interface_name: "dc12345678ab".into(),
            assigned_address: "fd60::1/128".parse().unwrap(),
            peer_address: "fd8f::1/128".parse().unwrap(),
            mtu: 1280,
            routes: vec!["::/0".parse().unwrap()],
            advertise_routes: vec![],
        };

        assert!(!helper_approves_managed_attachment(&helper, &approval));
    }
}

async fn start_tcp_dial(
    transport: Transport,
    peer: EndpointAddr,
    destination: DestinationId,
    port: u16,
    cancel: CancellationToken,
) -> Result<(u16, JoinHandle<()>), ApiError> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, port)).await?;
    let local_port = listener.local_addr()?.port();
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        loop {
            let accepted = tokio::select! {
                _ = task_cancel.cancelled() => break,
                accepted = listener.accept() => accepted,
            };
            let Ok((mut local, _)) = accepted else { break };
            let transport = transport.clone();
            let peer = peer.clone();
            let destination = destination.clone();
            let stream_cancel = task_cancel.child_token();
            tokio::spawn(async move {
                let peer_id = peer.id;
                match transport
                    .connect_tcp(peer, destination, stream_cancel)
                    .await
                {
                    Ok(mut remote) => match copy_bidirectional(&mut local, &mut remote).await {
                        Ok((sent, received)) => {
                            tracing::debug!(peer = %peer_id, sent, received, "tcp_dial_complete")
                        }
                        Err(error) => {
                            tracing::warn!(peer = %peer_id, stage = "tcp_forward", %error, "tcp_dial_failed")
                        }
                    },
                    Err(error) => {
                        tracing::warn!(peer = %peer_id, stage = "tcp_connect", %error, "tcp_dial_failed")
                    }
                }
            });
        }
    });
    Ok((local_port, task))
}

async fn start_udp_dial(
    transport: Transport,
    peer: EndpointAddr,
    destination: DestinationId,
    port: u16,
    cancel: CancellationToken,
) -> Result<(u16, JoinHandle<()>), ApiError> {
    let socket = Arc::new(UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await?);
    let local_port = socket.local_addr()?.port();
    let first_tunnel = transport
        .connect_udp(peer.clone(), destination.clone(), cancel.child_token())
        .await
        .map_err(transport_error)?;
    let task_cancel = cancel.clone();
    let task = tokio::spawn(async move {
        let mut buffer = vec![0_u8; 65_535];
        let mut first_tunnel = Some(first_tunnel);
        let mut clients = HashMap::<std::net::SocketAddr, mpsc::Sender<bytes::Bytes>>::new();
        let mut workers = JoinSet::new();
        loop {
            tokio::select! {
                _ = task_cancel.cancelled() => break,
                _ = workers.join_next(), if !workers.is_empty() => {},
                received = socket.recv_from(&mut buffer) => match received {
                    Ok((length, source)) => {
                        clients.retain(|_, sender| !sender.is_closed());
                        if !clients.contains_key(&source) {
                            if clients.len() >= 128 {
                                tracing::warn!(stage="udp_admission", "UDP local association limit reached");
                                continue;
                            }
                            let (sender, receiver) = mpsc::channel(32);
                            clients.insert(source, sender);
                            let preconnected = first_tunnel.take();
                            let transport = transport.clone();
                            let peer = peer.clone();
                            let destination = destination.clone();
                            let socket = socket.clone();
                            let association_cancel = task_cancel.child_token();
                            workers.spawn(async move {
                                let tunnel = match preconnected {
                                    Some(tunnel) => Ok(tunnel),
                                    None => transport.connect_udp(peer.clone(), destination, association_cancel.clone()).await,
                                };
                                match tunnel {
                                    Ok(tunnel) => udp_association(socket, source, tunnel, receiver, association_cancel).await,
                                    Err(error) => tracing::warn!(peer=%peer.id, client=%source, stage="udp_connect", %error, "udp_dial_failed"),
                                }
                            });
                        }
                        if let Some(sender) = clients.get(&source)
                            && sender.try_send(bytes::Bytes::copy_from_slice(&buffer[..length])).is_err() {
                            tracing::debug!(client=%source, "udp_packet_dropped_backpressure");
                        }
                    }
                    Err(_) => break,
                },
            }
        }
        workers.abort_all();
        while workers.join_next().await.is_some() {}
    });
    Ok((local_port, task))
}

async fn udp_association(
    socket: Arc<UdpSocket>,
    source: std::net::SocketAddr,
    tunnel: connect_transport::UdpTunnel,
    mut outbound: mpsc::Receiver<bytes::Bytes>,
    cancel: CancellationToken,
) {
    let idle = tokio::time::sleep(Duration::from_secs(60));
    tokio::pin!(idle);
    loop {
        tokio::select! {
            _ = cancel.cancelled() => break,
            _ = &mut idle => break,
            payload = outbound.recv() => match payload {
                Some(payload) => {
                    match tunnel.send(payload).await {
                        Ok(()) => {},
                        Err(connect_transport::Error::DatagramTooLarge) => {
                            tracing::debug!(client=%source, stage="udp_send", "udp_packet_dropped_oversize");
                            continue;
                        }
                        Err(_) => break,
                    }
                    idle.as_mut().reset(tokio::time::Instant::now() + Duration::from_secs(60));
                }
                None => break,
            },
            payload = tunnel.recv() => match payload {
                Some(payload) => { if socket.send_to(&payload, source).await.is_err() { break; } }
                None => break,
            },
        }
    }
}

async fn resolve_service_peers(
    cloud: &CloudConnector,
    service: &ServiceState,
) -> Result<HashSet<EndpointId>, ApiError> {
    let mut peers = if service.public {
        cloud.public_peers().await.map_err(cloud_error)?
    } else if service.allow.is_empty() {
        cloud.private_peers().await.map_err(cloud_error)?
    } else {
        Vec::new()
    };
    for allowed in &service.allow {
        peers.push(cloud.resolve_peer(allowed).await.map_err(cloud_error)?);
    }
    peers
        .into_iter()
        .map(|peer| {
            peer.public_key
                .parse()
                .map_err(|_| ApiError::internal("control plane returned an invalid peer key"))
        })
        .collect()
}

async fn resolve_target(service: &ServiceState) -> Result<Target, ApiError> {
    let mut resolved = tokio::net::lookup_host(&service.endpoint)
        .await
        .map_err(|error| ApiError::bad_request(format!("resolving service endpoint: {error}")))?;
    let address = resolved
        .next()
        .ok_or_else(|| ApiError::bad_request("service endpoint did not resolve"))?;
    Ok(match service.protocol {
        Protocol::Tcp => Target::Tcp(address),
        Protocol::Udp => Target::Udp(address),
    })
}

fn endpoint_port(endpoint: &str) -> Result<u16, ApiError> {
    endpoint
        .rsplit_once(':')
        .and_then(|(_, port)| port.parse().ok())
        .ok_or_else(|| ApiError::bad_request("endpoint port is invalid"))
}

fn json_string(value: &serde_json::Value, key: &str) -> Result<String, ApiError> {
    value
        .get(key)
        .and_then(serde_json::Value::as_str)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| {
            ApiError::new(
                axum::http::StatusCode::BAD_GATEWAY,
                format!("ConnectNetworkBinding status is missing {key}"),
            )
            .with_code("connect_binding_incomplete")
        })
}

fn endpoint_addr(peer: &PeerIdentity) -> Result<EndpointAddr, ApiError> {
    let id = peer
        .public_key
        .parse()
        .map_err(|_| ApiError::internal("control plane returned an invalid peer key"))?;
    let mut address = EndpointAddr::new(id);
    for direct in &peer.addresses {
        address = address.with_ip_addr(*direct);
    }
    if !peer.relay_url.is_empty() {
        let relay = peer
            .relay_url
            .parse()
            .map_err(|_| ApiError::internal("control plane returned an invalid relay URL"))?;
        address = address.with_relay_url(relay);
    }
    Ok(address)
}

fn cloud_details(transport: &Transport) -> CloudConnectionDetails {
    let details = transport.connection_details();
    CloudConnectionDetails {
        relay_url: details.relay_urls.first().cloned().unwrap_or_default(),
        addresses: details.direct_addresses,
    }
}

async fn load_project_key(repo: &Path, project: &str) -> Result<SecretKey, ApiError> {
    let path = repo
        .join("daemon")
        .join("projects")
        .join(project)
        .join("connector.key");
    if tokio::fs::try_exists(&path).await? {
        connect_lib::secure_fs::set_private_file_permissions(&path).await?;
    }
    match tokio::fs::read(&path).await {
        Ok(bytes) => {
            let bytes: [u8; 32] = bytes
                .try_into()
                .map_err(|_| ApiError::internal("project connector key has an invalid length"))?;
            Ok(SecretKey::from_bytes(&bytes))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let key = SecretKey::generate();
            atomic_write_private(&path, &key.to_bytes()).await?;
            Ok(key)
        }
        Err(error) => Err(error.into()),
    }
}

fn connector_state(identity: PeerIdentity) -> ConnectorState {
    ConnectorState {
        name: identity.name,
        uid: identity.uid,
        public_key: identity.public_key,
    }
}

fn protocol_name(protocol: Protocol) -> &'static str {
    match protocol {
        Protocol::Tcp => "tcp",
        Protocol::Udp => "udp",
    }
}

fn cloud_error(error: connect_lib::successor::Error) -> ApiError {
    use connect_lib::successor::Error;
    let status = match error {
        Error::Invalid(_) => axum::http::StatusCode::BAD_REQUEST,
        Error::Unsupported(_) => axum::http::StatusCode::NOT_IMPLEMENTED,
        Error::NotFound(_) => axum::http::StatusCode::NOT_FOUND,
        Error::Ownership(_) => axum::http::StatusCode::CONFLICT,
        Error::QuotaExceeded(_) => axum::http::StatusCode::FORBIDDEN,
        _ => axum::http::StatusCode::BAD_GATEWAY,
    };
    let message = error.to_string();
    let api_error = ApiError::new(status, message);
    if matches!(error, Error::QuotaExceeded(_)) {
        return api_error.with_code("quota_exceeded");
    }
    if matches!(error, Error::NotFound(_)) {
        api_error.with_code("network_not_found")
    } else {
        api_error
    }
}

fn transport_error(error: connect_transport::Error) -> ApiError {
    ApiError::new(
        axum::http::StatusCode::BAD_GATEWAY,
        format!("transport failure: {error}"),
    )
}

#[cfg(test)]
mod network_backoff_tests {
    use super::*;

    #[tokio::test(start_paused = true)]
    async fn attachment_exit_wakes_refresh_before_tick_and_coalesces_repeats() {
        let start = tokio::time::Instant::now();
        let mut next = start;
        let wake = tokio::sync::Notify::new();
        let mut interval = tokio::time::interval(Duration::from_secs(30));
        interval.tick().await;
        wake.notify_one();
        wait_for_refresh(&mut interval, &wake, &mut next).await;
        assert!(start.elapsed() < Duration::from_millis(10));
        wake.notify_one();
        wake.notify_one();
        wait_for_refresh(&mut interval, &wake, &mut next).await;
        assert_eq!(start.elapsed().as_secs(), 5);
        wait_for_refresh(&mut interval, &wake, &mut next).await;
        assert_eq!(start.elapsed().as_secs(), 30);
    }

    #[test]
    fn gateway_denial_of_a_key_token_is_an_authorization_answer() {
        use crate::galactic_masque::AttemptFailure;
        for status in [401, 403] {
            let error = managed_key_connect_error("laptop-vpc", AttemptFailure::HttpStatus(status));
            assert_eq!(error.status, axum::http::StatusCode::FORBIDDEN);
            assert_eq!(
                error.code.as_deref(),
                Some("managed_gateway_not_authorized")
            );
            assert!(error.message.contains("laptop-vpc"));
            // Neither answer asks for HTTP/2: only an HTTP/3 connectivity
            // failure does.
            assert_ne!(
                crate::galactic_masque::recovery_for("h3", AttemptFailure::HttpStatus(status)),
                crate::galactic_masque::Recovery::TryHttp2
            );
        }
        // Everything else keeps its existing classification.
        assert_eq!(
            managed_key_connect_error("laptop-vpc", AttemptFailure::Connectivity)
                .code
                .as_deref(),
            Some("managed_provider_unreachable")
        );
        assert_eq!(
            managed_key_connect_error("laptop-vpc", AttemptFailure::HttpStatus(503))
                .code
                .as_deref(),
            Some("managed_provider_unavailable")
        );
    }

    #[tokio::test]
    async fn published_binding_status_becomes_a_key_signed_plan_without_minting() {
        let status = serde_json::json!({
            "bindingName": "laptop-vpc",
            "contractVersion": "managed-network-v1",
            "effectivePolicyRevision": "rev-1",
            "networkPlan": {"expectedPrefix": "fd20:0:27:10:1:1::/96", "destinationPrefixes": ["fd20:0:27::/48"], "mtu": 1280},
            "transport": {"type": "masque.connect.datum.net/v1", "authority": "gateway.example.com", "vpcSelector": "tenant/vpc", "transports": ["h3", "h2"]}
        });
        assert_eq!(
            crate::galactic_masque::binding_status::connection_source(&status),
            ConnectionSource::BindingStatus
        );
        let no_mint = || async { panic!("published status must not contact the broker") };
        let descriptor = setup_descriptor("laptop-vpc", &status, SecretKey::generate(), no_mint())
            .await
            .unwrap();
        assert_eq!(descriptor.binding, "laptop-vpc");
        let mut incomplete = status.clone();
        incomplete.as_object_mut().unwrap().remove("networkPlan");
        let error = setup_descriptor("laptop-vpc", &incomplete, SecretKey::generate(), no_mint())
            .await
            .unwrap_err();
        assert_eq!(
            error.code.as_deref(),
            Some("managed_binding_status_invalid")
        );
        assert!(error.message.contains("networkPlan"));
        let legacy = setup_descriptor(
            "laptop-vpc",
            &serde_json::json!({}),
            SecretKey::generate(),
            async { Err(ApiError::bad_request("broker called")) },
        )
        .await
        .unwrap_err();
        assert_eq!(legacy.message, "broker called");
    }

    #[test]
    fn mint_denial_is_not_classified_as_unavailable() {
        use connect_lib::successor::Error;
        for error in [Error::Api(403), Error::Authentication(401), Error::Api(404)] {
            assert_ne!(
                managed_mint_error(error).code.as_deref(),
                Some("managed_broker_unavailable")
            );
        }
        for status in [429, 503] {
            assert_eq!(
                managed_mint_error(Error::Api(status)).code.as_deref(),
                Some("managed_broker_unavailable")
            );
        }
    }

    #[test]
    fn refresh_backoff_caps_and_resets_per_network() {
        let quota = cloud_error(connect_lib::successor::Error::QuotaExceeded(
            "gateways".into(),
        ));
        assert_eq!(quota.status, axum::http::StatusCode::FORBIDDEN);
        assert_eq!(quota.code.as_deref(), Some("quota_exceeded"));
        let forbidden = cloud_error(connect_lib::successor::Error::Api(403));
        for (error, delays) in [
            (&quota, &[300, 600, 1200, 2400, 3600, 3600][..]),
            (&forbidden, &[30, 60, 120, 240, 480, 600, 600][..]),
        ] {
            let mut backoff = NetworkBackoff::default();
            let mut now = tokio::time::Instant::now();
            for &seconds in delays {
                assert!(backoff.due("one", now));
                assert_eq!(
                    backoff.record("one", now, Some(error)),
                    Some(Duration::from_secs(seconds))
                );
                now += Duration::from_secs(seconds);
                assert!(!backoff.due("one", now - Duration::from_nanos(1)));
                assert!(backoff.due("two", now));
            }
            backoff.record("one", now, None);
            assert!(backoff.due("one", now));
            assert_eq!(
                backoff.record("one", now, Some(error)),
                Some(Duration::from_secs(delays[0]))
            );
            backoff.record("two", now, Some(error));
            backoff.retain_desired(&["two".into()]);
            assert!(backoff.due("one", now));
            assert!(!backoff.due("two", now));
        }
    }
}

#[cfg(test)]
mod udp_association_tests {
    use super::*;
    use bytes::Bytes;
    use connect_transport::MAX_DATAGRAM_PAYLOAD;
    use tokio::time::timeout;

    #[tokio::test]
    async fn oversized_packet_keeps_same_udp_worker_alive_for_valid_reply() {
        let origin = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let origin_address = origin.local_addr().unwrap();
        let echo = tokio::spawn(async move {
            let mut buffer = [0u8; 2048];
            let (length, source) = origin.recv_from(&mut buffer).await.unwrap();
            assert_eq!(&buffer[..length], b"valid-after-oversize");
            origin.send_to(&buffer[..length], source).await.unwrap();
        });
        let server = Transport::bind(
            TransportConfig::new(SecretKey::generate()).bind_addr("127.0.0.1:0".parse().unwrap()),
        )
        .await
        .unwrap();
        let endpoint = iroh::Endpoint::builder(iroh::endpoint::presets::Minimal)
            .secret_key(SecretKey::generate())
            .bind_addr("127.0.0.1:0".parse::<std::net::SocketAddr>().unwrap())
            .unwrap()
            .bind()
            .await
            .unwrap();
        let client = Transport::client(endpoint);
        let destination = DestinationId::udp(origin_address.port());
        server
            .replace_policy(Policy {
                destinations: HashMap::from([(
                    destination.clone(),
                    DestinationPolicy {
                        target: Target::Udp(origin_address),
                        access: Access::Peers(HashSet::from([client.endpoint_id()])),
                    },
                )]),
            })
            .await
            .unwrap();
        let details = server.connection_details();
        let peer = details.direct_addresses.into_iter().fold(
            EndpointAddr::new(details.endpoint_id),
            EndpointAddr::with_ip_addr,
        );
        let cancel = CancellationToken::new();
        let tunnel = timeout(
            Duration::from_secs(10),
            client.connect_udp(peer, destination, cancel.clone()),
        )
        .await
        .unwrap()
        .unwrap();
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let forwarder = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let forwarder_address = forwarder.local_addr().unwrap();
        let (outgoing, incoming) = mpsc::channel(2);
        // Call the private worker directly: no listener can respawn it and mask
        // a regression that closes the association on an oversized packet.
        let worker = tokio::spawn(udp_association(
            forwarder,
            receiver.local_addr().unwrap(),
            tunnel,
            incoming,
            cancel.clone(),
        ));
        outgoing
            .send(Bytes::from(vec![0; MAX_DATAGRAM_PAYLOAD + 1]))
            .await
            .unwrap();
        outgoing
            .send(Bytes::from_static(b"valid-after-oversize"))
            .await
            .unwrap();
        let mut reply = [0u8; 128];
        let (length, source) = timeout(Duration::from_secs(5), receiver.recv_from(&mut reply))
            .await
            .expect("same UDP worker must forward after the oversize rejection")
            .unwrap();
        assert_eq!(&reply[..length], b"valid-after-oversize");
        assert_eq!(source, forwarder_address);
        assert_eq!(client.stats().datagrams_dropped, 1);
        assert!(!worker.is_finished(), "worker must remain available");
        cancel.cancel();
        timeout(Duration::from_secs(5), worker)
            .await
            .expect("worker cancellation must finish promptly")
            .unwrap();
        timeout(Duration::from_secs(5), echo)
            .await
            .unwrap()
            .unwrap();
        client.shutdown().await;
        server.shutdown().await;
    }
}
