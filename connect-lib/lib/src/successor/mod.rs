//! Connector-owned control-plane reconciliation for the daemon.
//! Existing, unowned resources are never adopted implicitly.
mod credentials;
#[cfg(test)]
mod tests;
pub use credentials::Credentials;

use credentials::TokenProvider;
use reqwest::{Method, StatusCode};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Digest;
use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Duration};

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum GatewayChoice<'a> {
    Auto,
    Explicit(&'a str),
    Cached(&'a str),
}

impl<'a> GatewayChoice<'a> {
    pub fn cached(name: Option<&'a str>) -> Self {
        name.map_or(Self::Auto, Self::Cached)
    }
    pub fn name(self) -> Option<&'a str> {
        match self {
            Self::Auto => None,
            Self::Explicit(name) | Self::Cached(name) => Some(name),
        }
    }
}

pub type Result<T> = std::result::Result<T, Error>;
const CONNECT_GROUP: &str = "connect.datumapis.com/v1alpha1";
const OWNER: &str = "connect.datum.net/connector";
const GATEWAYS: &str = "connect.datum.net/gateway-connectors";
const GATEWAY_CONTROLLER: &str = "connect.datum.net/gateway-controller";
const EDGE_INFO_URL: &str = "https://edge.datum.net/";
const MAX_RESPONSE: usize = 4 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("invalid configuration: {0}")]
    Invalid(String),
    #[error("credential exchange rejected (HTTP {0})")]
    Authentication(u16),
    #[error("control plane rejected request (HTTP {0})")]
    Api(u16),
    #[error(
        "control plane rejected {method} {resource} (HTTP {status}): {reason}; invalid fields: {fields}"
    )]
    Validation {
        status: u16,
        method: String,
        resource: String,
        reason: String,
        fields: String,
    },
    /// Admission quota denied a create. Quota admission runs before the
    /// storage AlreadyExists check, so this can also mask a 409.
    #[error("project quota exceeded for {0}; delete unused resources or request a higher limit")]
    QuotaExceeded(String),
    #[error("resource is not owned by this Connector: {0}")]
    Ownership(String),
    #[error("{0}")]
    NotFound(String),
    #[error("platform capability unavailable: {0}")]
    Unsupported(String),
    #[error("network request failed: {0}")]
    Http(#[from] reqwest::Error),
    #[error("storage failure: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid JSON: {0}")]
    Json(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PeerIdentity {
    pub name: String,
    pub uid: String,
    pub public_key: String,
    pub relay_url: String,
    pub addresses: Vec<SocketAddr>,
}

#[derive(Debug, Clone, Default)]
pub struct ConnectionDetails {
    pub relay_url: String,
    pub addresses: Vec<SocketAddr>,
}

#[derive(Debug, Clone)]
pub struct ServiceIntent {
    pub name: String,
    pub endpoint: String,
    pub public: bool,
    pub hostname: Option<String>,
    pub protocol: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CloudService {
    pub name: String,
    pub hostnames: Vec<String>,
    pub ready: bool,
}

#[derive(Clone)]
pub struct CloudConnector {
    client: reqwest::Client,
    tokens: TokenProvider,
    base: String,
    name: String,
    public_key: String,
    edge_info_url: String,
    lease_lock: Arc<tokio::sync::Mutex<()>>,
}

pub(crate) fn validate_url(value: &str) -> Result<url::Url> {
    let url = url::Url::parse(value).map_err(|_| Error::Invalid("invalid API/token URL".into()))?;
    let loopback = matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"));
    if (url.scheme() != "https" && !(url.scheme() == "http" && loopback))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(Error::Invalid("API/token URL must use HTTPS (HTTP allowed only on loopback), without credentials/query/fragment".into()));
    }
    Ok(url)
}

fn validate_ipv6_prefix(value: &str) -> std::result::Result<(), ()> {
    let (address, prefix) = value.split_once('/').ok_or(())?;
    address.parse::<std::net::Ipv6Addr>().map_err(|_| ())?;
    let prefix = prefix.parse::<u8>().map_err(|_| ())?;
    if !(2..=128).contains(&prefix) {
        return Err(());
    }
    Ok(())
}

fn checked_legacy_gateway(gateway: Value, network: &str, location: &str) -> Result<Value> {
    let name = network_gateway_name(network, location);
    if gateway["metadata"]["name"] != name
        || gateway["spec"]["networkRef"] != network
        || gateway["spec"]["contractVersion"] == "managed-network-v1"
    {
        return Err(Error::Ownership(name));
    }
    available_gateway(&gateway)?;
    let actual = string(&gateway, "/spec/locationRef")?;
    if actual != location {
        tracing::warn!(gateway = %name, network, location, gateway_location = %actual, "reusing gateway at its corrected location");
    }
    Ok(gateway)
}

fn network_gateway_name(network: &str, location: &str) -> String {
    let hash = sha2::Sha256::digest(format!("{network}/{location}").as_bytes());
    let suffix = hex::encode(&hash[..5]);
    let mut stem = network
        .chars()
        .map(|ch| {
            if ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '-' {
                ch
            } else {
                '-'
            }
        })
        .collect::<String>();
    stem = stem.trim_matches('-').to_owned();
    if stem.is_empty() {
        stem = "network".into();
    }
    stem.truncate(35);
    format!("connect-{stem}-{}-{suffix}", location.to_ascii_lowercase())
}

pub(crate) async fn bounded_body(mut response: reqwest::Response) -> Result<Vec<u8>> {
    let mut result = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if result.len().saturating_add(chunk.len()) > MAX_RESPONSE {
            return Err(Error::Invalid(
                "control-plane response exceeds 4 MiB".into(),
            ));
        }
        result.extend_from_slice(&chunk);
    }
    Ok(result)
}

impl CloudConnector {
    pub fn new(credentials: Credentials, project: String, public_key: String) -> Result<Self> {
        credentials.validate()?;
        if credentials.project_id != project {
            return Err(Error::Invalid(
                "credential project does not match enrollment".into(),
            ));
        }
        let key: iroh::EndpointId = public_key
            .parse()
            .map_err(|_| Error::Invalid("invalid Connector public key".into()))?;
        let public_key = key.to_string();
        let name = format!("connect-{}", &public_key[..40]);
        let mut base = validate_url(&credentials.api_endpoint)?;
        base.path_segments_mut()
            .map_err(|()| Error::Invalid("API URL is not hierarchical".into()))?
            .pop_if_empty()
            .extend([
                "apis",
                "resourcemanager.miloapis.com",
                "v1alpha1",
                "projects",
                &project,
                "control-plane",
            ]);
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .redirect(reqwest::redirect::Policy::none())
            // Identify the client to the API server.
            .user_agent(crate::http_user_agent::datum_http_user_agent())
            .build()?;
        Ok(Self {
            tokens: TokenProvider::new(credentials, client.clone()),
            client,
            base: base.to_string(),
            name,
            public_key,
            edge_info_url: EDGE_INFO_URL.into(),
            lease_lock: Arc::new(tokio::sync::Mutex::new(())),
        })
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    /// Use a human-readable, project-unique resource name without changing the
    /// transport key. Kubernetes create conflicts prevent taking another device's name.
    pub fn with_name(mut self, name: &str) -> Result<Self> {
        validate_name(name)?;
        self.name = name.to_owned();
        Ok(self)
    }

    fn http_proxy_resource(&self, name: &str) -> String {
        format!(
            "{}/apis/networking.datumapis.com/v1alpha/namespaces/default/httpproxies/{name}",
            self.base.trim_end_matches('/')
        )
    }

    fn connect_resource(&self, plural: &str, name: &str) -> String {
        let suffix = if name.is_empty() {
            String::new()
        } else {
            format!("/{name}")
        };
        format!(
            "{}/apis/{CONNECT_GROUP}/namespaces/default/{plural}{suffix}",
            self.base.trim_end_matches('/')
        )
    }

    fn network_resource(&self, name: &str) -> String {
        format!(
            "{}/apis/networking.datumapis.com/v1alpha/namespaces/default/networks/{name}",
            self.base.trim_end_matches('/')
        )
    }

    fn connect_cluster_resource(&self, plural: &str) -> String {
        format!(
            "{}/apis/{CONNECT_GROUP}/{plural}",
            self.base.trim_end_matches('/')
        )
    }

    async fn connect_get(&self, plural: &str, name: &str) -> Result<Option<Value>> {
        self.request(Method::GET, &self.connect_resource(plural, name), None)
            .await
    }

    async fn connect_create(&self, plural: &str, object: &Value) -> Result<Value> {
        let name = object["metadata"]["name"]
            .as_str()
            .ok_or_else(|| Error::Invalid("resource name missing".into()))?;
        match self
            .request(
                Method::POST,
                &self.connect_resource(plural, ""),
                Some(object),
            )
            .await
        {
            Ok(Some(value)) => Ok(value),
            Err(Error::Api(409)) => self.connect_get(plural, name).await?.ok_or(Error::Api(404)),
            Ok(None) => Err(Error::Api(500)),
            Err(error) => Err(error),
        }
    }

    /// Register the live iroh identity with the Connect service.
    pub async fn ensure_connect_connector(
        &self,
        details: &ConnectionDetails,
    ) -> Result<PeerIdentity> {
        self.connect_connector(details, true).await
    }

    /// Refresh an enrolled Connector without recreating it if an administrator
    /// deleted it. This keeps deletion an immediate revocation boundary.
    pub async fn refresh_connect_connector(
        &self,
        details: &ConnectionDetails,
    ) -> Result<PeerIdentity> {
        self.connect_connector(details, false).await
    }

    async fn connect_connector(
        &self,
        details: &ConnectionDetails,
        allow_create: bool,
    ) -> Result<PeerIdentity> {
        let existing = self.connect_get("connectors", &self.name).await?;
        let connector = if let Some(value) = existing {
            if value.pointer("/spec/publicKey").and_then(Value::as_str)
                != Some(self.public_key.as_str())
            {
                return Err(Error::Ownership(self.name.clone()));
            }
            value
        } else {
            if !allow_create {
                return Err(Error::Api(404));
            }
            let classes_url = format!("{}/apis/{CONNECT_GROUP}/connectorclasses", self.base);
            let classes = self
                .request(Method::GET, &classes_url, None)
                .await?
                .ok_or(Error::Api(404))?;
            let ready = classes["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|class| {
                    class["spec"]["transports"]
                        .as_array()
                        .is_some_and(|transports| {
                            transports.iter().any(|transport| transport == "masque-v1")
                        })
                        && current_condition(class, "Ready")
                })
                .collect::<Vec<_>>();
            if ready.len() != 1 {
                return Err(Error::Unsupported(format!(
                    "expected one Ready Connect ConnectorClass advertising masque-v1; found {}",
                    ready.len()
                )));
            }
            let class = string(ready[0], "/metadata/name")?;
            let relays = if details.relay_url.is_empty() {
                Vec::new()
            } else {
                vec![details.relay_url.clone()]
            };
            let mut endpoint = iroh::EndpointAddr::new(
                self.public_key
                    .parse()
                    .map_err(|_| Error::Invalid("invalid Connector public key".into()))?,
            );
            for address in &details.addresses {
                endpoint = endpoint.with_ip_addr(*address);
            }
            if !details.relay_url.is_empty() {
                endpoint = endpoint.with_relay_url(
                    details
                        .relay_url
                        .parse()
                        .map_err(|_| Error::Invalid("invalid relay URL".into()))?,
                );
            }
            let desired = json!({
                "apiVersion": CONNECT_GROUP,
                "kind": "Connector",
                "metadata": {"name": self.name},
                "spec": {"classRef": class, "publicKey": self.public_key, "relayURLs": relays, "endpoint": serde_json::to_string(&endpoint)?}
            });
            self.connect_create("connectors", &desired).await?
        };
        if connector.pointer("/spec/publicKey").and_then(Value::as_str)
            != Some(self.public_key.as_str())
        {
            return Err(Error::Ownership(self.name.clone()));
        }
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        let mut connector = connector;
        loop {
            self.renew_connect_connector_lease(&connector).await?;
            if current_condition(&connector, "Ready") {
                return self.connect_identity(&connector, details);
            }
            if tokio::time::Instant::now() >= deadline {
                let reason = connector
                    .pointer("/status/conditions")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|condition| condition["type"] == "Ready")
                    .and_then(|condition| condition["reason"].as_str())
                    .unwrap_or("waiting for controller");
                return Err(Error::Unsupported(format!(
                    "Connect Connector {} is not Ready ({reason}); check ConnectorClass and Lease reconciliation",
                    self.name
                )));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            connector = self
                .connect_get("connectors", &self.name)
                .await?
                .ok_or(Error::Api(404))?;
            if connector.pointer("/spec/publicKey").and_then(Value::as_str)
                != Some(self.public_key.as_str())
            {
                return Err(Error::Ownership(self.name.clone()));
            }
        }
    }

    fn connect_identity(
        &self,
        connector: &Value,
        details: &ConnectionDetails,
    ) -> Result<PeerIdentity> {
        let public_key = string(connector, "/spec/publicKey")?;
        if public_key != self.public_key {
            return Err(Error::Ownership(self.name.clone()));
        }
        Ok(PeerIdentity {
            name: string(connector, "/metadata/name")?,
            uid: string(connector, "/metadata/uid")?,
            public_key,
            relay_url: details.relay_url.clone(),
            addresses: details.addresses.clone(),
        })
    }

    fn connect_peer_identity(&self, connector: &Value) -> Result<PeerIdentity> {
        let name = string(connector, "/metadata/name")?;
        let uid = string(connector, "/metadata/uid")?;
        let public_key = string(connector, "/spec/publicKey")?;
        let id: iroh::EndpointId = public_key.parse().map_err(|_| {
            Error::Invalid("control plane returned an invalid Connector key".into())
        })?;
        let address = connector
            .pointer("/spec/endpoint")
            .and_then(Value::as_str)
            .and_then(|value| serde_json::from_str::<iroh::EndpointAddr>(value).ok());
        let address = address.filter(|address| address.id == id);
        let relay_url = address
            .as_ref()
            .and_then(|address| address.relay_urls().next())
            .map(ToString::to_string)
            .or_else(|| {
                connector
                    .pointer("/spec/relayURLs/0")
                    .and_then(Value::as_str)
                    .map(str::to_owned)
            })
            .unwrap_or_default();
        let addresses = address
            .as_ref()
            .map(|address| address.ip_addrs().copied().collect())
            .unwrap_or_default();
        Ok(PeerIdentity {
            name,
            uid,
            public_key,
            relay_url,
            addresses,
        })
    }

    async fn renew_connect_connector_lease(&self, connector: &Value) -> Result<()> {
        let Some(name) = connector.pointer("/status/leaseRef").and_then(|lease| {
            lease
                .as_str()
                .or_else(|| lease.get("name").and_then(Value::as_str))
        }) else {
            // The controller creates the Lease after observing the Connector.
            return Ok(());
        };
        validate_name(name)?;
        // Liveness, authorization refresh, and gateway setup can all renew the
        // same Lease concurrently. Serialize updates and retry resourceVersion
        // conflicts so a harmless race cannot fail-close the Connector.
        let _lease_guard = self.lease_lock.lock().await;
        let url = format!(
            "{}/apis/coordination.k8s.io/v1/namespaces/default/leases/{name}",
            self.base
        );
        for attempt in 0..4 {
            let Some(mut lease) = self.request(Method::GET, &url, None).await? else {
                return Ok(());
            };
            lease["spec"]["renewTime"] =
                json!(chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Micros, true));
            match self.request(Method::PUT, &url, Some(&lease)).await {
                Ok(_) => return Ok(()),
                Err(Error::Api(409)) if attempt < 3 => {
                    tokio::time::sleep(Duration::from_millis(50 * (attempt + 1))).await;
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    /// Renew this device's Connect Connector lease without reconciling any
    /// other project resources. The daemon runs this independently of slow
    /// operations such as waiting for a gateway workload rollout.
    pub async fn renew_connect_connector_liveness(&self) -> Result<()> {
        let connector = self
            .connect_get("connectors", &self.name)
            .await?
            .ok_or(Error::Api(404))?;
        if connector.pointer("/spec/publicKey").and_then(Value::as_str)
            != Some(self.public_key.as_str())
        {
            return Err(Error::Ownership(self.name.clone()));
        }
        self.renew_connect_connector_lease(&connector).await
    }

    pub async fn join_gateway_network(
        &self,
        network: &str,
        requested: GatewayChoice<'_>,
        details: &ConnectionDetails,
    ) -> Result<Option<Value>> {
        validate_name(network)?;
        if let Some(name) = requested.name() {
            validate_name(name)?;
        }
        let Some(gateways) = self
            .request(
                Method::GET,
                &self.connect_resource("connectgateways", ""),
                None,
            )
            .await?
        else {
            if requested.name().is_some() {
                return Err(Error::Unsupported("ConnectGateway API unavailable".into()));
            }
            return Ok(None);
        };
        let network_object = self
            .request(Method::GET, &self.network_resource(network), None)
            .await?
            .ok_or_else(|| {
                Error::NotFound(format!(
                    "Network {network:?} was not found in this project."
                ))
            })?;
        let binding_name = network_binding_name(network, &self.name);
        let existing = self
            .connect_get("connectnetworkbindings", &binding_name)
            .await?;
        let items = gateways["items"]
            .as_array()
            .ok_or_else(|| Error::Invalid("Invalid ConnectGateway list".into()))?;
        if gateways["metadata"]["continue"]
            .as_str()
            .is_some_and(|token| !token.is_empty())
        {
            return Err(Error::Unsupported(
                "incomplete ConnectGateway list; retry join".into(),
            ));
        }
        let gateway = match select_join_gateway(
            items,
            existing.as_ref(),
            requested,
            &self.name,
            network,
        )? {
            Some(gateway) => gateway.clone(),
            None if network_object["metadata"]["labels"]["policy.connect.datum.net/gateway-selection"]
                == "managed" =>
            {
                return Err(Error::NotFound(
                    "managed gateway selection enabled but no managed gateway exists".into(),
                ));
            }
            None => {
                self.legacy_join_gateway(items, network, &network_object)
                    .await?
            }
        };
        let gateway_name = string(&gateway, "/metadata/name")?;
        self.ensure_connect_connector(details).await?;
        let binding = match existing {
            Some(binding) => binding,
            None => self.connect_create("connectnetworkbindings", &json!({
                "apiVersion": CONNECT_GROUP, "kind": "ConnectNetworkBinding",
                "metadata": {"name": binding_name},
                "spec": {"gatewayRef": gateway_name, "connectorRef": self.name, "networkRef": network}
            })).await?,
        };
        let contract_version = gateway["spec"]["contractVersion"]
            .as_str()
            .unwrap_or("legacy-v1")
            .to_owned();
        // A fresh OnDemand gateway needs time for its Compute Workload to
        // provision and apply the Connector grant. Match the plugin's default
        // four-minute request budget instead of timing out during startup.
        let until = tokio::time::Instant::now() + Duration::from_secs(240);
        let mut binding = binding;
        let mut connector_not_ready_logged = false;
        let mut gateway_workload_wait_logged = false;
        loop {
            let spec = &binding["spec"];
            if spec["gatewayRef"] != gateway_name
                || spec["connectorRef"] != self.name
                || !binding_matches_network(spec, &gateway, network)
            {
                return Err(Error::Ownership(format!(
                    "network binding {binding_name} no longer matches requested attachment"
                )));
            }
            let ready = if contract_version == "managed-network-v1" {
                current_condition(&binding, "Ready")
            } else {
                current_condition(&binding, "Accepted")
            };
            if ready {
                let mut result = binding["status"].clone();
                result["network"] = json!(network);
                result["gateway"] = json!(gateway_name);
                result["gateway_location"] = if contract_version == "managed-network-v1" {
                    result["selectedPlacementRef"].clone()
                } else {
                    gateway["spec"]["locationRef"].clone()
                };
                if result["endpointID"].is_string() {
                    result["gatewayEndpointID"] = result["endpointID"].clone();
                } else if let Some(endpoint) = gateway.pointer("/status/endpointID") {
                    result["gatewayEndpointID"] = endpoint.clone();
                }
                result["bindingName"] = json!(binding_name);
                result["connectorName"] = json!(self.name);
                result["contractVersion"] = json!(contract_version);
                return Ok(Some(result));
            }
            if let Some(condition) = binding
                .pointer("/status/conditions")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .find(|condition| condition["type"] == "Accepted" && condition["status"] == "False")
            {
                let reason = condition["reason"].as_str().unwrap_or("unknown reason");
                if reason != "ConnectorNotReady" {
                    return Err(Error::Unsupported(format!(
                        "ConnectNetworkBinding was rejected ({reason})"
                    )));
                }
                // Connector Ready can lag behind the liveness lease renewal
                // immediately before binding creation. This rejection is
                // recoverable: keep polling rather than returning stale state.
                if !connector_not_ready_logged {
                    tracing::info!(
                        network,
                        connector = %self.name,
                        binding = %binding_name,
                        stage = "connector_readiness",
                        "waiting for Connector readiness to reconcile"
                    );
                    connector_not_ready_logged = true;
                }
            }
            if !gateway_workload_wait_logged
                && let Some(condition) = binding
                    .pointer("/status/conditions")
                    .and_then(Value::as_array)
                    .into_iter()
                    .flatten()
                    .find(|condition| {
                        condition["type"] == "Accepted"
                            && matches!(
                                condition["reason"].as_str(),
                                Some("GatewayProvisioning" | "GatewayApplyingGrant")
                            )
                    })
            {
                tracing::info!(
                    network,
                    gateway = gateway_name,
                    reason = condition["reason"].as_str().unwrap_or("unknown"),
                    stage = "gateway_workload_startup",
                    "waiting for the VPC gateway workload to become ready"
                );
                gateway_workload_wait_logged = true;
            }
            if tokio::time::Instant::now() >= until {
                if connector_not_ready_logged {
                    return Err(Error::Unsupported(format!(
                        "ConnectNetworkBinding {binding_name} is still rejected because Connector {} is not Ready; verify its liveness lease and retry `datumctl connect join {network}`",
                        self.name
                    )));
                }
                let awaited = if contract_version == "managed-network-v1" {
                    "Ready"
                } else {
                    "Accepted"
                };
                return Err(Error::Unsupported(format!(
                    "timed out waiting for ConnectNetworkBinding {binding_name} approval ({}); the VPC gateway may still be starting. Inspect `datumctl get connectnetworkbindings {binding_name}` and retry `datumctl connect join {network}`",
                    condition_summary(&binding, awaited)
                )));
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
            binding = self
                .connect_get("connectnetworkbindings", &binding_name)
                .await?
                .ok_or(Error::Api(404))?;
        }
    }

    /// Mint one short-lived managed-network descriptor. The sensitive response
    /// is returned as bounded bytes so it is never rendered as a JSON value in
    /// logs, errors, or tracing fields.
    pub async fn mint_network_credentials(&self, binding: &str) -> Result<Vec<u8>> {
        validate_name(binding)?;
        let url = format!(
            "{}/connection-credentials",
            self.connect_resource("connectnetworkbindings", binding)
        );
        for attempt in 0..2 {
            let token = self.tokens.token().await?;
            let response = self
                .client
                .post(&url)
                .bearer_auth(token)
                .header(reqwest::header::CACHE_CONTROL, "no-store")
                .send()
                .await?;
            if response.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.tokens.invalidate().await;
                continue;
            }
            if !response.status().is_success() {
                let status = response.status().as_u16();
                tracing::warn!(
                    status,
                    stage = "managed_credential_mint",
                    "managed credential mint rejected"
                );
                return Err(if status == 401 {
                    Error::Authentication(status)
                } else {
                    Error::Api(status)
                });
            }
            return bounded_body(response).await;
        }
        Err(Error::Authentication(401))
    }

    async fn legacy_join_gateway(
        &self,
        items: &[Value],
        network: &str,
        network_object: &Value,
    ) -> Result<Value> {
        let location = self.edge_location().await?;
        let mut candidates = items.iter().filter(|gateway| {
            gateway["spec"]["networkRef"] == network && gateway["spec"]["locationRef"] == location
        });
        if let Some(candidate) = candidates.next() {
            if candidates.next().is_some() {
                return Err(Error::Unsupported(
                    "multiple legacy gateways at nearest location; specify --gateway NAME".into(),
                ));
            }
            return available_gateway(candidate).cloned();
        }
        if let Some(existing) = self
            .connect_get("connectgateways", &network_gateway_name(network, &location))
            .await?
        {
            return checked_legacy_gateway(existing, network, &location);
        }
        self.create_network_gateway(network, &location, network_object)
            .await
    }

    async fn edge_location(&self) -> Result<String> {
        let response = tokio::time::timeout(
            Duration::from_secs(5),
            self.client.get(&self.edge_info_url).send(),
        )
        .await
        .map_err(|_| {
            Error::Unsupported(
                "could not determine your nearest Connect location because edge.datum.net timed out; check your internet connection and retry".into(),
            )
        })?
        .map_err(|error| {
            tracing::warn!(error = %error, stage = "edge_location_lookup", "could not reach nearest-location service");
            Error::Unsupported(
                "could not reach edge.datum.net to determine your nearest Connect location; check your internet connection and retry".into(),
            )
        })?;
        if !response.status().is_success() {
            tracing::warn!(
                status = response.status().as_u16(),
                stage = "edge_location_lookup",
                "nearest-location service returned an error"
            );
            return Err(Error::Unsupported(format!(
                "could not determine your nearest Connect location because edge.datum.net returned HTTP {}; retry later or ask your administrator to check edge.datum.net",
                response.status().as_u16()
            )));
        }
        let mut body = Vec::new();
        let mut response = response;
        while let Some(chunk) = response.chunk().await.map_err(|error| {
            tracing::warn!(error = %error, stage = "edge_location_response", "failed to read nearest-location response");
            Error::Unsupported(
                "could not read the response from edge.datum.net; check your internet connection and retry".into(),
            )
        })? {
            if body.len().saturating_add(chunk.len()) > 64 * 1024 {
                return Err(Error::Unsupported(
                    "edge.datum.net returned an unexpectedly large location response".into(),
                ));
            }
            body.extend_from_slice(&chunk);
        }
        let body = String::from_utf8(body).map_err(|_| {
            Error::Unsupported("edge.datum.net returned an invalid location response".into())
        })?;
        let location = body
            .lines()
            .find_map(|line| line.trim().strip_prefix("region="))
            .map(str::trim)
            .filter(|location| {
                !location.is_empty()
                    && location.len() <= 63
                    && location.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                    && !location.starts_with('-')
                    && !location.ends_with('-')
            })
            .ok_or_else(|| Error::Unsupported("edge.datum.net did not return a valid location name; retry later or ask your administrator to check the edge location mapping".into()))?;
        tracing::info!(
            location,
            stage = "edge_location_resolved",
            "resolved nearest Connect location"
        );
        Ok(location.to_owned())
    }

    async fn create_network_gateway(
        &self,
        network: &str,
        location: &str,
        network_object: &Value,
    ) -> Result<Value> {
        let prefix = network_object
            .pointer("/status/ipam/ipv6Prefix")
            .and_then(Value::as_str)
            .ok_or_else(|| Error::Unsupported(format!("network {network:?} has no assigned IPv6 prefix yet; wait for the Network to become Ready and retry")))?;
        validate_ipv6_prefix(prefix).map_err(|_| Error::Unsupported(format!("network {network:?} has an invalid assigned IPv6 prefix; ask your administrator to check its IPAM status")))?;

        let classes = self
            .request(
                Method::GET,
                &self.connect_cluster_resource("connectgatewayclasses"),
                None,
            )
            .await?
            .ok_or_else(|| Error::Unsupported("the ConnectGatewayClass API is not available; ask your administrator to enable the Connect service".into()))?;
        let ready = classes["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|class| {
                class["spec"]["controllerName"] == GATEWAY_CONTROLLER
                    && current_condition(class, "Ready")
            })
            .collect::<Vec<_>>();
        let defaults = ready
            .iter()
            .copied()
            .filter(|class| class["spec"]["default"] == true)
            .collect::<Vec<_>>();
        let class = match (defaults.as_slice(), ready.as_slice()) {
            ([class], _) => *class,
            ([], [class]) => *class,
            ([], []) => return Err(Error::Unsupported("no Ready ConnectGatewayClass is available; ask your administrator to enable the Connect service".into())),
            ([], _) => return Err(Error::Unsupported("multiple Ready ConnectGatewayClasses exist; ask your administrator to mark exactly one as the default".into())),
            _ => return Err(Error::Unsupported("multiple Ready ConnectGatewayClasses are marked as the default; ask your administrator to leave only one default".into())),
        };
        let class_name = string(class, "/metadata/name")?;
        let name = network_gateway_name(network, location);
        let relay_urls = class["spec"]["relayURLs"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let desired = json!({
            "apiVersion": CONNECT_GROUP,
            "kind": "ConnectGateway",
            "metadata": {"name": name},
            "spec": {
                "gatewayClassRef": class_name,
                "networkRef": network,
                "locationRef": location,
                "routes": [prefix],
                "relayURLs": relay_urls
            }
        });
        tracing::info!(
            network,
            location,
            gateway = name,
            gateway_class = class_name,
            stage = "gateway_create",
            "creating ConnectGateway for project network"
        );
        let gateway = match self.connect_create("connectgateways", &desired).await {
            Err(error @ Error::QuotaExceeded(_)) => self
                .connect_get("connectgateways", &name)
                .await?
                .ok_or(error)?,
            result => result?,
        };
        checked_legacy_gateway(gateway, network, location)
    }

    pub async fn leave_gateway_network(&self, network: &str) -> Result<bool> {
        validate_name(network)?;
        let name = network_binding_name(network, &self.name);
        let Some(binding) = self.connect_get("connectnetworkbindings", &name).await? else {
            return Ok(false);
        };
        if binding["spec"]["connectorRef"] != self.name {
            return Err(Error::Ownership(name));
        }
        let uid = string(&binding, "/metadata/uid")?;
        let resource_version = string(&binding, "/metadata/resourceVersion")?;
        let options = json!({"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":uid,"resourceVersion":resource_version}});
        match self
            .request(
                Method::DELETE,
                &self.connect_resource("connectnetworkbindings", &name),
                Some(&options),
            )
            .await
        {
            Ok(_) | Err(Error::Api(404)) => Ok(true),
            Err(error) => Err(error),
        }
    }

    /// Project-scoped bindings owned by this Connector for `status` output.
    /// Bindings survive a daemon restart; this inventory distinguishes that
    /// control-plane intent from the ephemeral local TUN attachment.
    pub async fn managed_network_bindings(&self) -> Result<Vec<Value>> {
        let Some(list) = self
            .request(
                Method::GET,
                &self.connect_resource("connectnetworkbindings", ""),
                None,
            )
            .await?
        else {
            return Ok(Vec::new());
        };
        if list
            .pointer("/metadata/continue")
            .and_then(Value::as_str)
            .is_some_and(|token| !token.is_empty())
        {
            return Err(Error::Unsupported(
                "paginated ConnectNetworkBinding list prevents safe status inventory".into(),
            ));
        }
        let mut result = Vec::new();
        for binding in list["items"].as_array().into_iter().flatten() {
            if binding["spec"]["connectorRef"] != self.name {
                continue;
            }
            let name = string(binding, "/metadata/name")?;
            let gateway_ref = string(binding, "/spec/gatewayRef")?;
            let gateway = self
                .connect_get("connectgateways", &gateway_ref)
                .await?
                .ok_or_else(|| {
                    Error::Invalid(format!(
                        "ConnectNetworkBinding {name} references a missing gateway"
                    ))
                })?;
            let network = if gateway["spec"]["contractVersion"] == "managed-network-v1" {
                string(binding, "/spec/networkRef")?
            } else {
                string(&gateway, "/spec/networkRef")?
            };
            let status = &binding["status"];
            result.push(json!({
                "network": network,
                "mode": "gateway",
                "binding_name": name,
                "gateway_resource": gateway_ref,
                "gateway_location": gateway["spec"]["locationRef"],
                "assigned_address": status["assignedAddress"],
                "peer_address": status["peerAddress"],
                "routes": status["routes"],
                "running": false,
                "connected": false,
                "state": "inactive",
                "last_error": "Local attachment is ephemeral; run datumctl connect join to attach again"
            }));
        }
        Ok(result)
    }

    #[tracing::instrument(name = "control_plane.request", skip_all, fields(method = %method, connector = %self.name))]
    async fn request(
        &self,
        method: Method,
        url: &str,
        body: Option<&Value>,
    ) -> Result<Option<Value>> {
        let started = std::time::Instant::now();
        for attempt in 0..2 {
            let token = self.tokens.token().await?;
            let mut request = self.client.request(method.clone(), url).bearer_auth(token);
            if let Some(body) = body {
                request = request.json(body);
            }
            let response = request.send().await?;
            tracing::debug!(
                attempt,
                status = response.status().as_u16(),
                duration_ms = started.elapsed().as_millis() as u64,
                "control-plane response"
            );
            if response.status() == StatusCode::UNAUTHORIZED && attempt == 0 {
                self.tokens.invalidate().await;
                continue;
            }
            if response.status() == StatusCode::NOT_FOUND && method == Method::GET {
                return Ok(None);
            }
            if !response.status().is_success() {
                let status = response.status().as_u16();
                let resource = url
                    .strip_prefix(&self.base)
                    .unwrap_or("control-plane resource");
                tracing::warn!(%method, resource, status, "control_plane_request_rejected");
                if status == 403 && method == Method::POST {
                    let body = bounded_body(response).await?;
                    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let quota = value["message"].as_str().is_some_and(|message| {
                        message.split(": ").any(|part| {
                            part == "exceeded quota"
                                || part.starts_with(
                                    "You've reached your quota for this resource type.",
                                )
                                || part.starts_with(
                                    "You've reached your quota for this resource type (",
                                )
                        })
                    });
                    return Err(if quota {
                        Error::QuotaExceeded(resource.to_owned())
                    } else {
                        Error::Api(status)
                    });
                }
                if status == 422 {
                    // Only return bounded field paths and reason identifiers. Kubernetes
                    // messages can echo rejected values, so never expose raw response bodies.
                    let body = bounded_body(response).await?;
                    let value: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                    let identifier = |value: &Value| -> String {
                        value
                            .as_str()
                            .unwrap_or("unknown")
                            .chars()
                            .take(160)
                            .filter(|c| {
                                c.is_ascii_alphanumeric()
                                    || matches!(c, '.' | '_' | '-' | '[' | ']')
                            })
                            .collect()
                    };
                    let fields = value
                        .pointer("/details/causes")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .take(8)
                        .map(|cause| identifier(&cause["field"]))
                        .collect::<Vec<_>>()
                        .join(", ");
                    return Err(Error::Validation {
                        status,
                        method: method.to_string(),
                        resource: resource.to_owned(),
                        reason: identifier(&value["reason"]),
                        fields,
                    });
                }
                return Err(Error::Api(status));
            }
            let bytes = bounded_body(response).await?;
            return if bytes.is_empty() {
                Ok(Some(Value::Null))
            } else {
                Ok(Some(serde_json::from_slice(&bytes)?))
            };
        }
        Err(Error::Authentication(401))
    }

    async fn get_http_proxy(&self, name: &str) -> Result<Option<Value>> {
        self.request(Method::GET, &self.http_proxy_resource(name), None)
            .await
    }

    /// Deterministic create + GET-on-conflict makes uncertain retries idempotent.
    async fn create_http_proxy(&self, object: &Value) -> Result<Value> {
        let name = object["metadata"]["name"]
            .as_str()
            .ok_or_else(|| Error::Invalid("resource name missing".into()))?;
        match self
            .request(Method::POST, &self.http_proxy_resource(""), Some(object))
            .await
        {
            Ok(Some(value)) => Ok(value),
            Err(Error::Api(409)) => self.get_http_proxy(name).await?.ok_or(Error::Api(404)),
            Ok(None) => Err(Error::Api(500)),
            Err(error) => Err(error),
        }
    }

    async fn owned_connect_connector(&self) -> Result<Value> {
        let connector = self
            .connect_get("connectors", &self.name)
            .await?
            .ok_or(Error::Api(404))?;
        if connector.pointer("/spec/publicKey").and_then(Value::as_str) != Some(&self.public_key)
            || !connector["metadata"]["deletionTimestamp"].is_null()
        {
            return Err(Error::Ownership(self.name.clone()));
        }
        Ok(connector)
    }

    pub async fn resolve_peer(&self, name_or_key: &str) -> Result<PeerIdentity> {
        let Ok(key) = name_or_key.parse::<iroh::EndpointId>() else {
            validate_name(name_or_key)?;
            let value = self
                .connect_get("connectors", name_or_key)
                .await?
                .ok_or(Error::Api(404))?;
            return self.connect_peer_identity(&value);
        };
        let public_key = key.to_string();
        let connect_list_url = format!(
            "{}/apis/{CONNECT_GROUP}/namespaces/default/connectors",
            self.base
        );
        let connect_list = self
            .request(Method::GET, &connect_list_url, None)
            .await?
            .ok_or(Error::Api(404))?;
        if connect_list
            .pointer("/metadata/continue")
            .and_then(Value::as_str)
            .is_some_and(|value| !value.is_empty())
        {
            return Err(Error::Invalid(
                "Connect Connector discovery is paginated; cannot safely resolve a public key"
                    .into(),
            ));
        }
        let connect_matches: Vec<_> = connect_list["items"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|value| {
                value.pointer("/spec/publicKey").and_then(Value::as_str)
                    == Some(public_key.as_str())
            })
            .collect();
        let matches = connect_matches;
        match matches.as_slice() {
            [value] => self.connect_peer_identity(value),
            [] => Err(Error::Api(404)),
            _ => Err(Error::Invalid("multiple Connect Connectors advertise this public key; resolve the duplicate identities before connecting".into())),
        }
    }

    /// Default private access includes project devices, excluding approved gateway
    /// keys and all aliases of those keys. An explicit allowlist can opt a gateway
    /// back in; doing so can expose the service through that gateway's ingress.
    pub async fn private_peers(&self) -> Result<Vec<PeerIdentity>> {
        let mut gateway_keys = HashSet::new();
        for name in self.gateway_names().await? {
            let gateway = self.resolve_peer(&name).await?;
            gateway_keys.insert(
                gateway
                    .public_key
                    .parse::<iroh::EndpointId>()
                    .map_err(|_| {
                        Error::Invalid("control plane returned invalid gateway public key".into())
                    })?,
            );
        }
        let list_url = format!(
            "{}/apis/{CONNECT_GROUP}/namespaces/default/connectors",
            self.base
        );
        let list = self
            .request(Method::GET, &list_url, None)
            .await?
            .ok_or(Error::Api(404))?;
        if list
            .pointer("/metadata/continue")
            .and_then(Value::as_str)
            .is_some_and(|s| !s.is_empty())
        {
            return Err(Error::Unsupported(
                "paginated Connect Connector discovery requires an explicit allowlist".into(),
            ));
        }
        let mut peers = Vec::new();
        for item in list["items"]
            .as_array()
            .ok_or_else(|| Error::Invalid("Connector list lacks items".into()))?
        {
            if item.pointer("/metadata/name").and_then(Value::as_str) == Some(self.name.as_str())
                || !current_condition(item, "Ready")
                || !item["metadata"]["deletionTimestamp"].is_null()
            {
                continue;
            }
            // Pending enrollment has no usable identity yet.
            if item.pointer("/spec/publicKey").is_none() {
                continue;
            }
            let identity = self.connect_peer_identity(item)?;
            let key = identity
                .public_key
                .parse::<iroh::EndpointId>()
                .map_err(|_| Error::Invalid("control plane returned invalid public key".into()))?;
            if !gateway_keys.contains(&key) {
                peers.push(identity);
            }
        }
        Ok(peers)
    }

    /// Gateway identities are explicitly approved by the platform-owned class.
    /// This annotation is part of the new MASQUE deployment contract; older
    /// classes cannot accidentally turn a private destination into an open proxy.
    pub async fn public_peers(&self) -> Result<Vec<PeerIdentity>> {
        let names = self.gateway_names().await?;
        if names.is_empty() {
            return Err(Error::Unsupported(
                "ConnectorClass has no approved MASQUE gateway identities".into(),
            ));
        }
        let mut peers = Vec::new();
        for name in names {
            peers.push(self.resolve_peer(&name).await?);
        }
        Ok(peers)
    }

    /// Missing approval means no gateways. Malformed approval cannot silently
    /// become an empty set, which would broaden the default private policy.
    async fn gateway_names(&self) -> Result<Vec<String>> {
        let connector = self.owned_connect_connector().await?;
        let class = string(&connector, "/spec/classRef")?;
        validate_name(&class)?;
        let url = format!(
            "{}/apis/{CONNECT_GROUP}/connectorclasses/{class}",
            self.base
        );
        let class = self
            .request(Method::GET, &url, None)
            .await?
            .ok_or(Error::Api(404))?;
        let Some(annotation) = class["metadata"]["annotations"].get(GATEWAYS) else {
            return Ok(Vec::new());
        };
        let raw = annotation.as_str().ok_or_else(|| {
            Error::Invalid("gateway-connectors annotation must be a JSON-array string".into())
        })?;
        let names: Vec<String> = serde_json::from_str(raw).map_err(|_| {
            Error::Invalid(
                "gateway-connectors annotation must contain a JSON array of Connector names".into(),
            )
        })?;
        if names.len() > 32 {
            return Err(Error::Unsupported(
                "approved gateway list must contain at most 32 Connectors".into(),
            ));
        }
        for name in &names {
            validate_name(name)?;
        }
        Ok(names)
    }

    fn metadata(&self, name: &str, connector: &Value) -> Result<Value> {
        Ok(
            json!({"name":name,"labels":{(OWNER):self.name},"ownerReferences":[{"apiVersion":CONNECT_GROUP,"kind":"Connector","name":self.name,"uid":string(connector,"/metadata/uid")?,"controller":true,"blockOwnerDeletion":false}]}),
        )
    }

    fn check_owner(&self, name: &str, object: &Value, connector: &Value) -> Result<()> {
        let uid = string(connector, "/metadata/uid")?;
        if object["metadata"]["labels"][OWNER] != self.name
            || !object["metadata"]["ownerReferences"]
                .as_array()
                .is_some_and(|refs| {
                    refs.iter().any(|owner| {
                        owner["uid"] == uid
                            && owner["name"] == self.name
                            && owner["kind"] == "Connector"
                    })
                })
        {
            return Err(Error::Ownership(name.into()));
        }
        Ok(())
    }

    async fn apply_http_proxy_owned(&self, object: Value, connector: &Value) -> Result<Value> {
        let name = string(&object, "/metadata/name")?;
        let existing = match self.get_http_proxy(&name).await? {
            Some(value) => value,
            None => self.create_http_proxy(&object).await?,
        };
        self.check_owner(&name, &existing, connector)?;
        // No overwrite of administrator edits or foreign fields. Explicitly
        // report conflicts so the caller can resolve ownership intent.
        if !contains_intent(&existing["spec"], &object["spec"]) {
            return Err(Error::Ownership(format!(
                "{name}: existing spec differs; refusing overwrite"
            )));
        }
        Ok(existing)
    }

    async fn apply_connect_owned(
        &self,
        plural: &str,
        object: Value,
        connector: &Value,
    ) -> Result<Value> {
        let name = string(&object, "/metadata/name")?;
        let existing = match self.connect_get(plural, &name).await? {
            Some(value) => value,
            None => self.connect_create(plural, &object).await?,
        };
        self.check_owner(&name, &existing, connector)?;
        if !contains_intent(&existing["spec"], &object["spec"]) {
            return Err(Error::Ownership(format!(
                "{name}: existing spec differs; refusing overwrite"
            )));
        }
        Ok(existing)
    }

    pub async fn reconcile_service(&self, intent: &ServiceIntent) -> Result<CloudService> {
        validate_name(&intent.name)?;
        if !matches!(intent.protocol.as_str(), "tcp" | "udp") {
            return Err(Error::Invalid("protocol must be tcp or udp".into()));
        }
        if intent.public && intent.protocol != "tcp" {
            return Err(Error::Invalid("public HTTP ingress requires TCP".into()));
        }
        if !intent.public && intent.hostname.is_some() {
            return Err(Error::Invalid("hostname requires public exposure".into()));
        }
        let endpoint = url::Url::parse(&format!("tcp://{}", intent.endpoint))
            .map_err(|_| Error::Invalid("expected host:port endpoint".into()))?;
        if !matches!(endpoint.path(), "" | "/")
            || endpoint.query().is_some()
            || endpoint.fragment().is_some()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
        {
            return Err(Error::Invalid("expected host:port endpoint".into()));
        }
        let _host = endpoint
            .host_str()
            .ok_or_else(|| Error::Invalid("endpoint host missing".into()))?;
        let port = endpoint
            .port()
            .filter(|p| *p != 0)
            .ok_or_else(|| Error::Invalid("endpoint port missing".into()))?;
        let connector = self.owned_connect_connector().await?;
        if !intent.public && self.get_http_proxy(&intent.name).await?.is_some() {
            return Err(Error::Invalid("a public ingress already uses this service name; explicitly remove it before creating a private service".into()));
        }
        let metadata = self.metadata(&intent.name, &connector)?;
        self.apply_connect_owned("connectoradvertisements",json!({"apiVersion":CONNECT_GROUP,"kind":"ConnectorAdvertisement","metadata":metadata,"spec":{"connectorRef":self.name,"services":[{"protocol":intent.protocol.to_uppercase(),"port":port}]}}),&connector).await?;
        if !intent.public {
            return Ok(CloudService {
                name: intent.name.clone(),
                hostnames: vec![],
                ready: true,
            });
        }
        let mut spec = json!({"rules":[{"matches":[{"path":{"type":"PathPrefix","value":"/"}}],"backends":[{"endpoint":format!("http://{}",intent.endpoint),"connector":{"name":self.name}}]}]});
        if let Some(hostname) = &intent.hostname {
            spec["hostnames"] = json!([hostname]);
        }
        // HTTPProxy remains an NSO ingress resource. Its metadata ownership is
        // tied to the Connect Connector UID so cleanup cannot affect another device.
        let proxy = self.apply_http_proxy_owned(json!({"apiVersion":"networking.datumapis.com/v1alpha","kind":"HTTPProxy","metadata":metadata,"spec":spec}),&connector).await?;
        let hostnames = proxy
            .pointer("/status/hostnames")
            .or_else(|| proxy.pointer("/spec/hostnames"))
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect();
        let ready = ["Accepted", "Programmed", "CertificatesReady"]
            .iter()
            .all(|condition| current_condition(&proxy, condition));
        Ok(CloudService {
            name: intent.name.clone(),
            hostnames,
            ready,
        })
    }

    pub async fn delete_service(&self, name: &str) -> Result<()> {
        validate_name(name)?;
        let connector = self.owned_connect_connector().await?;
        let mut first_error = None;
        for plural in ["httpproxies", "connectoradvertisements"] {
            let result = async {
                let is_connect_resource = plural == "connectoradvertisements";
                let resource = if is_connect_resource { self.connect_get(plural, name).await? } else { self.get_http_proxy(name).await? };
                if let Some(resource) = resource {
                    self.check_owner(name,&resource,&connector)?;
                    let preconditions = json!({"apiVersion":"v1","kind":"DeleteOptions","preconditions":{"uid":string(&resource,"/metadata/uid")?,"resourceVersion":string(&resource,"/metadata/resourceVersion")?}});
                    let url = if is_connect_resource { self.connect_resource(plural, name) } else { self.http_proxy_resource(name) };
                    match self.request(Method::DELETE,&url,Some(&preconditions)).await { Ok(_) | Err(Error::Api(404)) => {}, Err(error) => return Err(error) }
                }
                Ok(())
            }.await;
            if let Err(error) = result
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

fn string(value: &Value, path: &str) -> Result<String> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .ok_or_else(|| Error::Invalid(format!("control-plane response lacks {path}")))
}

/// Describe a condition for an error message: its status, reason and
/// message, or that the controller has not reported it.
fn condition_summary(resource: &Value, kind: &str) -> String {
    let Some(condition) = resource
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .find(|condition| condition["type"] == kind)
    else {
        return format!("no {kind} condition reported yet");
    };
    let status = condition["status"].as_str().unwrap_or("Unknown");
    let reason = condition["reason"].as_str().unwrap_or("no reason given");
    let stale = resource
        .pointer("/metadata/generation")
        .and_then(Value::as_u64)
        .is_some_and(|generation| condition["observedGeneration"].as_u64() != Some(generation));
    let mut summary = format!("{kind}={status}, reason {reason}");
    if let Some(message) = condition["message"]
        .as_str()
        .filter(|value| !value.is_empty())
    {
        summary.push_str(": ");
        summary.push_str(message);
    }
    if stale {
        summary.push_str(" (reported for an earlier generation)");
    }
    summary
}

fn current_condition(resource: &Value, kind: &str) -> bool {
    let Some(generation) = resource
        .pointer("/metadata/generation")
        .and_then(Value::as_u64)
        .filter(|value| *value > 0)
    else {
        return false;
    };
    resource
        .pointer("/status/conditions")
        .and_then(Value::as_array)
        .is_some_and(|conditions| {
            conditions.iter().any(|condition| {
                condition["type"] == kind
                    && condition["status"] == "True"
                    && condition["observedGeneration"].as_u64() == Some(generation)
            })
        })
}

fn available_gateway(gateway: &Value) -> Result<&Value> {
    if !gateway["metadata"]["deletionTimestamp"].is_null() {
        return Err(Error::Unsupported(format!(
            "gateway {:?} is being deleted",
            gateway["metadata"]["name"]
        )));
    }
    Ok(gateway)
}

fn binding_matches_network(spec: &Value, gateway: &Value, network: &str) -> bool {
    spec["networkRef"] == network
        || (spec["networkRef"].is_null() && gateway["spec"]["networkRef"] == network)
}

fn select_join_gateway<'a>(
    items: &'a [Value],
    binding: Option<&Value>,
    choice: GatewayChoice<'_>,
    connector: &str,
    network: &str,
) -> Result<Option<&'a Value>> {
    let managed = |gateway: &Value| gateway["spec"]["contractVersion"] == "managed-network-v1";
    let in_scope = |gateway: &Value| {
        gateway["spec"]["networkRef"] == network
            || (managed(gateway) && gateway["spec"]["networkRef"].is_null())
    };
    let designated = |gateway: &Value| {
        gateway["metadata"]["labels"]["policy.connect.datum.net/default-gateway"] == "true"
    };
    let named = |name: &str| {
        items
            .iter()
            .find(|gateway| gateway["metadata"]["name"] == name)
    };
    let eligible = |gateway: &'a Value| {
        if !in_scope(gateway) {
            return Err(Error::Ownership(format!(
                "gateway does not belong to network {network:?}"
            )));
        }
        available_gateway(gateway).map(Some)
    };
    if let Some(binding) = binding {
        let spec = &binding["spec"];
        let name = string(binding, "/spec/gatewayRef")?;
        if spec["connectorRef"] != connector
            || (!spec["networkRef"].is_null() && spec["networkRef"] != network)
            || matches!(choice, GatewayChoice::Explicit(requested) if requested != name)
        {
            return Err(Error::Ownership(format!(
                "existing binding conflicts with join; leave {network} before changing gateways"
            )));
        }
        let gateway = named(&name).ok_or_else(|| Error::NotFound(format!("existing binding references missing gateway {name:?}; leave before changing gateways")))?;
        if !binding_matches_network(spec, gateway, network) {
            return Err(Error::Ownership("binding networkRef mismatch".into()));
        }
        return eligible(gateway);
    }
    if let Some(name) = choice.name() {
        if let Some(gateway) = named(name) {
            return eligible(gateway);
        }
        if matches!(choice, GatewayChoice::Explicit(_)) {
            return Err(Error::NotFound(format!(
                "requested gateway {name:?} not found in project"
            )));
        }
    }
    let mut defaults = items
        .iter()
        .filter(|gateway| designated(gateway) && (!managed(gateway) || in_scope(gateway)));
    if let Some(default) = defaults.next() {
        if defaults.next().is_some() {
            return Err(Error::Unsupported(
                "ambiguous project default; specify --gateway NAME".into(),
            ));
        }
        if !managed(default) {
            return Err(Error::Unsupported(
                "project default is not a managed gateway; specify --gateway NAME".into(),
            ));
        }
        return eligible(default);
    }
    let mut candidates = items
        .iter()
        .filter(|gateway| managed(gateway) && in_scope(gateway));
    let only = candidates.next();
    if candidates.next().is_some() {
        return Err(Error::Unsupported(
            "multiple managed gateways and no designated default; specify --gateway NAME".into(),
        ));
    }
    if only.is_none() && items.iter().any(managed) {
        return Err(Error::NotFound(format!(
            "no managed gateway for network {network:?}"
        )));
    }
    only.map(available_gateway).transpose()
}

fn network_binding_name(network: &str, connector: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut digest = Sha256::new();
    digest.update(network.as_bytes());
    digest.update([0]);
    digest.update(connector.as_bytes());
    let hash = digest.finalize();
    format!(
        "binding-{}",
        hash[..8]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    )
}

// Admission may insert defaults. Compare every field we own, without treating
// additional server fields as drift or removing them during reconciliation.
fn contains_intent(actual: &Value, desired: &Value) -> bool {
    match (actual, desired) {
        (Value::Object(a), Value::Object(d)) => d
            .iter()
            .all(|(key, value)| a.get(key).is_some_and(|a| contains_intent(a, value))),
        (Value::Array(a), Value::Array(d)) => {
            a.len() == d.len() && a.iter().zip(d).all(|(a, d)| contains_intent(a, d))
        }
        _ => actual == desired,
    }
}

fn validate_name(name: &str) -> Result<()> {
    crate::TunnelId::try_from(name).map_err(|_| Error::Invalid("invalid resource name".into()))?;
    Ok(())
}

#[cfg(test)]
mod validation_tests {
    use super::*;
    #[test]
    fn rejects_unsafe_credential_destinations() {
        for url in [
            "http://example.com",
            "https://user:secret@example.com",
            "https://example.com?token=secret",
            "file:///tmp/token",
        ] {
            assert!(validate_url(url).is_err());
        }
        assert!(validate_url("https://api.datum.net").is_ok());
        assert!(validate_url("http://127.0.0.1:1234").is_ok());
    }
    #[test]
    fn rejects_resource_path_traversal() {
        for name in ["../other", "a/b", "", "a?x=y"] {
            assert!(validate_name(name).is_err());
        }
    }
}
