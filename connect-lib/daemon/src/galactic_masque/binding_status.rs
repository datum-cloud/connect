//! Connection details published in `ConnectNetworkBinding` status.
//!
//! A control plane that authorizes the Connector's device key on the gateway
//! publishes the non-secret connection details in the binding's status. They
//! mirror the credential broker's descriptor without its credential and
//! expiry. An older control plane publishes no transport there, and the
//! daemon asks the credential broker instead.
//!
//! The status field names live in the serde structs below and nowhere else.

use chrono::{DateTime, Utc};
use ipnet::Ipv6Net;
use serde::Deserialize;
use serde_json::Value;
use thiserror::Error;

use super::{ConnectionDescriptor, DescriptorError, GatewayAuth, NetworkPlan, TransportDescriptor};

/// The part of `ConnectNetworkBinding.status` the daemon reads. Other status
/// members are ignored so the control plane can add to it.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishedStatus {
    /// The revision under the broker descriptor's name, if the status ever
    /// carries it; `effectivePolicyRevision` is what the controller sets.
    policy_revision: Option<String>,
    effective_policy_revision: Option<String>,
    network_plan: Option<PublishedNetworkPlan>,
    transport: Option<PublishedTransport>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishedNetworkPlan {
    resolver_intent: Option<super::resolver::ResolverIntent>,
    expected_prefix: Ipv6Net,
    destination_prefixes: Vec<Ipv6Net>,
    mtu: u16,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct PublishedTransport {
    #[serde(rename = "type")]
    kind: String,
    authority: String,
    vpc_selector: String,
    transports: Vec<String>,
}

/// Where the daemon gets the details it needs to dial a managed gateway.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ConnectionSource {
    /// The binding status publishes them; the daemon signs with its
    /// Connector key and never calls the credential broker.
    BindingStatus,
    /// The binding status publishes no transport (an older control plane);
    /// the daemon asks the credential broker for a descriptor.
    CredentialBroker,
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum BindingStatusError {
    #[error("status does not match the published connection details: {0}")]
    Malformed(String),
    #[error("status publishes a transport but no {0}")]
    Missing(&'static str),
    #[error(transparent)]
    Descriptor(#[from] DescriptorError),
}

/// Choose the source for a binding's status. The published `transport` is the
/// one deciding member: a status that has it must be complete, and is never
/// silently replaced by a broker credential.
pub fn connection_source(status: &Value) -> ConnectionSource {
    match status.get("transport") {
        Some(transport) if !transport.is_null() => ConnectionSource::BindingStatus,
        _ => ConnectionSource::CredentialBroker,
    }
}

/// Map a binding's status to the plan the daemon dials and verifies, signing
/// with the Connector's device key.
///
/// This is the only place that turns published status into a descriptor.
pub fn descriptor_from_binding_status(
    binding: &str,
    status: &Value,
    connector_key: iroh::SecretKey,
    now: DateTime<Utc>,
) -> Result<ConnectionDescriptor, BindingStatusError> {
    let status = PublishedStatus::deserialize(status)
        .map_err(|error| BindingStatusError::Malformed(error.to_string()))?;
    let transport = status
        .transport
        .ok_or(BindingStatusError::Missing("transport"))?;
    let plan = status
        .network_plan
        .ok_or(BindingStatusError::Missing("networkPlan"))?;
    let descriptor = ConnectionDescriptor {
        binding: binding.to_owned(),
        policy_revision: status
            .policy_revision
            .or(status.effective_policy_revision)
            .ok_or(BindingStatusError::Missing("effectivePolicyRevision"))?,
        network_plan: NetworkPlan {
            resolver_intent: plan.resolver_intent,
            expected_prefix: plan.expected_prefix,
            destination_prefixes: plan.destination_prefixes,
            mtu: plan.mtu,
        },
        transport: TransportDescriptor {
            kind: transport.kind,
            authority: transport.authority,
            vpc_selector: transport.vpc_selector,
            transports: transport.transports,
            auth: GatewayAuth::ConnectorKey(connector_key),
        },
    };
    descriptor.validate(now)?;
    Ok(descriptor)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn published() -> Value {
        json!({
            "observedGeneration": 3,
            "selectedPlacementRef": "gateway-us-central-1",
            "conditions": [{"type": "Ready", "status": "True", "reason": "Authorized"}],
            "effectivePolicyRevision": "rev-7",
            "networkPlan": {
                "expectedPrefix": "fd20:0:27:10:1:1::/96",
                "destinationPrefixes": ["fd20:0:27::/48"],
                "mtu": 1280
            },
            "transport": {
                "type": "masque.connect.datum.net/v1",
                "authority": "gateway.example.com",
                "vpcSelector": "tenant/vpc",
                "transports": ["h3", "h2"]
            }
        })
    }

    fn map(status: &Value) -> Result<ConnectionDescriptor, BindingStatusError> {
        descriptor_from_binding_status(
            "laptop-production",
            status,
            iroh::SecretKey::generate(),
            Utc::now(),
        )
    }

    #[test]
    fn published_transport_selects_the_binding_status() {
        assert_eq!(
            connection_source(&published()),
            ConnectionSource::BindingStatus
        );
    }

    #[test]
    fn status_without_transport_selects_the_credential_broker() {
        // An older control plane already publishes a network plan summary
        // and conditions, but never a transport.
        let mut older = published();
        older.as_object_mut().unwrap().remove("transport");
        assert_eq!(
            connection_source(&older),
            ConnectionSource::CredentialBroker
        );
        older["transport"] = Value::Null;
        assert_eq!(
            connection_source(&older),
            ConnectionSource::CredentialBroker
        );
        assert_eq!(
            connection_source(&json!({})),
            ConnectionSource::CredentialBroker
        );
        assert_eq!(
            connection_source(&Value::Null),
            ConnectionSource::CredentialBroker
        );
    }

    #[test]
    fn maps_published_details_to_a_key_signed_descriptor() {
        let descriptor = map(&published()).unwrap();
        assert_eq!(descriptor.binding, "laptop-production");
        assert_eq!(descriptor.policy_revision, "rev-7");
        assert_eq!(
            descriptor.network_plan.expected_prefix,
            "fd20:0:27:10:1:1::/96".parse::<Ipv6Net>().unwrap()
        );
        assert_eq!(
            descriptor.network_plan.destination_prefixes,
            ["fd20:0:27::/48".parse::<Ipv6Net>().unwrap()]
        );
        assert_eq!(descriptor.network_plan.mtu, 1280);
        assert_eq!(descriptor.transport.authority, "gateway.example.com");
        assert_eq!(descriptor.transport.vpc_selector, "tenant/vpc");
        assert_eq!(descriptor.transport.transports, ["h3", "h2"]);
        assert!(matches!(
            descriptor.transport.auth,
            GatewayAuth::ConnectorKey(_)
        ));
        // A key session is never renewed and its key never reaches a log.
        assert_eq!(descriptor.transport.auth.expires_at(), None);
        assert!(format!("{descriptor:?}").contains("ConnectorKey([REDACTED])"));
    }

    #[test]
    fn expected_prefix_verification_is_unchanged() {
        let descriptor = map(&published()).unwrap();
        let routes = ["fd20:0:27::/48".parse().unwrap()];
        assert!(
            descriptor
                .verify_provider_plan("fd20:0:27:10:1:1::/96".parse().unwrap(), &routes)
                .is_ok()
        );
        assert_eq!(
            descriptor.verify_provider_plan("fd20:0:27:10:1:2::/96".parse().unwrap(), &routes),
            Err(DescriptorError::PrefixMismatch)
        );
    }

    #[test]
    fn a_published_transport_must_be_complete() {
        for member in ["networkPlan", "effectivePolicyRevision"] {
            let mut status = published();
            status.as_object_mut().unwrap().remove(member);
            assert_eq!(
                map(&status).unwrap_err(),
                BindingStatusError::Missing(member)
            );
        }
        // The broker descriptor's name for the revision is read too.
        let mut status = published();
        status
            .as_object_mut()
            .unwrap()
            .remove("effectivePolicyRevision");
        status["policyRevision"] = json!("rev-6");
        assert_eq!(map(&status).unwrap().policy_revision, "rev-6");
        let mut status = published();
        status["transport"]
            .as_object_mut()
            .unwrap()
            .remove("vpcSelector");
        assert!(matches!(
            map(&status),
            Err(BindingStatusError::Malformed(_))
        ));
    }

    #[test]
    fn published_details_pass_the_descriptor_checks() {
        let mut status = published();
        status["transport"]["type"] = json!("masque.connect.datum.net/v2");
        assert_eq!(
            map(&status).unwrap_err(),
            BindingStatusError::Descriptor(DescriptorError::UnsupportedTransport)
        );
        let mut status = published();
        status["networkPlan"]["mtu"] = json!(1400);
        assert_eq!(
            map(&status).unwrap_err(),
            BindingStatusError::Descriptor(DescriptorError::InvalidNetworkPlan)
        );
        // The gateway refuses a token whose audience is an IPv6 literal.
        let mut status = published();
        status["transport"]["authority"] = json!("[2001:db8::1]:443");
        assert_eq!(
            map(&status).unwrap_err(),
            BindingStatusError::Descriptor(DescriptorError::InvalidKeyTokenScope)
        );
    }
}
