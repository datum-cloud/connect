use std::{error::Error, net::Ipv6Addr, path::PathBuf, time::Duration};

use chrono::Utc;
use datum_connect_daemon::galactic_masque::{
    AttemptFailure, ConnectionDescriptor, ManagedSession, TransportPool,
    binding_status::{ConnectionSource, connection_source, descriptor_from_binding_status},
};
use serde::Deserialize;
use serde_json::json;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio_util::sync::CancellationToken;

type Result<T> = std::result::Result<T, Box<dyn Error>>;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Config {
    credential_urls: [String; 2],
    denied_credential_url: String,
    token_file: PathBuf,
    targets: [Ipv6Addr; 2],
    protocol: String,
}

async fn descriptor(
    http: &reqwest::Client,
    url: &str,
    token: &str,
) -> Result<ConnectionDescriptor> {
    let response = http.post(url).bearer_auth(token).send().await?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("credential API returned {}", response.status()).into());
    }
    if response
        .headers()
        .get("cache-control")
        .and_then(|value| value.to_str().ok())
        != Some("no-store")
    {
        return Err("credential API must return no-store".into());
    }
    let bytes = response.bytes().await?;
    if bytes.len() > 65536 {
        return Err("oversized descriptor".into());
    }
    Ok(ConnectionDescriptor::parse(&bytes, Utc::now())?)
}

async fn attach(
    pool: &TransportPool,
    descriptor: &ConnectionDescriptor,
    protocol: &str,
) -> Result<ManagedSession> {
    attempt(pool, descriptor, protocol)
        .await
        .map_err(|failure| format!("CONNECT-IP attachment failed: {failure:?}").into())
}

async fn attempt(
    pool: &TransportPool,
    descriptor: &ConnectionDescriptor,
    protocol: &str,
) -> std::result::Result<ManagedSession, AttemptFailure> {
    let cancel = CancellationToken::new();
    match protocol {
        "h3" => pool
            .connect_h3(descriptor, cancel)
            .await
            .map(ManagedSession::H3),
        "h2" => pool
            .connect_h2(descriptor, cancel)
            .await
            .map(ManagedSession::H2),
        "auto-h3" | "auto-h2" => {
            let session = pool.connect_preferred(descriptor, cancel).await?;
            let matches = matches!(
                (&session, protocol),
                (ManagedSession::H3(_), "auto-h3") | (ManagedSession::H2(_), "auto-h2")
            );
            if !matches {
                session.cancel();
                return Err(AttemptFailure::PlanMismatch);
            }
            Ok(session)
        }
        _ => Err(AttemptFailure::PlanMismatch),
    }
}

fn authorization_denied(failure: AttemptFailure) -> bool {
    matches!(failure, AttemptFailure::HttpStatus(401 | 403))
}

async fn require_denial(
    pool: &TransportPool,
    descriptor: &ConnectionDescriptor,
    protocol: &str,
) -> Result<()> {
    if descriptor
        .transport
        .auth
        .expires_at()
        .is_some_and(|expires| expires <= Utc::now() + chrono::Duration::seconds(30))
    {
        return Err("inconclusive denial: original credential expired or near expiry".into());
    }
    match attempt(pool, descriptor, protocol).await {
        Err(failure) if authorization_denied(failure) => {
            println!(
                "{}",
                json!({"event":"unattributed-connect-response", "protocol":protocol, "result":format!("{failure:?}"), "observedAt":Utc::now()})
            );
            Ok(())
        }
        Err(failure) => Err(format!("inconclusive denial: {failure:?}").into()),
        Ok(session) => {
            session.cancel();
            Err("unauthorized stream accepted".into())
        }
    }
}

fn identity(session: &ManagedSession) -> (usize, u64) {
    match session {
        ManagedSession::H3(value) => (value.connection_id(), value.stream_id()),
        ManagedSession::H2(value) => (value.connection_id(), u64::from(value.stream_id())),
    }
}

fn checksum(bytes: &[u8]) -> u16 {
    let mut sum = bytes
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum::<u32>();
    while sum >> 16 != 0 {
        sum = (sum & 65535) + (sum >> 16);
    }
    !(sum as u16)
}

fn echo(source: Ipv6Addr, target: Ipv6Addr, nonce: [u8; 16]) -> Vec<u8> {
    let mut packet = vec![0_u8; 64];
    packet[0] = 0x60;
    packet[4..6].copy_from_slice(&24_u16.to_be_bytes());
    packet[6] = 58;
    packet[7] = 64;
    packet[8..24].copy_from_slice(&source.octets());
    packet[24..40].copy_from_slice(&target.octets());
    packet[40] = 128;
    packet[44..48].copy_from_slice(&nonce[..4]);
    packet[48..64].copy_from_slice(&nonce);
    let mut pseudo = packet[8..40].to_vec();
    pseudo.extend_from_slice(&24_u32.to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, 58]);
    pseudo.extend_from_slice(&packet[40..]);
    packet[42..44].copy_from_slice(&checksum(&pseudo).to_be_bytes());
    packet
}

async fn ping(
    session: &ManagedSession,
    descriptor: &ConnectionDescriptor,
    target: Ipv6Addr,
) -> Result<()> {
    let observed = session.observed();
    let plan = descriptor.verify_provider_plan(observed.assigned, &observed.advertised)?;
    if !plan.routes.iter().any(|route| route.contains(&target)) {
        return Err("target outside authorized routes".into());
    }
    let nonce = rand::random::<[u8; 16]>();
    let request = echo(plan.host_address, target, nonce);
    session
        .send(request.clone())
        .await
        .map_err(|_| "packet send failed")?;
    tokio::time::timeout(Duration::from_secs(8), async {
        while let Some(packet) = session.recv().await {
            if packet.len() != 64
                || packet[0] >> 4 != 6
                || packet[4..8] != [0, 24, 58, packet[7]]
                || packet[40..42] != [129, 0]
            {
                continue;
            }
            if packet[8..24] != target.octets()
                || packet[24..40] != plan.host_address.octets()
                || packet[44..64] != request[44..64]
            {
                continue;
            }
            let mut pseudo = packet[8..40].to_vec();
            pseudo.extend_from_slice(&24_u32.to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 58]);
            pseudo.extend_from_slice(&packet[40..]);
            if checksum(&pseudo) == 0 {
                let encode = |bytes: &[u8]| bytes.iter().map(|byte| format!("{byte:02x}")).collect::<String>();
                println!("{}", json!({"event":"icmpv6-echo-reply", "protocol":session.transport(), "clientTransportId":identity(session).0, "streamId":identity(session).1, "observedAt":Utc::now(), "requestHex":encode(&request), "replyHex":encode(&packet)}));
                return Ok(());
            }
        }
        Err::<(), Box<dyn Error>>("stream ended before echo reply".into())
    })
    .await
    .map_err(|_| "echo reply timeout")?
}

fn evidence(phase: &str, protocol: &str, sessions: &[ManagedSession; 2]) {
    let identities = sessions.iter().map(identity).collect::<Vec<_>>();
    println!(
        "{}",
        json!({"phase": phase, "protocol": protocol, "observedAt": Utc::now(), "sameConnection": identities[0].0 == identities[1].0, "clientTransportIds": [identities[0].0, identities[1].0], "streamIds": [identities[0].1, identities[1].1]})
    );
}

fn cancel_recorded(session: &ManagedSession) {
    let (connection, stream) = identity(session);
    println!(
        "{}",
        json!({"event":"client-cancel-start", "protocol":session.transport(), "clientTransportId":connection, "streamId":stream, "atMs":Utc::now().timestamp_millis()})
    );
    session.cancel();
}

fn broker_observation(status: reqwest::StatusCode) -> serde_json::Value {
    json!({"event":"credential-response", "source":"broker", "bindingSlot":"C", "httpStatus":status.as_u16(), "observedAt":Utc::now()})
}

async fn confirm(
    lines: &mut tokio::io::Lines<BufReader<tokio::io::Stdin>>,
    expected: &str,
) -> Result<()> {
    eprintln!(
        "Operator: perform {expected}; type exactly {expected} after observed reconciliation."
    );
    if lines.next_line().await?.as_deref() != Some(expected) {
        return Err("operator phase not confirmed".into());
    }
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let result = run().await;
    if result.is_err() {
        eprintln!(
            "Qualification failed/incomplete. Sessions cancel on drop. Infra must disable and clean isolated fixtures using retained receipts; do not erase fences/ledgers or treat earlier phases as a complete run."
        );
    }
    result
}

async fn run() -> Result<()> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: managed-gateway-e2e CONFIG.json")?;
    if path == "--central-echo" {
        return central_echo().await;
    }
    if path == "--key-auth" {
        return key_auth().await;
    }
    let mut config: Config = serde_json::from_slice(&std::fs::read(&path)?)?;
    if !matches!(
        config.protocol.as_str(),
        "h2" | "h3" | "auto-h3" | "auto-h2"
    ) {
        return Err("protocol must be h2, h3, auto-h3 or auto-h2".into());
    }
    for url in config
        .credential_urls
        .iter()
        .chain(std::iter::once(&config.denied_credential_url))
    {
        let url = url::Url::parse(url)?;
        if url.scheme() != "https"
            || !url.username().is_empty()
            || url.password().is_some()
            || url.query().is_some()
            || url.fragment().is_some()
        {
            return Err("credential URL must be plain HTTPS without query/userinfo".into());
        }
    }
    let token = std::fs::read_to_string(config.token_file)?;
    let http = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let mut descriptors = [
        descriptor(&http, &config.credential_urls[0], token.trim()).await?,
        descriptor(&http, &config.credential_urls[1], token.trim()).await?,
    ];
    if descriptors[0].binding == descriptors[1].binding
        || descriptors[0].transport.authority != descriptors[1].transport.authority
        || descriptors[0].transport.vpc_selector == descriptors[1].transport.vpc_selector
    {
        return Err("requires distinct bindings/VPCs on the same authority".into());
    }
    if descriptors[0]
        .network_plan
        .destination_prefixes
        .iter()
        .any(|first| {
            descriptors[1]
                .network_plan
                .destination_prefixes
                .iter()
                .any(|second| {
                    first.contains(&second.network()) || second.contains(&first.network())
                })
        })
    {
        return Err("overlapping local route contexts are not qualified".into());
    }
    let mut pool = TransportPool::default();
    let mut sessions = [
        attach(&pool, &descriptors[0], &config.protocol).await?,
        attach(&pool, &descriptors[1], &config.protocol).await?,
    ];
    if identity(&sessions[0]).0 != identity(&sessions[1]).0
        || identity(&sessions[0]).1 == identity(&sessions[1]).1
    {
        return Err("streams did not share exactly one transport".into());
    }
    for index in 0..2 {
        ping(&sessions[index], &descriptors[index], config.targets[index]).await?;
    }
    evidence("two-vpc-packets", &config.protocol, &sessions);
    let mut replay = descriptors[0].clone();
    replay.transport.vpc_selector = descriptors[1].transport.vpc_selector.clone();
    require_denial(&pool, &replay, &config.protocol).await?;
    evidence(
        "cross-vpc-response-unattributed",
        &config.protocol,
        &sessions,
    );
    let denied = http
        .post(&config.denied_credential_url)
        .bearer_auth(token.trim())
        .send()
        .await?;
    println!("{}", broker_observation(denied.status()));
    if denied.status() != reqwest::StatusCode::FORBIDDEN {
        return Err("out-of-policy third binding did not return Forbidden".into());
    }
    for index in 0..2 {
        ping(&sessions[index], &descriptors[index], config.targets[index]).await?;
    }
    evidence(
        "third-binding-broker-forbidden-siblings-alive",
        &config.protocol,
        &sessions,
    );
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    confirm(&mut lines, "binding-a-revoked").await?;
    if ping(&sessions[0], &descriptors[0], config.targets[0])
        .await
        .is_ok()
    {
        return Err("revoked binding still forwards or reconnects".into());
    }
    require_denial(&pool, &descriptors[0], &config.protocol).await?;
    ping(&sessions[1], &descriptors[1], config.targets[1]).await?;
    evidence(
        "binding-revoked-b-alive-a-stop-unqualified",
        &config.protocol,
        &sessions,
    );
    confirm(&mut lines, "binding-a-restored").await?;
    cancel_recorded(&sessions[0]);
    descriptors[0] = descriptor(&http, &config.credential_urls[0], token.trim()).await?;
    sessions[0] = attach(&pool, &descriptors[0], &config.protocol).await?;
    if identity(&sessions[0]).0 != identity(&sessions[1]).0 {
        return Err("restored attachment did not reuse surviving transport".into());
    }
    for index in 0..2 {
        ping(&sessions[index], &descriptors[index], config.targets[index]).await?;
    }
    evidence("binding-restored", &config.protocol, &sessions);
    confirm(&mut lines, "network-a-recreated").await?;
    if ping(&sessions[0], &descriptors[0], config.targets[0])
        .await
        .is_ok()
    {
        return Err("old network incarnation still authorizes".into());
    }
    require_denial(&pool, &descriptors[0], &config.protocol).await?;
    let stale = http
        .post(&config.credential_urls[0])
        .bearer_auth(token.trim())
        .send()
        .await?;
    if stale.status() != reqwest::StatusCode::FORBIDDEN {
        return Err("old binding minted after network recreation".into());
    }
    ping(&sessions[1], &descriptors[1], config.targets[1]).await?;
    evidence(
        "network-recreated-b-alive-a-stop-unqualified",
        &config.protocol,
        &sessions,
    );
    confirm(&mut lines, "binding-a-rebound").await?;
    config.targets = serde_json::from_slice::<Config>(&std::fs::read(&path)?)?.targets;
    cancel_recorded(&sessions[0]);
    descriptors[0] = descriptor(&http, &config.credential_urls[0], token.trim()).await?;
    sessions[0] = attach(&pool, &descriptors[0], &config.protocol).await?;
    for index in 0..2 {
        ping(&sessions[index], &descriptors[index], config.targets[index]).await?;
    }
    evidence("network-rebound", &config.protocol, &sessions);
    confirm(&mut lines, "certificate-rotated").await?;
    for session in &sessions {
        session.cancel();
    }
    pool = TransportPool::default();
    for index in 0..2 {
        descriptors[index] =
            descriptor(&http, &config.credential_urls[index], token.trim()).await?;
        sessions[index] = attach(&pool, &descriptors[index], &config.protocol).await?;
        ping(&sessions[index], &descriptors[index], config.targets[index]).await?;
    }
    if identity(&sessions[0]).0 != identity(&sessions[1]).0 {
        return Err("rotated streams did not share fresh transport".into());
    }
    evidence("fresh-tls-after-rotation", &config.protocol, &sessions);
    confirm(&mut lines, "endpoint-disabled").await?;
    for index in 0..2 {
        if ping(&sessions[index], &descriptors[index], config.targets[index])
            .await
            .is_ok()
        {
            return Err("disabled endpoint still forwards".into());
        }
    }
    evidence(
        "endpoint-disabled-stream-stops-unqualified",
        &config.protocol,
        &sessions,
    );
    let reconnect = require_denial(&pool, &descriptors[1], &config.protocol).await;
    for session in &sessions {
        cancel_recorded(session);
    }
    reconnect?;
    Err("unqualified: client did not observe a stream-specific C denial or authoritative per-stream stops; retain provider evidence".into())
}

async fn central_echo() -> Result<()> {
    let mut args = std::env::args().skip(2);
    let authority = args.next().ok_or("expected public MASQUE authority")?;
    let token_file = args.next().ok_or("expected private staging bearer file")?;
    let protocol = args.next().ok_or("expected h3 or h2")?;
    if args.next().is_some() || !matches!(protocol.as_str(), "h3" | "h2") {
        return Err("usage: --central-echo PUBLIC_AUTHORITY PRIVATE_TOKEN_FILE h3|h2".into());
    }
    const ENDPOINT: &str = "https://api.staging.env.datum.net/apis/resourcemanager.miloapis.com/v1alpha1/projects/connect-managed-e2e-staging/control-plane/apis/connect.datumapis.com/v1alpha1/namespaces/default/connectnetworkbindings/edge-unattended-echo/connection-credentials";
    let http = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;
    let token = std::fs::read_to_string(token_file)?;
    let descriptor = descriptor(&http, ENDPOINT, token.trim()).await?;
    if descriptor.binding != "edge-unattended-echo"
        || descriptor.transport.authority != authority
        || descriptor.transport.vpc_selector
            != "ns-bee041c3-253b-4203-a305-d72939151d33/default-us-central-1"
    {
        return Err("credential scope differs from authorized central fixture".into());
    }
    let session = attach(&TransportPool::default(), &descriptor, &protocol).await?;
    let target = "fd20:0:4c::1:0:0".parse()?;
    ping(&session, &descriptor, target).await?;
    let denied = http.post(ENDPOINT).send().await?.status();
    if !matches!(denied.as_u16(), 401 | 403) {
        return Err(
            format!("anonymous broker attempt returned {denied}; no denial established").into(),
        );
    }
    println!(
        "{}",
        json!({"event":"anonymous-broker-denied","status":denied.as_u16()})
    );
    ping(&session, &descriptor, target).await?;
    cancel_recorded(&session);
    Ok(())
}

const KEY_AUTH_USAGE: &str = "usage: --key-auth API_ORIGIN PROJECT BINDING CONNECTOR_KEY_FILE TARGET h3|h2|auto-h3|auto-h2 (project API bearer in DATUM_ACCESS_TOKEN)";
const READY_TIMEOUT: Duration = Duration::from_secs(120);

/// `Ok` when the binding reports `Ready=True` for its current generation;
/// otherwise what it reports instead, including the Ready reason.
fn binding_ready(binding: &serde_json::Value) -> std::result::Result<(), String> {
    let generation = binding["metadata"]["generation"].as_u64();
    let Some(ready) = binding["status"]["conditions"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|condition| condition["type"] == "Ready")
    else {
        return Err("no Ready condition reported yet".into());
    };
    if ready["status"] == "True"
        && generation.is_some()
        && ready["observedGeneration"].as_u64() == generation
    {
        return Ok(());
    }
    Err(format!(
        "Ready={}, reason {}: {} (observed generation {}, current {})",
        ready["status"].as_str().unwrap_or("Unknown"),
        ready["reason"].as_str().unwrap_or("none given"),
        ready["message"].as_str().unwrap_or(""),
        ready["observedGeneration"],
        binding["metadata"]["generation"],
    ))
}

async fn project_get(
    http: &reqwest::Client,
    base: &str,
    token: &str,
    plural: &str,
    name: &str,
) -> Result<serde_json::Value> {
    let response = http
        .get(format!("{base}/{plural}/{name}"))
        .bearer_auth(token)
        .send()
        .await?;
    if response.status() != reqwest::StatusCode::OK {
        return Err(format!("reading {plural}/{name} returned {}", response.status()).into());
    }
    Ok(response.json().await?)
}

/// Round trip with the Connector's device key: read the connection details
/// the binding publishes in its status, open CONNECT-IP with a signed token,
/// and exchange ICMPv6 echo. No credential broker and no gateway secret.
async fn key_auth() -> Result<()> {
    let args = std::env::args().skip(2).collect::<Vec<_>>();
    let [origin, project, binding, key_file, target, protocol] = args.as_slice() else {
        return Err(KEY_AUTH_USAGE.into());
    };
    if !matches!(protocol.as_str(), "h2" | "h3" | "auto-h3" | "auto-h2") {
        return Err(KEY_AUTH_USAGE.into());
    }
    let target: Ipv6Addr = target.parse()?;
    let origin = url::Url::parse(origin)?;
    if origin.scheme() != "https" || origin.path() != "/" || origin.query().is_some() {
        return Err("API_ORIGIN must be a plain https origin".into());
    }
    let valid_name = |name: &str| {
        !name.is_empty()
            && name.bytes().all(|byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
            })
    };
    if !valid_name(project) || !valid_name(binding) {
        return Err("PROJECT and BINDING must be resource names".into());
    }
    let token = std::env::var("DATUM_ACCESS_TOKEN")
        .map_err(|_| "set DATUM_ACCESS_TOKEN to a project API bearer for reading the binding")?;
    // The daemon's own key file: 32 raw bytes, the Ed25519 secret whose
    // public half the Connector publishes as spec.publicKey.
    let key: [u8; 32] = std::fs::read(key_file)?
        .try_into()
        .map_err(|_| "CONNECTOR_KEY_FILE must hold a 32-byte Connector key")?;
    let key = iroh::SecretKey::from_bytes(&key);
    let public_key = key.public().to_string();
    let base = format!(
        "{}/apis/resourcemanager.miloapis.com/v1alpha1/projects/{project}/control-plane/apis/connect.datumapis.com/v1alpha1/namespaces/default",
        origin.as_str().trim_end_matches('/')
    );
    let http = reqwest::Client::builder()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(15))
        .build()?;

    let started = tokio::time::Instant::now();
    let resource = loop {
        let resource = project_get(
            &http,
            &base,
            token.trim(),
            "connectnetworkbindings",
            binding,
        )
        .await?;
        match binding_ready(&resource) {
            Ok(()) => break resource,
            Err(state) if started.elapsed() >= READY_TIMEOUT => {
                return Err(format!(
                    "ConnectNetworkBinding {binding} was not Ready after {}s: {state}",
                    READY_TIMEOUT.as_secs()
                )
                .into());
            }
            Err(_) => tokio::time::sleep(Duration::from_secs(2)).await,
        }
    };
    let status = &resource["status"];
    if connection_source(status) != ConnectionSource::BindingStatus {
        return Err(format!(
            "ConnectNetworkBinding {binding} is Ready but publishes no transport in its status; this control plane still needs the credential broker mode"
        )
        .into());
    }
    let connector = resource["spec"]["connectorRef"]
        .as_str()
        .ok_or("binding has no connectorRef")?;
    let published = project_get(&http, &base, token.trim(), "connectors", connector).await?;
    if published["spec"]["publicKey"] != public_key {
        return Err(format!(
            "CONNECTOR_KEY_FILE holds key {public_key}, but Connector {connector} publishes {}",
            published["spec"]["publicKey"]
        )
        .into());
    }
    let descriptor = descriptor_from_binding_status(binding, status, key, Utc::now())?;
    println!(
        "{}",
        json!({"event":"binding-status-read", "binding":binding, "connector":connector, "connectorKey":public_key, "authority":descriptor.transport.authority, "vpcSelector":descriptor.transport.vpc_selector, "expectedPrefix":descriptor.network_plan.expected_prefix, "observedAt":Utc::now()})
    );

    // Two attachments in turn: each signs its own token, and the second one
    // shows a reconnect is accepted without anything being renewed.
    let pool = TransportPool::default();
    for attempt in ["first-connect", "reconnect"] {
        let session = match self::attempt(&pool, &descriptor, protocol).await {
            Ok(session) => session,
            Err(failure) if authorization_denied(failure) => {
                return Err(format!(
                    "gateway does not authorize Connector key {public_key} for this VPC on {attempt}: {failure:?}"
                )
                .into());
            }
            Err(failure) => {
                return Err(format!("CONNECT-IP {attempt} failed: {failure:?}").into());
            }
        };
        ping(&session, &descriptor, target).await?;
        println!(
            "{}",
            json!({"event":"key-auth-round-trip", "attempt":attempt, "protocol":session.transport(), "streamId":identity(&session).1, "observedAt":Utc::now()})
        );
        cancel_recorded(&session);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binding_readiness_reports_the_ready_reason() {
        let ready = json!({"metadata":{"generation":2},"status":{"conditions":[{"type":"Ready","status":"True","reason":"Authorized","observedGeneration":2}]}});
        assert_eq!(binding_ready(&ready), Ok(()));
        let stale = json!({"metadata":{"generation":3},"status":{"conditions":[{"type":"Ready","status":"True","reason":"Authorized","observedGeneration":2}]}});
        assert!(binding_ready(&stale).is_err());
        let waiting = json!({"metadata":{"generation":2},"status":{"conditions":[{"type":"Ready","status":"False","reason":"GatewayNotAuthorized","message":"key not yet authorized","observedGeneration":2}]}});
        let state = binding_ready(&waiting).unwrap_err();
        assert!(state.contains("GatewayNotAuthorized") && state.contains("key not yet authorized"));
        assert!(
            binding_ready(&json!({}))
                .unwrap_err()
                .contains("no Ready condition")
        );
    }

    #[test]
    fn unavailable_infrastructure_is_not_authorization_denial() {
        for failure in [
            AttemptFailure::Connectivity,
            AttemptFailure::TlsIdentity,
            AttemptFailure::PlanMismatch,
            AttemptFailure::HttpStatus(500),
            AttemptFailure::HttpStatus(503),
            AttemptFailure::HttpStatus(421),
            AttemptFailure::HttpStatus(404),
            AttemptFailure::HttpStatus(410),
        ] {
            assert!(!authorization_denied(failure));
        }
        assert!(authorization_denied(AttemptFailure::HttpStatus(401)));
        assert!(authorization_denied(AttemptFailure::HttpStatus(403)));
    }

    #[test]
    fn broker_forbidden_has_no_transport_attribution() {
        let observation = broker_observation(reqwest::StatusCode::FORBIDDEN);
        assert_eq!(observation["source"], "broker");
        assert_eq!(observation["httpStatus"], 403);
        for key in ["streamID", "connectionID", "connectStatus"] {
            assert!(observation.get(key).is_none());
        }
    }

    #[test]
    fn icmpv6_echo_has_valid_pseudoheader_checksum() {
        let packet = echo(
            "fd00::1".parse().unwrap(),
            "fd00::2".parse().unwrap(),
            [42; 16],
        );
        let mut pseudo = packet[8..40].to_vec();
        pseudo.extend_from_slice(&24_u32.to_be_bytes());
        pseudo.extend_from_slice(&[0, 0, 0, 58]);
        pseudo.extend_from_slice(&packet[40..]);
        assert_eq!(checksum(&pseudo), 0);
    }
}
