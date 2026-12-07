use super::*;
use http::Response;
use rustls::pki_types::PrivatePkcs8KeyDer;
use std::sync::atomic::{AtomicUsize, Ordering};

fn tls() -> (rustls::ServerConfig, rustls::RootCertStore) {
    let certified =
        rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certified.cert.der().clone()).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_protocol_versions(&[&rustls::version::TLS13])
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![certified.cert.der().clone()],
        PrivatePkcs8KeyDer::from(certified.key_pair.serialize_der()).into(),
    )
    .unwrap();
    (server, roots)
}

fn broker(credential: &str, lifetime: chrono::Duration) -> GatewayAuth {
    GatewayAuth::BrokerCredential {
        credential: SensitiveCredential(credential.into()),
        expires_at: Utc::now() + lifetime,
    }
}

fn descriptor(authority: &str, network: u16) -> ConnectionDescriptor {
    ConnectionDescriptor {
        binding: format!("binding-{network}"),
        policy_revision: "policy".into(),
        network_plan: NetworkPlan {
            resolver_intent: None,
            expected_prefix: format!("fd00:{network}::/96").parse().unwrap(),
            destination_prefixes: vec![format!("fd00:{network}::/48").parse().unwrap()],
            mtu: 1280,
        },
        transport: TransportDescriptor {
            kind: TRANSPORT_TYPE.into(),
            authority: authority.into(),
            vpc_selector: format!("internal/vpc-{network}"),
            auth: broker(
                &format!("credential-{network}"),
                chrono::Duration::minutes(5),
            ),
            transports: vec!["h3".into(), "h2".into()],
        },
    }
}

/// The device the fixture gateway authorizes for VPC 2.
fn connector_key() -> iroh::SecretKey {
    iroh::SecretKey::from_bytes(&[7; 32])
}

fn key_descriptor(authority: &str, key: iroh::SecretKey) -> ConnectionDescriptor {
    let mut descriptor = descriptor(authority, 2);
    descriptor.transport.auth = GatewayAuth::ConnectorKey(key);
    descriptor.validate(Utc::now()).unwrap();
    descriptor
}

/// Check a Connector key token the way the gateway does: the signature of
/// the authorized key over `dck1.<payload>`, the VPC of this request, the
/// dialed host, a live validity window, and a nonce never seen before.
fn key_authorized(vpc: &str, bearer: &str) -> Option<u16> {
    use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
    static SEEN: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());
    let (signed, signature) = bearer.rsplit_once('.')?;
    let payload = URL_SAFE_NO_PAD
        .decode(signed.strip_prefix(key_token::PREFIX)?)
        .ok()?;
    let signature: [u8; 64] = URL_SAFE_NO_PAD.decode(signature).ok()?.try_into().ok()?;
    let key = connector_key().public();
    key.verify(signed.as_bytes(), &iroh::Signature::from_bytes(&signature))
        .ok()?;
    let claims: serde_json::Value = serde_json::from_slice(&payload).ok()?;
    let now = Utc::now().timestamp();
    let (issued, expires) = (claims["iat"].as_i64()?, claims["exp"].as_i64()?);
    let nonce = claims["nonce"].as_str()?.to_owned();
    let mut seen = SEEN.lock().unwrap();
    if claims["key"] != key.to_string()
        || claims["vpc"] != vpc
        || vpc != "internal/vpc-2"
        || claims["aud"] != "127.0.0.1"
        || issued > now + 60
        || now >= expires + 60
        || !(1..=300).contains(&(expires - issued))
        || seen.contains(&nonce)
    {
        return None;
    }
    seen.push(nonce);
    Some(2)
}

fn authorized(request: &Request<impl Sized>) -> Option<u16> {
    let header = |name: &str| {
        request
            .headers()
            .get(name)
            .and_then(|value| value.to_str().ok())
    };
    if header("Galactic-VPC") == Some("internal/vpc-1")
        && (header("authorization").is_some_and(|value| value.starts_with("Bearer dns-short:"))
            || matches!(
                header("authorization"),
                Some("Bearer dns-valid" | "Bearer dns-duplicate" | "Bearer dns-legacy")
            ))
    {
        return Some(1);
    }
    if let Some(bearer) = header("authorization").and_then(|value| value.strip_prefix("Bearer "))
        && bearer.starts_with(key_token::PREFIX)
    {
        return key_authorized(header("Galactic-VPC")?, bearer);
    }
    (1..=2).find(|network| {
        request
            .headers()
            .get("Galactic-VPC")
            .and_then(|value| value.to_str().ok())
            == Some(format!("internal/vpc-{network}").as_str())
            && request
                .headers()
                .get("authorization")
                .and_then(|value| value.to_str().ok())
                == Some(format!("Bearer credential-{network}").as_str())
    })
}

fn keyed_refusal(request: &Request<impl Sized>, attempts: &AtomicUsize) -> Option<Response<()>> {
    if !request
        .headers()
        .get("authorization")?
        .to_str()
        .ok()?
        .starts_with("Bearer dck1.")
        || attempts.fetch_add(1, Ordering::SeqCst) >= 2
    {
        return None;
    }
    Some(
        Response::builder()
            .status(503)
            .header("retry-after", "1")
            .body(())
            .unwrap(),
    )
}

const DNS_HOST: &str = "fd33::53/128";

#[cfg(target_os = "linux")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires linux-resolver-guest.py's isolated Linux network and helper"]
async fn linux_guest_managed_activation() {
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixDatagram;
    let bridge = UnixDatagram::bind("/run/bridge/client").unwrap();
    bridge.connect("/run/bridge/gateway").unwrap();
    let (mut tls, roots) = tls();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let authority = "127.0.0.1:14444";
    let listener = tokio::net::TcpListener::bind(authority).await.unwrap();
    let withdraw = CancellationToken::new();
    let withdrawn = withdraw.clone();
    let server = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
            .accept(tcp)
            .await
            .unwrap();
        let mut builder = h2::server::Builder::new();
        builder.enable_connect_protocol();
        let mut connection = builder.handshake::<_, Bytes>(tls).await.unwrap();
        let (request, mut respond) = connection.accept().await.unwrap().unwrap();
        assert_eq!(authorized(&request), Some(1));
        let (response, _) = serving_response(&request, 1);
        let initial = plans_for_route(1, true, "fd00:1:0:1::/64".parse().unwrap());
        let mut outgoing = respond.send_response(response, false).unwrap();
        outgoing.send_data(initial, false).unwrap();
        let mut incoming = request.into_body();
        let mut buffered = BytesMut::new();
        let mut packet = [0; 1500];
        let driver = tokio::spawn(async move { while connection.accept().await.is_some() {} });
        loop {
            tokio::select! {
                _=withdrawn.cancelled()=>{outgoing.send_data(encode_capsule(3,&[]),false).unwrap();break;},
                capsule=next_h2_capsule(&mut incoming,&mut buffered)=>{let Ok((0,payload))=capsule else{break;};bridge.send(&payload[1..]).await.unwrap();},
                result=bridge.recv(&mut packet[1..])=>{let count=result.unwrap();outgoing.send_data(encode_capsule(0,&packet[..count+1]),false).unwrap();},
            }
        }
        let _ = tokio::time::timeout(std::time::Duration::from_secs(2), incoming.data()).await;
        driver.abort();
    });
    let pool = TransportPool {
        roots,
        ..TransportPool::default()
    };
    let mut desc = descriptor(authority, 1);
    desc.network_plan.destination_prefixes = vec!["fd00:1:0:1::/64".parse().unwrap()];
    desc.transport.auth = broker("dns-valid", chrono::Duration::minutes(5));
    desc.network_plan.resolver_intent = Some(resolver::ResolverIntent {
        project: "project".into(),
        network: "network-1".into(),
        binding: desc.binding.clone(),
        policy_revision: desc.policy_revision.clone(),
        vpc_selector: desc.transport.vpc_selector.clone(),
        authority: authority.into(),
        host: DNS_HOST.parse().unwrap(),
        suffix: "vpc.test".into(),
        not_after: DNS_UNTIL.parse().unwrap(),
    });
    let session = open(&pool, "h2", &desc).await.unwrap();
    let attachment = activate(
        "project",
        "network-1",
        &desc.binding,
        "dc0000000003",
        &desc,
        session,
        CancellationToken::new(),
        Some(std::path::Path::new("/run/control.sock")),
        Arc::new(tokio::sync::Notify::new()),
        None,
        None,
        std::future::pending,
    )
    .await
    .unwrap();
    let address = tokio::time::timeout(std::time::Duration::from_secs(10), async {
        loop {
            if let Ok(mut addresses) = tokio::net::lookup_host(("app.vpc.test", 8080)).await
                && let Some(addr) = addresses.find(|addr| addr.is_ipv6())
            {
                break addr;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let mut tcp = tokio::net::TcpStream::connect(address).await.unwrap();
    let mut reply = [0; 10];
    tcp.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"backend-ok");
    withdraw.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while !attachment.is_finished() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    attachment.stop().await;
    server.await.unwrap();
}
const DNS_UNTIL: &str = "2099-01-01T00:00:00Z";

fn serving_response(request: &Request<impl Sized>, network: u16) -> (Response<()>, Bytes) {
    let mut result = Response::builder().header("capsule-protocol", "?1");
    let token = request.headers()["authorization"].to_str().unwrap();
    let short = token.strip_prefix("Bearer dns-short:");
    let dns = short.is_some() || matches!(token, "Bearer dns-valid" | "Bearer dns-duplicate");
    if dns {
        result = result
            .header("galactic-resolver-host", DNS_HOST)
            .header("galactic-resolver-not-after", short.unwrap_or(DNS_UNTIL));
    }
    if token == "Bearer dns-duplicate" {
        result = result.header("galactic-resolver-host", DNS_HOST);
    }
    (result.body(()).unwrap(), plans(network, dns))
}

fn plans(network: u16, dns: bool) -> Bytes {
    let route: Ipv6Net = format!("fd00:{network}::/48").parse().unwrap();
    plans_for_route(network, dns, route)
}

fn plans_for_route(network: u16, dns: bool, route: Ipv6Net) -> Bytes {
    let prefix: Ipv6Net = format!("fd00:{network}::/96").parse().unwrap();
    let mut assignment = vec![0, 6];
    assignment.extend_from_slice(&prefix.network().octets());
    assignment.push(96);
    let mut advertisement = vec![6];
    advertisement.extend_from_slice(&route.network().octets());
    advertisement.extend_from_slice(&route.broadcast().octets());
    advertisement.push(0);
    if dns {
        let host: Ipv6Net = DNS_HOST.parse().unwrap();
        advertisement.push(6);
        advertisement.extend_from_slice(&host.addr().octets());
        advertisement.extend_from_slice(&host.addr().octets());
        advertisement.push(0);
    }
    let mut result = encode_capsule(1, &assignment).to_vec();
    result.extend_from_slice(&encode_capsule(3, &advertisement));
    result.into()
}

fn packet(network: u16) -> Bytes {
    let mut packet = vec![0u8; 41];
    packet[0] = 0x60;
    packet[5] = 1;
    packet[6] = 59;
    packet[7] = 64;
    packet[8..24].copy_from_slice(
        &format!("fd00:{network}::1")
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet[24..40].copy_from_slice(
        &format!("fd00:{network}:0:1::1")
            .parse::<Ipv6Addr>()
            .unwrap()
            .octets(),
    );
    packet[40] = network as u8;
    packet.into()
}

fn reply(packet: Bytes) -> Bytes {
    let mut response = packet.to_vec();
    response[8..24].copy_from_slice(&packet[24..40]);
    response[24..40].copy_from_slice(&packet[8..24]);
    response.into()
}

async fn exchange(session: &ManagedSession, network: u16) {
    session.send(packet(network)).await.unwrap();
    let received = tokio::time::timeout(std::time::Duration::from_secs(3), session.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, reply(packet(network)));
}

fn identity(session: &ManagedSession) -> usize {
    match session {
        ManagedSession::H3(value) => value.connection_id(),
        ManagedSession::H2(value) => value.connection_id(),
    }
}

fn stream_id(session: &ManagedSession) -> u64 {
    match session {
        ManagedSession::H3(value) => value.stream_id(),
        ManagedSession::H2(value) => u64::from(value.stream_id()),
    }
}

async fn open(
    pool: &TransportPool,
    protocol: &str,
    descriptor: &ConnectionDescriptor,
) -> Result<ManagedSession, AttemptFailure> {
    match protocol {
        "h3" => pool
            .connect_h3(descriptor, CancellationToken::new())
            .await
            .map(ManagedSession::H3),
        _ => pool
            .connect_h2(descriptor, CancellationToken::new())
            .await
            .map(ManagedSession::H2),
    }
}

async fn verify_pool(
    protocol: &str,
    authority: String,
    roots: rustls::RootCertStore,
    accepts: Arc<AtomicUsize>,
    revoke: CancellationToken,
) {
    let pool = TransportPool {
        roots,
        ..TransportPool::default()
    };
    let first = open(&pool, protocol, &descriptor(&authority, 1))
        .await
        .unwrap();
    let second = open(&pool, protocol, &descriptor(&authority, 2))
        .await
        .unwrap();
    assert_eq!(identity(&first), identity(&second));
    assert_ne!(stream_id(&first), stream_id(&second));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);
    exchange(&first, 1).await;
    exchange(&second, 2).await;
    match &first {
        ManagedSession::H3(session) => session
            .transport
            .connection
            .close(0u32.into(), b"test transport failure"),
        ManagedSession::H2(session) => session.transport.closed.cancel(),
    }
    for session in [&first, &second] {
        assert!(
            tokio::time::timeout(std::time::Duration::from_secs(3), session.recv())
                .await
                .unwrap()
                .is_none()
        );
    }
    let first = open(&pool, protocol, &descriptor(&authority, 1))
        .await
        .unwrap();
    let mut second = open(&pool, protocol, &descriptor(&authority, 2))
        .await
        .unwrap();
    assert_eq!(identity(&first), identity(&second));
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    exchange(&first, 1).await;
    exchange(&second, 2).await;
    let mut expiring = descriptor(&authority, 2);
    expiring.transport.auth = broker("credential-2", chrono::Duration::seconds(1));
    let expired = open(&pool, protocol, &expiring).await.unwrap();
    exchange(&expired, 2).await;
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(3), expired.recv())
            .await
            .unwrap()
            .is_none()
    );
    exchange(&second, 2).await;
    assert!(matches!(
        open(&pool, protocol, &descriptor(&authority, 3)).await,
        Err(AttemptFailure::HttpStatus(403))
    ));
    let mut replay = descriptor(&authority, 2);
    replay.transport.auth = broker("credential-1", chrono::Duration::minutes(5));
    assert!(matches!(
        open(&pool, protocol, &replay).await,
        Err(AttemptFailure::HttpStatus(403))
    ));
    let mut dns = descriptor(&authority, 1);
    dns.transport.auth = broker("dns-valid", chrono::Duration::minutes(5));
    assert!(matches!(
        open(&pool, protocol, &dns).await,
        Err(AttemptFailure::PlanMismatch)
    ));
    dns.network_plan.resolver_intent = Some(resolver::ResolverIntent {
        project: "project".into(),
        network: "network-1".into(),
        binding: dns.binding.clone(),
        policy_revision: dns.policy_revision.clone(),
        authority: authority.clone(),
        vpc_selector: dns.transport.vpc_selector.clone(),
        host: DNS_HOST.parse().unwrap(),
        suffix: "private.example".into(),
        not_after: DNS_UNTIL.parse().unwrap(),
    });
    let dns_session = open(&pool, protocol, &dns).await.unwrap();
    let proof = dns_session.resolver().unwrap();
    assert!(proof.matches("project", "network-1", &dns));
    assert!(!proof.matches("project", "network-2", &dns));
    assert!(proof.active(Utc::now()).is_some());
    assert!(proof.active(DNS_UNTIL.parse().unwrap()).is_none());
    let mut short = dns.clone();
    let until = Utc::now() + chrono::Duration::seconds(1);
    short.transport.auth = broker(
        &format!("dns-short:{}", until.to_rfc3339()),
        chrono::Duration::minutes(5),
    );
    short
        .network_plan
        .resolver_intent
        .as_mut()
        .unwrap()
        .not_after = until;
    let expiring = open(&pool, protocol, &short).await.unwrap();
    let mut probe = packet(1).to_vec();
    probe[24..40].copy_from_slice(&DNS_HOST.parse::<Ipv6Net>().unwrap().addr().octets());
    let probe = Bytes::from(probe);
    expiring.send(probe.clone()).await.unwrap();
    assert_eq!(
        tokio::time::timeout(std::time::Duration::from_secs(2), expiring.recv())
            .await
            .unwrap(),
        Some(reply(probe.clone()))
    );
    expiring.send(probe.clone()).await.unwrap();
    tokio::time::sleep((until - Utc::now()).to_std().unwrap_or_default()).await;
    assert!(expiring.resolver().unwrap().active(Utc::now()).is_none());
    expiring.send(probe.clone()).await.unwrap();
    exchange(&expiring, 1).await;
    assert!(proof.active(Utc::now()).is_some());
    for mismatch in ["duplicate", "deadline", "scope", "route", "suffix"] {
        let mut invalid = dns.clone();
        let intent = invalid.network_plan.resolver_intent.as_mut().unwrap();
        match mismatch {
            "duplicate" => {
                invalid.transport.auth = broker("dns-duplicate", chrono::Duration::minutes(5))
            }
            "deadline" => intent.not_after += chrono::Duration::seconds(1),
            "scope" => intent.vpc_selector = "internal/vpc-2".into(),
            "route" => invalid.network_plan.destination_prefixes.clear(),
            _ => intent.suffix = ".".into(),
        }
        assert!(
            matches!(
                open(&pool, protocol, &invalid).await,
                Err(AttemptFailure::PlanMismatch)
            ),
            "{mismatch}"
        );
    }
    let sibling = open(&pool, protocol, &dns).await.unwrap();
    sibling.cancel();
    assert!(sibling.resolver().unwrap().active(Utc::now()).is_none());
    assert!(proof.active(Utc::now()).is_some());
    dns.transport.auth = broker("dns-legacy", chrono::Duration::minutes(5));
    let legacy = open(&pool, protocol, &dns).await.unwrap();
    assert!(legacy.resolver().is_none());
    exchange(&legacy, 1).await;
    revoke.cancel();
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(3), dns_session.recv())
            .await
            .unwrap()
            .is_none()
    );
    assert!(proof.active(Utc::now()).is_none());
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(3), first.recv())
            .await
            .unwrap()
            .is_none()
    );
    first.cancel();
    drop(first);
    exchange(&second, 2).await;
    let refreshed = open(&pool, protocol, &descriptor(&authority, 2))
        .await
        .unwrap();
    assert_eq!(identity(&second), identity(&refreshed));
    second.cancel();
    if let ManagedSession::H3(session) = &mut second {
        tokio::time::timeout(std::time::Duration::from_secs(3), &mut session.worker)
            .await
            .expect("cancelled H3 worker did not exit")
            .expect("cancelled H3 worker panicked");
        assert!(
            !session
                .transport
                .datagrams
                .lock()
                .await
                .contains_key(&session.stream_id)
        );
    }
    drop(second);
    exchange(&refreshed, 2).await;
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    // A Connector key opens a session with a token signed for that attempt.
    // The fixture refuses a repeated nonce, so two sessions prove two tokens.
    let keyed = key_descriptor(&authority, connector_key());
    let key_first = open(&pool, protocol, &keyed).await.unwrap();
    let key_second = open(&pool, protocol, &keyed).await.unwrap();
    assert_eq!(identity(&key_first), identity(&refreshed));
    exchange(&key_first, 2).await;
    exchange(&key_second, 2).await;
    // The plan the gateway assigns is verified exactly as for a credential.
    let observed = key_first.observed();
    assert!(
        keyed
            .verify_provider_plan(observed.assigned, &observed.advertised)
            .is_ok()
    );
    // A key the gateway has no record for is denied. The preferred-transport
    // selector reports that denial instead of treating it as a transport
    // failure; the transport it was denied on stays in use.
    let stranger = key_descriptor(&authority, iroh::SecretKey::from_bytes(&[8; 32]));
    assert!(matches!(
        open(&pool, protocol, &stranger).await,
        Err(AttemptFailure::HttpStatus(403))
    ));
    assert!(matches!(
        pool.connect_preferred(&stranger, CancellationToken::new())
            .await,
        Err(AttemptFailure::HttpStatus(403))
    ));
    // A key signed for another VPC is denied too.
    let mut wrong_vpc = key_descriptor(&authority, connector_key());
    wrong_vpc.transport.vpc_selector = "internal/vpc-1".into();
    assert!(matches!(
        open(&pool, protocol, &wrong_vpc).await,
        Err(AttemptFailure::HttpStatus(403))
    ));
    exchange(&key_first, 2).await;
    key_first.cancel();
    key_second.cancel();
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
    let separate_context = TransportPool {
        roots: pool.roots.clone(),
        ..TransportPool::default()
    };
    let isolated = open(&separate_context, protocol, &descriptor(&authority, 2))
        .await
        .unwrap();
    assert_ne!(identity(&refreshed), identity(&isolated));
    assert_eq!(accepts.load(Ordering::SeqCst), 3);
    exchange(&isolated, 2).await;
    isolated.cancel();
    exchange(&refreshed, 2).await;
}

#[tokio::test]
async fn h2_two_vpcs_share_transport_not_authorization() {
    let (mut tls, roots) = tls();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let authority = format!("127.0.0.1:{}", listener.local_addr().unwrap().port());
    let accepts = Arc::new(AtomicUsize::new(0));
    let count = accepts.clone();
    let revoke = CancellationToken::new();
    let revoked = revoke.clone();
    let pending = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn(async move {
        loop {
            let (tcp, _) = listener.accept().await.unwrap();
            count.fetch_add(1, Ordering::SeqCst);
            let tls = tls.clone();
            let pending = pending.clone();
            let revoked = revoked.clone();
            tokio::spawn(async move {
                let tls = tokio_rustls::TlsAcceptor::from(Arc::new(tls))
                    .accept(tcp)
                    .await
                    .unwrap();
                let mut builder = h2::server::Builder::new();
                builder.enable_connect_protocol();
                let mut connection = builder.handshake::<_, Bytes>(tls).await.unwrap();
                while let Some(Ok((request, mut respond))) = connection.accept().await {
                    let Some(network) = authorized(&request) else {
                        respond
                            .send_response(Response::builder().status(403).body(()).unwrap(), true)
                            .unwrap();
                        continue;
                    };
                    if let Some(response) = keyed_refusal(&request, &pending) {
                        respond.send_response(response, true).unwrap();
                        continue;
                    }
                    let (response, initial) = serving_response(&request, network);
                    let mut outgoing = respond.send_response(response, false).unwrap();
                    outgoing.send_data(initial, false).unwrap();
                    let mut incoming = request.into_body();
                    let revoked = revoked.clone();
                    tokio::spawn(async move {
                        let mut buffered = BytesMut::new();
                        loop {
                            tokio::select! {
                                _ = revoked.cancelled(), if network == 1 => { let _ = outgoing.send_data(encode_capsule(3, &[]), false); let _ = next_h2_capsule(&mut incoming, &mut buffered).await; break; },
                                capsule = next_h2_capsule(&mut incoming, &mut buffered) => {
                                    let Ok((0, payload)) = capsule else { break };
                                    let mut data = vec![0];
                                    data.extend_from_slice(&reply(payload.slice(1..)));
                                    if outgoing.send_data(encode_capsule(0, &data), false).is_err() { break; }
                                }
                            }
                        }
                        outgoing.send_reset(h2::Reason::CANCEL);
                    });
                }
            });
        }
    });
    verify_pool("h2", authority, roots, accepts, revoke).await;
    server.abort();
}

#[tokio::test]
async fn h3_two_vpcs_share_transport_not_authorization() {
    let (mut tls, roots) = tls();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap(),
    ));
    let endpoint = quinn::Endpoint::server(server_config, "127.0.0.1:0".parse().unwrap()).unwrap();
    let authority = format!("127.0.0.1:{}", endpoint.local_addr().unwrap().port());
    let accepts = Arc::new(AtomicUsize::new(0));
    let count = accepts.clone();
    let revoke = CancellationToken::new();
    let revoked = revoke.clone();
    let server_endpoint = endpoint.clone();
    let pending = Arc::new(AtomicUsize::new(0));
    let server = tokio::spawn(async move {
        while let Some(incoming) = server_endpoint.accept().await {
            let pending = pending.clone();
            count.fetch_add(1, Ordering::SeqCst);
            let revoked = revoked.clone();
            tokio::spawn(async move {
                let connection = incoming.await.unwrap();
                let echo = connection.clone();
                tokio::spawn(async move {
                    while let Ok(wire) = echo.read_datagram().await {
                        let Some((quarter, _)) = decode_varint(&wire) else {
                            continue;
                        };
                        if let Ok(Some(packet)) = decode_http_datagram(wire, quarter * 4) {
                            let _ = echo
                                .send_datagram(encode_http_datagram(quarter * 4, &reply(packet)));
                        }
                    }
                });
                let mut builder = h3::server::builder();
                builder.enable_extended_connect(true).enable_datagram(true);
                let mut h3 = builder
                    .build::<_, Bytes>(h3_quinn::Connection::new(connection))
                    .await
                    .unwrap();
                while let Ok(Some(resolver)) = h3.accept().await {
                    let (request, mut stream) = resolver.resolve_request().await.unwrap();
                    let Some(network) = authorized(&request) else {
                        stream
                            .send_response(Response::builder().status(403).body(()).unwrap())
                            .await
                            .unwrap();
                        stream.finish().await.unwrap();
                        continue;
                    };
                    if let Some(response) = keyed_refusal(&request, &pending) {
                        stream.send_response(response).await.unwrap();
                        stream.finish().await.unwrap();
                        continue;
                    }
                    let (response, initial) = serving_response(&request, network);
                    stream.send_response(response).await.unwrap();
                    stream.send_data(initial).await.unwrap();
                    let revoked = revoked.clone();
                    tokio::spawn(async move {
                        tokio::select! {
                            _ = revoked.cancelled(), if network == 1 => { let _ = stream.send_data(encode_capsule(3, &[])).await; let _ = stream.recv_data().await; },
                            _ = stream.recv_data() => {},
                        }
                        stream.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
                    });
                }
            });
        }
    });
    verify_pool("h3", authority, roots, accepts, revoke).await;
    endpoint.close(0u32.into(), b"test complete");
    server.abort();
}
