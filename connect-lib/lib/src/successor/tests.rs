use super::*;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

enum Reply {
    Json(u16, Value),
    Text(u16, String),
    EchoCreated,
}

async fn server(replies: Vec<Reply>) -> (String, tokio::task::JoinHandle<Vec<(String, Value)>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move {
        let mut requests = Vec::new();
        for reply in replies {
            let (mut stream, _) = tokio::time::timeout(Duration::from_secs(5), listener.accept())
                .await
                .unwrap()
                .unwrap();
            let mut bytes = Vec::new();
            let (header_end, length) = loop {
                let mut buffer = [0; 4096];
                let size = stream.read(&mut buffer).await.unwrap();
                assert_ne!(size, 0);
                bytes.extend_from_slice(&buffer[..size]);
                if let Some(index) = bytes.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = String::from_utf8_lossy(&bytes[..index]);
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length: ")
                                .and_then(|s| s.parse::<usize>().ok())
                        })
                        .unwrap_or(0);
                    break (index + 4, length);
                }
            };
            while bytes.len() < header_end + length {
                let mut buffer = [0; 4096];
                let size = stream.read(&mut buffer).await.unwrap();
                assert_ne!(size, 0);
                bytes.extend_from_slice(&buffer[..size]);
            }
            let first_line = String::from_utf8_lossy(&bytes)
                .lines()
                .next()
                .unwrap()
                .to_string();
            let body = serde_json::from_slice::<Value>(&bytes[header_end..]).unwrap_or(Value::Null);
            let (status, response) = match reply {
                Reply::Json(status, value) => (status, value.to_string()),
                Reply::Text(status, value) => (status, value),
                Reply::EchoCreated => {
                    let mut value = body.clone();
                    value["metadata"]["uid"] = json!("service-uid");
                    value["metadata"]["resourceVersion"] = json!("1");
                    (201, value.to_string())
                }
            };
            requests.push((first_line, body));
            stream.write_all(format!("HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{response}",response.len()).as_bytes()).await.unwrap();
        }
        requests
    });
    (base, task)
}

fn token() -> Reply {
    Reply::Json(
        200,
        json!({"access_token":"test-secret","token_type":"Bearer","expires_in":3600}),
    )
}

fn client(base: &str) -> CloudConnector {
    let credentials: Credentials = serde_json::from_value(json!({"type":"connector","project_id":"demo","api_endpoint":base,"token_uri":format!("{base}/token"),"client_id":"test","refresh_token":"test-refresh"})).unwrap();
    CloudConnector::new(
        credentials,
        "demo".into(),
        iroh::SecretKey::from_bytes(&[7; 32]).public().to_string(),
    )
    .unwrap()
}

fn set_edge_url(cloud: &mut CloudConnector, base: &str) {
    cloud.edge_info_url = format!("{base}/edge");
}

fn edge_location() -> Reply {
    Reply::Text(200, "colo=DAL\nloc=US\nregion=us-central-1\n".into())
}

fn connect_connector() -> Value {
    let public = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
    json!({"metadata":{"name":format!("connect-{}",&public[..40]),"uid":"connector-uid","generation":1},"spec":{"classRef":"masque","publicKey":public},"status":{"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}})
}

#[test]
fn project_connect_resources_use_the_connect_api_group() {
    let client = client("https://api.example");
    assert!(client
        .connect_resource("connectgateways", "vpc-gateway")
        .ends_with("/apis/connect.datumapis.com/v1alpha1/namespaces/default/connectgateways/vpc-gateway"));
    assert!(
        client
            .connect_resource("connectnetworkbindings", "binding")
            .contains("/projects/demo/control-plane/apis/connect.datumapis.com/v1alpha1/")
    );
    assert!(
        client
            .connect_resource("connectgateways", "")
            .ends_with("/connectgateways")
    );
}

#[test]
fn join_timeout_names_the_binding_condition_reason() {
    let binding = json!({
        "metadata": {"generation": 2},
        "status": {"conditions": [
            {"type": "Accepted", "status": "True", "reason": "Accepted", "observedGeneration": 2},
            {"type": "Ready", "status": "False", "reason": "GatewayNotAuthorized", "message": "the gateway has not authorized the Connector key", "observedGeneration": 2}
        ]}
    });
    assert_eq!(
        condition_summary(&binding, "Ready"),
        "Ready=False, reason GatewayNotAuthorized: the gateway has not authorized the Connector key"
    );
    assert_eq!(
        condition_summary(
            &json!({"metadata": {"generation": 3}, "status": binding["status"]}),
            "Accepted"
        ),
        "Accepted=True, reason Accepted (reported for an earlier generation)"
    );
    assert_eq!(
        condition_summary(&json!({"metadata": {"generation": 1}}), "Ready"),
        "no Ready condition reported yet"
    );
}

#[test]
fn network_binding_name_is_deterministic_and_scoped_to_connector_and_network() {
    let first = network_binding_name("staging-vpc", "macbook");
    assert_eq!(first, network_binding_name("staging-vpc", "macbook"));
    assert_ne!(first, network_binding_name("other-vpc", "macbook"));
    assert_ne!(first, network_binding_name("staging-vpc", "router"));
    assert!(first.len() <= 63);
}

#[tokio::test]
async fn legacy_binding_reconnects_in_mixed_project_after_transient_connector_not_ready() {
    let peer = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
    let connect_connector = json!({
        "metadata":{"name":format!("connect-{}", &peer[..40]),"uid":"connect-uid","generation":1},
        "spec":{"publicKey":peer},
        "status":{"leaseRef":"connect-lease","conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}
    });
    let gateway = json!({
        "metadata":{"name":"vpc-gateway","generation":2},
        "spec":{"networkRef":"staging-vpc","locationRef":"us-central-1"},
        "status":{"endpointID":iroh::SecretKey::from_bytes(&[9; 32]).public().to_string(),"conditions":[{"type":"Ready","status":"True","observedGeneration":2}]}
    });
    let binding_name = network_binding_name("staging-vpc", &format!("connect-{}", &peer[..40]));
    let created_binding = json!({
        "metadata":{"name":binding_name,"uid":"binding-uid","resourceVersion":"1","generation":1},
        "spec":{"gatewayRef":"vpc-gateway","connectorRef":format!("connect-{}", &peer[..40])},
        "status":{"endpointID":gateway["status"]["endpointID"],"assignedAddress":"fd79::1/128","peerAddress":"fd79::2/128","routes":["fd20:0:27::/48"],"relayURLs":["https://relay.example/"],"conditions":[{"type":"Accepted","status":"False","reason":"ConnectorNotReady","observedGeneration":1}]}
    });
    let mut accepted_binding = created_binding.clone();
    accepted_binding["status"]["conditions"][0]["status"] = json!("True");
    accepted_binding["status"]["conditions"][0]["reason"] = json!("Approved");
    let lease = json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"connect-lease","resourceVersion":"4"},"spec":{"leaseDurationSeconds":30}});
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[gateway,{"metadata":{"name":"shared"},"spec":{"contractVersion":"managed-network-v1"}}]})),
        Reply::Json(200, json!({"metadata":{"name":"staging-vpc"}})),
        Reply::Json(200, created_binding.clone()),
        Reply::Json(200, connect_connector),
        Reply::Json(200, lease),
        Reply::EchoCreated,
        Reply::Json(200, accepted_binding),
    ])
    .await;
    let cloud = client(&base);
    let result = cloud
        .join_gateway_network(
            "staging-vpc",
            GatewayChoice::Auto,
            &ConnectionDetails::default(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result["assignedAddress"], "fd79::1/128");
    assert_eq!(result["routes"], json!(["fd20:0:27::/48"]));
    assert_eq!(result["bindingName"], binding_name);
    let requests = task.await.unwrap();
    assert!(
        !requests
            .iter()
            .any(|(line, _)| line.starts_with("POST ") && line.contains("connectnetworkbindings"))
    );
    assert!(requests.iter().any(|(line, body)| {
        line.starts_with("PUT ")
            && line.contains("/leases/connect-lease")
            && body["metadata"]["resourceVersion"] == "4"
    }));
}

#[tokio::test]
async fn managed_network_contract_returns_binding_and_mints_sensitive_descriptor() {
    let connector = connect_connector();
    let connector_name = connector["metadata"]["name"].as_str().unwrap().to_owned();
    let binding_name = network_binding_name("staging-vpc", &connector_name);
    let gateway = json!({
        "metadata":{"name":"production","generation":2,"labels":{"policy.connect.datum.net/default-gateway":"true"}},
        "spec":{
            "contractVersion":"managed-network-v1",
            "placement":{"locationSelector":{"matchLabels":{"topology.datum.net/region":"us-central-1"}}}
        },
        "status":{"ready":1,"conditions":[{"type":"Ready","status":"True","observedGeneration":2}]}
    });
    let binding = json!({
        "metadata":{"name":binding_name.clone(),"uid":"binding-uid","resourceVersion":"1","generation":1},
        "spec":{"gatewayRef":"production","connectorRef":connector_name.clone(),"networkRef":"staging-vpc"},
        "status":{
            "selectedPlacementRef":"production-us-central-1",
            "effectivePolicyRevision":"policy-rev",
            "networkPlan":{"destinationPrefixes":["fd20:0:27::/48"],"mtu":1280},
            "conditions":[{"type":"Ready","status":"True","reason":"Resolved","observedGeneration":1}]
        }
    });
    let descriptor = json!({
        "binding":binding_name.clone(),
        "policyRevision":"policy-rev",
        "networkPlan":{"expectedPrefix":"fd20:0:27:10:1:1::/96","destinationPrefixes":["fd20:0:27::/48"],"mtu":1280},
        "transport":{"type":"masque.connect.datum.net/v1","authority":"masque.example.test","vpcSelector":"default/vpc","credential":"secret-never-logged","expiresAt":"2099-01-01T00:00:00Z","transports":["h3","h2"]}
    });
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[gateway]})),
        Reply::Json(200, json!({"metadata":{"name":"staging-vpc"}})),
        Reply::Json(404, json!({})),
        Reply::Json(200, connector),
        Reply::Json(201, binding),
        Reply::Json(200, descriptor.clone()),
    ])
    .await;
    let cloud = client(&base);
    let status = cloud
        .join_gateway_network(
            "staging-vpc",
            GatewayChoice::Auto,
            &ConnectionDetails::default(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(status["contractVersion"], "managed-network-v1");
    assert_eq!(status["bindingName"], binding_name);
    let bytes = cloud.mint_network_credentials(&binding_name).await.unwrap();
    assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), descriptor);
    let requests = task.await.unwrap();
    let binding_create = requests
        .iter()
        .find(|(request, _)| {
            request.starts_with("POST ") && request.contains("/connectnetworkbindings ")
        })
        .unwrap();
    assert_eq!(binding_create.1["spec"]["networkRef"], "staging-vpc");
    assert!(requests.last().unwrap().0.starts_with("POST "));
    assert!(requests.last().unwrap().0.contains(&format!(
        "/connectnetworkbindings/{binding_name}/connection-credentials "
    )));
}

#[tokio::test]
async fn joining_network_creates_a_gateway_in_the_edge_selected_location() {
    let peer = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
    let connector = json!({
        "metadata":{"name":format!("connect-{}", &peer[..40]),"uid":"connect-uid","generation":1},
        "spec":{"publicKey":peer},
        "status":{"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}
    });
    let class = json!({
        "metadata":{"name":"standard","generation":1},
        "spec":{
            "controllerName":"connect.datum.net/gateway-controller",
            "default":true,
            "relayURLs":["https://relay.staging.datum.net/"]
        },
        "status":{"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}
    });
    let gateway_name = network_gateway_name("staging-vpc", "us-central-1");
    let binding_name = network_binding_name("staging-vpc", &format!("connect-{}", &peer[..40]));
    let binding = json!({
        "metadata":{"name":binding_name,"uid":"binding-uid","resourceVersion":"1","generation":1},
        "spec":{"gatewayRef":gateway_name,"connectorRef":format!("connect-{}", &peer[..40])},
        "status":{"endpointID":iroh::SecretKey::from_bytes(&[9; 32]).public().to_string(),"assignedAddress":"fd79::1/128","peerAddress":"fd79::2/128","routes":["fd20:0:27::/48"],"conditions":[{"type":"Accepted","status":"True","reason":"Approved","observedGeneration":1}]}
    });
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[]})),
        Reply::Json(
            200,
            json!({"status":{"ipam":{"ipv6Prefix":"fd20:0:27::/48"}}}),
        ),
        Reply::Json(404, json!({})),
        edge_location(),
        // Get-before-create of the deterministic gateway name.
        Reply::Json(404, json!({})),
        Reply::Json(200, json!({"items":[class]})),
        Reply::EchoCreated,
        Reply::Json(200, connector),
        Reply::Json(201, binding),
    ])
    .await;
    let mut cloud = client(&base);
    set_edge_url(&mut cloud, &base);
    let result = cloud
        .join_gateway_network(
            "staging-vpc",
            GatewayChoice::Auto,
            &ConnectionDetails::default(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result["network"], "staging-vpc");
    assert_eq!(result["gateway"], gateway_name);
    assert_eq!(result["gateway_location"], "us-central-1");
    assert_eq!(
        result["gatewayEndpointID"],
        iroh::SecretKey::from_bytes(&[9; 32]).public().to_string()
    );
    let requests = task.await.unwrap();
    let create_gateway = requests
        .iter()
        .find(|(line, _)| line.starts_with("POST ") && line.contains("connectgateways"))
        .expect("join creates a gateway");
    assert_eq!(create_gateway.1["metadata"]["name"], gateway_name);
    assert_eq!(create_gateway.1["spec"]["gatewayClassRef"], "standard");
    assert_eq!(create_gateway.1["spec"]["networkRef"], "staging-vpc");
    assert_eq!(create_gateway.1["spec"]["locationRef"], "us-central-1");
    assert_eq!(
        create_gateway.1["spec"]["routes"],
        json!(["fd20:0:27::/48"])
    );
    assert_eq!(
        create_gateway.1["spec"]["relayURLs"],
        json!(["https://relay.staging.datum.net/"])
    );
    let create_binding = requests
        .iter()
        .position(|(line, _)| line.starts_with("POST ") && line.contains("connectnetworkbindings"))
        .expect("join creates a Connector binding");
    assert!(
        requests
            .iter()
            .position(|(line, _)| line.starts_with("POST ") && line.contains("connectgateways"))
            .unwrap()
            < create_binding
    );
}

#[tokio::test]
async fn joining_reuses_existing_gateway_name_when_location_ref_was_corrected() {
    // Regression: an existing gateway's spec.locationRef no longer matches the
    // edge-reported location, so the list filter misses it. A create would be
    // rejected with 403 by quota admission instead of 409.
    let gateway_name = network_gateway_name("staging-vpc", "us-central-1");
    let existing = json!({
        "metadata":{"name":gateway_name,"generation":1},
        "spec":{"networkRef":"staging-vpc","locationRef":"us-east-1"}
    });
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[existing.clone()]})),
        Reply::Json(
            200,
            json!({"status":{"ipam":{"ipv6Prefix":"fd20:0:27::/48"}}}),
        ),
        Reply::Json(404, json!({})),
        edge_location(),
        Reply::Json(200, existing),
        // Stop right after selection; the Connector lookup fails the join.
        Reply::Json(500, json!({})),
    ])
    .await;
    let mut cloud = client(&base);
    set_edge_url(&mut cloud, &base);
    let result = cloud
        .join_gateway_network(
            "staging-vpc",
            GatewayChoice::Auto,
            &ConnectionDetails::default(),
        )
        .await;
    let requests = task.await.unwrap();
    assert!(matches!(result, Err(Error::Api(500))));
    assert!(requests.last().unwrap().0.contains("/connectors/"));
    assert!(
        !requests
            .iter()
            .any(|(line, _)| line.starts_with("POST ") && line.contains("connectgateways")),
        "must not POST a ConnectGateway that already exists: {requests:?}"
    );
}

#[tokio::test]
async fn mixed_catalog_keeps_bound_gateway_without_an_explicit_network_ref() {
    let connector = connect_connector();
    for managed in [false, true] {
        let mut gateway = json!({"metadata":{"name":"old"},"spec":{"locationRef":"west","networkRef":"staging-vpc"}});
        if managed {
            gateway["spec"]["contractVersion"] = json!("managed-network-v1");
        }
        let binding = json!({"metadata":{"name":"binding","generation":1},"spec":{"connectorRef":connector["metadata"]["name"],"gatewayRef":"old"},"status":{"conditions":[{"type":if managed {"Ready"} else {"Accepted"},"status":"True","observedGeneration":1}]}});
        let (base, task)=server(vec![token(),Reply::Json(200,json!({"items":[{"metadata":{"name":"shared"},"spec":{"contractVersion":"managed-network-v1"}},gateway,{"metadata":{"name":"foreign"},"spec":{"contractVersion":"managed-network-v1","networkRef":"other"}}]})),Reply::Json(200,json!({})),Reply::Json(200,binding),Reply::Json(200,connector.clone())]).await;
        let result = client(&base)
            .join_gateway_network(
                "staging-vpc",
                GatewayChoice::Auto,
                &ConnectionDetails::default(),
            )
            .await
            .unwrap()
            .unwrap();
        assert_eq!(result["gateway"], "old");
        assert!(
            !task
                .await
                .unwrap()
                .iter()
                .any(|(line, _)| line.starts_with("POST ") && line.contains("connectgateways"))
        );
    }
}

#[tokio::test]
async fn gateway_create_only_recovers_quota_with_a_matching_gateway() {
    let network = "example";
    let location = "us-central-1";
    let name = network_gateway_name(network, location);
    let gateway =
        json!({"metadata":{"name":name},"spec":{"networkRef":network,"locationRef":"corrected"}});
    let quota = "connectgateways is forbidden: exceeded quota: project, requested: count=1";
    for (denial, lookup, expected) in [
        (quota, Some((200, gateway.clone())), "reuse"),
        (quota, Some((404, json!({}))), "quota"),
        (
            "admission webhook denied the request: You've reached your quota for this resource type. Delete unused resources to free up capacity, or request a higher limit.",
            Some((404, json!({}))),
            "quota",
        ),
        (
            "Your request took too long to be checked against your quota. Please try again in a moment.",
            None,
            "forbidden",
        ),
        (quota, Some((403, json!({}))), "forbidden"),
        (
            quota,
            Some((
                200,
                json!({"metadata":{"name":name},"spec":{"networkRef":"other"}}),
            )),
            "ownership",
        ),
        (
            "User quota-reader cannot create connectgateways",
            None,
            "forbidden",
        ),
    ] {
        let class = json!({"metadata":{"name":"standard","generation":1},"spec":{"controllerName":GATEWAY_CONTROLLER},"status":{"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}});
        let mut replies = vec![
            token(),
            Reply::Json(200, json!({"items":[class]})),
            Reply::Json(403, json!({"message":denial})),
        ];
        let needs_get = lookup.is_some();
        if let Some((status, value)) = lookup {
            replies.push(Reply::Json(status, value));
        }
        let (base, task) = server(replies).await;
        let result = client(&base)
            .create_network_gateway(
                network,
                location,
                &json!({"status":{"ipam":{"ipv6Prefix":"fd20::/48"}}}),
            )
            .await;
        match expected {
            "reuse" => assert_eq!(result.unwrap(), gateway),
            "quota" => assert!(matches!(result, Err(Error::QuotaExceeded(_)))),
            "ownership" => assert!(matches!(result, Err(Error::Ownership(_)))),
            _ => assert!(matches!(result, Err(Error::Api(403)))),
        }
        let requests = task.await.unwrap();
        assert!(requests[2].0.starts_with("POST "));
        if needs_get {
            assert!(
                requests[3].0.starts_with("GET ")
                    && requests[3].0.contains(&format!("/connectgateways/{name} "))
            );
        }
    }
}

#[tokio::test]
async fn joining_a_missing_network_stops_before_edge_lookup_or_gateway_creation() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[]})),
        Reply::Json(404, json!({})),
    ])
    .await;
    let error = client(&base)
        .join_gateway_network(
            "not-a-real-network",
            GatewayChoice::Auto,
            &ConnectionDetails::default(),
        )
        .await
        .unwrap_err();
    assert!(matches!(error, Error::NotFound(_)));
    assert!(error.to_string().contains("not-a-real-network"));
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 3);
    assert!(requests[2].0.contains("/networks/not-a-real-network "));
}

#[tokio::test]
async fn liveness_renewal_updates_only_the_connect_connector_lease() {
    let public = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
    let connector = json!({
        "metadata":{"name":format!("connect-{}", &public[..40])},
        "spec":{"publicKey":public},
        "status":{"leaseRef":"connect-lease"}
    });
    let lease = json!({
        "apiVersion":"coordination.k8s.io/v1",
        "kind":"Lease",
        "metadata":{"name":"connect-lease","resourceVersion":"4"},
        "spec":{"leaseDurationSeconds":30}
    });
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connector),
        Reply::Json(200, lease),
        Reply::EchoCreated,
    ])
    .await;

    let cloud = client(&base);
    cloud.renew_connect_connector_liveness().await.unwrap();

    let requests = task.await.unwrap();
    assert!(
        requests[1]
            .0
            .contains("connect.datumapis.com/v1alpha1/namespaces/default/connectors/")
    );
    assert!(
        requests[2]
            .0
            .contains("/apis/coordination.k8s.io/v1/namespaces/default/leases/connect-lease ")
    );
    assert!(
        requests[3]
            .0
            .contains("/apis/coordination.k8s.io/v1/namespaces/default/leases/connect-lease ")
    );
    assert!(requests[3].0.starts_with("PUT "));
    assert_eq!(requests[3].1["metadata"]["resourceVersion"], "4");
    assert!(requests[3].1["spec"]["renewTime"].as_str().is_some());
}

#[tokio::test]
async fn lease_renewal_retries_resource_version_conflicts() {
    let public = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
    let connector = json!({
        "metadata":{"name":format!("connect-{}", &public[..40])},
        "spec":{"publicKey":public},
        "status":{"leaseRef":"connect-lease"}
    });
    let lease = |resource_version| {
        json!({
            "apiVersion":"coordination.k8s.io/v1",
            "kind":"Lease",
            "metadata":{"name":"connect-lease","resourceVersion":resource_version},
            "spec":{"leaseDurationSeconds":30}
        })
    };
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connector),
        Reply::Json(200, lease("4")),
        Reply::Json(409, json!({"message":"resourceVersion conflict"})),
        Reply::Json(200, lease("5")),
        Reply::EchoCreated,
    ])
    .await;

    let cloud = client(&base);
    cloud.renew_connect_connector_liveness().await.unwrap();

    let requests = task.await.unwrap();
    let lease_writes: Vec<_> = requests
        .iter()
        .filter(|(line, _)| line.starts_with("PUT ") && line.contains("/leases/connect-lease"))
        .collect();
    assert_eq!(lease_writes.len(), 2);
    assert_eq!(lease_writes[0].1["metadata"]["resourceVersion"], "4");
    assert_eq!(lease_writes[1].1["metadata"]["resourceVersion"], "5");
}

#[tokio::test]
async fn joining_managed_network_binds_while_gateway_is_provisioning() {
    let peer = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
    let connect_connector = json!({
        "metadata":{"name":format!("connect-{}", &peer[..40]),"uid":"connect-uid","generation":1},
        "spec":{"publicKey":peer},
        "status":{"leaseRef":"connect-lease","conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}
    });
    let endpoint_id = iroh::SecretKey::from_bytes(&[9; 32]).public().to_string();
    let gateway = json!({
        "metadata":{"name":"vpc-gateway","generation":2},
        "spec":{"networkRef":"staging-vpc","locationRef":"us-central-1"},
        "status":{"endpointID":endpoint_id,"conditions":[{"type":"Ready","status":"True","observedGeneration":2}]}
    });
    let mut provisioning = gateway.clone();
    provisioning["status"]["conditions"][0]["status"] = json!("Unknown");
    provisioning["status"]["conditions"][0]["reason"] = json!("WorkloadProvisioning");
    let binding_name = network_binding_name("staging-vpc", &format!("connect-{}", &peer[..40]));
    let created_binding = json!({
        "metadata":{"name":binding_name,"uid":"binding-uid","resourceVersion":"1","generation":1},
        "spec":{"gatewayRef":"vpc-gateway","connectorRef":format!("connect-{}", &peer[..40])},
        "status":{"endpointID":endpoint_id,"assignedAddress":"fd79::1/128","peerAddress":"fd79::2/128","routes":["fd20:0:27::/48"],"relayURLs":["https://relay.example/"],"conditions":[{"type":"Accepted","status":"True","observedGeneration":1}]}
    });
    let lease = json!({"apiVersion":"coordination.k8s.io/v1","kind":"Lease","metadata":{"name":"connect-lease","resourceVersion":"4"},"spec":{"leaseDurationSeconds":30}});
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[provisioning]})),
        Reply::Json(200, json!({"metadata":{"name":"staging-vpc"}})),
        Reply::Json(200, created_binding.clone()),
        Reply::Json(200, connect_connector),
        Reply::Json(200, lease),
        Reply::EchoCreated,
    ])
    .await;
    let cloud = client(&base);
    let result = cloud
        .join_gateway_network(
            "staging-vpc",
            GatewayChoice::Auto,
            &ConnectionDetails::default(),
        )
        .await
        .unwrap()
        .unwrap();
    assert_eq!(result["gateway"], "vpc-gateway");
    assert_eq!(result["assignedAddress"], "fd79::1/128");
    assert_eq!(task.await.unwrap().len(), 7);
}

#[tokio::test]
async fn connect_enrollment_uses_only_the_connect_api() {
    let peer = iroh::SecretKey::from_bytes(&[7; 32]).public().to_string();
    let class = json!({
        "metadata":{"name":"masque-class","generation":1},
        "spec":{"transports":["masque-v1"]},
        "status":{"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}
    });
    let connector = json!({
        "metadata":{"name":format!("connect-{}", &peer[..40]),"uid":"connect-uid","generation":1},
        "spec":{"classRef":"masque-class","publicKey":peer,"relayURLs":["https://relay.example/"]},
        "status":{"conditions":[{"type":"Ready","status":"True","observedGeneration":1}]}
    });
    let (base, task) = server(vec![
        token(),
        Reply::Json(404, json!({})),
        Reply::Json(200, json!({"items":[class]})),
        Reply::Json(201, connector),
    ])
    .await;
    let cloud = client(&base);
    let identity = cloud
        .ensure_connect_connector(&ConnectionDetails {
            relay_url: "https://relay.example/".into(),
            addresses: vec![],
        })
        .await
        .unwrap();
    assert_eq!(identity.uid, "connect-uid");
    assert_eq!(identity.public_key, peer);
    let requests = task.await.unwrap();
    assert!(requests.iter().any(|(line, body)| {
        line.starts_with("POST ")
            && line.contains("/apis/connect.datumapis.com/v1alpha1/namespaces/default/connectors ")
            && body["spec"]["classRef"] == "masque-class"
    }));
    assert!(
        requests
            .iter()
            .all(|(line, _)| !line.contains("networking.datumapis.com"))
    );
}

#[tokio::test]
async fn refreshing_a_deleted_connect_connector_never_recreates_it() {
    let (base, task) = server(vec![token(), Reply::Json(404, json!({}))]).await;
    let result = client(&base)
        .refresh_connect_connector(&ConnectionDetails::default())
        .await;
    assert!(matches!(result, Err(Error::Api(404))));
    let requests = task.await.unwrap();
    assert_eq!(requests.len(), 2);
    assert!(requests[1].0.starts_with("GET "));
}

#[tokio::test]
async fn connect_peer_lookup_uses_connect_connector_identity_and_addresses() {
    let peer: iroh::EndpointId = iroh::SecretKey::from_bytes(&[9; 32]).public();
    let endpoint = iroh::EndpointAddr::new(peer)
        .with_relay_url("https://relay.example/".parse().unwrap())
        .with_ip_addr("192.0.2.10:1234".parse().unwrap());
    let connector = json!({
        "metadata":{"name":"bob-mac","uid":"bob-uid"},
        "spec":{"publicKey":peer.to_string(),"relayURLs":["https://relay.example/"],"endpoint":serde_json::to_string(&endpoint).unwrap()}
    });
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connector.clone()),
        Reply::Json(200, json!({"items":[connector]})),
    ])
    .await;
    let cloud = client(&base);
    let by_name = cloud.resolve_peer("bob-mac").await.unwrap();
    let by_key = cloud.resolve_peer(&peer.to_string()).await.unwrap();
    assert_eq!(by_name.public_key, peer.to_string());
    assert_eq!(by_key.name, "bob-mac");
    assert_eq!(by_key.relay_url, "https://relay.example/");
    assert_eq!(by_key.addresses, vec!["192.0.2.10:1234".parse().unwrap()]);
    let requests = task.await.unwrap();
    assert!(
        requests
            .iter()
            .all(|(line, _)| !line.contains("networking.datumapis.com"))
    );
}

#[tokio::test]
async fn named_connector_is_resolved_by_name_and_by_exact_public_key() {
    let mut named = connect_connector();
    named["metadata"]["name"] = json!("alice-mac");
    let key = named["spec"]["publicKey"].as_str().unwrap().to_owned();
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, named.clone()),
        Reply::Json(200, json!({"items":[named]})),
    ])
    .await;
    let client = client(&base);
    assert_eq!(
        client.resolve_peer("alice-mac").await.unwrap().public_key,
        key
    );
    assert_eq!(client.resolve_peer(&key).await.unwrap().name, "alice-mac");
    assert_eq!(task.await.unwrap().len(), 3);
}

#[tokio::test]
async fn reused_name_cannot_resolve_a_previously_pinned_key() {
    let mut reused = connect_connector();
    reused["metadata"]["name"] = json!("alice-mac");
    let old_key = reused["spec"]["publicKey"].as_str().unwrap().to_owned();
    reused["spec"]["publicKey"] = json!(iroh::SecretKey::from_bytes(&[8; 32]).public().to_string());
    let (base, task) = server(vec![token(), Reply::Json(200, json!({"items":[reused]}))]).await;
    assert!(matches!(
        client(&base).resolve_peer(&old_key).await,
        Err(Error::Api(404))
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn ambiguous_key_discovery_fails_closed() {
    let value = connect_connector();
    let key = value["spec"]["publicKey"].as_str().unwrap().to_owned();
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[value.clone(),value]})),
    ])
    .await;
    assert!(matches!(
        client(&base).resolve_peer(&key).await,
        Err(Error::Invalid(_))
    ));
    task.await.unwrap();
}

#[tokio::test]
async fn private_service_creates_owned_advertisement_and_never_public_ingress() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(404, json!({})),
        Reply::Json(404, json!({})),
        Reply::EchoCreated,
    ])
    .await;
    let cloud = client(&base);
    let result = cloud
        .reconcile_service(&ServiceIntent {
            name: "ssh-22".into(),
            endpoint: "localhost:22".into(),
            public: false,
            hostname: None,
            protocol: "tcp".into(),
        })
        .await
        .unwrap();
    assert!(result.ready);
    assert!(result.hostnames.is_empty());
    let requests = task.await.unwrap();
    assert!(
        requests
            .iter()
            .all(|(line, _)| { !line.contains("networking.datumapis.com/v1alpha1") })
    );
    assert!(
        !requests
            .iter()
            .any(|(line, _)| line.starts_with("POST ") && line.contains("httpproxies"))
    );
    let (_, ad) = requests.last().unwrap();
    assert_eq!(ad["metadata"]["labels"][OWNER], cloud.name());
    assert_eq!(ad["metadata"]["ownerReferences"][0]["uid"], "connector-uid");
    assert_eq!(ad["apiVersion"], CONNECT_GROUP);
    assert_eq!(ad["spec"]["connectorRef"], cloud.name());
    assert_eq!(ad["spec"]["services"][0]["protocol"], "TCP");
    assert_eq!(ad["spec"]["services"][0]["port"], 22);
}

#[tokio::test]
async fn deleting_foreign_resource_never_sends_delete() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(200, json!({"metadata":{"name":"foreign","uid":"other"}})),
    ])
    .await;
    assert!(matches!(
        client(&base).delete_service("foreign").await,
        Err(Error::Ownership(_))
    ));
    let requests = task.await.unwrap();
    assert!(!requests.iter().any(|(line, _)| line.starts_with("DELETE ")));
}

#[tokio::test]
async fn refusing_private_reuse_of_public_name_prevents_false_privacy_claim() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(200, json!({"metadata":{"name":"web"}})),
    ])
    .await;
    let result = client(&base)
        .reconcile_service(&ServiceIntent {
            name: "web".into(),
            endpoint: "localhost:80".into(),
            public: false,
            hostname: None,
            protocol: "tcp".into(),
        })
        .await;
    assert!(matches!(result, Err(Error::Invalid(_))));
    assert_eq!(task.await.unwrap().len(), 3);
}

#[test]
fn server_defaults_do_not_look_like_user_edits() {
    assert!(contains_intent(
        &json!({"rules":[{"port":80,"weight":1}]}),
        &json!({"rules":[{"port":80}]})
    ));
    assert!(!contains_intent(
        &json!({"rules":[{"port":81}]}),
        &json!({"rules":[{"port":80}]})
    ));
}

#[test]
fn readiness_requires_current_observed_generation() {
    assert!(!current_condition(
        &json!({"status":{"conditions":[{"type":"Programmed","status":"True"}]}}),
        "Programmed"
    ));
    assert!(!current_condition(
        &json!({"metadata":{"generation":2},"status":{"conditions":[{"type":"Programmed","status":"True","observedGeneration":1}]}}),
        "Programmed"
    ));
    assert!(current_condition(
        &json!({"metadata":{"generation":2},"status":{"conditions":[{"type":"Programmed","status":"True","observedGeneration":2}]}}),
        "Programmed"
    ));
}

#[tokio::test]
async fn rotating_refresh_token_is_persisted_before_reuse() {
    let (base, task) = server(vec![Reply::Json(200,json!({"access_token":"access","token_type":"Bearer","expires_in":3600,"refresh_token":"rotated-secret"}))]).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("credentials.json");
    let input = json!({"type":"connector","project_id":"demo","api_endpoint":base,"token_uri":format!("{base}/token"),"client_id":"test","refresh_token":"original-secret"});
    crate::repo::atomic_write_private(&path, &serde_json::to_vec(&input).unwrap())
        .await
        .unwrap();
    let credentials = Credentials::load(&path).await.unwrap();
    assert!(!format!("{credentials:?}").contains("original-secret"));
    let provider = TokenProvider::new(credentials, reqwest::Client::new());
    assert_eq!(provider.token().await.unwrap(), "access");
    assert_eq!(provider.token().await.unwrap(), "access");
    assert_eq!(task.await.unwrap().len(), 1);
    assert_eq!(
        Credentials::load(&path).await.unwrap().refresh_token,
        "rotated-secret"
    );
}

#[tokio::test]
async fn unauthorized_control_plane_response_refreshes_once() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(401, json!({})),
        token(),
        Reply::Json(200, connect_connector()),
    ])
    .await;
    let cloud = client(&base);
    cloud.resolve_peer(cloud.name()).await.unwrap();
    assert_eq!(task.await.unwrap().len(), 4);
}

#[tokio::test]
async fn private_discovery_ignores_legacy_and_terminating_connectors() {
    let mut eligible = connect_connector();
    eligible["metadata"]["name"] = json!("other-device");
    let mut terminating = eligible.clone();
    terminating["metadata"]["deletionTimestamp"] = json!("2026-09-30T00:00:00Z");
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(200, json!({"metadata":{"annotations":{}}})),
        Reply::Json(
            200,
            json!({"items":[connect_connector(),eligible,terminating]}),
        ),
    ])
    .await;
    assert_eq!(client(&base).private_peers().await.unwrap().len(), 1);
    task.await.unwrap();
}

#[tokio::test]
async fn default_private_scope_excludes_approved_gateway_key_and_aliases() {
    let mut device = connect_connector();
    device["metadata"]["name"] = json!("other-device");
    let mut gateway = device.clone();
    gateway["metadata"]["name"] = json!("approved-gateway");
    let key = iroh::SecretKey::from_bytes(&[8; 32]).public().to_string();
    gateway["spec"]["publicKey"] = json!(key);
    let mut alias = gateway.clone();
    alias["metadata"]["name"] = json!("gateway-alias");
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(
            200,
            json!({"metadata":{"annotations":{(GATEWAYS):"[\"approved-gateway\"]"}}}),
        ),
        Reply::Json(200, gateway.clone()),
        Reply::Json(200, json!({"items":[device.clone(),gateway,alias]})),
    ])
    .await;
    let peers = client(&base).private_peers().await.unwrap();
    assert_eq!(peers.len(), 1);
    assert_eq!(peers[0].name, device["metadata"]["name"]);
    let requests = task.await.unwrap();
    assert!(requests[3].0.contains("connectors/approved-gateway"));
}

#[tokio::test]
async fn malformed_gateway_approval_fails_closed_before_private_discovery() {
    for annotation in [
        json!(null),
        json!(42),
        json!("invalid"),
        json!("{}"),
        json!("[\"invalid/name\"]"),
        json!(serde_json::to_string(&vec!["gateway"; 33]).unwrap()),
    ] {
        let (base, task) = server(vec![
            token(),
            Reply::Json(200, connect_connector()),
            Reply::Json(
                200,
                json!({"metadata":{"annotations":{(GATEWAYS):annotation}}}),
            ),
        ])
        .await;
        assert!(client(&base).private_peers().await.is_err(), "{annotation}");
        assert_eq!(task.await.unwrap().len(), 3);
    }
}

#[tokio::test]
async fn unresolved_gateway_approval_fails_closed_before_private_discovery() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(
            200,
            json!({"metadata":{"annotations":{(GATEWAYS):"[\"missing-gateway\"]"}}}),
        ),
        Reply::Json(404, json!({})),
    ])
    .await;
    assert!(matches!(
        client(&base).private_peers().await,
        Err(Error::Api(404))
    ));
    assert_eq!(task.await.unwrap().len(), 4);
}

#[tokio::test]
async fn public_scope_still_resolves_only_approved_gateway_identities() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(
            200,
            json!({"metadata":{"annotations":{(GATEWAYS):"[\"approved-gateway\"]"}}}),
        ),
        Reply::Json(200, connect_connector()),
    ])
    .await;
    assert_eq!(client(&base).public_peers().await.unwrap().len(), 1);
    assert_eq!(task.await.unwrap().len(), 4);
}

#[tokio::test]
async fn absent_gateway_approval_does_not_enable_public_access() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, connect_connector()),
        Reply::Json(200, json!({"metadata":{"annotations":{}}})),
    ])
    .await;
    assert!(matches!(
        client(&base).public_peers().await,
        Err(Error::Unsupported(_))
    ));
    assert_eq!(task.await.unwrap().len(), 3);
}

#[test]
fn managed_selection_respects_network_scope_for_every_choice() {
    use GatewayChoice::*;
    let foreign = json!({"metadata":{"name":"foreign","labels":{"policy.connect.datum.net/default-gateway":"true"}},"spec":{"contractVersion":"managed-network-v1","networkRef":"other"}});
    let shared =
        json!({"metadata":{"name":"shared"},"spec":{"contractVersion":"managed-network-v1"}});
    let items = [foreign, shared.clone()];
    for choice in [Auto, Cached("gone")] {
        assert_eq!(
            select_join_gateway(&items, None, choice, "device", "vpc").unwrap(),
            Some(&shared)
        );
        assert!(select_join_gateway(&items[..1], None, choice, "device", "vpc").is_err());
    }
    for choice in [Explicit("foreign"), Cached("foreign")] {
        assert!(select_join_gateway(&items, None, choice, "device", "vpc").is_err());
    }
    for (gateway, network_ref) in [("foreign", json!("vpc")), ("shared", Value::Null)] {
        let binding =
            json!({"spec":{"gatewayRef":gateway,"connectorRef":"device","networkRef":network_ref}});
        assert!(select_join_gateway(&items, Some(&binding), Auto, "device", "vpc").is_err());
    }
}

#[test]
fn selection_preserves_binding_and_only_recovers_absent_cached_choices() {
    use GatewayChoice::*;
    let default = json!({"metadata":{"name":"shared","labels":{"policy.connect.datum.net/default-gateway":"true"}},"spec":{"contractVersion":"managed-network-v1"}});
    let other =
        json!({"metadata":{"name":"other"},"spec":{"contractVersion":"managed-network-v1"}});
    let legacy = json!({"metadata":{"name":"old"},"spec":{"networkRef":"vpc"}});
    let items = [default.clone(), other.clone(), legacy.clone()];
    let binding = json!({"spec":{"gatewayRef":"old","connectorRef":"device"}});
    let select = |binding: Option<&Value>, choice, network: &str| {
        select_join_gateway(&items, binding, choice, "device", network)
    };
    assert_eq!(select(None, Auto, "vpc").unwrap(), Some(&default));
    assert_eq!(select(None, Explicit("old"), "vpc").unwrap(), Some(&legacy));
    assert_eq!(
        select(Some(&binding), Cached("shared"), "vpc").unwrap(),
        Some(&legacy)
    );
    assert!(select(Some(&binding), Explicit("shared"), "vpc").is_err());
    assert!(select(None, Cached("old"), "wrong").is_err());
    assert_eq!(select(None, Cached("gone"), "vpc").unwrap(), Some(&default));
    assert_eq!(select(None, Cached("other"), "vpc").unwrap(), Some(&other));
    assert!(select(None, Explicit("gone"), "vpc").is_err());
    assert!(
        select_join_gateway(&items[..2], Some(&binding), Cached("old"), "device", "vpc").is_err()
    );
    assert!(select_join_gateway(&items, Some(&binding), Auto, "stranger", "vpc").is_err());
    assert_eq!(
        select_join_gateway(&items[1..], None, Auto, "device", "vpc").unwrap(),
        Some(&other)
    );
    for duplicates in [[other.clone(), other], [default.clone(), default]] {
        assert!(select_join_gateway(&duplicates, None, Auto, "device", "vpc").is_err());
    }
}

#[tokio::test]
async fn managed_selection_without_gateway_never_attempts_legacy_creation() {
    let (base, task) = server(vec![
        token(),
        Reply::Json(200, json!({"items":[]})),
        Reply::Json(
            200,
            json!({"metadata":{"labels":{"policy.connect.datum.net/gateway-selection":"managed"}}}),
        ),
        Reply::Json(404, json!({})),
    ])
    .await;
    let result = client(&base)
        .join_gateway_network("vpc", GatewayChoice::Auto, &ConnectionDetails::default())
        .await;
    assert!(matches!(result, Err(Error::NotFound(_))));
    assert_eq!(task.await.unwrap().len(), 4);
}

#[tokio::test]
async fn cached_choice_does_not_recover_from_failed_binding_lookup() {
    for code in [403, 503] {
        let (base, task) = server(vec![
            token(),
            Reply::Json(200, json!({"items":[]})),
            Reply::Json(200, json!({})),
            Reply::Json(code, json!({})),
        ])
        .await;
        let result = client(&base)
            .join_gateway_network(
                "vpc",
                GatewayChoice::Cached("gone"),
                &ConnectionDetails::default(),
            )
            .await;
        assert!(matches!(result,Err(Error::Api(status)) if status == code));
        assert_eq!(task.await.unwrap().len(), 4);
    }
}
