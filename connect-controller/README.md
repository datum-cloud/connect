# Connect API and controller

This module defines the Connect-owned `connect.datumapis.com/v1alpha1` API and
the Milo multi-cluster controller. The controller provisions VPC gateways and
bindings; the Rust daemon and `datumctl` plugin consume the binding API.

## Shared managed endpoints

Leave `--managed-endpoints` off unless the provider evidence path and the serving
scope have been qualified. The optional staging observer is fenced to project
`connect-managed-e2e-staging`, host `cp-53a4ae5dfe89c5aea13e6b07088da2306597c4c6.connect.datum-staging.net`,
and zone/domain `connect.datum-staging.net`. Its fence limits withdrawal evidence,
not issuance or serving. It cannot qualify other managed hostnames.

For a reviewed, isolated canary only, `--staging-withdrawal-provider-key` pins the
zone evidence provider's base64 Ed25519 **public** key; `--staging-withdrawal-receipt`
names a read-only, atomically refreshed file. No signer or key is shipped.
The envelope is JSON `{ "Payload": "<base64>", "Signature": "<base64>" }`;
the signature covers the exact decoded payload bytes. The payload is JSON with
`Contract: "connect/staging-withdrawal/v1"`, `Project`, `Hostname`, `Zone`,
`Epoch`, `AllAuthoritiesAbsent`, `Serial`, `MaxHistoricalTTL` (seconds), and
`ObservedAt` (UTC RFC3339). The provider must verify *all* serving replicas,
including anycast backends, delegation and aliases/wildcards, and attest an
epoch changed by any intervening publication and the historical TTL upper bound
from durable provider history. Do not mint receipts from sampled DNS, configured
record TTLs or Kubernetes object state. A receipt is valid for at most 10s.
The observer additionally requires matching, non-recursive TCP NXDOMAIN/SOA from
both address families of both pinned staging authorities. NODATA is deliberately
unsupported. Address changes require source review. No production provider or
staging receipt delivery is configured by this change.

Legacy managed bindings without `spec.networkRef` inherit only their gateway's
nonempty `spec.networkRef`; reconciliation pins that name on the binding. A
policy without `spec.networkRefs` is evaluated against each matching gateway's
own Network, never against all Networks on a shared gateway. Before removing a
gateway's Network, verify binding backfill and configure explicit Network grants.
For selector policies, split policies as needed to preserve the original
gateway/Network pairs; do not union Networks across matching gateways.

With `--managed-endpoints`, managed-network gateways are logical resources on
existing Galactic capacity, not Compute Workloads. Each selected Location has
its own stable hostname and pinned cell, even when two Locations share a city.
The endpoint key is the Location object's name; no metro topology label is
required. The existing `metro` capacity and reservation fields carry that name.

Existing metro reservations are not automatically converted. For a live gateway
with an old reservation, the controller leaves the reservation in place rather
than withdrawing its hostname or reusing it for a Location. To migrate without
interrupting clients, provision a separate gateway with Location-specific
capacity, verify client traffic through it, switch clients, then explicitly
decommission the old gateway. Do not relabel a reservation or erase a retired
hostname fence. Before rolling back to a metro-based controller, stop managed
reconciliation or migrate and drain Location-based reservations first: an old
controller does not recognize the new allocation scope.
The customer Project contains intent and
status; an explicitly configured service-provider Project contains durable
`ConnectEndpoint` reservations, DNS records, `TLSCertificate` requests and
credential-free `ConnectGrant` cleanup receipts. TLS keys stay in Certificates,
Karmada and the selected cell. The older gateway slice described below is a
separate legacy contract.

Each cell has its own control-plane API. Connect keeps metro/cell placement in
the service Project and targets one API with scoped credentials and distribution.
The local `MASQUEEndpoint` has no cell or metro fields; its provider selects a
named EdgeProvider within that API. Missing selected clients never fall back to
another control plane for readiness, credentials or cleanup.

With `--demand-private-dns`, configure the NetworkContext resolver outside the
Network's allocated IPv6 prefix. Every demand key normally grants that whole
prefix, including keys for Connectors without a binding. If the resolver a
binding would be granted falls inside it, the endpoint sweep withdraws all keys
for that endpoint and bindings report `ResolverRouteConflict` rather than
granting the overlapping route. A NetworkContext that yields no resolver, for
another network or location or with a nameserver Connect cannot use, changes
nothing. Moving the resolver outside the prefix restores normal
reconciliation. The controller checks the allocation; it does not change it.

For the service Project writer, `--endpoint-project-kubeconfig` must contain one
context for `--endpoint-namespace`, the HTTPS Project control-plane URL, and
absolute paths to the trusted server CA and mounted client certificate/key.
The client passes file paths to client-go so it can reload the renewed pair and
replace connections. Mount the CSI directory rather than individual `subPath`
files. Inline keys, alternate credentials, impersonation and TLS verification
overrides are rejected. This restriction is specific to the writer.

Keep managed reconciliation off until issuance is restricted to the intended
workload. Through the actual Project endpoint, verify the mounted identity's
username and ServiceAccount UID, an intended namespaced operation, and denial
of the equivalent operation in a customer Project. Repeat after renewal on the
same running Pod; a matching certificate subject alone is not sufficient.

A managed gateway has no fixed Network. Each binding names its gateway,
Connector and Network; matching policies must explicitly list that Network in
`spec.networkRefs`. An existing policy without this list denies managed access.
Endpoint readiness is independent of per-binding VPC reachability. Internal
grant receipts pin resolved Network and VPC UIDs against name reuse.

The Rust daemon shares one H3 or H2 connection per endpoint and enrolled project
context, with separately authenticated CONNECT-IP streams. Revoking one binding
does not revoke its siblings. Local overlapping routes remain prohibited.

Install `config/components/managed-endpoints/crd` as core-global Milo definitions,
with Project-local instances. First install the fail-closed admission export;
then configure separate service-Project IAM authorization. Project discovery is
not authorization, and a write admission policy does not restrict reads. See
[managed admission bootstrap](config/components/managed-endpoints/admission/README.md).
This feature is off by default. It requires
operator-provisioned cells, VPC ledgers, shared DNS zone, separate kubeconfigs
and a trusted external probe. Missing capacity, credentials, fresh provider
acknowledgments or a probe keeps readiness false. Disabling new provisioning
does not stop renewal or durable cleanup.

See [implementation and integration contracts](../docs/enhancements/managed-gateway-endpoints/implementation.md)
for configuration, exact schemas, dependency commits, tests and rollout gates.

## Resource ownership

`ConnectorClass` is cluster-scoped platform configuration in the management
cluster. `ConnectGatewayClass` is installed cluster-wide in each entitled
project; it names this controller, describes its observable lifecycle policy,
and references an operator-owned ConfigMap in the controller cluster for
private implementation parameters such as the gateway image and Compute
instance type. `Connector`, `ConnectorAdvertisement`, and `ConnectGateway` are
project resources and carry Milo's
`discovery.miloapis.com/parent-contexts=Project` annotation. The controller
uses `go.miloapis.com/milo/pkg/multicluster-runtime/milo` and registers these
project controllers with `WithEngageWithLocalCluster(false)`.

The legacy controller provisions the first single-project CONNECT-IP gateway slice:

- ConnectorClass reports whether its transport configuration is valid.
- Connector checks its hex public key and resolves its class from the
  management cluster. It reports Accepted when the class advertises
  `masque-v1`, then creates a 30-second project Lease and reports Ready only
  while the agent renews that Lease.
- ConnectorAdvertisement is accepted only when its Connector is ready and its
  service protocol/port fields and its `networks` are valid. Each network is a
  masked IPv4 CIDR that overlaps no loopback, link-local, multicast or reserved
  range. For an accepted advertisement, `status.routes` gives the IPv6 range
  that reaches each network through each of the Connector's bindings: the
  binding's /96 with the IPv4 address as its last 32 bits.
- ConnectGateway selects a ConnectGatewayClass and creates a stable private
  gateway key plus a ConfigMap containing the gateway's durable peer grants.
  An `AlwaysOn` class maintains a one-replica Compute Workload. An `OnDemand`
  class creates it while a non-deleting binding targets an Accepted and Ready
  Connector, then deletes only the Workload after the class idle timeout.
  Binding readiness is not used as the activity signal because it depends on
  Workload availability. Compute creates the NSO NetworkBinding for the
  Workload interface. The gateway does not create a competing binding.
  Its Prometheus endpoint binds to `127.0.0.1:9090`; the controller does not
  expose a metrics port on the VPC interface.
- ConnectNetworkBinding attaches one project Connector to a ConnectGateway.
  Project authorization to create the resource is the approval boundary. The
  controller derives matching `/128` peer addresses and routes, then reconciles
  an approved peer grant into the gateway ConfigMap. Deleting the binding
  removes the grant on the next reconciliation.
- `ConnectGateway.spec.peerRouting` optionally adds every other ready Connector's
  assigned `/128` to each binding and gateway grant. It is disabled by default.
  Peer packets are forwarded between authenticated gateway sessions without
  entering the VPC or its NAT path. VPC and peer routes together are limited to
  32 routes per Connector.
- ConnectGatewayClass status reports whether the class is accepted and its
  operator parameters are ready. ConnectGateway status publishes its resolved
  class, operational phase, stable endpoint ID, idle timestamp, and current
  Workload name. A stopped OnDemand gateway reports `Dormant`; Ready becomes
  true only after the Compute Workload is Available. This reports workload
  availability, not a working packet path.

For gateway diagnostics, exec into the gateway Workload and query
`http://127.0.0.1:9090/metrics`. CONNECT-IP counters show active/opened
sessions, transport errors, drops, datagrams, MTU capacity, and packet/byte
totals in each direction. Structured gateway logs include the client-provided
`session_id`; correlate that ID with the daemon logs. Set
`DATUM_CONNECT_OTEL_ENDPOINT` on the gateway process to export correlated
OpenTelemetry traces to a trusted OTLP/HTTP collector.

The gateway private key is stored in a project Secret and mounted read-only in
the Compute Workload; status exposes only its public endpoint ID. The Connect
agent must be authorized to renew the Connector's project Lease. Connector
resource authorization and agent-side Lease renewal are not implemented by this
module. Connector key rotation and deletion semantics remain resource
replacement/deletion and must be wired into the enrollment client before
production use.

## Install and run

The deployment follows Compute's controller-runtime layout. Build and render
locally:

```sh
make test manifests build deploy-render
```

For local single-cluster development, run with a kubeconfig that can read
Milo's Project and ProjectControlPlane discovery resources and access project
control planes:

```sh
go run ./cmd/controller --discovery-kubeconfig ~/.kube/config \
  --project-kubeconfig ~/.kube/config
```

For a cluster deployment, update the image in `config/base/manager/deployment.yaml`
to the published controller image and apply `config/default`. The service
account needs Milo project discovery permissions in the management cluster;
project kubeconfig credentials must also authorize Connect resource watches,
status updates, and Lease creation/renewal in each project control plane. Set
`--internal-service-discovery=true` only when ProjectControlPlane resources
provide internal service addresses.

The liveness/readiness endpoints use port 8081. The metrics endpoint uses port
8080 and should be scraped only inside the cluster. The controller runs as a
non-root user with a read-only root filesystem and leader election enabled.

## Migration status

This is a new API group, not an in-place change to NSO's
`networking.datumapis.com` resources. `datumctl connect join` discovers a
gateway for the Network or creates one in the nearest location using the Ready
default `ConnectGatewayClass`, then creates or reuses a `ConnectNetworkBinding`
for the current Connector. Enrollment, peer discovery, and service advertisements use
Connect `Connector` and `ConnectorAdvertisement` resources. Explicit public
ingress still uses NSO's HTTPProxy API. No conversion webhook or automatic
resource copy exists; keep the NSO Network and HTTPProxy APIs available for
those remaining cross-service contracts.

The Network reference remains a name-only cross-service reference because
Network is NSO-owned. The controller reconciles a gateway into a Compute
Workload, and the daemon consumes the resulting binding status. A staging
deployment needs a gateway image with the matching CONNECT-IP transport and
Compute runtime support for IPv6 forwarding and `NET_ADMIN`.

For a local multi-device data-plane validation, build the Linux daemon, plugin,
and gateway binaries into `target/connect-ip-linux-bin`, build the lab image
from `scripts/connect-vpc-multi-device.Dockerfile`, and run:

```sh
python3 scripts/connect-vpc-multi-device-local.py \
  --docker-context colima \
  --binaries target/connect-ip-linux-bin
```

The disposable lab enrolls two real daemons, attaches both concurrently to one
gateway, and verifies ICMP, TCP, and UDP both across the gateway's IPv6 VPC
packet path and directly between the devices. Cloud authorization is simulated;
TUN devices, iroh sessions, forwarding, and packets are real.

Example resources (replace relay URLs with the operator-configured endpoints):

```yaml
apiVersion: connect.datumapis.com/v1alpha1
kind: ConnectGatewayClass
metadata:
  name: standard
spec:
  controllerName: connect.datum.net/gateway-controller
  default: true
  relayURLs:
    - https://relay-a.example.test
    - https://relay-b.example.test
  parametersRef:
    namespace: connect-system
    name: standard-gateway
  scaling:
    mode: OnDemand
    idleTimeout: 10m
---
apiVersion: v1
kind: ConfigMap
metadata:
  namespace: connect-system
  name: standard-gateway
data:
  image: ghcr.io/datum-cloud/iroh-gateway:<connect-ip-build>
  instanceType: datumcloud/d1-standard-2
---
apiVersion: connect.datumapis.com/v1alpha1
kind: ConnectGateway
metadata:
  name: staging-vpc
spec:
  gatewayClassRef: standard
  networkRef: staging-vpc
  locationRef: us-central-1
  routes: [fd20:0:27::/48]
  peerRouting: true
  relayURLs: [https://relay-a.example.test]
---
apiVersion: connect.datumapis.com/v1alpha1
kind: ConnectNetworkBinding
metadata:
  name: laptop-staging-vpc
spec:
  gatewayRef: staging-vpc
  connectorRef: laptop
```

Creating the ConnectNetworkBinding is the project authorization boundary. Its
status publishes the client and gateway `/128` addresses, gateway endpoint ID,
configured routes, and relay URLs. Use an image and relay that match the daemon's
CONNECT-IP transport. Do not use placeholder values in a staging deployment.
