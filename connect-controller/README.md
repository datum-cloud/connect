# Connect API and controller

This module defines the Connect-owned `connect.datumapis.com/v1alpha1` API and
the Milo multi-cluster controller. The controller provisions VPC gateways and
bindings; the Connect daemon and `datumctl` plugin consume the binding API.

## Shared managed endpoints

Leave `--managed-endpoints` off. That mode needs an authoritative DNS
withdrawal observer before it releases a hostname, and this build ships none,
so the controller refuses to start with `--managed-endpoints`. Use
`--gateway-demand` instead; see
[`config/components/gateway-demand`](config/components/gateway-demand/README.md).

With `--workload-identity-renderer`, workloads can also join a network with
the token their own platform gives them; see
[Workloads joining by token](config/components/gateway-demand/workload-identity.md).

In demand mode a managed gateway can run in several Locations, with one
`ConnectGatewayPlacement` each, and each `ConnectNetworkBinding` is served from
one of them. By default the binding keeps the placement named in
`status.selectedPlacementRef` while it is Ready, and otherwise takes the first
Ready placement by Location name. A device can ask for a Location with
`spec.preferredLocation` (a Location name). That is a hint: it is honoured only
when the gateway has a Ready placement there, and it can be changed at any
time. A name the gateway has no placement for is ignored and logged by the
controller, and the binding behaves as if it were unset. When a preferred
placement is Ready the binding moves there from wherever it is, but only once
the key at the new placement is Ready; until then it stays Ready on the
placement it is on, and the controller tries again on the next reconcile. A new
binding that is not served yet waits up to 60 seconds for its preferred
placement; after that it is served from the first other Ready placement, by
Location name, whose key is Ready, and moves to the preferred one later by the
same rule.
`status.location` names the Location the Ready binding is served from.

A gateway whose selector matches a Location with no eligible gateway cluster
still gets a placement there. Its `Ready` condition is False with reason
`LocationNotServed` ("no eligible gateway cluster is available for this
Location yet"), and it is never selected for a binding. Connect reports this
only when the Karmada scheduler found no eligible cluster for the Location's
gateway request (`Scheduled=False`, reason `NoClusterFit`, no cluster), and only
for a placement that has never served. That includes a Location whose only
gateway cluster is briefly NotReady or tainted during first scheduling. Any
other state, including a missing scheduling result or a failed read, leaves the
placement `EndpointPending`. The placement's endpoint reports the same reason
instead of a pending certificate.

Connect orders a placement's first certificate only after the Location's cell
reports that it can serve the gateway. Until then the endpoint reports
`CapacityPending`, or `LocationNotServed` as above. A new placement at a
Location that cannot serve orders no certificate, so it uses none of the
certificate authority's rate limit. Renewals, and certificates that an earlier
version already ordered, do not wait for the report.

A Connector's address claims and its key at a Location wait for the same
report, so a Location that cannot serve uses none of the project's address
quota. Claims that an earlier version made at such a Location are released. A
Location that has served keeps its Connectors' addresses when it loses its cell.

The controller asks for a gateway's networks at a Location by the same rule. It
removes the `NetworkBinding`s and their hub placement from a Location that never
served and has no cell.

Karmada records `NoClusterFit` once and does not schedule the request again
when a cluster starts to fit, for example a cell that installs the request
type after the request was created. While the result holds, the controller
raises the endpoint's revision, which changes the request so Karmada schedules
it again. Attempts back off from 5 seconds to 5 minutes per request, so the
placement moves to `EndpointPending` and then `EndpointReady` within about 5
minutes of an eligible cluster appearing, without any action. The controller
exports `connect_gateway_requests_unscheduled`, the number of requests in this
state at the last sweep, and `connect_gateway_request_schedule_retries_total`.

On the gateway, `status.matched`, `ready` and `unavailable` are unchanged:
`unavailable` is `matched - ready` and includes `LocationNotServed`
placements, and `Ready` still means `ready >= minReady`. Only `Progressing`
differs. It is True (`PlacementsPending`) while any placement that is not
ready could still become ready, False (`Complete`) when every placement is
ready, and False (`LocationsNotServed`) when the only placements not ready are
`LocationNotServed`.

A hostname that ever had a certificate is never reused once it is retired, for
example when a project stops using Connect and comes back. Its placement stays
`HostnameRetired`, which is final, unlike `LocationNotServed`:

- `Progressing` is False (`HostnameRetired`) when no placement can still become
  ready and at least one is `HostnameRetired`.
- `Ready` is False (`HostnameRetired`) when the placements that are not
  `HostnameRetired` are fewer than `minReady`. The gateway can never be ready:
  recreate it to get new hostnames. Any other shortfall is `InsufficientReady`.

A gateway in demand mode also says which step of becoming Ready it is on.
Each `ConnectGatewayPlacement` carries four more conditions, and the gateway
carries the same four summed over its placements:

| Condition | True once |
| --- | --- |
| `CertificateIssued` | the TLS certificate for the placement's hostname is issued |
| `DNSPublished` | the hostname's A and AAAA records are programmed |
| `Delivered` | the gateway request and its certificate are placed at the Location |
| `Serving` | the Location reports that it serves the gateway |

Read them in that order: the first that is not True is the step the gateway
is on. Its reason is `Pending` while it waits, and its message says what for.
When another service holds a step up, the message repeats that service's
reason and message: the certificate request's `Accepted`, `Issuing` and
`Ready` conditions, and the DNS records' `Accepted` and `Programmed`
conditions. A certificate the certificates service will not issue reports
`Refused`, a Location that reports it is not serving reports `NotServing`
with the Location's reason, and a Location with no eligible gateway cluster
reports `LocationNotServed` on `Delivered`. On the gateway a step is True
once every placement has done it. Until then it carries the reason and
message of the first placement, by Location name, that has not, and with
several placements the message starts with the count and that Location's
name. A `LocationNotServed` placement is left out while another placement can
still progress. A `HostnameRetired` placement has no steps and is always left
out.

The steps follow watches, not a timer: the gateway is reconciled when its
endpoint, the endpoint's certificate request or one of its DNS records gets a
new condition. Those watches read the service project cache the endpoint
controller already fills, so they need no new permission.

`lastTransitionTime` on each step is when it last changed, so the four times
on a placement show where a slow start spent its time. The controller also
exports `connect_gateway_step_duration_seconds`, a histogram by `step`: how
long a placement's step was reported not done before it completed. The
certificate and the DNS records both start when the Location reports that it
can serve the gateway and then proceed together, and delivery and serving
wait for the certificate, so the steps overlap and the largest value is the
step the placement waited on.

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
prefix to its bound Connector. If the resolver a
binding would be granted falls inside it, the endpoint sweep withdraws all keys
for that endpoint and bindings report `ResolverRouteConflict` rather than
granting the overlapping route. A NetworkContext that yields no resolver, for
another network or location or with a nameserver Connect cannot use, changes
nothing. A resolver the NetworkContext stops yielding stays granted for a
two-minute hold-down, so a brief loss does not end connected sessions. The network services operator writes `spec.dns` only once the network has an attached consumer, so the first key for a network carries the baseline route alone and is granted at once. When `spec.dns` appears the key is rewritten with the resolver route, which reconnects the first client once. Moving the resolver outside the prefix restores normal
reconciliation. The controller checks the allocation; it does not change it.

Connect reads the resolver from `NetworkContext.spec.dns` because propagation
to a cell carries spec, not status. A project cannot choose that route: the
network services operator writes `spec.dns`, project roles grant only read
access to NetworkContexts, and the operator's
[`networkcontext-dns-writers` admission policy](https://github.com/datum-cloud/network-services-operator/blob/35b86149507ed60c3584464bafa9fc6b3ad388a2/config/components/networkcontext-dns-admission/networkcontext-dns-policy.yaml)
refuses a change to `spec.dns` from any other identity. A deployment that
enables `--demand-private-dns` must apply that policy to every project API.

Two other inputs to a demand key are checked against the project. A Connector
whose public key another Connector in the project already holds reports
`Accepted=False` with reason `DuplicatePublicKey` and gets no key. A Connector
already accepted with the key keeps it, otherwise the oldest one does, and a
refused copy stays refused until its spec changes, so deleting the original
does not hand its key to the copy. Creation times have one-second resolution;
when two Connectors with the key share one and neither holds it, both report
`DuplicatePublicKeyTie` until one of them is deleted. An existing IPClaim with
a Connector range's name is used only when the gateway is its controller, its
labels match, and its spec is exactly the one Connect writes, apart from
`addressScope` and `ownerRef`, which the IPAM service sets on every claim. A
claim that sets `address`, `prefixLength`, another `target`, another scope or
any field Connect does not write reports `AddressConflict`.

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

With `--managed-endpoints`, a managed gateway has no fixed Network. Each
binding names its gateway, Connector and Network; matching policies must
explicitly list that Network in `spec.networkRefs`. An existing policy without
this list denies managed access. In demand mode a gateway serves only the
Network its `spec.networkRef` names, and a binding to a gateway that names
none is not Ready (`NetworkNotReady`).
Endpoint readiness is independent of per-binding VPC reachability. Internal
grant receipts pin resolved Network and VPC UIDs against name reuse.

The Rust daemon of earlier releases shared one H3 or H2 connection per endpoint
and enrolled project context, with separately authenticated CONNECT-IP streams.
The Go daemon keeps one session per gateway authority, so two networks of one
device that resolve to the same gateway authority cannot both be attached.
Revoking one binding does not revoke its siblings. Local overlapping routes
remain prohibited.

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
engages a project only while it has an active Connect `ServiceConsumer` in the
provider project (`--provider-project`), through service-catalog's consumer
provider (`go.miloapis.com/service-catalog/pkg/multicluster-runtime/consumer`).
It registers every project controller on that one manager with
`WithEngageWithLocalCluster(false)`. When the provider releases a project, the
controller deletes the project's gateway Workloads and moves its endpoints to
`Deleting`. service-catalog holds the consumer's deletion until both succeed.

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
Milo's Projects, Services and the Connect `ServiceConsumer` records in the
provider project, and access project control planes:

```sh
go run ./cmd/controller --discovery-kubeconfig ~/.kube/config \
  --project-kubeconfig ~/.kube/config
```

For a cluster deployment, set the tag of a published controller image in
`config/base/manager` (`kustomize edit set image
ghcr.io/datum-cloud/connect-controller:TAG`) and apply `config/default`. The service
account needs Milo project discovery permissions in the management cluster;
project kubeconfig credentials must also authorize Connect resource watches,
status updates, and Lease creation/renewal in each project control plane. The
controller reaches each project through the Milo API server's project
control-plane path. It accepts and ignores `--internal-service-discovery`.

The liveness/readiness endpoints use port 8081. The metrics endpoint uses port
8080 and should be scraped only inside the cluster. The controller runs as a
non-root user with a read-only root filesystem and leader election enabled.

## Migration status

This is a new API group, not an in-place change to NSO's
`networking.datumapis.com` resources. `datumctl connect join` discovers a
managed gateway for the Network, or creates one that runs in every available location,
then creates or reuses a `ConnectNetworkBinding` for the current Connector. Enrollment, peer discovery, and service advertisements use
Connect `Connector` and `ConnectorAdvertisement` resources. Explicit public
ingress still uses NSO's HTTPProxy API. No conversion webhook or automatic
resource copy exists; keep the NSO Network and HTTPProxy APIs available for
those remaining cross-service contracts.

The Network reference remains a name-only cross-service reference because
Network is NSO-owned. The controller reconciles a gateway into a Compute
Workload, and the daemon consumes the resulting binding status. A deployment
needs a gateway image with the matching CONNECT-IP transport and
Compute runtime support for IPv6 forwarding and `NET_ADMIN`.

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
  routes: [fd20:db8:27::/48]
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
CONNECT-IP transport. Do not use placeholder values in a real deployment.
