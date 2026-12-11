# Managed VPC Attachment

A managed attachment connects one project Connector to an operator-managed
gateway in the same project's VPC. The project API is the authorization and
coordination surface; the controller assigns gateway service capacity and
derives the exact client grant consumed by the daemon.

## Resource Flow

```mermaid
flowchart TD
    class[ConnectorClass]
    connector[Connector]
    gatewayClass[ConnectGatewayClass]
    gateway[ConnectGateway]
    service[Connect Gateway service]
    grants[Effective grants]
    network[NSO Network]
    binding[ConnectNetworkBinding]
    daemon[Connector daemon]

    connector --> class
    gateway --> gatewayClass
    gateway -->|logical assignment| service
    service -->|isolated attachment| network
    binding --> connector
    binding --> gateway
    binding --> grants
    grants --> service
    daemon -->|select or create| gateway
    daemon -->|create, read, delete| binding
    daemon -->|CONNECT-IP| service
```

## Gateway Reconciliation

`ConnectGateway` selects a project-installed `ConnectGatewayClass`, names a
Network, and declares the gateway policy and approved routes. The controller:

1. validates the class, routes, relay policy, placement requirements, and
   references;
2. assigns compatible gateway capacity according to platform policy; the target
   model defaults to shared multi-tenant capacity and can honor a dedicated
   single-tenant request when offered;
3. establishes an isolated attachment to the requested Network;
4. applies the gateway endpoint identity and approved peer grants;
5. publishes the public endpoint ID and assignment status; and
6. reports Ready when the endpoint, network attachment, and configuration are
   available.

OnDemand activity requires a non-deleting binding whose Connector is both
Accepted and Ready. Binding readiness is intentionally excluded because it
depends on the gateway service. When activity stops, the class idle timeout
provides hysteresis before capacity is released; identity and durable grants
are preserved for the next activation.

The service's runtime placement and process count are not part of the resource
contract. Gateway Ready proves service and attachment availability; it does not
prove that any client is attached or that packets can reach a destination
inside the VPC.

## Binding Reconciliation

`ConnectNetworkBinding` names one Connector and one ConnectGateway. Permission
to create that project resource is the primary approval boundary. The controller
requires both references to be valid and ready, then derives deterministic,
matching IPv6 `/128` addresses for the client and gateway.

Binding status contains:

- the gateway endpoint ID;
- the client assigned `/128` and gateway peer `/128`;
- approved VPC and optional peer routes;
- the relay URLs selected for the gateway;
- readiness conditions and observed generation.

The same values are applied to the assigned gateway service. A binding is not
Ready until the service has observed a configuration that includes the
Connector. On the older managed path, deleting the binding removes the grant
during reconciliation.

In demand mode (`--gateway-demand`) the binding is the grant. The controller
authorizes a Ready Connector with a valid public key on a managed gateway only
while it has a binding to that gateway for the gateway's own Network; without
one it has no access. Joining always creates a binding. The key's route is the
Network prefix. A binding also publishes connection details and, with
`--demand-private-dns`, makes the Connector eligible for the private DNS
resolver route. Deleting the binding revokes the Connector's key on that
gateway on the next sweep. The Connector keeps its address claims while it
exists, so binding again restores the same addresses. To revoke a device on
every gateway and Location in the project at once, delete its `Connector`. A
Connector that is no longer Ready, a rotated key, or a withdrawn gateway or
Location also removes the key. Connection policies grant and deny nothing in
this mode.

## Join Flow

```mermaid
sequenceDiagram
    actor User
    participant CLI
    participant Daemon
    participant API as Project API
    participant Controller
    participant Helper
    participant Gateway

    User->>CLI: join NETWORK
    CLI->>Daemon: prepare network
    Daemon->>API: read Network and list gateways
    alt no managed gateway for the network
        Daemon-->>CLI: gateway_setup_required
        CLI->>Daemon: join again with the user's consent
        Daemon->>API: create one managed gateway for the network
    end
    Daemon->>API: create or reuse binding
    Controller->>API: provision gateway and publish binding status
    Daemon->>Helper: request exact approved adapter plan
    Helper-->>Daemon: adapter ready
    Daemon->>Gateway: CONNECT-IP with Connector identity
    Gateway->>Gateway: match effective peer grant
    Daemon-->>CLI: assigned address, routes, interface
```

The daemon persists managed attachment intent. On restart it recreates the
binding and session after project enrollment resumes. The privileged helper is
still authoritative: if the controller returns a new address or route set, the
join fails with `approval_required` until an administrator approves the
replacement.

## Peer Routing

`spec.peerRouting` is disabled by default. When enabled, the controller adds
every other Ready binding's assigned `/128` to each grant, subject to the
32-route limit. The gateway may then forward traffic between authenticated
sessions without sending it through the VPC or its NAT path.

Peer routing is not general transit. Each client still has one assigned source
address, a bounded route set, and an authenticated grant. It does not authorize
arbitrary source prefixes or change host firewall policy.

## Failure and Recovery

| Condition | Behavior |
| --- | --- |
| Assigned gateway capacity unavailable | Gateway and dependent bindings remain not Ready |
| Connector is configured but disconnected | Connector readiness alone does not establish a tunnel |
| Grant absent from applied configuration | Binding waits and gateway rejects the session |
| Route capacity exceeds 32 | Reconciliation reports an explicit capacity error |
| Helper approval differs | No local interface is created until explicit replacement approval |
| Session or daemon stops | Runtime interface is removed; durable managed intent is retried |
| Binding is deleted | Controller removes the gateway grant (demand mode: deletes the Connector's key on that gateway) on the next reconciliation or sweep. Daemon `leave` clears local intent |
| Connector is deleted | Controller deletes the Connector's key on every gateway and Location in the project |

## Current Limitations

- The managed path currently requires IPv6 `/128` client and gateway addresses.
- Gateway-to-instance packet forwarding must be validated on each target native
  environment.
- Gateway image, relay network, and daemon transport profile must match.
- Identity rotation and full deletion lifecycle are not production-ready.
- Gateway operators remain responsible for VPC forwarding, firewall rules, and
  source NAT or return routes.

## Related Documentation

- [Architecture Overview](./README.md)
- [CONNECT-IP Data Plane](./connect-ip-data-plane.md)
- [Controller Architecture](../components/controller-architecture.md)
- [Connect API and controller](../../connect-controller/README.md)
