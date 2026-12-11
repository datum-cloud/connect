# Connect Gateway Architecture

The Connect Gateway connects authenticated Connectors to approved project
networks. A project-scoped `ConnectGateway` describes a logical gateway and its
network policy; it does not determine process, pod, or runtime topology.

This component is distinct from the separately deployed public-ingress MASQUE
edge. The managed gateway terminates CONNECT-IP for VPC and optional peer
routing; it does not implement the public HTTPProxy control plane.

## Overview

![Connect Gateway architecture](../diagrams/managed-gateway.png)

The gateway service is the only Connect-managed cloud component in the packet
path. The Connect controller and project API prepare its endpoint assignment
and grants but do not proxy sessions or packets.

## Logical Service Boundary

A logical Connect Gateway provides:

- an authenticated endpoint returned to approved clients;
- exact Connector grants scoped to a project, gateway, and network;
- an isolated packet path into the selected project network;
- configured relay reachability; and
- applied-configuration status used to determine readiness.

Runtime placement, process count, scheduling, and network-interface mechanics
are platform implementation details. Clients and project resources must not
depend on them.

## Deployment and Tenancy

The gateway service supports two placement modes without changing its external
contract:

- **Shared multi-tenant** capacity hosts multiple isolated logical gateways and
  is the default long-term operating model.
- **Dedicated single-tenant** capacity can be requested when a user needs and
  pays for isolated gateway runtime capacity.

Both modes use the same Connector authentication, binding grants, route policy,
and readiness semantics. Dedicated placement changes resource isolation,
scaling, and failure scope; it does not grant broader network access. The
platform may move a logical gateway between compatible runtime placements
without changing the client's saved intent.

These modes define the target deployment contract. The preview may use one
implementation strategy and does not yet promise a user-selectable dedicated
capacity tier or its commercial availability.

## Identity and Admission

The platform assigns an endpoint identity to the logical gateway. Only its
public endpoint ID is published in `ConnectGateway.status` and returned to
clients through binding status. Private identity material remains protected by
the gateway service and is not exposed to project clients.

Each ready `ConnectNetworkBinding` contributes a grant keyed by the Connector's
public endpoint identity. A grant contains the assigned client address, gateway
peer address, MTU, and approved VPC or peer routes. The gateway accepts a session
only when the authenticated endpoint key matches a current grant.

Creating the binding is the project authorization decision. Applying the grant
at the gateway is the data-plane enforcement step. Neither the binding alone nor
possession of a project access token bypasses endpoint authentication.

## Session Establishment

```mermaid
sequenceDiagram
    participant Client as Device daemon
    participant API as Project API
    participant Controller
    participant Gateway

    Client->>API: create or reuse ConnectNetworkBinding
    Controller->>API: publish addresses, routes, endpoint, and relays
    Controller->>Gateway: apply logical gateway and grant configuration
    Controller->>API: mark binding Ready after grant is applied
    Client->>Gateway: CONNECT-IP using Connector endpoint key
    Gateway->>Gateway: match identity and exact grant
    Gateway-->>Client: accept session and exchange datagrams
```

Gateway Ready means that the assigned service endpoint and network attachment
are available. Binding Ready adds evidence that the effective gateway
configuration contains the Connector's grant. Neither condition is an
end-to-end packet probe of the destination VPC.

## Packet Path

For an admitted session, the gateway:

1. receives one complete IP packet in a QUIC DATAGRAM;
2. validates its address, route, MTU, and packet policy against the grant;
3. injects the approved packet into the gateway's isolated project-network
   attachment;
4. uses the platform data plane and optional NAT or return routes to reach the
   project VPC;
5. validates return traffic and sends it to the client in the reverse direction.

The gateway does not fragment an oversized packet or fall back to a reliable
stream. The complete packet must fit the negotiated datagram capacity.

Gateway operators remain responsible for VPC firewall policy, destination
service policy, and either source NAT or a correct return route. Connect does
not globally enable forwarding or alter the VPC's policy model.

## Peer Routing

`ConnectGateway.spec.peerRouting` is disabled by default. When enabled, the
controller adds other ready bindings' assigned `/128` addresses to each peer
grant. The gateway can then forward traffic directly between authenticated
sessions without entering the VPC or its NAT path.

Peer routing remains bounded by the 32-route limit and each client's assigned
source address. It does not turn the gateway into an arbitrary site-to-site
router. Connectors of a managed VPC route between their sites themselves, as
the [daemon architecture](daemon-architecture.md#lan-forwarder-and-site-router) describes.

## Reconfiguration

Binding creation, deletion, and readiness changes alter the effective grant
configuration. The controller waits for the assigned gateway service to report
that configuration applied before reporting the binding Ready.

Connector readiness does not prove the gateway has an active session. A device
disconnect does not itself withdraw the binding or restart gateway capacity.
On the managed path, deleting a binding removes its grant during
reconciliation. In demand mode every Ready Connector in the project holds a
baseline key without a binding, so deleting the binding removes only any
private DNS route it added; deleting the Connector revokes the key. A client whose
local helper approval no longer matches new binding status must receive explicit
administrator approval before reconnecting.

## Observability

The gateway service exposes operator-only metrics that are not reachable from
the project VPC. Metrics and structured logs cover:

- active, opened, and closed CONNECT-IP sessions;
- QUIC datagrams and transport errors;
- packets and bytes injected into and returned from the TUN;
- policy drops by reason;
- effective datagram capacity and MTU errors;
- optional egress-NAT rule counters.

Gateway and client logs share a `session_id`. Optional OpenTelemetry propagation
continues the client setup trace at the gateway without creating a span for each
packet.

## Failure Boundaries

| Failure | Gateway behavior |
| --- | --- |
| Unknown or revoked Connector key | Reject the session |
| Grant/configuration not yet applied | Keep the binding not Ready and reject admission |
| Packet violates address or route policy | Drop and count the packet without broadening access |
| Datagram capacity below approved MTU | Fail the session rather than fragment or reduce policy |
| Assigned gateway capacity unavailable | Gateway reports not Ready; clients cannot attach |
| VPC route, firewall, or destination failure | Session may remain up; packet counters identify the failing segment |

## Current Boundaries

- Managed bindings currently use IPv6 client and gateway `/128` addresses.
- One attachment does not provide dual-stack overlay networking.
- IPv6 extension headers and fragments are unsupported.
- The Network reference is a name-only cross-service reference.
- Shared multi-tenant capacity is the target default; dedicated single-tenant
  capacity is an optional placement request rather than a distinct protocol.
- The preview does not yet expose dedicated capacity as a supported user
  workflow.
- Gateway identity rotation and full replacement semantics are not yet
  production-ready.
- Native gateway-to-instance forwarding still requires validation for each
  supported target environment.

## Related Documentation

- [Deployment Topology](../architecture/deployment-topology.md)
- [Managed VPC Attachment](../architecture/managed-vpc-attachment.md)
- [CONNECT-IP Data Plane](../architecture/connect-ip-data-plane.md)
- [Controller Architecture](./controller-architecture.md)
- [Observability](../architecture/observability.md)
- [Connect API and controller guide](../../connect-controller/README.md)
