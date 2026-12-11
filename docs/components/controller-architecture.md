# Controller Architecture

The Connect controller is a Milo multicluster controller that validates
Connect-owned project resources and reconciles managed CONNECT-IP gateways. It
does not proxy application or packet traffic.

## Overview

**Key characteristics:**

- **Multicluster**: watches Project control planes discovered through Milo.
- **Declarative**: status conditions describe validation and convergence.
- **Deterministic**: stable child names, gateway identity, and peer addresses.
- **Least privilege**: controller deployment is non-root; privileged packet
  forwarding remains inside the platform gateway data plane.
- **Eventually consistent**: periodic requeues cover external
  gateway-service configuration convergence.

## Architecture Diagram

```mermaid
flowchart LR
    mgmt[Milo management cluster]
    project[Project control plane]
    manager[Connect controller manager]
    reconcilers[Class and project reconcilers]
    gateway[Connect Gateway service]
    vpc[NSO Network]

    mgmt -->|Project discovery and ConnectorClass| manager
    manager --> reconcilers
    reconcilers -->|Connect resources and status| project
    reconcilers -->|Gateway assignment and grants| gateway
    gateway -->|Isolated network attachment| vpc
```

## Reconciler Set

### ConnectorClass

Validates the platform-supported transport and capabilities. The current API
permits `masque-v1` and named TCP, UDP, or IP capabilities. Enrollment requires
exactly one Ready class that advertises `masque-v1`.

### Connector

Validates the 32-byte hex public key, resolves the class from the management
cluster, and publishes Accepted and Ready conditions. Ready indicates eligibility,
not an authenticated gateway session.

### ConnectorAdvertisement

Requires a Ready Connector and valid TCP/UDP ports. It represents discovery
metadata; the controller never opens the local service or proxies its bytes.

`spec.networks` lists the IPv4 networks behind the Connector that its daemon
forwards to. The controller refuses a network that is not a masked IPv4 CIDR or
that overlaps loopback, link-local, multicast or a reserved range, with reason
`InvalidNetwork`. It also refuses a network that overlaps one another
Connector's advertisement holds, with reason `NetworkOverlap`, because a host
at another site reaches an IPv4 address through one Connector only. An
advertisement holds the networks it was last accepted with, recorded in
`status.networks`, for as long as its spec lists them, and keeps them while
its Connector is not ready. Age, by creation time
and then name, decides only between advertisements that ask for a free
network at once. For an accepted advertisement the controller publishes
`status.routes`:
for every binding of the Connector that has a /96, the part of that /96 that
maps to each network. It programs nothing; the daemon reads the advertisement
and does the forwarding.

### ConnectGateway

Resolves a ready project-installed `ConnectGatewayClass` and validates routes,
relay policy, network, and placement requirements. Its target contract assigns
the logical gateway to compatible shared or dedicated gateway capacity and
publishes the endpoint, lifecycle phase, idle time, and readiness status. A
`ConnectGateway` does not imply a dedicated runtime instance.

### ConnectNetworkBinding

Validates same-project Connector and gateway references, derives deterministic
client/gateway IPv6 `/128`s, contributes an exact peer grant, and reports the
endpoint, addresses, routes, and relays consumed by the daemon. Ready requires
the assigned gateway service to have the grant applied.

## Gateway Service Assignment

The controller reconciles a logical gateway assignment with:

- an endpoint identity and relay reachability;
- an isolated attachment to the requested VPC Network;
- exact project and Connector grant configuration;
- shared multi-tenant placement by default, or dedicated single-tenant
  placement when requested and available; and
- an applied configuration generation used for readiness.

The runtime topology behind that assignment is not part of the Connect API
contract. The platform can implement an assignment with shared processes,
dedicated capacity, or a different scheduler as long as the endpoint, network
isolation, grants, and readiness contract remain intact. The Network reference
remains a name-only cross-service reference.

## Binding Reconciliation Flow

```mermaid
sequenceDiagram
    participant Daemon
    participant API as Project API
    participant Controller
    participant Gateway

    Daemon->>API: create ConnectNetworkBinding
    Controller->>API: read Connector and ConnectGateway
    Controller->>Controller: derive addresses and routes
    Controller->>Gateway: reconcile assignment and grants
    Gateway-->>Controller: endpoint ready and config applied
    Controller->>API: publish endpoint and verify applied grant
    Controller->>API: mark binding Ready with status
    Daemon->>Gateway: authenticated CONNECT-IP
```

## Deployment

The manager uses leader election. Metrics bind to port 8080 and probes to 8081.
The container runs as UID/GID 65532 with a read-only root filesystem, Runtime
Default seccomp profile, and no Linux capabilities. Its credentials must read
Milo discovery resources and reconcile the defined resources in project
control planes.

## Failure Semantics

- Invalid specs produce conditions rather than partial child resources.
- A disconnected device does not invalidate the configuration of other peers.
- Route count, grant convergence, and gateway-service readiness are explicit
  binding failure reasons.
- Gateway Ready means the assigned endpoint and network attachment are
  available, not that an end-to-end destination probe succeeded.
- On the managed path, deleting a binding removes its grant on the next
  reconciliation. In demand mode, deleting a binding removes only any private
  DNS route it added; deleting the Connector revokes its key on every gateway.

## External References

- [Connect Gateway Architecture](./gateway-architecture.md)
- [Managed VPC Attachment](../architecture/managed-vpc-attachment.md)
- [Resource Model](../architecture/resource-model.md)
- [Connect API and controller guide](../../connect-controller/README.md)
