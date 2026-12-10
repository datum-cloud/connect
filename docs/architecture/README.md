# Connect Service Architecture

Datum Connect attaches a device to approved project networks. A small CLI
plugin presents the user interface while a persistent local daemon owns device
identity, durable intent, tunnels, and local networking. Connect runs on macOS
and Linux; Connect does not support Windows yet.

Connect is a preview. Device identity, advertisements, and managed VPC
attachment use `connect.datumapis.com/v1alpha1`. Gateway sections describe the stable service contract and deliberately
leave runtime placement abstract so shared and dedicated capacity can evolve
without changing client behavior.

## How It Works

The `datumctl connect` plugin sends authenticated requests to a loopback-only
daemon. The daemon enrolls one Connector identity per project and keeps its
joined networks attached. `join` establishes CONNECT-IP to a managed gateway,
and the network helper installs only the address and routes approved for that
attachment.

The control plane communicates desired state and authorization. IP packets
travel between the device and the managed gateway; they do not pass through
the Connect controller.

Earlier releases shipped a Rust daemon that also shared and dialed TCP and UDP
services and attached directly to peer Connectors. The Go daemon does not;
the plugin upgrades an installed Rust daemon to it.

## System Context

![Connect system context](../diagrams/system-overview.png)

The CLI is intentionally stateless. The daemon is the local control point and
persists desired state before applying it. The project API stores shared
identity, discovery, and attachment resources. The controller turns gateway
and binding resources into gateway service assignments and grants. A separate
privileged helper limits native interface changes to approved networks.

## Deployment Topology

![Connect deployment topology](../diagrams/deployment-topology.png)

The user-facing plugin runs only for a command. The daemon persists on the user
device. The controller runs centrally in the Milo management cluster and
reconciles remote project APIs. The platform Connect Gateway service provides
isolated project network attachments using shared multi-tenant capacity by
default or dedicated single-tenant capacity when requested.

See [Deployment Topology](./deployment-topology.md) for the complete process
inventory, platform variants, privilege boundaries, and byte paths.

## Core Concepts

### Connector Identity

Each enrolled project has a Connector resource and an Ed25519 public key. The
private key remains on the device and signs a key token for every connection
attempt. A Connector of the same name with another key is a conflict; the
daemon never adopts it.

### Desired and Observed State

The daemon stores project and managed-network intent in a private state file.
Projects and their joined networks are restored after a restart.

See [Enrollment and Reconciliation](./enrollment-and-reconciliation.md).

### Control Plane and Data Plane

Control-plane resources answer who a Connector is, what it advertises, and
which network it may join. Each joined network has one CONNECT-IP tunnel to
its gateway over HTTP/3, with a fallback to HTTP/2, carrying complete IP
packets.

### Fail-Closed Local Networking

The user daemon cannot ask the networking helper for arbitrary routes. The
helper stores an administrator-approved network or networking policy for the
user, then opens only networks inside it. Connect never changes a default
route, and puts a packet filter on each interface it creates.

## Technology Stack

| Component | Technology | Purpose |
| --- | --- | --- |
| CLI plugin | Go, Cobra, `datumctl` plugin protocol | User workflow and loopback daemon client |
| Local daemon | Go, [connect-go](https://github.com/datum-cloud/connect-go) | Durable intent, enrollment, local API, and CONNECT-IP tunnels |
| Transport | QUIC, HTTP/3 with HTTP/2 fallback, MASQUE CONNECT-IP | Authenticated IP forwarding to the managed gateway |
| Network helper | Privileged Go service with Linux TUN or macOS utun | Applies only administrator-approved networks |
| Connect controller | Go, controller-runtime, Milo multicluster runtime | Reconciles project resources, gateways, and bindings |
| Connect Gateway | Platform-managed shared or dedicated service | Terminates CONNECT-IP and forwards approved VPC traffic |

## API Resources

The Connect controller serves these resources under
`connect.datumapis.com/v1alpha1`:

| Resource | Scope | Description |
| --- | --- | --- |
| `ConnectorClass` | Cluster | Permitted transports and capabilities |
| `ConnectGatewayClass` | Cluster | Gateway controller, lifecycle policy, and operator implementation reference |
| `Connector` | Project | Device public identity, endpoint, relays, and readiness |
| `ConnectorAdvertisement` | Project | TCP and UDP services published by one Connector |
| `ConnectGateway` | Project | Desired managed gateway service and VPC attachment |
| `ConnectNetworkBinding` | Project | Approval for one Connector to attach to one gateway |

Connector identity, advertisements, gateways, and bindings are Connect-owned.
There is no conversion webhook or automatic copy from legacy Connector
resources.

## Learn More

### Components

- [Client Device Architecture](../components/client-device-architecture.md) —
  complete device process model and platform boundaries
- [Daemon Architecture](../components/daemon-architecture.md) — loopback API,
  durable state, enrollment, and tunnels
- [Network Helper Architecture](../components/network-helper-architecture.md) —
  privileged approvals, interface ownership, and packet filters
- [Controller Architecture](../components/controller-architecture.md) —
  multicluster reconciliation and gateway provisioning
- [Connect Gateway Architecture](../components/gateway-architecture.md) —
  gateway identity, admission, CONNECT-IP, and VPC forwarding

### End-to-End Flows

- [Deployment Topology](./deployment-topology.md) — process placement,
  ownership, privilege, and network boundaries
- [Enrollment and Reconciliation](./enrollment-and-reconciliation.md) — local
  durable intent and cloud enrollment
- [Managed VPC Attachment](./managed-vpc-attachment.md) — gateway and binding
  reconciliation
- [CONNECT-IP Data Plane](./connect-ip-data-plane.md) — packet path, policy,
  MTU, and recovery

### Cross-Cutting Concerns

- [Identity and Authorization](./identity-and-authorization.md) — credentials,
  keys, the daemon token, and approval boundaries
- [Resource Model](./resource-model.md) — API and local state ownership
- [Multi-Tenancy](./multi-tenancy.md) — project isolation and cross-scope rules
- [Observability](./observability.md) — logs, counters, traces, and diagnostics

## References

- [HTTP Semantics](https://www.rfc-editor.org/rfc/rfc9110)
- [HTTP/3](https://www.rfc-editor.org/rfc/rfc9114)
- [QUIC DATAGRAM](https://www.rfc-editor.org/rfc/rfc9221)
- [CONNECT-IP](https://www.rfc-editor.org/rfc/rfc9484)
