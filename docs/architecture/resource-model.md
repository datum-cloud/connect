# Resource Model

Connect divides state between a project control plane, one local daemon
repository, and live process memory. Each location has a distinct owner and
recovery role.

## Control-Plane Resources

| Resource | Scope | Desired state | Important status |
| --- | --- | --- | --- |
| `ConnectorClass` | Cluster | Allowed transports and capabilities | Valid configuration and Ready |
| `ConnectGatewayClass` | Cluster | Controller, lifecycle policy, operator parameter reference | Accepted and Ready |
| `Connector` | Project | Class, public key, endpoint, relay URLs | Configuration readiness and assigned addresses; not session presence |
| `ConnectorAdvertisement` | Project | Connector reference, TCP/UDP ports, and the IPv4 networks behind the Connector that it forwards to | Accepted/Ready conditions, and the VPC range for each network per binding |
| `ConnectGateway` | Project | Gateway class, network, routes, relay policy, peer routing | Service assignment, phase, idle time, endpoint ID, Ready |
| `ConnectNetworkBinding` | Project | Connector and gateway references | Assigned and peer addresses, routes, relays, Ready |
| `HTTPProxy` | Project, NSO API | Explicit public hostname and backend | Ingress acceptance and hostnames |
| `Network` | Project, NSO API | VPC selected by name | Consumed through an isolated gateway attachment |

All namespaced Connect resources carry Milo's Project parent-context
annotation. `ConnectorClass` is management-cluster configuration;
`ConnectGatewayClass` is cluster-scoped within each entitled project and is
installed by the Connect service because the platform defines the available
gateway service profiles.

## Ownership Graph

```mermaid
flowchart TD
    cc[ConnectorClass]
    gc[ConnectGatewayClass]
    c[Connector]
    a[ConnectorAdvertisement]
    hp[HTTPProxy]
    g[ConnectGateway]
    gs[Connect Gateway service]
    n[NSO Network]
    b[ConnectNetworkBinding]

    c --> cc
    c -->|owner reference| a
    c -->|owner reference| hp
    g --> gc
    g -->|logical assignment| gs
    gs -->|isolated attachment| n
    b --> c
    b --> g
    b -->|grant contribution| gs
```

The Connect API owns the logical gateway assignment and grant relationship, not
the gateway service's deployment objects. Secrets, configuration objects,
processes, and scheduling resources used by a particular runtime are internal
to that platform implementation and are not part of the client contract.

Daemon-created child resources carry an owner label and a Connector owner
reference. Before reuse or deletion, the client checks both the label and owner
UID. Existing foreign resources and incompatible administrator edits are not
adopted or overwritten.

## Local Durable State

The daemon's state, `daemon/connectd.json`, is organized by project:

| State | Desired fields | Observed fields |
| --- | --- | --- |
| Project | Connector name, `desired_up`, auth source | running, enrolled, Connector identity, last error |
| Managed network | network, chosen gateway and `desired_attached` | running, lifecycle state, last error stage |

Desired state survives a restart and drives reattachment. Private keys and
credentials live in protected files beside the state document rather than
inside Kubernetes resources.

## Live Runtime State

For each running project, memory holds the current cloud client and the
network attachments. This state is disposable. The daemon reconstructs it from
durable intent plus current control-plane status.

## Consistency Model

Local state is atomically persisted. Cloud resources are eventually consistent and reconciled
with deterministic names. Create conflicts are followed by a read; resource
version and ownership checks prevent uncertain requests from producing silent
adoption or destructive overwrite.

Status deliberately presents both desired and observed state. For example, a
managed network may be `desired_attached: true` but `running: false` with an
`approval_required` error. That is a recoverable convergence state, not missing
intent.

## Deletion Semantics

- Deleting a ConnectNetworkBinding removes the gateway grant on
  reconciliation. In demand mode that is the Connector's key on the binding's
  gateway, removed on the next sweep; the Connector keeps its address claims,
  so binding again restores the same addresses. The binding also carried
  private DNS eligibility and the published connection details.
- Deleting a Connector revokes the enrollment and, in demand mode, its key on
  every gateway and Location in the project; `up` does not recreate it.
- `leave` closes the local path and keeps the binding. `leave --remove-binding`
  deletes it afterwards, so a deletion failure cannot leave traffic flowing
  contrary to local intent.
- Key rotation currently requires resource replacement rather than in-place
  mutation.

## Related Documentation

- [Architecture Overview](./README.md)
- [Enrollment and Reconciliation](./enrollment-and-reconciliation.md)
- [Managed VPC Attachment](./managed-vpc-attachment.md)
- [Controller Architecture](../components/controller-architecture.md)
