# Deployment Topology

Connect is not one service process. It is a set of host, control-plane, and
data-plane processes deployed in different trust and network boundaries. This
document shows where each process runs and which team or user operates it.

## Deployment at a Glance

![Connect deployment topology](../diagrams/deployment-topology.png)

The plugin and daemon run on each user device. The controller runs once in the
Milo management cluster. Project resources live in the project control plane,
and the platform Connect Gateway service attaches approved sessions to project
VPCs. Gateway capacity can be shared across tenants or dedicated to one tenant.
The controller and project API never carry application bytes or IP packets.
Connect runs on macOS and Linux devices; Connect does not support Windows yet.

## Process Inventory

| Process | Runs in | Lifetime | Privilege and responsibility |
| --- | --- | --- | --- |
| `datumctl` | User shell or automation host | One CLI invocation | Selects login and project context, then launches the plugin |
| `datumctl-connect` | Same user host as `datumctl` | One plugin invocation | Stateless UX, installation workflow, and loopback daemon client |
| `datum-connectd` | macOS or Linux user device | Persistent user service | Owns cloud authorization, Connector keys, durable intent, and CONNECT-IP tunnels |
| `datum-connect-network-helper` | macOS or Linux user device | Persistent root service, one per user, installed on the first join | Owns only approved interfaces, routes, packet filters and split DNS; has no cloud credentials or Connector key |
| `connect-controller` | Milo management cluster | Persistent Kubernetes Deployment with leader election | Discovers projects and reconciles Connect resources, gateway assignments, and grants |
| Connect Gateway service | Platform gateway data plane | Platform managed; shared by default or dedicated on request | Authenticates CONNECT-IP clients and forwards approved packets through an isolated project-network attachment |

## User Device

### macOS and Linux

The plugin is executed by `datumctl` for each command and exits after printing
the result. A per-user launchd or systemd service keeps
`datum-connectd` running independently of the terminal. Its loopback API
defaults to `127.0.0.1:47780` and requires a daemon bearer token for all project
operations.

The separately installed root helper owns native interfaces and exact routes.
The user daemon retains the Datum session and Connector private keys. The
helper passes each interface's descriptor to the daemon over a protected local
socket and accepts no arbitrary privileged commands.

The daemon always runs as a user, also with a credentials file. A system
daemon an earlier release installed is not upgraded.

### Windows

Connect does not support Windows yet. The plugin builds for Windows and
refuses every command that needs the daemon.

## Management Plane

`connect-controller` runs as a Kubernetes Deployment in the Milo management
cluster. Leader election ensures one active reconciler. The process engages
each project that has an active Connect `ServiceConsumer`, through
service-catalog's consumer provider. It reads cluster-scoped ConnectorClass
configuration and obtains clients for project control planes.

The controller container runs non-root with a read-only root filesystem. Its
metrics endpoint is on port 8080 and health probes use port 8081. These ports are
cluster-operational endpoints and are unrelated to the Connect data plane.

## Project Control Plane

Each project control plane stores the desired and observed resources for that
tenant. It does not run a per-project Connect server process. The shared
controller watches these remote APIs and reconciles:

- Connector identity and configuration readiness;
- service advertisements;
- logical gateway intent, assignment, and grants;
- Connector-to-gateway bindings and their derived addresses and routes;
- gateway endpoint and applied-configuration status.

This API traffic is control-plane traffic only. CONNECT-IP packets do not
traverse the project API server.

## Gateway and VPC Data Plane

Each `ConnectGateway` maps to a logical service assignment, not a dedicated
process. Shared multi-tenant capacity is the default long-term model. A user can
request dedicated single-tenant capacity when the platform offers that option.
Both placements expose the same endpoint, grant, route, and readiness contract.
The selected `ConnectGatewayClass` controls the service lifecycle, including
whether capacity is continuously available or activated on demand and released
after an idle grace period.

The service terminates authenticated CONNECT-IP sessions, applies project- and
Connector-scoped policy, and exchanges approved packets through an isolated
attachment to the selected project Network. Physical processes, interfaces,
privileges, and scheduling are internal to the platform gateway data plane; the
controller itself remains outside the packet path and needs no packet-forwarding
privileges.

Gateway metrics are operator-only and are not exposed on the project VPC
interface.

## Common Deployment Paths

### Managed VPC Attachment

```text
host packet
  -> local interface and device daemon
  -> CONNECT-IP over HTTP/3 or HTTP/2
  -> Connect Gateway service
  -> isolated project-network attachment
  -> VPC destination
```

The controller and project API prepare the binding and gateway grant but are
not in the packet path.

## Related Documentation

- [Architecture Overview](./README.md)
- [Managed VPC Attachment](./managed-vpc-attachment.md)
- [CONNECT-IP Data Plane](./connect-ip-data-plane.md)
- [Daemon Architecture](../components/daemon-architecture.md)
- [Controller Architecture](../components/controller-architecture.md)
- [Network Helper Architecture](../components/network-helper-architecture.md)
