# Connect documentation

Use these guides to install, operate, and develop Datum Connect.

## Learn and use Connect

- Start with the [product overview](product/README.md) to understand what
  Connect provides and when to use each connectivity model.
- Read the [core concepts](product/concepts.md) for the vocabulary used by the
  CLI and the rest of these guides.
- Follow [Getting started](guides/getting-started.md) to connect a device and
  join your first network.

Connect runs on macOS and Linux. Connect does not support Windows yet.

### Common tasks

- [Access a managed project network](guides/project-network-access.md)

### Install and validate

- [Install the preview](INSTALL.txt) on a supported host.
- [Validate the headless preview](headless-preview.md) with the CLI and daemon.

## Understand Connect

- Start with the [architecture overview](architecture/README.md).
- See the [deployment topology](architecture/deployment-topology.md) for the
  process placement across user devices, Milo, project control planes, the
  Connect Gateway service, and VPCs.

### Components

- [Client device](components/client-device-architecture.md) — CLI, daemon,
  local applications, privilege separation, and platform deployment.
- [Daemon](components/daemon-architecture.md) — loopback API, durable state,
  enrollment, and tunnels.
- [Network helper](components/network-helper-architecture.md) — privileged
  approvals, packet filters, and native interface ownership.
- [Controller](components/controller-architecture.md) — Milo multicluster
  reconciliation and Connect Gateway service assignment.
- [Connect Gateway](components/gateway-architecture.md) — gateway identity,
  admission, CONNECT-IP termination, TUN forwarding, and VPC integration.

### End-to-End Flows

- [Enrollment and reconciliation](architecture/enrollment-and-reconciliation.md)
- [Managed VPC attachment](architecture/managed-vpc-attachment.md)
- [CONNECT-IP data plane](architecture/connect-ip-data-plane.md)
- [Managed-network Galactic prototype](managed-network-galactic-prototype.md)

### Cross-Cutting Concerns

- [Identity and authorization](architecture/identity-and-authorization.md)
- [Resource ownership and state](architecture/resource-model.md)
- [Multi-tenancy](architecture/multi-tenancy.md)
- [Observability and diagnostics](architecture/observability.md)
- [Per-Connector identity](enhancements/connector-identity/README.md), a
  proposal not yet implemented

### Implementation Guides

- [Connect API and controller](../connect-controller/README.md) describes project resources and gateway reconciliation.
- [Daemon guide](../connect-daemon/README.md) describes the daemon, the network helper, approvals, site routing, and the upgrade from an earlier release.

## Develop and release

- Start with the repository [README](../README.md) for build and test commands.
- Release notes for each version are on its [GitHub release](https://github.com/datum-cloud/connect/releases).
