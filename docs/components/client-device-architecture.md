# Client Device Architecture

The client device is the user-facing edge of Connect. It turns short-lived CLI
commands into durable local intent and attaches the device to approved project
networks without requiring a terminal to remain open.

This document describes the complete device boundary. The
[daemon architecture](./daemon-architecture.md) and
[network-helper architecture](./network-helper-architecture.md) cover the two
long-running processes in greater detail. Connect runs on macOS and Linux;
Connect does not support Windows yet.

## Overview

![Client device architecture](../diagrams/client-device.png)

`datumctl-connect` runs only for the duration of a command. The daemon persists
independently as the device's local control plane. The helper is installed on
the first network join, when native CONNECT-IP networking requires elevated
interface and route access.

## Processes

| Process | Lifetime | Responsibility |
| --- | --- | --- |
| `datumctl` | One command | Supplies login and project context and invokes the plugin |
| `datumctl-connect` | One command | Presents the UX, validates command input, and calls the daemon API |
| `datum-connectd` | Persistent user service | Owns identity, authorization, desired state, and CONNECT-IP tunnels |
| `datum-connect-network-helper` | Persistent root service, one per user | Owns only pre-approved native interfaces, routes, packet filters and split DNS |

Local applications are not Connect processes. They remain ordinary TCP, UDP,
or IP clients and servers that reach the project network through
operating-system routes.

## Command Boundary

The plugin is intentionally stateless. It discovers or installs the local
service, reads the daemon token, sends one authenticated request to the
loopback API, formats the result, and exits. It does not retain transport
sessions or cloud resources.

The daemon client accepts only `localhost` or literal loopback addresses and
does not follow redirects. The default endpoint is `127.0.0.1:47780`.

This separation means closing a terminal does not stop a managed network
attachment. `leave` and `down` change the daemon's durable intent.

On Windows the plugin refuses every command that needs the daemon with
"Connect does not support Windows yet". Help and version still work.

## Persistent Daemon

The daemon is the device's authority for:

- one Connector identity and cloud authorization context per project;
- private storage of project and managed-network intent;
- enrollment of the Connector;
- CONNECT-IP session lifecycle, one tunnel per joined network;
- restart recovery of joined networks.

## Network Attachment

For `join`, the daemon establishes CONNECT-IP with a managed gateway and the
helper bridges packets to a native interface. Managed gateway intent is
durable: joined networks attach again after a restart.

## Privilege Boundary

The daemon runs as the user. The separate root helper has no Datum credentials
or Connector private key. It serves only the configured user's daemon and acts
only within a root-owned approval: a networking policy for the user, or an
exact approval of one interface, address, MTU and route set. Closing the
helper session removes the helper-owned interface and routes.

## State and Files

| State | Owner | Persistence |
| --- | --- | --- |
| Desired Connect state | Daemon state directory | Durable and atomically replaced |
| Project Connector private keys and credential references | Daemon private files | Durable and never published to the project API |
| Approvals | Helper, root-owned | Durable until an administrator revokes them |
| Live tunnels and interfaces | Daemon or helper memory and kernel state | Reconstructed or removed after process exit |

A process lock prevents two daemons from owning one state directory.

## Platform Deployment

| Platform | Default deployment |
| --- | --- |
| macOS | Per-user launchd daemon; root launchd network helper; utun interfaces |
| Linux | Per-user systemd daemon; root systemd network helper instance; TUN interfaces |
| Windows | Not supported yet |

The daemon always runs as a user, also with a credentials file. A system
service an earlier release installed is not upgraded; the plugin's `daemon`
commands take `--system` to stop and remove it.

## Failure and Recovery

- Daemon restart resumes desired projects and reattaches their joined
  networks.
- Cloud authorization failure stops network attachments rather than
  continuing with stale access.
- A missing or changed helper approval prevents interface creation without
  discarding the managed attachment intent.
- A withdrawn binding stops its attachment; the daemon attaches again when the
  binding returns.
- Deleting the cloud Connector is a revocation boundary; `up` does not
  recreate it.

## Related Documentation

- [Deployment Topology](../architecture/deployment-topology.md)
- [Daemon Architecture](./daemon-architecture.md)
- [Network Helper Architecture](./network-helper-architecture.md)
- [CONNECT-IP Data Plane](../architecture/connect-ip-data-plane.md)
- [Identity and Authorization](../architecture/identity-and-authorization.md)
