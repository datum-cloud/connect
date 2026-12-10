# Daemon Architecture

`datum-connectd` is the local control plane for one host. It owns durable
intent, cloud authorization, the Connector identity, and network attachments.
The CLI is a stateless client of this daemon rather than a second owner of
those resources. The daemon is written in Go on the
[connect-go](https://github.com/datum-cloud/connect-go) SDK and runs on macOS
and Linux. The [daemon guide](../../connect-daemon/README.md) is the detailed
reference; this page gives the shape.

## Overview

**Key characteristics:**

- **Loopback-only API**: plain HTTP on `127.0.0.1:47780` by default.
- **Token protected**: one setup token, written to the state directory with
  mode 0600. The health route needs none.
- **Durable intent**: the project, its Connector, its authorization and its
  joined networks are saved and attached again after a restart.
- **One tunnel per network**: each joined network has its own helper
  session, TUN interface and CONNECT-IP tunnel, so one network failing does
  not affect another.
- **Privilege separation**: the root network helper owns native interfaces
  while the user daemon keeps credentials and the Connector key.

## Architecture Diagram

```mermaid
flowchart TD
    cli[Go CLI client]
    api[Local API]
    store[connectd.json and Connector key]
    project[Project runtime]
    cloud[Datum API client]
    tunnel[CONNECT-IP tunnel per network]
    helper[Network helper]
    site[LAN forwarder and site router, Linux only]

    cli --> api
    api --> store
    api --> project
    project --> cloud
    project --> tunnel
    tunnel --> helper
    tunnel --> site
```

## Core Components

### Local API

| Endpoint | Purpose |
| --- | --- |
| `/v1/health`, `/v1/status` | Health and combined desired/observed project status |
| `/v1/up`, `/v1/down` | Enrollment lifecycle |
| `/v1/networks`, `/v1/networks/{network}` | Join and leave network attachments |
| `/v1/networks/{network}/setup` | The approval plan the network helper needs |

Every response carries a request ID. Routes an earlier release's daemon
served for services, dials, ping, scoped tokens and the audit log answer
`not_supported`. The wire format of the routes above is the one the earlier
daemon used, so the plugin works with both during an upgrade.

### State

The daemon keeps `daemon/connectd.json` and each project's Connector key
under its state directory, private to the user, and holds a lock while it
runs. On its first start after an upgrade it imports the earlier daemon's
`daemon/state.json` without writing it. See
[State on disk](../../connect-daemon/README.md#state-on-disk).

### Project Runtime

A connected project owns:

- the Datum API client, authorized by the pinned `datumctl` session or a
  credentials file;
- the Connector, created on `up` or the first `join` and re-read by `up`;
- the device key, which signs a key token for every connection attempt;
- one attachment per joined network.

`join` finds or creates the device's `ConnectNetworkBinding` for the network
through a managed `ConnectGateway`, waits for it to be Ready, and attaches. It
creates a gateway only when the caller names a location for it, after the
project has none for the network. `leave` detaches and keeps the binding unless asked to
remove it. The daemon re-reads each binding every 30 seconds; a change to its
gateway, VPC, address or routes restarts that one attachment.

### Attachments

Each attachment asks the network helper for a TUN interface, opens a
CONNECT-IP tunnel over HTTP/3, falling back to HTTP/2, and has the helper apply
the address, routes, MTU and split DNS the gateway assigns. Retries back off
from 1 second to 1 minute. The gateway must advertise only routes the binding
lists, or the network is refused. See
[How an attachment behaves](../../connect-daemon/README.md#how-an-attachment-behaves).

### LAN Forwarder and Site Router

On Linux a machine on a LAN can be a site router. The operator permits LAN
networks with `--forward-networks` and remote site networks with
`--site-networks`; the project must also advertise them in accepted
`ConnectorAdvertisement` resources. The daemon reads the advertisements every
30 seconds and stops forwarding when the control plane refuses a read. See
[Site routing](../../connect-daemon/README.md#site-routing).

## Startup and Shutdown

Startup takes the state lock, writes the setup token if it is missing, imports
an earlier daemon's state once, loads the saved projects and attaches their
joined networks. Shutdown closes the tunnels and the helper sessions; the
helper removes the interfaces it created.

## External References

- [Client Device Architecture](./client-device-architecture.md)
- [Network Helper Architecture](./network-helper-architecture.md)
- [Architecture Overview](../architecture/README.md)
- [Daemon guide](../../connect-daemon/README.md)
