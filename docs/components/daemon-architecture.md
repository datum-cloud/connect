# Daemon Architecture

`datum-connectd` is the local control plane for one host. It owns durable
intent, cloud authorization, Connector identities, peer transports, loopback
listeners, and network attachments. The CLI is a stateless client of this
daemon rather than a second owner of those resources.

## Overview

**Key characteristics:**

- **Loopback-only API**: Axum HTTP server on `127.0.0.1:47780` by default.
- **Token protected**: setup, operate, and viewer roles with project/resource
  scopes.
- **Transactional state**: private, versioned, atomic local persistence.
- **Per-project runtime**: separate cloud client, endpoint, policy, and tasks.
- **Desired-state reconciliation**: services, dials, and managed attachments
  resume after restart.
- **Privilege separation**: optional root helper owns native interfaces while
  the user daemon keeps credentials and Connector keys.

## Architecture Diagram

```mermaid
flowchart TD
    cli[Go CLI client]
    api[Axum API and authorization]
    store[Transactional state store]
    reconcile[Reconciler]
    runtime[Per-project runtime]
    cloud[CloudConnector]
    transport[iroh HTTP/3 transport]
    listeners[Loopback dials and local services]
    network[CONNECT-IP attachment]
    helper[Network helper or native adapter]

    cli --> api
    api --> store
    api --> reconcile
    reconcile --> runtime
    runtime --> cloud
    runtime --> transport
    transport --> listeners
    runtime --> network
    network --> helper
```

## Core Components

### HTTP API

The router exposes:

| Endpoint family | Purpose |
| --- | --- |
| `/v1/health`, `/v1/status` | Health and combined desired/observed project status |
| `/v1/up`, `/v1/down` | Enrollment lifecycle |
| `/v1/services` | Create, remove, pause, and resume services |
| `/v1/dials` | Create and remove local forwards |
| `/v1/networks` | Prepare, approve, join, and leave network attachments |
| `/v1/ping` | Probe a Connector endpoint |
| `/v1/tokens` | Mint, list, and revoke delegated daemon tokens |
| `/v1/audit` | Read the bounded local mutation audit trail |

Every request receives an `x-request-id`. The health route is unauthenticated;
project data and mutations require a bearer token. Mutations are serialized so
validation, persistence, and runtime changes cannot interleave unpredictably.

### State Store

The store holds a mutex-protected state snapshot and an exclusive process lock.
Transactions clone the current state, apply validation, persist the complete
replacement, then publish it. Credentials are imported into per-project private
files. Unsupported state versions fail startup rather than being guessed.

### Control Boundary

The `Control` trait separates API intent from its live implementation. It covers
project start/stop, service and dial lifecycle, managed and peer networking,
ping, diagnostics, and shutdown. Tests can substitute an unsupported or fake
control implementation without touching real networking or cloud resources.

### Per-Project Runtime

A running project owns:

- the cloud client and renewable authorization;
- one iroh endpoint and Connector identity;
- an atomic service destination policy;
- live services, local dials, and CONNECT-IP attachments;
- endpoint publication and policy-refresh tasks;
- a cancellation tree for fail-closed shutdown.

The runtime publishes changes to peer connection details and refreshes cloud
authorization, resources, and policy every 30 seconds. If refresh fails, it
marks authorization unavailable, empties service policy, cancels dials and
network attachments, and records the error stage.

### LAN Forwarder

A managed gateway routes a Connector's whole /96 to its session. The first
address is the Connector and goes to the kernel interface. Every other address
stands for the IPv4 host in its last 32 bits, and `lan_router` handles those in
the daemon:

- A userspace TCP/IP stack ends each TCP connection and UDP flow, and the
  daemon opens it again from an ordinary socket. The LAN host sees the
  Connector machine's own address, so it needs no route back, and the daemon
  needs no extra privilege.
- A network is forwarded only when two parties agree. The machine's operator
  permits it with `--forward-networks` (or `DATUM_CONNECT_FORWARD_NETWORKS`),
  and the project advertises it for this Connector in an accepted
  `ConnectorAdvertisement`. An advertised network must lie wholly inside a
  permitted one. Without the option the daemon starts no forwarder.
- The daemon reads the advertisements when it attaches and every 30 seconds
  after. A withdrawn network stops taking packets on the next read, and its
  open TCP connections are closed. If the control plane refuses the read, the
  daemon stops forwarding at once. After four failed reads in a row for any
  other reason, it stops as well.
- Loopback, link-local, multicast and reserved IPv4 ranges are never
  forwarded to, whatever is permitted or advertised. Neither are the
  machine's own addresses: use the Connector's own address in the VPC to
  reach the machine.
- Only TCP and UDP are forwarded. Ping to a host behind a Connector gets no
  answer.
- At most 512 TCP connections and 256 UDP flows are forwarded at once, and one
  VPC address may hold 128 and 64 of them. A TCP handshake the client does not
  finish in 10 seconds, a TCP connection idle for 15 minutes, and a UDP flow
  idle for 60 seconds are closed.
- The stack accepts a TCP connection before the daemon has reached the LAN
  host. A client therefore sees a connection open and then close when the host
  is down or refuses the port.
- A UDP reply too large for one packet to the client is dropped.
- After a TCP connection closes, the same client address and port cannot
  open a new one to the same host and port for about 13 seconds.

Every peer in the VPC can send to the forwarder, and the stack library is not
written for hostile input. The forwarder therefore checks each packet's
addresses and checksum, and passes on only what the stack's own parser
takes. It lets the stack see one SYN per connection, lets only the right
acknowledgement end a handshake, contacts the LAN host only once that
handshake is over, keeps client resets from the stack, and closes finished
connections in the stack itself. If any part of the forwarder stops, the
attachment fails and rejoins.

### Site Router

`site_router` carries connections that hosts behind this Connector open to
hosts behind another. It runs only when the operator names both ends:
`--forward-networks` for the hosts of this site that may send, and
`--site-networks` for the networks elsewhere they may send to.

The attachment then opens a second interface, for IPv4, that carries the
permitted site networks. The LAN routes those networks to the machine and the
kernel forwards the packets into the interface. The daemon rewrites each one
to IPv6: the sender becomes its IPv4 address inside this Connector's /96, and
the destination the same inside the range the other Connector's advertisement
was given. The other Connector's LAN forwarder delivers it.

Answers return to an address in this Connector's /96, which is also where
peers send to reach hosts here. The router keeps a table of the flows its own
hosts opened. A packet that answers one is rewritten back to IPv4. Anything
else goes to the LAN forwarder. So through the site router a peer can put an
IPv4 packet on this LAN only as the answer to a flow a host here opened, and
only from the Connector the flow was sent to. The LAN forwarder still lets
peers open connections to the hosts this Connector advertises.

- Destinations come from the other Connectors' accepted advertisements, read
  every 30 seconds under the same failure rules as the LAN forwarder's list.
  A route is used only when the operator permitted its network, it overlaps
  none of this site's networks, and its range lies in the attached VPC. A
  network that two Connectors claim is routed to neither.
- At most 4096 flows at once, of which one host may hold 1024. The share is
  counted by source address, so it does not hold against a LAN host that
  forges the addresses of others.
- A UDP flow ends after 60 seconds of silence. A TCP flow ends after 4
  minutes if the other site never answers, after 2 hours 4 minutes of
  silence once it has, and 10 seconds after a reset or both sides' FIN.
- TCP and UDP without IPv4 options or fragments. The interface MTU is 1260,
  which is the VPC's 1280 less the larger IPv6 header.
- The interface goes through the networking helper under an exact
  administrator approval that names both sets of networks. If it cannot be
  opened, or fails later, the attachment runs on without site routing and
  reports `site_error`.

### Transport Policy

The daemon rebuilds a complete destination policy from durable services and
current cloud discovery, then swaps it atomically. Each destination identifies
one exact TCP or UDP local target and a set of authenticated peer endpoint IDs.
Sessions invalidated by a policy change are cancelled.

## Request Flow

```mermaid
sequenceDiagram
    participant CLI
    participant API
    participant Auth
    participant Store
    participant Runtime
    participant Cloud
    participant Transport

    CLI->>API: authenticated mutation
    API->>Auth: verify role, project, scope
    API->>Store: atomically persist desired intent
    Store-->>API: committed
    API->>Runtime: apply intent
    Runtime->>Cloud: reconcile resources
    Runtime->>Transport: rebuild listener or policy
    Transport-->>Runtime: observed state
    Runtime-->>API: result
    API->>Store: persist observed state
    API-->>CLI: JSON plus request ID
```

For a recoverable live failure, desired state remains committed and status
records the observed error. A later periodic or startup reconciliation retries
the same intent.

## Startup and Shutdown

Startup validates protected storage, initializes the setup token, loads state,
constructs the real control runtime, resets stale observed flags, and launches
reconciliation. Projects marked `desired_up` retry transient resume failures
with bounded backoff.

Graceful shutdown stops the HTTP server, cancels project runtimes, closes
listeners and transports, and removes owned interfaces. Helper-backed adapters
also disappear when authenticated IPC closes.

## External References

- [Client Device Architecture](./client-device-architecture.md)
- [Architecture Overview](../architecture/README.md)
- [Enrollment and Reconciliation](../architecture/enrollment-and-reconciliation.md)
- [Daemon operational guide](../../connect-lib/daemon/README.md)
