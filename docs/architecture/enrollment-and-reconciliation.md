# Enrollment and Reconciliation

Enrollment binds a local, device-held transport key to a Connector resource in
one project. Reconciliation turns saved user intent into running endpoints and
cloud resources without treating transient runtime state as durable truth.

## Design Goals

- Keep private Connector keys and reusable credentials off the project API.
- Make `up`, `join`, `leave`, and `down` idempotent.
- Persist desired state before reporting a mutation as successful.
- Resume safe durable intent after process or host restart.
- Fail visibly when authorization, readiness, or local approval is missing.

## Enrollment Flow

```mermaid
sequenceDiagram
    actor User
    participant CLI as datumctl connect
    participant Daemon
    participant Auth as datumctl auth or credential file
    participant API as Project API
    participant Controller

    User->>CLI: up --project PROJECT
    CLI->>Daemon: POST /v1/up
    Daemon->>Daemon: persist desired_up and auth provenance
    Daemon->>Auth: obtain or refresh access token
    Daemon->>Daemon: load or create project key
    Daemon->>API: create or update Connector
    Controller->>API: validate identity and class, report eligibility
    API-->>Daemon: Connector status and identity
    Daemon->>Daemon: persist connector and running state
    Daemon-->>CLI: enrolled status
```

Interactive macOS and Linux setup stores a secret-free reference to the current
`datumctl` session and asks `datumctl auth get-token` when authorization must be
refreshed. Credential-file mode uses a validated, refreshable credentials file
and keeps the rotated refresh token in daemon-owned private storage.

The daemon creates a hostname-derived Connector name unless the user selects
one. Existing Connector names and keys remain stable. A name collision requires
an explicit alternative; Connect does not adopt another device's identity.

## Readiness

The controller accepts a Connector only when its public key is a valid 32-byte
hex value and the referenced ConnectorClass permits `masque-v1`. Connector
readiness describes eligibility, not whether the device is online. An enrolled
device can be ready before its first join and remain ready after disconnect.
Binding authorization and gateway authentication still apply to each join.

Coordinate the controller and client upgrades. An old client may wait for
`status.leaseRef`, which the new controller no longer publishes. Conversely,
an old controller will mark a new client offline because it never renews a
Lease. In a maintenance window, stop the old clients, upgrade the controller,
then start matching clients. Roll back both versions together if necessary.
Existing Connector-owned Leases are ignored; deleting them is not required.
Provider and controller leader-election Leases are separate and must be kept.

## Durable State

The daemon keeps one state document, `daemon/connectd.json`, containing:

- each project's desired state;
- the Connector name and UID;
- the `datumctl` session or credentials file reference;
- the joined networks and the gateway chosen for each.

The state file is written with private permissions and atomically renamed into
place. A process lock prevents two daemons from opening the same state
directory. On its first start after an upgrade, the daemon imports the
earlier Rust daemon's `daemon/state.json` without writing it.

## Restart Reconciliation

At startup the daemon resumes projects whose `desired_up` flag is set: it
restores cloud authorization and attaches each joined network again.

The daemon records the stage and last error instead of erasing intent.
Failed attachments retry with backoff. Commands remain idempotent: running
`up` or `join` again changes nothing when the objects exist, while a
conflicting request, such as a `--gateway` other than the one a binding
names, changes nothing and says how to resolve it.

## Shutdown and Removal

`down` stops the project and closes its attachments. It does not delete the
saved configuration. A later interactive `join` asks before it reconnects the
project. `leave` clears one managed attachment's intent and keeps its
`ConnectNetworkBinding`; `leave --remove-binding` deletes it as well.
Repeating `leave` is safe.

## Failure Boundaries

| Failure | Result |
| --- | --- |
| Access token cannot refresh | Project remains desired but not running; stage is recorded |
| Connector class is invalid | Connector is not Ready; dependent advertisements and bindings do not become usable |
| State replacement fails | Mutation is not published in memory |
| Cloud status update conflicts | Client retries using the latest resource version and ownership checks |
| Local networking approval is missing or stale | Attachment remains desired but no interface is created |

## Related Documentation

- [Architecture Overview](./README.md)
- [Identity and Authorization](./identity-and-authorization.md)
- [Resource Model](./resource-model.md)
- [Daemon Architecture](../components/daemon-architecture.md)
