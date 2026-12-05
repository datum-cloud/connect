# Identity and Authorization

Connect uses separate identities for the human or workload operating the
device, the Connector transport endpoint, callers of the local daemon, and a
managed gateway. Keeping those identities distinct limits what a compromise at
one boundary can authorize.

## Identity Types

| Identity | Stored where | Used for |
| --- | --- | --- |
| Datum user or service account | Host session reference or protected credential file | Project API authorization |
| Connector keypair | Private daemon repository; public key in `Connector` | Peer authentication, managed gateway sessions, and stable device identity |
| Daemon bearer token | Secret presented locally; salted hash in daemon state | Loopback API roles and scopes |
| Gateway endpoint identity | Protected platform gateway state | Gateway endpoint authentication |
| Networking-helper peer credentials | Protected local helper configuration and IPC | Authorize one user daemon and bounded adapter plans |

No Connector private key is stored in the project API. Gateway status exposes
only the public endpoint ID. The networking helper has no cloud credentials or
Connector key.

## Managed Gateway Sessions

A managed gateway authenticates a device by its Connector key. The control
plane authorizes the Connector's published public key on the gateway and
publishes the non-secret connection details in the `ConnectNetworkBinding`
status: the policy revision, the network plan, and the transport with its
gateway hostname and VPC selector. The binding is usable when its `Ready`
condition is true.

To open a session the daemon signs a short-lived token with the Connector's
private key. The token names the public key, the VPC selector, and the gateway
hostname, and it carries an issue time, an expiry at most five minutes later,
and a random nonce. A token signed for one gateway or VPC is refused by any
other. The private key never leaves the daemon, and no secret passes through
the project API.

The token only opens the session. The session lasts while the gateway keeps
its authorization record for the device, so there is nothing to renew.
Removing the record ends the session, and a later attempt is refused with 401
or 403. The daemon treats that answer as a loss of authorization, not as a
transport failure: it re-reads the binding and retries with backoff.

Control planes that do not publish the transport in the binding status use
the earlier flow, in which the daemon requests a short-lived secret credential
for the binding from the credential broker and renews it before it expires.

## Cloud Credentials

Interactive enrollment pins a `datumctl` session identifier, not its access or
refresh token. The daemon invokes `datumctl auth get-token` to refresh access
using that session. `up --auth oidc` explicitly replaces stored authorization;
`up --auth stored` reuses it.

Service deployments use an imported credential file. The daemon validates the
source, copies it into private storage, and no longer depends on the original
path. Root/system daemons must use file-based credentials; a user's interactive
OIDC session is never passed to a privileged service.

## Local Daemon Roles

The loopback API accepts bearer tokens with three roles:

| Role | Purpose |
| --- | --- |
| `setup` | Initial full-control bootstrap token kept in protected service state |
| `operate` | Delegated mutations limited to one project and optional resource scopes |
| `viewer` | Read-only project status and diagnostics |

Operate tokens may be scoped to the whole project or to a specific
`service:<id>` or `dial:<port>`. Only the setup token can create a dial that
listens on a non-loopback address, because that forward lets other hosts use the
device's Connector identity. Status output for a resource-scoped operator
omits Connector, authentication, transport, and network details outside that
scope. The daemon stores a salted hash, supports expiry and revocation, and
keeps a bounded mutation audit trail.

The API client accepts only `localhost` or literal loopback addresses. Loopback
reduces exposure but does not replace token authentication. Request and
authorization bodies are never written to diagnostic logs.

## Authorization Boundaries

| Action | Required authority |
| --- | --- |
| Enroll or refresh a Connector | Datum principal authorized in the project |
| Advertise a service | Owner of the enrolled Connector and matching local daemon scope |
| Reach a private service | Serving Connector policy resolves caller key as approved |
| Create public ingress | Explicit `--public` plus permission to create the owned HTTPProxy |
| Join a managed VPC | Permission to create or reuse the project `ConnectNetworkBinding` |
| Enter a managed gateway | Token signed by the Connector key the gateway has authorized for the VPC |
| Install address and routes | Exact peer approval or administrator-approved managed-client policy |
| Route direct-peer packets | Explicit protocol and direction rules on both operators' configuration |

Authorization is checked at multiple layers intentionally. A binding without a
gateway grant, a grant without the matching Connector key, or a session without
local helper approval is insufficient on its own.

## Pinning and Ownership

Connector names resolve to public keys when a service allowlist, dial, or peer
binding is created. Saved intent uses the key. Cloud resources created by the
daemon carry the Connector owner label and owner reference; reconciliation
refuses to overwrite a foreign object or an administrator-edited incompatible
specification.

By default the daemon generates each project's key in its private state.
`--connector-key-file` instead reads one key, for every project, from a
read-only file such as a mounted Secret, so a container without persistent
state keeps one identity. The daemon never writes that file. Enrollment from
empty state adopts an existing Connector only when its public key matches, and
a key that disagrees with saved state is a conflict. See
[Run Connect in a container](../guides/run-in-a-container.md#injected-identity).

Deleting the Connector is an immediate revocation boundary. Refresh does not
silently recreate a deleted Connector. Current key rotation requires resource
replacement and is not yet a production-grade lifecycle.

## Secret Handling

Private state and credentials use owner-restricted files, reject unsafe file
types, and are replaced atomically. Windows additionally requires protected
ACLs and rejects reparse points. Networking configuration files and driver
artifacts are pinned and validated before privileged use.

## Related Documentation

- [Enrollment and Reconciliation](./enrollment-and-reconciliation.md)
- [Multi-Tenancy](./multi-tenancy.md)
- [Network Helper Architecture](../components/network-helper-architecture.md)
- [Headless preview validation](../headless-preview.md)
