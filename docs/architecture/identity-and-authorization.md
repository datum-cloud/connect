# Identity and Authorization

Connect uses separate identities for the human or workload operating the
device, the Connector transport endpoint, callers of the local daemon, and a
managed gateway. Keeping those identities distinct limits what a compromise at
one boundary can authorize.

## Identity Types

| Identity | Stored where | Used for |
| --- | --- | --- |
| Datum user or service account | Host session reference or protected credential file | Project API authorization |
| Connector keypair | Private daemon state directory; public key in `Connector` | Managed gateway sessions and stable device identity |
| Daemon setup token | Owner-only file in the daemon state directory | Loopback API authentication |
| Gateway endpoint identity | Protected platform gateway state | Gateway endpoint authentication |
| Networking-helper peer credentials | Protected local helper configuration and socket | Authorize one user daemon and approved networks |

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

The daemon refuses a Ready binding that publishes no transport. Such control
planes expect a client to request a short-lived secret credential from the
credential broker; the Rust daemon of earlier releases did, and this daemon
does not.

## Cloud Credentials

Interactive enrollment pins a `datumctl` session identifier, not its access or
refresh token. The daemon invokes `datumctl auth get-token` to refresh access
using that session. `up --auth oidc` explicitly replaces stored authorization;
`up --auth stored` reuses it.

Machines with no interactive user use a credentials file. The daemon checks
the file's type, owner and permissions, and keeps the rotated refresh token in
a private copy. The daemon always runs as a user, never as a privileged
service.

The credentials file's principal is not tied to one Connector: it can reach
every resource its grants cover in the project. The proposed
[per-Connector identity](../enhancements/connector-identity/README.md) gives
each unattended device a service account limited to its own Connector.

## Local Daemon Token

The loopback API accepts one bearer token, the setup token, which the daemon
writes to `daemon_auth/setup.token` in its state directory with mode 0600. An
interactive CLI loads it; automation must pass it explicitly with
`--token-file` or `DATUM_CONNECT_TOKEN`. The daemon does not mint scoped
tokens; the Rust daemon of earlier releases did.

The API client accepts only `localhost` or literal loopback addresses. Loopback
reduces exposure but does not replace token authentication. Request and
authorization bodies are never written to diagnostic logs.

## Authorization Boundaries

| Action | Required authority |
| --- | --- |
| Enroll or refresh a Connector | Datum principal authorized in the project |
| Join a managed VPC | Permission to create or reuse the project `ConnectNetworkBinding` |
| Enter a managed gateway | Token signed by the Connector key the gateway has authorized for the VPC |
| Install address and routes | Exact network approval or administrator-approved networking policy for the user |

Authorization is checked at multiple layers intentionally. A binding without a
gateway grant, a grant without the matching Connector key, or a session without
local helper approval is insufficient on its own.

## Pinning and Ownership

A Connector of the device's name that holds another key is a conflict; the
daemon adopts nothing. The daemon uses only the binding whose `connectorRef`
and `networkRef` name this Connector and the network, and never deletes
another Connector's binding.

Deleting the Connector is a revocation boundary. In demand mode a binding is
not one: every Ready Connector in the project holds a baseline key on every
managed gateway, and deleting a binding removes only any private DNS route it
added. `up` does not recreate a deleted Connector. Current key rotation requires resource
replacement and is not yet a production-grade lifecycle.

## Secret Handling

Private state and credentials use owner-restricted files, reject unsafe file
types, and are replaced atomically. The helper executable and its approval
file are root-owned and validated before privileged use.

## Related Documentation

- [Enrollment and Reconciliation](./enrollment-and-reconciliation.md)
- [Multi-Tenancy](./multi-tenancy.md)
- [Network Helper Architecture](../components/network-helper-architecture.md)
- [Headless preview validation](../headless-preview.md)
- [Per-Connector identity (proposed)](../enhancements/connector-identity/README.md)
