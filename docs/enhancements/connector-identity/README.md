# Per-Connector identity

> [!NOTE]
>
> This is a proposal. None of it is implemented. It answers
> [#182](https://github.com/datum-cloud/connect/issues/182).

This document records the decision on whether each Connector gets its own
identity for the project API, and how to add one without breaking Connectors
that are already enrolled.

## Decision

1. An unattended device, one that signs in with a credentials file, gets a
   service account of its own once it has enrolled. That account can read
   what the daemon reads and can write only the objects that belong to its
   Connector.
2. An interactive device keeps calling the API as the signed-in user, through
   the pinned `datumctl` session. The user is the right principal there.
3. The change adds fields and is opt in. No field is renamed or moved, and a
   Connector that does not opt in works as it does today.

## Why

A device has two credentials today
([identity and authorization](../../architecture/identity-and-authorization.md)):

| Credential | Scope today | After a theft |
| --- | --- | --- |
| Connector key (`spec.publicKey`) | One device, on the managed gateway | The copy is refused when another device in the project already holds the key ([#172](https://github.com/datum-cloud/connect/pull/172)) |
| Credentials file or `datumctl` session | Every resource its principal can reach in the project | The thief can change or delete every Connector and binding in the project |

The gateway side is already per device. The API side is not: a credentials
file holds a `connector` refresh token or a project service account key
([credentials.go](../../../connect-daemon/internal/binding/credentials.go)),
and nothing ties either to one Connector. The same file can be shared by a
fleet, so one stolen copy can reach every device enrolled with it. The
[headless preview](../../headless-preview.md#platform-contract-and-remaining-work)
lists this as open work.

A per-device account shrinks a stolen key to one Connector. Deleting that
Connector revokes it without touching the other devices.

## Design

### API

Two fields are added to `Connector`. Both are optional.

```yaml
spec:
  publicKey: <hex public key>        # unchanged: the transport key
  authentication:
    publicKey: <PEM RSA public key>  # new: the API signing key
status:
  identity:                          # new: written by the controller
    clientID: <service account client ID>
    keyID: <registered key ID>
    conditions:
      - type: Ready
```

- `spec.authentication` may be set on create or added later, once. A CEL
  rule on `spec` refuses changing or removing it:
  `!has(oldSelf.authentication) || (has(self.authentication) && self.authentication == oldSelf.authentication)`.
  A rule on the field itself does not run when the field is removed, so it
  cannot refuse removal.
- The private key stays in the daemon's state directory, as the Connector key
  does. No private material is written to the API.
- `status.identity` holds only identifiers, never a secret.

### What the account may do

The daemon's API calls today set the grants:

| Resource | Daemon calls | Per-Connector account |
| --- | --- | --- |
| `Connector` | create, get | get its own Connector. It never creates one: the bootstrap credential does |
| `ConnectorClass` | get | get, project wide |
| networks, `ConnectGatewayPlacement`, `ConnectorAdvertisement` | get, list | get and list, project wide |
| `ConnectGateway` | get, list, create | get and list, project wide. No create |
| `ConnectNetworkBinding` | create, get, patch, delete | all four, narrowed by the admission policy below |

The account cannot create a gateway. When a device on its own account joins a
network with no gateway, the daemon has to turn the refusal into a message
saying that the project administrator, or gateway demand where it is on,
provides the gateway.

### Controller

For each Connector that sets `spec.authentication`, the controller:

1. creates a service account in a platform identity project that the
   controller is configured with, named after the Connector's UID, and records
   the Connector's project and name on it;
2. registers the public key as that account's key;
3. grants the account the access in the table above;
4. writes the client and key IDs to `status.identity` and sets `Ready`.

A Connector without the field gets no account, and nothing about it changes.

A finalizer on the Connector deletes the key and the account, and waits for
Milo to confirm the revocation before it lets the Connector go. Deleting the
Connector stays the revocation boundary, as it is for the transport key.

### Bindings

A binding does not exist before the daemon creates it, so a grant scoped to
one object cannot cover the create. The account gets the binding verbs
project wide, and an admission policy narrows them: a per-Connector account
may create, patch or delete a binding only when `spec.connectorRef` names its
own Connector.

`spec.connectorRef` holds the Connector's name, and the account is named by
UID. The policy compares the name the controller recorded on the account, so
that record has to reach the policy in the request's user info. If Milo does
not carry it there, the policy looks the account up by parameter reference
instead.

Network approval does not change. A device still needs the project
administrator's approval for each network it joins.

### Daemon

1. On `up` with a credentials file, the daemon makes an RSA key pair in its
   state directory. It sets `spec.authentication.publicKey` when it creates
   the Connector, or adds it to an enrolled one, using the credentials file.
2. It reads the Connector back. If the field is missing, the server does not
   know it yet: the daemon logs that, keeps the credentials file and stops
   waiting.
3. When `status.identity` is `Ready`, it signs its token requests with the new
   key, using the same RFC 7523 assertion it already uses for a service
   account file.
4. It then deletes its private copy of the bootstrap credential. The operator
   can revoke the original file or reuse it for the next device.

An interactive device does not set the field.

## Compatibility

- Enrolled Connectors are not recreated. They keep their key, their bindings
  and their credentials file until their daemon opts in.
- An older daemon ignores `status.identity` and keeps using its credentials
  file.
- An older server prunes `spec.authentication` on write, because the
  Connector CRD has a structural schema with no preserved unknown fields. The
  daemon's read-back in step 2 catches that.

## Alternatives considered

- **Rename the key fields.** [#59](https://github.com/datum-cloud/connect/pull/59)
  proposed replacing `spec.publicKey` with `spec.transport.publicKey` and
  `spec.authentication.publicKey`, and moving endpoint data to
  `status.transport`. Every enrolled Connector would have had to be recreated.
  It closed unmerged, so none of its fields or controller code are on main.
  This design reuses its approach to the account and its finalizer, without
  the rename.
- **A separate identity object per Connector.** It adds a second object to
  create, watch and delete for each device, with its own ordering between
  the two. A field on the Connector keeps one lifecycle.
- **Keep one project credentials file.** It needs no new code, but a stolen
  file keeps reaching every device enrolled with it.

## Open questions

1. Which project holds the per-Connector accounts, and who may administer it.
2. Whether Milo can scope a grant to one object, as the Connector `get`
   grant assumes. If it cannot, the admission policy covers Connector reads
   as well.
3. Whether Milo passes the Connector name recorded on the account to
   admission, or the policy needs a lookup.
4. How the transport key rotates. Today it takes a new Connector; this design
   does not change that.

## Follow-up work

Each item becomes its own issue once this design is agreed:

1. API fields, the CEL rule and the controller reconciler with its finalizer.
2. The binding admission policy.
3. Daemon enrollment, the read-back, the switch to the per-Connector key and
   the message for a refused gateway create.
4. Docs: identity and authorization, the headless preview and the daemon
   guide.
