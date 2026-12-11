# Per-Connector identity

Status: proposed, not implemented. Tracks
[#182](https://github.com/datum-cloud/connect/issues/182).

This document records the decision on whether each Connector gets its own
identity for the project API, and how to add one without breaking Connectors
that are already enrolled.

## Decision

1. An unattended device, one that signs in with a credentials file, gets a
   service account of its own. That account may act on its own Connector and
   on the bindings that name it, and on nothing else.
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
file usually holds a project service account or a `connector` refresh token
shared by a fleet, so one stolen file reaches every device enrolled with it.
The [headless preview](../../headless-preview.md#platform-contract-and-remaining-work)
lists this as open work.

A per-device account shrinks a stolen file to one Connector. Deleting that
Connector revokes it without touching the other devices.

## Design

### API

Two fields are added to `Connector`. Both are optional.

```yaml
spec:
  publicKey: <hex iroh key>          # unchanged: the transport key
  authentication:
    publicKey: <PEM RSA public key>  # new: the API signing key
status:
  identity:                          # new: written by the controller
    clientID: <service account client ID>
    keyID: <registered key ID>
    conditions:
      - type: Ready
```

- `spec.authentication.publicKey` may be set on create or added later, once.
  A CEL rule refuses any change after it is set and refuses removing it.
- The private key stays in the daemon's state directory, as the Connector key
  does. No private material is written to the API.
- `status.identity` holds only identifiers, never a secret.

### Controller

For each Connector that sets `spec.authentication.publicKey`, the controller:

1. creates a service account in a platform identity project that the
   controller is configured with, named after the Connector's UID;
2. registers the public key as that account's key;
3. grants the account `get`, `update` and `patch` on its own Connector, by
   UID;
4. writes the client and key IDs to `status.identity` and sets `Ready`.

A Connector without the field gets no account, and nothing about it changes.

A finalizer on the Connector deletes the key and the account, and waits for
Milo to confirm the revocation before it lets the Connector go. Deleting the
Connector stays the revocation boundary, as it is for the transport key.

### Bindings

The daemon also creates, patches and deletes the `ConnectNetworkBinding`
objects that name its Connector. A binding does not exist before the daemon
creates it, so a grant scoped to a UID cannot cover the create.

The account therefore gets the binding verbs project wide, and an admission
policy narrows them: a caller that is a per-Connector account may create,
update or delete a binding only when `spec.connectorRef` names its own
Connector. The policy reads the Connector name from the account, so it needs
no lookup.

Network approval does not change. A device still needs the project
administrator's approval for each network it joins.

### Daemon

1. On `up` with a credentials file, the daemon makes an RSA key pair in its
   state directory and sets `spec.authentication.publicKey` on its Connector,
   using the credentials file.
2. When `status.identity` is `Ready`, it signs its token requests with the new
   key, using the same RFC 7523 assertion it already uses for a service
   account file.
3. It then deletes its private copy of the bootstrap credential. The operator
   can revoke or reuse the original file for the next device.

An interactive device does not set the field.

## Compatibility

- Enrolled Connectors are not recreated. They keep their key, their bindings
  and their credentials file until their daemon opts in.
- An older daemon ignores `status.identity` and keeps using its credentials
  file.
- An older controller that does not know the field drops it on write. The
  daemon waits for `status.identity` and keeps the bootstrap credential, so
  it loses nothing.

## Alternatives considered

- **Rename the key fields, as #59 did.** #59 replaced `spec.publicKey` with
  `spec.transport.publicKey` and `spec.authentication.publicKey`, and moved
  endpoint data to `status.transport`. Every enrolled Connector would have
  had to be recreated. This design keeps #59's controller work and drops the
  rename.
- **A separate identity object per Connector.** It adds a second object to
  create, watch and delete for each device, with its own ordering between
  the two. A field on the Connector keeps one lifecycle.
- **Keep one project credentials file.** It needs no new code, but a stolen
  file keeps reaching every device in the project.

## Open questions

1. Which project holds the per-Connector accounts, and who may administer it.
2. Whether Milo can scope a grant to one object by UID, as #59 assumed, or
   whether the admission policy has to cover the Connector as well.
3. How the transport key rotates. Today it takes a new Connector; this design
   does not change that.

## Follow-up work

Each item becomes its own issue once this design is agreed:

1. API fields, CEL rules and the controller reconciler with its finalizer.
2. The binding admission policy.
3. Daemon enrollment and the switch to the per-Connector key.
4. Docs: identity and authorization, the headless preview and the daemon
   guide.
