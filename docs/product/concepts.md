# Core concepts

This page explains the terms that appear in the Connect CLI and usage guides.

## Project

A Datum project is the administrative and trust boundary for Connect. Your
current `datumctl` context selects the project unless you pass
`--project PROJECT`.

## Connector

A Connector represents one enrolled device or workload. It has a project-local
name and a cryptographic identity. The private key stays on the device; a
Connector of the same name with another key is a conflict, and Connect never
adopts it.

## Local daemon

The Connect daemon runs in the background on each participating device, as
your user. It owns the Connector identity, maintains project connectivity, and
remembers managed network intent. The `datumctl connect` commands send
requests to this local daemon.

Use `datumctl connect status` for the product view and
`datumctl connect doctor` to check daemon and networking-helper health without
making changes.

## Network attachment

A network attachment gives the device an approved IP address and routes through
a native interface. Applications use permitted network addresses directly.

A **managed project network** uses a project `ConnectGateway` and a durable
`ConnectNetworkBinding`. When the project has none for the network, join can create one with your
consent. A
successful join reconnects after the daemon or project resumes.

## Networking policy

The first join asks an administrator to approve a networking policy for your
user, built from the network's assigned addresses and routes. Later joins of
networks inside the policy do not prompt; a network outside it asks for the
policy widened by that network.

## Connect Gateway

A Connect Gateway is a platform-managed service that terminates authenticated
Connect sessions and forwards approved traffic into a VPC. The deployment model
is designed to use shared multi-tenant capacity by default and, when offered by
the platform, let users request dedicated single-tenant capacity. That placement
choice does not change the client workflow or authorization model.

The gateway does not give a device unrestricted transit by default. Its
configured network, binding, routes, and traffic policy determine what is
reachable.

## Saved state and lifecycle

- `join` attaches a network and remembers it.
- `leave` removes a managed network's attachment intent and keeps its binding;
  `leave --remove-binding` deletes the binding as well.
- `down` disconnects a project and its networks without erasing the Connector
  identity.
- `up` connects the project and reattaches its joined networks.

Run `datumctl connect status` whenever you need to see the Connector, its
networks, and current connectivity state.
