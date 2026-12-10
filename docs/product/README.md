# Datum Connect product overview

Datum Connect gives a device an authenticated identity inside a Datum project,
then uses that identity to attach the device to the project's networks. It is
designed for reaching private resources without opening inbound firewall
ports.

Connect is currently a preview. Use it for evaluation and controlled
workloads, and review the limitations below before relying on it for a critical
path.

## What you can do

- **Reach private addresses in a project VPC.** Join the managed network through
  its Connect gateway. See
  [Project network access](../guides/project-network-access.md).
- **Reach hosts on a LAN behind a Connector.** A Linux machine on the LAN can
  forward for it, and route between sites. See
  [Project network access](../guides/project-network-access.md#reach-hosts-behind-a-connector).

Earlier releases also shared and dialed individual TCP and UDP services and
connected two devices directly. The current daemon does not.

## Who Connect is for

- **Application developers** can reach development databases, services and
  hosts in a project VPC from their own machine.
- **Platform teams** can give approved devices access to project networks
  through managed gateways.
- **Operators and automation** can run the daemon as a persistent background
  service and inspect machine-readable status with `--output json`.

## Product principles

### Device identity is durable

The local daemon keeps the device's Connector identity and saved intent across
individual CLI invocations. `down` disconnects the project without forgetting
that identity; `up` reconnects it and its joined networks.

### Network access is explicit

Managed network joins install only the approved address and routes, inside a
networking policy an administrator approves for the user. The networking
helper owns privileged interface changes without receiving cloud credentials
or Connector keys.

## What Connect is not

Connect is not a general-purpose resource-management CLI. Use `datumctl get`
and `datumctl edit` to inspect or change cloud resources. It also does not
automatically configure a routed host's firewall, forwarding, source NAT, or
return routes.

## Preview limitations

- Connect runs on macOS and Linux. Connect does not support Windows yet.
- `join` creates one managed gateway for a network only with your consent; it runs
  in every available location, counts against the project's gateway quota, every device in the
  project can use it, and `leave` does not delete it.
- Managed attachments use IPv6 inside the VPC; site routing needs Linux.
- Identity rotation and the desktop thin client are unfinished.

For operational prerequisites and test boundaries, see the
[headless preview validation guide](../headless-preview.md). For implementation
and trust boundaries, continue to the [architecture overview](../architecture/README.md).
