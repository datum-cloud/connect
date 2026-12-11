# Network Helper Architecture

The networking helper is a narrow local privilege boundary for CONNECT-IP. It
allows an unprivileged user daemon to keep cloud credentials and Connector
keys while a root service owns only pre-approved interfaces, routes, packet
filters and split DNS. It runs on macOS and Linux, one instance per local
user. The [daemon guide](../../connect-daemon/README.md#approve-a-network)
is the detailed reference.

## Overview

**Key characteristics:**

- no cloud credentials, API client, or Connector private key;
- root-owned, private approval file;
- serves only the configured user's daemon, over a protected Unix socket;
- exact network approvals plus a constrained networking policy for the user;
- a packet filter on every interface it creates;
- interface lifetime bound to the daemon's session.

## Trust Boundary

```mermaid
flowchart LR
    admin[Administrator]
    approval[Root-owned approval file]
    daemon[User daemon]
    socket[Protected Unix socket]
    helper[Root network helper]
    adapter[TUN or utun]
    kernel[Kernel routes, filter and DNS]

    admin --> approval
    approval --> helper
    daemon -->|requested network| socket
    socket --> helper
    helper -->|interface descriptor| daemon
    helper --> adapter
    helper --> kernel
```

The administrator approves either one network exactly or a networking policy
for the user. The daemon can open only networks inside that authority. The
helper creates the TUN interface, passes its file descriptor to the daemon,
and applies the address, routes, MTU and split DNS the gateway assigns. The
daemon moves the packets; the helper never sees them.

The plugin installs the helper with one `sudo` step on the first join. On
Linux, Connect keeps approval state and the Unix socket in
`/var/lib/datum-connect-network-<uid>` and installs the helper executable in
`/usr/libexec/datum-connect/<uid>`. When `/usr` is read-only, as on Fedora
Silverblue and other image-based systems, Connect uses
`/usr/local/sbin/datum-connect/<uid>` instead, with symlinks resolved (for
example `/var/usrlocal/sbin/...`, or `/var/usrlocal/bin/...` where `sbin` is
merged into `bin`) because the helper refuses symlinked parent directories.
The executable must not live in `/var/lib`: SELinux labels that directory as
state, not executable code. When SELinux is enabled, installation runs
`restorecon` on the helper path so the system policy assigns its expected
executable label. If `restorecon` is unavailable or fails, Connect stops
installation and reports the policy setup error.

## Approval Model

An exact approval fixes one interface's name, assigned address, MTU and
routes, and optionally a site interface for site routing.

The networking policy instead bounds the user's address and route ranges, the
narrowest route prefix, the MTU range, the number of active attachments, the
routes per attachment, and the private DNS domains. The daemon proposes a
policy built from what the control plane assigned the network being joined,
and nothing wider. A network outside the policy asks again, for the policy
widened by exactly that network; the helper accepts a replacement only when it
grants everything the held policy grants. A policy never grants site routing.

The unprivileged daemon is the source of the requested network, bounded by
the root-owned approval. A compromised daemon can use the approval's full
authority but cannot escape it.

## Packet Enforcement

The daemon holds each interface's descriptor, so the helper puts a packet
filter on every interface it creates: an nftables table on Linux and a pf
anchor on macOS. Until a network is applied the filter drops everything that
arrives on the interface. Once applied, it admits only IPv6 to the assigned
address: TCP, UDP, their fragments and ICMPv6 echo from the applied routes,
and ICMPv6 errors from any source. Nothing is forwarded from the interface to another one. See
[The packet filter on each interface](../../connect-daemon/README.md#the-packet-filter-on-each-interface).

## Interface Lifecycle

The helper creates new interfaces and never adopts an existing one it did not
mark. When the daemon's session closes, approval is revoked, or the daemon
leaves the network, it removes the interface, its routes and its filter. A
restarted helper removes interfaces it created before a crash.

An earlier release installed a Rust helper under another service name. The
first join with this release's plugin replaces it in the same `sudo` step,
and `daemon helper uninstall` removes either.

## Failure Behavior

| Failure | Result |
| --- | --- |
| No approval or policy covers the network | `network_setup_required`; no interface created |
| Network outside the policy | The join asks for the widened policy; nothing changes until it is approved |
| Wrong daemon UID | Request refused |
| Unsafe approval path or permissions | Helper refuses to serve |
| Helper not running or too old | The network reports `helper_unavailable` |
| Daemon session closes | Owned interface, routes and filter are removed |

## External References

- [Client Device Architecture](./client-device-architecture.md)
- [CONNECT-IP Data Plane](../architecture/connect-ip-data-plane.md)
- [Identity and Authorization](../architecture/identity-and-authorization.md)
- [Daemon guide](../../connect-daemon/README.md)
