# CONNECT-IP Data Plane

CONNECT-IP carries an approved overlay across an authenticated HTTP session.
The client daemon bridges packets between a native interface and the
CONNECT-IP tunnel. The managed gateway validates the session and forwards only
traffic allowed by its grant.

## Packet Path

```mermaid
flowchart LR
    app[Host application]
    route[Approved host route]
    adapter[TUN or utun]
    daemon[Connect daemon]
    tunnel[CONNECT-IP over HTTP/3 or HTTP/2]
    gateway[Gateway policy]
    tun[Gateway TUN]
    nat[Forwarding and optional NAT]
    dst[VPC destination]

    app --> route --> adapter --> daemon --> tunnel --> gateway --> tun --> nat --> dst
    dst --> nat --> tun --> gateway --> tunnel --> daemon --> adapter --> app
```

The daemon and gateway exchange complete IP packets. The daemon opens the
tunnel over HTTP/3 and falls back to HTTP/2 when HTTP/3 does not connect.

## Attachment Configuration

Each joined network has one attachment, configured from the
`ConnectNetworkBinding` status and the network helper's approval. Its desired
state persists, and the daemon attaches it again after a restart. The gateway
assigns the address, routes and MTU; the gateway must advertise only routes the
binding lists, or the whole network is refused and nothing is applied.

## Admission and Policy

The daemon signs a key token with the Connector's device key for every
connection attempt. The gateway admits only Connector keys present in its
current grant configuration. A gateway keeps one session per Connector, so two
networks of one device that resolve to the same gateway authority cannot both
be attached.

On the device, the helper's packet filter admits only IPv6 from the applied
routes to the assigned address. A Connector of a managed VPC that forwards for
hosts behind it, as a site router, sends from its whole assigned /96.

## MTU

The approved MTU is between 1280 and 1500 bytes, within the bounds of the
helper's approval or policy.

## Native Interfaces

| Platform | Interface | Ownership rule |
| --- | --- | --- |
| Linux | TUN, named `dc` and ten hex digits | Created by the root helper; carries the helper's mark |
| macOS | utun | Created by the root helper; unit chosen from the interface name |

The helper refuses to adopt an interface it did not create. Leaving a network
removes only state its attachment created. Connect never modifies the default
route.

## Recovery and Cleanup

`leave`, `down`, lost authorization, a withdrawn binding, and daemon shutdown
close the attachment and its interface. Managed desired state is kept across
an unexpected daemon restart and the network attaches again; the live
interface and session themselves never survive process exit. Failed attempts
retry with backoff from 1 second to 1 minute.

## Diagnostics

`datumctl connect status` shows each network's state, its last error and the
stage it failed in, and packet counters. `datumctl connect doctor` checks the
network helper. Compare the path in order:

1. local interface to the daemon's tunnel;
2. the tunnel to gateway receipt;
3. gateway policy and TUN injection;
4. gateway forwarding or NAT;
5. VPC route, firewall, and destination response;
6. gateway return and the device's interface.

The counters locate the failing segment; they cannot identify a specific VPC
firewall or workload rule.

## Related Documentation

- [Managed VPC Attachment](./managed-vpc-attachment.md)
- [Network Helper Architecture](../components/network-helper-architecture.md)
- [Observability](./observability.md)
- [Daemon guide](../../connect-daemon/README.md)
