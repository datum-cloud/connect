# Access a managed project network

Use a managed network attachment when applications on your device need direct
IP access to approved addresses in a project VPC. For a single known
application on another Connector, prefer a [private service](private-services.md).

## Before you begin

The named Network must already exist and the project's Connect service must
provide one ready default `ConnectGatewayClass`. Join selects the nearest Datum
location and creates a `ConnectGateway` when the Network does not already have
one. The join also needs administrator approval to install a native interface
with the exact assigned address and routes.

On macOS and Linux, interactive setup can install the separate networking
helper. Scripts never prompt or elevate. Windows support requires
credential-file authentication and still needs native-host validation.

## Join the network

Select the project through your `datumctl` context or `--project`, then run:

```sh
datumctl connect join staging-vpc
```

Connect selects an existing gateway or creates one in the nearest location,
creates or reuses this device's network binding, waits for provisioning, and
shows the interface and route changes for approval. Approve only the network
you expect.

A successful managed join is saved. The daemon recreates the session after the
daemon or project resumes, as long as the helper's approved address and routes
still match. A changed or missing approval fails closed and requires another
interactive join.

## Use and verify the attachment

Use your application normally with an approved VPC address. Inspect the Connect
state and local component health with:

```sh
datumctl connect status
datumctl connect doctor
```

`datumctl connect ping` accepts a Connector name or key; it does not test an
arbitrary VPC address. Use the operating system's network tools and an allowed
destination to validate VPC reachability.

The gateway and local route approval do not automatically configure destination
firewalls, source NAT, or return routes. The VPC operator must provide a valid
return path and permit the intended traffic.

## Reach hosts behind a Connector

A Connector can forward to IPv4 hosts on its own network, so that workloads and
other Connectors in the VPC can reach them. Two parties must agree to it.

First, whoever runs the Connector's machine permits the networks. Start the
daemon with `--forward-networks 192.168.1.0/24`, or set
`DATUM_CONNECT_FORWARD_NETWORKS` on the daemon service. Without it, the machine
forwards nothing, whatever the project advertises.

Then list the networks in a `ConnectorAdvertisement` for the Connector. Each
must lie inside a permitted network:

```yaml
apiVersion: connect.datumapis.com/v1alpha1
kind: ConnectorAdvertisement
metadata:
  name: home-lan
  namespace: default
spec:
  connectorRef: home
  networks:
    - 192.168.1.0/24
```

Once the advertisement is accepted, its status gives the address range to use
for each of the Connector's bindings:

```yaml
status:
  routes:
    - network: 192.168.1.0/24
      binding: home
      prefix: fd20:0:4c::a:c0a8:100/120
```

A host's address is the binding's range with the host's IPv4 address as the
last 32 bits. Here `192.168.1.5` is `fd20:0:4c::a:c0a8:105`. The address
differs for each binding, because each binding has its own range.

The Connector's daemon picks an accepted advertisement up within 30 seconds; it
does not need a restart. It forwards TCP and UDP only, and connects to the host
from the Connector machine's own address. Loopback, link-local, multicast and
reserved ranges cannot be advertised or permitted, and the machine's own
addresses are never forwarded to. Every Connector and workload that the VPC's
traffic policy lets reach this Connector can reach the advertised hosts.

## Connect two sites

Hosts behind one Connector can open connections to hosts behind another, each
using the other's ordinary IPv4 address. This is a preview, and part of its
setup is manual.

Take a site on `192.168.1.0/24` and a site on `10.0.5.0/24`, each with a
Connector joined to the same network. For hosts of the first site to reach the
second:

1. The second site forwards its network as described above: its daemon runs
   with `--forward-networks 10.0.5.0/24`, and an accepted advertisement lists
   that network.
2. The first site's daemon runs with `--forward-networks 192.168.1.0/24`,
   which names the hosts that may send, and `--site-networks 10.0.5.0/24`,
   which names where they may send. The environment variable for the second
   is `DATUM_CONNECT_SITE_NETWORKS`.
3. Run `datumctl connect join` for the network in a terminal on the first
   site's machine. It shows the site routing approval beside the VPC one and
   asks for an administrator password. An attachment that is already joined
   needs `leave` and `join` to ask. With both flags set, an interactive join
   does not finish until the approval is given. A join from a script never
   asks: the attachment comes up without site routing.
4. An administrator of that machine turns on IPv4 forwarding and lets
   forwarded traffic through its firewall. Connect changes neither setting.
5. The first site's LAN routes `10.0.5.0/24` to the Connector machine, with
   a static route on the LAN router for example.

The approval in step 3 names the networks on both sides and nothing else is
approved with it. It is stored as one entry in the helper's root-owned
configuration. Its interface name is the attachment's, with `ds` in place of
`dc`:

```json
{
  "interface_name": "ds0123456789",
  "assigned_address": "192.0.0.2/32",
  "peer_address": "192.0.0.1/32",
  "mtu": 1260,
  "routes": ["10.0.5.0/24"],
  "advertise_routes": ["192.168.1.0/24"]
}
```

The entry stays after `leave`, and after the flags are removed. It lets the
daemon's user open that one interface and nothing else. To withdraw it, an
administrator deletes the entry from `approvals.json` in
`/var/lib/datum-connect-network-<uid>` (on macOS,
`/Library/PrivilegedHelperTools/datum-connect-network-<uid>`) and restarts
the helper. A join that changes the two lists replaces the entry and says so.

Join offers no site routing approval when the helper would refuse it. The
daemon logs a warning and the attachment comes up without site routing. That
happens when:

- A network in one list overlaps a network in the other, or covers
  `192.0.0.1` or `192.0.0.2`.
- A network is wider than `/8`, or the two lists name more than 32 networks.
- Another network on this machine already holds a site routing approval.

Do the same in the other direction for hosts of the second site to open
connections to the first.

`datumctl connect status` reports `site_networks`, the sites the attachment
routes to now, and `site_error` when the interface could not be opened or has
failed since, which includes an approval that was never given. The rest of
the attachment keeps working without it; leave and join the network again in
a terminal to restore site routing. A site is routed to within 30
seconds of its advertisement being accepted.

The limits of this preview:

- TCP and UDP only. `ping` between sites does not work.
- A host sees a connection from another site arrive from its own Connector's
  address, not from the host that opened it.
- Two Connectors cannot advertise overlapping networks. An advertisement
  that asks for a network another Connector's advertisement already holds is
  refused with the reason `NetworkOverlap`. It stays refused until the holder
  drops the network from its advertisement, or the holder's advertisement or
  Connector is deleted. A Connector that is offline keeps its networks.
- Packets are at most 1260 bytes. Hosts learn this from the Connector machine
  when it forwards, which needs ICMP to pass between it and the hosts.
- One network on a machine can route between sites. The site flags apply to
  the whole daemon, and only the first network joined is offered the
  approval.

## Leave the network

Remove the attachment with:

```sh
datumctl connect leave staging-vpc
```

On macOS and Linux this keeps the device's `ConnectNetworkBinding` in the
project, because deleting it could disconnect other Connectors. While it
stays, the control plane still grants this Connector its address and
gateway access for the network, and the leave says so. Delete it as well
with:

```sh
datumctl connect leave staging-vpc --remove-binding
```

Windows still runs the Rust daemon, which deletes the binding on every
leave.

Confirm with `datumctl connect status`. If the interface or route remains after
a failed operation, run `datumctl connect doctor` and follow the diagnostics in
the [CONNECT-IP daemon guide](../../connect-lib/daemon/README.md).

## Current constraints

Guided managed setup currently uses IPv6. Attachments support an IPv4 or IPv6
overlay over an independently selected IPv4 or IPv6 underlay, but dual-stack
attachments and IPv6 extension headers are not supported in this preview.
