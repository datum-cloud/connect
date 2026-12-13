# Access a managed project network

Use a managed network attachment when applications on your device need direct
IP access to approved addresses in a project VPC. Connect runs on macOS and
Linux; Connect does not support Windows yet.

## Before you begin

The named Network must already exist. If the project has no managed
`ConnectGateway` that serves it, join can create one for you; see
[Create the gateway](#create-the-gateway). The first join also needs
administrator approval of a networking policy for
your user that covers the network's assigned addresses and routes.

Interactive setup installs the separate networking helper. Scripts never
prompt or elevate; they print the command for an administrator to run.

## Join the network

Select the project through your `datumctl` context or `--project`, then run:

```sh
datumctl connect join NETWORK
```

Connect uses the project's managed gateway for the network, creates or reuses
this device's network binding, waits for it to be ready, and shows the policy
or interface and route changes for approval. Approve only the network you
expect. When more than one managed gateway can serve the network, choose one
with `--gateway GATEWAY`; the daemon remembers the choice.

## Create the gateway

When the project has no managed gateway for the network, join does not create
one on its own. Creating a gateway counts against the project's gateway quota,
and every device connected to the project can use it, so Connect asks first.
You need permission to create a `ConnectGateway` in the project.

In a terminal, join explains this and asks one yes or no question; the answer
defaults to no. A script never prompts. It fails with a message that names the
flag; join again with `--create-gateway`:

```sh
datumctl connect join NETWORK --create-gateway
```

This creates one managed `ConnectGateway`, named after the network, that runs
in every available location and needs one of them ready. The command creates nothing when a managed gateway or your binding
already exists, and `--gateway` still chooses among existing gateways. Running
the same command again, or from another device, uses the same gateway.

A first gateway can take a few minutes, for example while its certificate and
DNS come up. Join waits for it and says that it is still being set up; it
stops when the join succeeds, on any other error, when you press Ctrl-C, or
when the optional `--wait-timeout` (for example `--wait-timeout 10m`, counted
from the first request, approval prompts included) passes. Without it, a
join whose standard input is not a terminal, such as a script or CI job,
stops after 15 minutes; one reading from a terminal has no limit. `--wait-timeout 0` removes
the limit. Ctrl-C and the
timeout exit with status 1; run the same command again to continue. If the platform has no
location available for the gateway yet, join says that instead of waiting.

`leave` does not delete the gateway, and nothing deletes it later. Other
devices may use it. To delete a gateway nobody needs, run:

```sh
datumctl delete connectgateway NAME
```

If the project has reached its gateway limit, delete an unused gateway with
that command, or ask for a higher limit. `datumctl get connectgateways` lists
them.

A successful managed join is saved. The daemon recreates the session after the
daemon or project resumes, as long as the helper's approval still covers the
network. A missing approval fails closed and requires another interactive
join.

## Which location serves your device

A gateway runs in several locations. When you join, the daemon measures how
long a connection takes to each location that is ready and asks to be served
from the fastest. `status` and `join` show the location a network is served
from next to the gateway name.

This happens when you join. A device that travels is moved the next time it
joins, not while it stays connected; run `datumctl connect join NETWORK` again
after you move. A location is kept when it is nearly as fast as the best one,
so small changes in timing do not move you.

A join replaces a location that someone set by hand on the binding, unless
the daemon cannot measure that location and the binding is working. There is
no way yet to pin a location.

The platform does not always move you at once. It can wait up to a minute for
the location you asked for to be ready to serve you before it falls back to
another ready location, and join waits for the network to be ready in the
meantime, so a join can take longer than usual.

To measure, the daemon opens a TCP connection to each location's gateway
address, a few times, and closes it at once. It sends no data and no
credentials. The whole measurement takes at most about two seconds. If it
cannot measure, for example when a network blocks the connection or the
platform has no ready location yet, join carries on and the platform chooses
the location. Asking for a location needs permission to update the binding; a
project without it also falls back to the platform's choice.

## Use and verify the attachment

Use your application normally with an approved VPC address. Inspect the Connect
state and local component health with:

```sh
datumctl connect status
datumctl connect doctor
```

Use the operating system's network tools and an allowed destination to
validate VPC reachability.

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
      prefix: fd20:db8:4c::a:c0a8:100/120
```

A host's address is the binding's range with the host's IPv4 address as the
last 32 bits. Here `192.168.1.5` is `fd20:db8:4c::a:c0a8:105`. The address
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
datumctl connect leave NETWORK
```

This keeps the device's `ConnectNetworkBinding` in the
project, because deleting it could disconnect other Connectors. While it
stays, the control plane still grants this Connector its address and
gateway access for the network, and the leave says so. Delete it as well
with:

```sh
datumctl connect leave NETWORK --remove-binding
```

Confirm with `datumctl connect status`. If the interface or route remains after
a failed operation, run `datumctl connect doctor` and follow the diagnostics in
the [daemon guide](../../connect-daemon/README.md).

Leaving works at three levels:

1. `leave` detaches this device. The daemon closes the tunnel, removes the
   interface, its routes and its private DNS, and stops reconnecting. Nothing
   changes in the project.
2. `leave --remove-binding` also deletes this device's binding. A gateway
   authorizes a Connector only while it has a binding for the gateway's
   network, so this revokes the device's access to that network on the next
   sweep. Its access to other networks is not affected.
3. Deleting the device's Connector revokes it on every network at once. See
   [Revoke a device](#revoke-a-device).

## Revoke a device

To stop a device from reaching any of the project's networks, an administrator
deletes its Connector. `datumctl connect status` on the device shows the
Connector name:

```sh
datumctl delete connectors.connect.datumapis.com NAME --project PROJECT
```

This revokes the device's key on every gateway, Location and network in the
project at once. Other Connectors keep their access. Its
bindings stay in the project and report `ConnectorNotFound`; delete them with
`datumctl delete connectnetworkbinding NAME --project PROJECT` if you no longer want them.
`datumctl connect up` on the device does not recreate a deleted Connector.

To revoke access to one network only, delete the device's binding for it, or
run `datumctl connect leave NETWORK --remove-binding` on the device. The
Connector keeps its addresses, so binding again restores them.

## Current constraints

Managed attachments use IPv6 inside the VPC. Site routing carries IPv4 hosts
behind a Connector, on Linux only.
