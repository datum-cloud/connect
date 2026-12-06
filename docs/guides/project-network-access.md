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

## Leave the network

Remove the attachment intent and project binding with:

```sh
datumctl connect leave staging-vpc
```

Confirm with `datumctl connect status`. If the interface or route remains after
a failed operation, run `datumctl connect doctor` and follow the diagnostics in
the [CONNECT-IP daemon guide](../../connect-lib/daemon/README.md).

## Current constraints

Guided managed setup currently uses IPv6. Attachments support an IPv4 or IPv6
overlay over an independently selected IPv4 or IPv6 underlay, but dual-stack
attachments and IPv6 extension headers are not supported in this preview.
