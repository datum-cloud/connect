# connect-daemon

`connectd` is the Datum Connect daemon written in Go on the
[connect-go](https://github.com/datum-cloud/connect-go) SDK. It is the
replacement for the Rust daemon in `connect-lib`, and it starts small.

## What it does today

It joins one project network through a managed gateway on Linux:

1. It signs a Connector key token (`dck1.…`) with the Connector's device key
   for each connection attempt.
2. It keeps a CONNECT-IP tunnel to the gateway up, over HTTP/3 with a
   fallback to HTTP/2.
3. It applies the address and routes the gateway assigns to a TUN interface,
   and removes them when the tunnel goes down or the daemon stops.

It refuses an address outside `-allow-address` and a route outside
`-allow-route`, and it never installs a default route.

## Run it

It needs root (or `CAP_NET_ADMIN`) and `/dev/net/tun`. The values come from
the `ConnectNetworkBinding` status:

```sh
go build ./cmd/connectd
sudo ./connectd \
  -key-file connector.key \
  -authority gw-example.connect.datum.net \
  -vpc ns-example/default-us-central-1 \
  -allow-address fd20:0:4c::6:0:0/96 \
  -allow-route fd20:0:4c::/48,fd53::53/128
```

The key file holds the Connector's Ed25519 seed as 32 raw bytes or 64 hex
digits. The gateway advertises the private DNS resolver as a `/128` route, so
list it under `-allow-route` to reach it.

Exit codes: 0 stopped by a signal, 1 the tunnel or network setup failed,
2 bad flags, 3 the gateway keeps refusing the key, 4 another session took
over the Connector, 5 the gateway does not support the SDK's contract version.

## What it does not do yet

The Rust daemon still owns everything else:

- reading the binding from the Datum API, so the flags above are typed by hand
- the `datumctl connect` plugin API and the unprivileged daemon with a
  privileged network helper
- private DNS setup on the host, LAN forwarding and site-to-site networks
- direct peer tunnels over iroh
- macOS and Windows
