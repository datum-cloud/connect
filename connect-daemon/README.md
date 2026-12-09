# connect-daemon

`connectd` is the Datum Connect daemon written in Go on the
[connect-go](https://github.com/datum-cloud/connect-go) SDK. It is the
replacement for the Rust daemon in `connect-lib`. Today it covers one path:
joining project networks through managed gateways on Linux.

## What exists

Two binaries share the work so that the process holding the Connector key
never runs as root.

`connectd serve` runs as an ordinary user. It:

- serves the local HTTP API the `datumctl connect` plugin drives, on
  `127.0.0.1:47780`, for `health`, `status`, `up`, `down`, `join`, `leave`
  and the join setup plan
- holds the Connector's device key and signs a key token (`dck1.…`) for every
  connection attempt
- reads each network's `ConnectNetworkBinding` from the Datum API with the
  user's `datumctl` login session, and re-reads it every 30 seconds
- keeps one CONNECT-IP tunnel per joined network up, over HTTP/3 with a
  fallback to HTTP/2
- remembers the project and the joined networks, and attaches them again
  after a restart

`connect-network-helper serve` runs as root, one instance per local user. It
creates the TUN interface for a network, passes its file descriptor to the
daemon, and applies the address, routes, MTU and split DNS the gateway
assigns. It does only what a root-owned approval file allows, and it holds
no key and no cloud credential.

The daemon reads the control plane and never writes to it. It does not
create a Connector, a gateway or a binding, and `leave` does not delete one.

## How an attachment behaves

Each joined network has its own helper session, TUN interface and tunnel.
One network failing does not affect another, and no failure stops the
daemon. The status of each network says where it is:

| State in `status` | Meaning |
| --- | --- |
| `connected` | The tunnel is up and the network is applied to the host. |
| `reconnecting` | The first attempt is in progress, or the last one failed and a retry follows. `last_error` and `last_error_stage` say why. |
| `approval_required` | The helper holds no approval for the network. |
| `inactive` with `last_error_stage: binding` | The control plane withdrew the binding. The daemon keeps watching and attaches again when it returns. |
| `inactive` | The project is down. |

Retries back off from 1 second to 1 minute. A change to the binding's
gateway, VPC, address or routes restarts that one attachment. A change to
anything else in the plan restarts nothing.

The gateway must advertise only routes the binding lists. If it advertises
any other route, the whole network is refused and nothing is applied. The
daemon does not install the routes that pass, because that would hide a
disagreement between the gateway and the control plane.

A gateway keeps one session per Connector. Two networks of one device that
resolve to the same gateway authority cannot both be attached: the second
reports that the gateway is already in use and waits for the first to leave.

The interface of a network is named `dc` followed by ten hex digits of the
SHA-256 of the project ID, a zero byte and the network name. The name is the
same on every start, so an approval stays valid.

## Build

```sh
cd connect-daemon
go build -o connectd ./cmd/connectd
go build -o connect-network-helper ./cmd/connect-network-helper
```

The helper needs Linux. `connectd` builds on macOS and Windows as well, but
there is no helper for it to use there.

## Run both by hand

Start the daemon as yourself, never as root:

```sh
./connectd serve
```

Start the helper as root for your user:

```sh
sudo ./connect-network-helper serve -uid "$(id -u)"
```

The helper does not start without an approval file, and `approve` creates
it. On a new machine the order is: start the daemon, run `up`, fetch the
setup plan, approve it, start the helper, then `join`. The steps are below.
The helper reads the approval file on every request, so later approvals
need no restart.

Flags, all optional:

| Flag | Default |
| --- | --- |
| `-state-dir` | `$DATUM_CONNECT_DIR`, else `$XDG_STATE_HOME/datumctl/connect/daemon`, else `~/.local/state/datumctl/connect/daemon` |
| `-port` | `47780` |
| `-helper-socket` | `/var/lib/datum-connect-network-<uid>/connectd.sock` |
| `-log-file` | none; the log goes to standard error |
| `-debug` | off |

`serve` is the default command, and `-repo` is accepted as another name for
`-state-dir`, so the flags the plugin's service definition passes to the Rust
daemon (`--repo`, `--port`, `--log-file`) start this daemon too.

The systemd units in `packaging/systemd/` run the same two commands:
`datum-connect-network-helper@<uid>.service` as a system service and
`connectd.service` as a user service.

## Drive it with curl

Every request but `/v1/health` needs the setup token, which the daemon
writes to `daemon_auth/setup.token` in its state directory with mode 0600.

```sh
state=${DATUM_CONNECT_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/datumctl/connect/daemon}
auth="Authorization: Bearer $(cat "$state/daemon_auth/setup.token")"
api=http://127.0.0.1:47780
project=my-project
network=my-network

# Connect the project with a datumctl login session.
curl -s -H "$auth" -H 'Content-Type: application/json' "$api/v1/up" -d '{
  "project": "'"$project"'",
  "name": "my-connector",
  "datumctl_session": {
    "helper_path": "/usr/local/bin/datumctl",
    "session": "me@example.com",
    "api_endpoint": "https://api.datum.net"
  }
}'

# See what the helper has to approve for a network.
curl -s -X POST -H "$auth" "$api/v1/networks/$network/setup?project=$project"

# Join, look, leave.
curl -s -H "$auth" -H 'Content-Type: application/json' \
  "$api/v1/networks?project=$project" -d '{"network":"'"$network"'"}'
curl -s -H "$auth" "$api/v1/status?project=$project"
curl -s -X DELETE -H "$auth" "$api/v1/networks/$network?project=$project"
curl -s -X POST -H "$auth" "$api/v1/down?project=$project"
```

`name` is the Connector's resource name. Leave it out and the daemon uses
the name it saved earlier, then the name the Rust daemon enrolled the device
under, then `connect-` and the first 40 hex digits of the device's public
key. `up` enrolls nothing: the Connector must exist in the project with this
device's public key, which `status` prints as `connector.public_key`.

`join` needs the network's `ConnectNetworkBinding` to exist already. Without
one it answers `network_not_found` and names the binding it looked for.

## Approve a network

The setup plan carries the approval the helper needs as `helper_approval`.
Read it, then hand it to the helper as root:

```sh
curl -s -X POST -H "$auth" "$api/v1/networks/$network/setup?project=$project" \
  | jq .helper_approval > approval.json
cat approval.json
sudo ./connect-network-helper approve -uid "$(id -u)" < approval.json
```

The plan's `approval_action` says where the helper stands: `install` when it
cannot be reached, `add` when it has no approval for the interface,
`unchanged` when its approval covers the network, and `replace` when it does
not, with `approval_changes` naming what differs. A `replace` needs
`approve -replace`, so an approval is never widened without being asked for.

An approval looks like this:

```json
{
  "version": 1,
  "allowed_uid": 1000,
  "networks": [
    {
      "interface_name": "dcf94d11d731",
      "address_prefixes": ["fd20:0:4c::6:0:0/96"],
      "routes": ["fd20:0:4c::/48", "fd53::53/128"],
      "mtu": 1280,
      "dns": {"resolver": "fd53::53", "domains": ["datum.internal"]}
    }
  ]
}
```

`dns` is optional. With it, the helper sends queries for the listed domains
to the resolver over the network's interface through systemd-resolved, and
leaves all other DNS alone. It does so only while the applied network routes
the resolver, and removes the setting when the network is cleared or the
session ends. On a host where systemd-resolved is not the active resolver
the network still attaches, and the network's `warnings` in `status` say
which domains to point at which resolver by hand.

Other helper commands: `show -uid UID` prints the approvals, `check -uid
UID` validates the file, and `revoke -uid UID -interface NAME` removes one.

## State on disk

Everything is private to the user: directories 0700 and files 0600.

| Path under the state directory | Contents |
| --- | --- |
| `daemon_auth/setup.token` | the local API's bearer token |
| `daemon/connectd.json` | the projects, each one's Connector name and datumctl session reference, and the joined networks |
| `daemon/projects/<project>/connector.key` | the Connector's Ed25519 seed, 32 raw bytes |
| `daemon/.lock` | held while a daemon runs |

The directory, the key file and the lock are the Rust daemon's. A device the
Rust daemon enrolled keeps its key, and the two daemons cannot run on one
state directory at once. The Rust daemon's own `daemon/state.json` is read
for the Connector name and never written.

The helper keeps `/var/lib/datum-connect-network-<uid>/networks.json`, owned
by root, and serves `connectd.sock` in the same directory.

## Debugging one tunnel without the control plane

`connectd tunnel` is the daemon's first form. It runs as root, creates the
TUN interface itself and takes everything from flags:

```sh
sudo ./connectd tunnel \
  -key-file connector.key \
  -authority gw-example.connect.datum.net \
  -vpc ns-example/default-us-central-1 \
  -allow-address fd20:0:4c::6:0:0/96 \
  -allow-route fd20:0:4c::/48,fd53::53/128
```

Its exit codes are 0 stopped by a signal, 1 the tunnel or network setup
failed, 2 bad flags, 3 the gateway keeps refusing the key, 4 another session
took over the Connector, 5 the gateway does not support the SDK's contract
version.

## What is still missing

- The `datumctl connect` plugin cannot finish a first `join` against this
  daemon. It installs the Rust helper from the plan's `helper_config`, and
  that helper uses a different approval file and socket. Until the plugin
  learns to pipe `helper_approval` to `connect-network-helper approve`,
  approve networks by hand as shown above. The plugin's other managed
  commands use API shapes this daemon serves, but none has been run against
  it end to end.
- Enrollment. The daemon does not create the Connector or the binding.
- Credentials files and service accounts. Only a datumctl login session
  works, so the daemon cannot run as root or as a system service.
- LAN forwarding and site-to-site networks. The code is in `internal/site`
  and is not wired in.
- Sharing services, dialing Connectors, ping, scoped daemon tokens and the
  audit log. The API answers these with `not_supported`.
- Direct peer tunnels over iroh.
- A helper for macOS and Windows.
- Reacting to the host changing networks. A tunnel on a dead path is found
  by its own timeouts.
