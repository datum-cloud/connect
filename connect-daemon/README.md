# connect-daemon

`connectd` is the Datum Connect daemon written in Go on the
[connect-go](https://github.com/datum-cloud/connect-go) SDK. It replaces the
Rust daemon of earlier releases. Today it covers one path:
joining project networks through managed gateways on Linux and macOS, and
on Linux optionally as a site router for the LAN behind the machine.

## What exists

Two binaries share the work so that the process holding the Connector key
never runs as root.

`connectd serve` runs as an ordinary user. It:

- serves the local HTTP API the `datumctl connect` plugin drives, on
  `127.0.0.1:47780`, for `health`, `status`, `up`, `down`, `join`, `leave`
  and the join setup plan
- holds the Connector's device key and signs a key token (`dck1.…`) for every
  connection attempt
- creates the device's `Connector` on `up` and a network's
  `ConnectNetworkBinding` on `join`, and deletes the binding on
  `leave --remove-binding`,
  with the user's `datumctl` login session, or on a machine without one
  with a credentials file (see "Headless machines")
- reads each network's `ConnectNetworkBinding` from the Datum API with the
  same credential, and re-reads it every 30 seconds
- keeps one CONNECT-IP tunnel per joined network up, over HTTP/3 with a
  fallback to HTTP/2
- remembers the project and the joined networks, and attaches them again
  after a restart

`connect-network-helper serve` runs as root, one instance per local user. It
creates the TUN interface for a network, puts a packet filter on it, passes
its file descriptor to the daemon, and applies the address, routes, MTU and
split DNS the gateway assigns. With an approved site interface it also
creates the IPv4 interface a site router needs. It does only what a
root-owned approval file allows, and it holds no key and no cloud
credential.

The daemon writes to the control plane what the Rust daemon writes for a
managed gateway, described under "Up, join and leave" below. It creates a
gateway only when a join consents to it, and it never assigns an
address: the control plane assigns each Connector's addresses.

## Install and join with the plugin

Release archives for Linux and macOS, on amd64 and arm64, hold three
programs: the `datumctl connect` plugin, this daemon as `datum-connectd`, and
the helper as `datum-connect-network-helper`. Connect does not support
Windows yet: Windows archives hold only the plugin, and it refuses every
command that needs the daemon.

1. Install the plugin as `docs/INSTALL.txt` describes, and sign in with
   `datumctl login`.
2. Run `datumctl connect up --project PROJECT`. The plugin installs
   `datum-connectd` as a user service (systemd on Linux, launchd on macOS),
   starts it, and the daemon creates the device's `Connector`.
3. Run `datumctl connect join NETWORK --project PROJECT` in a terminal. The
   first join shows what the helper would approve, usually a policy for
   that network's ranges (see "The policy" below), and asks once for the
   administrator password. One `sudo` command then installs the helper,
   has it approve the document and check its approval file, and starts
   it. The plugin then retries the join.

Where the plugin puts the helper:

| | Linux | macOS |
| --- | --- | --- |
| Executable | `/usr/libexec/datum-connect/<uid>/connect-network-helper-<sha256>`, mode 0700 | `/Library/PrivilegedHelperTools/datum-connect/connect-network-helper`, mode 0755 |
| Service | systemd instance `datum-connect-network-helper@<uid>.service`, with a drop-in naming the executable | launchd job `net.datum.connect.network-helper.<uid>` in `/Library/LaunchDaemons` |
| State | `/var/lib/datum-connect-network-<uid>` | `/private/var/db/datum-connect-network-<uid>` |

Root owns each of these paths, and no other user can write to them. The
plugin downloads the helper from the plugin's own release and checks it
against the release's `checksums.txt`. Use `--helper-executable PATH` to
install a local build instead. The plugin first runs the helper's `version`
as you and refuses a helper of another protocol.

A helper of another build replaces the installed one only with
`--upgrade-helper`, because the restart disconnects active networks. If the
new helper does not start, the previous one comes back. On macOS every
user's job runs the same executable, so another user's helper picks up the
new build at its next restart.

A join that may not prompt, such as one from a script or with JSON output,
changes nothing. When the installed helper is current, or the join names
`--helper-executable`, it prints the exact `sudo` command an administrator
runs, with the approval document inline, and the join succeeds once that
command has run. Otherwise it says to run the join once in a terminal.
With a current helper the command runs the installed, root-owned helper's
own `approve`. Otherwise it runs the plugin's root side, which checks the
helper's SHA-256 before installing it. When the plugin is not in a
directory only root can change, the command copies the plugin to a
root-only directory, checks the copy against the plugin's SHA-256 it
prints, and runs the copy, so the administrator never runs a program the
user could swap. If the plugin changed since, the command says so, removes
its copy and exits non-zero.

`datumctl connect daemon helper uninstall --uid UID`, run with `sudo`,
stops and removes the user's helper: on macOS the launchd job, on Linux the
systemd instance, its drop-in and the helper executables under
`/usr/libexec/datum-connect/UID/`. It removes a Rust helper's service and
executable too. Run again, it finds nothing and succeeds. The approvals
stay in the state directory unless you pass `--remove-approvals`. The
systemd template unit and the macOS helper executable stay, since other
users' helpers use them.

A setup that replaces the Rust helper removes the Rust helper's service
and its executable (`helper-<sha256>` in the same root-owned directory) in
the same `sudo` step.

## Upgrade from the Rust daemon

`datumctl connect join`, `up` or `install` from a plugin of this release
replaces an installed Rust user service with this daemon. The service keeps
its name and state directory, and the device keeps its Connector key. The
plugin keeps `--repo`, `--port`, `--log-file`, `--forward-networks`,
`--site-networks` and `--credentials-file`, and drops the Rust-only flags
with a notice.

On Linux the user unit is wanted by `default.target`, so it starts at
login, restarts a failed daemon after 2 seconds, and stops after 5 starts
within a minute. The upgrade rewrites a unit an earlier install wrote
(`multi-user.target`, a 120 second restart delay) to that form and enables
it again, even when the daemon itself is current; then a running daemon
is not restarted. `datumctl connect daemon
uninstall` stops the daemon before it removes the service.

On its first start the daemon imports the Rust daemon's `daemon/state.json`
into `daemon/connectd.json`:

- each project's `desired_up` and joined managed networks
- the Connector's name and UID, so the next `up` only re-reads that
  Connector and never creates one
- the datumctl login session, when the Rust daemon used one, or else a
  reference to the Rust daemon's copy of the project's credentials file,
  `daemon/projects/<project>/credentials.json`, which holds its latest
  rotated refresh token

The import never writes `state.json`, a key or a credential. It records the
SHA-256 of the `state.json` it imported in `daemon/rust-import.json`, and
imports again only when that file changes. Shared services, dials and peer
networks are logged and skipped.

When the import fails, for example on a `state.json` it cannot read or
parse, the daemon starts without it and every project's `status` carries
`rust_import_error`, a short reason without file contents. `datumctl
connect status` prints it. The next start tries the import again, and a
start whose import succeeds reports nothing. A successful `up` also clears
it: that is how you take the device over by hand, and it saves this
daemon's own state, which from then on wins over Rust state that was never
imported. A later start then records an unparsable `state.json` as seen
instead of failing on it; one it cannot read at all is reported again.

A project's `status` may also carry `notices`, a list of sentences about
things that did not stop the daemon but that you should know. The field is
left out when there are none, and `datumctl connect status` prints each as
a `Notice:` line. Today the one notice says the token endpoint of a
credentials file could not be saved. The daemon tries the save again every
minute while the project is up and drops the notice once it works.

The imported networks attach through the Go helper, which holds none of
the Rust helper's approvals. Until it does, they report `approval_required`.
Run `datumctl connect join NETWORK` for each of them. The first installs
the Go helper, removes the Rust helper's service for your user (its
approvals file stays), and approves that network alone: the helper cannot
be asked what it holds before it runs. Each other network then asks once,
for a policy of its own ranges or to widen the one held.

## How an attachment behaves

Each joined network has its own helper session, TUN interface and tunnel.
One network failing does not affect another, and no failure stops the
daemon. The status of each network says where it is:

| State in `status` | Meaning |
| --- | --- |
| `connected` | The tunnel is up and the network is applied to the host. |
| `reconnecting` | The first attempt is in progress, or the last one failed and a retry follows. `last_error` and `last_error_stage` say why. |
| `approval_required` | The helper holds no approval that covers the network's plan. |
| `helper_unavailable` | Nothing serves the helper's socket, or the helper is too old for this daemon. |
| `inactive` with `last_error_stage: binding` | The control plane withdrew the binding. The daemon keeps watching and attaches again when it returns. |
| `inactive` | The project is down. |

For the last two, `status` and `up` name the command to run:
`datumctl connect join NETWORK`. A join of a network that is joined already
but waits for the helper answers `network_setup_required`, as a first join
does, so the plugin runs its one-`sudo` setup. Once the helper holds the
approval, that join makes the attachment try again at once.

Retries back off from 1 second to 1 minute. A change to the binding's
gateway, VPC, address or routes restarts that one attachment. A change to
anything else in the plan restarts nothing.

When the control plane moves a binding to another location, with another
gateway or address but the same VPC, policy and routes, and the helper
holds no approval for the new plan, the attachment stays on the old plan.
It stays `connected`, and `warnings` names the gateway and address it waits
to move to. `datumctl connect join NETWORK` then answers
`network_setup_required` and walks an administrator through the approval.
The attachment moves as soon as the helper is known to hold the approval:
at once after that join, or at the next check, which runs at the longest
retry interval (1 minute by default). A helper it cannot reach never makes
it move. A withdrawal of the binding, or any other change such as another
VPC, still takes effect at once. A failed tunnel reconnects to the old plan
and keeps waiting, and a binding that moves back clears the pending move.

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

The helper runs on Linux and macOS. `connectd` compiles for Windows as
well, but there is no helper for it to use there, and releases do not ship
it. See [macOS](#macos) for what
differs on a Mac.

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
| `-helper-socket` | `/var/lib/datum-connect-network-<uid>/connectd.sock`, or on macOS `/private/var/db/datum-connect-network-<uid>/connectd.sock` |
| `-log-file` | none; the log goes to standard error |
| `-debug` | off |
| `-forward-networks` | `$DATUM_CONNECT_FORWARD_NETWORKS`, else none; see Site routing |
| `-site-networks` | `$DATUM_CONNECT_SITE_NETWORKS`, else none; see Site routing |
| `-credentials-file` | `$DATUM_CONNECT_CREDENTIALS_FILE`, else none; see Headless machines |

`serve` is the default command, and `-repo` is accepted as another name for
`-state-dir`, so the flags the plugin's service definition passes to the Rust
daemon (`--repo`, `--port`, `--log-file`, `--credentials-file`) start this
daemon too.

The systemd units in `packaging/systemd/` run the same two commands:
`datum-connect-network-helper@<uid>.service` as a system service and
`connectd.service` as a user service. On macOS the launchd job in
`packaging/launchd/` runs the helper.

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
# Add &remove_binding=true to delete the binding as well. A join may name
# the gateway a new binding uses: {"network":"...","gateway":"..."}. When the
# project has no gateway for the network, a join answers 409
# gateway_setup_required; join again with {"network":"...","create_gateway":true}
# to create one.
curl -s -X POST -H "$auth" "$api/v1/down?project=$project"
```

`name` is the Connector's resource name. Leave it out and the daemon uses
the name it saved earlier, then the name the Rust daemon enrolled the device
under, then the plugin's `name_hint`, then `connect-` and the first 40 hex
digits of the device's public key.

## Headless machines

A machine with no browser and no one to sign in reads the Datum API with a
credentials file instead of a `datumctl` login. The file and the flag are
the Rust daemon's. A file is one of:

```json
{"type": "connector", "project_id": "my-project",
 "api_endpoint": "https://api.example.test",
 "token_uri": "https://auth.example.test/oauth/v2/token",
 "client_id": "CLIENT", "refresh_token": "REFRESH"}
```

```json
{"type": "datum_service_account", "project_id": "my-project",
 "api_endpoint": "https://api.example.test",
 "token_uri": "https://auth.example.test/oauth/v2/token",
 "client_id": "CLIENT", "private_key_id": "KEY-ID",
 "private_key": "-----BEGIN PRIVATE KEY-----\n...", "scope": "optional"}
```

The daemon exchanges a `connector` file with the OAuth refresh-token grant,
and a `datum_service_account` file with a one-minute RS256 assertion and the
JWT bearer grant. It refuses a file that is not a regular file, is a
symbolic link, is larger than 1 MiB, is not owned by the user the daemon
runs as, or that group or others may read or write (`chmod 600`). The
install also refuses a path with `%`, `$`, a backslash, a double quote or a
control character, which systemd would read as something else.

```sh
chmod 600 /home/me/credentials.json
datumctl connect daemon install --credentials-file /home/me/credentials.json
datumctl connect daemon start
datumctl connect up --project my-project
datumctl connect join my-network --project my-project
```

The service definition carries the file's path, never its contents, and the
daemon uses the file for a project that has no saved login. `datumctl
connect up --credentials-file PATH` names a file for one project instead,
and `up --auth oidc` replaces a file with your `datumctl` login. The
daemon's state saves the path, the API endpoint and the token endpoint, so
a restart reattaches with the same file.

The daemon refuses a file that later names another API endpoint or token
endpoint, and sends nothing to the new one, until you run
`datumctl connect up --credentials-file PATH` again. A project set up with
an earlier release has no saved token endpoint: the daemon takes the one of
the first file it reads after the upgrade, saves it at once, and refuses
any other from then on. A project imported from the Rust daemon takes the
token endpoint of the Rust daemon's copy of the file.

The daemon reads the file again when it holds another credential, and
after the token endpoint refuses it, so you rotate a credential by replacing
the file. It keeps the access token in memory only, and replaces it 30
seconds before it expires; while the endpoint fails, it keeps using a token
that has not expired. The daemon never writes your file. When the token
endpoint rotates a `connector`'s refresh token, the daemon saves the new
one in its own state directory, as
`daemon/projects/<project>/rotated-token.<binding>.json`, mode 0600 in a
0700 directory. The binding is a SHA-256 of your file's refresh token,
client ID and token endpoint, so each credential has its own copy, and the
daemon uses a copy only while your file holds that credential. An `up`
with another file removes the old file's copy once it succeeds, and
`up --auth oidc` removes them all. The daemon gives up a rotated token
only when the token endpoint answers `invalid_grant`: then it removes the
copy and tries your file's token once, so a file you issued again works.
Any other refusal keeps the copy. When `invalid_grant` leaves nothing to
fall back to, the daemon asks again after 5 seconds, then twice as long
each time, up to every 5 minutes. A file that holds another credential,
`up`, or a successful exchange starts over at 5 seconds. Other refusals
are asked about again every 5 seconds. A rotated token that cannot be
saved stays in memory, is saved again a minute later, and is reported in
`status` until then.

The daemon writes a copy only into a directory of its own user that is
not a symbolic link, and makes that directory 0700 first. It also removes
a copy it did not write: a symbolic link, anything
but a regular file, another user's file, a file group or others may write,
or contents that are not a copy. A copy it cannot open or read, as when its
mode denies the daemon's user, is kept and reported in `status`, and the
daemon reads it again every 5 seconds. Meanwhile it does not use your
file's token, which the endpoint may no longer take; fix the copy's
permissions with `chmod 600`. A copy group or others may only read is used
and made 0600.

After a rotation, your file holds a token the endpoint no longer takes, so
the Rust daemon of an earlier release can no longer use it. To go back to
that release, issue the credentials file again.
Logs and errors carry no secret, token or endpoint answer. Of a refusal
they keep the HTTP status and, when the endpoint names one, a standard
OAuth error code such as `invalid_grant`; any other code shows as
`nonstandard_error`. A failed exchange is in
`status` as `last_error` with `last_error_stage: credentials`.

On Linux the user service starts at boot only when the user lingers:
`loginctl enable-linger`, which may need an administrator. On macOS a user
LaunchAgent starts at login, not at boot.

## Up, join and leave

These follow the Rust daemon's managed gateway path.

`up` enrolls a new device. Unless the project has a `Connector` of the name
already, it creates one whose `spec.publicKey` is the device's public key in
lowercase hex, which `status` prints as `connector.public_key`, and whose
`spec.classRef` is the one Ready `ConnectorClass` that lists `masque-v1`. It
then waits up to 60 seconds for the Connector to be Ready. A Connector of the
name with another key is a conflict, and nothing is adopted. Once enrolled,
`up` only re-reads the Connector: a Connector an administrator deleted is not
created again, and the name cannot change. A saved name is enrolled even
without a saved UID, as an earlier build or an import may leave it; `up`
then takes the UID from the Connector of that name, and only when it holds
this device's public key.

`join` and the setup plan then make sure of the network's binding:

1. The project must have the `Network`, or the answer is
   `network_not_found`.
2. The device's binding for the network is the one whose `connectorRef`
   and `networkRef` name this Connector and the network, whatever its name,
   so a binding an administrator created by hand is used. Two such bindings
   are an error that names them. A binding of another Connector is never
   used.
3. Without a binding, the gateway is the one the join names with
   `--gateway`, else the one saved for the network from an earlier join,
   else the project's only `ConnectGateway` with
   `contractVersion: managed-network-v1` that serves the network, else the
   project's default among several (see "The project's default gateway"
   below). A
   gateway serves a network only when its `networkRef` names it: the
   control plane refuses a binding to a gateway that names no network
   (`NetworkNotReady`), so join passes such a gateway over and, when no
   other serves the network, offers to create one. A binding that already
   names one fails with the command that removes it. With
   several, no choice and no single default the join answers 409
   `gateway_required`, naming them and the flag, and the defaults when more
   than one is marked; a `--gateway` that cannot serve the network answers
   400 `gateway_not_found`. A saved gateway that no longer serves the
   network is passed over. The gateway the binding names is saved in
   `connectd.json` under `gateways`, also for a binding the upgrade from the
   Rust daemon brought along, and outlives a leave. A `--gateway` other
   than the one the binding names, attached or not, answers 409
   `gateway_conflict` and changes nothing; `leave --remove-binding` frees
   the choice.
   With no managed gateway at all, the join creates one only when the
   request has `create_gateway`; see "A project with no gateway" below.
4. The Connector is created if it is missing, as on `up`, and a missing
   binding is created as `binding-…` (see `binding.Name`) with `gatewayRef`,
   `connectorRef`, `networkRef` and, when the join could measure one,
   `preferredLocation` (see "The nearest location" below). A `--gateway`
   other than the one an existing binding names is a conflict, and nothing is
   changed.
5. The join waits for the binding's `Ready` condition at its current
   generation, until 200 seconds after the join started. A binding whose
   `Accepted` condition is `False` for
   any reason but `ConnectorNotReady` fails at once with that reason. When
   the wait ends and the gateway the binding uses is not `Ready`, the answer
   is 503 `gateway_provisioning` instead: a first gateway can take minutes
   (certificate, DNS), nothing is wrong, and the same join again continues
   where it stopped. Only a gateway this join created, or one whose status
   shows it coming up, is reported that way, and after 10 seconds
   (`DefaultProvisionWait`) instead of at the end of the budget.

6. The control plane can change the binding's plan after the join read it,
   for example by adding the private DNS resolver. When the first tunnel
   attempt is refused for a route outside the plan, or the helper refuses
   the plan, the join reads the binding once more. If the plan is the same,
   the refusal is the gateway's and the join fails. If it changed and the
   helper's approval covers the new plan, the join tries once more with it.
   If the approval does not cover it, the join answers 409
   `network_setup_required`, and the plugin shows the widened approval and
   joins again in the same command. A join never retries more than once, and
   a failed join keeps no intent.

Running `up` or `join` again changes nothing when the objects exist. A
create that project quota refuses answers 403 with `quota_exceeded`.

`leave` forgets the network and removes it from the host. It leaves the
binding in the control plane, unlike the Rust daemon, which deletes it on
every leave, so a later `join` finds and reuses it and creates nothing.
Deleting it could disconnect other Connectors, so removal is explicit.
While the binding stays, the control plane still grants the Connector its
address and gateway access for the network. A gateway in demand mode
authorizes a Connector only while it has a binding to the gateway's
network, so deleting the binding revokes the device's key on that gateway
on the controller's next sweep, along with its private DNS route and
published connection details. Other networks are not affected, and the
Connector keeps its addresses, so binding again restores them. After a
removal, `datumctl connect leave` says so and names the Connector deletion
that revokes the device everywhere. A leave that kept a binding
the control plane had not withdrawn answers
`control_plane_binding_kept: true`, and `datumctl connect leave` then says
the binding was kept, what it still grants, and the command that removes
it. The daemon knows from the attachment that read the binding, or, when
none did and the project is up, from asking the control plane, with a
10 second limit. The field is left out otherwise: after a removal, when
`--remove-binding` could not remove it, when no binding exists or it is
not ready, and when the daemon could not ask, for example while the
project is down.
`leave --remove-binding` (`DELETE /v1/networks/NETWORK?remove_binding=true`)
also deletes it, while the project is up, with its `uid` and
`resourceVersion` as preconditions, so a binding replaced or changed in the
meantime is left alone and the leave says to run it again. It never deletes
another Connector's binding. `control_plane_binding_removed` says whether a
binding was deleted. While the project is down the network still leaves the
host, but the binding is not deleted: the response's
`control_plane_binding_not_removed_reason` says so and why, and `datumctl
connect leave --remove-binding` prints it and exits non-zero. Run `up`, then
the same leave again, to delete it.
A delete that fails while the project is up is reported the same way:
the network has left the host, the answer is 200 with the reason in
`control_plane_binding_not_removed_reason`, and the command exits non-zero.
A client of this API must read that field; the status code alone does not
say the binding was removed.

### The project's default gateway

When several managed gateways serve a network, an administrator can mark
one as the default that new devices join through. Edit the gateway and add
the label under `metadata.labels`:

```sh
datumctl edit connectgateway GATEWAY --project PROJECT
```

```yaml
metadata:
  labels:
    policy.connect.datum.net/default-gateway: "true"
```

Remove the label the same way: edit the gateway and delete that line.

A join that finds no binding, no `--gateway` and no saved gateway that still
serves the network then uses it. Only the value `true` marks a default. Two
or more defaults for the same network mark none, and the join answers 409
`gateway_required` naming them. The label changes nothing for a device that
already has a binding or a saved gateway: run `datumctl connect leave
NETWORK --remove-binding`, then join again, to move it. Adding, changing or
removing any `policy.connect.datum.net/` label on a gateway needs
`connectgateways.updatepolicylabels`, which the Connect Admin role grants;
`connectgateways.update` alone is refused at admission.

The join says why it picked the gateway as `gateway_selected_by`, in its
response and in the network's status:

| Value | The gateway is |
| --- | --- |
| `binding` | the one the device's binding already names |
| `flag` | the one the join named with `--gateway` |
| `saved` | the one saved from an earlier join |
| `only` | the project's only managed gateway for the network |
| `default` | the project's default among several |
| `created` | the one this join created |

The daemon keeps the value in memory, so after a restart the status leaves
it out until the network is joined again. The join's log line carries it as
`selected_by`, and `datumctl connect` prints it after the gateway's name.

### The nearest location

One managed gateway runs in several Locations. A join asks to be served from
the one with the shortest connection time from this device, so that traffic
does not cross the world when a closer Location is ready.

The daemon lists the project's `ConnectGatewayPlacement`s and keeps those of
the chosen gateway (`spec.gatewayRef`) that are `Ready`, name a
`spec.locationRef` and have a `status.hostname`. For each it times a TCP
connect to `hostname:443`, three times, and keeps the least. It resolves the
name first and times only the connect; it closes the connection at once and
sends nothing else: no TLS, no HTTP, no credential. The Locations are probed
in parallel, a connect is cut off after 1 second, and the whole measurement
after 2 seconds, using what it has by then. The fastest Location wins; equal
times go to the lower name. A Location the binding already prefers is kept
when it is within the larger of 10 ms and 20% of the fastest, so small jitter
does not move a device. One ready Location is probed too: a gateway name with
no address this host can use, such as one that has only an AAAA record on a
host with no IPv6, is not reachable, and is never asked for.

The result is the binding's `spec.preferredLocation`, the only field of an
existing binding a join changes:

- A new binding is created with it.
- An existing binding is measured again at each join. When the result differs
  from the binding's value it is set with a JSON merge patch
  (`application/merge-patch+json`) of just that field, carrying the
  `resourceVersion` it read as a lock. A 409 is read again and sent once
  more. The patch changes the binding's generation, so the join waits for
  `Ready` at the new generation, and the controller moves the binding only
  once the new Location is ready to serve it. The attachment is rebuilt when
  the binding's status changes.
- A first join creates the gateway, so no Location is ready when the binding
  is made. The wait for the binding measures once, when the gateway reports
  `Ready`, and patches then.

The controller does not always honour the preference at once. A new binding
waits up to 60 seconds for its preferred Location to be ready to serve it
before it is served from another ready Location, and a binding that is
already served moves only when the preferred Location is ready. During that
time the binding is not `Ready`, so the join simply keeps waiting, within its
total budget (`DefaultJoinBudget`, 200 seconds from the start). The placement
list and the probes count against that budget: nothing is measured when less
than 5 seconds are left, and the measurement and the patch are cut off at its
end. A patch that fails leaves the binding at the generation it had, and the
wait is for that generation.

A join replaces a `preferredLocation` set by hand: it is changed whenever the
measurement names another Location, except when the binding's current
Location could not be measured at all this time (its probes all failed, or it
has no ready placement) and the binding is `Ready` and so served. A blocked
probe does not rebuild a working tunnel. A preference that was measured and
lost by more than the margin, or one on a binding that is not `Ready`, is
replaced. There is no way yet to pin a Location.

At most 16 Locations are probed, the first by name, with the current
preference always among them when it is a candidate. The placements are
listed once per join. Only the join measures: the setup plan, which `datumctl
connect join` asks for just before the join itself, makes sure of the binding
but neither measures nor patches it.

A join measures when it runs. After that the daemon measures again only when
an event says the choice may be wrong, and never on a timer:

- A Location of the gateway becomes `Ready`. The daemon holds one watch open
  on the gateway's placements (`labelSelector=connect.datum.net/gateway=NAME`)
  and keeps each placement's last state, so only a change from not Ready to
  Ready counts; a later report of a placement that stays Ready, or one listed
  again when the watch is reopened, does not. When the binding has no
  `preferredLocation`, which is the case when no Location was ready at the
  join, the Ready Locations are measured and the nearest is asked for. A
  binding that has a preference is left alone.
- The tunnel goes down. When the binding has no preference, it is set at the
  first look: the Locations are measured and the nearest one that answers is
  asked for. When it has one, the preference is replaced only if two looks in
  a row found it unreachable (the name resolves to no address this host can
  use, or every connect fails), so one failed measurement does not move a
  binding to another Location and back. The count is kept in memory and starts
  over when the preference answers, when the tunnel comes up, or when the
  preference changes. A preference that answers is never replaced, and when no
  Location answers the binding is left as it is.

The watch is opened again with a wait that doubles from 1 second up to 5
minutes when it ends or is refused. The wait starts over only after a stream
has stayed open for 30 seconds, so a server that sends the current placements
and closes the stream is not reopened every second. Between measurements the
locator waits for the attachment's backoff, which doubles up to its maximum,
after one that changed nothing, whether or not a Location was measured. A
session that comes up ends the outage: the wait, the last look and the count
of failed looks start over, and no look is made for it. A tunnel failure that
finds the Location being served and the Locations that became Ready as they
were at the last look that changed nothing causes no look at all, so a long
outage does not list the placements or probe again. A preference that another
client changes is seen at the next look, not before, because reading it takes
a look. A move is read by the binding watch at once, and the attachment moves
with it as it does for any location move.

While the gateway still holds the device's previous admission it refuses the
session with a 503 and a delay to wait. The join does not fail on that: when
its wait ends with the tunnel down for that reason, it goes on waiting, woken
by the attachment's changes and not by polling, until the session attaches
(success) or 2 minutes have passed since the join began (`Options.JoinRefusedWait`),
and then answers 502 naming the release. A refusal that waiting does not change,
a 400, fails the join at once; a 404, which the gateway may answer while it is
provisioning, or a 429, ends the join at its ordinary wait like any other
failure (the delay of a 429 is not read, because the client library exposes
the delay of a 503 only). In the longer wait, a failure of another kind does
not end it: the join waits for the deadline unless the session attaches, a
later failure is a 400, or the gateway is found unreachable from this host.

A join whose tunnel is down when its wait ends is a failure, not a success: it
answers 502, takes the join back, and says so. When the daemon found that the
Location being served, and every other Ready Location, cannot be reached from
this host, the message says the gateway is not reachable from this host and
why, for example that its name has no address this host can use. A join whose
session is still being set up when the wait ends still succeeds, and the
attachment goes on in the background.

Measuring never fails a join. With no ready Location, or when no connect
succeeds, or when the placements cannot be listed, the binding is created
without a preference, or left as it is, and the platform chooses. A control
plane that does not know the field, a role that cannot update bindings, or a
binding that was deleted answers the patch with a 403, 404 or 422: the join
logs it and goes on with the binding as it is. A change to a binding needs
`connectnetworkbindings.patch`, which the Connect admin role has.

The Location a binding is served from is its `status.location`. The local API
sends it as `gateway_location` next to `gateway_resource` in a network's status
and join response and in the setup plan; it is left out (`null` in the plan)
when the control plane reports none, and the plugin prints it after the
gateway name. The join's log line carries the preference as
`preferred_location`.

### A project with no gateway

When the project has no managed gateway for the network and the device has no
binding, `join` does not create one on its own. A gateway counts against the
project's gateway quota, and in the supported mode every Connector in the
project may bind to every gateway in it, so the user decides. The join
answers 409 `gateway_setup_required` and makes no write. The body names the
network and the gateway that would be created, as `details`:

```json
{
  "code": "gateway_setup_required",
  "error": "The project has no gateway for network \"net-a\". ...",
  "details": {"network": "net-a", "gateway": "net-a"}
}
```

`details` is sent only by the codes that document it (this one and
`gateway_provisioning`, which carries `network` and `gateway`, and a
`progress` object with the gateway's placement counts, `matched` and `ready`,
when the daemon could list them); every other error body is unchanged.

A join with `"create_gateway": true` (a boolean; any other type is a 422) is
the consent. When the project still has no gateway and no binding, the daemon
creates one `ConnectGateway`, in the project's `default` namespace:

```yaml
spec:
  contractVersion: managed-network-v1
  networkRef: NETWORK
  placement:
    locationSelector:
      matchExpressions:
      - key: topology.datum.net/region
        operator: Exists
    availability:
      minReady: 1
```

It runs in every Location that has a region, and needs one of them Ready.
The join then carries on as above with the Connector and the binding. The
gateway has no ready Location yet, so the binding is created without a
preference and the wait asks for the nearest one once the gateway is Ready
(see "The nearest location"). The field has no effect when a managed gateway or the
binding exists, and it never replaces a gateway chosen with `gateway`. The
setup plan does not take it: a join makes the binding before the plan is
read.

The gateway is named after the network: the network's own name when it has at
most 63 characters, else its first 54 characters (dots as hyphens) and 8 hex
digits of the SHA-256 of the network. A retry or a second device reaches the
same object. A create that answers 409 reuses the object only when it is a
managed gateway for the network, and otherwise answers 409 with its name. A
create that quota refuses answers 403 `quota_exceeded`. A gateway that
reports no location for it (`Degraded` with `NoMatchingLocations`, or
`SelectorResolved` `False`) fails the join at once, saying the platform has
no location available for it yet.

Known limit: when another object already holds the gateway's name and is not
a managed gateway for the network, the join stops with an error naming it.
Delete that object, or have an administrator create a managed gateway for
the network under another name; the join then finds it.

`leave` does not delete the gateway, and nothing deletes it later. Deleting
it affects every device that uses it.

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
cannot be reached, `add` when nothing it holds covers the network,
`unchanged` when an approval or its policy covers the network, and `replace`
when its approval of the network does not, or when the plan widens its
policy, with `approval_changes` naming what differs. A `replace` needs
`approve -replace`, so an approval or a policy is never widened without
being asked for.

### The policy

`helper_approval` is a policy rather than a network when the helper holds
no policy yet. An administrator approves it once, and from then on the
helper opens any network that fits it with no approval of its own. It is the
Go form of the Rust helper's `managed_policy`, and bounds the same things.

The daemon proposes a policy for the network being joined and nothing
wider. There is no fixed platform range to name, so the policy is built
from what the control plane assigned that network: its assigned prefix as
the one address range, its routes (the network's prefix and, when it has
one, the resolver's host route) as the route ranges, its shortest route as
`minimum_route_prefix`, and its private DNS domains. For a network
assigned `fd20:db8:4c::6:0:0/96` with the route `fd20:db8:4c::/48` and a
resolver at `fd53::53`:

```json
{
  "version": 1,
  "allowed_uid": 1000,
  "networks": [],
  "policy": {
    "address_ranges": ["fd20:db8:4c::6:0:0/96"],
    "minimum_address_prefix": 96,
    "route_ranges": ["fd20:db8:4c::/48", "fd53::53/128"],
    "minimum_route_prefix": 48,
    "maximum_routes_per_attachment": 32,
    "minimum_mtu": 1280,
    "maximum_mtu": 1500,
    "maximum_active_attachments": 8,
    "dns_domains": ["datum.internal"]
  }
}
```

When the daemon opens a network it sends the network's narrowest approval,
the same one the plan shows. The helper uses an exact approval of the
interface when one covers it. Otherwise the policy grants it when the
interface is `dc` and ten hex digits, the one assigned prefix lies in
`address_ranges` and is no wider than `minimum_address_prefix`, every route
lies in `route_ranges` and is no wider than `minimum_route_prefix`, the MTU
fits, and fewer than `maximum_active_attachments` networks hold the policy
open. The session is then held to exactly what the daemon asked for, with
the packet filter of any other session. Private DNS comes with it only for
domains in `dns_domains` or below them; otherwise the network attaches
without it and `status` says why.

When the helper cannot be asked what it holds, as before it is installed
or while an older one runs, the plan proposes no policy and asks for the
network alone. That approval is added beside whatever the helper has
saved. A request for a policy the saved one already covers changes
nothing, so a wide policy saved by an earlier build stays as it is.

A second network whose ranges lie outside the policy asks again. Its plan
is `replace`, and `helper_approval` holds the policy widened by exactly
that network: its address and route ranges added to the held ones, a range
inside another listed once, the shorter of the two `minimum_route_prefix`
values, and its DNS domains added. Every network the held policy grants,
the wider one grants too, so approving it with `approve -replace`
disconnects nothing. The helper checks this itself: a policy replaces the
held one only when it grants everything the held one grants, so a plan
prepared before the policy last changed is refused and the join is run
again. The `minimum_route_prefix` and the DNS domains belong to the whole
policy, so after widening they apply to the ranges held before as well. A
policy holds at most 8 address ranges and 8 route
ranges. When the widened policy would hold more, the plan fails and
proposes nothing: approve that network exactly, or prune the policy by
removing it with `revoke -uid UID -policy`, after which the next join
proposes a policy for that network alone and each other network asks again
on its next join. The daemon never falls back to a wider range.

A policy never grants site routing. A network with a `site` member, or one
the policy does not cover for any reason but its ranges, such as its MTU,
still needs an approval of its own, and the plan then carries that network.
Remove the policy with `revoke -uid UID -policy`. A session it granted can
apply nothing more once it is gone.

#### A policy from an earlier release

Earlier builds proposed the Rust helper's default policy:
`address_ranges` and `route_ranges` of `["fc00::/7"]` with a
`minimum_route_prefix` of 16. That lets any process of the approved user
ask the helper for a /16 route anywhere in the unique local range, which
could capture a LAN's unique local traffic. A helper that holds it keeps
it: the upgrade does not revoke or rewrite an approved policy, and networks
inside it keep joining with no prompt. It is wider than the policy the
daemon now proposes. To narrow it, an administrator removes it with the
installed helper, at the path the table under "Install and join with the
plugin" names:

```sh
sudo HELPER revoke -uid UID -policy
```

The next `datumctl connect join NETWORK` then proposes a policy for that
network alone, and each other joined network asks once to widen it. Until
they do, they report `approval_required`. An administrator may also write
a policy by hand, as wide as the helper's limits allow, and approve it with
`approve -replace` when it keeps everything the held policy grants. A
narrower policy replaces a held one only after `revoke -uid UID -policy`.

An approval looks like this:

```json
{
  "version": 1,
  "allowed_uid": 1000,
  "networks": [
    {
      "interface_name": "dcf94d11d731",
      "address_prefixes": ["fd20:db8:4c::6:0:0/96"],
      "routes": ["fd20:db8:4c::/48", "fd53::53/128"],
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

The helper sets up DNS from the approval a session opened under. When the
binding changes the network's resolver or DNS suffix, the daemon closes the
session, which removes the old DNS, and opens a new one. It keeps the session
when the helper's approval would set up the same DNS again, as when no one
has approved the new suffix. `attachment_resolver`
in `status` is the DNS the session's approval sets up. When the host does not
have the binding's DNS, because the approval holds other DNS or none or the
helper could not apply it, `requested_resolver` shows the binding's and
`warnings` say why.

Other helper commands: `show -uid UID` prints the approvals, `check -uid
UID` validates the file, `revoke -uid UID -interface NAME` removes one, and
`version` prints the protocol version without root.

## The packet filter on each interface

The daemon holds the interface's descriptor, so it can write any packet into
the host. The helper therefore loads one nftables table per interface, named
`datum_connect_<namespace>_<interface>`, whose rules match only packets that
arrived on that interface. The namespace is the helper's, `u` and the user
ID by default, so two users of one machine never share a table.

Two users who join the same network get the same interface name, since the
name comes from the project and network. The helper deletes only an
interface that carries its own mark, so the second user's join is refused
with "in use by another user of this machine" and the first user's
interface and filter are left alone. The host needs the `nftables` package: the helper runs
`/usr/sbin/nft` or `/sbin/nft` and nothing else, and without it, or without
nf_tables in the kernel, no session opens.

From the moment a session opens until a network is applied, the table drops
everything that arrives on the interface. Once a network is applied it
admits IPv6 whose destination is the assigned address and whose source lies
outside the assigned prefix:

- TCP, UDP, fragments of TCP or UDP, and ICMPv6 echo request and echo reply,
  from a source in the applied routes. A host in the network fragments a
  UDP datagram larger than the path, such as a DNS response over 1232
  bytes, and the gateway forwards the fragments.
- ICMPv6 destination unreachable, packet too big, time exceeded and
  parameter problem, from any source. A router on the way to a destination
  sends these from its own address, and traceroute and fast failure on an
  unreachable destination need them.

Fragmented ICMPv6 and every other extension header are dropped. Nothing is forwarded from the
interface to another one. Every change replaces the table in one nft
transaction, clearing the network sets it back to dropping everything, and
the table is deleted only after the interface is gone. Look at it with:

```sh
sudo nft list table inet datum_connect_u1000_dcf94d11d731
```

## Site routing

A machine on a LAN can be a site router. The project network then reaches
hosts on the LAN through the machine's Connector, and with site-to-site
routing the LAN's hosts reach networks behind other Connectors. Both need
Linux, and both use one more interface beside the attachment's: an IPv4 TUN
interface named `ds` and the attachment's ten hex digits, holding
192.0.0.2 with routes to 192.0.0.1 and to the other sites' networks. Only one
network on a machine can have site routing, because every site interface
uses those two addresses.

Tell the daemon which LAN networks the project network may reach, and which
networks behind other Connectors those hosts may reach:

```sh
./connectd serve -forward-networks 192.168.1.0/24 -site-networks 10.0.5.0/24
```

A network in `-forward-networks` is forwarded to only while the project's
ConnectorAdvertisement for this Connector lists it and the control plane has
accepted it. A network in `-site-networks` is routed to only while another
Connector advertises it with a range inside the attached VPC. The daemon
reads the advertisements when the attachment comes up and every 30 seconds
after. A read the Datum API refuses stops forwarding at once, and four
failed reads in a row stop it too. Without `-site-networks` the machine
forwards to its own LAN and routes nowhere else.

The setup plan's `helper_approval` then carries a `site` member, and the
helper must hold it:

```json
{
  "version": 1,
  "allowed_uid": 1000,
  "networks": [
    {
      "interface_name": "dcf94d11d731",
      "address_prefixes": ["fd20:db8:4c::6:0:0/96"],
      "routes": ["fd20:db8:4c::/48"],
      "mtu": 1280,
      "site": {
        "interface_name": "dsf94d11d731",
        "local_networks": ["192.168.1.0/24"],
        "remote_networks": ["10.0.5.0/24"],
        "mtu": 1260
      }
    }
  ]
}
```

Approve it as any other network, with `-replace` when the helper already
holds the network without its site. The helper refuses a `site` whose name
is not the attachment's with `ds` for `dc`, whose MTU is not between 1260
and the attachment's MTU less 20, without a local network, or with networks
that are not masked unicast IPv4 of /8 or longer, that overlap each other or
192.0.0.0/29, or that number more than 32 together. The daemon may ask for
fewer networks than the approval lists, never more.

When the session opens its site interface the helper:

- loads the table `datum_connect_<namespace>_ds…` before the interface exists. It
  admits into the host only IPv4 from 192.0.0.1 to the local networks as
  TCP, UDP, ICMP echo request, destination unreachable and time exceeded,
  and from the remote networks to the local networks as TCP, UDP and ICMP
  echo. It drops everything that would be delivered to the machine itself,
  and masquerades what the daemon sends from 192.0.0.1, so LAN hosts answer
  the machine's own LAN address.
- creates the interface, assigns 192.0.0.2/32, brings it up and routes
  192.0.0.1/32 and the remote networks through it
- sets `net.ipv4.conf.ds…forwarding=1` and `net.ipv6.conf.ds…disable_ipv6=1`
- sets `net.ipv4.conf.<interface>.forwarding=1` on each interface the main
  routing table routes a local network through, and writes the old value to
  `forwarding-ds….json` in its state directory first

It undoes all of it when the session ends, and a helper that starts after a
crash undoes what the record lists. A forwarding setting is put back only
when it is still 1 and `net.ipv4.conf.all.forwarding` is not 1, so a change
the administrator made in the meantime stays. When another user's helper
holds a site interface of the same name at that start, the settings and the
record stay as they are, since that user's site may need them, and a later
start puts them back once the name is free.

What the administrator still does:

- Let the forwarded packets through the host's own firewall. A dropping
  `FORWARD` policy, as Docker and ufw install, must accept packets in from
  `ds…` to the local networks and back, for example
  `iptables -I FORWARD -i dsf94d11d731 -j ACCEPT` and
  `iptables -I FORWARD -o dsf94d11d731 -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT`.
  The helper's tables only drop; they never accept what another table
  drops.
- For site-to-site routing, route the remote networks to this machine on the
  LAN: on the LAN's router, or on each host, for example
  `ip route add 10.0.5.0/24 via 192.168.1.10`.
- Advertise the local networks in the project's ConnectorAdvertisement for
  this Connector. Neither the daemon nor the plugin writes it.

The status of a site router's network gains the Rust daemon's fields
`forwarded_networks`, `forwarder_packets_dropped`, `site_interface_name`,
`site_networks`, `site_packets_dropped` and `site_error`, and
`site_counters` with every counter of the router and the open NAT flows. A
site interface that cannot be opened leaves the attachment working and says
why in `site_error`.

### Testing it on an Ubuntu 24.04 VM

Use a throwaway VM. Everything below runs as root and changes the host's
network.

1. Install Go 1.25 or later and `nftables`, then build:
   `sudo apt-get install -y nftables iproute2 tcpdump` and
   `go build ./cmd/connectd ./cmd/connect-network-helper`.
2. Run the kernel tests, which drive the helper against the real kernel and
   nft. `TestKernelPacketFilter` writes, through the descriptor the helper
   passes, a UDP packet from a routed source to the assigned address and
   five that must be dropped: a source outside the routes, a source inside
   the assigned prefix, a destination of ::1, a hop-by-hop header and an
   IPv4 packet. Only the first may reach a socket on the host.
   `TestKernelSite` opens a site interface beside a dummy LAN interface,
   checks the address, MTU, route, sysctls, table and record, writes packets
   at the host's own addresses that must not arrive, and checks that closing
   restores forwarding and removes everything:
   `sudo go test -count=1 -run TestKernel -v ./internal/helper`
3. Check a helper restart cleans up. Start a session with the tests' network
   or a real one, kill the helper with `kill -9`, check that
   `ip link show dsf94d11d731` and `nft list tables` still show the leftovers,
   restart the helper and check they are gone and the LAN interface's
   `forwarding` is back to its earlier value.
4. LAN forwarding through a real gateway. Make the VM a Connector of a
   test project, with a second interface on a LAN that has another host,
   for example 192.168.1.20. Advertise 192.168.1.0/24 for the Connector,
   start `connectd serve -forward-networks 192.168.1.0/24`, approve the plan
   and join. From a workload in the project's VPC, reach the host through
   the Connector's /96: the address is the /96 prefix with 192.168.1.20 in
   its last 32 bits, for example `curl http://[fd20:db8:4c::6:c0a8:114]/`.
   On the LAN host, `tcpdump` shows the connection coming from the VM's LAN
   address. `status` shows `forwarded_networks` and `site_counters.to_lan`
   and `nat_flows` rising.
5. Site to site. Repeat step 4 on a second VM as another Connector of the
   project, on a LAN with 10.0.5.0/24, and start the first VM's daemon with
   `-site-networks 10.0.5.0/24`. Route 10.0.5.0/24 to the first VM on its
   LAN, then from a host there reach a host on 10.0.5.0/24. `status` shows
   `site_networks` and `site_counters.from_site` and `to_site` rising.
6. Spoofing through a real session. While joined, `nft list table inet
   datum_connect_<namespace>_dc…` shows the admitted routes and address, and
   `nft list table inet datum_connect_<namespace>_ds…` the site rules. Revoke the site
   from the advertisement and check that `forwarded_networks` empties within
   30 seconds and new connections from the VPC fail.

## State on disk

Everything is private to the user: directories 0700 and files 0600.

| Path under the state directory | Contents |
| --- | --- |
| `daemon_auth/setup.token` | the local API's bearer token |
| `daemon/connectd.json` | the projects, each one's Connector name, datumctl session or credentials file reference, and the joined networks |
| `daemon/projects/<project>/connector.key` | the Connector's Ed25519 seed, 32 raw bytes |
| `daemon/.lock` | held while a daemon runs |

The directory, the key file and the lock are the Rust daemon's. A device the
Rust daemon enrolled keeps its key, and the two daemons cannot run on one
state directory at once. The Rust daemon's own `daemon/state.json` is read
for the Connector name and never written.

The helper keeps `/var/lib/datum-connect-network-<uid>/networks.json`
(`/private/var/db/...` on macOS), owned by root, and serves `connectd.sock` in the same directory. While a site
interface is open it also keeps `forwarding-ds<digits>.json` there, the
forwarding settings it changed and their old values, and while the policy
holds networks open, `policy-interfaces.json`, their interface names, so a
helper restarted after a crash can remove them. On Linux the helper also
gives each interface it creates the alias `datum-connect-network u<uid>`,
and a restarted helper removes every `dc…` TUN interface with its own
alias, and that interface's table, whatever the record says. Another
user's interfaces carry another alias and another program's none. When the
record cannot be read it is kept, and the helper serves only once that
sweep worked.

## Names

Every name the daemon, the helper and the plugin choose is a pure function
of the inputs below, with no random part, clock or counter. An object found
under another name, such as a binding an administrator made, is reused under
that name; these are only the names of what they create.

| Name | Derived from |
| --- | --- |
| Connector | `--name`, else the name saved for the project, else the hostname (lowercase, `.local` dropped, other characters than a-z and 0-9 made `-`, trimmed, at most 63, `device` if empty), else `connect-` and the first 40 hex digits of the public key. One that holds another key is refused, not suffixed. |
| ConnectNetworkBinding | `binding-` and the first 16 hex digits of SHA-256(network, 0, Connector). The gateway is not an input: a Connector holds one binding per network. |
| Attachment interface | `dc` and the first 10 hex digits of SHA-256(project, 0, network) |
| Site interface and its nft table | `ds` and the attachment's digits; table `datum_connect_<namespace>_<interface>` |
| Helper namespace | `u<uid>` for the default state directory, else `s` and 8 hex digits of SHA-256 of its path |
| macOS utun | `utun` and 1000 + FNV-1a(namespace `/` interface) mod 4096, then the next free unit |
| macOS pf anchor | `com.apple/000.datum-connect.<namespace>.<utun>` |
| Helper jobs | launchd `net.datum.connect.network-helper.<uid>`; systemd `datum-connect-network-helper@<uid>.service` |
| Helper executable | macOS a fixed path; Linux `<libexec>/datum-connect/<uid>/connect-network-helper-<sha256>` |

Temporary files that are written and renamed into place take random names;
none outlives the write.

## macOS

The helper runs on macOS for attachments only. Site routing needs Linux:
`approve` and `check` refuse an approval with a site, and the helper
refuses any site request. Host split DNS is not set on a Mac either; the
network's `warnings` in `status` say which domains to point at which
resolver.

The plugin installs the helper and its launchd job on the first join, as
described in "Install and join with the plugin". To do it by hand instead,
build both binaries as above, install the helper where only root can change
it, and load the launchd job for your user:

```sh
sudo mkdir -p /Library/PrivilegedHelperTools/datum-connect
sudo install -m 0755 connect-network-helper /Library/PrivilegedHelperTools/datum-connect/
sed "s/UID/$(id -u)/g" packaging/launchd/net.datum.connect.network-helper.UID.plist |
  sudo tee "/Library/LaunchDaemons/net.datum.connect.network-helper.$(id -u).plist" >/dev/null
sudo launchctl bootstrap system "/Library/LaunchDaemons/net.datum.connect.network-helper.$(id -u).plist"
```

The job starts the helper once the approval file exists, so approve a
network as on Linux and the helper comes up. Its state directory is
`/private/var/db/datum-connect-network-<uid>`: the approval file, the
socket, and `pf-token.json`, the helper's reference on pf's enable count.
Its log is `/private/var/log/datum-connect-network-helper-<uid>.log`.

What differs from Linux:

- **Interface names.** macOS names a utun interface itself, `utun` and a
  number. The helper keeps the approved `dc…` name everywhere the daemon
  and the approval file see it, and gives each session a utun unit from
  1000 up. `ifconfig` shows the utun name, and the anchors below list the
  units the helper uses.
- **The packet filter is a pf anchor**, not an nftables table, with the
  same policy: drop everything until a network is applied, then admit only
  what the Linux filter admits, and never forward. Each interface has the
  anchor `com.apple/000.datum-connect.u<uid>.<utun>`. Look at the anchors
  and their rules with:

  ```sh
  sudo pfctl -a com.apple -s Anchors
  sudo pfctl -a com.apple/000.datum-connect.u501.utun1234 -s rules
  ```

  pf evaluates the anchor through the `anchor "com.apple/*"` line of
  macOS's own `/etc/pf.conf`. The helper never reads, changes or reloads
  the main ruleset, and never runs `pfctl -d`, `-F all` or `-f
  /etc/pf.conf`. It turns pf on with `pfctl -E`, a reference that it gives
  back with `pfctl -X` when its last anchor goes, so pf stays as it was for
  everyone else. If pf cannot be turned on, or the loaded main ruleset
  lacks `anchor "com.apple/*"`, no session opens.
- **Limits of the pf filter.** pf reads past hop-by-hop, destination
  options and authentication headers, so the anchor cannot drop a packet
  for carrying one, and cannot match ICMPv6 type 255; the daemon drops
  those before they reach the utun instead. Another rule's `keep state` can admit a packet that matches its
  state before the anchor sees it; macOS's default ruleset keeps no state.
  `pfctl -d`, or loading a main ruleset without the `com.apple` reference,
  turns the filter off until the helper's next change, which then fails
  and ends the network.
- **Empty anchors stay listed.** When a session ends the helper empties
  its anchor, rules and table. macOS keeps listing an emptied anchor in
  `pfctl -a com.apple -s Anchors` until the next reboot, and no `pfctl`
  command removes it. An empty anchor filters nothing.
- **After a crash** the restarted helper gives back its predecessor's pf
  reference, if `pfctl -s References` still lists that token for the
  process that took it in this boot, empties the anchors of utun interfaces that are gone, and sets
  those still open to drop everything until they close. It leaves empty
  anchors alone.

## Debugging one tunnel without the control plane

`connectd tunnel` is the daemon's first form. It runs as root, creates the
TUN interface itself and takes everything from flags:

```sh
sudo ./connectd tunnel \
  -key-file connector.key \
  -authority gw-example.connect.datum.net \
  -vpc ns-example/default-us-central-1 \
  -allow-address fd20:db8:4c::6:0:0/96 \
  -allow-route fd20:db8:4c::/48,fd53::53/128
```

Its exit codes are 0 stopped by a signal, 1 the tunnel or network setup
failed, 2 bad flags, 3 the gateway keeps refusing the key, 4 another session
took over the Connector, 5 the gateway does not support the SDK's contract
version.

## What is not supported

- Sharing services, dialing Connectors, ping, peer networks, scoped daemon
  tokens and the audit log. The API answers these with `not_supported`, and
  the upgrade from the Rust daemon skips them.
- A system service. The daemon runs as a user even with a credentials
  file, so a system service an earlier release installed for the Rust
  daemon does not move to it. Remove that service with
  `sudo datumctl connect daemon uninstall --system`.
- Windows. Connect does not support Windows yet. A Windows service an
  earlier release installed is not upgraded; the plugin's message on
  Windows says how to remove it.
- Site routing and host split DNS on macOS.
- Direct peer tunnels, which the Rust daemon offered with its serve, dial and peer commands.
- Reacting to the host changing networks. A tunnel on a dead path is found
  by its own timeouts.
- Re-reading the Connector when the daemon restarts, as the Rust daemon
  does. A restarted daemon reattaches from its saved state, and each
  attachment's watch withdraws a network whose binding was removed. `up`
  does re-read it.

Not yet run on a real host: the plugin's helper setup on Linux and on macOS,
the upgrade of an installed Rust service, site routing against a real
gateway and LAN (the kernel tests and the VM plan above check it), and a
tagged release.
