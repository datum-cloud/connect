# Datum Connect

Use `datumctl connect` to join this device to your project's VPC networks. The
CLI guides interactive setup and sends requests to a persistent local daemon.
Start with the [documentation index](docs/README.md) or follow the quickstart
below.

This repository builds a preview. Managed VPC attachment uses the Connect API
and controller, which are still a prototype. See the
[controller guide](connect-controller/README.md) for the current boundary.

For manual installation, follow the [installation guide](docs/INSTALL.txt).
It covers plugin trust, checksum verification, first use, and upgrades.

## Supported platforms

Connect runs on macOS and Linux, on amd64 and arm64. Connect does not support
Windows yet. On Windows the plugin prints its help and version, and every
command that needs the daemon exits with that message.

The daemon is the Go daemon in [connect-daemon](connect-daemon/README.md). It
joins managed VPC networks: `up`, `down`, `status`, `join` and `leave`. It does
not share or dial services, connect peer networks, or create gateways.
Earlier releases shipped a Rust daemon that did; the plugin upgrades an
installed Rust daemon to the Go daemon, as the
[daemon guide](connect-daemon/README.md#upgrade-from-the-rust-daemon) describes.

## Published releases

This README describes the Go daemon on `main`. `v1.0.0-preview.34`, the latest
published preview, ships the earlier Rust daemon, whose commands and behavior
differ: for example, it shares and dials services. To follow this quickstart
before a release ships the Go daemon, build from source with `task install`,
then run
`datumctl connect install --executable "$HOME/.datumctl/plugins/datum-connectd"`
before `up`. A published release's notes and its `INSTALL.txt` describe that
release.

The daemon's `--version` line, which `datumctl connect version` repeats, is
the same for both daemons. Check the build of the daemon you installed
instead, for example:

```sh
go version -m "$HOME/.datumctl/plugins/datum-connectd"
```

The Go daemon reports `path go.datum.net/connect-daemon/cmd/connectd`; the Rust
daemon reports `not a Go executable`.

Before pointing this quickstart at a release, check that each macOS and Linux
archive holds the Go plugin, daemon and helper built for its tag. The check
reads build information and runs nothing from the archive:

```sh
bash scripts/verify-release-archive.sh datumctl-connect_Linux_x86_64.tar.gz v1.0.0-preview.N
```

The release workflow runs the same check on every macOS and Linux archive and
deletes the draft release when one fails.

## Quickstart

Install and trust the Connect plugin and sign in with `datumctl`. Then run:

```sh
datumctl connect up
datumctl connect join NETWORK
```

In an interactive user terminal, `up` offers to install the daemon as a
background service for your user, uses your `datumctl` login and project, and
enrolls this device as a Connector. `join` asks once for administrator approval
of a networking policy for your user, then attaches the network.

## Command-line interface

The interface is flat. There is no `tunnel` noun or compatibility command tree.

```text
datumctl connect
  up | down | status
  join NETWORK [--gateway GATEWAY] | leave NETWORK [--remove-binding]
  install (optional; up and join guide first-time setup)
  daemon install | uninstall | start | stop | status
  daemon helper uninstall
  doctor | health | version
```

Use `--project PROJECT` to select a project or use your `datumctl` context.
Use `datumctl get` and `datumctl edit` to inspect and edit cloud resources.
Connect does not provide another general-purpose resource-management CLI.

Connect offers to download the daemon from the plugin's exact GitHub release,
verifies the archive against that release's `checksums.txt`, installs the
per-user background service, and starts it. Downloads support macOS and Linux
on arm64 and amd64. They require a published release with the matching
archive and checksums. Release builds report the same version as the plugin.
Development builds never download an unrelated release. For a local build or
offline setup, run
`datumctl connect install --executable /absolute/path/to/datum-connectd` once,
then run `up`. This optional setup command does not enroll a device.

When the plugin and daemon releases differ, `join`, `up` and `install` upgrade
the user service before continuing. The upgrade verifies readiness and
restores the previous service definition if the new daemon does not start. It
briefly interrupts active tunnels. The checksum protects archive integrity over
HTTPS; it is not a publisher signature.

New devices use a hostname-derived Connector resource name. Use `up --name NAME`
to choose a different unique name or recover from a name collision. Existing
Connector names and keys remain unchanged.

Guided setup never runs for scripts, JSON/YAML output, explicit daemon tokens,
custom daemon URLs, or root. Those paths keep explicit daemon setup and `up`.
No command silently grants automation access to the setup token.

Interactive enrollment uses your current `datumctl` login session. The daemon
pins that session and calls `datumctl auth get-token` to refresh authorization.
It stores the session reference, not your access or refresh tokens. Your
session keeps your user permissions; it is not a per-Connector credential.
Use `up --credentials-file /absolute/credentials.json` on a machine with no
interactive user. Use `up --auth oidc` to replace stored authorization with the
current host session, or `up --auth stored` to reuse stored authorization.

## Joining networks

`join NETWORK` uses this device's `ConnectNetworkBinding` for the network, or
creates one through the project's managed gateway. When more than one managed
gateway can serve the network, choose one with `--gateway`.

When the project has no managed gateway for the network, `join` can create
one, with your consent. In a terminal it explains what that means and asks a
yes or no question. A script passes `--create-gateway`, which creates one
`ConnectGateway` for the network, named after it, and has no effect when a
gateway for the network exists. A gateway serves a network only when its
`networkRef` names it. The gateway runs in every available location. A gateway
counts against the project's gateway quota, and every device connected to the
project can use it. `leave` does not delete it;
delete it with `datumctl delete connectgateway NAME`. A new gateway can take a
few minutes, and join waits for it, with a note that it is still being set up. It stops
when the join succeeds, on any other error, on Ctrl-C, or when the optional
`--wait-timeout` (from the first request, prompts included) passes. Without
it, a join whose standard input is not a terminal stops after 15 minutes and one
reading from a terminal has no limit; `--wait-timeout 0` removes the limit. Ctrl-C and
the timeout exit with status 1, and running the same command again continues. See [the guide](docs/guides/project-network-access.md).

The first join asks an administrator to approve a root-owned, client-only
networking policy for your user. Later joins of networks inside that policy do
not prompt; a network outside it asks again, for the policy widened by that
network's ranges. The separate `datum-connect-network-helper` applies approved
interfaces, routes and private DNS. It receives typed plans over local IPC and
never holds cloud credentials or Connector keys. `doctor` checks helper
readiness without opening an interface.

Joined networks reconnect when the daemon or project resumes. `leave` detaches
the device and keeps the binding in the project; `leave --remove-binding`
deletes it as well, which revokes the device's access to that network's
gateway. An administrator deletes its Connector to revoke it everywhere, as
the [guide](docs/guides/project-network-access.md#revoke-a-device)
describes. Routing between the IPv4 sites behind two Connectors of a managed
VPC is described in the
[project network guide](docs/guides/project-network-access.md#connect-two-sites).

Read the [validation guide](docs/headless-preview.md) for enrollment, the daemon service,
token scopes, diagnostics, platform requirements, and test limits.

## Architecture

Start with the [architecture documentation](docs/architecture/README.md) for
system context, end-to-end flows, resource ownership, security boundaries, and
component internals.

| Component | Responsibility |
| --- | --- |
| `connect-plugin/commands` | Flat CLI commands and daemon HTTP requests |
| `connect-plugin/internal/daemonservice` | User service installation, upgrade and lifecycle, and the network helper setup |
| `connect-controller` | Connect APIs, project reconciliation, and shared managed endpoints |
| `connect-daemon/cmd/connectd` | The daemon: loopback API, Connector key, enrollment, durable intent and CONNECT-IP tunnels |
| `connect-daemon/cmd/connect-network-helper` | Separate privileged helper; no cloud credentials or Connector keys |
| Connect Gateway | Managed CONNECT-IP termination and approved VPC forwarding |

Release archives for macOS and Linux include `datumctl-connect`,
`datum-connectd` and `datum-connect-network-helper`. Windows archives include
only the plugin.

## Build and validate

Use the Go versions in `connect-plugin/go.mod` and `connect-daemon/go.mod`. The
canonical tasks are:

```sh
task build
task test
task test:e2e:daemon
task install
```

`task test:e2e:daemon` starts the built daemon on a state directory an earlier
release's Rust daemon left and checks that it takes it over. It needs no
control plane. `task install` installs the CLI, daemon and helper locally; it
does not enroll a project.

You can use `nix develop` for the development shell. `nix build` builds the
daemon and helper. Native packaging and pinned-toolchain verification still
require CI.

## Breaking migration

There is no deprecation window. Replace old `tunnel` commands
with `join`, `status`, and the daemon lifecycle commands. No command silently
adopts old keys, resources, credentials, or background processes, except that
the plugin upgrades an installed daemon service of an earlier release.

Release configuration packages the CLI and daemon together. Numbered preview
releases are never marked latest and do not declare stable 1.0.0.
