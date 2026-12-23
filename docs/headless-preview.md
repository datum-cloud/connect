# Validate the headless Connect preview

Use this guide to build and test the CLI and daemon. A local build does not
create a release or deploy cloud components. Managed VPC joins use the Connect
controller; see the [controller guide](../connect-controller/README.md). The
[daemon guide](../connect-daemon/README.md) describes the daemon, the network
helper and the upgrade from an earlier release in detail.

Connect runs on macOS and Linux. Connect does not support Windows yet: the
plugin builds for Windows, prints its help and version there, and refuses every
command that needs the daemon.

## Build and test

Use the Go versions in `connect-plugin/go.mod` and `connect-daemon/go.mod`.

```sh
task build
task test
task test:e2e:daemon
```

`task test:e2e:daemon` starts the built daemon on a state directory that an
earlier release's Rust daemon left, and checks that it takes the directory
over. It needs no control plane and does not read or change your real login.
It does not certify a live Datum gateway, NAT traversal, signed packaging, or
a VPC.

## Run the CLI

For a manually distributed preview, follow [INSTALL.txt](INSTALL.txt). Each
macOS and Linux release archive bundles the CLI, the daemon and the network
helper. Put the plugin on PATH, explicitly trust it with
`datumctl plugin trust connect`, then use `datumctl connect up`. The
instructions use a separate plugin registry so an existing managed plugin does
not shadow the preview. They include a local/offline daemon installation path
when the matching release is not published yet.

### Prepare and publish a preview

The release workflow bundles the binaries, `INSTALL.txt`, and the license for
each platform; the Windows archive holds only the plugin. It stages releases as
drafts and does not change the production latest-release pointer. Use a unique
numbered preview tag. Replace the example version in the packaging command with
that tag. Do not use the unpublished `v0.1.0-dev` identifier.

Review and commit the intended source changes first. From that clean checkout,
run the tests. Check that your chosen tag is unused. Then push the reviewed
source branch and annotated preview tag to trigger
`.github/workflows/release.yml`. Do not attach local dirty-worktree binaries to
an unrelated source tag. Wait for the complete release workflow before sharing
the download link. A release needs all intended archives, `checksums.txt`, and
the standalone `INSTALL.txt`. Verify the checksums and archive contents, then
publish the draft as a prerelease without marking it latest. Installation
downloads from this exact tag only after publication.

For local evaluation before publication, package a freshly built native daemon:

```sh
bash scripts/package-preview.sh v1.0.0-preview.N \
  /absolute/path/to/datum-connectd /absolute/path/to/new-bundle-directory
```

The script builds the matching-version CLI and packages the supplied daemon.
It refuses an existing output directory. It never pushes, publishes, changes
plugin trust, or installs a service. Share its archive, `checksums.txt`, and
`INSTALL.txt` together. The recipient uses the explicit local daemon installation
step in the instructions until the matching GitHub release is available.

### Connect a device

For an interactive macOS or Linux user, the shortest path is
`datumctl connect up`, then `datumctl connect join NETWORK`. `up` guides daemon
installation and start, host login and context selection, and device
enrollment. After a `down`, `join` asks before it reconnects the project. Prompts default to no. Cancelling stops further work;
an already-confirmed service installation remains installed. Version-matched
services are left unchanged; an older managed user service is upgraded before
the command proceeds.

Automatic daemon version checks apply to the default local API and the user
service. First-time guided installation still requires an interactive
terminal and implicit setup authorization. Custom daemon URLs and root keep
the manual setup below. A custom cloud environment requires an explicit
`datumctl login` rather than silently using production. New devices use the
hostname as their project-unique resource name; choose `up --name NAME` on a
collision. Existing names are preserved.

After you set up a released plugin, `up` downloads its matching daemon when
the user service is missing. You do not need to put the daemon on PATH or run
`connect install` first. The downloader uses the exact plugin release tag,
verifies the archive against `checksums.txt` over GitHub HTTPS, and installs only
the daemon into a private versioned directory under the plugin state directory's
`runtime` subdirectory. It rejects unsafe archive paths and links. It never falls
back to the latest release or replaces an existing service. Checksums are not
publisher signatures; release signing and notarization remain separate work.

The automatic download path supports macOS and Linux on arm64 and amd64. It
requires published release assets, so an unpublished local build cannot
bootstrap from GitHub. For local testing or offline installation, use a
trusted daemon build:

```sh
datumctl connect install --executable /absolute/path/to/datum-connectd
datumctl connect up
```

`connect install` installs, starts, and checks the default user service without
logging in or enrolling. It refuses an executable that is not the Go daemon.
If an existing managed user service runs a different daemon release, the
command upgrades it first. An interrupted setup can leave a
`runtime/setup.lock`; remove it only after you confirm no installer is running.
A failed start preserves the installed service for diagnosis with
`daemon status` and `daemon.log` in the daemon state directory.

`join` and `up` also check for a daemon release mismatch before using the user
service. To check explicitly after installing the new plugin, run:

```sh
datumctl connect install --upgrade
```

The upgrade changes the daemon executable path in the service definition and
drops daemon flags of features the daemon no longer has. It preserves the other
service settings and the daemon state, then checks readiness. If the new daemon
does not become ready, Connect restores the previous service definition. The
restart briefly interrupts active tunnels. This guided upgrade does not support
system services or custom ports and state paths.

For explicit setup, install `datumctl-connect` and `datum-connectd` together
in your PATH or the `~/.datumctl/plugins` directory. The lower-level
`daemon install` discovers the daemon next to the plugin before searching PATH.
Trust your local plugin with `datumctl plugin trust connect` if the host
requests it.

```sh
datumctl connect
datumctl connect daemon install --help
datumctl connect daemon install
datumctl connect daemon start
datumctl connect health
datumctl connect status --project PROJECT
```

Use `daemon install --help` to select a credential file. The daemon always runs
as your user. Installation writes service configuration and sends structured
logs to `daemon.log` in the service state directory. Configure external log
rotation for that file. Starting the daemon is a separate operation. You can
also run it in a terminal without an OS service:

```sh
datum-connectd --repo /absolute/private/connect-state --port 47780
datumctl connect status --project PROJECT \
  --token-file /absolute/private/connect-state/daemon_auth/setup.token
```

An interactive CLI can load its default local setup token. Automation must
explicitly provide `--token-file` or `DATUM_CONNECT_TOKEN`. Do not give an AI
agent the setup token. The daemon does not mint scoped tokens. The default
output shows readable status summaries. `--output json` emits the complete
daemon response as compact JSON, and `--output yaml` emits YAML. Use
`--verbose` for HTTP status, request IDs, and request timing when an operation
fails.

## Enroll

For interactive use, log in through `datumctl` and enroll with `up`:

```sh
datumctl login
datumctl connect up
```

Connect uses the project in your current `datumctl` context. Add
`--project PROJECT` to override it.

The plugin passes your current host session, API endpoint, and the absolute
`datumctl` executable path to the daemon. The daemon stores that descriptor and
calls `datumctl auth get-token` when it needs an access token. The host owns
login and token refresh. The daemon does not persist host access tokens or
refresh tokens.

The daemon pins the selected session. Switching your current `datumctl` context
does not change an existing enrollment. Plain `up` reuses stored authorization.
Use `up --auth oidc` to explicitly switch stored authorization to your current
host session, or `up --auth stored` to require the existing configuration.
These modes do not create a new Connector identity.

The daemon must run as an OS user that can access the selected host session.
Logging out or losing access to the session stops networking when the daemon
next checks authorization; this is not an instantaneous revocation guarantee.
This mode uses your user's permissions, not a restricted per-Connector token.

For unattended servers, use a credentials file:

```sh
datumctl connect up --project PROJECT --credentials-file /absolute/credentials.json
```

The daemon refreshes these credentials in-process, without invoking the host
helper. Supported files are a `connector` refresh-token file and a
`datum_service_account` key file; the
[daemon guide](../connect-daemon/README.md#headless-machines) shows both forms
and the checks the daemon makes. Protect the file with mode 600. Do not place a
short-lived human access token in this file.

The daemon creates a unique key per local device/project enrollment. Restart
preserves that key. Deleting the Connector stops the enrollment; `up` does not
recreate a Connector an administrator deleted.

## Diagnose connectivity

Use `--verbose` to print CLI request timings and daemon request IDs. Use
`status` to distinguish desired state from running state and inspect the last
failure stage, and `doctor` to check the network helper. The daemon writes
structured logs to standard error, or to the file `--log-file` names; `--debug`
adds detail:

```sh
datum-connectd --repo /absolute/private/connect-state \
  --log-file /absolute/private/connect.log --debug
```

Logs carry no secret, token or endpoint answer. Treat endpoint addresses,
Connector IDs, and project names as operational metadata. Restrict access to
logs. Configure external log rotation for long-running deployments.

## Platform contract and remaining work

| Area | Current behavior | Required follow-up |
| --- | --- | --- |
| Enrollment | Requires exactly one Ready Connect `ConnectorClass` whose `spec.transports` includes `masque-v1` | Deploy and validate the Connect class and controller |
| Credentials | Uses a pinned host login session through `datumctl auth get-token`, or a renewable credentials file with in-process refresh | Issue least-privilege, per-Connector credentials, as the [per-Connector identity](enhancements/connector-identity/README.md) proposal describes; host-session mode currently uses user permissions |
| Identity rotation | `up` does not recreate a deleted Connector | Add an explicit administrator leave/rejoin workflow that rotates the key |
| VPC | Managed joins use `ConnectGateway` and `ConnectNetworkBinding`; the network helper installs approved routes for the assigned address | Validate routing and packet forwarding on each supported host; the gateway and VPC firewall must allow the traffic |
| Desktop | Existing app remains unchanged | Convert it into a daemon client in `datum-cloud/app` |
| Windows | Not supported; the plugin refuses every daemon command | A Windows daemon, network helper and service model |
| Packaging | macOS and Linux archives include the daemon and network helper | Validate services, signing, upgrades, and rollback on each OS |

This remains preview implementation, not a production-readiness claim.

Do not add capability annotations to an old gateway to bypass these gates.
They describe a deployment contract, not a substitute for a compatible gateway.
This release makes a clean CLI break: the `tunnel` tree and its supervisor are
removed, and release archives no longer include the legacy `datum-connect`
executable. Stop existing legacy background processes with the previous CLI
before upgrading. Local legacy state is not silently imported or deleted. No
release version changes to 1.0.0 until those dependencies and cross-platform
checks pass.

## Local verification caveat

Go tests, race tests, and vet pass on macOS. CI runs the plugin's tests on
macOS and Windows and the daemon's tests on Linux before a preview is
published. Linux systemd installation, the network helper on a real host, and
the upgrade of an installed earlier daemon still need validation.
